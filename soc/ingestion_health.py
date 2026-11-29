"""Technische Ingestion-Überwachung – getrennt von Security-Alerts.

Hier werden nur echte Infrastruktursignale aus Datenbank, Queue, Workern,
Collector und Quellen ausgewertet. Erkenntnisse aus Sicherheitereignissen
bleiben in ``alerts``; technische Warnungen landen in ``health_events`` und
erzeugen zusätzlich eine Benachrichtigung bei erstmaligem Auftreten.
"""
from __future__ import annotations

import hashlib
import os
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509

from . import bridge, config, db, notifications, siem_metrics, worker

_lock = threading.Lock()


def _cutoff(seconds: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(seconds=seconds)).isoformat(timespec="seconds")


def _fingerprint(kind: str, entity_type: str, entity_id: str, detail: str = "") -> str:
    """Stabile Identität einer Warnung – ohne wechselnde Zeitangaben im Text."""
    raw = f"{kind}|{entity_type}|{entity_id}"
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:40]


def _open(con, kind: str, severity: str, title: str, detail: str,
          entity_type: str = "", entity_id: str = "") -> bool:
    """Öffnet eine deduplizierte Warnung. True = neu geöffnet."""
    fingerprint = _fingerprint(kind, entity_type, entity_id, detail)
    exists = db.one(con, "SELECT id FROM health_events WHERE fingerprint=? AND status='open'",
                    (fingerprint,))
    if exists:
        # Detailtext darf aktuell bleiben, ohne eine neue Warnung zu erzeugen.
        con.execute("UPDATE health_events SET detail=?, severity=?, title=? WHERE id=?",
                    (detail[:1000], severity[:20], title[:200], exists["id"]))
        return False
    con.execute(
        "INSERT INTO health_events(kind,severity,title,detail,entity_type,entity_id,status,"
        "fingerprint,created_at) VALUES(?,?,?,?,?,?,'open',?,?)",
        (kind[:60], severity[:20], title[:200], detail[:1000], entity_type[:40], str(entity_id)[:160],
         fingerprint, db.now()))
    priority = {"critical": "critical", "high": "high", "medium": "warning"}.get(severity, "info")
    notifications.create(con, "Ingestion-Health: " + title, detail,
                         priority=priority, ref_type="health_event", ref_id=fingerprint[:40])
    bridge.publish_sync({"kind": "health", "severity": severity, "title": title,
                         "detail": detail, "entity_type": entity_type,
                         "entity_id": str(entity_id)[:160], "ts": db.now()})
    return True


def _resolve_missing(con, fingerprints: set[str]) -> int:
    resolved = 0
    for row in db.rows(con, "SELECT id,fingerprint FROM health_events WHERE status='open'"):
        if row["fingerprint"] in fingerprints:
            continue
        con.execute("UPDATE health_events SET status='resolved', resolved_at=? WHERE id=?",
                    (db.now(), row["id"]))
        resolved += 1
    return resolved


def check_certificate(path: str, label: str, opened: set[str], con) -> None:
    if not path or not os.path.isfile(path):
        return
    try:
        pem = Path(path).read_bytes()
        cert = x509.load_pem_x509_certificate(pem)
        not_after = cert.not_valid_after_utc if hasattr(cert, "not_valid_after_utc") else cert.not_valid_after
        if not_after.tzinfo is None:
            not_after = not_after.replace(tzinfo=timezone.utc)
        days = (not_after - datetime.now(timezone.utc)).days
        if days < 0:
            detail = f"{label}: Zertifikat abgelaufen"
            severity, title = "critical", "Abgelaufenes Zertifikat"
        elif days <= config.CERT_EXPIRY_WARN_DAYS:
            detail = f"{label}: Zertifikat läuft in {days} Tagen ab"
            severity, title = "medium", "Zertifikat läuft bald ab"
        else:
            return
        _open(con, "certificate", severity, title, detail, "certificate", path)
        opened.add(_fingerprint("certificate", "certificate", path, detail))
    except Exception as exc:
        detail = f"{label}: Zertifikat konnte nicht gelesen werden ({type(exc).__name__})"
        _open(con, "certificate", "medium", "Zertifikat nicht lesbar", detail,
              "certificate", path)
        opened.add(_fingerprint("certificate", "certificate", path, detail))


def run_checks() -> dict:
    """Führt echte Schwellenwertprüfungen aus und gibt eine Zusammenfassung zurück."""
    with _lock:
        opened: set[str] = set()
        opened_count = resolved_count = 0
        try:
            with db.session(write=True) as con:
                state = worker.status()
                queue = state["queue"]
                metrics = siem_metrics.metrics()
                if not state.get("worker_alive"):
                    detail = "Worker-Thread ist nicht aktiv; keine Verarbeitung möglich"
                    fingerprint = _fingerprint("pipeline", "worker", "soc-worker-1")
                    opened_count += int(_open(con, "pipeline", "critical", "Event-Pipeline gestört",
                                              detail, "worker", "soc-worker-1"))
                    opened.add(fingerprint)
                elif not state.get("last_seen"):
                    detail = "Worker hat noch keinen Heartbeat gemeldet"
                    fingerprint = _fingerprint("pipeline", "worker", "soc-worker-1")
                    opened_count += int(_open(con, "pipeline", "critical", "Worker ohne Heartbeat",
                                              detail, "worker", "soc-worker-1"))
                    opened.add(fingerprint)

                pressure = 100.0 * queue["pending"] / max(1, queue["max_depth"])
                if pressure >= config.HEALTH_QUEUE_PRESSURE_PERCENT:
                    detail = (f"Queue zu {pressure:.1f}% gefüllt ({queue['pending']}/"
                              f"{queue['max_depth']} ausstehend)")
                    fingerprint = _fingerprint("queue", "queue", "raw_events")
                    opened_count += int(_open(con, "queue", "high", "Event-Backlog wächst",
                                              detail, "queue", "raw_events"))
                    opened.add(fingerprint)

                latency = metrics.get("processing_latency_ms")
                if latency is not None and latency > config.HEALTH_LATENCY_MS:
                    detail = f"Mittlere Verarbeitungslatenz {latency:.0f} ms"
                    fingerprint = _fingerprint("latency", "pipeline", "latency")
                    opened_count += int(_open(con, "latency", "medium", "Hohe Verarbeitungslatenz",
                                              detail, "pipeline", "latency"))
                    opened.add(fingerprint)

                counts = {row["status"]: row["n"] for row in db.rows(
                    con, "SELECT status, COUNT(*) AS n FROM raw_events WHERE received_at>=? "
                         "GROUP BY status", (_cutoff(3600),))}
                total = sum(counts.values())
                bad = sum(counts.get(k, 0) for k in ("invalid", "dead", "error", "retry"))
                rate = 100.0 * bad / total if total else 0.0
                if total and rate > config.HEALTH_ERROR_RATE_PERCENT:
                    detail = f"{bad}/{total} Ereignisse der letzten Stunde fehlerhaft ({rate:.1f}%)"
                    fingerprint = _fingerprint("errors", "pipeline", "errors")
                    opened_count += int(_open(con, "errors", "high", "Hohe Fehlerrate",
                                              detail, "pipeline", "errors"))
                    opened.add(fingerprint)

                for source in db.rows(con,
                        "SELECT id,name,status,last_success,expected_interval_seconds FROM data_sources "
                        "WHERE enabled=1 AND id!='soc-internal'"):
                    if source["status"] == "error":
                        continue
                    expected = max(int(source["expected_interval_seconds"] or 900),
                                   config.HEALTH_SOURCE_STALE_SECONDS, 60)
                    last = source["last_success"] or ""
                    if not last or last < _cutoff(expected):
                        detail = (f"Quelle {source['name']} hat seit "
                                  f"{'je' if not last else last} keine Daten empfangen")
                        fingerprint = _fingerprint("source", "source", source["id"])
                        opened_count += int(_open(con, "source", "medium",
                                                  "Datenquelle liefert keine Daten", detail,
                                                  "source", source["id"]))
                        opened.add(fingerprint)

                for collector in db.rows(con,
                        "SELECT id,name,status,last_contact FROM collectors WHERE enabled=1"):
                    last = collector["last_contact"] or ""
                    if not last or last < _cutoff(config.HEALTH_COLLECTOR_STALE_SECONDS):
                        detail = f"Collector {collector['name']} seit {'je' if not last else last} ohne Kontakt"
                        fingerprint = _fingerprint("collector", "collector", collector["id"])
                        opened_count += int(_open(con, "collector", "high",
                                                  "Collector nicht erreichbar", detail,
                                                  "collector", collector["id"]))
                        opened.add(fingerprint)

                for integration in db.rows(con, "SELECT id,name,last_sync FROM integrations "
                                                 "WHERE id='wazuh' AND status='connected'"):
                    last = integration["last_sync"] or ""
                    expected = max(60, config.WAZUH_SYNC_INTERVAL_SECONDS * 2)
                    if not last or last < _cutoff(expected):
                        detail = f"Wazuh-Synchronisation seit {'je' if not last else last} nicht gelaufen"
                        fingerprint = _fingerprint("connector", "integration", integration["id"])
                        opened_count += int(_open(con, "connector", "medium",
                                                  "Connector-Synchronisation gestört", detail,
                                                  "integration", integration["id"]))
                        opened.add(fingerprint)

                check_certificate(config.SYSLOG_TLS_CERT, "Syslog-TLS", opened, con)
                check_certificate(config.WAZUH_CA_BUNDLE, "Wazuh-CA", opened, con)
                resolved_count = _resolve_missing(con, opened)
        except Exception:
            return {"ok": False, "opened": opened_count, "resolved": resolved_count}
    return {"ok": True, "opened": opened_count, "resolved": resolved_count}


def issues(limit: int = 100, status: str = "open") -> list[dict]:
    with db.session() as con:
        if status == "all":
            rows = db.rows(con, "SELECT * FROM health_events ORDER BY id DESC LIMIT ?", (limit,))
        else:
            rows = db.rows(con, "SELECT * FROM health_events WHERE status=? ORDER BY id DESC LIMIT ?",
                           (status, limit))
    return rows


def resolve(issue_id: int, actor: str) -> bool:
    with db.session(write=True) as con:
        cur = con.execute("UPDATE health_events SET status='resolved', resolved_at=? "
                          "WHERE id=? AND status='open'", (db.now(), issue_id))
        if not cur.rowcount:
            return False
        db.audit(con, actor, "health_event_resolved", "health_events", issue_id, "",
                 severity="warning")
    return True
