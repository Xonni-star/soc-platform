"""Hintergrundverarbeitung: Event-Pipeline, Korrelation, SOAR, Syslog und Pflege."""
from __future__ import annotations

import json
import logging
import socket
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone

from . import bridge, config, db, detection, normalization, notifications, soar

log = logging.getLogger("soc.worker")
_stop = threading.Event()
_thread: threading.Thread | None = None
_syslog_thread: threading.Thread | None = None
_started_at: float | None = None


def enqueue(payload: str, source: str, fmt: str = "auto", source_type: str = "",
            is_demo: bool = False) -> int:
    with db.session(write=True) as con:
        cur = con.execute(
            "INSERT INTO raw_events(ts,source_id,format,source_type,is_demo,payload,status,received_at) "
            "VALUES(?,?,?,?,?,?,?,?)",
            (normalization.utc_now(), source[:120], fmt, source_type[:40], int(bool(is_demo)),
             payload[:25000], "new", db.now()))
        return cur.lastrowid


def process_batch() -> int:
    processed = 0
    with db.session(write=True) as con:
        pending = db.rows(con, "SELECT * FROM raw_events WHERE status='new' ORDER BY id LIMIT 100")
        for raw in pending:
            try:
                source = raw["source_id"]
                source_type = raw["source_type"] or raw["format"]
                event = normalization.normalize(raw["payload"], source,
                                                None if raw["format"] == "auto" else raw["format"],
                                                source_type)
                demo_source = (source.upper() == "DEMO-FEED" or source_type == "demo"
                               or bool(raw["is_demo"]))
                event["is_demo"] = int(bool(event.get("is_demo")) or demo_source)
                cur = con.execute(
                    "INSERT INTO events(event_uid,ts,received_at,source,source_type,target,src_ip,dst_ip,"
                    "dst_port,event_type,severity,title,description,raw,status,mitre,asset_id,is_demo) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (event["event_uid"], event["ts"], db.now(), event["source"], event["source_type"],
                     event["target"], event["src_ip"], event["dst_ip"], event["dst_port"],
                     event["event_type"], event["severity"], event["title"], event["description"],
                     event["raw"], "new", event["mitre"], "", event["is_demo"]))
                event["id"] = cur.lastrowid
                con.execute("UPDATE raw_events SET status='processed' WHERE id=?", (raw["id"],))
                source_ids = {source}
                if source_type in ("api", "agent"):
                    source_ids.add("ingest-api")
                for source_id in source_ids:
                    con.execute("UPDATE data_sources SET event_count=event_count+1, status='connected', "
                                "last_success=?, last_error='' WHERE id=?", (db.now(), source_id))
                alerts, incident_id = detection.evaluate_event(con, event)
                alert_rows = db.rows(con, "SELECT id,severity FROM alerts WHERE id IN (" +
                                     ",".join("?" for _ in alerts) + ")", tuple(alerts)) if alerts else []
                soar.evaluate(con, event, alert_rows, incident_id)
                bridge.publish_sync({
                    "kind": "event", "id": event["id"], "ts": event["ts"],
                    "severity": event["severity"], "title": event["title"],
                    "source": event["source"], "src_ip": event["src_ip"],
                    "event_type": event["event_type"], "alerts": len(alerts),
                    "incident": incident_id, "is_demo": event["is_demo"],
                })
                processed += 1
            except Exception as exc:
                log.exception("Ereignis %s konnte nicht verarbeitet werden", raw["id"])
                con.execute("UPDATE raw_events SET status='error', error=? WHERE id=?",
                            (str(exc)[:500], raw["id"]))
                notifications.create(
                    con, "Systemproblem: Ereignisverarbeitung",
                    f"Rohereignis {raw['id']} konnte nicht normalisiert werden: {str(exc)[:240]}",
                    priority="high", ref_type="system", ref_id=raw["id"])
    return processed


def heartbeat():
    payload = json.dumps({
        "id": "HB-" + uuid.uuid4().hex[:12], "timestamp": normalization.utc_now(),
        "event_type": "heartbeat", "severity": "info", "source": "soc-internal",
        "message": "SOC event pipeline healthy",
    })
    enqueue(payload, "soc-internal", "json", "self")


def cleanup():
    cutoff = (datetime.now(timezone.utc) - timedelta(days=config.RETENTION_DAYS)).isoformat(timespec="seconds")
    with db.session(write=True) as con:
        con.execute("DELETE FROM incident_events WHERE event_id IN (SELECT id FROM events WHERE ts<?)",
                    (cutoff,))
        con.execute("DELETE FROM alerts WHERE event_id IN (SELECT id FROM events WHERE ts<?)", (cutoff,))
        con.execute("DELETE FROM events WHERE ts<?", (cutoff,))
        con.execute("DELETE FROM raw_events WHERE ts<?", (cutoff,))
        con.execute("DELETE FROM sessions WHERE expires_at<?", (db.now(),))
        from . import iam
        iam.prune_auth_logs(con, int(iam.get_policy(con, "audit_retention_days")))


def _syslog_loop():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(1.0)
    try:
        sock.bind((config.SYSLOG_HOST, config.SYSLOG_PORT))
    except OSError as exc:
        with db.session(write=True) as con:
            con.execute("UPDATE data_sources SET status='error', last_error=? WHERE id='syslog'",
                        (str(exc)[:300],))
            notifications.create(
                con, "Datenquelle nicht erreichbar: Syslog",
                f"Listener auf {config.SYSLOG_HOST}:{config.SYSLOG_PORT} konnte nicht starten: {exc}",
                priority="high", ref_type="source", ref_id="syslog")
        log.error("Syslog-Listener konnte nicht starten: %s", exc)
        return
    with db.session(write=True) as con:
        con.execute("UPDATE data_sources SET status='connected', enabled=1, last_success=?, last_error='' "
                    "WHERE id='syslog'", (db.now(),))
    log.info("Syslog-Listener auf %s:%s", config.SYSLOG_HOST, config.SYSLOG_PORT)
    while not _stop.is_set():
        try:
            data, _addr = sock.recvfrom(65535)
            if data:
                enqueue(data.decode("utf-8", "replace"), "syslog", "syslog", "syslog")
                with db.session(write=True) as con:
                    con.execute("UPDATE data_sources SET last_success=? WHERE id='syslog'", (db.now(),))
        except socket.timeout:
            continue
        except Exception as exc:
            log.warning("Syslog-Fehler: %s", exc)
    sock.close()


def _run():
    next_hb = time.time() + 30
    next_cleanup = time.time() + 3600
    while not _stop.is_set():
        try:
            process_batch()
        except Exception:
            log.exception("Worker-Zyklus fehlgeschlagen")
        if time.time() >= next_hb:
            heartbeat()
            next_hb = time.time() + 60
        if time.time() >= next_cleanup:
            cleanup()
            next_cleanup = time.time() + 3600
        _stop.wait(config.WORKER_INTERVAL)


def start():
    global _thread, _syslog_thread, _started_at
    if _thread and _thread.is_alive():
        return
    _stop.clear()
    _started_at = time.time()
    _thread = threading.Thread(target=_run, name="soc-worker", daemon=True)
    _thread.start()
    if config.SYSLOG_ENABLED and (not _syslog_thread or not _syslog_thread.is_alive()):
        _syslog_thread = threading.Thread(target=_syslog_loop, name="soc-syslog", daemon=True)
        _syslog_thread.start()


def stop():
    _stop.set()


def is_alive() -> bool:
    return bool(_thread and _thread.is_alive())


def uptime_seconds() -> int:
    return int(time.time() - _started_at) if _started_at else 0
