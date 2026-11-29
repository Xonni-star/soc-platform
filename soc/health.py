"""Nachvollziehbarer Systemzustand des SOC – ohne erfundene Verfügbarkeit.

Der Status ist regelbasiert aus echten Prüfungen abgeleitet, nicht aus einem
Durchschnittswert. Jede Abweichung erscheint als begründeter Befund.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from . import analytics, bridge, db, siem_metrics, worker


def _cutoff(hours: int = 24) -> str:
    return (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat(timespec="seconds")


def snapshot() -> dict:
    worker_alive = worker.is_alive()
    ws_clients = bridge.subscriber_count()
    ws_bound = bridge.bound()
    try:
        with db.session() as con:
            database_ok = db.one(con, "SELECT 1 AS ok") is not None
            total_events = analytics.scalar(con, "SELECT COUNT(*) FROM events")
            events_24h = analytics.scalar(con, "SELECT COUNT(*) FROM events WHERE ts>=?", (_cutoff(24),))
            latest_event = db.one(con, "SELECT ts FROM events ORDER BY id DESC LIMIT 1")
            latest_audit = db.one(con, "SELECT ts FROM audit_log ORDER BY id DESC LIMIT 1")
            sources = db.rows(con, "SELECT id,name,type,status,enabled,event_count,last_success,last_error "
                                   "FROM data_sources ORDER BY name")
            critical_incidents = analytics.scalar(
                con, "SELECT COUNT(*) FROM incidents WHERE severity='critical' "
                     "AND status NOT IN ('Gelöst','Geschlossen')")
            new_alerts = analytics.scalar(con, "SELECT COUNT(*) FROM alerts WHERE status='new'")
            pending = analytics.scalar(con, "SELECT COUNT(*) FROM soar_executions "
                                            "WHERE status='pending_approval'")
            raw_errors = analytics.scalar(con, "SELECT COUNT(*) FROM raw_events WHERE status='error'")
    except Exception:
        database_ok = False
        total_events = events_24h = critical_incidents = new_alerts = pending = raw_errors = 0
        latest_event = latest_audit = None
        sources = []

    errors = [s for s in sources if s["status"] == "error"]
    inactive = [s for s in sources if s["enabled"] and s["status"] not in ("connected", "error")]
    not_configured = [s for s in sources if not s["enabled"] and s["status"] != "connected"]

    try:
        queue = worker.status()["queue"]
        missing_sources = siem_metrics.metrics()["missing_sources"]
    except Exception:
        queue = {"pending": 0, "retry": 0, "dead_letter": 0, "invalid": 0,
                 "processed": 0, "max_depth": 0}
        missing_sources = []

    findings: list[dict] = []
    if not database_ok:
        findings.append({"level": "critical", "key": "database",
                         "title": "Datenbank nicht erreichbar", "detail": "SQLite-Prüfung fehlgeschlagen"})
    if not worker_alive:
        findings.append({"level": "critical", "key": "worker",
                         "title": "Event-Pipeline nicht aktiv", "detail": "Worker-Thread nicht am Leben"})
    if errors:
        findings.append({"level": "critical", "key": "sources_error",
                         "title": f"{len(errors)} Datenquelle(n) im Fehlerstatus",
                         "detail": ", ".join(s["name"] for s in errors)})
    if critical_incidents:
        findings.append({"level": "critical", "key": "critical_incidents",
                         "title": f"{critical_incidents} kritische Incident(s) offen",
                         "detail": "Incident Management prüfen"})
    if inactive:
        findings.append({"level": "warning", "key": "sources_stale",
                         "title": f"{len(inactive)} Quelle(n) ohne aktuellen Datenempfang",
                         "detail": ", ".join(s["name"] for s in inactive)})
    if new_alerts:
        findings.append({"level": "warning", "key": "new_alerts",
                         "title": f"{new_alerts} neue Alarm(e)", "detail": "Alarmzentrale prüfen"})
    if pending:
        findings.append({"level": "warning", "key": "soar_pending",
                         "title": f"{pending} SOAR-Aktion(en) warten auf Freigabe",
                         "detail": "Freigaben niemals automatisch erteilen"})
    if raw_errors:
        findings.append({"level": "warning", "key": "raw_errors",
                         "title": f"{raw_errors} Ereignis(se) mit Verarbeitungsfehler",
                         "detail": "Rohdaten in der Datenbank prüfen"})
    if queue.get("dead_letter"):
        findings.append({"level": "warning", "key": "dead_letter",
                         "title": f"{queue['dead_letter']} Ereignis(se) in der Dead Letter Queue",
                         "detail": "Rohereignisse und Fehlerursache prüfen"})
    if queue.get("invalid"):
        findings.append({"level": "warning", "key": "invalid_messages",
                         "title": f"{queue['invalid']} verworfene Nachricht(en)",
                         "detail": "Fehlerhafte Eingänge sind isoliert gespeichert"})
    if queue.get("pending", 0) >= queue.get("max_depth", 0) and queue.get("max_depth", 0):
        findings.append({"level": "critical", "key": "queue_backpressure",
                         "title": "Queue-Rückstau erkannt",
                         "detail": f"{queue['pending']} Einträge bei Maximaltiefe {queue['max_depth']}"})
    if missing_sources:
        findings.append({"level": "warning", "key": "missing_sources",
                         "title": f"{len(missing_sources)} Quelle(n) ohne aktuellen Empfang",
                         "detail": ", ".join(s["id"] for s in missing_sources[:8])})
    if not ws_bound:
        findings.append({"level": "warning", "key": "websocket",
                         "title": "Live-Brücke nicht gebunden", "detail": "WebSocket läuft nicht"})

    if any(f["level"] == "critical" for f in findings):
        status = "critical"
    elif findings:
        status = "warning"
    else:
        status = "normal"

    # Verfügbarkeit bewertet ausschließlich den Betrieb – nicht die Anzahl
    # offener Incidents oder Alarme. Das ist kein erfundener Prozentwert.
    if not database_ok or not worker_alive or errors or queue.get("dead_letter"):
        availability = "critical"
    elif (not ws_bound or inactive or raw_errors or missing_sources or queue.get("retry")
          or queue.get("invalid")):
        availability = "warning"
    else:
        availability = "normal"

    checks = [
        {"key": "database", "label": "Datenbank", "status": "ok" if database_ok else "error",
         "detail": "SQLite erreichbar" if database_ok else "Verbindung fehlgeschlagen"},
        {"key": "pipeline", "label": "Event-Pipeline", "status": "ok" if worker_alive else "error",
         "detail": "Worker-Thread aktiv" if worker_alive else "Worker-Thread nicht aktiv"},
        {"key": "websocket", "label": "Live-Brücke", "status": "ok" if ws_bound else "degraded",
         "detail": f"{ws_clients} aktive Clients"},
        {"key": "sources", "label": "Datenquellen", "status": "error" if errors else
         "degraded" if inactive or not_configured or missing_sources else "ok",
         "detail": f"{sum(1 for s in sources if s['status'] == 'connected')}/{len(sources)} verbunden"},
        {"key": "queue", "label": "Event-Queue", "status": "error" if queue.get("dead_letter") or
         queue.get("pending", 0) >= queue.get("max_depth", 0) and queue.get("max_depth", 0) else
         "degraded" if queue.get("retry") or queue.get("invalid") else "ok",
         "detail": (f"{queue.get('pending', 0)} ausstehend, {queue.get('dead_letter', 0)} DLQ, "
                    f"{queue.get('processed', 0)} verarbeitet")},
    ]

    return {
        "status": status,
        "availability": availability,
        "generated_at": db.now(),
        "uptime_seconds": worker.uptime_seconds(),
        "checks": checks,
        "findings": findings,
        "counts": {
            "sources_total": len(sources),
            "sources_connected": sum(1 for s in sources if s["status"] == "connected"),
            "sources_error": len(errors),
            "sources_inactive": len(inactive),
            "sources_not_configured": len(not_configured),
            "events_total": total_events,
            "events_24h": events_24h,
            "new_alerts": new_alerts,
            "critical_incidents": critical_incidents,
            "soar_pending": pending,
            "raw_errors": raw_errors,
            "queue_pending": queue.get("pending", 0),
            "queue_retry": queue.get("retry", 0),
            "queue_dead_letter": queue.get("dead_letter", 0),
            "queue_invalid": queue.get("invalid", 0),
            "queue_processed": queue.get("processed", 0),
            "queue_utilization_percent": min(100.0, round(
                100.0 * queue.get("pending", 0) / max(1, queue.get("max_depth", 1)), 1)),
            "missing_sources": len(missing_sources),
        },
        "missing_sources": missing_sources,
        "last_event_at": latest_event["ts"] if latest_event else None,
        "last_audit_at": latest_audit["ts"] if latest_audit else None,
        "worker_alive": worker_alive,
        "websocket_clients": ws_clients,
        "database": "connected" if database_ok else "error",
    }
