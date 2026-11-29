"""SIEM-Kennzahlen für Dashboard und Monitoring – ausschließlich aus echten Daten.

Es werden keine Durchschnittswerte erfunden: fehlende Datenquellen und leere
Zeiträume werden explizit gekennzeichnet.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from . import db, worker


def _cutoff(seconds: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(seconds=seconds)).isoformat(timespec="seconds")


def metrics() -> dict:
    with db.session() as con:
        count_last_minute = db.one(con, "SELECT COUNT(*) AS n FROM events WHERE received_at>=?",
                                   (_cutoff(60),))["n"]
        events_today = db.one(con, "SELECT COUNT(*) AS n FROM events WHERE ts>=date('now')")["n"]
        events_24h = db.one(con, "SELECT COUNT(*) AS n FROM events WHERE ts>=?", (_cutoff(86400),))["n"]
        severity_events = {row["severity"]: row["n"] for row in db.rows(
            con, "SELECT severity, COUNT(*) AS n FROM events WHERE ts>=? GROUP BY severity", (_cutoff(86400),))}
        severity_alerts = {row["severity"]: row["n"] for row in db.rows(
            con, "SELECT severity, COUNT(*) AS n FROM alerts WHERE status='new' GROUP BY severity")}
        top_types = db.rows(con, "SELECT event_type, COUNT(*) AS n FROM events WHERE ts>=? "
                                 "GROUP BY event_type ORDER BY n DESC LIMIT 8", (_cutoff(86400),))
        top_sources = db.rows(con, "SELECT src_ip, COUNT(*) AS n FROM events WHERE ts>=? AND src_ip!='' "
                                   "GROUP BY src_ip ORDER BY n DESC LIMIT 8", (_cutoff(86400),))
        top_feeds = db.rows(con, "SELECT source, COUNT(*) AS n FROM events WHERE ts>=? "
                                 "GROUP BY source ORDER BY n DESC LIMIT 8", (_cutoff(86400),))
        rules_with_hits = db.rows(con,
            "SELECT r.id, r.name, r.severity, COUNT(a.id) AS hits FROM detection_rules r "
            "JOIN alerts a ON a.rule_id=r.id GROUP BY r.id ORDER BY hits DESC LIMIT 10")
        latency = db.one(con,
            "SELECT AVG((julianday(processed_at)-julianday(received_at))*86400000) AS avg_ms "
            "FROM raw_events WHERE processed_at IS NOT NULL AND received_at IS NOT NULL "
            "ORDER BY id DESC LIMIT 1000")
        failed = {row["status"]: row["n"] for row in db.rows(
            con, "SELECT status, COUNT(*) AS n FROM raw_events WHERE status IN ('error','dead','invalid') "
                 "GROUP BY status")}
        enriched = db.one(con, "SELECT COUNT(*) AS n FROM events WHERE enrichment_status='enriched'")["n"]
        correlations = {row["scenario"]: row["n"] for row in db.rows(
            con, "SELECT scenario, COUNT(*) AS n FROM correlation_results GROUP BY scenario")}
        sources = db.rows(con, "SELECT id,name,type,status,enabled,last_success,event_count,last_error "
                               "FROM data_sources ORDER BY name")
        latest_received = db.one(con, "SELECT MAX(received_at) AS ts FROM events")

    missing = []
    for source in sources:
        if not source["enabled"] and source["status"] == "connected":
            continue
        if source["status"] == "error":
            reason = source["last_error"] or "Fehlerstatus der Quelle"
        elif source["status"] == "connected" and source["last_success"] and \
                source["last_success"] >= _cutoff(86400):
            continue
        elif source["id"] == "soc-internal":
            continue
        else:
            reason = ("kein Empfang in den letzten 24 Stunden" if source["enabled"]
                      else "Quelle deaktiviert oder nicht konfiguriert")
        missing.append({"id": source["id"], "name": source["name"], "status": source["status"],
                        "reason": reason[:200]})
    queue = worker.status()["queue"]
    utilization = min(100.0, round(100.0 * queue["pending"] / max(1, queue["max_depth"]), 1))
    return {
        "events_per_second": round(count_last_minute / 60.0, 3),
        "events_per_second_basis": f"{count_last_minute} Events in der letzten Minute / 60",
        "events_today": events_today,
        "events_24h": events_24h,
        "events_by_severity": severity_events,
        "alerts_by_severity": severity_alerts,
        "top_event_types": top_types,
        "top_source_ips": top_sources,
        "top_feeds": top_feeds,
        "rules_with_hits": rules_with_hits,
        "processing_latency_ms": round(float(latency["avg_ms"]), 2) if latency and latency["avg_ms"] else None,
        "queue": queue,
        "queue_utilization_percent": utilization,
        "failed_events": failed,
        "enriched_events": enriched,
        "correlation_results": correlations,
        "missing_sources": missing,
        "data_available": bool(events_24h or queue["processed"]),
        "last_event_received_at": latest_received["ts"] if latest_received else None,
    }
