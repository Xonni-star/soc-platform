"""Kennzahlen und Auswertungen – ausschließlich aus der eigenen Datenbank."""
from __future__ import annotations

from datetime import datetime, timedelta

from . import db


def _iso(days: int) -> str:
    return (datetime.now(timezone_utc()) - timedelta(days=days)).isoformat(timespec="seconds")


def timezone_utc():
    from datetime import timezone
    return timezone.utc


def scalar(con, sql: str, args=()) -> int | float:
    row = con.execute(sql, args).fetchone()
    return row[0] if row and row[0] is not None else 0


def timeseries(con, table: str, column: str, days: int = 7) -> list[dict]:
    start = _iso(days)
    rows = db.rows(con, f"SELECT substr({column},1,10) AS day, COUNT(*) AS n FROM {table} "
                        f"WHERE {column}>=? GROUP BY day ORDER BY day", (start,))
    result, current = [], datetime.now(timezone_utc()).date() - timedelta(days=days - 1)
    for _ in range(days):
        key = current.isoformat()
        result.append({"day": key, "count": next((r["n"] for r in rows if r["day"] == key), 0)})
        current += timedelta(days=1)
    return result


def overview() -> dict:
    with db.session() as con:
        sev_events = db.rows(con, "SELECT severity, COUNT(*) AS n FROM events WHERE ts>=? GROUP BY severity",
                             (_iso(30),))
        sev_alerts = db.rows(con, "SELECT severity, COUNT(*) AS n FROM alerts GROUP BY severity")
        incident_status = db.rows(con, "SELECT status, COUNT(*) AS n FROM incidents GROUP BY status")
        open_incidents = scalar(con, "SELECT COUNT(*) FROM incidents WHERE status NOT IN ('Gelöst','Geschlossen')")
        critical_incidents = scalar(con, "SELECT COUNT(*) FROM incidents WHERE severity='critical' "
                                         "AND status NOT IN ('Gelöst','Geschlossen')")
        new_alerts = scalar(con, "SELECT COUNT(*) FROM alerts WHERE status='new'")
        active_threats = scalar(con, "SELECT COUNT(*) FROM events WHERE ts>=? AND severity IN ('high','critical')",
                                (_iso(1),))
        mttd = scalar(con, "SELECT AVG(detection_minutes) FROM incidents WHERE detection_minutes IS NOT NULL")
        mttr = scalar(con,
            "SELECT AVG((julianday(closed_at)-julianday(detected_at))*1440) FROM incidents "
            "WHERE closed_at IS NOT NULL AND detected_at IS NOT NULL")
        return {
            "counts": {
                "events_30d": scalar(con, "SELECT COUNT(*) FROM events WHERE ts>=?", (_iso(30),)),
                "events_total": scalar(con, "SELECT COUNT(*) FROM events"),
                "alerts": scalar(con, "SELECT COUNT(*) FROM alerts"),
                "new_alerts": new_alerts,
                "incidents": scalar(con, "SELECT COUNT(*) FROM incidents"),
                "open_incidents": open_incidents,
                "critical_incidents": critical_incidents,
                "active_threats": active_threats,
                "iocs": scalar(con, "SELECT COUNT(*) FROM iocs WHERE active=1"),
                "assets": scalar(con, "SELECT COUNT(*) FROM assets"),
                "endpoints": scalar(con, "SELECT COUNT(*) FROM assets WHERE type='endpoint'"),
                "vulnerabilities": scalar(con, "SELECT COUNT(*) FROM vulnerabilities WHERE closed_at IS NULL"),
                "sources_connected": scalar(con, "SELECT COUNT(*) FROM data_sources WHERE status='connected' AND enabled=1"),
                "sources_total": scalar(con, "SELECT COUNT(*) FROM data_sources"),
                "soar_pending": scalar(con, "SELECT COUNT(*) FROM soar_executions WHERE status='pending_approval'"),
                "demo_events": scalar(con, "SELECT COUNT(*) FROM events WHERE is_demo=1"),
                "demo_alerts": scalar(con, "SELECT COUNT(*) FROM alerts WHERE is_demo=1"),
                "demo_incidents": scalar(con, "SELECT COUNT(*) FROM incidents WHERE is_demo=1"),
            },
            "metrics": {
                "mttd_minutes": round(float(mttd), 1) if mttd else None,
                "mttr_minutes": round(float(mttr), 1) if mttr else None,
                "confirmed": scalar(con, "SELECT COUNT(*) FROM incidents"),
                "detection_rate": (round(100.0 * scalar(con, "SELECT COUNT(DISTINCT event_id) FROM alerts") /
                                         max(1, scalar(con, "SELECT COUNT(*) FROM events")), 1)),
            },
            "severity_events": {r["severity"]: r["n"] for r in sev_events},
            "severity_alerts": {r["severity"]: r["n"] for r in sev_alerts},
            "incident_status": {r["status"]: r["n"] for r in incident_status},
            "event_trend": timeseries(con, "events", "ts", 14),
            "incident_trend": timeseries(con, "incidents", "detected_at", 14),
            "alert_trend": timeseries(con, "alerts", "ts", 14),
            "top_sources": db.rows(con, "SELECT src_ip, COUNT(*) AS n, "
                                        "CASE MAX(CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 "
                                        "WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END) "
                                        "WHEN 4 THEN 'critical' WHEN 3 THEN 'high' WHEN 2 THEN 'medium' "
                                        "WHEN 1 THEN 'low' ELSE 'info' END AS worst "
                                        "FROM events WHERE src_ip!='' GROUP BY src_ip ORDER BY n DESC LIMIT 8"),
            "top_types": db.rows(con, "SELECT event_type, COUNT(*) AS n FROM events GROUP BY event_type "
                                      "ORDER BY n DESC LIMIT 8"),
            "network": {
                "connections": scalar(con, "SELECT COUNT(*) FROM network_connections"),
                "suspicious": scalar(con, "SELECT COUNT(*) FROM network_connections WHERE suspicious=1"),
                "devices": scalar(con, "SELECT COUNT(*) FROM assets WHERE type IN ('router','switch','firewall','server')"),
            },
            "endpoints": {
                "online": scalar(con, "SELECT COUNT(*) FROM assets WHERE type='endpoint' AND status='online'"),
                "offline": scalar(con, "SELECT COUNT(*) FROM assets WHERE type='endpoint' AND status='offline'"),
                "unknown": scalar(con, "SELECT COUNT(*) FROM assets WHERE type='endpoint' AND status NOT IN ('online','offline')"),
            },
            "team_activity": db.rows(con, "SELECT actor, action, entity, ts FROM audit_log "
                                          "WHERE actor!='system' ORDER BY id DESC LIMIT 8"),
            "recent_alerts": db.rows(con, "SELECT alert_uid,title,severity,status,ts FROM alerts "
                                          "ORDER BY id DESC LIMIT 8"),
            "sources": db.rows(con, "SELECT id,name,type,status,event_count,last_success,last_error "
                                    "FROM data_sources ORDER BY name"),
        }


def analytics_detail() -> dict:
    with db.session() as con:
        workload = db.rows(con, "SELECT assigned_to AS analyst, COUNT(*) AS n FROM incidents "
                                "WHERE assigned_to!='' GROUP BY assigned_to ORDER BY n DESC")
        response = db.rows(con, "SELECT incident_uid, severity, "
                                "ROUND((julianday(closed_at)-julianday(detected_at))*1440,1) AS minutes "
                                "FROM incidents WHERE closed_at IS NOT NULL ORDER BY id DESC LIMIT 20")
        return {
            "workload": workload,
            "response": response,
            "severity_alerts": db.rows(con, "SELECT severity, COUNT(*) AS n FROM alerts GROUP BY severity"),
            "top_attacks": db.rows(con, "SELECT event_type, COUNT(*) AS n FROM events WHERE severity IN ('high','critical') "
                                        "GROUP BY event_type ORDER BY n DESC LIMIT 10"),
            "detection_rules": db.rows(con, "SELECT r.name, COUNT(a.id) AS hits FROM detection_rules r "
                                            "LEFT JOIN alerts a ON a.rule_id=r.id GROUP BY r.id ORDER BY hits DESC"),
            "vuln_trend": timeseries(con, "vulnerabilities", "discovered_at", 14),
            "alert_trend": timeseries(con, "alerts", "ts", 14),
        }
