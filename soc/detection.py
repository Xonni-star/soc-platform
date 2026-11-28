"""Regelbasierte Erkennung, Korrelation und automatische Incident-Erstellung."""
from __future__ import annotations

import ipaddress
import json
import uuid
from datetime import datetime, timedelta, timezone

from . import db, notifications

INCIDENT_STATUSES = [
    "Neu", "Triage", "In Analyse", "In Bearbeitung", "Eskaliert",
    "Eingedämmt", "Gelöst", "Geschlossen",
]
SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
ALERT_STATUSES = ["new", "acknowledged", "in_progress", "resolved"]


def _parse_ts(value: str) -> datetime:
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return datetime.now(timezone.utc)


def _cutoff(minutes: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat(timespec="seconds")


def ioc_matches(con, event: dict) -> list[dict]:
    hits: list[dict] = []
    seen: set[int] = set()
    addresses = [value for value in (event.get("src_ip"), event.get("dst_ip")) if value]
    for row in db.rows(con, "SELECT * FROM iocs WHERE active=1 AND type IN ('ip','cidr')"):
        if row["id"] in seen:
            continue
        try:
            network = ipaddress.ip_network(str(row["value"]), strict=False)
            if any(ipaddress.ip_address(addr) in network for addr in addresses):
                hits.append(row)
                seen.add(row["id"])
        except ValueError:
            continue
    fields = json.dumps({k: event.get(k, "") for k in ("title", "description", "raw")},
                        ensure_ascii=False).lower()
    for row in db.rows(con, "SELECT * FROM iocs WHERE active=1 AND type IN ('domain','url','hash','email')"):
        if row["id"] not in seen and str(row["value"]).lower() in fields:
            hits.append(row)
            seen.add(row["id"])
    return hits


def _condition_matches(con, event: dict, conditions: dict) -> bool:
    if conditions.get("ioc_match") and not ioc_matches(con, event):
        return False
    types = conditions.get("event_type")
    if types and event.get("event_type") not in types:
        return False
    severities = conditions.get("severity")
    if severities and event.get("severity") not in severities:
        return False
    group_field = conditions.get("group_by", "src_ip")
    group_value = event.get(group_field, "")
    window = int(conditions.get("window_seconds", 300))
    cutoff = (datetime.now(timezone.utc) - timedelta(seconds=window)).isoformat(timespec="seconds")
    count = int(conditions.get("count", conditions.get("min_count", 0)) or 0)
    if count:
        sql = "SELECT COUNT(*) AS n FROM events WHERE ts>=?"
        args: list = [cutoff]
        if types:
            sql += " AND event_type IN (" + ",".join("?" for _ in types) + ")"
            args.extend(types)
        if group_value:
            sql += f" AND {group_field}=?"
            args.append(group_value)
        distinct_field = conditions.get("distinct_field")
        if distinct_field in ("dst_port", "dst_ip", "src_ip", "event_type"):
            sql = sql.replace("COUNT(*)", f"COUNT(DISTINCT {distinct_field})")
        result = db.one(con, sql, tuple(args))
        if not result or result["n"] < count:
            return False
    previous = int(conditions.get("previous_failed", 0) or 0)
    if previous:
        row = db.one(con, "SELECT COUNT(*) AS n FROM events WHERE event_type='auth_failed' "
                          "AND src_ip=? AND ts>=?", (event.get("src_ip", ""), cutoff))
        if not row or row["n"] < previous:
            return False
    return True


def create_alert(con, event: dict, rule: dict, hits: list | None = None) -> int:
    uid = "ALT-" + uuid.uuid4().hex[:12].upper()
    mitre = rule.get("mitre") or event.get("mitre", "")
    description = event.get("description", "")[:400]
    if hits:
        description = (description + " | IoC: " + ", ".join(str(h["value"]) for h in hits))[:400]
    cur = con.execute(
        "INSERT INTO alerts(alert_uid,ts,event_id,rule_id,title,severity,status,description,mitre,is_demo) "
        "VALUES(?,?,?,?,?,?,?,?,?,?)",
        (uid, db.now(), event.get("id"), rule["id"],
         f"{rule['name']}: {event.get('title', '')}"[:200], rule["severity"], "new",
         description, mitre, int(bool(event.get("is_demo")))))
    db.audit(con, "system", "alert_created", "alerts", uid, rule["name"], severity=rule["severity"])
    if rule["severity"] in ("critical", "high"):
        notifications.create(
            con, f"{rule['severity'].upper()} Alarm: {rule['name']}",
            f"{event.get('title', '')} – Quelle {event.get('src_ip') or event.get('source') or ' unbekannt'}",
            priority=rule["severity"], ref_type="alert", ref_id=uid)
    return cur.lastrowid


def open_incident_for(con, event: dict) -> int | None:
    ip = event.get("src_ip", "")
    if not ip:
        return None
    for candidate in db.rows(con,
        "SELECT id, ips FROM incidents WHERE status NOT IN ('Gelöst','Geschlossen') "
        "AND detected_at>=? ORDER BY detected_at DESC LIMIT 30", (_cutoff(60 * 24),)):
        if ip in (candidate["ips"] or "").split():
            return candidate["id"]
    return None


def create_incident(con, event: dict, alerts: list[dict] | None = None,
                    title: str | None = None, severity: str | None = None,
                    actor: str = "system") -> int:
    uid = "INC-" + uuid.uuid4().hex[:10].upper()
    detected = event.get("ts") or db.now()
    now_dt = datetime.now(timezone.utc)
    delta = max(0.0, (now_dt - _parse_ts(detected)).total_seconds() / 60)
    title = title or f"{event.get('severity', 'medium').upper()}: {event.get('title', 'Sicherheitsereignis')}"
    sev = severity or event.get("severity", "medium")
    systems = " / ".join(filter(None, [event.get("source", ""), event.get("target", ""),
                                       event.get("dst_ip", "")]))[:300]
    ips = " ".join(filter(None, [event.get("src_ip", ""), event.get("dst_ip", "")]))[:200]
    cur = con.execute(
        "INSERT INTO incidents(incident_uid,title,description,severity,category,status,detected_at,"
        "created_at,updated_at,systems,ips,is_demo,detection_minutes) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (uid, title[:200], event.get("description", "")[:1000], sev,
         event.get("event_type", "generic"), "Neu", detected, db.now(), db.now(),
         systems, ips, int(bool(event.get("is_demo"))), round(delta, 2)))
    incident_id = cur.lastrowid
    if event.get("id"):
        con.execute("INSERT OR IGNORE INTO incident_events(incident_id,event_id) VALUES(?,?)",
                    (incident_id, event["id"]))
    for alert in alerts or []:
        con.execute("UPDATE alerts SET status=? WHERE id=?", ("acknowledged", alert["id"]))
    db.audit(con, actor, "incident_created", "incidents", uid, title[:200], severity=sev)
    priority = sev if sev in notifications.PRIORITIES else "medium"
    notifications.create(con, f"Neuer Incident {uid}", title[:200], priority=priority,
                         ref_type="incident", ref_id=uid)
    return incident_id


def attach_event(con, incident_id: int, event: dict, actor: str = "system"):
    con.execute("INSERT OR IGNORE INTO incident_events(incident_id,event_id) VALUES(?,?)",
                (incident_id, event.get("id")))
    after = con.execute("SELECT changes()").fetchone()[0]
    con.execute("UPDATE incidents SET updated_at=? WHERE id=?", (db.now(), incident_id))
    if after:
        con.execute("INSERT INTO incident_comments(incident_id,ts,author,text) VALUES(?,?,?,?)",
                    (incident_id, db.now(), actor,
                     f"Korreliertes Ereignis {event.get('event_uid', '')} ({event.get('event_type', '')})"))


def evaluate_event(con, event: dict) -> tuple[list[int], int | None]:
    """Wertet alle aktiven Erkennungsregeln aus. Liefert (Alert-IDs, Incident-ID)."""
    alert_ids: list[int] = []
    incident_id = None
    for rule in db.rows(con, "SELECT * FROM detection_rules WHERE enabled=1"):
        try:
            conditions = json.loads(rule["conditions"])
        except ValueError:
            continue
        if not _condition_matches(con, event, conditions):
            continue
        hits = ioc_matches(con, event) if conditions.get("ioc_match") else []
        alert_row = {"id": create_alert(con, event, rule, hits),
                     "severity": rule["severity"]}
        alert_ids.append(alert_row["id"])
        if rule["action"] == "alert_incident":
            existing = open_incident_for(con, event)
            if existing:
                attach_event(con, existing, event)
                incident_id = existing
            else:
                incident_id = create_incident(con, event, [alert_row])
    return alert_ids, incident_id


def severity_rank(value: str) -> int:
    return SEVERITY_ORDER.get(str(value).lower(), 1)
