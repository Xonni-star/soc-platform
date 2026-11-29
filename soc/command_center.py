"""Phase 14: operative Mission-Control-Logik des SOC Command Center.

Alle Kennzahlen werden aus den vorhandenen P1–P13-Tabellen berechnet. Neue
Tabellen enthalten nur Daten, die es vorher nicht gab (Kommandostatus,
Analystenstatus, Aufgabenabhängigkeiten, Incident-Kommandorollen,
rollenabhängige Benachrichtigungsrouten, Schichten und Übergaben). Es gibt
keine Demo-Werte, keine zweiten Datenmodelle und keine Verbindung zu Systemen
außerhalb dieser Plattform.
"""
from __future__ import annotations

import json
import time
from collections import deque
from datetime import datetime, timedelta, timezone

from . import bridge, config, db, detection, incident_notifications, integrations, sla

ANALYST_ROLES = frozenset({"analyst_l1", "analyst_l2", "analyst_l3", "soc_manager",
                           "soc_admin", "admin"})
ANALYST_STATUSES = ("unknown", "available", "busy", "on_incident", "offline")
AVAILABILITY_STATUSES = ("available", "unavailable", "on_call", "offline")
TASK_STATUSES = ("open", "in_progress", "blocked", "done")
PRIORITIES = ("P1", "P2", "P3", "P4")
INCIDENT_COMMAND_ROLES = (
    "incident_commander", "operations_lead", "planning_lead",
    "logistics_lead", "communications_lead", "scribe",
)
SHIFT_ROLES = ("lead", "member", "backup")
CHANNELS = ("in_app", "email")
COMMAND_STATUSES = ("operational", "degraded", "critical", "maintenance", "unknown")
SETTINGS_DEFAULTS = {
    "status.warning_new_alerts": 5,
    "status.critical_open_incidents": 1,
    "wall.default_limit": config.COMMAND_WALL_DEFAULT_LIMIT,
    "shift.handover_required": 1,
}

_cache: dict[str, tuple[float, object]] = {}


def invalidate_cache() -> None:
    """Nur für Tests und nach Konfigurationsänderungen."""
    _cache.clear()


def _cached(key: str, factory):
    ttl = max(0, config.COMMAND_SNAPSHOT_CACHE_SECONDS)
    hit = _cache.get(key)
    if hit and (time.monotonic() - hit[0]) < ttl:
        return hit[1]
    value = factory()
    _cache[key] = (time.monotonic(), value)
    return value


def _json(value, default):
    if isinstance(value, type(default)):
        return value
    try:
        parsed = json.loads(str(value or ""))
        return parsed if isinstance(parsed, type(default)) else default
    except (TypeError, ValueError):
        return default


def _iso(value, field: str, allow_empty: bool = False):
    text = str(value or "").strip()
    if not text:
        if allow_empty:
            return ""
        raise ValueError(f"{field} darf nicht leer sein")
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"{field} ist kein gültiger Zeitstempel") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat(timespec="seconds")


def _parse(value):
    try:
        parsed = datetime.fromisoformat(str(value or "").replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def _cutoff(hours: int = 24) -> str:
    return (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat(timespec="seconds")


def _choice(value, allowed, field: str) -> str:
    text = str(value or "").strip()
    if text not in allowed:
        raise ValueError(f"{field} muss einem der Werte {', '.join(allowed)} entsprechen")
    return text


def _text(value, field: str, limit: int = 500, required: bool = True) -> str:
    text = str(value or "").strip()
    if required and not text:
        raise ValueError(f"{field} darf nicht leer sein")
    return text[:limit]


def _int(value, field: str, low: int, high: int) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field} muss eine ganze Zahl sein") from exc
    if number < low or number > high:
        raise ValueError(f"{field} muss zwischen {low} und {high} liegen")
    return number


def _scalar(con, sql: str, args=()) -> int:
    row = db.one(con, sql, args)
    return int((row or {}).get("n") or 0)


def audit_change(con, actor, ip, action, entity, entity_id, old, new,
                 reason="", severity="info", actor_id=None) -> None:
    """Ein Audit-Eintrag mit Zeitpunkt, Objekt, alt/neu und Begründung."""
    detail = json.dumps({
        "ts": db.now(),
        "old": old or {},
        "new": new or {},
        "reason": str(reason or "")[:500],
    }, ensure_ascii=False, sort_keys=True)
    db.audit(con, actor, action, entity, entity_id, detail,
             actor_id=actor_id, ip=ip, severity=severity)


def publish(action: str, entity_id, actor: str) -> None:
    """Kurzes, sensitives-freies Signal für die bestehende WebSocket-Brücke."""
    bridge.publish_sync({"kind": "command", "action": str(action)[:60],
                         "entity": str(entity_id)[:120],
                         "actor": str(actor)[:120], "ts": db.now()})


def _existing_user(con, user_id):
    row = db.one(con, "SELECT u.id,u.username,u.full_name,u.role,u.status,"
                      "GROUP_CONCAT(ur.role_key) AS roles FROM users u "
                      "LEFT JOIN user_roles ur ON ur.user_id=u.id WHERE u.id=? GROUP BY u.id",
                 (user_id,))
    if not row or row.get("status") != "active":
        raise ValueError("Benutzer nicht vorhanden oder nicht aktiv")
    return row


def _analyst_user(con, user_id):
    """Nur aktive SOC-Benutzer dürfen Analystenstatus/Verfügbarkeit erhalten.

    Verhindert, dass ein Managementkonto beliebige fremde Benutzer über die
    Command-API mit Operativdaten verknüpft (IDOR-/Mass-Assignment-Schutz).
    """
    row = _existing_user(con, user_id)
    roles = set(filter(None, str((row.get("roles") or "")).split(","))) | {row.get("role")}
    if not roles & ANALYST_ROLES:
        raise ValueError("Benutzer ist kein aktiver SOC-Analyst")
    return row


def _user_by_name(con, username: str):
    row = db.one(con, "SELECT id,username,full_name,role,status FROM users "
                      "WHERE username=? COLLATE NOCASE", (str(username or "").strip(),))
    if not row or row.get("status") != "active":
        raise ValueError("Benutzer nicht vorhanden oder nicht aktiv")
    return row


def _incident(con, incident_id: int):
    row = db.one(con, "SELECT * FROM incidents WHERE id=?", (incident_id,))
    if not row:
        raise ValueError("Incident nicht vorhanden")
    return row


def _task(con, task_id: int):
    row = db.one(con, "SELECT * FROM incident_tasks WHERE id=?", (task_id,))
    if not row:
        raise ValueError("Aufgabe nicht vorhanden")
    return row


def _role_users(con, role: str) -> list[str]:
    rows = db.rows(
        con, "SELECT DISTINCT u.username FROM users u LEFT JOIN user_roles ur ON ur.user_id=u.id "
             "WHERE u.status='active' AND (u.role=? OR ur.role_key=?) ORDER BY u.username",
        (role, role))
    return [r["username"] for r in rows]


# ---------------------------------------------------------------------------
# Command Dashboard und Lagebild
# ---------------------------------------------------------------------------

def settings(con) -> dict:
    result = dict(SETTINGS_DEFAULTS)
    for row in db.rows(con, "SELECT key,value FROM command_settings"):
        if row["key"] in result:
            try:
                result[row["key"]] = int(row["value"])
            except (TypeError, ValueError):
                continue
    return result


def update_settings(con, updates: dict, actor: str, ip: str, actor_id=None) -> dict:
    if not isinstance(updates, dict) or not updates:
        raise ValueError("Keine Einstellungen übermittelt")
    unknown = sorted(set(updates) - set(SETTINGS_DEFAULTS))
    if unknown:
        raise ValueError("Unbekannte Einstellung: " + ", ".join(unknown[:5]))
    before = settings(con)
    after = dict(before)
    changed = {}
    for key, value in updates.items():
        number = _int(value, key, 0, 100000)
        after[key] = number
        changed[key] = {"old": before.get(key), "new": number}
        con.execute(
            "INSERT INTO command_settings(key,value,updated_at,updated_by) VALUES(?,?,?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at,"
            "updated_by=excluded.updated_by",
            (key, str(number), db.now(), str(actor)[:120]))
    audit_change(con, actor, ip, "command_settings_updated", "command_settings", "settings",
                 {k: v["old"] for k, v in changed.items()},
                 {k: v["new"] for k, v in changed.items()},
                 reason="Command-Center-Einstellungen", actor_id=actor_id)
    publish("settings_updated", "settings", actor)
    return after


def overview(con) -> dict:
    cutoff = _cutoff(24)
    now = db.now()
    events_total = _scalar(con, "SELECT COUNT(*) AS n FROM events")
    alerts_total = _scalar(con, "SELECT COUNT(*) AS n FROM alerts")
    incidents_total = _scalar(con, "SELECT COUNT(*) AS n FROM incidents")
    data_available = bool(events_total or alerts_total or incidents_total)
    sources = sorted(_cached("integrations", integrations.connected_types))
    limitations = []
    if not data_available:
        limitations.append(
            "Keine Ereignisse, Alarme oder Incidents vorhanden. Die Kennzahlen sind echte Nullwerte, "
            "keine Beispieldaten.")
    if not sources:
        limitations.append("Keine verifizierten externen Integrationen verbunden.")

    kpis = {
        "events_total": events_total,
        "events_24h": _scalar(con, "SELECT COUNT(*) AS n FROM events WHERE ts>=?", (cutoff,)),
        "alerts_total": alerts_total,
        "alerts_new": _scalar(con, "SELECT COUNT(*) AS n FROM alerts WHERE status='new'"),
        "alerts_open": _scalar(con, "SELECT COUNT(*) AS n FROM alerts WHERE status!='resolved'"),
        "incidents_total": incidents_total,
        "incidents_open": _scalar(
            con, "SELECT COUNT(*) AS n FROM incidents WHERE status NOT IN ('Geschlossen','Gelöst')"),
        "incidents_critical": _scalar(
            con, "SELECT COUNT(*) AS n FROM incidents WHERE severity='critical' "
                 "AND status NOT IN ('Geschlossen','Gelöst')"),
        "incidents_p1": _scalar(
            con, "SELECT COUNT(*) AS n FROM incidents WHERE priority_code='P1' "
                 "AND status NOT IN ('Geschlossen','Gelöst')"),
        "tasks_open": _scalar(con, "SELECT COUNT(*) AS n FROM incident_tasks WHERE status!='done'"),
        "tasks_overdue": _scalar(
            con, "SELECT COUNT(*) AS n FROM incident_tasks WHERE status!='done' "
                 "AND due_at IS NOT NULL AND due_at<?", (now,)),
        "sla_breaches": _scalar(
            con, "SELECT COUNT(*) AS n FROM sla_tracking WHERE state LIKE '%_breached'"),
        "pending_approvals": _scalar(
            con, "SELECT COUNT(*) AS n FROM soar_executions WHERE status='pending_approval'"),
    }
    latest = {
        "event": (db.one(con, "SELECT ts FROM events ORDER BY ts DESC LIMIT 1") or {}).get("ts"),
        "incident": (db.one(con, "SELECT updated_at AS ts FROM incidents ORDER BY updated_at DESC LIMIT 1") or {}).get("ts"),
        "audit": (db.one(con, "SELECT ts FROM audit_log ORDER BY ts DESC LIMIT 1") or {}).get("ts"),
    }
    return {
        "generated_at": now,
        "data_available": data_available,
        "kpis": kpis,
        "latest": latest,
        "sources_connected": sources,
        "limitations": limitations,
    }


def status(con) -> dict:
    from . import health as health_module

    view = overview(con)
    kpis = view["kpis"]
    cfg = settings(con)
    level = "operational"
    reasons = []
    if kpis["incidents_critical"] >= int(cfg["status.critical_open_incidents"]):
        level = "critical"
        reasons.append("Offene kritische Incidents erreichen den konfigurierten Grenzwert.")
    if kpis["sla_breaches"] > 0:
        level = "critical"
        reasons.append("Mindestens eine SLA-Verletzung ist aktiv.")
    if kpis["alerts_new"] >= int(cfg["status.warning_new_alerts"]):
        if level != "critical":
            level = "degraded"
        reasons.append("Neue Alarme erreichen den konfigurierten Warnschwellenwert.")
    if kpis["tasks_overdue"] > 0:
        if level != "critical":
            level = "degraded"
        reasons.append("Überfällige operative Aufgaben vorhanden.")
    if not view["data_available"] and not view["sources_connected"]:
        level = "unknown"
        reasons.append("Keine verlässliche Datenbasis und keine verifizierte Quelle.")
    if not reasons:
        reasons.append("Regelprüfung ohne auffällige Bedingungen aus echten Daten.")
    snapshot = _cached("health", health_module.snapshot)
    manual = db.one(con, "SELECT status,reason,actor,ts FROM command_status ORDER BY id DESC LIMIT 1")
    return {
        "status": level,
        "manual_status": manual,
        "reasons": reasons,
        "inputs": {k: kpis[k] for k in ("incidents_critical", "sla_breaches", "alerts_new",
                                       "tasks_overdue", "incidents_open")},
        "health": {"status": snapshot.get("status"), "findings": len(snapshot.get("findings") or [])},
        "evaluated_at": db.now(),
        "data_available": view["data_available"],
    }


def set_status(con, value: str, reason: str, actor: str, ip: str, actor_id=None) -> dict:
    value = _choice(value, COMMAND_STATUSES, "Status")
    reason = _text(reason, "Begründung", 500)
    if len(reason) < 3:
        raise ValueError("Begründung muss mindestens 3 Zeichen enthalten")
    ts = db.now()
    previous = db.one(con, "SELECT status FROM command_status ORDER BY id DESC LIMIT 1")
    con.execute(
        "INSERT INTO command_status(status,reason,actor,actor_id,ts) VALUES(?,?,?,?,?)",
        (value, reason, str(actor)[:120], actor_id, ts))
    audit_change(con, actor, ip, "command_status_changed", "command_status", ts,
                 {"status": (previous or {}).get("status")}, {"status": value},
                 reason=reason, severity="warning", actor_id=actor_id)
    publish("status_changed", value, actor)
    return {"status": value, "reason": reason, "actor": actor, "ts": ts}


# ---------------------------------------------------------------------------
# Live Operations Wall
# ---------------------------------------------------------------------------

_WALL_PARTS = (
    "SELECT 'event' AS kind, id, ts, severity, title, status, 'event' AS ref_type, "
    "event_uid AS ref_id FROM events",
    "SELECT 'alert' AS kind, id, ts, severity, title, status, 'alert' AS ref_type, "
    "alert_uid AS ref_id FROM alerts",
    "SELECT 'incident' AS kind, id, updated_at AS ts, severity, title, status, "
    "'incident' AS ref_type, incident_uid AS ref_id FROM incidents",
    "SELECT 'task' AS kind, id, updated_at AS ts, priority AS severity, title, status, "
    "'task' AS ref_type, CAST(id AS TEXT) AS ref_id FROM incident_tasks",
    "SELECT 'notification' AS kind, id, ts, priority AS severity, title, '' AS status, "
    "'notification' AS ref_type, CAST(id AS TEXT) AS ref_id FROM notifications",
    "SELECT 'audit' AS kind, id, ts, severity, action AS title, entity AS status, "
    "'audit' AS ref_type, entity_id AS ref_id FROM audit_log",
    "SELECT 'handover' AS kind, id, created_at AS ts, 'info' AS severity, "
    "'Schichtübergabe' AS title, status, 'shift_handover' AS ref_type, "
    "CAST(id AS TEXT) AS ref_id FROM shift_handovers",
)


def operations_wall(con, kind="", severity="", q="", since="", until="",
                    limit=None, offset=0) -> dict:
    since_value = _iso(since, "since") if since else _cutoff(24)
    until_value = _iso(until, "until") if until else db.now()
    if since_value > until_value:
        raise ValueError("since darf nicht nach until liegen")
    max_window = datetime.now(timezone.utc) - timedelta(days=config.COMMAND_ANALYTICS_MAX_DAYS)
    if _parse(since_value) < max_window:
        since_value = max_window.isoformat(timespec="seconds")
    limit = _int(limit if limit is not None else settings(con)["wall.default_limit"],
                 "limit", 1, config.COMMAND_WALL_MAX_ITEMS)
    offset = _int(offset, "offset", 0, 1000000)
    clauses = ["ts>=?", "ts<=?"]
    args = [since_value, until_value]
    if kind:
        clauses.append("kind=?")
        args.append(_choice(kind, ("event", "alert", "incident", "task", "notification",
                                   "audit", "handover"), "kind"))
    if severity:
        clauses.append("severity=?")
        args.append(_choice(severity, ("critical", "high", "medium", "low", "info", "P1", "P2",
                                       "P3", "P4"), "severity"))
    if q:
        clauses.append("(LOWER(title) LIKE ? OR LOWER(ref_id) LIKE ?)")
        args.extend([f"%{str(q)[:120].lower()}%"] * 2)
    base = "(" + " UNION ALL ".join(_WALL_PARTS) + ")"
    where = " AND ".join(clauses)
    total = _scalar(con, f"SELECT COUNT(*) AS n FROM {base} WHERE {where}", args)
    items = db.rows(con, f"SELECT * FROM {base} WHERE {where} "
                          "ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?", args + [limit, offset])
    newest = db.one(con, f"SELECT MAX(ts) AS ts FROM {base} WHERE {where}", args)
    latest_ts = (newest or {}).get("ts")
    last_seen = _parse(latest_ts)
    stale = last_seen is None or (datetime.now(timezone.utc) - last_seen) > timedelta(minutes=5)
    return {
        "items": items,
        "total": total,
        "limit": limit,
        "offset": offset,
        "filters": {"kind": kind, "severity": severity, "q": q,
                    "since": since_value, "until": until_value},
        "last_updated_at": latest_ts,
        "generated_at": db.now(),
        "stale": stale,
        "data_available": total > 0,
    }


# ---------------------------------------------------------------------------
# Analysten und Teams
# ---------------------------------------------------------------------------

def analysts(con) -> list[dict]:
    rows = db.rows(
        con, "SELECT u.id, u.username, u.full_name, u.role, GROUP_CONCAT(ur.role_key) AS roles "
             "FROM users u LEFT JOIN user_roles ur ON ur.user_id=u.id "
             "WHERE u.status='active' AND u.active=1 "
             "GROUP BY u.id ORDER BY u.username")
    now = db.now()
    result = []
    for row in rows:
        role_keys = set(filter(None, str(row.get("roles") or "").split(","))) | {row["role"]}
        if not role_keys & ANALYST_ROLES:
            continue
        status_row = db.one(con, "SELECT status,note,updated_at,updated_by FROM analyst_status "
                                 "WHERE user_id=?", (row["id"],))
        availability = db.one(
            con, "SELECT id,starts_at,ends_at,status,reason FROM analyst_availability "
                 "WHERE user_id=? AND starts_at<=? AND ends_at>=? ORDER BY starts_at DESC LIMIT 1",
            (row["id"], now, now))
        open_incidents = _scalar(
            con, "SELECT COUNT(*) AS n FROM incidents WHERE assigned_user_id=? "
                 "AND status NOT IN ('Geschlossen','Gelöst')", (row["id"],))
        open_tasks = _scalar(
            con, "SELECT COUNT(*) AS n FROM incident_tasks WHERE assigned_to=? COLLATE NOCASE "
                 "AND status!='done'", (row["username"],))
        result.append({
            "id": row["id"], "username": row["username"],
            "full_name": row.get("full_name") or row["username"], "role": row["role"],
            "roles": sorted(role_keys),
            "status": (status_row or {}).get("status", "unknown"),
            "note": (status_row or {}).get("note", ""),
            "status_updated_at": (status_row or {}).get("updated_at"),
            "availability": availability,
            "open_incidents": open_incidents, "open_tasks": open_tasks,
        })
    return result


def set_analyst_status(con, user_id: int, value: str, note: str,
                       actor: str, ip: str, actor_id=None) -> dict:
    user = _analyst_user(con, user_id)
    value = _choice(value, ANALYST_STATUSES, "Analystenstatus")
    note = _text(note, "Notiz", 300, required=False)
    previous = db.one(con, "SELECT status,note FROM analyst_status WHERE user_id=?", (user_id,))
    ts = db.now()
    con.execute(
        "INSERT INTO analyst_status(user_id,status,note,updated_at,updated_by) VALUES(?,?,?,?,?) "
        "ON CONFLICT(user_id) DO UPDATE SET status=excluded.status,note=excluded.note,"
        "updated_at=excluded.updated_at,updated_by=excluded.updated_by",
        (user_id, value, note, ts, str(actor)[:120]))
    audit_change(con, actor, ip, "analyst_status_changed", "analysts", user["username"],
                 {"status": (previous or {}).get("status"), "note": (previous or {}).get("note")},
                 {"status": value, "note": note}, actor_id=actor_id)
    publish("analyst_status_changed", user["username"], actor)
    return {"user_id": user_id, "status": value, "note": note, "updated_at": ts}


def set_availability(con, user_id: int, starts_at: str, ends_at: str, value: str,
                     reason: str, actor: str, ip: str, actor_id=None) -> dict:
    user = _analyst_user(con, user_id)
    start = _iso(starts_at, "starts_at")
    end = _iso(ends_at, "ends_at")
    if start >= end:
        raise ValueError("ends_at muss nach starts_at liegen")
    value = _choice(value, AVAILABILITY_STATUSES, "Verfügbarkeitsstatus")
    reason = _text(reason, "Grund", 300, required=False)
    ts = db.now()
    cur = con.execute(
        "INSERT INTO analyst_availability(user_id,starts_at,ends_at,status,reason,created_at,created_by) "
        "VALUES(?,?,?,?,?,?,?)",
        (user_id, start, end, value, reason, ts, str(actor)[:120]))
    audit_change(con, actor, ip, "analyst_availability_created", "analysts",
                 user["username"], {}, {"starts_at": start, "ends_at": end, "status": value,
                                        "reason": reason}, actor_id=actor_id)
    publish("availability_changed", user["username"], actor)
    return {"id": cur.lastrowid, "user_id": user_id, "starts_at": start,
            "ends_at": end, "status": value, "reason": reason}


def remove_availability(con, availability_id: int, actor: str, ip: str, actor_id=None) -> dict:
    row = db.one(con, "SELECT a.*,u.username FROM analyst_availability a "
                      "JOIN users u ON u.id=a.user_id WHERE a.id=?", (availability_id,))
    if not row:
        raise ValueError("Verfügbarkeit nicht vorhanden")
    con.execute("DELETE FROM analyst_availability WHERE id=?", (availability_id,))
    audit_change(con, actor, ip, "analyst_availability_deleted", "analysts", row["username"],
                 {"starts_at": row["starts_at"], "ends_at": row["ends_at"],
                  "status": row["status"]}, {}, actor_id=actor_id)
    return {"deleted": availability_id}


def teams(con) -> list[dict]:
    rows = db.rows(con, "SELECT * FROM teams ORDER BY name")
    result = []
    for row in rows:
        members = db.rows(
            con, "SELECT u.id,u.username,u.full_name,tm.role FROM team_members tm "
                 "JOIN users u ON u.id=tm.user_id WHERE tm.team_id=? ORDER BY u.username",
            (row["id"],))
        open_incidents = _scalar(
            con, "SELECT COUNT(*) AS n FROM incidents WHERE assigned_team=? "
                 "AND status NOT IN ('Geschlossen','Gelöst')", (row["id"],))
        result.append({**row, "active": bool(row["active"]), "members": members,
                       "open_incidents": open_incidents})
    return result


def create_team(con, team_id: str, name: str, description: str,
                actor: str, ip: str, actor_id=None) -> dict:
    team_id = _text(team_id, "team_id", 80)
    if not all(c.isalnum() or c in "-_" for c in team_id):
        raise ValueError("team_id darf nur Buchstaben, Zahlen, - und _ enthalten")
    name = _text(name, "name", 120)
    if db.one(con, "SELECT 1 FROM teams WHERE id=?", (team_id,)):
        raise ValueError("Team existiert bereits")
    ts = db.now()
    con.execute(
        "INSERT INTO teams(id,name,description,active,created_at,updated_at) VALUES(?,?,?,1,?,?)",
        (team_id, name, _text(description, "description", 500, required=False), ts, ts))
    audit_change(con, actor, ip, "team_created", "teams", team_id, {},
                 {"name": name, "team_id": team_id}, actor_id=actor_id)
    return {"id": team_id, "name": name, "created_at": ts}


def add_team_member(con, team_id: str, user_id: int, role: str,
                    actor: str, ip: str, actor_id=None) -> dict:
    team = db.one(con, "SELECT * FROM teams WHERE id=?", (team_id,))
    if not team:
        raise ValueError("Team nicht vorhanden")
    user = _existing_user(con, user_id)
    role = _choice(role, ("lead", "member", "backup"), "Teamrolle")
    previous = db.one(con, "SELECT role FROM team_members WHERE team_id=? AND user_id=?",
                      (team_id, user_id))
    ts = db.now()
    con.execute(
        "INSERT INTO team_members(team_id,user_id,role,added_at) VALUES(?,?,?,?) "
        "ON CONFLICT(team_id,user_id) DO UPDATE SET role=excluded.role",
        (team_id, user_id, role, ts))
    audit_change(con, actor, ip, "team_member_changed", "teams", team_id,
                 {"user": user["username"], "role": (previous or {}).get("role")},
                 {"user": user["username"], "role": role}, actor_id=actor_id)
    return {"team_id": team_id, "user_id": user_id, "role": role}


def remove_team_member(con, team_id: str, user_id: int,
                       actor: str, ip: str, actor_id=None) -> dict:
    row = db.one(con, "SELECT tm.role,u.username FROM team_members tm "
                      "JOIN users u ON u.id=tm.user_id WHERE tm.team_id=? AND tm.user_id=?",
                 (team_id, user_id))
    if not row:
        raise ValueError("Teammitglied nicht vorhanden")
    con.execute("DELETE FROM team_members WHERE team_id=? AND user_id=?", (team_id, user_id))
    audit_change(con, actor, ip, "team_member_removed", "teams", team_id,
                 {"user": row["username"], "role": row["role"]}, {}, actor_id=actor_id)
    return {"deleted": user_id}


# ---------------------------------------------------------------------------
# Aufgabenplanung mit Abhängigkeiten
# ---------------------------------------------------------------------------

def _dependency_ids(con, task_id: int) -> list[int]:
    return [int(r["depends_on"]) for r in db.rows(
        con, "SELECT depends_on FROM operation_task_dependencies WHERE task_id=? ORDER BY depends_on",
        (task_id,))]


def tasks(con, status_filter="", assignee="", priority="", incident_id=0,
          q="", limit=100, offset=0) -> dict:
    clauses, args = ["1=1"], []
    if status_filter:
        clauses.append("t.status=?"); args.append(_choice(status_filter, TASK_STATUSES, "status"))
    if assignee:
        clauses.append("t.assigned_to=? COLLATE NOCASE"); args.append(str(assignee)[:120])
    if priority:
        clauses.append("t.priority=?"); args.append(_choice(priority, PRIORITIES, "priority"))
    if incident_id:
        clauses.append("t.incident_id=?"); args.append(_int(incident_id, "incident_id", 1, 100000000))
    if q:
        clauses.append("LOWER(t.title) LIKE ?"); args.append(f"%{str(q)[:120].lower()}%")
    where = " AND ".join(clauses)
    limit = _int(limit, "limit", 1, 500)
    offset = _int(offset, "offset", 0, 1000000)
    total = _scalar(con, f"SELECT COUNT(*) AS n FROM incident_tasks t WHERE {where}", args)
    rows = db.rows(con, f"SELECT t.*, GROUP_CONCAT(d.depends_on) AS dep_csv FROM incident_tasks t "
                        f"LEFT JOIN operation_task_dependencies d ON d.task_id=t.id "
                        f"WHERE {where} GROUP BY t.id ORDER BY t.updated_at DESC,t.id DESC "
                        "LIMIT ? OFFSET ?", args + [limit, offset])
    items = []
    for row in rows:
        item = dict(row)
        item["depends_on"] = [int(x) for x in str(item.pop("dep_csv") or "").split(",") if x.isdigit()]
        items.append(item)
    return {"items": items, "total": total, "limit": limit, "offset": offset}


def create_task(con, incident_id: int, title: str, description: str, assigned_to: str,
                due_at: str, priority: str, actor: str, ip: str, actor_id=None) -> dict:
    _incident(con, incident_id)
    title = _text(title, "title", 200)
    priority = _choice(priority, PRIORITIES, "priority")
    due = _iso(due_at, "due_at", allow_empty=True)
    assignee = ""
    if assigned_to:
        assignee = _user_by_name(con, assigned_to)["username"]
    ts = db.now()
    cur = con.execute(
        "INSERT INTO incident_tasks(incident_id,title,description,assigned_to,due_at,priority,status,"
        "created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,'open',?,?,?)",
        (incident_id, title, _text(description, "description", 1000, required=False),
         assignee, due, priority, str(actor)[:120], ts, ts))
    audit_change(con, actor, ip, "operation_task_created", "incident_tasks", cur.lastrowid, {},
                 {"incident_id": incident_id, "title": title, "assigned_to": assignee,
                  "due_at": due, "priority": priority}, actor_id=actor_id)
    publish("task_created", cur.lastrowid, actor)
    return {"id": cur.lastrowid, "incident_id": incident_id, "title": title}


def update_task(con, task_id: int, updates: dict, actor: str, ip: str, actor_id=None) -> dict:
    task = _task(con, task_id)
    if not isinstance(updates, dict) or not updates:
        raise ValueError("Keine Änderungen übermittelt")
    allowed = {"title", "description", "due_at", "priority", "status"}
    unknown = set(updates) - allowed
    if unknown:
        raise ValueError("Nicht erlaubte Felder: " + ", ".join(sorted(unknown)[:5]))
    new = dict(task)
    for key, value in updates.items():
        if key in ("title", "description"):
            new[key] = _text(value, key, 200 if key == "title" else 1000,
                             required=(key == "title"))
        elif key == "due_at":
            new[key] = _iso(value, "due_at", allow_empty=True) or None
        elif key == "priority":
            new[key] = _choice(value, PRIORITIES, "priority")
        else:
            new[key] = _choice(value, TASK_STATUSES, "status")
    old = {k: task.get(k) for k in updates}
    con.execute(
        "UPDATE incident_tasks SET title=?,description=?,due_at=?,priority=?,status=?,updated_at=?,"
        "completed_at=CASE WHEN ?='done' THEN COALESCE(completed_at,?) ELSE completed_at END "
        "WHERE id=?",
        (new["title"], new["description"], new["due_at"], new["priority"], new["status"],
         db.now(), new["status"], db.now(), task_id))
    audit_change(con, actor, ip, "operation_task_updated", "incident_tasks", task_id,
                 old, {k: new[k] for k in updates}, actor_id=actor_id)
    publish("task_updated", task_id, actor)
    return {"id": task_id, **{k: new[k] for k in updates}}


def assign_task(con, task_id: int, assigned_to: str, actor: str, ip: str, actor_id=None) -> dict:
    task = _task(con, task_id)
    username = _user_by_name(con, assigned_to)["username"] if assigned_to else ""
    ts = db.now()
    con.execute("UPDATE incident_tasks SET assigned_to=?,updated_at=? WHERE id=?",
                (username, ts, task_id))
    audit_change(con, actor, ip, "operation_task_assigned", "incident_tasks", task_id,
                 {"assigned_to": task.get("assigned_to")}, {"assigned_to": username},
                 actor_id=actor_id)
    publish("task_assigned", task_id, actor)
    return {"id": task_id, "assigned_to": username}


def _dependency_cycle(con, task_id: int, depends_on: int) -> bool:
    """Prüft, ob `depends_on` bereits (transitiv) von `task_id` abhängt."""
    queue = deque([depends_on])
    seen = set()
    while queue:
        current = queue.popleft()
        if current == task_id:
            return True
        if current in seen:
            continue
        seen.add(current)
        for row in db.rows(con, "SELECT depends_on FROM operation_task_dependencies WHERE task_id=?",
                           (current,)):
            queue.append(int(row["depends_on"]))
    return False


def add_dependency(con, task_id: int, depends_on: int, actor: str, ip: str, actor_id=None) -> dict:
    task = _task(con, task_id)
    prerequisite = _task(con, depends_on)
    if task_id == depends_on:
        raise ValueError("Eine Aufgabe kann nicht von sich selbst abhängen")
    if task["incident_id"] != prerequisite["incident_id"]:
        raise ValueError("Abhängigkeiten nur innerhalb desselben Incidents")
    if _dependency_cycle(con, task_id, depends_on):
        raise ValueError("Abhängigkeit würde einen Zyklus erzeugen")
    if db.one(con, "SELECT 1 FROM operation_task_dependencies WHERE task_id=? AND depends_on=?",
              (task_id, depends_on)):
        raise ValueError("Abhängigkeit besteht bereits")
    con.execute(
        "INSERT INTO operation_task_dependencies(task_id,depends_on,created_at,created_by) "
        "VALUES(?,?,?,?)", (task_id, depends_on, db.now(), str(actor)[:120]))
    audit_change(con, actor, ip, "task_dependency_created", "incident_tasks", task_id,
                 {"depends_on": []}, {"depends_on": [depends_on]}, actor_id=actor_id)
    return {"task_id": task_id, "depends_on": depends_on}


def remove_dependency(con, task_id: int, depends_on: int,
                      actor: str, ip: str, actor_id=None) -> dict:
    cur = con.execute("DELETE FROM operation_task_dependencies WHERE task_id=? AND depends_on=?",
                      (task_id, depends_on))
    if not cur.rowcount:
        raise ValueError("Abhängigkeit nicht vorhanden")
    audit_change(con, actor, ip, "task_dependency_removed", "incident_tasks", task_id,
                 {"depends_on": [depends_on]}, {"depends_on": []}, actor_id=actor_id)
    return {"deleted": depends_on}


def complete_task(con, task_id: int, actor: str, ip: str, actor_id=None) -> dict:
    task = _task(con, task_id)
    if task["status"] == "done":
        return {"id": task_id, "status": "done"}
    pending = db.rows(
        con, "SELECT d.depends_on,t.title FROM operation_task_dependencies d "
             "JOIN incident_tasks t ON t.id=d.depends_on "
             "WHERE d.task_id=? AND t.status!='done'", (task_id,))
    if pending:
        raise ValueError("Vorausgehende Aufgaben sind noch offen: " +
                         ", ".join(str(r["depends_on"]) for r in pending[:5]))
    ts = db.now()
    con.execute("UPDATE incident_tasks SET status='done',completed_at=?,updated_at=? WHERE id=?",
                (ts, ts, task_id))
    audit_change(con, actor, ip, "operation_task_completed", "incident_tasks", task_id,
                 {"status": task["status"]}, {"status": "done", "completed_at": ts},
                 actor_id=actor_id)
    publish("task_completed", task_id, actor)
    return {"id": task_id, "status": "done", "completed_at": ts}


# ---------------------------------------------------------------------------
# Incident-Koordination
# ---------------------------------------------------------------------------

def incident_command(con, incident_id: int) -> dict:
    incident = _incident(con, incident_id)
    roles = db.rows(
        con, "SELECT r.role,r.user_id,r.assigned_by,r.assigned_at,u.username,u.full_name "
             "FROM incident_command_roles r JOIN users u ON u.id=r.user_id "
             "WHERE r.incident_id=? AND r.active=1 ORDER BY r.role", (incident_id,))
    return {
        "incident": {k: incident.get(k) for k in ("id", "incident_uid", "title", "status",
                                                  "severity", "priority_code", "assigned_team")},
        "roles": roles,
        "available_roles": list(INCIDENT_COMMAND_ROLES),
        "unassigned": [role for role in INCIDENT_COMMAND_ROLES
                       if role not in {r["role"] for r in roles}],
    }


def assign_incident_role(con, incident_id: int, role: str, user_id: int,
                         actor: str, ip: str, actor_id=None) -> dict:
    incident = _incident(con, incident_id)
    role = _choice(role, INCIDENT_COMMAND_ROLES, "Kommandorolle")
    user = _existing_user(con, user_id)
    previous = db.one(con, "SELECT user_id,active FROM incident_command_roles "
                           "WHERE incident_id=? AND role=?", (incident_id, role))
    ts = db.now()
    con.execute(
        "INSERT INTO incident_command_roles(incident_id,role,user_id,assigned_by,assigned_at,active) "
        "VALUES(?,?,?,?,?,1) ON CONFLICT(incident_id,role) DO UPDATE SET user_id=excluded.user_id,"
        "assigned_by=excluded.assigned_by,assigned_at=excluded.assigned_at,active=1",
        (incident_id, role, user_id, str(actor)[:120], ts))
    audit_change(con, actor, ip, "incident_command_role_assigned", "incidents",
                 incident["incident_uid"],
                 {"role": role, "user_id": (previous or {}).get("user_id")},
                 {"role": role, "user_id": user_id, "username": user["username"]},
                 actor_id=actor_id)
    publish("incident_role_changed", incident_id, actor)
    return {"incident_id": incident_id, "role": role, "user_id": user_id}


def remove_incident_role(con, incident_id: int, role: str,
                         actor: str, ip: str, actor_id=None) -> dict:
    incident = _incident(con, incident_id)
    role = _choice(role, INCIDENT_COMMAND_ROLES, "Kommandorolle")
    previous = db.one(con, "SELECT user_id FROM incident_command_roles "
                           "WHERE incident_id=? AND role=? AND active=1", (incident_id, role))
    if not previous:
        raise ValueError("Kommandorolle nicht belegt")
    con.execute("UPDATE incident_command_roles SET active=0 WHERE incident_id=? AND role=?",
                (incident_id, role))
    audit_change(con, actor, ip, "incident_command_role_removed", "incidents",
                 incident["incident_uid"], {"role": role, "user_id": previous["user_id"]},
                 {"role": role, "active": False}, actor_id=actor_id)
    return {"deleted": role}


# ---------------------------------------------------------------------------
# Eskalationsmanagement (bestehende escalation_rules, kein zweites Modell)
# ---------------------------------------------------------------------------

def escalation_rules(con) -> list[dict]:
    return db.rows(con, "SELECT * FROM escalation_rules ORDER BY trigger_type,priority_code,level,id")


def _resolve_rule_targets(con, rule: dict) -> list[str]:
    recipients = []
    for username in _json(rule.get("target_users"), []):
        if isinstance(username, str):
            recipients.append(username)
    if rule.get("target_role"):
        recipients.extend(_role_users(con, rule["target_role"]))
    if rule.get("target_team"):
        recipients.extend([r["username"] for r in db.rows(
            con, "SELECT u.username FROM team_members tm JOIN users u ON u.id=tm.user_id "
                 "WHERE tm.team_id=? AND u.status='active'", (rule["target_team"],))])
    return list(dict.fromkeys(recipients))


def _validate_rule(con, payload: dict, current: dict | None = None) -> dict:
    if not isinstance(payload, dict) or not payload:
        raise ValueError("Keine Eskalationsregel übermittelt")
    source = {**(current or {}), **payload}
    allowed = {"name", "trigger_type", "priority_code", "threshold_minutes", "level",
               "max_level", "cooldown_minutes", "target_team", "target_role",
               "target_users", "next_rule_id", "active"}
    unknown = set(payload) - allowed
    if unknown:
        raise ValueError("Nicht erlaubte Felder: " + ", ".join(sorted(unknown)[:5]))
    name = _text(source.get("name"), "name", 120)
    trigger = _choice(source.get("trigger_type"), sla.TRIGGERS, "trigger_type")
    priority = str(source.get("priority_code") or "").strip().upper()
    if priority and priority not in PRIORITIES:
        raise ValueError("priority_code muss P1–P4 oder leer sein")
    max_level = _int(source.get("max_level", 3), "max_level", 1, 10)
    level = _int(source.get("level", 1), "level", 1, max_level)
    threshold = _int(source.get("threshold_minutes", 0), "threshold_minutes", 0, 100000)
    cooldown = _int(source.get("cooldown_minutes", 0), "cooldown_minutes", 0, 100000)
    target_team = _text(source.get("target_team"), "target_team", 80, required=False)
    if target_team and not db.one(con, "SELECT 1 FROM teams WHERE id=?", (target_team,)):
        raise ValueError("Zielteam nicht vorhanden")
    target_role = _text(source.get("target_role"), "target_role", 80, required=False)
    if target_role and not db.one(con, "SELECT 1 FROM roles WHERE role_key=?", (target_role,)):
        raise ValueError("Zielrolle nicht vorhanden")
    targets = _json(source.get("target_users"), [])
    if not isinstance(targets, list):
        raise ValueError("target_users muss eine Liste sein")
    clean_targets = []
    for username in targets[:50]:
        if not isinstance(username, str) or not username.strip():
            continue
        clean_targets.append(_user_by_name(con, username)["username"])
    if not any((target_team, target_role, clean_targets)):
        raise ValueError("Mindestens ein Ziel (Team, Rolle oder Benutzer) erforderlich")
    next_rule_id = source.get("next_rule_id")
    if next_rule_id in ("", None, 0, "0"):
        next_rule_id = None
    else:
        next_rule_id = _int(next_rule_id, "next_rule_id", 1, 100000000)
        if not db.one(con, "SELECT 1 FROM escalation_rules WHERE id=?", (next_rule_id,)):
            raise ValueError("Folgeregel nicht vorhanden")
    return {
        "name": name, "trigger_type": trigger, "priority_code": priority,
        "threshold_minutes": threshold, "level": level, "max_level": max_level,
        "cooldown_minutes": cooldown, "target_team": target_team,
        "target_role": target_role, "target_users": clean_targets,
        "next_rule_id": next_rule_id,
        "active": int(bool(source.get("active", 1))),
    }


def _rule_chain(con, next_rule_id, rule_id=None) -> list[int]:
    chain = []
    seen = set()
    current = next_rule_id
    while current and current not in seen and len(chain) < 20:
        if current == rule_id:
            return chain + [int(current)]
        seen.add(int(current))
        chain.append(int(current))
        row = db.one(con, "SELECT next_rule_id FROM escalation_rules WHERE id=?", (current,))
        current = (row or {}).get("next_rule_id")
    return chain


def _reaches_rule(con, start, target) -> bool:
    """Prüft, ob die Folgekette bei `target` ankommt (echte Zyklusprüfung)."""
    seen = set()
    current = start
    while current and int(current) not in seen:
        if int(current) == int(target):
            return True
        seen.add(int(current))
        row = db.one(con, "SELECT next_rule_id FROM escalation_rules WHERE id=?", (current,))
        current = (row or {}).get("next_rule_id")
    return False


def _double_guard(con, rule: dict, rule_id=None) -> list[str]:
    warnings = []
    if rule_id and _reaches_rule(con, rule["next_rule_id"], rule_id):
        warnings.append("Folgeregel erzeugt eine Schleife")
    for other in escalation_rules(con):
        if int(other["id"]) == int(rule_id or 0) or not other["active"]:
            continue
        same = (other["trigger_type"] == rule["trigger_type"] and
                (other["priority_code"] or "") == rule["priority_code"])
        same_target = (other["target_team"] == rule["target_team"] and
                       other["target_role"] == rule["target_role"] and
                       _json(other["target_users"], []) == rule["target_users"])
        if same and same_target:
            warnings.append(f"Doppelte Eskalation mit Regel {other['id']} möglich")
            break
    return warnings


def create_rule(con, payload: dict, actor: str, ip: str, actor_id=None) -> dict:
    rule = _validate_rule(con, payload)
    warnings = _double_guard(con, rule)
    if any("Doppelte" in w for w in warnings):
        raise ValueError(warnings[0])
    # Eine neue Regel kann nicht in einer bereits vorhandenen Kette liegen;
    # Selbstreferenzen sind ohne vorhandene ID nicht möglich.
    ts = db.now()
    cur = con.execute(
        "INSERT INTO escalation_rules(name,trigger_type,priority_code,threshold_minutes,level,"
        "max_level,cooldown_minutes,target_team,target_role,target_users,next_rule_id,active,"
        "created_by,created_at,updated_at,updated_by) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (rule["name"], rule["trigger_type"], rule["priority_code"], rule["threshold_minutes"],
         rule["level"], rule["max_level"], rule["cooldown_minutes"], rule["target_team"],
         rule["target_role"], json.dumps(rule["target_users"]), rule["next_rule_id"],
         rule["active"], str(actor)[:120], ts, ts, str(actor)[:120]))
    audit_change(con, actor, ip, "escalation_rule_created", "escalation_rules", cur.lastrowid,
                 {}, rule, actor_id=actor_id)
    publish("escalation_rule_changed", cur.lastrowid, actor)
    return {"id": cur.lastrowid, **rule, "target_users": rule["target_users"]}


def update_rule(con, rule_id: int, payload: dict, actor: str, ip: str, actor_id=None) -> dict:
    current = db.one(con, "SELECT * FROM escalation_rules WHERE id=?", (rule_id,))
    if not current:
        raise ValueError("Eskalationsregel nicht vorhanden")
    rule = _validate_rule(con, payload, current)
    if rule["next_rule_id"] == rule_id:
        raise ValueError("Folgeregel darf nicht auf sich selbst zeigen")
    if rule["next_rule_id"] and _reaches_rule(con, rule["next_rule_id"], rule_id):
        raise ValueError("Folgeregel würde eine Schleife erzeugen")
    warnings = _double_guard(con, rule, rule_id)
    if any("Doppelte" in w for w in warnings):
        raise ValueError(warnings[0])
    old = {k: current.get(k) for k in rule}
    con.execute(
        "UPDATE escalation_rules SET name=?,trigger_type=?,priority_code=?,threshold_minutes=?,"
        "level=?,max_level=?,cooldown_minutes=?,target_team=?,target_role=?,target_users=?,"
        "next_rule_id=?,active=?,updated_at=?,updated_by=? WHERE id=?",
        (rule["name"], rule["trigger_type"], rule["priority_code"], rule["threshold_minutes"],
         rule["level"], rule["max_level"], rule["cooldown_minutes"], rule["target_team"],
         rule["target_role"], json.dumps(rule["target_users"]), rule["next_rule_id"],
         rule["active"], db.now(), str(actor)[:120], rule_id))
    audit_change(con, actor, ip, "escalation_rule_updated", "escalation_rules", rule_id,
                 old, rule, actor_id=actor_id)
    publish("escalation_rule_changed", rule_id, actor)
    return {"id": rule_id, **rule}


def toggle_rule(con, rule_id: int, active: bool, actor: str, ip: str, actor_id=None) -> dict:
    current = db.one(con, "SELECT active FROM escalation_rules WHERE id=?", (rule_id,))
    if not current:
        raise ValueError("Eskalationsregel nicht vorhanden")
    value = int(bool(active))
    con.execute("UPDATE escalation_rules SET active=?,updated_at=?,updated_by=? WHERE id=?",
                (value, db.now(), str(actor)[:120], rule_id))
    audit_change(con, actor, ip, "escalation_rule_toggled", "escalation_rules", rule_id,
                 {"active": current["active"]}, {"active": value}, actor_id=actor_id)
    publish("escalation_rule_changed", rule_id, actor)
    return {"id": rule_id, "active": bool(value)}


def simulate_rule(con, payload: dict) -> dict:
    rule = _validate_rule(con, payload)
    warnings = _double_guard(con, rule)
    chain = _rule_chain(con, rule["next_rule_id"])
    if chain:
        warnings.append("Folgekette erkannt: " + " → ".join(str(x) for x in chain))
    return {
        "valid": not any("Doppelte" in w or "Schleife" in w for w in warnings),
        "rule": rule,
        "warnings": warnings,
        "recipients": _resolve_rule_targets(con, rule),
        "chain": chain,
    }


def escalation_events(con, limit=100, offset=0) -> dict:
    limit = _int(limit, "limit", 1, 500)
    offset = _int(offset, "offset", 0, 1000000)
    total = _scalar(con, "SELECT COUNT(*) AS n FROM sla_escalations")
    items = db.rows(
        con, "SELECT e.*,i.incident_uid,i.title FROM sla_escalations e "
             "LEFT JOIN incidents i ON i.id=e.incident_id "
             "ORDER BY e.id DESC LIMIT ? OFFSET ?", (limit, offset))
    return {"items": items, "total": total, "limit": limit, "offset": offset}


# ---------------------------------------------------------------------------
# Infrastruktur und Analytics
# ---------------------------------------------------------------------------

def infrastructure(con) -> dict:
    from . import health as health_module

    snapshot = _cached("health", health_module.snapshot)
    sources = _cached("integrations", integrations.connected_types)
    groups = [
        {"key": "sources", "label": "Datenquellen",
         "total": _scalar(con, "SELECT COUNT(*) AS n FROM data_sources"),
         "issues": _scalar(con, "SELECT COUNT(*) AS n FROM data_sources WHERE status='error'")},
        {"key": "collectors", "label": "Collector",
         "total": _scalar(con, "SELECT COUNT(*) AS n FROM collectors"),
         "issues": _scalar(con, "SELECT COUNT(*) AS n FROM collectors WHERE status='error'")},
        {"key": "endpoints", "label": "Ingestion-Endpunkte",
         "total": _scalar(con, "SELECT COUNT(*) AS n FROM ingest_endpoints"),
         "issues": _scalar(con, "SELECT COUNT(*) AS n FROM ingest_endpoints WHERE enabled=1 "
                                "AND status NOT IN ('connected','ok','active')")},
        {"key": "assets", "label": "Assets",
         "total": _scalar(con, "SELECT COUNT(*) AS n FROM assets"),
         "issues": _scalar(con, "SELECT COUNT(*) AS n FROM assets WHERE criticality='critical' "
                                "AND status NOT IN ('active','ok')")},
    ]
    limitations = []
    if not groups[0]["total"]:
        limitations.append("Keine konfigurierten Datenquellen – Infrastrukturstatus unbekannt.")
    if not sources:
        limitations.append("Keine verifizierten Integrationen verbunden.")
    return {
        "generated_at": db.now(),
        "health": {"status": snapshot.get("status"), "findings": snapshot.get("findings") or [],
                   "checks": snapshot.get("checks") or []},
        "integration_types": sorted(sources),
        "groups": groups,
        "limitations": limitations,
    }


def analytics(con, days=30) -> dict:
    days = _int(days, "days", 1, config.COMMAND_ANALYTICS_MAX_DAYS)
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")
    rows = db.rows(
        con, "SELECT i.id,i.detected_at,i.created_at,i.closed_at,i.resolved_at,i.restored_at,"
             "i.detection_minutes,i.severity,i.priority_code,i.status,"
             "st.first_response_at AS response_at,"
             "(SELECT MIN(e.ts) FROM incident_events ie JOIN events e ON e.id=ie.event_id "
             " WHERE ie.incident_id=i.id) AS first_event_ts "
             "FROM incidents i LEFT JOIN sla_tracking st ON st.incident_id=i.id "
             "WHERE i.created_at>=?", (cutoff,))
    detection, response, resolution, restoration = [], [], [], []
    missing = []
    for row in rows:
        detected = _parse(row["detected_at"])
        if detected is None:
            missing.append(f"Incident {row['id']}: kein Detektionszeitpunkt")
            continue
        minutes = float(row["detection_minutes"] or 0)
        first_event = _parse(row["first_event_ts"])
        if minutes <= 0 and first_event:
            minutes = max(0.0, (detected - first_event).total_seconds() / 60)
        if minutes > 0:
            detection.append(minutes)
        else:
            missing.append(f"Incident {row['id']}: Detektionszeitpunkt nicht belegbar")
        response_at = _parse(row["response_at"])
        if response_at and response_at >= detected:
            response.append((response_at - detected).total_seconds() / 60)
        closed = _parse(row["resolved_at"]) or _parse(row["closed_at"])
        if closed and closed >= detected:
            resolution.append((closed - detected).total_seconds() / 60)
        restored = _parse(row["restored_at"])
        if restored and restored >= detected:
            restoration.append((restored - detected).total_seconds() / 60)

    def aggregate(values):
        if not values:
            return {"available": False, "sample": 0, "average_minutes": None,
                    "median_minutes": None, "reason": "Keine belastbaren Zeitpunkte vorhanden"}
        ordered = sorted(values)
        mid = len(ordered) // 2
        median = ordered[mid] if len(ordered) % 2 else (ordered[mid - 1] + ordered[mid]) / 2
        return {"available": True, "sample": len(values),
                "average_minutes": round(sum(values) / len(values), 2),
                "median_minutes": round(median, 2), "reason": ""}

    by_day = db.rows(
        con, "SELECT day, SUM(events_n) AS events_n, SUM(alerts_n) AS alerts_n, "
             "SUM(incidents_n) AS incidents_n FROM ("
             "SELECT substr(ts,1,10) AS day, COUNT(*) AS events_n,0 AS alerts_n,0 AS incidents_n "
             "FROM events WHERE ts>=? GROUP BY day UNION ALL "
             "SELECT substr(ts,1,10) AS day,0 AS events_n,COUNT(*) AS alerts_n,0 AS incidents_n "
             "FROM alerts WHERE ts>=? GROUP BY day UNION ALL "
             "SELECT substr(created_at,1,10) AS day,0 AS events_n,0 AS alerts_n,COUNT(*) AS incidents_n "
             "FROM incidents WHERE created_at>=? GROUP BY day) GROUP BY day ORDER BY day",
        (cutoff, cutoff, cutoff))
    sla_total = _scalar(con, "SELECT COUNT(*) AS n FROM sla_tracking WHERE created_at>=?", (cutoff,))
    sla_breaches = _scalar(con, "SELECT COUNT(*) AS n FROM sla_tracking WHERE created_at>=? "
                                "AND state LIKE '%_breached'", (cutoff,))
    return {
        "generated_at": db.now(), "days": days,
        "incidents_in_window": len(rows),
        "mtd": aggregate(detection), "mttr": aggregate(resolution),
        "mtr": aggregate(restoration), "mtta": aggregate(response),
        "sla": {"tracked": sla_total, "breaches": sla_breaches,
                "compliance_percent": round(100 * (sla_total - sla_breaches) / sla_total, 2)
                if sla_total else None},
        "trend": by_day,
        "limitations": missing[:20],
        "data_available": bool(rows),
    }


# ---------------------------------------------------------------------------
# Benachrichtigungen mit Rollenrouten
# ---------------------------------------------------------------------------

def notification_routes(con) -> list[dict]:
    return db.rows(con, "SELECT * FROM command_notification_routes "
                        "ORDER BY event_type,role")


def _validate_route(con, payload: dict, current: dict | None = None) -> dict:
    source = {**(current or {}), **payload}
    allowed = {"event_type", "role", "channels", "active"}
    unknown = set(payload) - allowed
    if unknown:
        raise ValueError("Nicht erlaubte Felder: " + ", ".join(sorted(unknown)))
    event_type = _choice(source.get("event_type"), incident_notifications.EVENT_TYPES, "event_type")
    role = _text(source.get("role"), "role", 80)
    if not db.one(con, "SELECT 1 FROM roles WHERE role_key=?", (role,)):
        raise ValueError("Rolle nicht vorhanden")
    channels = _json(source.get("channels"), [])
    if not isinstance(channels, list):
        raise ValueError("channels muss eine Liste sein")
    clean = [c for c in channels if c in CHANNELS]
    if not clean:
        raise ValueError("Mindestens ein gültiger Kanal erforderlich")
    return {"event_type": event_type, "role": role, "channels": clean,
            "active": int(bool(source.get("active", 1)))}


def create_route(con, payload: dict, actor: str, ip: str, actor_id=None) -> dict:
    route = _validate_route(con, payload)
    if db.one(con, "SELECT 1 FROM command_notification_routes WHERE event_type=? AND role=?",
              (route["event_type"], route["role"])):
        raise ValueError("Route existiert bereits")
    ts = db.now()
    cur = con.execute(
        "INSERT INTO command_notification_routes(event_type,role,channels,active,created_at,"
        "created_by,updated_at) VALUES(?,?,?,?,?,?,?)",
        (route["event_type"], route["role"], json.dumps(route["channels"]),
         route["active"], ts, str(actor)[:120], ts))
    audit_change(con, actor, ip, "notification_route_created", "command_notification_routes",
                 cur.lastrowid, {}, route, actor_id=actor_id)
    return {"id": cur.lastrowid, **route}


def update_route(con, route_id: int, payload: dict, actor: str, ip: str, actor_id=None) -> dict:
    current = db.one(con, "SELECT * FROM command_notification_routes WHERE id=?", (route_id,))
    if not current:
        raise ValueError("Benachrichtigungsroute nicht vorhanden")
    route = _validate_route(con, payload, current)
    duplicate = db.one(con, "SELECT id FROM command_notification_routes "
                            "WHERE event_type=? AND role=? AND id!=?",
                       (route["event_type"], route["role"], route_id))
    if duplicate:
        raise ValueError("Route existiert bereits")
    old = {k: current.get(k) for k in route}
    con.execute(
        "UPDATE command_notification_routes SET event_type=?,role=?,channels=?,active=?,updated_at=? "
        "WHERE id=?", (route["event_type"], route["role"], json.dumps(route["channels"]),
                       route["active"], db.now(), route_id))
    audit_change(con, actor, ip, "notification_route_updated", "command_notification_routes",
                 route_id, old, route, actor_id=actor_id)
    return {"id": route_id, **route}


def delete_route(con, route_id: int, actor: str, ip: str, actor_id=None) -> dict:
    current = db.one(con, "SELECT * FROM command_notification_routes WHERE id=?", (route_id,))
    if not current:
        raise ValueError("Benachrichtigungsroute nicht vorhanden")
    con.execute("DELETE FROM command_notification_routes WHERE id=?", (route_id,))
    audit_change(con, actor, ip, "notification_route_deleted", "command_notification_routes",
                 route_id, dict(current), {}, actor_id=actor_id)
    return {"deleted": route_id}


def notifications(con, role="", q="", limit=100, offset=0) -> dict:
    clauses, args = ["1=1"], []
    if role:
        _text(role, "role", 80)
        clauses.append("(n.recipient=? COLLATE NOCASE OR EXISTS (SELECT 1 FROM users u "
                       "LEFT JOIN user_roles ur ON ur.user_id=u.id WHERE u.username=n.recipient "
                       "AND (u.role=? OR ur.role_key=?)))")
        args.extend([role, role, role])
    if q:
        clauses.append("(LOWER(n.title) LIKE ? OR LOWER(n.recipient) LIKE ?)")
        args.extend([f"%{str(q)[:120].lower()}%"] * 2)
    where = " AND ".join(clauses)
    limit = _int(limit, "limit", 1, 500)
    offset = _int(offset, "offset", 0, 1000000)
    total = _scalar(con, f"SELECT COUNT(*) AS n FROM notifications n WHERE {where}", args)
    items = db.rows(con, f"SELECT n.* FROM notifications n WHERE {where} "
                          "ORDER BY n.ts DESC,n.id DESC LIMIT ? OFFSET ?", args + [limit, offset])
    return {"items": items, "total": total, "limit": limit, "offset": offset,
            "routes": notification_routes(con)}


def send_notification(con, event_type: str, title: str, body: str, recipient: str,
                      role: str, priority: str, actor: str, ip: str, actor_id=None) -> dict:
    event_type = _choice(event_type, incident_notifications.EVENT_TYPES, "event_type")
    title = _text(title, "title", 200)
    body = _text(body, "body", 800, required=False)
    priority = _choice(priority, ("info", "low", "medium", "high", "critical"), "priority")
    targets = []
    if role:
        role = _text(role, "role", 80)
        if not db.one(con, "SELECT 1 FROM roles WHERE role_key=?", (role,)):
            raise ValueError("Rolle nicht vorhanden")
        targets = _role_users(con, role)[:200]
    elif recipient:
        targets = [_user_by_name(con, recipient)["username"]]
    else:
        raise ValueError("Empfänger oder Rolle erforderlich")
    results = []
    for username in dict.fromkeys(targets):
        result = incident_notifications.notify(
            con, event_type, title, body, recipient=username, priority=priority,
            ref_type="command_center", ref_id="", actor=actor)
        results.append({"recipient": username, **result})
    audit_change(con, actor, ip, "command_notification_sent", "notifications", event_type,
                 {}, {"event_type": event_type, "role": role, "targets": len(results),
                      "title": title}, actor_id=actor_id)
    publish("notification_sent", event_type, actor)
    return {"sent": sum(1 for r in results if r.get("created")), "results": results}


# ---------------------------------------------------------------------------
# Schichtplanung und Übergaben
# ---------------------------------------------------------------------------

def shifts(con, from_ts="", to_ts="", limit=100, offset=0) -> dict:
    clauses, args = ["1=1"], []
    if from_ts:
        clauses.append("ends_at>=?"); args.append(_iso(from_ts, "from_ts"))
    if to_ts:
        clauses.append("starts_at<=?"); args.append(_iso(to_ts, "to_ts"))
    where = " AND ".join(clauses)
    limit = _int(limit, "limit", 1, 500)
    offset = _int(offset, "offset", 0, 1000000)
    total = _scalar(con, f"SELECT COUNT(*) AS n FROM shifts WHERE {where}", args)
    rows = db.rows(con, f"SELECT * FROM shifts WHERE {where} "
                        "ORDER BY starts_at,id LIMIT ? OFFSET ?", args + [limit, offset])
    items = []
    for row in rows:
        item = dict(row)
        item["active"] = bool(item["active"])
        item["assignments"] = db.rows(
            con, "SELECT s.user_id,s.role,s.assigned_at,u.username,u.full_name "
                 "FROM shift_assignments s JOIN users u ON u.id=s.user_id "
                 "WHERE s.shift_id=? ORDER BY s.role,u.username", (row["id"],))
        item["handovers"] = db.rows(
            con, "SELECT h.*,fu.username AS from_user,tu.username AS to_user "
                 "FROM shift_handovers h JOIN users fu ON fu.id=h.from_user_id "
                 "JOIN users tu ON tu.id=h.to_user_id WHERE h.shift_id=? ORDER BY h.id DESC",
            (row["id"],))
        items.append(item)
    return {"items": items, "total": total, "limit": limit, "offset": offset}


def create_shift(con, payload: dict, actor: str, ip: str, actor_id=None) -> dict:
    if not isinstance(payload, dict):
        raise ValueError("Keine Schicht übermittelt")
    allowed = {"id", "name", "team_id", "starts_at", "ends_at", "notes"}
    unknown = set(payload) - allowed
    if unknown:
        raise ValueError("Nicht erlaubte Felder: " + ", ".join(sorted(unknown)))
    shift_id = _text(payload.get("id"), "id", 80)
    if not all(c.isalnum() or c in "-_" for c in shift_id):
        raise ValueError("id darf nur Buchstaben, Zahlen, - und _ enthalten")
    name = _text(payload.get("name"), "name", 120)
    team_id = _text(payload.get("team_id"), "team_id", 80, required=False)
    if team_id and not db.one(con, "SELECT 1 FROM teams WHERE id=?", (team_id,)):
        raise ValueError("Team nicht vorhanden")
    start = _iso(payload.get("starts_at"), "starts_at")
    end = _iso(payload.get("ends_at"), "ends_at")
    if start >= end:
        raise ValueError("ends_at muss nach starts_at liegen")
    window_end = datetime.now(timezone.utc) + timedelta(days=config.COMMAND_SHIFT_PLAN_MAX_DAYS)
    if _parse(start) > window_end:
        raise ValueError("Schicht liegt außerhalb des Planungszeitraums")
    if db.one(con, "SELECT 1 FROM shifts WHERE id=?", (shift_id,)):
        raise ValueError("Schicht existiert bereits")
    ts = db.now()
    con.execute(
        "INSERT INTO shifts(id,name,team_id,starts_at,ends_at,notes,active,created_at,created_by) "
        "VALUES(?,?,?,?,?,?,1,?,?)",
        (shift_id, name, team_id, start, end,
         _text(payload.get("notes"), "notes", 1000, required=False), ts, str(actor)[:120]))
    audit_change(con, actor, ip, "shift_created", "shifts", shift_id, {},
                 {"name": name, "starts_at": start, "ends_at": end, "team_id": team_id},
                 actor_id=actor_id)
    publish("shift_changed", shift_id, actor)
    return {"id": shift_id, "name": name, "starts_at": start, "ends_at": end}


def assign_shift(con, shift_id: str, user_id: int, role: str,
                 actor: str, ip: str, actor_id=None) -> dict:
    if not db.one(con, "SELECT 1 FROM shifts WHERE id=?", (shift_id,)):
        raise ValueError("Schicht nicht vorhanden")
    user = _existing_user(con, user_id)
    role = _choice(role, SHIFT_ROLES, "Schichtrolle")
    previous = db.one(con, "SELECT role FROM shift_assignments WHERE shift_id=? AND user_id=?",
                      (shift_id, user_id))
    con.execute(
        "INSERT INTO shift_assignments(shift_id,user_id,role,assigned_at,assigned_by) "
        "VALUES(?,?,?,?,?) ON CONFLICT(shift_id,user_id) DO UPDATE SET role=excluded.role",
        (shift_id, user_id, role, db.now(), str(actor)[:120]))
    audit_change(con, actor, ip, "shift_assignment_changed", "shifts", shift_id,
                 {"user": user["username"], "role": (previous or {}).get("role")},
                 {"user": user["username"], "role": role}, actor_id=actor_id)
    return {"shift_id": shift_id, "user_id": user_id, "role": role}


def create_handover(con, shift_id: str, from_user_id: int, to_user_id: int,
                    summary: str, open_items, actor: str, ip: str, actor_id=None) -> dict:
    if not db.one(con, "SELECT 1 FROM shifts WHERE id=?", (shift_id,)):
        raise ValueError("Schicht nicht vorhanden")
    if int(from_user_id) == int(to_user_id):
        raise ValueError("Übergabe an dieselbe Person nicht möglich")
    for user_id in (from_user_id, to_user_id):
        _existing_user(con, user_id)
        if not db.one(con, "SELECT 1 FROM shift_assignments WHERE shift_id=? AND user_id=?",
                      (shift_id, user_id)):
            raise ValueError("Übergabebeteiligte sind nicht der Schicht zugeordnet")
    summary = _text(summary, "summary", 2000)
    if len(summary) < 3:
        raise ValueError("Übergabe muss eine Zusammenfassung enthalten")
    items = open_items if isinstance(open_items, list) else []
    clean_items = [_text(item, "open_item", 300, required=False) for item in items[:50]]
    ts = db.now()
    cur = con.execute(
        "INSERT INTO shift_handovers(shift_id,from_user_id,to_user_id,summary,open_items,status,"
        "created_at) VALUES(?,?,?,?,?,'pending',?)",
        (shift_id, from_user_id, to_user_id, summary, json.dumps(clean_items), ts))
    audit_change(con, actor, ip, "shift_handover_created", "shift_handovers", cur.lastrowid,
                 {}, {"shift_id": shift_id, "from_user_id": from_user_id,
                      "to_user_id": to_user_id, "summary": summary[:200]},
                 reason="Schichtübergabe", actor_id=actor_id)
    publish("handover_created", cur.lastrowid, actor)
    return {"id": cur.lastrowid, "status": "pending", "created_at": ts}


def confirm_handover(con, handover_id: int, confirming_user_id: int,
                     actor: str, ip: str, actor_id=None) -> dict:
    row = db.one(con, "SELECT * FROM shift_handovers WHERE id=?", (handover_id,))
    if not row:
        raise ValueError("Schichtübergabe nicht vorhanden")
    if row["status"] != "pending":
        raise ValueError("Schichtübergabe ist bereits abgeschlossen")
    if int(row["to_user_id"]) != int(confirming_user_id):
        raise ValueError("Nur der übernehmende Benutzer darf bestätigen")
    ts = db.now()
    con.execute("UPDATE shift_handovers SET status='confirmed',confirmed_at=?,confirmed_by=? "
                "WHERE id=?", (ts, confirming_user_id, handover_id))
    audit_change(con, actor, ip, "shift_handover_confirmed", "shift_handovers", handover_id,
                 {"status": row["status"]}, {"status": "confirmed", "confirmed_at": ts,
                                             "confirmed_by": confirming_user_id},
                 reason="Bestätigung der Schichtübergabe", actor_id=actor_id)
    publish("handover_confirmed", handover_id, actor)
    return {"id": handover_id, "status": "confirmed", "confirmed_at": ts}
