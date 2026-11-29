"""Konfigurierbares SLA-Management für Incidents.

Reaktionszeit, Bearbeitungszeit und Lösungszeit werden getrennt gemessen.
Optionale Geschäftszeiten, Zeitzonen und Feiertage werden aus der
sla_policies-Tabelle gelesen; SLA-Pausen werden begründet und protokolliert.
"""
from __future__ import annotations

import json
from datetime import date, datetime, time, timedelta, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from . import bridge, config, db, incident_notifications

DEFAULT_POLICIES = {
    "P1": (5, 240, 480), "P2": (15, 480, 960),
    "P3": (60, 1440, 2880), "P4": (240, 4320, 8640),
}
TRIGGERS = ("response_warning", "response_breach", "work_warning", "work_breach",
            "resolution_warning", "resolution_breach")


def _parse(value) -> datetime:
    if isinstance(value, datetime):
        parsed = value
    else:
        text = str(value or "").replace("Z", "+00:00")
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            parsed = datetime.now(timezone.utc)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="seconds")


def _zone(name: str):
    try:
        return ZoneInfo(name or "UTC")
    except (ZoneInfoNotFoundError, ValueError):
        return timezone.utc


def _policy_row(con, priority_code: str) -> dict:
    row = db.one(con, "SELECT * FROM sla_policies WHERE priority_code=? AND active=1", (priority_code,))
    if row:
        return row
    response, work, resolution = DEFAULT_POLICIES.get(priority_code, DEFAULT_POLICIES["P3"])
    return {"priority_code": priority_code, "first_response_minutes": response,
            "work_target_minutes": work, "resolution_minutes": resolution,
            "business_hours_only": 0, "business_start": "08:00", "business_end": "18:00",
            "workdays": "[1,2,3,4,5]", "timezone": "UTC", "holidays": "[]"}


def _holidays(policy: dict) -> set[date]:
    try:
        values = json.loads(str(policy.get("holidays") or "[]"))
    except ValueError:
        values = []
    result = set()
    for value in values if isinstance(values, list) else []:
        try:
            result.add(date.fromisoformat(str(value)))
        except ValueError:
            continue
    return result


def _workdays(policy: dict) -> set[int]:
    try:
        values = json.loads(str(policy.get("workdays") or "[1,2,3,4,5]"))
    except ValueError:
        values = [1, 2, 3, 4, 5]
    return {int(v) for v in values if isinstance(v, int) and 1 <= v <= 7}


def _clock(value: str) -> time:
    try:
        hour, minute = str(value).split(":", 1)
        return time(int(hour), int(minute))
    except (ValueError, TypeError):
        return time(8, 0)


def _window_local(day: date, policy: dict, tz) -> tuple[datetime, datetime]:
    start = datetime.combine(day, _clock(policy.get("business_start")), tzinfo=tz)
    end = datetime.combine(day, _clock(policy.get("business_end")), tzinfo=tz)
    return start, end


def business_minutes_between(start: datetime, end: datetime, policy: dict) -> float:
    start, end = _parse(start), _parse(end)
    if end <= start:
        return 0.0
    if not policy.get("business_hours_only"):
        return (end - start).total_seconds() / 60
    tz, workdays, holidays = _zone(str(policy.get("timezone") or "UTC")), _workdays(policy), _holidays(policy)
    day = start.astimezone(tz).date()
    last = end.astimezone(tz).date()
    total = 0.0
    while day <= last and (last - day).days < 366:
        if day.isoweekday() in workdays and day not in holidays:
            local_start, local_end = _window_local(day, policy, tz)
            begin = max(start, local_start.astimezone(timezone.utc))
            finish = min(end, local_end.astimezone(timezone.utc))
            if finish > begin:
                total += (finish - begin).total_seconds() / 60
        day += timedelta(days=1)
    return total


def _add_minutes(start: datetime, minutes: int, policy: dict) -> datetime:
    start = _parse(start)
    if minutes <= 0:
        return start
    if not policy.get("business_hours_only"):
        return start + timedelta(minutes=minutes)
    tz, workdays, holidays = _zone(str(policy.get("timezone") or "UTC")), _workdays(policy), _holidays(policy)
    cursor = start
    remaining = float(minutes)
    for _ in range(366):
        day = cursor.astimezone(tz).date()
        if day.isoweekday() in workdays and day not in holidays:
            local_start, local_end = _window_local(day, policy, tz)
            begin = max(cursor, local_start.astimezone(timezone.utc))
            finish = local_end.astimezone(timezone.utc)
            if finish > begin:
                available = (finish - begin).total_seconds() / 60
                if remaining <= available:
                    return begin + timedelta(minutes=remaining)
                remaining -= available
        cursor = datetime.combine(day + timedelta(days=1), time(0, 0), tzinfo=tz).astimezone(timezone.utc)
    return start + timedelta(minutes=minutes)


def start(con, incident_id: int, priority_code: str = "P3", actor: str = "system") -> dict:
    now = datetime.now(timezone.utc)
    policy = _policy_row(con, priority_code)
    first = _add_minutes(now, int(policy["first_response_minutes"]), policy)
    work = _add_minutes(now, int(policy["work_target_minutes"]), policy)
    resolution = _add_minutes(now, int(policy["resolution_minutes"]), policy)
    con.execute(
        "INSERT OR REPLACE INTO sla_tracking(incident_id,priority_code,first_response_due,work_due,"
        "resolution_due,paused_seconds,state,created_at,updated_at) VALUES(?,?,?,?,?,0,'running',?,?)",
        (incident_id, priority_code, _iso(first), _iso(work), _iso(resolution), _iso(now), _iso(now)))
    con.execute("UPDATE incidents SET sla_state='running',updated_at=? WHERE id=?", (_iso(now), incident_id))
    db.audit(con, actor, "sla_started", "incidents", incident_id,
             f"{priority_code}: response={policy['first_response_minutes']}min, "
             f"work={policy['work_target_minutes']}min, resolution={policy['resolution_minutes']}min")
    return {"priority_code": priority_code, "first_response_due": _iso(first),
            "work_due": _iso(work), "resolution_due": _iso(resolution)}


def _tracking(con, incident_id: int) -> dict | None:
    return db.one(con, "SELECT * FROM sla_tracking WHERE incident_id=?", (incident_id,))


def mark_response(con, incident_id: int, actor: str = "system") -> dict | None:
    row = _tracking(con, incident_id)
    if not row or row.get("first_response_at"):
        return row
    now = db.now()
    con.execute("UPDATE sla_tracking SET first_response_at=?,state='running',updated_at=? "
                "WHERE incident_id=? AND first_response_at IS NULL", (now, now, incident_id))
    db.audit(con, actor, "sla_response_recorded", "incidents", incident_id, now)
    return _tracking(con, incident_id)


def mark_work(con, incident_id: int, actor: str = "system") -> dict | None:
    row = _tracking(con, incident_id)
    if not row or row.get("work_at"):
        return row
    now = db.now()
    con.execute("UPDATE sla_tracking SET work_at=?,updated_at=? WHERE incident_id=? AND work_at IS NULL",
                (now, now, incident_id))
    db.audit(con, actor, "sla_work_recorded", "incidents", incident_id, now)
    return _tracking(con, incident_id)


def mark_resolved(con, incident_id: int, actor: str = "system") -> dict | None:
    row = _tracking(con, incident_id)
    if not row:
        return None
    now = db.now()
    con.execute("UPDATE sla_tracking SET resolved_at=?,state='resolved',updated_at=? WHERE incident_id=?",
                (now, now, incident_id))
    con.execute("UPDATE incidents SET sla_state='resolved',resolved_at=?,updated_at=? WHERE id=?",
                (now, now, incident_id))
    db.audit(con, actor, "sla_resolved", "incidents", incident_id, now)
    return _tracking(con, incident_id)


def pause(con, incident_id: int, reason: str, actor: str = "system") -> dict:
    row = _tracking(con, incident_id)
    if not row:
        raise ValueError("SLA nicht vorhanden")
    if row.get("pause_started_at"):
        raise ValueError("SLA ist bereits pausiert")
    if not str(reason or "").strip():
        raise ValueError("Begründung erforderlich")
    now = db.now()
    con.execute("UPDATE sla_tracking SET pause_started_at=?,state='paused',updated_at=? WHERE incident_id=?",
                (now, now, incident_id))
    con.execute("INSERT INTO sla_pauses(incident_id,started_at,reason,actor) VALUES(?,?,?,?)",
                (incident_id, now, str(reason)[:500], str(actor)[:120]))
    con.execute("UPDATE incidents SET sla_state='paused',updated_at=? WHERE id=?", (now, incident_id))
    db.audit(con, actor, "sla_paused", "incidents", incident_id, str(reason)[:500])
    return {"state": "paused", "pause_started_at": now}


def resume(con, incident_id: int, actor: str = "system") -> dict:
    row = _tracking(con, incident_id)
    if not row or not row.get("pause_started_at"):
        raise ValueError("SLA ist nicht pausiert")
    now_dt = datetime.now(timezone.utc)
    started = _parse(row["pause_started_at"])
    seconds = max(0, int((now_dt - started).total_seconds()))
    policy = _policy_row(con, str(row.get("priority_code") or "P3"))
    now = _iso(now_dt)
    shifted = {}
    for field in ("first_response_due", "work_due", "resolution_due"):
        if row.get(field):
            shifted[field] = _iso(_parse(row[field]) + timedelta(seconds=seconds))
    con.execute(
        "UPDATE sla_tracking SET pause_started_at=NULL,paused_seconds=paused_seconds+?,state='running',"
        "first_response_due=?,work_due=?,resolution_due=?,updated_at=? WHERE incident_id=?",
        (seconds, shifted.get("first_response_due", row.get("first_response_due")),
         shifted.get("work_due", row.get("work_due")),
         shifted.get("resolution_due", row.get("resolution_due")), now, incident_id))
    con.execute("UPDATE sla_pauses SET ended_at=?,seconds=? WHERE incident_id=? AND ended_at IS NULL",
                (now, seconds, incident_id))
    con.execute("UPDATE incidents SET sla_state='running',updated_at=? WHERE id=?", (now, incident_id))
    db.audit(con, actor, "sla_resumed", "incidents", incident_id, f"{seconds}s Pause")
    return {"state": "running", "paused_seconds": seconds, "policy": policy.get("priority_code", "P3")}


def status(con, incident_id: int) -> dict | None:
    row = _tracking(con, incident_id)
    if not row:
        return None
    policy = _policy_row(con, str(row.get("priority_code") or "P3"))
    now = datetime.now(timezone.utc)
    result = dict(row)
    for field in ("first_response_due", "work_due", "resolution_due"):
        if row.get(field):
            due = _parse(row[field])
            result[field + "_remaining_minutes"] = round(
                business_minutes_between(now, due, policy) if policy.get("business_hours_only")
                else max(0.0, (due - now).total_seconds() / 60), 1)
            result[field + "_overdue"] = now > due
    result["elapsed_minutes"] = round(
        business_minutes_between(row["created_at"], now, policy) if policy.get("business_hours_only")
        else (now - _parse(row["created_at"])).total_seconds() / 60, 1)
    result["policy"] = {k: policy.get(k) for k in (
        "priority_code", "first_response_minutes", "work_target_minutes",
        "resolution_minutes", "business_hours_only", "timezone")}
    return result


def _escalation_rule(con, trigger: str, priority_code: str) -> dict | None:
    rows = db.rows(con, "SELECT * FROM escalation_rules WHERE active=1 AND trigger_type=? "
                        "ORDER BY id", (trigger,))
    return next((row for row in rows
                 if not row.get("priority_code") or row["priority_code"] == priority_code), None)


def escalate(con, incident_id: int, trigger: str, actor: str = "system", reason: str = "") -> dict | None:
    if trigger not in TRIGGERS:
        raise ValueError("Ungültiger Eskalationstrigger")
    incident = db.one(con, "SELECT * FROM incidents WHERE id=?", (incident_id,))
    if not incident:
        return None
    rule = _escalation_rule(con, trigger, str(incident.get("priority_code") or "P3"))
    if not rule:
        return None
    if db.one(con, "SELECT 1 FROM sla_escalations WHERE incident_id=? AND trigger_type=? AND rule_id=?",
              (incident_id, trigger, rule["id"])):
        return None
    level = int(rule.get("level") or 1)
    target_team = str(rule.get("target_team") or "")
    target_role = str(rule.get("target_role") or "")
    try:
        targets = json.loads(str(rule.get("target_users") or "[]"))
    except ValueError:
        targets = []
    recipients = [t for t in targets if isinstance(t, str)]
    if target_role:
        for user in db.rows(con, "SELECT username,role FROM users WHERE status='active'"):
            if user.get("role") == target_role:
                recipients.append(user["username"])
    if target_team:
        for member in db.rows(con, "SELECT u.username FROM team_members tm JOIN users u ON u.id=tm.user_id "
                                   "WHERE tm.team_id=? AND u.status='active'", (target_team,)):
            recipients.append(member["username"])
    now = db.now()
    con.execute(
        "INSERT INTO sla_escalations(incident_id,rule_id,level,from_team,to_team,trigger_type,reason,"
        "actor,ts) VALUES(?,?,?,?,?,?,?,?,?)",
        (incident_id, rule["id"], level, incident.get("assigned_team") or "", target_team or target_role,
         trigger, str(reason)[:500], str(actor)[:120], now))
    con.execute("UPDATE sla_tracking SET escalation_level=?,updated_at=? WHERE incident_id=?",
                (level, now, incident_id))
    con.execute("UPDATE incidents SET escalation_level=?,status='Eskaliert',updated_at=? WHERE id=?",
                (level, now, incident_id))
    con.execute("INSERT INTO incident_status_history(incident_id,from_status,to_status,reason,actor,ts) "
                "VALUES(?,?,?,?,?,?)",
                (incident_id, incident.get("status") or "", "Eskaliert",
                 str(reason)[:500], str(actor)[:120], now))
    db.audit(con, actor, "sla_escalation", "incidents", incident.get("incident_uid") or incident_id,
             f"{trigger} -> Stufe {level}; {reason[:200]}", severity="warning")
    for recipient in dict.fromkeys(recipients) or ["all"]:
        incident_notifications.notify(
            con, "incident_escalated", f"SLA-Eskalation: {incident.get('incident_uid')}",
            str(reason)[:800] or f"Trigger {trigger}, Stufe {level}",
            recipient=recipient, priority="critical",
            ref_type="incident", ref_id=str(incident.get("incident_uid") or incident_id),
            priority_code=str(incident.get("priority_code") or "P3"), incident_id=incident_id,
            actor=actor)
    bridge.publish_sync({"kind": "sla", "incident_id": incident_id, "trigger": trigger,
                         "level": level, "ts": now})
    return {"level": level, "target_team": target_team, "target_role": target_role,
            "recipients": list(dict.fromkeys(recipients))}


def run_checks() -> dict:
    """Prüft SLA-Fristen, warnt vor Ablauf und eskaliert konfigurierte Verletzungen."""
    result = {"checked": 0, "warnings": 0, "breaches": 0, "escalations": 0}
    with db.session(write=True) as con:
        rows = db.rows(con, "SELECT st.*,i.incident_uid,i.title,i.status FROM sla_tracking st "
                            "JOIN incidents i ON i.id=st.incident_id "
                            "WHERE st.state IN ('running','paused','response_breached','work_breached',"
                            "'resolution_breached')")
        for row in rows:
            if row.get("state") == "paused":
                continue
            result["checked"] += 1
            status_row = status(con, int(row["incident_id"]))
            if not status_row:
                continue
            now = datetime.now(timezone.utc)
            priority = str(row.get("priority_code") or "P3")
            uid = str(row.get("incident_uid") or row["incident_id"])
            update = {"updated_at": db.now()}
            if not row.get("first_response_at") and row.get("first_response_due"):
                due = _parse(row["first_response_due"])
                warn_rule = _escalation_rule(con, "response_warning", priority)
                remaining = (due - now).total_seconds() / 60
                if warn_rule and 0 < remaining <= float(warn_rule.get("threshold_minutes") or 0):
                    incident_notifications.notify(
                        con, "sla_warning", f"SLA-Warnung: {uid}",
                        f"Erste Reaktion in {max(0, int(remaining))} Minuten fällig.",
                        priority="high", ref_type="incident", ref_id=uid,
                        priority_code=priority, incident_id=int(row["incident_id"]))
                    update["last_warned_at"] = db.now()
                    result["warnings"] += 1
                if now > due:
                    update["state"] = "response_breached"
                    incident_notifications.notify(
                        con, "sla_breach", f"SLA-Verletzung: {uid}",
                        "Erste Reaktionszeit überschritten.", priority="critical",
                        ref_type="incident", ref_id=uid, priority_code=priority,
                        incident_id=int(row["incident_id"]))
                    result["breaches"] += 1
                    if config.SLA_AUTO_ESCALATE and escalate(
                            con, int(row["incident_id"]), "response_breach", "system",
                            "SLA erste Reaktion überschritten"):
                        result["escalations"] += 1
            elif not row.get("work_at") and row.get("work_due") and _parse(row["work_due"]) < now:
                update["state"] = "work_breached"
                incident_notifications.notify(
                    con, "sla_breach", f"SLA-Verletzung: {uid}",
                    "Bearbeitungsziel überschritten.", priority="critical",
                    ref_type="incident", ref_id=uid, priority_code=priority,
                    incident_id=int(row["incident_id"]))
                result["breaches"] += 1
                if config.SLA_AUTO_ESCALATE and escalate(
                        con, int(row["incident_id"]), "work_breach", "system",
                        "SLA Bearbeitungszeit überschritten"):
                    result["escalations"] += 1
            elif not row.get("resolved_at") and row.get("resolution_due") and _parse(row["resolution_due"]) < now:
                update["state"] = "resolution_breached"
                incident_notifications.notify(
                    con, "sla_breach", f"SLA-Verletzung: {uid}",
                    "Lösungsziel überschritten.", priority="critical",
                    ref_type="incident", ref_id=uid, priority_code=priority,
                    incident_id=int(row["incident_id"]))
                result["breaches"] += 1
            assignments = ",".join(f"{key}=?" for key in update)
            con.execute("UPDATE sla_tracking SET " + assignments + " WHERE incident_id=?",
                        (*update.values(), int(row["incident_id"])))
            if update.get("state"):
                con.execute("UPDATE incidents SET sla_state=? WHERE id=?",
                            (update["state"], int(row["incident_id"])))
    return result
