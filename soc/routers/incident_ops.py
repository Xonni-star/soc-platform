"""Phase 6: Alarmzentrale, Incident-Workflow, Aufgaben, SLA und Benachrichtigungen.

Alle Endpunkte arbeiten auf den bestehenden Tabellen und dem zentralen Worker.
Es gibt keine zweite Event-Pipeline und keine eigenen Benutzer- oder Rollenmodelle.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Request, Response, status as http_status
from pydantic import BaseModel, Field

from .. import (config, db, detection, incident_notifications, notifications, prioritization,
                reports, security, sla)
from ..api_helpers import actor, fail, integer
from ..reports import build_pdf

center_router = APIRouter(prefix="/api/center", tags=["alarm-center"])
workflow_router = APIRouter(prefix="/api/incident-workflow", tags=["incident-workflow"])
sla_router = APIRouter(prefix="/api/sla", tags=["sla"])
notification_router = APIRouter(prefix="/api/notification-center", tags=["notification-center"])
report_router = APIRouter(prefix="/api/incident-reports", tags=["incident-reports"])

PRIORITIES = ("P1", "P2", "P3", "P4")


def _json(value, default):
    try:
        parsed = json.loads(str(value or ""))
        return parsed if isinstance(parsed, type(default)) else default
    except (ValueError, TypeError):
        return default


def _incident(con, incident_id: int):
    row = db.one(con, "SELECT * FROM incidents WHERE id=?", (incident_id,))
    if not row:
        fail(http_status.HTTP_404_NOT_FOUND, "Incident nicht gefunden")
    return row


def _audit(con, who, ip, action, entity, entity_id, detail="", user_id=None, severity="info"):
    db.audit(con, who, action, entity, entity_id, detail,
             actor_id=user_id, ip=ip, severity=severity)


# ---------------------------------------------------------------------------
# Alarmzentrale
# ---------------------------------------------------------------------------

@center_router.get("/alerts")
def center_alerts(q: str = "", from_date: str = "", to_date: str = "", severity: str = "",
                  priority: str = "", alert_status: str = "", source: str = "", host: str = "",
                  user: str = "", assignee: str = "", rule: str = "", incident: str = "",
                  sort: str = "ts", order: str = "desc", limit: int = 50, offset: int = 0,
                  current: dict = Depends(security.require("alerts.view"))):
    allowed_sort = {"ts": "a.ts", "severity": "a.severity", "priority": "a.priority_code",
                    "status": "a.status", "occurrences": "a.occurrences", "score": "a.priority_score"}
    clauses, args = ["1=1"], []
    if q:
        clauses.append("(a.title LIKE ? OR a.description LIKE ? OR a.alert_uid LIKE ?)")
        args.extend([f"%{q[:200]}%"] * 3)
    if from_date:
        clauses.append("a.ts>=?"); args.append(from_date[:40])
    if to_date:
        clauses.append("a.ts<=?"); args.append(to_date[:40])
    if severity:
        clauses.append("a.severity=?"); args.append(severity[:20])
    if priority:
        clauses.append("a.priority_code=?"); args.append(priority[:2])
    if alert_status:
        clauses.append("a.status=?"); args.append(alert_status[:40])
    if source:
        clauses.append("(e.source LIKE ? OR e.source_id LIKE ?)")
        args.extend([f"%{source[:100]}%"] * 2)
    if host:
        clauses.append("(e.host_name LIKE ? OR a.systems LIKE ?)")
        args.extend([f"%{host[:100]}%"] * 2)
    if user:
        clauses.append("e.user_name LIKE ?"); args.append(f"%{user[:100]}%")
    if assignee:
        clauses.append("a.assignee LIKE ?"); args.append(f"%{assignee[:100]}%")
    if rule:
        clauses.append("a.rule_id LIKE ?"); args.append(f"%{rule[:100]}%")
    if incident:
        clauses.append("a.incident_uid LIKE ?"); args.append(f"%{incident[:100]}%")
    where = " WHERE " + " AND ".join(clauses)
    column = allowed_sort.get(sort, "a.ts")
    direction = "ASC" if order.lower() == "asc" else "DESC"
    with db.session() as con:
        total = con.execute("SELECT COUNT(*) FROM alerts a LEFT JOIN events e ON e.id=a.event_id" +
                            where, args).fetchone()[0]
        rows = db.rows(con,
            "SELECT a.*,e.host_name,e.user_name,e.source,e.event_type,e.mitre AS event_mitre " +
            "FROM alerts a LEFT JOIN events e ON e.id=a.event_id" + where +
            f" ORDER BY {column} {direction},a.id DESC LIMIT ? OFFSET ?",
            (*args, integer(limit, 50, 1, 500), integer(offset, 0, 0)))
    return {"total": total, "items": rows, "priorities": PRIORITIES}


@center_router.get("/stats")
def center_stats(current: dict = Depends(security.require("alerts.view"))):
    with db.session() as con:
        by_severity = db.rows(con, "SELECT severity,COUNT(*) n FROM alerts GROUP BY severity")
        by_priority = db.rows(con, "SELECT priority_code,COUNT(*) n FROM alerts GROUP BY priority_code")
        by_status = db.rows(con, "SELECT status,COUNT(*) n FROM alerts GROUP BY status")
        recent = db.one(con, "SELECT COUNT(*) n FROM alerts WHERE ts>=?",
                        ((datetime.now(timezone.utc) - timedelta(hours=24)).isoformat(timespec="seconds"),))
        incidents = db.one(con, "SELECT COUNT(*) n FROM incidents WHERE status NOT IN ('Geschlossen')")
        sla_breaches = db.one(con, "SELECT COUNT(*) n FROM sla_tracking WHERE state LIKE '%breached%'")
        return {"alerts_24h": recent["n"] if recent else 0, "open_incidents": incidents["n"] if incidents else 0,
                "sla_breaches": sla_breaches["n"] if sla_breaches else 0,
                "by_severity": by_severity, "by_priority": by_priority, "by_status": by_status}


@center_router.get("/alerts/{alert_id}/priority")
def alert_priority(alert_id: int, current: dict = Depends(security.require("alerts.view"))):
    with db.session() as con:
        row = db.one(con, "SELECT priority_code,priority_score,priority_reason,priority_source,"
                          "priority_set_by,priority_set_at FROM alerts WHERE id=?", (alert_id,))
        if not row:
            fail(http_status.HTTP_404_NOT_FOUND, "Alarm nicht gefunden")
        row["explanation"] = _json(row.get("priority_reason"), {})
        row["history"] = db.rows(con, "SELECT * FROM alert_priority_history WHERE alert_id=? "
                                      "ORDER BY id DESC", (alert_id,))
        return row


class PriorityData(BaseModel):
    code: str = Field(pattern="^P[1-4]$")
    reason: str = Field(min_length=3, max_length=500)


@center_router.post("/alerts/{alert_id}/priority")
def set_priority(alert_id: int, data: PriorityData, request: Request,
                 current: dict = Depends(security.require("alerts.prioritize"))):
    who, ip = actor(current, request)
    with db.session(write=True) as con:
        row = db.one(con, "SELECT alert_uid FROM alerts WHERE id=?", (alert_id,))
        if not row:
            fail(http_status.HTTP_404_NOT_FOUND, "Alarm nicht gefunden")
        result = prioritization.apply_priority(con, alert_id, actor=who, source="manual",
                                               manual_code=data.code, reason=data.reason)
        _audit(con, who, ip, "alert_priority_manual", "alerts", row["alert_uid"],
               f"{data.code}: {data.reason}", current.get("user_id"), "warning")
    return result


class StatusData(BaseModel):
    status: str = Field(min_length=2, max_length=40)
    reason: str = Field(default="", max_length=500)


@center_router.post("/alerts/{alert_id}/status")
def set_alert_status(alert_id: int, data: StatusData, request: Request,
                     current: dict = Depends(security.require("alerts.update"))):
    who, ip = actor(current, request)
    if data.status not in detection.ALERT_STATUSES:
        fail(http_status.HTTP_400_BAD_REQUEST, "Ungültiger Alarmstatus")
    with db.session(write=True) as con:
        row = db.one(con, "SELECT status,alert_uid FROM alerts WHERE id=?", (alert_id,))
        if not row:
            fail(http_status.HTTP_404_NOT_FOUND, "Alarm nicht gefunden")
        old = row["status"]
        con.execute("UPDATE alerts SET status=?,last_updated_at=? WHERE id=?", (data.status, db.now(), alert_id))
        con.execute("INSERT INTO alert_status_history(alert_id,old_status,new_status,reason,actor,ts) "
                    "VALUES(?,?,?,?,?,?)", (alert_id, old, data.status, data.reason, who, db.now()))
        _audit(con, who, ip, "alert_status_changed", "alerts", row["alert_uid"],
               f"{old} -> {data.status}: {data.reason}", current.get("user_id"))
    return {"ok": True, "status": data.status}


@center_router.get("/alerts/{alert_id}/history")
def alert_history(alert_id: int, current: dict = Depends(security.require("alerts.view"))):
    with db.session() as con:
        return {"priority": db.rows(con, "SELECT * FROM alert_priority_history WHERE alert_id=? "
                                         "ORDER BY id", (alert_id,)),
                "status": db.rows(con, "SELECT * FROM alert_status_history WHERE alert_id=? "
                                       "ORDER BY id", (alert_id,))}


# ---------------------------------------------------------------------------
# Gespeicherte Filter, Kategorien und Automatisierungsregeln
# ---------------------------------------------------------------------------

class FilterData(BaseModel):
    view: str = Field(min_length=2, max_length=60)
    name: str = Field(min_length=2, max_length=120)
    filters: dict = Field(default_factory=dict)
    sort: str = ""


@center_router.get("/saved-filters")
def list_filters(view: str = "", current: dict = Depends(security.require("saved_filters.manage"))):
    with db.session() as con:
        clauses, args = ["user_id=?"], [current["user_id"]]
        if view:
            clauses.append("view=?"); args.append(view[:60])
        return {"items": db.rows(con, "SELECT * FROM saved_filters WHERE " + " AND ".join(clauses) +
                                      " ORDER BY view,name", args)}


@center_router.post("/saved-filters", status_code=http_status.HTTP_201_CREATED)
def save_filter(data: FilterData, current: dict = Depends(security.require("saved_filters.manage"))):
    if len(json.dumps(data.filters, ensure_ascii=False)) > 8000:
        fail(http_status.HTTP_400_BAD_REQUEST, "Filter zu groß")
    with db.session(write=True) as con:
        existing = db.one(con, "SELECT id FROM saved_filters WHERE user_id=? AND view=? AND name=?",
                          (current["user_id"], data.view, data.name))
        if existing and db.one(con, "SELECT COUNT(*) n FROM saved_filters WHERE user_id=? AND view=?",
                               (current["user_id"], data.view))["n"] >= config.SAVED_FILTERS_MAX_PER_VIEW:
            fail(http_status.HTTP_400_BAD_REQUEST, "Maximale Anzahl gespeicherter Filter erreicht")
        con.execute("INSERT INTO saved_filters(user_id,view,name,filters,sort,created_at,updated_at) "
                    "VALUES(?,?,?,?,?,?,?) ON CONFLICT(user_id,view,name) DO UPDATE SET "
                    "filters=excluded.filters,sort=excluded.sort,updated_at=excluded.updated_at",
                    (current["user_id"], data.view, data.name,
                     json.dumps(data.filters, ensure_ascii=False), data.sort[:200], db.now(), db.now()))
    return {"ok": True}


@center_router.delete("/saved-filters/{filter_id}")
def delete_filter(filter_id: int, current: dict = Depends(security.require("saved_filters.manage"))):
    with db.session(write=True) as con:
        con.execute("DELETE FROM saved_filters WHERE id=? AND user_id=?", (filter_id, current["user_id"]))
    return {"ok": True}


class CategoryData(BaseModel):
    key: str = Field(min_length=2, max_length=60, pattern="^[a-z0-9_]+$")
    label: str = Field(min_length=2, max_length=120)
    description: str = ""
    mitre_tactics: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    active: bool = True


@center_router.get("/categories")
def list_categories(current: dict = Depends(security.require("incidents.view"))):
    with db.session() as con:
        return {"items": db.rows(con, "SELECT * FROM incident_categories ORDER BY label")}


@center_router.post("/categories", status_code=http_status.HTTP_201_CREATED)
def create_category(data: CategoryData, request: Request,
                    current: dict = Depends(security.require("incident_categories.manage"))):
    who, ip = actor(current, request)
    with db.session(write=True) as con:
        con.execute("INSERT INTO incident_categories(key,label,description,mitre_tactics,"
                    "mitre_techniques,active,system,created_at,updated_at) VALUES(?,?,?,?,?,?,0,?,?) "
                    "ON CONFLICT(key) DO UPDATE SET label=excluded.label,description=excluded.description,"
                    "mitre_tactics=excluded.mitre_tactics,mitre_techniques=excluded.mitre_techniques,"
                    "active=excluded.active,updated_at=excluded.updated_at",
                    (data.key, data.label, data.description[:500],
                     json.dumps(data.mitre_tactics[:30]), json.dumps(data.mitre_techniques[:50]),
                     int(data.active), db.now(), db.now()))
        _audit(con, who, ip, "incident_category_saved", "incident_categories", data.key, data.label,
               current.get("user_id"))
    return {"ok": True}


class RuleData(BaseModel):
    name: str = Field(min_length=3, max_length=120)
    trigger_type: str = Field(min_length=3, max_length=60)
    conditions: dict = Field(default_factory=dict)
    category: str = "unknown"
    priority_code: str = Field(default="P3", pattern="^P[1-4]$")
    cooldown_minutes: int = Field(default=15, ge=0, le=10080)
    active: bool = True


@center_router.get("/creation-rules")
def list_creation_rules(current: dict = Depends(security.require("incidents.view"))):
    with db.session() as con:
        return {"items": db.rows(con, "SELECT * FROM incident_creation_rules ORDER BY id")}


@center_router.post("/creation-rules", status_code=http_status.HTTP_201_CREATED)
def create_rule(data: RuleData, request: Request,
                current: dict = Depends(security.require("incident_rules.manage"))):
    who, ip = actor(current, request)
    with db.session(write=True) as con:
        con.execute("INSERT INTO incident_creation_rules(name,trigger_type,conditions,category,"
                    "priority_code,cooldown_minutes,active,system,created_by,created_at,updated_at) "
                    "VALUES(?,?,?,?,?,?,?,0,?,?,?)",
                    (data.name, data.trigger_type, json.dumps(data.conditions, ensure_ascii=False)[:4000],
                     data.category[:60], data.priority_code, data.cooldown_minutes, int(data.active),
                     who, db.now(), db.now()))
        _audit(con, who, ip, "incident_rule_created", "incident_creation_rules", data.name,
               data.trigger_type, current.get("user_id"))
    return {"ok": True}


@center_router.post("/creation-rules/{rule_id}/status")
def toggle_rule(rule_id: int, active: bool, request: Request,
                current: dict = Depends(security.require("incident_rules.manage"))):
    who, ip = actor(current, request)
    with db.session(write=True) as con:
        row = db.one(con, "SELECT name FROM incident_creation_rules WHERE id=?", (rule_id,))
        if not row:
            fail(http_status.HTTP_404_NOT_FOUND, "Regel nicht gefunden")
        con.execute("UPDATE incident_creation_rules SET active=?,updated_at=? WHERE id=?",
                    (int(active), db.now(), rule_id))
        _audit(con, who, ip, "incident_rule_toggled", "incident_creation_rules", row["name"],
               str(active), current.get("user_id"))
    return {"ok": True, "active": active}


# ---------------------------------------------------------------------------
# Incident-Workflow, Aufgaben, Teams, Timeline, Merge/Split
# ---------------------------------------------------------------------------

class TransitionData(BaseModel):
    status: str = Field(min_length=2, max_length=60)
    reason: str = Field(min_length=3, max_length=1000)


@workflow_router.post("/incidents/{incident_id}/transition")
def transition(incident_id: int, data: TransitionData, request: Request,
               current: dict = Depends(security.require("incidents.update"))):
    who, ip = actor(current, request)
    target = detection.normalize_incident_status(data.status)
    if not target:
        fail(http_status.HTTP_400_BAD_REQUEST, "Ungültiger Incident-Status")
    with db.session(write=True) as con:
        row = _incident(con, incident_id)
        source = str(row["status"] or "Neu")
        if source not in detection.INCIDENT_TRANSITIONS or \
                target not in detection.INCIDENT_TRANSITIONS[source]:
            fail(http_status.HTTP_400_BAD_REQUEST,
                 f"Übergang {source} -> {target} ist nicht zulässig")
        if target in ("Eskaliert", "Geschlossen") and not security.has_permission(
                current, "incidents.escalate" if target == "Eskaliert" else "incidents.resolve"):
            fail(http_status.HTTP_403_FORBIDDEN, "Berechtigung für Zielstatus fehlt")
        con.execute("UPDATE incidents SET status=?,updated_at=?,last_activity_at=? WHERE id=?",
                    (target, db.now(), db.now(), incident_id))
        for field, value in (("triage_at", "Triage erforderlich"), ("contained_at", "Eindämmung"),
                             ("resolved_at", "Behebung"), ("restored_at", "Wiederherstellung"),
                             ("review_at", "Zur Überprüfung")):
            if target == value:
                con.execute(f"UPDATE incidents SET {field}=? WHERE id=?", (db.now(), incident_id))
        con.execute("INSERT INTO incident_status_history(incident_id,from_status,to_status,reason,actor,ts) "
                    "VALUES(?,?,?,?,?,?)", (incident_id, source, target, data.reason, who, db.now()))
        _audit(con, who, ip, "incident_status_transition", "incidents", row["incident_uid"],
               f"{source} -> {target}: {data.reason}", current.get("user_id"),
               "critical" if target == "Eskaliert" else "info")
        if target == "Triage erforderlich":
            sla.mark_response(con, incident_id, who)
        if target == "In Bearbeitung":
            sla.mark_work(con, incident_id, who)
        if target == "Behebung":
            sla.mark_resolved(con, incident_id, who)
        incident_notifications.notify(
            con, "incident_closed" if target == "Geschlossen" else "incident_status",
            f"Status {row['incident_uid']}: {target}", data.reason[:500],
            priority="critical" if target == "Eskaliert" else "medium",
            ref_type="incident", ref_id=row["incident_uid"],
            priority_code=str(row["priority_code"] or "P3"), incident_id=incident_id, actor=who)
    return {"ok": True, "status": target}


class AssignmentData(BaseModel):
    username: str = Field(default="", max_length=120)
    team: str = Field(default="", max_length=120)
    reason: str = Field(default="", max_length=500)


@workflow_router.post("/incidents/{incident_id}/assign")
def assign(incident_id: int, data: AssignmentData, request: Request,
           current: dict = Depends(security.require("incidents.assign"))):
    who, ip = actor(current, request)
    with db.session(write=True) as con:
        row = _incident(con, incident_id)
        user_row = None
        if data.username:
            user_row = db.one(con, "SELECT id,username FROM users WHERE username=? COLLATE NOCASE AND status='active'",
                              (data.username,))
            if not user_row:
                fail(http_status.HTTP_400_BAD_REQUEST, "Benutzer nicht gefunden oder inaktiv")
        if data.team and not db.one(con, "SELECT 1 FROM teams WHERE id=? AND active=1", (data.team,)):
            fail(http_status.HTTP_400_BAD_REQUEST, "Team nicht gefunden oder inaktiv")
        old_user, old_team = str(row["assigned_to"] or ""), str(row["assigned_team"] or "")
        new_user = user_row["username"] if user_row else old_user
        new_team = data.team or old_team
        con.execute("UPDATE incidents SET assigned_to=?,assigned_user_id=?,assigned_team=?,updated_at=?,"
                    "last_activity_at=? WHERE id=?",
                    (new_user, user_row["id"] if user_row else None, new_team, db.now(), db.now(), incident_id))
        for field, old, new in (("assigned_to", old_user, new_user), ("assigned_team", old_team, new_team)):
            if old != new:
                con.execute("INSERT INTO incident_assignment_history(incident_id,field,old_value,new_value,"
                            "reason,actor,ts) VALUES(?,?,?,?,?,?,?)",
                            (incident_id, field, old, new, data.reason, who, db.now()))
        _audit(con, who, ip, "incident_assignment_changed", "incidents", row["incident_uid"],
               f"{old_user}/{old_team} -> {new_user}/{new_team}: {data.reason}", current.get("user_id"))
        if new_user and new_user != old_user:
            incident_notifications.notify(
                con, "incident_assigned", f"Incident {row['incident_uid']} zugewiesen",
                data.reason or f"Zugewiesen an {new_user}", recipient=new_user, priority="high",
                ref_type="incident", ref_id=row["incident_uid"], incident_id=incident_id,
                priority_code=str(row["priority_code"] or "P3"), actor=who)
    return {"ok": True, "assigned_to": new_user, "assigned_team": new_team}


@workflow_router.post("/incidents/{incident_id}/claim")
def claim(incident_id: int, request: Request,
          current: dict = Depends(security.require("incidents.assign"))):
    return assign(incident_id, AssignmentData(username=str(current.get("usr") or ""),
                                              reason="Übernahme durch Analyst"), request, current)


@workflow_router.post("/incidents/{incident_id}/release")
def release(incident_id: int, request: Request,
            current: dict = Depends(security.require("incidents.assign"))):
    who, ip = actor(current, request)
    with db.session(write=True) as con:
        row = _incident(con, incident_id)
        old = str(row["assigned_to"] or "")
        con.execute("UPDATE incidents SET assigned_to='',assigned_user_id=NULL,updated_at=? WHERE id=?",
                    (db.now(), incident_id))
        con.execute("INSERT INTO incident_assignment_history(incident_id,field,old_value,new_value,reason,"
                    "actor,ts) VALUES(?,?,?,?,?,?,?)",
                    (incident_id, "assigned_to", old, "", "Abgabe", who, db.now()))
        _audit(con, who, ip, "incident_released", "incidents", row["incident_uid"], old,
               current.get("user_id"))
    return {"ok": True}


class TaskData(BaseModel):
    title: str = Field(min_length=3, max_length=300)
    description: str = ""
    assigned_to: str = ""
    due_at: str = ""
    priority: str = Field(default="P3", pattern="^P[1-4]$")


@workflow_router.get("/tasks")
def all_tasks(limit: int = 200, current: dict = Depends(security.require("incidents.view"))):
    with db.session() as con:
        return {"items": db.rows(con, "SELECT t.*,i.incident_uid FROM incident_tasks t "
                                      "JOIN incidents i ON i.id=t.incident_id "
                                      "ORDER BY t.id DESC LIMIT ?", (integer(limit, 200, 1, 500),))}


@workflow_router.get("/escalations")
def all_escalations(limit: int = 200, current: dict = Depends(security.require("sla.view"))):
    with db.session() as con:
        return {"items": db.rows(con, "SELECT e.*,i.incident_uid FROM incident_escalations e "
                                      "JOIN incidents i ON i.id=e.incident_id "
                                      "ORDER BY e.id DESC LIMIT ?", (integer(limit, 200, 1, 500),))}


@workflow_router.get("/incidents/{incident_id}/tasks")
def list_tasks(incident_id: int, current: dict = Depends(security.require("incidents.view"))):
    with db.session() as con:
        _incident(con, incident_id)
        return {"items": db.rows(con, "SELECT * FROM incident_tasks WHERE incident_id=? ORDER BY id DESC",
                                 (incident_id,))}


@workflow_router.post("/incidents/{incident_id}/tasks", status_code=http_status.HTTP_201_CREATED)
def create_task(incident_id: int, data: TaskData, request: Request,
                current: dict = Depends(security.require("incidents.tasks"))):
    who, ip = actor(current, request)
    with db.session(write=True) as con:
        row = _incident(con, incident_id)
        if data.assigned_to and not db.one(con, "SELECT 1 FROM users WHERE username=? COLLATE NOCASE",
                                           (data.assigned_to,)):
            fail(http_status.HTTP_400_BAD_REQUEST, "Benutzer nicht gefunden")
        now = db.now()
        con.execute("INSERT INTO incident_tasks(incident_id,title,description,assigned_to,due_at,priority,"
                    "status,created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,'open',?,?,?)",
                    (incident_id, data.title, data.description[:2000], data.assigned_to[:120],
                     data.due_at[:40] or None, data.priority, who, now, now))
        task_id = con.execute("SELECT last_insert_rowid()").fetchone()[0]
        _audit(con, who, ip, "incident_task_created", "incidents", row["incident_uid"],
               data.title[:200], current.get("user_id"))
        if data.assigned_to:
            incident_notifications.notify(
                con, "task_due", f"Aufgabe: {data.title[:120]}", row["incident_uid"],
                recipient=data.assigned_to, priority="medium", ref_type="incident",
                ref_id=row["incident_uid"], incident_id=incident_id, actor=who)
    return {"ok": True, "id": task_id}


@workflow_router.post("/tasks/{task_id}/complete")
def complete_task(task_id: int, request: Request,
                  current: dict = Depends(security.require("incidents.tasks"))):
    who, ip = actor(current, request)
    with db.session(write=True) as con:
        task = db.one(con, "SELECT * FROM incident_tasks WHERE id=?", (task_id,))
        if not task:
            fail(http_status.HTTP_404_NOT_FOUND, "Aufgabe nicht gefunden")
        incident = _incident(con, int(task["incident_id"]))
        now = db.now()
        con.execute("UPDATE incident_tasks SET status='done',completed_at=?,updated_at=? WHERE id=?",
                    (now, now, task_id))
        _audit(con, who, ip, "incident_task_completed", "incidents", incident["incident_uid"],
               task["title"][:200], current.get("user_id"))
    return {"ok": True, "completed_at": now}


class MeasureData(BaseModel):
    action: str = Field(min_length=3, max_length=500)
    owner: str = Field(default="", max_length=120)
    reason: str = Field(default="", max_length=1000)
    result: str = Field(default="", max_length=2000)
    status: str = Field(default="done", pattern="^(planned|in_progress|done|failed)$")
    due_at: str = ""


@workflow_router.post("/incidents/{incident_id}/measures", status_code=http_status.HTTP_201_CREATED)
def add_measure(incident_id: int, data: MeasureData, request: Request,
                current: dict = Depends(security.require("incidents.update"))):
    who, ip = actor(current, request)
    with db.session(write=True) as con:
        row = _incident(con, incident_id)
        con.execute("INSERT INTO incident_actions(incident_id,ts,author,action,result,action_type,status,"
                    "owner,reason,due_at) VALUES(?,?,?,?,?,'measure',?,?,?,?)",
                    (incident_id, db.now(), who, data.action, data.result, data.status,
                     data.owner[:120], data.reason[:500], data.due_at[:40] or None))
        _audit(con, who, ip, "incident_measure_added", "incidents", row["incident_uid"],
               f"{data.action[:150]} | {data.status}", current.get("user_id"))
    return {"ok": True}


@workflow_router.get("/incidents/{incident_id}/timeline")
def timeline(incident_id: int, current: dict = Depends(security.require("incidents.view"))):
    with db.session() as con:
        row = _incident(con, incident_id)
        items: list[dict] = []
        for table, ts, text, kind in (
            ("incident_status_history", "ts", "to_status", "status"),
            ("incident_assignment_history", "ts", "new_value", "assignment"),
            ("incident_comments", "ts", "text", "comment"),
            ("incident_actions", "ts", "action", "action"),
            ("incident_escalations", "ts", "reason", "escalation"),
            ("sla_pauses", "started_at", "reason", "sla_pause"),
            ("incident_correlation_records", "ts", "action", "correlation"),
        ):
            for item in db.rows(con, f"SELECT * FROM {table} WHERE incident_id=? ORDER BY {ts}", (incident_id,)):
                entry = dict(item)
                items.append({"kind": kind, "ts": entry.get(ts) or "",
                              "actor": entry.get("actor") or entry.get("author") or "system",
                              "text": str(entry.get(text) or "")[:500], "detail": entry})
        for event in db.rows(con, "SELECT e.id,e.event_uid,e.ts,e.title,e.event_type,e.severity "
                                  "FROM events e JOIN incident_events ie ON ie.event_id=e.id "
                                  "WHERE ie.incident_id=? ORDER BY e.ts", (incident_id,)):
            items.append({"kind": "event", "ts": event["ts"], "actor": "pipeline",
                          "text": f"{event['event_type']}: {event['title']}", "detail": dict(event)})
        for audit in db.rows(con, "SELECT ts,actor,action,detail FROM audit_log WHERE entity='incidents' "
                                  "AND entity_id=? ORDER BY ts", (str(row["incident_uid"]),)):
            items.append({"kind": "audit", "ts": audit["ts"], "actor": audit["actor"],
                          "text": audit["action"], "detail": dict(audit)})
        items.sort(key=lambda item: item["ts"])
        return {"incident_uid": row["incident_uid"], "items": items[:config.INCIDENT_TIMELINE_LIMIT]}


@workflow_router.post("/incidents/{incident_id}/link-alert")
def link_alert(incident_id: int, alert_uid: str, reason: str = "", request: Request = None,
               current: dict = Depends(security.require("incidents.update"))):
    who = str(current.get("usr") or "system")
    with db.session(write=True) as con:
        row = _incident(con, incident_id)
        alert = db.one(con, "SELECT id FROM alerts WHERE alert_uid=?", (alert_uid[:64],))
        if not alert:
            fail(http_status.HTTP_404_NOT_FOUND, "Alarm nicht gefunden")
        con.execute("INSERT OR IGNORE INTO incident_alerts(incident_id,alert_id,added_by,added_at,reason) "
                    "VALUES(?,?,?,?,?)", (incident_id, alert["id"], who, db.now(), reason[:500]))
        con.execute("UPDATE alerts SET incident_uid=?,last_updated_at=? WHERE id=?",
                    (row["incident_uid"], db.now(), alert["id"]))
        db.audit(con, who, "", "incident_alert_linked", "incidents", row["incident_uid"],
                 f"{alert_uid}: {reason[:200]}", current.get("user_id"))
    return {"ok": True}


class MergeData(BaseModel):
    source_incident_id: int = Field(gt=0)
    reason: str = Field(min_length=5, max_length=1000)
    confirm: bool = False


@workflow_router.post("/incidents/{incident_id}/merge")
def merge(incident_id: int, data: MergeData, request: Request,
          current: dict = Depends(security.require("incidents.merge"))):
    if not data.confirm:
        fail(http_status.HTTP_400_BAD_REQUEST, "Ausdrückliche Bestätigung erforderlich")
    who, ip = actor(current, request)
    if data.source_incident_id == incident_id:
        fail(http_status.HTTP_400_BAD_REQUEST, "Ein Incident kann nicht mit sich selbst zusammengeführt werden")
    with db.session(write=True) as con:
        target = _incident(con, incident_id)
        source = _incident(con, data.source_incident_id)
        if source["merged_into_id"]:
            fail(http_status.HTTP_400_BAD_REQUEST, "Quell-Incident bereits zusammengeführt")
        for item in db.rows(con, "SELECT event_id AS val FROM incident_events WHERE incident_id=?",
                            (data.source_incident_id,)):
            con.execute("INSERT OR IGNORE INTO incident_events(incident_id,event_id) VALUES(?,?)",
                        (incident_id, item["val"]))
        for item in db.rows(con, "SELECT alert_id AS val FROM incident_alerts WHERE incident_id=?",
                            (data.source_incident_id,)):
            con.execute("INSERT OR IGNORE INTO incident_alerts(incident_id,alert_id,added_by,added_at,reason) "
                        "VALUES(?,?,?,?,?)",
                        (incident_id, item["val"], who, db.now(), f"Zusammenführung: {data.reason[:200]}"))
        con.execute("UPDATE incidents SET merged_into_id=?,status='Geschlossen',updated_at=? WHERE id=?",
                    (incident_id, db.now(), data.source_incident_id))
        con.execute("UPDATE alerts SET incident_uid=? WHERE incident_uid=?",
                    (target["incident_uid"], source["incident_uid"]))
        con.execute("INSERT INTO incident_correlation_records(incident_id,alert_ids,score,reasons,action,"
                    "source_incident_ids,actor,ts) VALUES(?,?,?,?,?,?,?,?)",
                    (incident_id, "[]", 100, json.dumps({"reason": data.reason}), "merge",
                     json.dumps([data.source_incident_id]), who, db.now()))
        _audit(con, who, ip, "incident_merged", "incidents",
               f"{source['incident_uid']}->{target['incident_uid']}", data.reason,
               current.get("user_id"), "critical")
    return {"ok": True, "target": target["incident_uid"]}


class SplitData(BaseModel):
    alert_ids: list[int] = Field(min_length=1, max_length=200)
    title: str = Field(min_length=3, max_length=200)
    reason: str = Field(min_length=5, max_length=1000)
    confirm: bool = False


@workflow_router.post("/incidents/{incident_id}/split")
def split(incident_id: int, data: SplitData, request: Request,
          current: dict = Depends(security.require("incidents.merge"))):
    if not data.confirm:
        fail(http_status.HTTP_400_BAD_REQUEST, "Ausdrückliche Bestätigung erforderlich")
    who, ip = actor(current, request)
    with db.session(write=True) as con:
        source = _incident(con, incident_id)
        placeholders = ",".join("?" for _ in data.alert_ids)
        linked = db.rows(con, "SELECT a.* FROM alerts a WHERE a.id IN (" + placeholders + ") "
                              "AND EXISTS(SELECT 1 FROM incident_alerts ia WHERE ia.incident_id=? "
                              "AND ia.alert_id=a.id)", (*data.alert_ids, incident_id))
        if len(linked) != len(set(data.alert_ids)):
            fail(http_status.HTTP_400_BAD_REQUEST, "Nur verknüpfte Alarme können getrennt werden")
        uid = "INC-" + uuid.uuid4().hex[:10].upper()
        now = db.now()
        con.execute("INSERT INTO incidents(incident_uid,title,description,severity,category,status,"
                    "detected_at,created_at,updated_at,systems,ips,priority_code,is_auto_created,"
                    "last_activity_at) VALUES(?,?,?,?,?,'Neu',?,?,?,?,?,?,0,?)",
                    (uid, data.title[:200], data.reason[:1000], source["severity"], source["category"],
                     now, now, now, source["systems"], source["ips"], source["priority_code"], now))
        new_id = con.execute("SELECT last_insert_rowid()").fetchone()[0]
        for alert in linked:
            con.execute("DELETE FROM incident_alerts WHERE incident_id=? AND alert_id=?",
                        (incident_id, alert["id"]))
            con.execute("INSERT OR IGNORE INTO incident_alerts(incident_id,alert_id,added_by,added_at,reason) "
                        "VALUES(?,?,?,?,?)", (new_id, alert["id"], who, db.now(), data.reason[:500]))
            con.execute("UPDATE alerts SET incident_uid=? WHERE id=?", (uid, alert["id"]))
        con.execute("INSERT INTO incident_correlation_records(incident_id,alert_ids,score,reasons,action,"
                    "source_incident_ids,actor,ts) VALUES(?,?,?,?,?,?,?,?)",
                    (new_id, json.dumps(data.alert_ids), 100, json.dumps({"reason": data.reason}),
                     "split", json.dumps([incident_id]), who, now))
        _audit(con, who, ip, "incident_split", "incidents", f"{source['incident_uid']}->{uid}",
               data.reason, current.get("user_id"), "critical")
    return {"ok": True, "incident_uid": uid, "id": new_id}


@workflow_router.get("/teams")
def list_teams(current: dict = Depends(security.require("incidents.view"))):
    with db.session() as con:
        teams = db.rows(con, "SELECT * FROM teams WHERE active=1 ORDER BY name")
        for team in teams:
            team["members"] = db.rows(con, "SELECT u.id,u.username,tm.role FROM team_members tm "
                                            "JOIN users u ON u.id=tm.user_id WHERE tm.team_id=? ORDER BY u.username",
                                      (team["id"],))
        return {"items": teams}


class TeamData(BaseModel):
    id: str = Field(min_length=2, max_length=80, pattern="^[a-zA-Z0-9._-]+$")
    name: str = Field(min_length=2, max_length=120)
    description: str = ""


@workflow_router.post("/teams", status_code=http_status.HTTP_201_CREATED)
def create_team(data: TeamData, request: Request,
                current: dict = Depends(security.require("sla.configure"))):
    who, ip = actor(current, request)
    with db.session(write=True) as con:
        con.execute("INSERT INTO teams(id,name,description,created_at,updated_at) VALUES(?,?,?,?,?) "
                    "ON CONFLICT(id) DO UPDATE SET name=excluded.name,description=excluded.description,"
                    "active=1,updated_at=excluded.updated_at",
                    (data.id, data.name, data.description[:500], db.now(), db.now()))
        _audit(con, who, ip, "team_saved", "teams", data.id, data.name, current.get("user_id"))
    return {"ok": True}


class MemberData(BaseModel):
    username: str = Field(min_length=2, max_length=120)
    role: str = Field(default="member", pattern="^(member|lead)$")


@workflow_router.post("/teams/{team_id}/members")
def add_member(team_id: str, data: MemberData, request: Request,
               current: dict = Depends(security.require("sla.configure"))):
    who, ip = actor(current, request)
    with db.session(write=True) as con:
        if not db.one(con, "SELECT 1 FROM teams WHERE id=? AND active=1", (team_id,)):
            fail(http_status.HTTP_404_NOT_FOUND, "Team nicht gefunden")
        user = db.one(con, "SELECT id FROM users WHERE username=? COLLATE NOCASE", (data.username,))
        if not user:
            fail(http_status.HTTP_400_BAD_REQUEST, "Benutzer nicht gefunden")
        con.execute("INSERT INTO team_members(team_id,user_id,role,added_at) VALUES(?,?,?,?) "
                    "ON CONFLICT(team_id,user_id) DO UPDATE SET role=excluded.role",
                    (team_id, user["id"], data.role, db.now()))
        _audit(con, who, ip, "team_member_added", "teams", team_id,
               f"{data.username}: {data.role}", current.get("user_id"))
    return {"ok": True}


# ---------------------------------------------------------------------------
# SLA und Eskalation
# ---------------------------------------------------------------------------

class PolicyData(BaseModel):
    first_response_minutes: int = Field(ge=1, le=10080)
    work_target_minutes: int = Field(ge=1, le=10080)
    resolution_minutes: int = Field(ge=1, le=10080)
    business_hours_only: bool = False
    business_start: str = Field(default="08:00", pattern="^([01][0-9]|2[0-3]):[0-5][0-9]$")
    business_end: str = Field(default="18:00", pattern="^([01][0-9]|2[0-3]):[0-5][0-9]$")
    workdays: list[int] = Field(default_factory=lambda: [1, 2, 3, 4, 5])
    timezone: str = "UTC"
    holidays: list[str] = Field(default_factory=list)


@sla_router.get("/policies")
def list_policies(current: dict = Depends(security.require("sla.view"))):
    with db.session() as con:
        return {"items": db.rows(con, "SELECT * FROM sla_policies ORDER BY priority_code")}


@sla_router.put("/policies/{code}")
def update_policy(code: str, data: PolicyData, request: Request,
                  current: dict = Depends(security.require("sla.configure"))):
    if code not in PRIORITIES:
        fail(http_status.HTTP_400_BAD_REQUEST, "Ungültige Priorität")
    who, ip = actor(current, request)
    with db.session(write=True) as con:
        con.execute("UPDATE sla_policies SET first_response_minutes=?,work_target_minutes=?,"
                    "resolution_minutes=?,business_hours_only=?,business_start=?,business_end=?,"
                    "workdays=?,timezone=?,holidays=?,updated_at=?,updated_by=? WHERE priority_code=?",
                    (data.first_response_minutes, data.work_target_minutes, data.resolution_minutes,
                     int(data.business_hours_only), data.business_start, data.business_end,
                     json.dumps([d for d in data.workdays if 1 <= d <= 7]),
                     data.timezone[:60], json.dumps([d[:10] for d in data.holidays]),
                     db.now(), who, code))
        _audit(con, who, ip, "sla_policy_updated", "sla_policies", code,
               f"{data.first_response_minutes}/{data.work_target_minutes}/{data.resolution_minutes}",
               current.get("user_id"), "warning")
    return {"ok": True}


@sla_router.get("/overview")
def sla_overview(current: dict = Depends(security.require("sla.view"))):
    with db.session() as con:
        rows = db.rows(con, "SELECT st.*,i.incident_uid,i.title,i.status FROM sla_tracking st "
                            "JOIN incidents i ON i.id=st.incident_id ORDER BY st.resolution_due")
        items = []
        for row in rows:
            item = sla.status(con, int(row["incident_id"])) or dict(row)
            item["incident_uid"] = row["incident_uid"]
            item["title"] = row["title"]
            item["status"] = row["status"]
            items.append(item)
        summary = db.rows(con, "SELECT state,COUNT(*) n FROM sla_tracking GROUP BY state")
        return {"items": items, "summary": summary}


@sla_router.get("/incidents/{incident_id}")
def sla_incident(incident_id: int, current: dict = Depends(security.require("sla.view"))):
    with db.session() as con:
        _incident(con, incident_id)
        result = sla.status(con, incident_id)
        if not result:
            fail(http_status.HTTP_404_NOT_FOUND, "SLA nicht vorhanden")
        result["pauses"] = db.rows(con, "SELECT * FROM sla_pauses WHERE incident_id=? ORDER BY id",
                                   (incident_id,))
        result["escalations"] = db.rows(con, "SELECT * FROM sla_escalations WHERE incident_id=? ORDER BY id",
                                        (incident_id,))
        return result


class PauseData(BaseModel):
    reason: str = Field(min_length=5, max_length=500)


@sla_router.post("/incidents/{incident_id}/pause")
def pause_sla(incident_id: int, data: PauseData, request: Request,
              current: dict = Depends(security.require("sla.configure"))):
    who, ip = actor(current, request)
    with db.session(write=True) as con:
        row = _incident(con, incident_id)
        result = sla.pause(con, incident_id, data.reason, who)
        _audit(con, who, ip, "sla_pause_requested", "incidents", row["incident_uid"], data.reason,
               current.get("user_id"), "warning")
    return result


@sla_router.post("/incidents/{incident_id}/resume")
def resume_sla(incident_id: int, request: Request,
               current: dict = Depends(security.require("sla.configure"))):
    who, ip = actor(current, request)
    with db.session(write=True) as con:
        row = _incident(con, incident_id)
        result = sla.resume(con, incident_id, who)
        _audit(con, who, ip, "sla_resume_requested", "incidents", row["incident_uid"], "Fortsetzung",
               current.get("user_id"))
    return result


class ManualEscalation(BaseModel):
    reason: str = Field(min_length=5, max_length=1000)
    level: int = Field(default=1, ge=1, le=5)


@sla_router.post("/incidents/{incident_id}/escalate")
def manual_escalation(incident_id: int, data: ManualEscalation, request: Request,
                      current: dict = Depends(security.require("incidents.escalate"))):
    who, ip = actor(current, request)
    with db.session(write=True) as con:
        row = _incident(con, incident_id)
        con.execute("INSERT INTO sla_escalations(incident_id,level,trigger_type,reason,actor,ts) "
                    "VALUES(?,?,'manual',?,?,?)", (incident_id, data.level, data.reason, who, db.now()))
        con.execute("UPDATE incidents SET escalation_level=?,status='Eskaliert',updated_at=? WHERE id=?",
                    (data.level, db.now(), incident_id))
        _audit(con, who, ip, "incident_escalated_manually", "incidents", row["incident_uid"],
               f"Stufe {data.level}: {data.reason}", current.get("user_id"), "critical")
        incident_notifications.notify(
            con, "incident_escalated", f"Eskalation {row['incident_uid']}", data.reason,
            priority="critical", ref_type="incident", ref_id=row["incident_uid"],
            priority_code=str(row["priority_code"] or "P3"), incident_id=incident_id, actor=who)
    return {"ok": True, "level": data.level}


@sla_router.get("/escalation-rules")
def escalation_rules(current: dict = Depends(security.require("sla.view"))):
    with db.session() as con:
        return {"items": db.rows(con, "SELECT * FROM escalation_rules ORDER BY id")}


# ---------------------------------------------------------------------------
# Benachrichtigungsregeln und persönliche Einstellungen
# ---------------------------------------------------------------------------

class NotificationRuleData(BaseModel):
    name: str = Field(min_length=3, max_length=120)
    event_type: str = Field(min_length=3, max_length=60)
    priority_code: str = Field(default="", max_length=2)
    channels: list[str] = Field(default_factory=lambda: ["in_app"])
    recipients: list[str] = Field(default_factory=list)
    active: bool = True


@notification_router.get("/rules")
def notification_rules(current: dict = Depends(security.require("notifications.view"))):
    with db.session() as con:
        return {"items": db.rows(con, "SELECT * FROM notification_rules ORDER BY id")}


@notification_router.post("/rules", status_code=http_status.HTTP_201_CREATED)
def create_notification_rule(data: NotificationRuleData, request: Request,
                             current: dict = Depends(security.require("notifications.configure"))):
    if data.event_type not in incident_notifications.EVENT_TYPES:
        fail(http_status.HTTP_400_BAD_REQUEST, "Unbekannter Benachrichtigungstyp")
    who, ip = actor(current, request)
    with db.session(write=True) as con:
        con.execute("INSERT INTO notification_rules(name,event_type,priority_code,channels,recipients,"
                    "active,system,created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,0,?,?,?)",
                    (data.name, data.event_type, data.priority_code,
                     json.dumps([c for c in data.channels if c in ("in_app", "email")]),
                     json.dumps([r[:120] for r in data.recipients[:50]]), int(data.active),
                     who, db.now(), db.now()))
        _audit(con, who, ip, "notification_rule_created", "notification_rules", data.name,
               data.event_type, current.get("user_id"))
    return {"ok": True}


@notification_router.get("/settings")
def notification_settings(current: dict = Depends(security.require("notifications.view"))):
    with db.session() as con:
        return incident_notifications.get_settings(con, int(current["user_id"]))


class SettingsData(BaseModel):
    in_app: bool = True
    email: bool = False
    channels: list[str] = Field(default_factory=lambda: ["in_app"])


@notification_router.put("/settings")
def update_settings(data: SettingsData, current: dict = Depends(security.require("notifications.view"))):
    with db.session(write=True) as con:
        return incident_notifications.set_settings(con, int(current["user_id"]), data.in_app,
                                                   data.email, data.channels)


@notification_router.get("/notifications")
def notification_list(limit: int = 200, current: dict = Depends(security.require("notifications.view"))):
    with db.session() as con:
        return {"items": db.rows(con, "SELECT n.*,CASE WHEN nr.username IS NULL THEN 0 ELSE 1 END AS gelesen "
                                      "FROM notifications n LEFT JOIN notification_reads nr "
                                      "ON nr.notification_id=n.id AND nr.username=? "
                                      "ORDER BY n.id DESC LIMIT ?",
                                 (str(current.get("usr") or ""), integer(limit, 200, 1, 500)))}


@notification_router.get("/deliveries")
def deliveries(limit: int = 100, current: dict = Depends(security.require("notifications.view"))):
    with db.session() as con:
        return {"items": db.rows(con, "SELECT d.*,n.title,n.priority FROM notification_deliveries d "
                                      "JOIN notifications n ON n.id=d.notification_id "
                                      "ORDER BY d.id DESC LIMIT ?", (integer(limit, 100, 1, 500),))}


@notification_router.get("/stats")
def notification_stats(current: dict = Depends(security.require("notifications.view"))):
    with db.session() as con:
        return {"by_channel": db.rows(con, "SELECT channel,status,COUNT(*) n FROM notification_deliveries "
                                           "GROUP BY channel,status"),
                "dedup_suppressed": db.one(con, "SELECT COUNT(*) n FROM notification_dedup")["n"]}


# ---------------------------------------------------------------------------
# Incident-Berichte mit PDF/CSV/JSON-Export und Audit
# ---------------------------------------------------------------------------

@report_router.post("/incidents/{incident_id}/export")
def export_incident(incident_id: int, format: str = "pdf", request: Request = None,
                    current: dict = Depends(security.require("reports.export"))):
    if format not in ("pdf", "csv", "json"):
        fail(http_status.HTTP_400_BAD_REQUEST, "Ungültiges Exportformat")
    if not security.has_permission(current, "incidents.view") and \
            not security.has_permission(current, "reports.view"):
        fail(http_status.HTTP_403_FORBIDDEN, "Kein Zugriff auf Incident-Daten")
    who, ip = actor(current, request)
    with db.session(write=True) as con:
        incident = _incident(con, incident_id)
        uid = str(incident["incident_uid"])
        events = db.rows(con, "SELECT e.event_uid,e.ts,e.event_type,e.severity,e.title FROM events e "
                              "JOIN incident_events ie ON ie.event_id=e.id WHERE ie.incident_id=? "
                              "ORDER BY e.ts LIMIT ?", (incident_id, config.INCIDENT_REPORT_MAX_ROWS))
        actions = db.rows(con, "SELECT ts,author,action,result,owner,status FROM incident_actions "
                               "WHERE incident_id=? ORDER BY ts", (incident_id,))
        timeline = db.rows(con, "SELECT ts,actor,action,detail FROM audit_log WHERE entity='incidents' "
                                "AND entity_id=? ORDER BY ts", (uid,))
        payload = {
            "incident_uid": uid, "title": incident["title"], "status": incident["status"],
            "severity": incident["severity"], "priority": incident["priority_code"],
            "detected_at": incident["detected_at"], "created_at": incident["created_at"],
            "closed_at": incident["closed_at"], "assigned_to": incident["assigned_to"],
            "assigned_team": incident["assigned_team"], "systems": incident["systems"],
            "ips": incident["ips"], "category": incident["category"], "cause": incident["cause"],
            "impact": incident["impact"], "resolution": incident["resolution"],
            "final_report": incident["final_report"], "actions": [dict(a) for a in actions],
            "events": [dict(e) for e in events], "audit": [dict(a) for a in timeline],
        }
        if format == "json":
            content = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
            media = "application/json; charset=utf-8"
            extension = "json"
        elif format == "csv":
            out = io.StringIO()
            writer = csv.writer(out)
            writer.writerow(["Feld", "Wert"])
            for key in ("incident_uid", "title", "status", "severity", "priority", "detected_at",
                        "created_at", "closed_at", "assigned_to", "assigned_team", "systems", "ips",
                        "category", "cause", "impact", "resolution", "final_report"):
                writer.writerow([key, str(payload.get(key) or "")[:2000]])
            writer.writerow(["events", len(events)])
            writer.writerow(["actions", len(actions)])
            content = out.getvalue().encode("utf-8-sig")
            media = "text/csv; charset=utf-8"
            extension = "csv"
        else:
            sections = [
                ("Übersicht", [[k, str(payload.get(k) or "")[:120]] for k in (
                    "incident_uid", "title", "status", "severity", "priority", "detected_at",
                    "created_at", "closed_at", "assigned_to", "assigned_team")]),
                ("Systeme und Auswirkung", [[k, str(payload.get(k) or "")[:120]] for k in (
                    "systems", "ips", "category", "cause", "impact", "resolution")]),
                ("Maßnahmen", [[str(a.get("ts") or ""), str(a.get("author") or ""),
                                str(a.get("action") or "")[:80], str(a.get("status") or "")]
                               for a in actions] +
                               ([["—", "—", "Keine Maßnahmen dokumentiert", "—"]] if not actions else [])),
                ("Ereignisse", [[str(e.get("ts") or ""), str(e.get("event_type") or ""),
                                 str(e.get("title") or "")[:80], str(e.get("severity") or "")]
                                for e in events] +
                                ([["—", "—", "Keine Ereignisse verknüpft", "—"]] if not events else [])),
                ("Abschlussbericht", [str(incident["final_report"] or "Noch kein Abschlussbericht vorhanden")]),
            ]
            content = build_pdf(f"Incident-Bericht {uid}", incident["title"][:200], sections)
            media = "application/pdf"
            extension = "pdf"
        sha = hashlib.sha256(content).hexdigest()
        con.execute("INSERT INTO incident_reports(incident_id,format,created_by,created_at,sha256,size_bytes) "
                    "VALUES(?,?,?,?,?,?)", (incident_id, format, who, db.now(), sha, len(content)))
        _audit(con, who, ip, "incident_report_exported", "incidents", uid,
               f"{format}; sha256={sha[:16]}; {len(content)} Bytes", current.get("user_id"),
               "warning")
    filename = f"incident-{uid}.{extension}"
    return Response(content=content, media_type=media,
                    headers={"Content-Disposition": f'attachment; filename="{filename}"',
                             "X-Report-Sha256": sha})


@report_router.get("/")
def report_history_all(limit: int = 200, current: dict = Depends(security.require("reports.view"))):
    with db.session() as con:
        return {"items": db.rows(con, "SELECT r.*,i.incident_uid FROM incident_reports r "
                                      "JOIN incidents i ON i.id=r.incident_id "
                                      "ORDER BY r.id DESC LIMIT ?", (integer(limit, 200, 1, 500),))}


@report_router.get("/incidents/{incident_id}/history")
def report_history(incident_id: int, current: dict = Depends(security.require("reports.view"))):
    with db.session() as con:
        _incident(con, incident_id)
        return {"items": db.rows(con, "SELECT * FROM incident_reports WHERE incident_id=? ORDER BY id DESC",
                                 (incident_id,))}
