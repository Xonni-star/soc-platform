"""Alarmzentrale: Dedup, Gruppierung, Suppression, Eskalation und Lifecycle."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Request, status as http_status
from pydantic import BaseModel, ConfigDict, Field

from .. import db, detection, notifications, security
from ..api_helpers import actor, fail, integer

router = APIRouter(prefix="/api/alerts", tags=["alerts"])


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AlertAction(StrictModel):
    assignee: str = Field(default="", max_length=120)


class ReasonAction(StrictModel):
    reason: str = Field(default="", max_length=500)


class SuppressAction(StrictModel):
    minutes: int = Field(default=60, ge=1, le=10080)
    reason: str = Field(default="", max_length=500)


@router.get("")
def list_alerts(severity: str = "", status: str = "", q: str = "", group_key: str = "",
                false_positive: str = "", limit: int = 100, offset: int = 0,
                user: dict = Depends(security.require("alerts.read"))):
    clauses, args = ["1=1"], []
    if severity:
        clauses.append("severity=?"); args.append(severity)
    if status:
        clauses.append("status=?"); args.append(status)
    if group_key:
        clauses.append("group_key=?"); args.append(group_key[:300])
    if false_positive == "only":
        clauses.append("false_positive=1")
    elif false_positive == "exclude":
        clauses.append("false_positive=0")
    if q:
        clauses.append("(title LIKE ? OR alert_uid LIKE ? OR description LIKE ? OR reason LIKE ?)")
        args.extend([f"%{q}%"] * 4)
    where = " WHERE " + " AND ".join(clauses)
    with db.session() as con:
        total = con.execute("SELECT COUNT(*) FROM alerts" + where, args).fetchone()[0]
        rows = db.rows(con, "SELECT * FROM alerts" + where +
                       " ORDER BY priority DESC, id DESC LIMIT ? OFFSET ?",
                       (*args, integer(limit, 100, 1, 500), integer(offset, 0, 0)))
    return {"total": total, "items": rows, "statuses": detection.ALERT_STATUSES}


@router.get("/groups")
def alert_groups(user: dict = Depends(security.require("alerts.read"))):
    """Gruppierte Alarme aus echten Dedup-Schlüsseln (keine erfundenen-cluster)."""
    with db.session() as con:
        rows = db.rows(con,
            "SELECT group_key,dedup_key,rule_id,severity,COUNT(*) AS count,"
            "SUM(occurrences) AS occurrences,MAX(priority) AS max_priority,MAX(ts) AS last_seen "
            "FROM alerts GROUP BY group_key,dedup_key,rule_id,severity "
            "ORDER BY max_priority DESC, occurrences DESC LIMIT 100")
    return {"items": rows, "total": len(rows)}


@router.get("/{alert_id}")
def get_alert(alert_id: int, user: dict = Depends(security.require("alerts.read"))):
    with db.session() as con:
        row = db.one(con, "SELECT * FROM alerts WHERE id=?", (alert_id,))
        if not row:
            fail(http_status.HTTP_404_NOT_FOUND, "Alarm nicht gefunden")
        row["event"] = db.one(con, "SELECT * FROM events WHERE id=?", (row["event_id"],))
        try:
            row["event_ids"] = json.loads(row.get("event_ids") or "[]")
        except ValueError:
            row["event_ids"] = []
        row["related_alerts"] = db.rows(
            con, "SELECT id,alert_uid,title,severity,status,occurrences FROM alerts "
                 "WHERE group_key=? AND id!=? ORDER BY id DESC LIMIT 20", (row["group_key"], alert_id))
        row["correlated"] = db.one(
            con, "SELECT corr_uid,scenario,title,description FROM correlation_results "
                 "WHERE corr_uid=?", (row["correlation_id"],)) if row["correlation_id"] else None
    return row


@router.post("/{alert_id}/ack")
def ack_alert(alert_id: int, request: Request, user: dict = Depends(security.require("alerts.manage"))):
    return _set_status(alert_id, "acknowledged", request, user)


@router.post("/{alert_id}/assign")
def assign_alert(alert_id: int, data: AlertAction, request: Request,
                 user: dict = Depends(security.require("alerts.manage"))):
    who, ip = actor(user, request)
    with db.session(write=True) as con:
        if not db.one(con, "SELECT 1 FROM alerts WHERE id=?", (alert_id,)):
            fail(http_status.HTTP_404_NOT_FOUND, "Alarm nicht gefunden")
        con.execute("UPDATE alerts SET assignee=?, status='in_progress' WHERE id=?",
                    (data.assignee[:120], alert_id))
        db.audit(con, who, "alert_assigned", "alerts", alert_id, data.assignee[:120], user["user_id"], ip)
    return {"ok": True}


@router.post("/{alert_id}/resolve")
def resolve_alert(alert_id: int, request: Request, user: dict = Depends(security.require("alerts.manage"))):
    return _set_status(alert_id, "resolved", request, user)


@router.post("/{alert_id}/false-positive")
def mark_false_positive(alert_id: int, data: ReasonAction, request: Request,
                        user: dict = Depends(security.require("alerts.manage"))):
    who, ip = actor(user, request)
    with db.session(write=True) as con:
        row = db.one(con, "SELECT alert_uid FROM alerts WHERE id=?", (alert_id,))
        if not row:
            fail(http_status.HTTP_404_NOT_FOUND, "Alarm nicht gefunden")
        con.execute("UPDATE alerts SET false_positive=1,status='resolved',reason=? WHERE id=?",
                    (("False Positive: " + data.reason)[:500], alert_id))
        db.audit(con, who, "alert_false_positive", "alerts", row["alert_uid"],
                 data.reason[:400], user["user_id"], ip, "warning")
    return {"ok": True, "status": "resolved", "false_positive": True}


@router.post("/{alert_id}/suppress")
def suppress_alert(alert_id: int, data: SuppressAction, request: Request,
                   user: dict = Depends(security.require("alerts.manage"))):
    who, ip = actor(user, request)
    until = (datetime.now(timezone.utc) + timedelta(minutes=data.minutes)).isoformat(timespec="seconds")
    with db.session(write=True) as con:
        row = db.one(con, "SELECT alert_uid,dedup_key FROM alerts WHERE id=?", (alert_id,))
        if not row:
            fail(http_status.HTTP_404_NOT_FOUND, "Alarm nicht gefunden")
        con.execute("UPDATE alerts SET suppressed_until=?,reason=? WHERE id=?",
                    (until, ("Suppression: " + data.reason)[:500], alert_id))
        db.audit(con, who, "alert_suppressed", "alerts", row["alert_uid"],
                 f"{data.minutes} min; {data.reason[:200]}", user["user_id"], ip, "warning")
    return {"ok": True, "suppressed_until": until}


@router.post("/{alert_id}/escalate")
def escalate_alert(alert_id: int, data: ReasonAction, request: Request,
                   user: dict = Depends(security.require("alerts.manage"))):
    who, ip = actor(user, request)
    with db.session(write=True) as con:
        row = db.one(con, "SELECT alert_uid,title,priority,severity FROM alerts WHERE id=?", (alert_id,))
        if not row:
            fail(http_status.HTTP_404_NOT_FOUND, "Alarm nicht gefunden")
        now = db.now()
        con.execute("UPDATE alerts SET escalated_at=?,priority=priority+20,status='acknowledged',reason=? "
                    "WHERE id=?", (now, ("Eskaliert: " + data.reason)[:500], alert_id))
        notifications.create(con, f"Eskalation: {row['title']}", data.reason[:400] or "Alarm eskaliert",
                             priority=row["severity"] if row["severity"] in notifications.PRIORITIES
                             else "high", ref_type="alert", ref_id=row["alert_uid"])
        db.audit(con, who, "alert_escalated", "alerts", row["alert_uid"],
                 data.reason[:400], user["user_id"], ip, "critical")
    return {"ok": True, "escalated_at": now}


def _set_status(alert_id: int, new_status: str, request: Request, user: dict):
    who, ip = actor(user, request)
    with db.session(write=True) as con:
        if not db.one(con, "SELECT 1 FROM alerts WHERE id=?", (alert_id,)):
            fail(http_status.HTTP_404_NOT_FOUND, "Alarm nicht gefunden")
        con.execute("UPDATE alerts SET status=? WHERE id=?", (new_status, alert_id))
        db.audit(con, who, "alert_status", "alerts", alert_id, new_status, user["user_id"], ip)
    return {"ok": True, "status": new_status}
