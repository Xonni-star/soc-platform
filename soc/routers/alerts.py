"""Alarmzentrale: Alarme bestätigen, zuweisen und auflösen."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request, status as http_status
from pydantic import BaseModel

from .. import detection, db, security
from ..api_helpers import actor, fail, integer

router = APIRouter(prefix="/api/alerts", tags=["alerts"])


class AlertAction(BaseModel):
    assignee: str = ""


@router.get("")
def list_alerts(severity: str = "", status: str = "", q: str = "", limit: int = 100,
                offset: int = 0, user: dict = Depends(security.require("alerts.read"))):
    clauses, args = ["1=1"], []
    if severity:
        clauses.append("severity=?"); args.append(severity)
    if status:
        clauses.append("status=?"); args.append(status)
    if q:
        clauses.append("(title LIKE ? OR alert_uid LIKE ? OR description LIKE ?)")
        args.extend([f"%{q}%"] * 3)
    where = " WHERE " + " AND ".join(clauses)
    with db.session() as con:
        total = con.execute("SELECT COUNT(*) FROM alerts" + where, args).fetchone()[0]
        rows = db.rows(con, "SELECT * FROM alerts" + where + " ORDER BY id DESC LIMIT ? OFFSET ?",
                       (*args, integer(limit, 100, 1, 500), integer(offset, 0, 0)))
    return {"total": total, "items": rows, "statuses": detection.ALERT_STATUSES}


@router.get("/{alert_id}")
def get_alert(alert_id: int, user: dict = Depends(security.require("alerts.read"))):
    with db.session() as con:
        row = db.one(con, "SELECT * FROM alerts WHERE id=?", (alert_id,))
        if not row:
            fail(http_status.HTTP_404_NOT_FOUND, "Alarm nicht gefunden")
        row["event"] = db.one(con, "SELECT * FROM events WHERE id=?", (row["event_id"],))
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


def _set_status(alert_id: int, new_status: str, request: Request, user: dict):
    who, ip = actor(user, request)
    with db.session(write=True) as con:
        if not db.one(con, "SELECT 1 FROM alerts WHERE id=?", (alert_id,)):
            fail(http_status.HTTP_404_NOT_FOUND, "Alarm nicht gefunden")
        con.execute("UPDATE alerts SET status=? WHERE id=?", (new_status, alert_id))
        db.audit(con, who, "alert_status", "alerts", alert_id, new_status, user["user_id"], ip)
    return {"ok": True, "status": new_status}
