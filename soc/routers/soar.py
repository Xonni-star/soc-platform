"""SOAR-Verwaltung, Freigaben und Aktivitätsprotokoll."""
from __future__ import annotations

import json

from fastapi import APIRouter, Depends, Request, status as http_status
from pydantic import BaseModel

from .. import db, security, soar as soar_core
from ..api_helpers import actor, fail, integer

router = APIRouter(prefix="/api/soar", tags=["soar"])


class RuleData(BaseModel):
    id: str
    name: str
    description: str = ""
    enabled: bool = True
    trigger: dict
    actions: list


class RuleToggle(BaseModel):
    enabled: bool


class Decision(BaseModel):
    reason: str = ""


@router.get("/rules")
def rules(user: dict = Depends(security.require("soar.read"))):
    with db.session() as con:
        return {"items": db.rows(con, "SELECT * FROM soar_rules ORDER BY created_at,id")}


@router.post("/rules", status_code=http_status.HTTP_201_CREATED)
def add_rule(data: RuleData, request: Request, user: dict = Depends(security.require("soar.write"))):
    who, ip = actor(user, request)
    with db.session(write=True) as con:
        con.execute("INSERT OR REPLACE INTO soar_rules(id,name,description,enabled,trigger,actions,"
                    "created_by,created_at) VALUES(?,?,?,?,?,?,?,?)",
                    (data.id.strip(), data.name[:160], data.description[:500], int(data.enabled),
                     json.dumps(data.trigger), json.dumps(data.actions), who, db.now()))
        db.audit(con, who, "soar_rule_saved", "soar_rules", data.id, data.name[:120], user["user_id"], ip,
                 "warning")
    return {"ok": True}


@router.put("/rules/{rule_id}/enabled")
def toggle(rule_id: str, data: RuleToggle, request: Request,
           user: dict = Depends(security.require("soar.write"))):
    who, ip = actor(user, request)
    enabled = int(data.enabled)
    with db.session(write=True) as con:
        con.execute("UPDATE soar_rules SET enabled=? WHERE id=?", (enabled, rule_id))
        db.audit(con, who, "soar_rule_toggle", "soar_rules", rule_id, str(bool(enabled)),
                 user["user_id"], ip, "warning")
    return {"ok": True, "enabled": bool(enabled)}


@router.get("/executions")
def executions(status: str = "", limit: int = 200,
               user: dict = Depends(security.require("soar.read"))):
    clauses, args = ["1=1"], []
    if status:
        clauses.append("status=?"); args.append(status)
    with db.session() as con:
        rows = db.rows(con, "SELECT * FROM soar_executions WHERE " + " AND ".join(clauses) +
                       " ORDER BY id DESC LIMIT ?", (*args, integer(limit, 200, 1, 1000)))
    return {"items": rows}


@router.post("/executions/{execution_id}/approve")
def approve(execution_id: int, data: Decision, request: Request,
            user: dict = Depends(security.require("soar.approve"))):
    who, ip = actor(user, request)
    with db.session(write=True) as con:
        ok, message = soar_core.approve(con, execution_id, who, True)
        con.commit()
        if ok:
            db.audit(con, who, "soar_approval_granted", "soar_executions", execution_id,
                     data.reason[:300], user["user_id"], ip, "warning")
    if not ok:
        fail(http_status.HTTP_400_BAD_REQUEST, message)
    return {"ok": True, "message": message}


@router.post("/executions/{execution_id}/deny")
def deny(execution_id: int, data: Decision, request: Request,
         user: dict = Depends(security.require("soar.approve"))):
    who, ip = actor(user, request)
    with db.session(write=True) as con:
        ok, message = soar_core.approve(con, execution_id, who, False)
        con.commit()
        if ok:
            db.audit(con, who, "soar_approval_denied", "soar_executions", execution_id,
                     data.reason[:300], user["user_id"], ip)
    if not ok:
        fail(http_status.HTTP_400_BAD_REQUEST, message)
    return {"ok": True, "message": message}


@router.get("/stats")
def stats(user: dict = Depends(security.require("soar.read"))):
    with db.session() as con:
        return {
            "rules": db.one(con, "SELECT COUNT(*) AS n FROM soar_rules WHERE enabled=1")["n"],
            "executed": db.one(con, "SELECT COUNT(*) AS n FROM soar_executions WHERE status='executed'")["n"],
            "pending": db.one(con, "SELECT COUNT(*) AS n FROM soar_executions "
                                   "WHERE status='pending_approval'")["n"],
            "by_action": db.rows(con, "SELECT action, COUNT(*) AS n FROM soar_executions GROUP BY action"),
        }
