"""Incident Management inklusive Detailansicht, Workflow und Beweissicherung."""
from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, Request, status as http_status
from pydantic import BaseModel

from .. import db, detection, notifications, security
from ..api_helpers import actor, fail, integer

router = APIRouter(prefix="/api/incidents", tags=["incidents"])


class IncidentCreate(BaseModel):
    title: str
    description: str = ""
    severity: str = "medium"
    category: str = ""
    systems: str = ""
    ips: str = ""


class IncidentPatch(BaseModel):
    title: str | None = None
    description: str | None = None
    severity: str | None = None
    category: str | None = None
    assigned_to: str | None = None
    systems: str | None = None
    ips: str | None = None


class StatusChange(BaseModel):
    status: str
    reason: str = ""


class TextData(BaseModel):
    text: str


class EvidenceData(BaseModel):
    name: str
    content: str


class ActionData(BaseModel):
    action: str
    result: str = ""


class ReportData(BaseModel):
    final_report: str


class AssignData(BaseModel):
    username: str


def _require_incident(con, incident_id: int):
    if not db.one(con, "SELECT 1 FROM incidents WHERE id=?", (incident_id,)):
        fail(http_status.HTTP_404_NOT_FOUND, "Incident nicht gefunden")


@router.get("")
def list_incidents(status: str = "", severity: str = "", q: str = "", assigned: str = "",
                   from_date: str = "", limit: int = 100, offset: int = 0,
                   user: dict = Depends(security.require("incidents.read"))):
    clauses, args = ["1=1"], []
    if status:
        clauses.append("status=?"); args.append(status)
    if severity:
        clauses.append("severity=?"); args.append(severity)
    if assigned:
        clauses.append("assigned_to=?"); args.append(assigned)
    if q:
        clauses.append("(title LIKE ? OR incident_uid LIKE ? OR description LIKE ?)")
        args.extend([f"%{q}%"] * 3)
    if from_date:
        clauses.append("detected_at>=?"); args.append(from_date)
    where = " WHERE " + " AND ".join(clauses)
    with db.session() as con:
        total = con.execute("SELECT COUNT(*) FROM incidents" + where, args).fetchone()[0]
        rows = db.rows(con, "SELECT * FROM incidents" + where +
                       " ORDER BY id DESC LIMIT ? OFFSET ?",
                       (*args, integer(limit, 100, 1, 500), integer(offset, 0, 0)))
    return {"total": total, "items": rows, "statuses": detection.INCIDENT_STATUSES}


@router.post("", status_code=http_status.HTTP_201_CREATED)
def create_incident(data: IncidentCreate, request: Request,
                    user: dict = Depends(security.require("incidents.create"))):
    who, ip = actor(user, request)
    import uuid
    uid = "INC-" + uuid.uuid4().hex[:10].upper()
    with db.session(write=True) as con:
        con.execute(
            "INSERT INTO incidents(incident_uid,title,description,severity,category,status,detected_at,"
            "created_at,updated_at,systems,ips) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (uid, data.title[:200], data.description[:2000], data.severity, data.category[:80],
             "Neu", db.now(), db.now(), db.now(), data.systems[:300], data.ips[:200]))
        rid = con.execute("SELECT last_insert_rowid()").fetchone()[0]
        con.execute("INSERT INTO incident_actions(incident_id,ts,author,action,result) VALUES(?,?,?,?,?)",
                    (rid, db.now(), who, "incident_created", "Manuell angelegt"))
        con.execute("INSERT INTO incident_status_history(incident_id,from_status,to_status,reason,actor,ts) "
                    "VALUES(?,?,?,?,?,?)", (rid, "", "Neu", "Manuell angelegt", who, db.now()))
        con.execute("UPDATE incidents SET priority_code=?,priority_source='manual',last_activity_at=? WHERE id=?",
                    ({"critical": "P1", "high": "P2", "medium": "P3", "low": "P4"}.get(data.severity, "P3"),
                     db.now(), rid))
        db.audit(con, who, "incident_created", "incidents", uid, data.title[:200], user["user_id"], ip)
        priority = data.severity if data.severity in notifications.PRIORITIES else "medium"
        notifications.create(con, f"Neuer Incident {uid}", data.title[:200], priority=priority,
                             ref_type="incident", ref_id=uid)
        from .. import incident_notifications, sla
        code = db.one(con, "SELECT priority_code FROM incidents WHERE id=?", (rid,))["priority_code"]
        sla.start(con, rid, code, who)
        incident_notifications.notify(
            con, "incident_created", f"Neuer Incident {uid}", data.title[:300], priority=priority,
            ref_type="incident", ref_id=uid, priority_code=code, incident_id=rid, actor=who)
    return {"ok": True, "id": rid, "incident_uid": uid}


@router.get("/{incident_id}")
def get_incident(incident_id: int, user: dict = Depends(security.require("incidents.read"))):
    with db.session() as con:
        row = db.one(con, "SELECT * FROM incidents WHERE id=?", (incident_id,))
        if not row:
            fail(http_status.HTTP_404_NOT_FOUND, "Incident nicht gefunden")
        row["events"] = db.rows(con,
            "SELECT e.* FROM events e JOIN incident_events ie ON ie.event_id=e.id WHERE ie.incident_id=? "
            "ORDER BY e.ts DESC LIMIT 100", (incident_id,))
        row["comments"] = db.rows(con, "SELECT * FROM incident_comments WHERE incident_id=? ORDER BY id",
                                  (incident_id,))
        row["evidence"] = db.rows(con, "SELECT id,ts,author,name,length(content) AS size FROM incident_evidence "
                                       "WHERE incident_id=? ORDER BY id", (incident_id,))
        row["actions"] = db.rows(con, "SELECT * FROM incident_actions WHERE incident_id=? ORDER BY id",
                                 (incident_id,))
        row["escalations"] = db.rows(con, "SELECT * FROM incident_escalations WHERE incident_id=? ORDER BY id",
                                     (incident_id,))
        row["alerts"] = db.rows(con, "SELECT a.alert_uid,a.title,a.severity,a.status FROM alerts a "
                                     "JOIN events e ON e.id=a.event_id JOIN incident_events ie ON ie.event_id=e.id "
                                     "WHERE ie.incident_id=?", (incident_id,))
    return row


@router.put("/{incident_id}")
def update_incident(incident_id: int, data: IncidentPatch, request: Request,
                    user: dict = Depends(security.require("incidents.update"))):
    who, ip = actor(user, request)
    payload = {k: v for k, v in data.model_dump(exclude_unset=True).items() if v is not None}
    allowed = {"title", "description", "severity", "category", "assigned_to", "systems", "ips"}
    payload = {k: v for k, v in payload.items() if k in allowed}
    if not payload:
        fail(http_status.HTTP_400_BAD_REQUEST, "Keine Änderungen übermittelt")
    with db.session(write=True) as con:
        if not db.one(con, "SELECT 1 FROM incidents WHERE id=?", (incident_id,)):
            fail(http_status.HTTP_404_NOT_FOUND, "Incident nicht gefunden")
        con.execute("UPDATE incidents SET " + ",".join(f"{k}=?" for k in payload) +
                    ",updated_at=? WHERE id=?", (*[str(v)[:2000] for v in payload.values()], db.now(), incident_id))
        db.audit(con, who, "incident_updated", "incidents", incident_id,
                 ",".join(payload.keys()), user["user_id"], ip)
    return {"ok": True}


@router.post("/{incident_id}/status")
def change_status(incident_id: int, data: StatusChange, request: Request,
                  user: dict = Depends(security.current_user)):
    who, ip = actor(user, request)
    if data.status not in detection.INCIDENT_STATUSES and \
            data.status not in detection.LEGACY_INCIDENT_STATUSES:
        fail(http_status.HTTP_400_BAD_REQUEST, "Ungültiger Incident-Status")
    needed = ("incidents.resolve" if data.status in ("Gelöst", "Geschlossen")
              else "incidents.escalate" if data.status == "Eskaliert" else "incidents.update")
    if not security.has_permission(user["role"], needed):
        fail(http_status.HTTP_403_FORBIDDEN, f"Berechtigung '{needed}' fehlt")
    with db.session(write=True) as con:
        row = db.one(con, "SELECT status,incident_uid,assigned_to FROM incidents WHERE id=?", (incident_id,))
        if not row:
            fail(http_status.HTTP_404_NOT_FOUND, "Incident nicht gefunden")
        old = row["status"]
        closed = db.now() if data.status in ("Gelöst", "Geschlossen") else None
        con.execute("UPDATE incidents SET status=?, updated_at=?, closed_at=? WHERE id=?",
                    (data.status, db.now(), closed, incident_id))
        if old != data.status:
            con.execute("INSERT INTO incident_escalations(incident_id,ts,author,from_status,to_status,reason) "
                        "VALUES(?,?,?,?,?,?)",
                        (incident_id, db.now(), who, old, data.status, data.reason[:500]))
        con.execute("INSERT INTO incident_actions(incident_id,ts,author,action,result) VALUES(?,?,?,?,?)",
                    (incident_id, db.now(), who, "status_changed", f"{old} → {data.status}"))
        db.audit(con, who, "incident_status", "incidents", row["incident_uid"],
                 f"{old} → {data.status}", user["user_id"], ip,
                 "warning" if data.status == "Eskaliert" else "info")
        if old != data.status:
            if data.status == "Eskaliert":
                notifications.create(
                    con, f"Eskalation: {row['incident_uid']}",
                    f"{who} hat {row['incident_uid']} von {old} nach {data.status} eskaliert. "
                    f"Grund: {data.reason[:240] or 'kein Grund angegeben'}",
                    priority="critical", ref_type="incident", ref_id=row["incident_uid"])
            elif row["assigned_to"]:
                notifications.create(
                    con, f"Statusänderung: {row['incident_uid']}",
                    f"{row['incident_uid']}: {old} → {data.status}",
                    recipient=row["assigned_to"], priority="info",
                    ref_type="incident", ref_id=row["incident_uid"])
    return {"ok": True, "status": data.status}


@router.post("/{incident_id}/assign")
def assign(incident_id: int, data: AssignData, request: Request,
           user: dict = Depends(security.require("incidents.assign"))):
    who, ip = actor(user, request)
    with db.session(write=True) as con:
        _require_incident(con, incident_id)
        incident = db.one(con, "SELECT incident_uid FROM incidents WHERE id=?", (incident_id,))
        target = db.one(con, "SELECT username,role,mfa_enabled FROM users WHERE username=? COLLATE NOCASE",
                        (data.username.strip(),))
        if not target or not target["mfa_enabled"]:
            fail(http_status.HTTP_400_BAD_REQUEST,
                 "Analyst nicht gefunden oder ohne aktivierte MFA – Zuweisung verweigert")
        if not security.has_permission(target["role"], "incidents.update"):
            fail(http_status.HTTP_400_BAD_REQUEST, "Benutzer darf keine Incidents bearbeiten")
        con.execute("UPDATE incidents SET assigned_to=?, updated_at=? WHERE id=?",
                    (target["username"], db.now(), incident_id))
        con.execute("INSERT INTO incident_actions(incident_id,ts,author,action,result) VALUES(?,?,?,?,?)",
                    (incident_id, db.now(), who, "assigned", target["username"]))
        db.audit(con, who, "incident_assigned", "incidents", incident_id, target["username"],
                 user["user_id"], ip)
        notifications.create(
            con, f"Zugewiesener Incident: {incident['incident_uid']}",
            f"{who} hat {incident['incident_uid']} Ihnen zugewiesen.",
            recipient=target["username"], priority="medium",
            ref_type="incident", ref_id=incident["incident_uid"])
    return {"ok": True}


@router.post("/{incident_id}/comments", status_code=http_status.HTTP_201_CREATED)
def add_comment(incident_id: int, data: TextData, request: Request,
                user: dict = Depends(security.require("incidents.update"))):
    who, ip = actor(user, request)
    with db.session(write=True) as con:
        _require_incident(con, incident_id)
        con.execute("INSERT INTO incident_comments(incident_id,ts,author,text) VALUES(?,?,?,?)",
                    (incident_id, db.now(), who, data.text[:4000]))
        db.audit(con, who, "incident_comment", "incidents", incident_id, data.text[:160],
                 user["user_id"], ip)
    return {"ok": True}


@router.post("/{incident_id}/evidence", status_code=http_status.HTTP_201_CREATED)
def add_evidence(incident_id: int, data: EvidenceData, request: Request,
                 user: dict = Depends(security.require("incidents.update"))):
    who, ip = actor(user, request)
    with db.session(write=True) as con:
        _require_incident(con, incident_id)
        con.execute("INSERT INTO incident_evidence(incident_id,ts,author,name,content) VALUES(?,?,?,?,?)",
                    (incident_id, db.now(), who, data.name[:200], data.content[:20000]))
        db.audit(con, who, "incident_evidence_added", "incidents", incident_id, data.name[:160],
                 user["user_id"], ip, "warning")
    return {"ok": True}


@router.delete("/{incident_id}/evidence/{evidence_id}")
def delete_evidence(incident_id: int, evidence_id: int, request: Request,
                    user: dict = Depends(security.require("incidents.delete_evidence"))):
    who, ip = actor(user, request)
    with db.session(write=True) as con:
        _require_incident(con, incident_id)
        con.execute("DELETE FROM incident_evidence WHERE id=? AND incident_id=?", (evidence_id, incident_id))
        db.audit(con, who, "incident_evidence_deleted", "incidents", incident_id, str(evidence_id),
                 user["user_id"], ip, "warning")
    return {"ok": True}


@router.post("/{incident_id}/actions", status_code=http_status.HTTP_201_CREATED)
def add_action(incident_id: int, data: ActionData, request: Request,
               user: dict = Depends(security.require("incidents.update"))):
    who, ip = actor(user, request)
    with db.session(write=True) as con:
        _require_incident(con, incident_id)
        con.execute("INSERT INTO incident_actions(incident_id,ts,author,action,result) VALUES(?,?,?,?,?)",
                    (incident_id, db.now(), who, data.action[:200], data.result[:1000]))
        db.audit(con, who, "incident_action", "incidents", incident_id, data.action[:160],
                 user["user_id"], ip)
    return {"ok": True}


@router.post("/{incident_id}/escalate", status_code=http_status.HTTP_201_CREATED)
def escalate(incident_id: int, data: TextData, request: Request,
             user: dict = Depends(security.require("incidents.escalate"))):
    who, ip = actor(user, request)
    with db.session(write=True) as con:
        row = db.one(con, "SELECT status,incident_uid FROM incidents WHERE id=?", (incident_id,))
        if not row:
            fail(http_status.HTTP_404_NOT_FOUND, "Incident nicht gefunden")
        con.execute("INSERT INTO incident_escalations(incident_id,ts,author,from_status,to_status,reason) "
                    "VALUES(?,?,?,?,?,?)",
                    (incident_id, db.now(), who, row["status"], "Eskaliert", data.text[:500]))
        con.execute("UPDATE incidents SET status='Eskaliert', updated_at=? WHERE id=?", (db.now(), incident_id))
        db.audit(con, who, "incident_escalated", "incidents", incident_id, data.text[:160],
                 user["user_id"], ip, "warning")
        notifications.create(
            con, f"Eskalation: {row['incident_uid']}",
            f"{who} hat {row['incident_uid']} eskaliert. Grund: {data.text[:240] or 'kein Grund angegeben'}",
            priority="critical", ref_type="incident", ref_id=row["incident_uid"])
    return {"ok": True}


@router.put("/{incident_id}/report")
def set_report(incident_id: int, data: ReportData, request: Request,
               user: dict = Depends(security.require("incidents.resolve"))):
    who, ip = actor(user, request)
    with db.session(write=True) as con:
        _require_incident(con, incident_id)
        con.execute("UPDATE incidents SET final_report=?, updated_at=? WHERE id=?",
                    (data.final_report[:20000], db.now(), incident_id))
        db.audit(con, who, "incident_report", "incidents", incident_id,
                 "Abschlussbericht gespeichert", user["user_id"], ip)
    return {"ok": True}
