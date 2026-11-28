"""Endpoint Security: registrierte Endgeräte und deren Sicherheitsstatus."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Request, status as http_status
from pydantic import BaseModel

from .. import db, security
from ..api_helpers import actor, fail

router = APIRouter(prefix="/api/endpoints", tags=["endpoints"])


class EndpointData(BaseModel):
    id: str
    name: str
    os: str = ""
    ip: str = ""
    mac: str = ""
    owner: str = ""
    criticality: str = "medium"
    agent_version: str = ""


class EndpointPatch(BaseModel):
    status: str | None = None
    os: str | None = None
    owner: str | None = None
    criticality: str | None = None
    agent_version: str | None = None


@router.get("")
def list_endpoints(user: dict = Depends(security.require("endpoints.read"))):
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat(timespec="seconds")
    with db.session() as con:
        rows = db.rows(con, "SELECT * FROM assets WHERE type='endpoint' ORDER BY name")
        for row in rows:
            row["incidents"] = db.rows(con,
                "SELECT i.incident_uid,i.status,i.title FROM incidents i JOIN incident_events ie "
                "ON ie.incident_id=i.id JOIN events e ON e.id=ie.event_id WHERE e.src_ip=? OR e.dst_ip=? "
                "ORDER BY i.id DESC LIMIT 5", (row["ip"], row["ip"]))
            row["events_24h"] = db.one(con, "SELECT COUNT(*) AS n FROM events WHERE ts>=? "
                                            "AND (src_ip=? OR dst_ip=?)",
                                       (cutoff, row["ip"], row["ip"]))["n"]
    return {"items": rows}


@router.post("", status_code=http_status.HTTP_201_CREATED)
def register(data: EndpointData, request: Request, user: dict = Depends(security.require("endpoints.write"))):
    who, ip = actor(user, request)
    with db.session(write=True) as con:
        con.execute("INSERT INTO assets(id,name,type,os,ip,mac,owner,criticality,status,agent_version,last_seen,is_demo) "
                    "VALUES(?,?,'endpoint',?,?,?,?,?,'unknown',?,?,0) "
                    "ON CONFLICT(id) DO UPDATE SET name=excluded.name,os=excluded.os,ip=excluded.ip,"
                    "mac=excluded.mac,owner=excluded.owner,criticality=excluded.criticality,"
                    "agent_version=excluded.agent_version,last_seen=excluded.last_seen",
                    (data.id.strip(), data.name[:120], data.os[:100], data.ip[:60], data.mac[:60],
                     data.owner[:120], data.criticality[:20], data.agent_version[:60], db.now()))
        db.audit(con, who, "endpoint_registered", "assets", data.id, data.name[:100], user["user_id"], ip)
    return {"ok": True}


@router.put("/{endpoint_id}")
def update(endpoint_id: str, data: EndpointPatch, request: Request,
           user: dict = Depends(security.require("endpoints.write"))):
    who, ip = actor(user, request)
    payload = {k: v for k, v in data.model_dump(exclude_unset=True).items() if v is not None}
    if not payload:
        fail(http_status.HTTP_400_BAD_REQUEST, "Keine Änderungen")
    if payload.get("status") and payload["status"] not in ("online", "offline", "quarantined", "unknown"):
        fail(http_status.HTTP_400_BAD_REQUEST, "Ungültiger Status")
    with db.session(write=True) as con:
        con.execute("UPDATE assets SET " + ",".join(f"{k}=?" for k in payload) +
                    ",last_seen=? WHERE id=? AND type='endpoint'",
                    (*payload.values(), db.now(), endpoint_id))
        db.audit(con, who, "endpoint_updated", "assets", endpoint_id, ",".join(payload),
                 user["user_id"], ip)
    return {"ok": True}


@router.get("/{endpoint_id}/events")
def endpoint_events(endpoint_id: str, user: dict = Depends(security.require("endpoints.read"))):
    with db.session() as con:
        asset = db.one(con, "SELECT ip FROM assets WHERE id=? AND type='endpoint'", (endpoint_id,))
        if not asset:
            fail(http_status.HTTP_404_NOT_FOUND, "Endpoint nicht gefunden")
        rows = db.rows(con, "SELECT * FROM events WHERE src_ip=? OR dst_ip=? ORDER BY ts DESC LIMIT 100",
                       (asset["ip"], asset["ip"]))
    return {"items": rows}
