"""Threat Intelligence: IoCs, Feeds, Akteure, MITRE und Reputation."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request, status as http_status
from pydantic import BaseModel

from .. import db, integrations, security
from ..api_helpers import actor, fail, integer

router = APIRouter(prefix="/api/intel", tags=["intel"])


class IocData(BaseModel):
    type: str
    value: str
    severity: str = "medium"
    source: str = ""
    confidence: int = 50
    tags: str = ""


class FeedData(BaseModel):
    id: str
    name: str
    url: str = ""
    type: str = "json"


class ActorData(BaseModel):
    name: str
    aliases: str = ""
    description: str = ""
    mitre: str = ""
    source: str = ""


class ReputationQuery(BaseModel):
    ip: str


@router.get("/iocs")
def list_iocs(q: str = "", type: str = "", limit: int = 200, offset: int = 0,
              user: dict = Depends(security.require("intel.read"))):
    clauses, args = ["1=1"], []
    if q:
        clauses.append("(value LIKE ? OR tags LIKE ?)"); args.extend([f"%{q}%"] * 2)
    if type:
        clauses.append("type=?"); args.append(type)
    where = " WHERE " + " AND ".join(clauses)
    with db.session() as con:
        total = con.execute("SELECT COUNT(*) FROM iocs" + where, args).fetchone()[0]
        rows = db.rows(con, "SELECT * FROM iocs" + where + " ORDER BY id DESC LIMIT ? OFFSET ?",
                       (*args, integer(limit, 200, 1, 1000), integer(offset, 0, 0)))
    return {"total": total, "items": rows}


@router.post("/iocs", status_code=http_status.HTTP_201_CREATED)
def add_ioc(data: IocData, request: Request, user: dict = Depends(security.require("intel.write"))):
    who, ip = actor(user, request)
    value = data.value.strip()
    if not value or data.type not in ("ip", "cidr", "domain", "url", "hash", "email", "file"):
        fail(http_status.HTTP_400_BAD_REQUEST, "Ungültiger Indikator")
    with db.session(write=True) as con:
        cur = con.execute("INSERT OR IGNORE INTO iocs(type,value,severity,source,confidence,"
                          "first_seen,last_seen,tags) VALUES(?,?,?,?,?,?,?,?)",
                          (data.type, value, data.severity, data.source[:100],
                           max(0, min(100, data.confidence)), db.now(), db.now(), data.tags[:200]))
        db.audit(con, who, "ioc_added", "iocs", value[:100], data.type, user["user_id"], ip)
    return {"ok": True, "inserted": bool(cur.rowcount)}


@router.delete("/iocs/{ioc_id}")
def delete_ioc(ioc_id: int, request: Request, user: dict = Depends(security.require("intel.write"))):
    who, ip = actor(user, request)
    with db.session(write=True) as con:
        con.execute("UPDATE iocs SET active=0 WHERE id=?", (ioc_id,))
        db.audit(con, who, "ioc_deactivated", "iocs", ioc_id, "", user["user_id"], ip)
    return {"ok": True}


@router.get("/feeds")
def list_feeds(user: dict = Depends(security.require("intel.read"))):
    with db.session() as con:
        return {"items": db.rows(con, "SELECT * FROM threat_feeds ORDER BY name")}


@router.post("/feeds", status_code=http_status.HTTP_201_CREATED)
def add_feed(data: FeedData, request: Request, user: dict = Depends(security.require("intel.write"))):
    who, ip = actor(user, request)
    with db.session(write=True) as con:
        con.execute("INSERT OR REPLACE INTO threat_feeds(id,name,url,type,status,last_sync,count,error) "
                    "VALUES(?,?,?,?,?,?,?,?)",
                    (data.id.strip(), data.name[:120], data.url[:500], data.type[:40],
                     "not_configured", None, 0, ""))
        db.audit(con, who, "feed_added", "threat_feeds", data.id, data.name[:100], user["user_id"], ip)
    return {"ok": True}


@router.post("/feeds/{feed_id}/sync")
def sync_feed(feed_id: str, request: Request, user: dict = Depends(security.require("intel.write"))):
    who, ip = actor(user, request)
    ok, message = integrations.sync_feed(feed_id, who, user["user_id"], ip)
    return {"ok": ok, "message": message}


@router.get("/actors")
def list_actors(user: dict = Depends(security.require("intel.read"))):
    with db.session() as con:
        return {"items": db.rows(con, "SELECT * FROM threat_actors ORDER BY name")}


@router.post("/actors", status_code=http_status.HTTP_201_CREATED)
def add_actor(data: ActorData, request: Request, user: dict = Depends(security.require("intel.write"))):
    who, ip = actor(user, request)
    with db.session(write=True) as con:
        con.execute("INSERT OR IGNORE INTO threat_actors(name,aliases,description,mitre,source) "
                    "VALUES(?,?,?,?,?)",
                    (data.name[:120], data.aliases[:200], data.description[:1000],
                     data.mitre[:200], data.source[:100]))
        db.audit(con, who, "actor_added", "threat_actors", data.name[:100], "", user["user_id"], ip)
    return {"ok": True}


@router.get("/mitre")
def mitre(user: dict = Depends(security.require("intel.read"))):
    with db.session() as con:
        return {"items": db.rows(con, "SELECT * FROM mitre_techniques ORDER BY code")}


@router.post("/reputation")
def reputation(data: ReputationQuery, user: dict = Depends(security.require("intel.reputation"))):
    if not data.ip.strip():
        fail(http_status.HTTP_400_BAD_REQUEST, "IP erforderlich")
    result = integrations.reputation(data.ip.strip())
    if not result.get("connected"):
        return {"connected": False, "message": result.get("message", "Keine Verbindung")}
    return result


@router.get("/stats")
def stats(user: dict = Depends(security.require("intel.read"))):
    with db.session() as con:
        return {
            "iocs": db.one(con, "SELECT COUNT(*) AS n FROM iocs WHERE active=1")["n"],
            "by_type": db.rows(con, "SELECT type, COUNT(*) AS n FROM iocs WHERE active=1 GROUP BY type"),
            "feeds": db.rows(con, "SELECT id,name,status,count,last_sync FROM threat_feeds"),
            "actors": db.one(con, "SELECT COUNT(*) AS n FROM threat_actors")["n"],
        }
