"""Security Events: Suche, Filter, Details, Status und Ingestion."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Header, Request, status as http_status
from pydantic import BaseModel

from .. import config, db, security, worker
from ..api_helpers import actor, client_ip, fail, integer

router = APIRouter(tags=["events"])


class IngestPayload(BaseModel):
    payload: str | dict
    source: str = "ingest-api"
    format: str = "auto"


def _filters(kwargs: dict) -> tuple[str, list]:
    clauses, args = [], []
    if kwargs.get("q"):
        clauses.append("(title LIKE ? OR description LIKE ? OR src_ip LIKE ? OR raw LIKE ?)")
        term = f"%{kwargs['q']}%"
        args.extend([term] * 4)
    for field in ("severity", "event_type", "source", "src_ip", "status"):
        if kwargs.get(field):
            clauses.append(f"{field}=?")
            args.append(kwargs[field])
    if kwargs.get("target"):
        clauses.append("target LIKE ?")
        args.append(f"%{kwargs['target']}%")
    if kwargs.get("date_from"):
        clauses.append("ts>=?")
        args.append(kwargs["date_from"])
    if kwargs.get("date_to"):
        clauses.append("ts<=?")
        args.append(kwargs["date_to"])
    if kwargs.get("demo") == "only":
        clauses.append("is_demo=1")
    elif kwargs.get("demo") != "all":
        clauses.append("is_demo=0")
    return (" WHERE " + " AND ".join(clauses) if clauses else ""), args


@router.get("/api/events")
def list_events(q: str = "", severity: str = "", event_type: str = "", source: str = "",
                ip: str = "", target: str = "", status: str = "", date_from: str = "",
                date_to: str = "", demo: str = "live", limit: int = 100, offset: int = 0,
                user: dict = Depends(security.require("events.read"))):
    filters = {"q": q, "severity": severity, "event_type": event_type, "source": source,
               "src_ip": ip, "target": target, "status": status, "date_from": date_from,
               "date_to": date_to, "demo": demo}
    where, args = _filters(filters)
    with db.session() as con:
        total = con.execute("SELECT COUNT(*) FROM events" + where, args).fetchone()[0]
        rows = db.rows(con, "SELECT * FROM events" + where +
                       " ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?",
                       (*args, integer(limit, 100, 1, 500), integer(offset, 0, 0)))
    return {"total": total, "items": rows, "filters": filters}


@router.get("/api/events/{event_id}")
def get_event(event_id: int, user: dict = Depends(security.require("events.read"))):
    with db.session() as con:
        row = db.one(con, "SELECT * FROM events WHERE id=?", (event_id,))
        if not row:
            fail(http_status.HTTP_404_NOT_FOUND, "Ereignis nicht gefunden")
        row["alerts"] = db.rows(con, "SELECT alert_uid,title,severity,status,rule_id FROM alerts WHERE event_id=?",
                                (event_id,))
        row["incidents"] = db.rows(con, "SELECT i.incident_uid,i.title,i.status FROM incidents i "
                                        "JOIN incident_events ie ON ie.incident_id=i.id WHERE ie.event_id=?",
                                    (event_id,))
    return row


@router.post("/api/events/{event_id}/ack")
def ack_event(event_id: int, request: Request, user: dict = Depends(security.require("events.ack"))):
    who, ip = actor(user, request)
    with db.session(write=True) as con:
        if not db.one(con, "SELECT 1 FROM events WHERE id=?", (event_id,)):
            fail(http_status.HTTP_404_NOT_FOUND, "Ereignis nicht gefunden")
        con.execute("UPDATE events SET status='acknowledged' WHERE id=?", (event_id,))
        db.audit(con, who, "event_ack", "events", event_id, "Ereignis bestätigt", user["user_id"], ip)
    return {"ok": True}


@router.post("/api/ingest")
def ingest(data: IngestPayload, request: Request,
           user: dict = Depends(security.require("events.ingest"))):
    payload = data.payload if isinstance(data.payload, str) else __import__("json").dumps(data.payload)
    rid = worker.enqueue(payload[:25000], data.source[:120], data.format[:20], "api")
    with db.session(write=True) as con:
        db.audit(con, user["usr"], "event_ingested", "raw_events", rid,
                 f"Quelle {data.source}", user["user_id"], client_ip(request))
    return {"ok": True, "raw_id": rid, "status": "queued"}


@router.post("/api/ingest/token")
def ingest_with_token(data: IngestPayload, request: Request,
                      x_ingest_token: str = Header(default="")):
    expected = config.ingest_token()
    if not expected:
        fail(http_status.HTTP_503_SERVICE_UNAVAILABLE, "Kein Ingestion-Token konfiguriert")
    import hmac
    if not hmac.compare_digest(x_ingest_token, expected):
        fail(http_status.HTTP_401_UNAUTHORIZED, "Ingestion-Token ungültig")
    payload = data.payload if isinstance(data.payload, str) else __import__("json").dumps(data.payload)
    rid = worker.enqueue(payload[:25000], data.source[:120], data.format[:20], "agent")
    return {"ok": True, "raw_id": rid, "status": "queued"}
