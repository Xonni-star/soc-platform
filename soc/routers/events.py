"""Security Events: Suche, Filter, Details, Status und gehärtete Ingestion."""
from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Header, Request, status as http_status
from pydantic import BaseModel

from .. import config, db, normalization, security, worker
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


def _token_hash(token: str) -> str:
    return hmac.new(config.jwt_secret().encode(), token.encode(), hashlib.sha256).hexdigest()


def _validated_token(token: str) -> tuple[str, str]:
    """Gibt (source_id, endpoint_id) zurück oder lehnt den Token ab."""
    digest = _token_hash(token)
    with db.session(write=True) as con:
        row = db.one(con, "SELECT source_id FROM ingest_tokens WHERE token_hash=? AND revoked=0 "
                          "AND (expires_at IS NULL OR expires_at>?) LIMIT 1", (digest, db.now()))
        if row:
            con.execute("UPDATE ingest_tokens SET last_used_at=? WHERE token_hash=?", (db.now(), digest))
            return row["source_id"], "rest-api"
    expected = config.ingest_token()
    if expected and hmac.compare_digest(token, expected):
        return "", "rest-api"
    fail(http_status.HTTP_401_UNAUTHORIZED, "Ingestion-Token ungültig")


def _ingest(payload: str | dict, source: str, fmt: str, source_type: str,
            endpoint_id: str = "", source_ip: str = "", audit_user: dict | None = None,
            request: Request | None = None) -> dict:
    text = payload if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False)
    ok, reason = normalization.validate_payload(text)
    if not ok:
        try:
            rid = worker.enqueue_invalid(text[:config.MAX_PAYLOAD_BYTES], source[:120], reason,
                                         fmt[:20], endpoint_id, source_ip)
            return {"ok": False, "status": "invalid", "raw_id": rid, "reason": reason}
        except Exception:
            fail(http_status.HTTP_400_BAD_REQUEST, reason)
    try:
        rid = worker.enqueue(text, source[:120], fmt[:20], source_type, endpoint_id=endpoint_id,
                             source_ip=source_ip)
    except worker.RateLimitError as exc:
        fail(http_status.HTTP_429_TOO_MANY_REQUESTS, str(exc))
    except worker.QueueFullError as exc:
        fail(http_status.HTTP_503_SERVICE_UNAVAILABLE, str(exc))
    except worker.IngestError as exc:
        fail(http_status.HTTP_400_BAD_REQUEST, str(exc))
    if audit_user and request:
        with db.session(write=True) as con:
            db.audit(con, audit_user["usr"], "event_ingested", "raw_events", rid,
                     f"Quelle {source}", audit_user["user_id"], client_ip(request))
    return {"ok": True, "raw_id": rid, "status": "queued"}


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
    return _ingest(data.payload, data.source, data.format, "api", endpoint_id="rest-api",
                   source_ip=client_ip(request), audit_user=user, request=request)


@router.post("/api/ingest/token")
def ingest_with_token(data: IngestPayload, request: Request,
                      x_ingest_token: str = Header(default="")):
    if not x_ingest_token or len(x_ingest_token) > 256:
        fail(http_status.HTTP_401_UNAUTHORIZED, "Ingestion-Token fehlt")
    source_id, endpoint_id = _validated_token(x_ingest_token)
    source = source_id or data.source
    return _ingest(data.payload, source, data.format, "agent", endpoint_id=endpoint_id,
                   source_ip=client_ip(request))
