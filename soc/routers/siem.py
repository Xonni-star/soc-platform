"""SIEM-Betriebs-APIs: Explorer, Korrelation, Queue, Metriken und Ingestion.

Alle Antworten stammen aus der lokalen Datenbank bzw. dem laufenden Worker.
Es gibt keine erfundenen Werte und keine externen Integrationsversprechen.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import urllib.parse
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Request, status as http_status
from pydantic import BaseModel, ConfigDict, Field

from .. import config, db, detection, enrichment, security, siem_metrics, worker
from ..api_helpers import actor, client_ip, fail, integer

explorer_router = APIRouter(prefix="/api/explorer", tags=["event-explorer"])
correlation_router = APIRouter(prefix="/api/correlation", tags=["correlation"])
system_router = APIRouter(prefix="/api/system", tags=["queue-operations"])
admin_router = APIRouter(prefix="/api/admin", tags=["siem-administration"])

SEVERITY_VALUES = {"info", "low", "medium", "high", "critical"}
SORT_COLUMNS = {
    "ts": "e.ts",
    "severity": "(CASE e.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 "
                "WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END)",
    "id": "e.id",
}
CURSOR_PREFIX = "siem1."


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class EndpointPatch(StrictModel):
    enabled: bool | None = None
    format: str | None = Field(default=None, max_length=20)
    source_id: str | None = Field(default=None, max_length=120)
    auth_mode: str | None = Field(default=None, max_length=20)
    max_payload_bytes: int | None = Field(default=None, ge=512, le=1048576)
    rate_limit_per_minute: int | None = Field(default=None, ge=0, le=100000)
    config: dict | None = None


class TokenCreate(StrictModel):
    source_id: str = Field(min_length=1, max_length=120)
    label: str = Field(default="", max_length=80)
    expires_in_days: int = Field(default=30, ge=1, le=365)


class CredentialCreate(StrictModel):
    username: str = Field(default="", max_length=120)
    secret: str = Field(min_length=4, max_length=512)
    label: str = Field(default="", max_length=80)


def _csv(value: str, allowed: set[str] | None = None) -> list[str]:
    parts = [part.strip().lower() for part in (value or "").split(",") if part.strip()]
    if allowed:
        parts = [part for part in parts if part in allowed]
    return parts[:20]


def _encode_cursor(value: str, row_id: int) -> str:
    raw = f"{value}|{int(row_id)}"
    return CURSOR_PREFIX + base64.urlsafe_b64encode(raw.encode()).decode().rstrip("=")


def _decode_cursor(cursor: str) -> tuple[str, int]:
    if not cursor.startswith(CURSOR_PREFIX):
        fail(http_status.HTTP_400_BAD_REQUEST, "Ungültiger Cursor")
    try:
        padded = cursor[len(CURSOR_PREFIX):] + "=" * (-len(cursor[len(CURSOR_PREFIX):]) % 4)
        value, row_id = base64.urlsafe_b64decode(padded.encode()).decode().split("|", 1)
        return value, int(row_id)
    except (ValueError, UnicodeDecodeError):
        fail(http_status.HTTP_400_BAD_REQUEST, "Ungültiger Cursor")


@explorer_router.get("/events")
def explore_events(q: str = "", severity: str = "", event_type: str = "", ip: str = "",
                   user: str = "", host: str = "", source: str = "", date_from: str = "",
                   date_to: str = "", sort: str = "ts", order: str = "desc", cursor: str = "",
                   limit: int = 50, demo: str = "live",
                   user_ctx: dict = Depends(security.require("events.view"))):
    """Volltextsuche mit Filtern, Sortierung und stabiler Cursor-Pagination."""
    clauses, args = ["1=1"], []
    if q:
        clauses.append("(e.title LIKE ? OR e.description LIKE ? OR e.raw LIKE ? OR "
                       "e.normalized_json LIKE ? OR e.src_ip LIKE ? OR e.dst_ip LIKE ? OR "
                       "e.user_name LIKE ? OR e.host_name LIKE ?)")
        term = f"%{q[:200]}%"
        args.extend([term] * 8)
    severities = _csv(severity, SEVERITY_VALUES)
    if severities:
        clauses.append("e.severity IN (" + ",".join("?" for _ in severities) + ")")
        args.extend(severities)
    types = _csv(event_type)
    if types:
        clauses.append("e.event_type IN (" + ",".join("?" for _ in types) + ")")
        args.extend(types)
    if ip:
        clauses.append("(e.src_ip=? OR e.dst_ip=?)")
        args.extend([ip[:64], ip[:64]])
    if user:
        clauses.append("e.user_name LIKE ?")
        args.append(f"%{user[:120]}%")
    if host:
        clauses.append("(e.host_name LIKE ? OR e.target LIKE ?)")
        args.extend([f"%{host[:120]}%"] * 2)
    if source:
        clauses.append("(e.source=? OR e.source_id=?)")
        args.extend([source[:120], source[:120]])
    if date_from:
        clauses.append("e.ts>=?")
        args.append(date_from[:40])
    if date_to:
        clauses.append("e.ts<=?")
        args.append(date_to[:40])
    if demo == "only":
        clauses.append("e.is_demo=1")
    elif demo != "all":
        clauses.append("e.is_demo=0")
    if cursor:
        cursor_value, cursor_id = _decode_cursor(cursor)
        column = SORT_COLUMNS.get(sort, SORT_COLUMNS["ts"])
        direction = "<" if order != "asc" else ">"
        clauses.append(f"({column} {direction} ? OR ({column}=? AND e.id {direction} ?))")
        args.extend([cursor_value, cursor_value, cursor_id])
    where = " WHERE " + " AND ".join(clauses)
    column = SORT_COLUMNS.get(sort, SORT_COLUMNS["ts"])
    direction = "ASC" if order == "asc" else "DESC"
    size = integer(limit, 50, 1, 200)
    with db.session() as con:
        rows = db.rows(con,
            "SELECT e.id,e.event_uid,e.ts,e.received_at,e.source,e.source_type,e.event_type,"
            "e.severity,e.title,e.description,e.src_ip,e.dst_ip,e.dst_port,e.user_name,e.host_name,"
            "e.status,e.mitre,e.is_demo,e.latency_ms,e.enrichment_status FROM events e" + where +
            f" ORDER BY {column} {direction}, e.id {direction} LIMIT ?", (*args, size + 1))
        total = con.execute("SELECT COUNT(*) FROM events e" + where, args).fetchone()[0]
    next_cursor = ""
    if len(rows) > size:
        rows = rows[:size]
        last = rows[-1]
        key_value = last.get(sort) if sort in ("ts", "id") else last.get("severity", "")
        if sort == "severity":
            key_value = str({"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}.get(
                str(key_value), 0))
        next_cursor = _encode_cursor(str(key_value), int(last["id"]))
    return {"total": total, "items": rows, "next_cursor": next_cursor, "limit": size,
            "filters": {"q": q, "severity": severity, "event_type": event_type, "ip": ip,
                        "user": user, "host": host, "source": source, "date_from": date_from,
                        "date_to": date_to, "sort": sort, "order": order, "demo": demo}}


@explorer_router.get("/events/{event_id}")
def explorer_detail(event_id: int, user: dict = Depends(security.require("events.view"))):
    with db.session() as con:
        row = db.one(con, "SELECT * FROM events WHERE id=?", (event_id,))
        if not row:
            fail(http_status.HTTP_404_NOT_FOUND, "Ereignis nicht gefunden")
        try:
            normalized = json.loads(row.get("normalized_json") or "{}")
        except ValueError:
            normalized = {}
        row["normalized"] = normalized
        row["enrichment"] = enrichment.for_event(con, event_id)
        row["alerts"] = db.rows(con, "SELECT alert_uid,title,severity,status,rule_id,reason "
                                     "FROM alerts WHERE event_id=?", (event_id,))
        row["rule_executions"] = db.rows(
            con, "SELECT ts,rule_id,matched,detail FROM rule_executions WHERE event_id=? "
                 "ORDER BY id DESC LIMIT 50", (event_id,))
        addresses = [addr for addr in (row["src_ip"], row["dst_ip"]) if addr]
        clauses, args = [], []
        if addresses:
            clauses.append("(src_ip IN (" + ",".join("?" for _ in addresses) +
                           ") OR dst_ip IN (" + ",".join("?" for _ in addresses) + "))")
            args.extend(addresses * 2)
        if row["user_name"]:
            clauses.append("user_name=?")
            args.append(row["user_name"])
        if row["host_name"]:
            clauses.append("host_name=?")
            args.append(row["host_name"])
        # Verwandtschaft ist eine AND-Bedingung zum Ausschluss des Events selbst
        # und eine OR-Verknüpfung der gemeinsamen Merkmale – ohne Merkmale gibt
        # es keine verwandten Ereignisse (kein „alles, was nicht dieses ist“).
        row["related_events"] = db.rows(
            con, "SELECT id,event_uid,ts,event_type,severity,title,src_ip,dst_ip FROM events WHERE " +
            "id!=? AND (" + " OR ".join(clauses) + ") ORDER BY ts DESC LIMIT 20",
            tuple([event_id] + args)) if clauses else []
        row["correlations"] = db.rows(
            con, "SELECT corr_uid,scenario,severity,title,created_at FROM correlation_results "
                 "WHERE event_ids LIKE ? ORDER BY id DESC LIMIT 20", (f"%{event_id}%",))
    return row


@explorer_router.get("/events/{event_id}/views")
def explorer_views(event_id: int, user: dict = Depends(security.require("events.view"))):
    """Original, Normalisierung und Anreicherung getrennt – keine Vermischung."""
    with db.session() as con:
        row = db.one(con, "SELECT id,event_uid,raw,normalized_json,enrichment_status FROM events WHERE id=?",
                     (event_id,))
        if not row:
            fail(http_status.HTTP_404_NOT_FOUND, "Ereignis nicht gefunden")
        try:
            row["normalized"] = json.loads(row.get("normalized_json") or "{}")
        except ValueError:
            row["normalized"] = {}
        row["enrichment"] = enrichment.for_event(con, event_id)
    return row


@correlation_router.get("/results")
def correlation_results(scenario: str = "", severity: str = "", limit: int = 100, offset: int = 0,
                        user: dict = Depends(security.require("events.view"))):
    clauses, args = ["1=1"], []
    if scenario:
        clauses.append("scenario=?")
        args.append(scenario[:40])
    if severity in SEVERITY_VALUES:
        clauses.append("severity=?")
        args.append(severity)
    where = " WHERE " + " AND ".join(clauses)
    with db.session() as con:
        total = con.execute("SELECT COUNT(*) FROM correlation_results" + where, args).fetchone()[0]
        rows = db.rows(con, "SELECT * FROM correlation_results" + where +
                       " ORDER BY id DESC LIMIT ? OFFSET ?",
                       (*args, integer(limit, 100, 1, 500), integer(offset, 0, 0)))
    for row in rows:
        try:
            row["event_ids"] = json.loads(row["event_ids"] or "[]")
        except ValueError:
            row["event_ids"] = []
    return {"total": total, "items": rows,
            "scenarios": list(detection.CORRELATION_WINDOWS)}


@correlation_router.post("/run")
def run_correlation(request: Request, limit: int = 200, scenario: str = "",
                    user: dict = Depends(security.require("rules.manage"))):
    who, ip = actor(user, request)
    if scenario and scenario not in detection.CORRELATION_WINDOWS:
        fail(http_status.HTTP_400_BAD_REQUEST, "Unbekanntes Korrelationsszenario")
    with db.session(write=True) as con:
        events = db.rows(con, "SELECT * FROM events ORDER BY ts DESC, id DESC LIMIT ?",
                         (integer(limit, 200, 1, 500),))
        results = detection.correlate_events(con, list(reversed(events)), scenario or None)
        db.audit(con, who, "correlation_run", "correlation_results", "",
                 f"{len(results)} Treffer aus {len(events)} Events", user["user_id"], ip)
    return {"ok": True, "evaluated": len(events), "results": results}


@system_router.get("/queue")
def queue_status(user: dict = Depends(security.require("system.view"))):
    return worker.status()


@system_router.get("/queue/dead-letter")
def dead_letter(limit: int = 100, offset: int = 0,
                user: dict = Depends(security.require("system.view"))):
    with db.session() as con:
        total = con.execute("SELECT COUNT(*) FROM raw_events WHERE status IN ('dead','invalid','error')"
                            ).fetchone()[0]
        rows = db.rows(con,
            "SELECT id,ts,source_id,format,error,attempts,last_error_at,received_at,payload_size,"
            "substr(payload,1,500) AS payload_preview FROM raw_events "
            "WHERE status IN ('dead','invalid','error') ORDER BY id DESC LIMIT ? OFFSET ?",
            (integer(limit, 100, 1, 500), integer(offset, 0, 0)))
    return {"total": total, "items": rows}


@system_router.post("/queue/{raw_id}/retry")
def retry_raw_event(raw_id: int, request: Request,
                    user: dict = Depends(security.require("system.configure"))):
    who, ip = actor(user, request)
    with db.session(write=True) as con:
        row = db.one(con, "SELECT id,status,attempts FROM raw_events WHERE id=?", (raw_id,))
        if not row:
            fail(http_status.HTTP_404_NOT_FOUND, "Rohereignis nicht gefunden")
        if row["status"] not in ("dead", "retry", "error", "invalid"):
            fail(http_status.HTTP_400_BAD_REQUEST, "Nur fehlerhafte Ereignisse können erneut eingereiht werden")
        con.execute("UPDATE raw_events SET status='new',attempts=0,error='',last_error_at=NULL,"
                    "next_attempt_at=NULL WHERE id=?", (raw_id,))
        db.audit(con, who, "queue_retry", "raw_events", raw_id,
                 f"früherer Status {row['status']}", user["user_id"], ip, "warning")
    return {"ok": True, "raw_id": raw_id, "status": "new"}


@system_router.post("/queue/retry-all")
def retry_all_dead(request: Request, user: dict = Depends(security.require("system.configure"))):
    who, ip = actor(user, request)
    with db.session(write=True) as con:
        cur = con.execute("UPDATE raw_events SET status='new',attempts=0,error='',last_error_at=NULL,"
                          "next_attempt_at=NULL WHERE status IN ('dead','error','invalid') "
                          "AND id IN (SELECT id FROM raw_events WHERE status IN ('dead','error','invalid') "
                          "ORDER BY id DESC LIMIT 200)")
        count = cur.rowcount
        db.audit(con, who, "queue_retry_all", "raw_events", "", f"{count} Einträge", user["user_id"], ip,
                 "warning")
    return {"ok": True, "retried": count}


@system_router.get("/siem-metrics")
def metrics(user: dict = Depends(security.require("analytics.view"))):
    return siem_metrics.metrics()


@admin_router.get("/ingest/endpoints")
def ingest_endpoints(user: dict = Depends(security.require("sources.view"))):
    with db.session() as con:
        rows = db.rows(con,
            "SELECT e.*, d.name AS source_name, "
            "(SELECT COUNT(*) FROM raw_events r WHERE r.ingest_endpoint_id=e.id) AS raw_count,"
            "(SELECT MAX(received_at) FROM raw_events r WHERE r.ingest_endpoint_id=e.id) AS last_receive,"
            "(SELECT COUNT(*) FROM events v WHERE v.ingest_endpoint_id=e.id) AS event_count "
            "FROM ingest_endpoints e LEFT JOIN data_sources d ON d.id=e.source_id ORDER BY e.id")
    for row in rows:
        row["enabled"] = bool(row["enabled"])
        try:
            row["config"] = json.loads(row["config"] or "{}")
        except ValueError:
            row["config"] = {}
    return {"items": rows}


@admin_router.put("/ingest/endpoints/{endpoint_id}")
def patch_ingest_endpoint(endpoint_id: str, data: EndpointPatch, request: Request,
                          user: dict = Depends(security.require("sources.manage"))):
    who, ip = actor(user, request)
    payload = data.model_dump(exclude_unset=True)
    if not payload:
        fail(http_status.HTTP_400_BAD_REQUEST, "Keine Änderungen")
    if payload.get("format") and payload["format"] not in (
            "auto", "json", "syslog", "cef", "leef", "windows-event"):
        fail(http_status.HTTP_400_BAD_REQUEST, "Format nicht unterstützt")
    if payload.get("auth_mode") and payload["auth_mode"] not in ("token", "none"):
        fail(http_status.HTTP_400_BAD_REQUEST, "Auth-Modus nicht unterstützt")
    if "config" in payload:
        config_data = payload["config"]
        allowed_keys = {"enrichment_url", "enrichment_fields", "note"}
        if not isinstance(config_data, dict) or set(config_data) - allowed_keys:
            fail(http_status.HTTP_400_BAD_REQUEST, "Konfiguration enthält unzulässige Schlüssel")
        url = str(config_data.get("enrichment_url", ""))
        if url:
            parsed = urllib.parse.urlparse(url)
            if parsed.scheme != "https" or parsed.username or parsed.password:
                fail(http_status.HTTP_400_BAD_REQUEST, "Externe Abfragen nur über HTTPS ohne Benutzername/Passwort")
        fields = config_data.get("enrichment_fields", [])
        if not isinstance(fields, list) or len(fields) > 20 or any(
                not isinstance(key, str) or not key.replace("_", "").replace(".", "").isalnum()
                for key in fields):
            fail(http_status.HTTP_400_BAD_REQUEST, "Enrichment-Felder ungültig")
        payload["config"] = json.dumps(config_data, ensure_ascii=False)
    if "enabled" in payload:
        payload["enabled"] = int(bool(payload["enabled"]))
    with db.session(write=True) as con:
        if not db.one(con, "SELECT 1 FROM ingest_endpoints WHERE id=?", (endpoint_id[:64],)):
            fail(http_status.HTTP_404_NOT_FOUND, "Ingestion-Endpunkt nicht gefunden")
        con.execute("UPDATE ingest_endpoints SET " + ",".join(f"{k}=?" for k in payload) + " WHERE id=?",
                    (*payload.values(), endpoint_id[:64]))
        db.audit(con, who, "ingest_endpoint_updated", "ingest_endpoints", endpoint_id,
                 ",".join(payload), user["user_id"], ip, "warning")
    return {"ok": True, "updated": sorted(payload)}


def _token_hash(token: str) -> str:
    return hmac.new(config.jwt_secret().encode(), token.encode(), hashlib.sha256).hexdigest()


@admin_router.get("/ingest/tokens")
def ingest_tokens(user: dict = Depends(security.require("sources.view"))):
    with db.session() as con:
        rows = db.rows(con, "SELECT id,source_id,label,created_at,created_by,last_used_at,revoked,"
                            "expires_at FROM ingest_tokens ORDER BY created_at DESC LIMIT 200")
    for row in rows:
        row["revoked"] = bool(row["revoked"])
    return {"items": rows, "notice": "Tokens werden nur gehasst gespeichert und nie erneut angezeigt."}


@admin_router.post("/ingest/tokens", status_code=http_status.HTTP_201_CREATED)
def create_ingest_token(data: TokenCreate, request: Request,
                        user: dict = Depends(security.require("sources.manage"))):
    who, ip = actor(user, request)
    token = "soc-ingest-" + secrets.token_urlsafe(32)
    with db.session(write=True) as con:
        if not db.one(con, "SELECT 1 FROM data_sources WHERE id=?", (data.source_id,)):
            fail(http_status.HTTP_400_BAD_REQUEST, "Unbekannte Datenquelle")
        cur = con.execute(
            "INSERT INTO ingest_tokens(id,source_id,label,token_hash,created_at,created_by,expires_at) "
            "VALUES(?,?,?,?,?,?,?)",
            ("IT-" + secrets.token_hex(8), data.source_id, data.label, _token_hash(token), db.now(), who,
             (datetime.now(timezone.utc) + timedelta(days=data.expires_in_days)).isoformat(
                 timespec="seconds")))
        db.audit(con, who, "ingest_token_created", "ingest_tokens", cur.lastrowid,
                 f"Quelle {data.source_id}", user["user_id"], ip, "critical")
    return {"ok": True, "token": token, "id": cur.lastrowid,
            "notice": "Nur einmal anzeigen; danach ist nur noch der Hash gespeichert."}


@admin_router.post("/ingest/tokens/{token_id}/revoke")
def revoke_ingest_token(token_id: str, request: Request,
                        user: dict = Depends(security.require("sources.manage"))):
    who, ip = actor(user, request)
    with db.session(write=True) as con:
        row = db.one(con, "SELECT id FROM ingest_tokens WHERE id=?", (token_id[:64],))
        if not row:
            fail(http_status.HTTP_404_NOT_FOUND, "Token nicht gefunden")
        con.execute("UPDATE ingest_tokens SET revoked=1 WHERE id=?", (token_id[:64],))
        db.audit(con, who, "ingest_token_revoked", "ingest_tokens", token_id, "Widerruf",
                 user["user_id"], ip, "critical")
    return {"ok": True}


@admin_router.get("/sources/{source_id}/credentials")
def source_credentials(source_id: str, user: dict = Depends(security.require("sources.view"))):
    with db.session() as con:
        rows = db.rows(con, "SELECT id,source_id,label,username,created_at,created_by,revoked "
                            "FROM source_credentials WHERE source_id=? ORDER BY id DESC LIMIT 100",
                       (source_id[:120],))
    for row in rows:
        row["revoked"] = bool(row["revoked"])
    return {"items": rows,
            "notice": "Secrets sind verschlüsselt und werden nie im Klartext zurückgegeben."}


@admin_router.post("/sources/{source_id}/credentials", status_code=http_status.HTTP_201_CREATED)
def create_source_credential(source_id: str, data: CredentialCreate, request: Request,
                             user: dict = Depends(security.require("sources.manage"))):
    who, ip = actor(user, request)
    with db.session(write=True) as con:
        if not db.one(con, "SELECT 1 FROM data_sources WHERE id=?", (source_id[:120],)):
            fail(http_status.HTTP_404_NOT_FOUND, "Datenquelle nicht gefunden")
        cur = con.execute(
            "INSERT INTO source_credentials(source_id,label,username,secret_encrypted,created_at,created_by) "
            "VALUES(?,?,?,?,?,?)",
            (source_id[:120], data.label, data.username, security.encrypt_secret(data.secret),
             db.now(), who))
        db.audit(con, who, "source_credential_created", "source_credentials", cur.lastrowid,
                 f"Quelle {source_id}", user["user_id"], ip, "critical")
    return {"ok": True, "id": cur.lastrowid, "secret_stored": "encrypted"}


@admin_router.post("/sources/{source_id}/credentials/{credential_id}/revoke")
def revoke_source_credential(source_id: str, credential_id: int, request: Request,
                             user: dict = Depends(security.require("sources.manage"))):
    who, ip = actor(user, request)
    with db.session(write=True) as con:
        row = db.one(con, "SELECT id FROM source_credentials WHERE id=? AND source_id=?",
                     (credential_id, source_id[:120]))
        if not row:
            fail(http_status.HTTP_404_NOT_FOUND, "Zugangsdaten nicht gefunden")
        con.execute("UPDATE source_credentials SET revoked=1 WHERE id=?", (credential_id,))
        db.audit(con, who, "source_credential_revoked", "source_credentials", credential_id,
                 source_id, user["user_id"], ip, "critical")
    return {"ok": True}
