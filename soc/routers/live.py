"""Phase-5-APIs: Live-Monitoring, Datenquellen, Collector, Agenten und Ingestion-Health."""
from __future__ import annotations

import csv
import io
import json
import re
import threading
import time
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response, status as http_status
from pydantic import BaseModel, Field

from .. import (bridge, collectors, config, db, ingestion_health, security, siem_metrics,
                wazuh, worker)
from ..api_helpers import actor, fail, integer

live_router = APIRouter(prefix="/api/live", tags=["live-monitoring"])
collector_router = APIRouter(prefix="/api/collectors", tags=["collector-ingestion"])
source_admin_router = APIRouter(prefix="/api/admin/live", tags=["live-source-admin"])

SOURCE_TYPES = {"syslog", "api", "rest", "wazuh", "windows", "firewall", "linux", "collector", "generic"}
CONNECTION_TYPES = {"syslog-udp", "syslog-tcp", "syslog-tls", "https-rest", "wazuh-api",
                    "collector", "windows-event-forwarding", "generic"}
STATUS_MAP = {"not_configured": "incomplete_config", "new": "connecting"}
SAFE_HOST = re.compile(r"^[A-Za-z0-9._:\-\[\]]{1,253}$")
_token_attempts: dict[str, list[float]] = {}
_token_lock = threading.Lock()


class SourceCreate(BaseModel):
    id: str = Field(min_length=3, max_length=120, pattern=r"^[a-zA-Z0-9._:\-]+$")
    name: str = Field(min_length=2, max_length=200)
    type: str = Field(min_length=2, max_length=40)
    vendor: str = Field(default="", max_length=120)
    product: str = Field(default="", max_length=120)
    host: str = Field(default="", max_length=253)
    connection_type: str = Field(default="", max_length=60)
    expected_interval_seconds: int = Field(default=900, ge=60, le=86400)
    description: str = Field(default="", max_length=500)
    config: dict = Field(default_factory=dict)
    enabled: bool = True


class SourceUpdate(BaseModel):
    name: str | None = Field(default=None, max_length=200)
    vendor: str | None = Field(default=None, max_length=120)
    product: str | None = Field(default=None, max_length=120)
    host: str | None = Field(default=None, max_length=253)
    connection_type: str | None = Field(default=None, max_length=60)
    expected_interval_seconds: int | None = Field(default=None, ge=60, le=86400)
    description: str | None = Field(default=None, max_length=500)
    config: dict | None = None
    enabled: bool | None = None


class SourceStatus(BaseModel):
    action: str = Field(pattern="^(activate|pause|disable|connecting)$")
    reason: str = Field(default="", max_length=300)


class CollectorCreate(BaseModel):
    id: str = Field(min_length=3, max_length=120, pattern=r"^[a-zA-Z0-9._\-]+$")
    name: str = Field(min_length=2, max_length=200)
    host: str = Field(default="", max_length=253)
    os: str = Field(default="", max_length=120)
    version: str = Field(default="", max_length=80)
    config: dict = Field(default_factory=dict)


class CollectorUpdate(BaseModel):
    name: str | None = Field(default=None, max_length=200)
    host: str | None = Field(default=None, max_length=253)
    os: str | None = Field(default=None, max_length=120)
    version: str | None = Field(default=None, max_length=80)
    config: dict | None = None


class CollectorToken(BaseModel):
    id: str = Field(min_length=3, max_length=120)
    secret: str = Field(min_length=20, max_length=200)


class CollectorEnvelope(BaseModel):
    timestamp: str = Field(min_length=10, max_length=60)
    nonce: str = Field(min_length=12, max_length=120)
    status: str = Field(default="connected", max_length=40)
    host: str = Field(default="", max_length=253)
    os: str = Field(default="", max_length=120)
    version: str = Field(default="", max_length=80)


class CollectorEvent(CollectorEnvelope):
    payload: str = Field(min_length=1, max_length=65536)
    source_id: str = Field(default="", max_length=120)
    format: str = Field(default="auto", max_length=20)
    source_type: str = Field(default="collector", max_length=40)


def _validate_host(value: str) -> str:
    host = str(value or "").strip()
    if host and not SAFE_HOST.match(host):
        fail(http_status.HTTP_400_BAD_REQUEST, "Host enthält unzulässige Zeichen")
    return host


def _config_status(source_type: str, connection_type: str, host: str, cfg: dict) -> str:
    if source_type == "wazuh":
        with db.session() as con:
            row = db.one(con, "SELECT config FROM integrations WHERE id='wazuh'")
        try:
            wcfg = json.loads(row["config"]) if row else {}
        except ValueError:
            wcfg = {}
        return "complete" if wcfg.get("url") and wcfg.get("username") and wcfg.get("password") else "incomplete"
    if source_type in ("api", "rest"):
        with db.session() as con:
            row = db.one(con, "SELECT 1 FROM ingest_tokens WHERE revoked=0 LIMIT 1")
        return "complete" if row else "incomplete"
    if source_type == "collector":
        return "complete" if cfg.get("collector_id") or host else "incomplete"
    if source_type == "syslog":
        return "complete" if connection_type in CONNECTION_TYPES else "incomplete"
    return "complete" if (host or connection_type) else "incomplete"


def _cutoff(seconds: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(seconds=seconds)).isoformat(timespec="seconds")


def _source_stats() -> dict[str, dict]:
    """Echte Pro-Quelle-Kennzahlen aus Events/Rohdaten statt Default-Werten."""
    stats: dict[str, dict] = {}
    with db.session() as con:
        for row in db.rows(con,
                "SELECT source_id, COUNT(*) AS n, AVG(latency_ms) AS lat FROM events "
                "WHERE received_at>=? GROUP BY source_id", (_cutoff(86400),)):
            stats.setdefault(row["source_id"] or "", {})["events_24h"] = row["n"]
            stats[row["source_id"] or ""]["latency_ms"] = round(float(row["lat"] or 0), 2)
        for row in db.rows(con,
                "SELECT source_id, COUNT(*) AS n FROM events WHERE received_at>=? GROUP BY source_id",
                (_cutoff(60),)):
            stats.setdefault(row["source_id"] or "", {})["eps"] = round(row["n"] / 60.0, 3)
        for row in db.rows(con,
                "SELECT source_id, COUNT(*) AS n FROM raw_events WHERE received_at>=? "
                "AND status IN ('invalid','dead','error','retry') GROUP BY source_id", (_cutoff(3600),)):
            stats.setdefault(row["source_id"] or "", {})["error_count"] = row["n"]
    return stats


def _public_source(row: dict, metrics: dict) -> dict:
    result = dict(row)
    result["status"] = STATUS_MAP.get(result.get("status", ""), result.get("status", ""))
    result["enabled"] = bool(result.get("enabled"))
    for key in ("config",):
        try:
            result[key] = json.loads(result.get(key) or "{}")
        except ValueError:
            result[key] = {}
    result["eps"] = round(float(result.get("eps") or 0), 3)
    return result


@live_router.get("/metrics")
def live_metrics(user: dict = Depends(security.require("analytics.view"))):
    return siem_metrics.metrics()


@live_router.get("/infrastructure")
def infrastructure(user: dict = Depends(security.require("system.view"))):
    metrics = siem_metrics.metrics()
    state = worker.status()
    with db.session() as con:
        sources = db.rows(con,
            "SELECT id,name,type,status,enabled,last_success,event_count,last_error,error_count "
            "FROM data_sources ORDER BY name")
        collectors = db.rows(con,
            "SELECT id,name,status,enabled,last_contact,events_total,error_count,last_error "
            "FROM collectors ORDER BY name")
        try:
            con.execute("SELECT 1").fetchone()
            database = "connected"
        except Exception:
            database = "error"
    stats = _source_stats()
    for source in sources:
        source["status"] = STATUS_MAP.get(source["status"], source["status"])
        source["enabled"] = bool(source["enabled"])
        source.update(stats.get(source["id"], {}))
        source.setdefault("eps", 0.0)
        source.setdefault("events_24h", 0)
        source.setdefault("latency_ms", 0.0)
    return {
        "generated_at": db.now(), "database": database, "pipeline": metrics["pipeline_status"],
        "worker": {"alive": state["worker_alive"], "last_seen": state["last_seen"],
                   "uptime_seconds": state["uptime_seconds"], "batch_seconds": state["last_batch_seconds"]},
        "websocket": {"clients": bridge.subscriber_count(), "bound": bridge.bound()},
        "queue": state["queue"], "backlog": state["queue"]["pending"],
        "processing_latency_ms": metrics.get("processing_latency_ms"),
        "error_rate_hour_percent": metrics["error_rate_hour_percent"],
        "last_source_receive": metrics.get("last_source_success"),
        "sources": sources, "collectors": collectors, "missing_sources": metrics["missing_sources"],
        "data_available": metrics["data_available"],
    }


@live_router.get("/health")
def health_issues(limit: int = 100, status: str = "open",
                  user: dict = Depends(security.require("system.view"))):
    return {"items": ingestion_health.issues(integer(limit, 100, 1, 500),
                                              status if status in ("open", "resolved", "all") else "open")}


@live_router.post("/health/check")
def run_health_check(user: dict = Depends(security.require("system.configure"))):
    result = ingestion_health.run_checks()
    if not result.get("ok"):
        fail(http_status.HTTP_500_INTERNAL_SERVER_ERROR, "Health-Prüfung fehlgeschlagen")
    return result


@live_router.post("/health/{issue_id}/resolve")
def resolve_health_issue(issue_id: int, request: Request,
                         user: dict = Depends(security.require("system.configure"))):
    who, ip = actor(user, request)
    if not ingestion_health.resolve(issue_id, who):
        fail(http_status.HTTP_404_NOT_FOUND, "Warnung nicht gefunden oder bereits gelöst")
    return {"ok": True}


@live_router.get("/connections")
def connection_logs(entity_type: str = "", entity_id: str = "", limit: int = 200,
                    user: dict = Depends(security.require("sources.view"))):
    clauses, args = ["1=1"], []
    if entity_type:
        clauses.append("entity_type=?")
        args.append(entity_type[:40])
    if entity_id:
        clauses.append("entity_id=?")
        args.append(entity_id[:160])
    with db.session() as con:
        rows = db.rows(con, "SELECT * FROM connection_logs WHERE " + " AND ".join(clauses) +
                            " ORDER BY id DESC LIMIT ?", (*args, integer(limit, 200, 1, 1000)))
    return {"items": rows}


@live_router.get("/sources")
def live_sources(user: dict = Depends(security.require("sources.view"))):
    metrics = siem_metrics.metrics()
    with db.session() as con:
        rows = db.rows(con, "SELECT * FROM data_sources ORDER BY name")
    stats = _source_stats()
    result = []
    for row in rows:
        item = _public_source(row, metrics)
        values = stats.get(row["id"], {})
        item["events_24h"] = values.get("events_24h", 0)
        item["eps"] = values.get("eps", 0.0)
        item["latency_ms"] = values.get("latency_ms", 0.0)
        item["error_count"] = values.get("error_count", int(row.get("error_count") or 0))
        item["last_contact"] = row.get("last_success") or row.get("last_contact") or ""
        item["missing_reason"] = next((m["reason"] for m in metrics["missing_sources"]
                                       if m["id"] == row["id"]), "")
        result.append(item)
    return {"items": result, "total": len(result), "metrics": {
        "events_per_second": metrics["events_per_second"],
        "processing_latency_ms": metrics.get("processing_latency_ms")}}


@source_admin_router.post("/sources", status_code=http_status.HTTP_201_CREATED)
def create_source(data: SourceCreate, request: Request,
                  user: dict = Depends(security.require("sources.manage"))):
    who, ip = actor(user, request)
    if data.type not in SOURCE_TYPES:
        fail(http_status.HTTP_400_BAD_REQUEST, "Unbekannter Datenquellentyp")
    if data.connection_type and data.connection_type not in CONNECTION_TYPES:
        fail(http_status.HTTP_400_BAD_REQUEST, "Unbekannter Verbindungstyp")
    host = _validate_host(data.host)
    with db.session(write=True) as con:
        if db.one(con, "SELECT 1 FROM data_sources WHERE id=?", (data.id,)):
            fail(http_status.HTTP_409_CONFLICT, "Datenquelle mit dieser ID existiert bereits")
        cfg_status = _config_status(data.type, data.connection_type, host, data.config)
        con.execute(
            "INSERT INTO data_sources(id,name,type,status,config,enabled,description,vendor,product,"
            "connection_type,config_status,host,created_at,expected_interval_seconds) "
            "VALUES(?,?,?,'incomplete_config',?,?,?,?,?,?,?,?,?,?)",
            (data.id, data.name, data.type, json.dumps(data.config), int(data.enabled), data.description,
             data.vendor, data.product, data.connection_type, cfg_status, host, db.now(),
             data.expected_interval_seconds))
        con.execute("UPDATE data_sources SET status=? WHERE id=?",
                    ("disabled" if not data.enabled else
                     ("no_data" if cfg_status == "complete" else "incomplete_config"), data.id))
        db.log_connection(con, "source", data.id, "created", "connecting",
                          f"Datenquelle {data.type} angelegt; Verbindung nicht getestet", who)
        db.audit(con, who, "source_created", "data_sources", data.id,
                 f"{data.type}/{data.connection_type}", user["user_id"], ip, severity="warning")
    return {"ok": True, "id": data.id, "config_status": cfg_status}


@source_admin_router.put("/sources/{source_id}")
def update_source(source_id: str, data: SourceUpdate, request: Request,
                  user: dict = Depends(security.require("sources.manage"))):
    who, ip = actor(user, request)
    payload = {k: v for k, v in data.model_dump(exclude_unset=True).items() if v is not None}
    if not payload:
        fail(http_status.HTTP_400_BAD_REQUEST, "Keine Änderungen")
    if "host" in payload:
        payload["host"] = _validate_host(payload["host"])
    if "connection_type" in payload and payload["connection_type"] not in CONNECTION_TYPES:
        fail(http_status.HTTP_400_BAD_REQUEST, "Unbekannter Verbindungstyp")
    if "config" in payload:
        payload["config"] = json.dumps(payload["config"])
    if "enabled" in payload:
        payload["enabled"] = int(payload["enabled"])
    with db.session(write=True) as con:
        row = db.one(con, "SELECT * FROM data_sources WHERE id=?", (source_id,))
        if not row:
            fail(http_status.HTTP_404_NOT_FOUND, "Datenquelle nicht gefunden")
        con.execute("UPDATE data_sources SET " + ",".join(f"{k}=?" for k in payload) + " WHERE id=?",
                    (*payload.values(), source_id))
        if payload.get("enabled") == 0:
            con.execute("UPDATE data_sources SET status='disabled' WHERE id=?", (source_id,))
        db.log_connection(con, "source", source_id, "updated", "connecting",
                          "Konfiguration geändert", who)
        db.audit(con, who, "source_updated", "data_sources", source_id,
                 ",".join(payload), user["user_id"], ip, severity="warning")
    return {"ok": True}


@source_admin_router.post("/sources/{source_id}/status")
def set_source_status(source_id: str, data: SourceStatus, request: Request,
                      user: dict = Depends(security.require("sources.manage"))):
    who, ip = actor(user, request)
    target = {"activate": "no_data", "pause": "disconnected", "disable": "disabled",
              "connecting": "connecting"}[data.action]
    enabled = 0 if data.action == "disable" else 1
    with db.session(write=True) as con:
        if not db.one(con, "SELECT 1 FROM data_sources WHERE id=?", (source_id,)):
            fail(http_status.HTTP_404_NOT_FOUND, "Datenquelle nicht gefunden")
        con.execute("UPDATE data_sources SET status=?, enabled=?, last_error=? WHERE id=?",
                    (target, enabled, data.reason[:300], source_id))
        db.log_connection(con, "source", source_id, data.action, target, data.reason, who)
        db.audit(con, who, "source_status_" + data.action, "data_sources", source_id,
                 data.reason, user["user_id"], ip, severity="warning")
    return {"ok": True, "status": target}


@source_admin_router.post("/sources/{source_id}/test")
def test_source(source_id: str, request: Request,
                user: dict = Depends(security.require("sources.manage"))):
    who, ip = actor(user, request)
    with db.session() as con:
        row = db.one(con, "SELECT * FROM data_sources WHERE id=?", (source_id,))
    if not row:
        fail(http_status.HTTP_404_NOT_FOUND, "Datenquelle nicht gefunden")
    if source_id == "wazuh":
        result = wazuh.test(who)
        ok, message = result["ok"], result["message"]
    elif row["type"] == "collector":
        with db.session() as con:
            collector = db.one(con, "SELECT status,last_contact,last_error FROM collectors "
                                    "WHERE id=?", (row["host"] or row["id"].replace("collector:", ""),))
        ok = bool(collector and collector["status"] == "connected")
        message = ("Collector hat Kontakt gehabt" if ok else
                   (collector["last_error"] if collector else "Kein Collector registriert"))
    elif row["type"] in ("syslog", "firewall", "linux", "windows"):
        with db.session() as con:
            endpoints = db.rows(con, "SELECT id,status,last_success,last_error FROM ingest_endpoints "
                                     "WHERE source_id IN ('syslog',?)", (source_id,))
        ok = any(e["status"] == "connected" and e["last_success"] for e in endpoints)
        message = ("Syslog-Listener aktiv und hat Empfang" if ok else
                   "Kein aktiver Syslog-Listener mit tatsächlichem Empfang")
    else:
        ok = bool(row["last_success"] and row["last_success"] >=
                  (datetime.now(timezone.utc) - timedelta(days=1)).isoformat(timespec="seconds"))
        message = "Letzter erfolgreicher Empfang innerhalb 24 h" if ok else \
            "Kein erfolgreicher Empfang in den letzten 24 Stunden – Verbindung nicht bestätigt"
    with db.session(write=True) as con:
        con.execute("UPDATE data_sources SET status=?, last_error=? WHERE id=?",
                    ("connected" if ok else "error", "" if ok else message[:300], source_id))
        db.log_connection(con, "source", source_id, "test", "connected" if ok else "error",
                          message, who)
        db.audit(con, who, "source_tested", "data_sources", source_id, message,
                 user["user_id"], ip, severity="info" if ok else "warning")
    return {"ok": ok, "message": message}


@source_admin_router.delete("/sources/{source_id}")
def delete_source(source_id: str, request: Request,
                  user: dict = Depends(security.require("sources.manage"))):
    who, ip = actor(user, request)
    if source_id in ("soc-internal", "ingest-api", "syslog", "wazuh"):
        fail(http_status.HTTP_400_BAD_REQUEST, "Systemquellen können nicht entfernt werden")
    with db.session(write=True) as con:
        used = con.execute("SELECT (SELECT COUNT(*) FROM events WHERE source_id=? OR source=?) + "
                           "(SELECT COUNT(*) FROM raw_events WHERE source_id=?) AS n",
                           (source_id, source_id, source_id)).fetchone()[0]
        if used:
            fail(http_status.HTTP_409_CONFLICT,
                 "Quelle hat Ereignisse und kann zur Nachvollziehbarkeit nicht gelöscht werden")
        if not con.execute("DELETE FROM data_sources WHERE id=?", (source_id,)).rowcount:
            fail(http_status.HTTP_404_NOT_FOUND, "Datenquelle nicht gefunden")
        db.log_connection(con, "source", source_id, "deleted", "disabled", "", who)
        db.audit(con, who, "source_deleted", "data_sources", source_id, "",
                 user["user_id"], ip, severity="critical")
    return {"ok": True}


@live_router.get("/collectors")
def list_collectors(user: dict = Depends(security.require("sources.view"))):
    with db.session() as con:
        rows = db.rows(con, "SELECT id,name,host,os,version,status,enabled,last_contact,"
                            "events_total,bytes_total,error_count,last_error,config,created_at,"
                            "cred_version,rotated_at FROM collectors ORDER BY name")
    for row in rows:
        row["enabled"] = bool(row["enabled"])
        try:
            row["config"] = json.loads(row["config"] or "{}")
        except ValueError:
            row["config"] = {}
    return {"items": rows}


@source_admin_router.post("/collectors", status_code=http_status.HTTP_201_CREATED)
def register_collector(data: CollectorCreate, request: Request,
                       user: dict = Depends(security.require("sources.manage"))):
    who, ip = actor(user, request)
    host = _validate_host(data.host)
    try:
        secret, row = collectors.register(data.id, data.name, host, data.os, data.version,
                                          json.dumps(data.config), who)
    except Exception:
        fail(http_status.HTTP_409_CONFLICT, "Collector konnte nicht registriert werden")
    with db.session(write=True) as con:
        con.execute(
            "INSERT OR IGNORE INTO data_sources(id,name,type,status,config,enabled,description,vendor,"
            "product,connection_type,config_status,host,created_at,expected_interval_seconds) "
            "VALUES(?,?,'collector','connecting',?,1,?,'Collector',?,'collector','complete',?,?,900)",
            ("collector:" + data.id, "Collector " + data.name, json.dumps({"collector_id": data.id}),
             "Collector-Telemetrie", data.os or "Generic", host, db.now()))
    return {"ok": True, "id": data.id, "secret": secret, "collector": row,
            "notice": "Secret wird nur einmal zurückgegeben und niemals im Klartext gespeichert."}


@source_admin_router.put("/collectors/{collector_id}")
def update_collector(collector_id: str, data: CollectorUpdate, request: Request,
                     user: dict = Depends(security.require("sources.manage"))):
    who, ip = actor(user, request)
    payload = {k: v for k, v in data.model_dump(exclude_unset=True).items() if v is not None}
    if not payload:
        fail(http_status.HTTP_400_BAD_REQUEST, "Keine Änderungen")
    if "host" in payload:
        payload["host"] = _validate_host(payload["host"])
    if "config" in payload:
        payload["config"] = json.dumps(payload["config"])
    with db.session(write=True) as con:
        if not db.one(con, "SELECT 1 FROM collectors WHERE id=?", (collector_id,)):
            fail(http_status.HTTP_404_NOT_FOUND, "Collector nicht gefunden")
        con.execute("UPDATE collectors SET " + ",".join(f"{k}=?" for k in payload) + " WHERE id=?",
                    (*payload.values(), collector_id))
        db.log_connection(con, "collector", collector_id, "updated", "connecting", "", who)
        db.audit(con, who, "collector_updated", "collectors", collector_id,
                 ",".join(payload), user["user_id"], ip, severity="warning")
    return {"ok": True}


@source_admin_router.post("/collectors/{collector_id}/rotate")
def rotate_collector(collector_id: str, request: Request,
                     user: dict = Depends(security.require("sources.manage"))):
    who, ip = actor(user, request)
    try:
        secret, row = collectors.rotate(collector_id, who)
    except ValueError:
        fail(http_status.HTTP_404_NOT_FOUND, "Collector nicht gefunden")
    return {"ok": True, "id": collector_id, "secret": secret, "collector": row,
            "notice": "Neues Secret nur einmal sichtbar; alte Tokens sind ungültig."}


@source_admin_router.post("/collectors/{collector_id}/status")
def collector_status(collector_id: str, data: SourceStatus, request: Request,
                     user: dict = Depends(security.require("sources.manage"))):
    who, ip = actor(user, request)
    try:
        row = collectors.set_enabled(collector_id, data.action != "disable", who)
    except ValueError:
        fail(http_status.HTTP_404_NOT_FOUND, "Collector nicht gefunden")
    with db.session(write=True) as con:
        con.execute("UPDATE data_sources SET enabled=?, status=? WHERE id=?",
                    (1 if data.action != "disable" else 0,
                     "no_data" if data.action != "disable" else "disabled", "collector:" + collector_id))
    return {"ok": True, "collector": row}


@live_router.get("/agents")
def list_agents(user: dict = Depends(security.require("events.view"))):
    with db.session() as con:
        rows = db.rows(con, "SELECT * FROM agents ORDER BY hostname,id")
    for row in rows:
        try:
            row["config"] = json.loads(row["config"] or "{}")
        except ValueError:
            row["config"] = {}
    return {"items": rows}


@collector_router.post("/token")
def collector_token(data: CollectorToken, request: Request):
    ip = request.client.host if request.client else "unknown"
    now = time.monotonic()
    with _token_lock:
        attempts = [t for t in _token_attempts.get(ip, []) if now - t < 60]
        if len(attempts) >= 10:
            fail(http_status.HTTP_429_TOO_MANY_REQUESTS, "Zu viele Token-Anfragen")
        attempts.append(now)
        _token_attempts[ip] = attempts
    try:
        token = collectors.issue_token(data.id, data.secret)
    except Exception:
        fail(http_status.HTTP_401_UNAUTHORIZED, "Collector-Zugangsdaten ungültig")
    return {"token": token, "token_type": "Bearer",
            "expires_in": config.COLLECTOR_TOKEN_TTL_SECONDS}


def _authenticated_collector(authorization: str = Header(..., alias="X-Collector-Token")) -> dict:
    try:
        return collectors.authenticate(authorization)
    except Exception:
        fail(http_status.HTTP_401_UNAUTHORIZED, "Collector-Token ungültig oder abgelaufen")


def _consume_nonce(request: Request, collector_id: str) -> None:
    try:
        collectors.consume_nonce(collector_id,
                                 request.headers.get("X-Collector-Nonce", ""),
                                 request.headers.get("X-Collector-Timestamp", ""))
    except ValueError as exc:
        fail(http_status.HTTP_400_BAD_REQUEST, str(exc))


@collector_router.post("/heartbeat")
def collector_heartbeat(envelope: CollectorEnvelope, request: Request,
                        collector: dict = Depends(_authenticated_collector)):
    _consume_nonce(request, collector["id"])
    if not collectors.rate_allowed(collector["id"]):
        fail(http_status.HTTP_429_TOO_MANY_REQUESTS, "Collector-Ratenlimit erreicht")
    collectors.heartbeat(collector["id"], envelope.status)
    with db.session(write=True) as con:
        con.execute("UPDATE collectors SET host=?, os=?, version=? WHERE id=?",
                    (envelope.host[:253], envelope.os[:120], envelope.version[:80], collector["id"]))
        db.log_connection(con, "collector", collector["id"], "heartbeat", envelope.status[:40],
                          "Collector-Meldung empfangen", collector["id"])
    bridge.publish_sync({"kind": "collector", "id": collector["id"], "status": envelope.status,
                         "ts": db.now()})
    return {"ok": True}


@collector_router.post("/events")
def collector_events(envelope: CollectorEvent, request: Request,
                     collector: dict = Depends(_authenticated_collector)):
    _consume_nonce(request, collector["id"])
    if not collectors.rate_allowed(collector["id"]):
        fail(http_status.HTTP_429_TOO_MANY_REQUESTS, "Collector-Ratenlimit erreicht")
    source_id = envelope.source_id or "collector:" + collector["id"]
    default_source = "collector:" + collector["id"]
    if "/" in source_id or len(source_id) > 120:
        fail(http_status.HTTP_400_BAD_REQUEST, "Ungültige Quell-ID")
    if source_id != default_source:
        # Ein Collector darf nur für Quellen einliefern, die ihm administrativ
        # zugeordnet wurden – keine beliebigen Source-IDs spoofen.
        with db.session() as con:
            bound = db.one(con, "SELECT type,config FROM data_sources WHERE id=?", (source_id,))
        cfg = {}
        try:
            cfg = json.loads((bound or {}).get("config") or "{}")
        except ValueError:
            cfg = {}
        if not bound or bound["type"] not in ("collector", "linux", "windows", "firewall", "generic") \
                or str(cfg.get("collector_id", "")) != collector["id"]:
            fail(http_status.HTTP_400_BAD_REQUEST, "Quelle ist diesem Collector nicht zugeordnet")
    try:
        raw_id = worker.enqueue(
            envelope.payload, source_id, envelope.format, envelope.source_type,
            endpoint_id="collector-" + collector["id"],
            source_ip=(request.client.host if request.client else ""),
            collector_id=collector["id"])
    except worker.IngestError as exc:
        collectors.record_error(collector["id"], str(exc))
        fail(http_status.HTTP_400_BAD_REQUEST, str(exc))
    return {"ok": True, "queued": True, "raw_id": raw_id, "source_id": source_id}


@live_router.get("/connectors/wazuh")
def wazuh_status(user: dict = Depends(security.require("system.view"))):
    return wazuh.status()


@source_admin_router.put("/connectors/wazuh/config")
def configure_wazuh(cfg: dict, request: Request,
                    user: dict = Depends(security.require("integrations.manage"))):
    who, ip = actor(user, request)
    try:
        result = wazuh.save_config(cfg, who)
    except Exception as exc:
        fail(http_status.HTTP_400_BAD_REQUEST, str(exc))
    return result


@source_admin_router.post("/connectors/wazuh/test")
def test_wazuh(request: Request,
               user: dict = Depends(security.require("integrations.manage"))):
    who, ip = actor(user, request)
    return wazuh.test(who)


@source_admin_router.post("/connectors/wazuh/sync")
def sync_wazuh(request: Request,
               user: dict = Depends(security.require("integrations.manage"))):
    who, ip = actor(user, request)
    return wazuh.sync(who)


@live_router.get("/integration-logs")
def integration_logs(limit: int = 200, user: dict = Depends(security.require("system.view"))):
    with db.session() as con:
        rows = db.rows(con,
            "SELECT 'connection' AS type, entity_type, entity_id, action, status, detail, actor, "
            "created_at FROM connection_logs UNION ALL "
            "SELECT 'audit', entity, entity_id, action, severity, detail, actor, ts "
            "FROM audit_log WHERE entity IN ('integrations','data_sources','collectors','health_events') "
            "ORDER BY created_at DESC LIMIT ?", (integer(limit, 200, 1, 1000),))
    return {"items": rows}


def _stream_rows(q: str, severity: str, event_type: str, ip: str, user_filter: str,
                 host: str, source: str, date_from: str, date_to: str, status_filter: str,
                 limit: int) -> list[dict]:
    clauses, args = ["1=1"], []
    if q:
        clauses.append("(title LIKE ? OR description LIKE ? OR raw LIKE ? OR normalized_json LIKE ?)")
        args.extend([f"%{q[:200]}%"] * 4)
    for column, value in (("severity", severity), ("event_type", event_type), ("host_name", host),
                          ("source_id", source), ("status", status_filter)):
        if value:
            clauses.append(f"e.{column}=?")
            args.append(value[:120])
    if ip:
        clauses.append("(e.src_ip=? OR e.dst_ip=?)")
        args.extend([ip[:64], ip[:64]])
    if user_filter:
        clauses.append("e.user_name LIKE ?")
        args.append(f"%{user_filter[:120]}%")
    if date_from:
        clauses.append("e.ts>=?")
        args.append(date_from[:40])
    if date_to:
        clauses.append("e.ts<=?")
        args.append(date_to[:40])
    with db.session() as con:
        return db.rows(con,
            "SELECT e.id,e.event_uid,e.ts,e.received_at,e.source_id,e.collector_id,e.host_name,"
            "e.event_type,e.severity,e.title,e.description,e.raw,e.src_ip,e.dst_ip,e.user_name,"
            "e.status,e.is_demo,e.latency_ms,"
            "(SELECT COUNT(*) FROM alerts a WHERE a.event_id=e.id) AS alerts "
            "FROM events e WHERE " + " AND ".join(clauses) +
            " ORDER BY e.ts DESC, e.id DESC LIMIT ?", (*args, integer(limit, 100, 1, 500)))


@live_router.get("/stream")
def live_stream(q: str = "", severity: str = "", event_type: str = "", ip: str = "",
                user: str = "", host: str = "", source: str = "", date_from: str = "",
                date_to: str = "", status: str = "", limit: int = 100,
                user_ctx: dict = Depends(security.require("events.view"))):
    items = _stream_rows(q, severity, event_type, ip, user, host, source, date_from, date_to,
                         status, limit)
    return {"items": items, "total_displayed": len(items),
            "data_available": bool(items), "generated_at": db.now()}


@live_router.get("/stream/export")
def export_stream(q: str = "", severity: str = "", event_type: str = "", ip: str = "",
                  user: str = "", host: str = "", source: str = "", date_from: str = "",
                  date_to: str = "", status: str = "", limit: int = 1000,
                  user_ctx: dict = Depends(security.require("events.export"))):
    items = _stream_rows(q, severity, event_type, ip, user, host, source, date_from, date_to,
                         status, limit)
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["Zeit", "Event-ID", "Quelle", "Collector", "Host", "Typ", "Schwere",
                     "Benutzer", "Quell-IP", "Ziel-IP", "Titel", "Beschreibung", "Rohdaten",
                     "Status", "Alerts", "Demo"])
    for row in items:
        writer.writerow([row["ts"], row["event_uid"], row["source_id"], row["collector_id"],
                         row["host_name"], row["event_type"], row["severity"], row["user_name"],
                         row["src_ip"], row["dst_ip"], row["title"], row["description"],
                         row["raw"], row["status"], row["alerts"], bool(row["is_demo"])])
    return Response(content=out.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": 'attachment; filename="soc-live-stream.csv"'})
