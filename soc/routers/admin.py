"""Administration: Benutzer, Rollen, Datenquellen, Integrationen, Konfiguration, Demodaten."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request, status as http_status
from pydantic import BaseModel

from .. import config, db, demo as demo_core, integrations, security, worker
from ..api_helpers import actor, client_ip, fail, integer

router = APIRouter(prefix="/api/admin", tags=["admin"])


class UserData(BaseModel):
    username: str
    password: str = ""
    role: str = "analyst_l1"
    full_name: str = ""
    email: str = ""
    active: bool = True


class UserPatch(BaseModel):
    role: str | None = None
    active: bool | None = None
    full_name: str | None = None
    email: str | None = None
    unlock: bool | None = None


class SourcePatch(BaseModel):
    enabled: bool | None = None
    name: str | None = None
    description: str | None = None


@router.get("/users")
def list_users(user: dict = Depends(security.require("admin.users"))):
    with db.session() as con:
        rows = db.rows(con, "SELECT id,username,role,full_name,email,mfa_enabled,active,failed_logins,"
                            "locked_until,created_at,last_login FROM users ORDER BY username")
    for row in rows:
        row["role_label"] = security.ROLE_LABELS.get(row["role"], row["role"])
        row["mfa_enabled"] = bool(row["mfa_enabled"])
    return {"items": rows, "roles": security.ROLE_LABELS}


@router.post("/users", status_code=http_status.HTTP_201_CREATED)
def create_user(data: UserData, request: Request, user: dict = Depends(security.require("admin.users"))):
    who, ip = actor(user, request)
    if data.role not in security.ROLE_PERMISSIONS:
        fail(http_status.HTTP_400_BAD_REQUEST, "Unbekannte Rolle")
    if len(data.password) < 12:
        fail(http_status.HTTP_400_BAD_REQUEST, "Passwort mindestens 12 Zeichen")
    salt, digest = security.hash_password(data.password)
    with db.session(write=True) as con:
        try:
            con.execute("INSERT INTO users(username,password_hash,salt,role,full_name,email,created_at) "
                        "VALUES(?,?,?,?,?,?,?)",
                        (data.username.strip(), digest, salt, data.role, data.full_name[:120],
                         data.email[:120], db.now()))
        except Exception:
            fail(http_status.HTTP_409_CONFLICT, "Benutzername bereits vorhanden")
        db.audit(con, who, "user_created", "users", data.username, data.role, user["user_id"], ip, "warning")
    return {"ok": True}


@router.put("/users/{user_id}")
def patch_user(user_id: int, data: UserPatch, request: Request,
               user: dict = Depends(security.require("admin.users"))):
    who, ip = actor(user, request)
    payload = {k: v for k, v in data.model_dump(exclude_unset=True).items() if v is not None}
    if "role" in payload and payload["role"] not in security.ROLE_PERMISSIONS:
        fail(http_status.HTTP_400_BAD_REQUEST, "Unbekannte Rolle")
    with db.session(write=True) as con:
        target = db.one(con, "SELECT username,role FROM users WHERE id=?", (user_id,))
        if not target:
            fail(http_status.HTTP_404_NOT_FOUND, "Benutzer nicht gefunden")
        if target["role"] == "admin" and (payload.get("role") not in (None, "admin")
                                          or payload.get("active") is False):
            admins = db.one(con, "SELECT COUNT(*) AS n FROM users WHERE role='admin' AND active=1")["n"]
            if admins <= 1:
                fail(http_status.HTTP_400_BAD_REQUEST, "Letzter Administrator darf nicht degradiert werden")
        for key in list(payload):
            if key == "unlock":
                con.execute("UPDATE users SET failed_logins=0, locked_until=NULL WHERE id=?", (user_id,))
                payload.pop("unlock")
        if payload:
            con.execute("UPDATE users SET " + ",".join(f"{k}=?" for k in payload) + " WHERE id=?",
                        (*[int(v) if isinstance(v, bool) else v for v in payload.values()], user_id))
        db.audit(con, who, "user_updated", "users", target["username"], ",".join(
            list(payload) + (["unlock"] if data.unlock else [])), user["user_id"], ip, "warning")
    return {"ok": True}


@router.get("/roles")
def roles(user: dict = Depends(security.require("admin.roles"))):
    return {"items": [{"role": key, "label": label, "permissions": sorted(perms)}
                      for key, label, perms in
                      [(key, label, security.ROLE_PERMISSIONS[key])
                       for key, label in security.ROLE_LABELS.items()]]}


@router.get("/sources")
def sources(user: dict = Depends(security.require("admin.sources"))):
    with db.session() as con:
        return {"items": db.rows(con, "SELECT * FROM data_sources ORDER BY name")}


@router.put("/sources/{source_id}")
def patch_source(source_id: str, data: SourcePatch, request: Request,
                 user: dict = Depends(security.require("admin.sources"))):
    who, ip = actor(user, request)
    payload = {k: v for k, v in data.model_dump(exclude_unset=True).items() if v is not None}
    if not payload:
        fail(http_status.HTTP_400_BAD_REQUEST, "Keine Änderungen")
    with db.session(write=True) as con:
        if not db.one(con, "SELECT 1 FROM data_sources WHERE id=?", (source_id,)):
            fail(http_status.HTTP_404_NOT_FOUND, "Datenquelle nicht gefunden")
        con.execute("UPDATE data_sources SET " + ",".join(f"{k}=?" for k in payload) + " WHERE id=?",
                    (*[int(v) if isinstance(v, bool) else v for v in payload.values()], source_id))
        db.audit(con, who, "source_updated", "data_sources", source_id, ",".join(payload),
                 user["user_id"], ip)
    return {"ok": True}


@router.post("/sources/{source_id}/test")
def test_source(source_id: str, request: Request, user: dict = Depends(security.require("admin.sources"))):
    who, ip = actor(user, request)
    if source_id == "syslog":
        with db.session() as con:
            row = db.one(con, "SELECT status,last_error FROM data_sources WHERE id='syslog'")
        if not row:
            fail(http_status.HTTP_404_NOT_FOUND, "Datenquelle nicht gefunden")
        return {"ok": row["status"] == "connected",
                "message": row["last_error"] or "Syslog-Status: " + row["status"]}
    return {"ok": True, "message": "Quelle wird über die Event-Pipeline fortlaufend geprüft"}


@router.get("/integrations")
def get_integrations(user: dict = Depends(security.require("admin.integrations"))):
    return {"items": integrations.list_integrations()}


@router.put("/integrations/{integration_id}")
def configure_integration(integration_id: str, data: dict, request: Request,
                          user: dict = Depends(security.require("admin.integrations"))):
    who, ip = actor(user, request)
    ok, message = integrations.configure(integration_id, data, who)
    if not ok:
        fail(http_status.HTTP_404_NOT_FOUND, message)
    return {"ok": True, "message": message}


@router.post("/integrations/{integration_id}/test")
def test_integration(integration_id: str, request: Request,
                     user: dict = Depends(security.require("admin.integrations"))):
    who, ip = actor(user, request)
    ok, message = integrations.test(integration_id, who)
    return {"ok": ok, "message": message}


@router.get("/config")
def get_config(user: dict = Depends(security.require("admin.config"))):
    with db.session() as con:
        rows = db.rows(con, "SELECT key,value,encrypted,updated_at FROM settings ORDER BY key")
    for row in rows:
        if row["encrypted"]:
            try:
                row["value"] = security.masked(security.decrypt(row["value"]))
            except Exception:
                row["value"] = "<entschlüsselungsfehler>"
    return {"items": rows, "runtime": {
        "version": "1.0.0", "host": config.HOST, "port": config.PORT,
        "retention_days": config.RETENTION_DAYS, "syslog_enabled": config.SYSLOG_ENABLED,
        "syslog_port": config.SYSLOG_PORT}}


@router.put("/config/{key}")
def set_config(key: str, data: dict, request: Request,
               user: dict = Depends(security.require("admin.config"))):
    who, ip = actor(user, request)
    value = str(data.get("value", ""))
    encrypted = bool(data.get("encrypted"))
    stored = security.encrypt(value) if encrypted else value
    with db.session(write=True) as con:
        con.execute("INSERT OR REPLACE INTO settings(key,value,encrypted,updated_at) VALUES(?,?,?,?)",
                    (key[:100], stored, int(encrypted), db.now()))
        db.audit(con, who, "config_updated", "settings", key, "Wert gespeichert",
                 user["user_id"], ip, "warning")
    return {"ok": True}


@router.post("/demo/seed")
def seed_demo(request: Request, user: dict = Depends(security.require("admin.config"))):
    if not config.DEMO_ALLOWED:
        fail(http_status.HTTP_403_FORBIDDEN, "Demodaten sind deaktiviert")
    who, ip = actor(user, request)
    counts = demo_core.seed_demo()
    with db.session(write=True) as con:
        db.audit(con, who, "demo_seed", "demo", "", str(counts), user["user_id"], ip, "warning")
    return {"ok": True, "counts": counts, "notice": "SYNTHETISCHE DEMODATEN – nicht als Live-Telemetrie interpretieren"}


@router.post("/demo/clear")
def clear_demo(request: Request, user: dict = Depends(security.require("admin.config"))):
    who, ip = actor(user, request)
    removed = demo_core.clear_demo()
    with db.session(write=True) as con:
        db.audit(con, who, "demo_clear", "demo", "", f"{removed} Datensätze", user["user_id"], ip)
    return {"ok": True, "removed": removed}


@router.get("/status")
def status_info(user: dict = Depends(security.require("analytics.read"))):
    config.ingest_token()
    with db.session() as con:
        counts = {table: db.one(con, f"SELECT COUNT(*) AS n FROM {table}")["n"]
                  for table in ("events", "alerts", "incidents", "iocs", "assets", "vulnerabilities")}
    return {"version": "1.0.0", "database": str(config.DB_PATH.name), "counts": counts,
            "worker": "running" if worker._thread and worker._thread.is_alive() else "stopped",
            "ingest_token_configured": bool(config.ingest_token())}
