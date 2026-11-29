"""Administration: IAM, Benutzer, Rollen, Policies, Sitzungen und Fachkonfiguration."""
from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, Query, Request, status as http_status
from pydantic import BaseModel, ConfigDict, Field

from .. import config, db, demo as demo_core, iam, integrations, security, worker
from ..api_helpers import actor, client_ip, fail
from ..iam_catalog import PERMISSIONS, ROLE_LABELS, canonical_permission, is_super_role

router = APIRouter(prefix="/api/admin", tags=["admin"])


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class UserData(StrictModel):
    username: str = Field(min_length=3, max_length=80)
    # Die konkrete Länge wird aus der Richtlinie geprüft, nicht statisch hier.
    password: str = Field(min_length=1, max_length=256)
    role: str = "analyst_l1"
    roles: list[str] = Field(default_factory=list, max_length=8)
    full_name: str = Field(default="", max_length=120)
    first_name: str = Field(default="", max_length=80)
    last_name: str = Field(default="", max_length=80)
    email: str = Field(default="", max_length=160)
    active: bool = True
    mfa_required: bool = False


class UserPatch(StrictModel):
    role: str | None = Field(default=None, max_length=60)
    roles: list[str] | None = Field(default=None, max_length=8)
    active: bool | None = None
    status: str | None = Field(default=None, pattern="^(active|disabled|archived)$")
    full_name: str | None = Field(default=None, max_length=120)
    first_name: str | None = Field(default=None, max_length=80)
    last_name: str | None = Field(default=None, max_length=80)
    email: str | None = Field(default=None, max_length=160)
    unlock: bool | None = None
    mfa_required: bool | None = None
    revoke_sessions: bool | None = None


class RoleCreate(StrictModel):
    role_key: str = Field(min_length=3, max_length=60, pattern=r"^[a-z][a-z0-9_]*$")
    label: str = Field(min_length=2, max_length=80)
    description: str = Field(default="", max_length=300)
    permissions: list[str] = Field(default_factory=list, max_length=200)


class RolePatch(StrictModel):
    label: str | None = Field(default=None, max_length=80)
    description: str | None = Field(default=None, max_length=300)
    active: bool | None = None
    permissions: list[str] | None = Field(default=None, max_length=200)


class UserPermissionGrant(StrictModel):
    permission: str = Field(min_length=3, max_length=100)
    effect: str = Field(default="allow", pattern="^(allow|deny)$")


class SourcePatch(BaseModel):
    enabled: bool | None = None
    name: str | None = None
    description: str | None = None


def _who(request: Request, user: dict) -> tuple[str, str]:
    return actor(user, request)


def _is_super(user: dict) -> bool:
    roles = user.get("roles") or [user.get("role", "")]
    return any(is_super_role(str(r)) for r in roles)


def _perms(user: dict) -> set[str]:
    return {canonical_permission(str(p)) for p in (user.get("permissions") or set())}


def _validate_roles(con, roles: list[str], primary: str | None = None) -> list[str]:
    values = [str(r).strip().lower() for r in roles if str(r).strip()]
    if primary:
        values.append(primary)
    result = sorted(set(values))
    if not result:
        fail(http_status.HTTP_400_BAD_REQUEST, "Mindestens eine Rolle erforderlich")
    known = {row["role_key"] for row in db.rows(con, "SELECT role_key FROM roles WHERE active=1")}
    unknown = [r for r in result if r not in known]
    if unknown:
        fail(http_status.HTTP_400_BAD_REQUEST, "Unbekannte Rollen: " + ", ".join(unknown))
    return result


def _set_roles(con, user_id: int, roles: list[str], granted_by: int) -> None:
    con.execute("DELETE FROM user_roles WHERE user_id=?", (user_id,))
    for role in roles:
        con.execute("INSERT INTO user_roles(user_id,role_key,assigned_by,assigned_at) VALUES(?,?,?,?)",
                    (user_id, role, granted_by, db.now()))


def _active_admin_ids(con) -> set[int]:
    rows = db.rows(
        con, "SELECT DISTINCT u.id FROM users u LEFT JOIN user_roles ur ON ur.user_id=u.id "
             "WHERE u.active=1 AND u.status='active' AND (u.role='admin' OR ur.role_key='admin')")
    return {int(r["id"]) for r in rows}


def _guard_last_admin(con, target_id: int, new_roles: list[str], active: bool, new_status: str) -> None:
    admins = _active_admin_ids(con)
    if target_id not in admins:
        return
    still_admin = target_id in admins and "admin" in new_roles and active and new_status == "active"
    if not still_admin and len(admins) <= 1:
        fail(http_status.HTTP_400_BAD_REQUEST, "Letzter aktiver Super Admin darf nicht degradiert werden")


def _user_row(con, user_id: int) -> dict:
    row = db.one(con, "SELECT * FROM users WHERE id=?", (user_id,))
    if not row:
        fail(http_status.HTTP_404_NOT_FOUND, "Benutzer nicht gefunden")
    return row


@router.get("/users")
def list_users(user: dict = Depends(security.require("users.view"))):
    with db.session() as con:
        rows = db.rows(
            con, "SELECT id,username,role,full_name,first_name,last_name,email,mfa_enabled,mfa_required,"
                 "status,active,failed_logins,failed_mfa,locked_until,must_change_password,"
                 "iam_version,created_at,updated_at,last_login FROM users ORDER BY username")
        for row in rows:
            row["roles"] = iam.roles_for_user(con, row["id"])
            row["role_label"] = ROLE_LABELS.get(row["role"], row["role"])
            row["mfa_enabled"] = bool(row["mfa_enabled"])
    return {"items": rows, "roles": ROLE_LABELS, "total": len(rows)}


@router.post("/users", status_code=http_status.HTTP_201_CREATED)
def create_user(data: UserData, request: Request, user: dict = Depends(security.require("users.create"))):
    who, ip = _who(request, user)
    with db.session(write=True) as con:
        roles = _validate_roles(con, data.roles, data.role)
        try:
            iam.assert_assignable(con, user, roles)
        except PermissionError as exc:
            fail(http_status.HTTP_403_FORBIDDEN, str(exc))
        row = db.one(con, "SELECT id FROM users WHERE username=? COLLATE NOCASE", (data.username.strip(),))
        if row:
            fail(http_status.HTTP_409_CONFLICT, "Benutzername bereits vorhanden")
        if data.email:
            duplicate = db.one(con, "SELECT id FROM users WHERE email=? COLLATE NOCASE", (data.email.strip(),))
            if duplicate:
                fail(http_status.HTTP_409_CONFLICT, "E-Mail bereits vorhanden")
        try:
            iam.validate_password(con, data.password)
        except ValueError as exc:
            fail(http_status.HTTP_400_BAD_REQUEST, str(exc))
        salt, digest = security.hash_password(data.password)
        cur = con.execute(
            "INSERT INTO users(username,password_hash,salt,role,full_name,first_name,last_name,email,"
            "mfa_required,status,active,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (data.username.strip(), digest, salt, data.role, data.full_name, data.first_name,
             data.last_name, data.email, int(data.mfa_required),
             "active" if data.active else "disabled", int(data.active), db.now(), db.now()))
        user_id = int(cur.lastrowid)
        _set_roles(con, user_id, roles, int(user["user_id"]))
        iam.record_password(con, user_id, iam.password_fingerprint(data.password))
        db.audit(con, who, "user_created", "users", data.username,
                 "Rollen: " + ",".join(roles), user["user_id"], ip, "warning")
        iam.log_auth(con, "user_created", "success", "Benutzer angelegt", user_id=user_id,
                     username=data.username, ip=ip, ua=iam.user_agent(request),
                     cid=iam.correlation_id(request), metadata={"roles": roles}, severity="warning")
    return {"ok": True, "id": user_id, "roles": roles}


@router.put("/users/{user_id}")
def patch_user(user_id: int, data: UserPatch, request: Request,
               user: dict = Depends(security.require("users.update"))):
    who, ip = _who(request, user)
    payload = {k: v for k, v in data.model_dump(exclude_unset=True).items() if v is not None}
    sensitive = bool({"role", "roles", "active", "status", "mfa_required"} & set(payload))
    if user_id == int(user["user_id"]) and sensitive:
        fail(http_status.HTTP_403_FORBIDDEN, "Eigene administrative Attribute können nicht geändert werden")
    with db.session(write=True) as con:
        target = _user_row(con, user_id)
        current_roles = iam.roles_for_user(con, user_id)
        roles = _validate_roles(con, data.roles or [], data.role) if (
            data.role is not None or data.roles is not None) else current_roles
        primary = data.role or (
            data.roles[0] if data.roles else target["role"])
        if primary not in roles:
            roles = sorted(set(roles) | {primary})
        if data.role is not None or data.roles is not None:
            try:
                iam.assert_assignable(con, user, roles)
            except PermissionError as exc:
                fail(http_status.HTTP_403_FORBIDDEN, str(exc))
        new_active = data.active if data.active is not None else bool(target["active"])
        new_status = data.status or ("active" if new_active else "disabled")
        _guard_last_admin(con, user_id, roles, new_active, new_status)
        con.execute("UPDATE users SET role=?,status=?,active=?,updated_at=? WHERE id=?",
                    (primary, new_status, int(new_active), db.now(), user_id))
        if data.role is not None or data.roles is not None:
            _set_roles(con, user_id, roles, int(user["user_id"]))
        if "full_name" in payload:
            con.execute("UPDATE users SET full_name=? WHERE id=?", (payload["full_name"], user_id))
        for field in ("first_name", "last_name", "email"):
            if field in payload:
                con.execute(f"UPDATE users SET {field}=? WHERE id=?", (payload[field], user_id))
        if "mfa_required" in payload:
            con.execute("UPDATE users SET mfa_required=? WHERE id=?", (int(data.mfa_required), user_id))
        if data.unlock:
            con.execute("UPDATE users SET failed_logins=0,failed_mfa=0,locked_until=NULL,"
                        "mfa_locked_until=NULL WHERE id=?", (user_id,))
        if new_status != "active" or data.revoke_sessions or data.role is not None or data.roles is not None:
            count = iam.revoke_sessions(con, user_id, "account_updated")
        else:
            count = 0
        if new_status == "archived":
            con.execute("UPDATE users SET archived_at=? WHERE id=?", (db.now(), user_id))
        reason = ",".join(payload)
        db.audit(con, who, "user_updated", "users", target["username"], reason,
                 user["user_id"], ip, "warning")
        iam.log_auth(con, "user_updated", "success", "Benutzer aktualisiert: " + reason,
                     user_id=user_id, username=target["username"], ip=ip,
                     ua=iam.user_agent(request), cid=iam.correlation_id(request),
                     metadata={"fields": sorted(payload), "revoked_sessions": count}, severity="warning")
    return {"ok": True, "revoked_sessions": count}


@router.post("/users/{user_id}/password-reset")
def reset_user_password(user_id: int, request: Request,
                        user: dict = Depends(security.require("users.reset_password"))):
    who, ip = _who(request, user)
    if user_id == int(user["user_id"]):
        fail(http_status.HTTP_403_FORBIDDEN, "Eigenes Passwort über /api/auth/password ändern")
    temporary = secrets.token_urlsafe(18)
    with db.session(write=True) as con:
        target = _user_row(con, user_id)
        salt, digest = security.hash_password(temporary)
        con.execute("UPDATE users SET salt='',password_hash=?,must_change_password=1,updated_at=? WHERE id=?",
                    (digest, db.now(), user_id))
        iam.record_password(con, user_id, iam.password_fingerprint(temporary))
        count = iam.revoke_sessions(con, user_id, "password_reset_by_admin")
        con.execute("UPDATE password_reset_requests SET status='handled',handled_by=?,handled_at=? "
                    "WHERE user_id=? AND status='open'", (user["user_id"], db.now(), user_id))
        db.audit(con, who, "user_password_reset", "users", target["username"],
                 "Temporäres Passwort einmalig ausgegeben", user["user_id"], ip, "critical")
        iam.log_auth(con, "user_password_reset", "success", "Passwort durch Admin zurückgesetzt",
                     user_id=user_id, username=target["username"], ip=ip,
                     ua=iam.user_agent(request), cid=iam.correlation_id(request),
                     metadata={"revoked_sessions": count}, severity="critical")
    return {"ok": True, "temporary_password": temporary, "must_change_password": True,
            "notice": "Nur einmal anzeigen; das Konto muss das Passwort bei der nächsten Anmeldung ändern."}


@router.post("/users/{user_id}/mfa-reset")
def reset_user_mfa(user_id: int, request: Request,
                   user: dict = Depends(security.require("users.reset_password"))):
    who, ip = _who(request, user)
    with db.session(write=True) as con:
        target = _user_row(con, user_id)
        con.execute("UPDATE users SET mfa_enabled=0,mfa_secret=NULL,failed_mfa=0,mfa_locked_until=NULL,"
                    "totp_last_counter=0,updated_at=? WHERE id=?", (db.now(), user_id))
        con.execute("DELETE FROM mfa_recovery_codes WHERE user_id=?", (user_id,))
        count = iam.revoke_sessions(con, user_id, "mfa_reset_by_admin")
        db.audit(con, who, "user_mfa_reset", "users", target["username"],
                 "MFA zurückgesetzt, erneute Einrichtung erforderlich", user["user_id"], ip, "critical")
        iam.log_auth(con, "user_mfa_reset", "success", "MFA durch Admin zurückgesetzt",
                     user_id=user_id, username=target["username"], ip=ip,
                     ua=iam.user_agent(request), cid=iam.correlation_id(request),
                     metadata={"revoked_sessions": count}, severity="critical")
    return {"ok": True, "mfa_enabled": False, "relogin_required": True}


@router.post("/users/{user_id}/emergency-code")
def issue_emergency_code(user_id: int, request: Request,
                         user: dict = Depends(security.require("users.reset_password"))):
    """Einmaliger Break-Glass-Code, nur für Super-Admins und Super-Admin-Ziele."""
    if not _is_super(user):
        fail(http_status.HTTP_403_FORBIDDEN, "Notfallcode nur durch Super Admin ausstellbar")
    who, ip = _who(request, user)
    code = secrets.token_urlsafe(24)
    with db.session(write=True) as con:
        target = _user_row(con, user_id)
        roles = iam.roles_for_user(con, user_id)
        if not any(is_super_role(r) for r in roles):
            fail(http_status.HTTP_400_BAD_REQUEST, "Notfallzugang nur für Super-Admins")
        salt, digest = security.hash_password(code)
        con.execute("UPDATE users SET emergency_code_hash=?,emergency_code_salt=?,"
                    "emergency_code_used_at=NULL,updated_at=? WHERE id=?",
                    (digest, salt, db.now(), user_id))
        count = iam.revoke_sessions(con, user_id, "emergency_code_issued")
        db.audit(con, who, "emergency_code_issued", "users", target["username"],
                 "Einmaliger Notfallcode ausgestellt", user["user_id"], ip, "critical")
        iam.log_auth(con, "emergency_code_issued", "success", "Einmaliger Notfallcode ausgestellt",
                     user_id=user_id, username=target["username"], ip=ip,
                     ua=iam.user_agent(request), cid=iam.correlation_id(request),
                     metadata={"revoked_sessions": count}, severity="critical")
    return {"recovery_code": code, "notice": "Einmalig; nach Verwendung sofort Passwort ändern."}


@router.get("/users/{user_id}/login-history")
def user_login_history(user_id: int, user: dict = Depends(security.require("users.view")),
                       limit: int = Query(100, ge=1, le=500)):
    with db.session() as con:
        _user_row(con, user_id)
        items = db.rows(con, "SELECT ts,result,ip,user_agent,method,failure_reason,correlation_id,"
                             "session_id FROM login_history WHERE user_id=? ORDER BY id DESC LIMIT ?",
                        (user_id, limit))
    return {"items": items, "total": len(items)}


@router.get("/users/{user_id}/sessions")
def user_sessions(user_id: int, user: dict = Depends(security.require("sessions.view"))):
    with db.session() as con:
        _user_row(con, user_id)
        items = db.rows(con, "SELECT jti,created_at,expires_at,last_seen_at,absolute_expires_at,ip,"
                             "user_agent,revoked,revoked_at,revoke_reason,scope FROM sessions "
                             "WHERE user_id=? ORDER BY created_at DESC LIMIT 200", (user_id,))
    return {"items": items, "total": len(items)}


@router.delete("/users/{user_id}/sessions/{sid}")
def revoke_user_session(user_id: int, sid: str, request: Request,
                        user: dict = Depends(security.require("sessions.revoke"))):
    who, ip = _who(request, user)
    with db.session(write=True) as con:
        target = _user_row(con, user_id)
        row = db.one(con, "SELECT jti FROM sessions WHERE jti=? AND user_id=?", (sid, user_id))
        if not row:
            fail(http_status.HTTP_404_NOT_FOUND, "Sitzung nicht gefunden")
        con.execute("UPDATE sessions SET revoked=1,revoked_at=?,revoke_reason='admin_revoke' "
                    "WHERE jti=? AND revoked=0", (db.now(), sid))
        db.audit(con, who, "session_revoked", "sessions", sid, "Admin-Widerruf",
                 user["user_id"], ip, "warning")
        iam.log_auth(con, "session_revoked_by_admin", "success", "Sitzung durch Admin widerrufen",
                     user_id=user_id, username=target["username"], ip=ip,
                     ua=iam.user_agent(request), cid=iam.correlation_id(request),
                     session_id=sid, severity="warning")
    return {"ok": True}


@router.delete("/users/{user_id}/sessions")
def revoke_all_user_sessions(user_id: int, request: Request,
                             user: dict = Depends(security.require("sessions.revoke"))):
    who, ip = _who(request, user)
    with db.session(write=True) as con:
        target = _user_row(con, user_id)
        count = iam.revoke_sessions(con, user_id, "admin_revoke_all")
        db.audit(con, who, "sessions_revoked_all", "users", target["username"],
                 f"{count} Sitzungen widerrufen", user["user_id"], ip, "critical")
        iam.log_auth(con, "sessions_revoked_by_admin", "success",
                     f"{count} Sitzungen durch Admin widerrufen", user_id=user_id,
                     username=target["username"], ip=ip, ua=iam.user_agent(request),
                     cid=iam.correlation_id(request), severity="critical")
    return {"ok": True, "revoked": count}


@router.get("/roles")
def roles(user: dict = Depends(security.require("roles.view"))):
    with db.session() as con:
        rows = db.rows(con, "SELECT role_key,label,description,system_role,active FROM roles "
                            "ORDER BY system_role DESC,role_key")
        for row in rows:
            row["permissions"] = sorted(canonical_permission(p["permission"]) for p in db.rows(
                con, "SELECT permission FROM role_permissions WHERE role_key=?", (row["role_key"],)))
            row["role"] = row["role_key"]
            row["label"] = ROLE_LABELS.get(row["role_key"], row["label"])
            row["system_role"] = bool(row["system_role"])
            row["active"] = bool(row["active"])
    return {"items": rows, "labels": ROLE_LABELS}


@router.post("/roles", status_code=http_status.HTTP_201_CREATED)
def create_role(data: RoleCreate, request: Request,
                user: dict = Depends(security.require("roles.manage"))):
    who, ip = _who(request, user)
    if not _is_super(user):
        fail(http_status.HTTP_403_FORBIDDEN, "Rollen dürfen nur von Super Admins angelegt werden")
    permissions = _validate_permissions(data.permissions, user)
    with db.session(write=True) as con:
        if db.one(con, "SELECT 1 FROM roles WHERE role_key=?", (data.role_key,)):
            fail(http_status.HTTP_409_CONFLICT, "Rolle vorhanden")
        con.execute("INSERT INTO roles(role_key,label,description,system_role,active,created_at,updated_at) "
                    "VALUES(?,?,?,0,1,?,?)",
                    (data.role_key, data.label, data.description, db.now(), db.now()))
        for permission in permissions:
            con.execute("INSERT INTO role_permissions(role_key,permission) VALUES(?,?)",
                        (data.role_key, permission))
        db.audit(con, who, "role_created", "roles", data.role_key, ",".join(permissions),
                 user["user_id"], ip, "critical")
    return {"ok": True, "role": data.role_key, "permissions": permissions}


@router.patch("/roles/{role_key}")
def patch_role(role_key: str, data: RolePatch, request: Request,
               user: dict = Depends(security.require("roles.manage"))):
    who, ip = _who(request, user)
    with db.session(write=True) as con:
        row = db.one(con, "SELECT role_key,system_role FROM roles WHERE role_key=?", (role_key,))
        if not row:
            fail(http_status.HTTP_404_NOT_FOUND, "Rolle nicht gefunden")
        fields = {k: v for k, v in data.model_dump(exclude_unset=True).items()
                  if v is not None and k != "permissions"}
        if fields:
            con.execute("UPDATE roles SET " + ",".join(f"{k}=?" for k in fields) + ",updated_at=? "
                        "WHERE role_key=?", (*fields.values(), db.now(), role_key))
        if data.permissions is not None:
            if role_key == "admin" and not _is_super(user):
                fail(http_status.HTTP_403_FORBIDDEN, "Super-Admin-Rolle unveränderbar")
            permissions = _validate_permissions(data.permissions, user)
            con.execute("DELETE FROM role_permissions WHERE role_key=?", (role_key,))
            for permission in permissions:
                con.execute("INSERT INTO role_permissions(role_key,permission) VALUES(?,?)",
                            (role_key, permission))
        else:
            permissions = []
        db.audit(con, who, "role_updated", "roles", role_key,
                 ",".join(permissions) or ",".join(fields), user["user_id"], ip, "critical")
    return {"ok": True, "permissions": permissions}


def _validate_permissions(permissions: list[str], user: dict) -> list[str]:
    values = sorted({canonical_permission(p) for p in permissions})
    unknown = [p for p in values if p not in PERMISSIONS]
    if unknown:
        fail(http_status.HTTP_400_BAD_REQUEST, "Unbekannte Berechtigungen: " + ", ".join(unknown))
    try:
        iam.assert_permission_grantable(user, values)
    except PermissionError as exc:
        fail(http_status.HTTP_403_FORBIDDEN, str(exc))
    return values


@router.get("/permissions")
def permission_catalog(user: dict = Depends(security.require("permissions.view"))):
    from ..iam_catalog import CRITICAL_PERMISSIONS
    return {"items": [{"permission": key, "label": label,
                       "critical": key in CRITICAL_PERMISSIONS}
                      for key, label in sorted(PERMISSIONS.items())]}


@router.get("/users/{user_id}/permissions")
def user_permissions(user_id: int, user: dict = Depends(security.require("permissions.view"))):
    with db.session() as con:
        _user_row(con, user_id)
        grants = db.rows(con, "SELECT permission,effect,granted_at FROM user_permissions "
                              "WHERE user_id=? ORDER BY permission", (user_id,))
        effective = sorted(iam.effective_permissions(con, user_id))
    return {"grants": grants, "effective": effective,
            "roles": iam.roles_for_user(con, user_id)}


@router.post("/users/{user_id}/permissions", status_code=http_status.HTTP_201_CREATED)
def grant_permission(user_id: int, data: UserPermissionGrant, request: Request,
                     user: dict = Depends(security.require("permissions.manage"))):
    if user_id == int(user["user_id"]):
        fail(http_status.HTTP_403_FORBIDDEN, "Eigene Berechtigungen können nicht geändert werden")
    permission = canonical_permission(data.permission)
    if permission not in PERMISSIONS:
        fail(http_status.HTTP_400_BAD_REQUEST, "Unbekannte Berechtigung")
    try:
        iam.assert_permission_grantable(user, [permission])
    except PermissionError as exc:
        fail(http_status.HTTP_403_FORBIDDEN, str(exc))
    who, ip = _who(request, user)
    with db.session(write=True) as con:
        target = _user_row(con, user_id)
        con.execute("INSERT OR REPLACE INTO user_permissions(user_id,permission,effect,granted_by,granted_at) "
                    "VALUES(?,?,?,?,?)", (user_id, permission, data.effect, user["user_id"], db.now()))
        iam.revoke_sessions(con, user_id, "permissions_changed")
        db.audit(con, who, "user_permission_granted", "users", target["username"],
                 f"{data.effect}:{permission}", user["user_id"], ip, "critical")
        iam.log_auth(con, "user_permission_granted", "success", "Direkte Berechtigung geändert",
                     user_id=user_id, username=target["username"], ip=ip,
                     ua=iam.user_agent(request), cid=iam.correlation_id(request),
                     metadata={"permission": permission, "effect": data.effect}, severity="critical")
    return {"ok": True, "permission": permission, "effect": data.effect}


@router.delete("/users/{user_id}/permissions/{permission}")
def revoke_permission(user_id: int, permission: str, request: Request,
                      user: dict = Depends(security.require("permissions.manage"))):
    if user_id == int(user["user_id"]):
        fail(http_status.HTTP_403_FORBIDDEN, "Eigene Berechtigungen können nicht geändert werden")
    canonical = canonical_permission(permission)
    who, ip = _who(request, user)
    with db.session(write=True) as con:
        target = _user_row(con, user_id)
        con.execute("DELETE FROM user_permissions WHERE user_id=? AND permission=?", (user_id, canonical))
        iam.revoke_sessions(con, user_id, "permissions_changed")
        db.audit(con, who, "user_permission_revoked", "users", target["username"], canonical,
                 user["user_id"], ip, "critical")
    return {"ok": True}


@router.get("/policies")
def policies(user: dict = Depends(security.require("policies.view"))):
    with db.session() as con:
        return {"items": iam.all_policies(con)}


@router.put("/policies/{key}")
def set_policy(key: str, data: dict, request: Request,
               user: dict = Depends(security.require("policies.manage"))):
    who, ip = _who(request, user)
    if "value" not in data:
        fail(http_status.HTTP_400_BAD_REQUEST, "Wert fehlt")
    with db.session(write=True) as con:
        try:
            iam.set_policy(con, key, data["value"], who, int(user["user_id"]), ip)
        except ValueError as exc:
            fail(http_status.HTTP_400_BAD_REQUEST, str(exc))
        iam.log_auth(con, "policy_updated", "success", f"Richtlinie {key} geändert",
                     username=who, ip=ip, ua=iam.user_agent(request),
                     cid=iam.correlation_id(request), severity="critical")
    return {"ok": True, "key": key, "value": data["value"]}


@router.get("/sessions")
def list_sessions(user: dict = Depends(security.require("sessions.view")),
                  username: str = Query(default="", max_length=80)):
    with db.session() as con:
        sql = ("SELECT s.jti,s.user_id,u.username,s.created_at,s.expires_at,s.last_seen_at,"
               "s.absolute_expires_at,s.ip,s.user_agent,s.revoked,s.revoked_at,s.revoke_reason,s.scope "
               "FROM sessions s JOIN users u ON u.id=s.user_id")
        args: tuple = ()
        if username:
            sql += " WHERE u.username=? COLLATE NOCASE"
            args = (username,)
        sql += " ORDER BY s.created_at DESC LIMIT 500"
        items = db.rows(con, sql, args)
    now = datetime.now(timezone.utc)
    for row in items:
        expiry = iam.parse_ts(row["expires_at"])
        row["expired"] = bool(expiry and expiry <= now)
    return {"items": items, "total": len(items)}


@router.get("/login-history")
def login_history(user: dict = Depends(security.require("security_log.view")),
                  username: str = Query(default="", max_length=80),
                  result: str = Query(default="", max_length=30),
                  limit: int = Query(200, ge=1, le=1000)):
    with db.session() as con:
        clauses, args = [], []
        if username:
            clauses.append("username=? COLLATE NOCASE")
            args.append(username)
        if result:
            clauses.append("result=?")
            args.append(result)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        items = db.rows(con, "SELECT ts,user_id,username,result,ip,user_agent,method,failure_reason,"
                             "correlation_id,session_id FROM login_history" + where +
                        " ORDER BY id DESC LIMIT ?", (*args, limit))
    return {"items": items, "total": len(items)}


@router.get("/security-log")
def security_log(user: dict = Depends(security.require("security_log.view")),
                 event_type: str = Query(default="", max_length=80),
                 result: str = Query(default="", max_length=30),
                 limit: int = Query(200, ge=1, le=1000)):
    with db.session() as con:
        clauses, args = [], []
        if event_type:
            clauses.append("event_type=?")
            args.append(event_type)
        if result:
            clauses.append("result=?")
            args.append(result)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        items = db.rows(con, "SELECT ts,user_id,username,event_type,result,ip,user_agent,description,"
                             "correlation_id,session_id,metadata FROM auth_events" + where +
                        " ORDER BY id DESC LIMIT ?", (*args, limit))
    return {"items": items, "total": len(items)}


@router.get("/password-reset-requests")
def password_reset_requests(user: dict = Depends(security.require("users.reset_password")),
                            limit: int = Query(100, ge=1, le=500)):
    with db.session() as con:
        items = db.rows(con, "SELECT id,ts,user_id,username,ip,status,handled_at FROM "
                             "password_reset_requests ORDER BY id DESC LIMIT ?", (limit,))
    return {"items": items, "total": len(items)}


@router.get("/sources")
def sources(user: dict = Depends(security.require("sources.view"))):
    with db.session() as con:
        return {"items": db.rows(con, "SELECT * FROM data_sources ORDER BY name")}


@router.put("/sources/{source_id}")
def patch_source(source_id: str, data: SourcePatch, request: Request,
                 user: dict = Depends(security.require("sources.manage"))):
    who, ip = _who(request, user)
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
def test_source(source_id: str, request: Request,
                user: dict = Depends(security.require("sources.manage"))):
    who, ip = _who(request, user)
    if source_id == "syslog":
        with db.session() as con:
            row = db.one(con, "SELECT status,last_error FROM data_sources WHERE id='syslog'")
        if not row:
            fail(http_status.HTTP_404_NOT_FOUND, "Datenquelle nicht gefunden")
        return {"ok": row["status"] == "connected",
                "message": row["last_error"] or "Syslog-Status: " + row["status"]}
    return {"ok": True, "message": "Quelle wird über die Event-Pipeline fortlaufend geprüft"}


@router.get("/integrations")
def get_integrations(user: dict = Depends(security.require("integrations.manage"))):
    return {"items": integrations.list_integrations()}


@router.put("/integrations/{integration_id}")
def configure_integration(integration_id: str, data: dict, request: Request,
                          user: dict = Depends(security.require("integrations.manage"))):
    who, ip = _who(request, user)
    ok, message = integrations.configure(integration_id, data, who)
    if not ok:
        fail(http_status.HTTP_404_NOT_FOUND, message)
    return {"ok": True, "message": message}


@router.post("/integrations/{integration_id}/test")
def test_integration(integration_id: str, request: Request,
                     user: dict = Depends(security.require("integrations.manage"))):
    who, ip = _who(request, user)
    ok, message = integrations.test(integration_id, who)
    return {"ok": ok, "message": message}


@router.get("/config")
def get_config(user: dict = Depends(security.require("system.configure"))):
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
               user: dict = Depends(security.require("system.configure"))):
    who, ip = _who(request, user)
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
def seed_demo(request: Request, user: dict = Depends(security.require("system.configure"))):
    if not config.DEMO_ALLOWED:
        fail(http_status.HTTP_403_FORBIDDEN, "Demodaten sind deaktiviert")
    who, ip = _who(request, user)
    counts = demo_core.seed_demo()
    with db.session(write=True) as con:
        db.audit(con, who, "demo_seed", "demo", "", str(counts), user["user_id"], ip, "warning")
    return {"ok": True, "counts": counts, "notice": "SYNTHETISCHE DEMODATEN – nicht als Live-Telemetrie interpretieren"}


@router.post("/demo/clear")
def clear_demo(request: Request, user: dict = Depends(security.require("system.configure"))):
    who, ip = _who(request, user)
    removed = demo_core.clear_demo()
    with db.session(write=True) as con:
        db.audit(con, who, "demo_clear", "demo", "", f"{removed} Datensätze", user["user_id"], ip)
    return {"ok": True, "removed": removed}


@router.get("/status")
def status_info(user: dict = Depends(security.require("system.view"))):
    config.ingest_token()
    with db.session() as con:
        counts = {table: db.one(con, f"SELECT COUNT(*) AS n FROM {table}")["n"]
                  for table in ("events", "alerts", "incidents", "iocs", "assets", "vulnerabilities")}
    return {"version": "1.0.0", "database": str(config.DB_PATH.name), "counts": counts,
            "worker": "running" if worker._thread and worker._thread.is_alive() else "stopped",
            "ingest_token_configured": bool(config.ingest_token())}
