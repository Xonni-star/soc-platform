"""Anmeldung, MFA, Sitzungen und Selbstbedienung des IAM."""
from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field

from .. import config, db, iam, security
from ..api_helpers import client_ip, fail

router = APIRouter(prefix="/api/auth", tags=["auth"])

_DUMMY_SALT, _DUMMY_HASH = security.hash_password(secrets.token_urlsafe(32))


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Login(StrictModel):
    username: str = Field(min_length=1, max_length=160)
    password: str = Field(min_length=1, max_length=256)
    mfa_code: str = Field(default="", max_length=32)
    recovery_code: str = Field(default="", max_length=64)


class EmergencyLogin(StrictModel):
    username: str = Field(min_length=1, max_length=160)
    recovery_code: str = Field(min_length=8, max_length=128)


class PasswordChange(StrictModel):
    old_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=1, max_length=256)


class PasswordResetRequest(StrictModel):
    username: str = Field(min_length=1, max_length=160)


class MfaSetup(StrictModel):
    password: str = Field(min_length=1, max_length=256)
    code: str = Field(default="", max_length=32)
    recovery_code: str = Field(default="", max_length=64)


class MfaEnable(StrictModel):
    code: str = Field(min_length=6, max_length=12)


class MfaDisable(StrictModel):
    password: str = Field(min_length=1, max_length=256)
    code: str = Field(default="", max_length=32)
    recovery_code: str = Field(default="", max_length=64)


class RecoveryRegenerate(StrictModel):
    password: str = Field(min_length=1, max_length=256)
    code: str = Field(default="", max_length=32)


class ProfilePatch(StrictModel):
    first_name: str | None = Field(default=None, max_length=80)
    last_name: str | None = Field(default=None, max_length=80)
    email: str | None = Field(default=None, max_length=160)


def _client_meta(request: Request) -> tuple[str, str, str]:
    return client_ip(request), iam.user_agent(request), iam.correlation_id(request)


def _lookup_user(con, identifier: str):
    value = identifier.strip()
    return db.one(con, "SELECT * FROM users WHERE username=? COLLATE NOCASE OR email=? COLLATE NOCASE",
                  (value, value))


def _verify_second_factor(con, row: dict, data, ip: str, ua: str, cid: str,
                          consume: bool = True) -> tuple[bool, str, str]:
    """Prüft TOTP oder einen einmaligen Recovery-Code.

    ``consume`` steuert den Replay-Schutz. Anmeldungen verbrauchen den Code;
    Re-Authentifizierungen im Profil nicht, damit die Einrichtung nicht an
    eine 30-Sekunden-Fenstergrenze gebunden ist.
    """
    reason = getattr(data, "recovery_code", "")
    if reason:
        if iam.verify_recovery_code(con, row["id"], reason):
            iam.log_auth(con, "mfa_recovery_used", "success", "Recovery-Code verwendet",
                         user_id=row["id"], username=row["username"], ip=ip, ua=ua, cid=cid,
                         severity="warning")
            return True, "recovery_code", ""
        iam.log_auth(con, "mfa_recovery_failed", "failure", "Ungültiger Recovery-Code",
                     user_id=row["id"], username=row["username"], ip=ip, ua=ua, cid=cid,
                     severity="warning")
        return False, "recovery_code", "Recovery-Code ungültig"
    code = getattr(data, "mfa_code", "") or getattr(data, "code", "")
    secret = security.decrypt_secret(row["mfa_secret"] or "")
    if not secret or not security.verify_totp(secret, code):
        threshold = int(iam.get_policy(con, "mfa_failed_threshold"))
        failed = int(row["failed_mfa"] or 0) + 1
        locked = None
        if failed >= threshold:
            locked = (datetime.now(timezone.utc) + timedelta(minutes=15)).isoformat(timespec="seconds")
            failed = 0
        con.execute("UPDATE users SET failed_mfa=?,mfa_locked_until=? WHERE id=?",
                    (failed, locked, row["id"]))
        iam.log_auth(con, "mfa_failed", "failure", "MFA-Code ungültig",
                     user_id=row["id"], username=row["username"], ip=ip, ua=ua, cid=cid,
                     severity="warning")
        return False, "totp", "MFA-Code ungültig oder fehlt"
    counter = security.totp_counter()
    if consume and int(row["totp_last_counter"] or 0) >= counter:
        iam.log_auth(con, "mfa_replay_rejected", "failure", "MFA-Code bereits verwendet",
                     user_id=row["id"], username=row["username"], ip=ip, ua=ua, cid=cid,
                     severity="warning")
        return False, "totp", "MFA-Code wurde bereits verwendet"
    if consume:
        con.execute("UPDATE users SET failed_mfa=0,mfa_locked_until=NULL,totp_last_counter=? WHERE id=?",
                    (counter, row["id"]))
    else:
        con.execute("UPDATE users SET failed_mfa=0,mfa_locked_until=NULL WHERE id=?", (row["id"],))
    iam.log_auth(con, "mfa_success", "success", "MFA verifiziert",
                 user_id=row["id"], username=row["username"], ip=ip, ua=ua, cid=cid)
    return True, "totp", ""


@router.post("/login")
def login(data: Login, request: Request, response: Response):
    ip, ua, cid = _client_meta(request)
    problem: tuple[int, str] | None = None
    session: dict | None = None
    user: dict | None = None
    method = "password"
    with db.session(write=True) as con:
        row = _lookup_user(con, data.username)
        user_key = "user:" + (str(row["id"]) if row else data.username.strip().lower())
        ip_key = "ip:" + ip
        for key in (user_key, ip_key):
            locked, remaining = iam.throttle_status(con, key)
            if locked:
                problem = (status.HTTP_429_TOO_MANY_REQUESTS,
                           f"Zu viele Anmeldeversuche. Sperre noch {remaining} Sekunden.")
                iam.log_auth(con, "login_throttled", "failure", problem[1],
                             username=data.username, ip=ip, ua=ua, cid=cid, severity="warning")
                break
        if not problem:
            if not row or row["status"] != "active" or not row["active"]:
                # Ein konstanter Argon2-Verifikationspfad verhindert User-Enumeration via Timing.
                security.verify_password(data.password, _DUMMY_SALT, _DUMMY_HASH)
                iam.throttle_fail(con, user_key, int(iam.get_policy(con, "lockout_threshold")),
                                  int(iam.get_policy(con, "lockout_minutes")))
                iam.throttle_fail(con, ip_key, int(iam.get_policy(con, "ip_lockout_threshold")),
                                  int(iam.get_policy(con, "ip_lockout_minutes")))
                iam.log_login(con, user_id=row["id"] if row else None,
                              username=row["username"] if row else data.username[:120],
                              result="failure", ip=ip, ua=ua, method=method, cid=cid,
                              reason="unbekannter oder inaktiver Benutzer")
                iam.log_auth(con, "login_failed", "failure", "Unbekannter oder inaktiver Benutzer",
                             user_id=row["id"] if row else None,
                             username=row["username"] if row else data.username[:120],
                             ip=ip, ua=ua, cid=cid, severity="warning")
                problem = (status.HTTP_401_UNAUTHORIZED, "Ungültige Zugangsdaten")
            else:
                locked = iam.parse_ts(row["locked_until"])
                if locked and locked > datetime.now(timezone.utc):
                    problem = (status.HTTP_429_TOO_MANY_REQUESTS, "Konto vorübergehend gesperrt")
                    iam.log_auth(con, "login_locked", "failure", problem[1], user_id=row["id"],
                                 username=row["username"], ip=ip, ua=ua, cid=cid, severity="warning")
                else:
                    ok = security.verify_password(data.password, row["salt"], row["password_hash"])
                    if not ok:
                        failed = int(row["failed_logins"] or 0) + 1
                        threshold = int(iam.get_policy(con, "lockout_threshold"))
                        minutes = int(iam.get_policy(con, "lockout_minutes"))
                        locked_until = None
                        if failed >= threshold:
                            locked_until = (datetime.now(timezone.utc) + timedelta(minutes=minutes)).isoformat(
                                timespec="seconds")
                            failed = 0
                            iam.notify_security(con, "Konto gesperrt",
                                                f"Benutzer {row['username']} wurde nach fehlgeschlagenen Anmeldungen gesperrt.",
                                                "high", "user", str(row["id"]))
                        con.execute("UPDATE users SET failed_logins=?,locked_until=? WHERE id=?",
                                    (failed, locked_until, row["id"]))
                        iam.throttle_fail(con, user_key, threshold, minutes)
                        iam.throttle_fail(con, ip_key, int(iam.get_policy(con, "ip_lockout_threshold")),
                                          int(iam.get_policy(con, "ip_lockout_minutes")))
                        iam.log_login(con, user_id=row["id"], username=row["username"],
                                      result="failure", ip=ip, ua=ua, method=method, cid=cid,
                                      reason="falsches Passwort")
                        iam.log_auth(con, "login_failed", "failure", "Falsches Passwort",
                                     user_id=row["id"], username=row["username"], ip=ip, ua=ua,
                                     cid=cid, severity="warning")
                        problem = (status.HTTP_401_UNAUTHORIZED, "Ungültige Zugangsdaten")
                    else:
                        if security.needs_rehash(row["salt"], row["password_hash"]):
                            con.execute("UPDATE users SET salt='',password_hash=? WHERE id=?",
                                        (security.hash_password(data.password)[1], row["id"]))
                        needs_mfa = bool(row["mfa_enabled"]) or iam.mfa_required(con, row["id"])
                        if needs_mfa:
                            if not row["mfa_enabled"]:
                                # MFA ist per Policy Pflicht, aber noch nicht eingerichtet.
                                iam.throttle_clear(con, user_key)
                                con.execute("UPDATE users SET failed_logins=0,locked_until=NULL,last_login=? WHERE id=?",
                                            (db.now(), row["id"]))
                                iam.log_login(con, user_id=row["id"], username=row["username"],
                                              result="mfa_enrollment", ip=ip, ua=ua, method="mfa_setup",
                                              cid=cid)
                                user = dict(row)
                            else:
                                mfa_locked = iam.parse_ts(row["mfa_locked_until"])
                                if mfa_locked and mfa_locked > datetime.now(timezone.utc):
                                    problem = (status.HTTP_429_TOO_MANY_REQUESTS,
                                               "MFA vorübergehend gesperrt")
                                    iam.log_auth(con, "mfa_locked", "failure", problem[1],
                                                 user_id=row["id"], username=row["username"],
                                                 ip=ip, ua=ua, cid=cid, severity="warning")
                                else:
                                    ok2, method2, reason = _verify_second_factor(con, row, data, ip, ua, cid)
                                    if not ok2:
                                        iam.throttle_fail(
                                            con, user_key, int(iam.get_policy(con, "lockout_threshold")),
                                            int(iam.get_policy(con, "lockout_minutes")))
                                        iam.throttle_fail(
                                            con, ip_key, int(iam.get_policy(con, "ip_lockout_threshold")),
                                            int(iam.get_policy(con, "ip_lockout_minutes")))
                                        problem = (status.HTTP_401_UNAUTHORIZED, reason)
                                    else:
                                        method = method2
                        if not problem:
                            iam.throttle_clear(con, user_key)
                            con.execute(
                                "UPDATE users SET failed_logins=0,failed_mfa=0,locked_until=NULL,"
                                "mfa_locked_until=NULL,last_login=? WHERE id=?", (db.now(), row["id"]))
                            user = dict(row)
    if problem:
        fail(problem[0], problem[1])
    scope = "password_reset" if user["must_change_password"] else (
        "mfa_enrollment" if not user["mfa_enabled"] and iam.mfa_required_for(user["id"]) else "full")
    session = security.create_session(user, ip, ua, scope)
    with db.session(write=True) as con:
        iam.log_login(con, user_id=user["id"], username=user["username"], result="success",
                      ip=ip, ua=ua, method=method, cid=cid, session_id=session["sid"])
        iam.log_auth(con, "login_success", "success", "Anmeldung erfolgreich",
                     user_id=user["id"], username=user["username"], ip=ip, ua=ua, cid=cid,
                     session_id=session["sid"])
        if iam.unusual_login(con, user["id"], ip, ua):
            iam.log_auth(con, "login_unusual", "warning",
                         "Anmeldung von unbekannter IP oder unbekanntem Gerät",
                         user_id=user["id"], username=user["username"], ip=ip, ua=ua, cid=cid,
                         session_id=session["sid"], severity="warning")
            iam.notify_security(con, "Ungewöhnliche Anmeldung",
                                f"{user['username']}: neue IP oder neues Gerät ({ip}).",
                                "medium", "user", str(user["id"]))
    with db.session() as con:
        roles = iam.roles_for_user(con, user["id"])
        perms = sorted(iam.effective_permissions(con, user["id"]))
    security.set_cookie(response, session["token"], int(iam.policy_value("session_idle_minutes")) * 60)
    return {
        "token": session["token"], "sid": session["sid"], "csrf_token": session["csrf"],
        "jti": session["sid"], "scope": scope,
        "expires_at": session["expires_at"], "absolute_expires_at": session["absolute_expires_at"],
        "must_change_password": bool(user["must_change_password"]),
        "mfa_enrollment_required": scope == "mfa_enrollment",
        "user": {"id": user["id"], "username": user["username"], "role": user["role"],
                 "roles": roles, "role_label": security.ROLE_LABELS.get(user["role"], user["role"]),
                 "full_name": user["full_name"], "email": user["email"],
                 "mfa_enabled": bool(user["mfa_enabled"]), "status": user["status"]},
        "permissions": perms,
    }


@router.post("/emergency")
def emergency_login(data: EmergencyLogin, request: Request, response: Response):
    ip, ua, cid = _client_meta(request)
    problem = None
    with db.session(write=True) as con:
        row = _lookup_user(con, data.username)
        if not row or not row["emergency_code_hash"] or row["emergency_code_used_at"]:
            problem = (status.HTTP_401_UNAUTHORIZED, "Notfallzugang ungültig")
        elif not any(iam.is_super_role(r) for r in iam.roles_for_user(con, row["id"])):
            problem = (status.HTTP_403_FORBIDDEN, "Notfallzugang nur für Super Admins")
        elif not security.verify_password(data.recovery_code, row["emergency_code_salt"] or "",
                                          row["emergency_code_hash"]):
            problem = (status.HTTP_401_UNAUTHORIZED, "Notfallzugang ungültig")
        else:
            con.execute("UPDATE users SET emergency_code_used_at=?,must_change_password=1 WHERE id=?",
                        (db.now(), row["id"]))
            iam.revoke_sessions(con, row["id"], "emergency_access")
            row["iam_version"] = int(row.get("iam_version") or 1) + 1
            iam.log_auth(con, "emergency_access_used", "success",
                         "Einmaliger Notfallzugang verwendet", user_id=row["id"],
                         username=row["username"], ip=ip, ua=ua, cid=cid, severity="critical")
            iam.notify_security(con, "Notfallzugang verwendet",
                                f"Super Admin {row['username']} hat den einmaligen Notfallcode genutzt.",
                                "critical", "user", str(row["id"]))
    if problem:
        fail(*problem)
    session = security.create_session(row, ip, ua, "password_reset")
    security.set_cookie(response, session["token"], int(iam.policy_value("session_idle_minutes")) * 60)
    return {"token": session["token"], "sid": session["sid"], "csrf_token": session["csrf"],
            "scope": "password_reset", "must_change_password": True,
            "permissions": ["auth.password_change"]}


@router.get("/me")
def me(user: dict = Depends(security.current_user)):
    with db.session() as con:
        row = db.one(con, "SELECT id,username,role,full_name,first_name,last_name,email,mfa_enabled,"
                          "mfa_required,status,must_change_password,last_login,created_at,updated_at "
                          "FROM users WHERE id=?", (user["user_id"],))
        if not row:
            fail(status.HTTP_401_UNAUTHORIZED, "Benutzer nicht gefunden")
        row["roles"] = iam.roles_for_user(con, user["user_id"])
        row["permissions"] = sorted(iam.effective_permissions(con, user["user_id"]))
    row["role_label"] = security.ROLE_LABELS.get(row["role"], row["role"])
    row["mfa_enabled"] = bool(row["mfa_enabled"])
    row["mfa_required"] = bool(row["mfa_required"])
    row["must_change_password"] = bool(row["must_change_password"])
    row["session_id"] = user.get("sid", "")
    return row


@router.patch("/profile")
def patch_profile(data: ProfilePatch, request: Request, user: dict = Depends(security.current_user)):
    payload = {k: v for k, v in data.model_dump(exclude_unset=True).items() if v is not None}
    if not payload:
        fail(status.HTTP_400_BAD_REQUEST, "Keine Änderungen")
    ip, ua, cid = _client_meta(request)
    with db.session(write=True) as con:
        con.execute("UPDATE users SET " + ",".join(f"{k}=?" for k in payload) + ",updated_at=? WHERE id=?",
                    (*payload.values(), db.now(), user["user_id"]))
        iam.log_auth(con, "profile_updated", "success", "Profil aktualisiert: " + ",".join(payload),
                     user_id=user["user_id"], username=user["usr"], ip=ip, ua=ua, cid=cid)
    return {"ok": True}


@router.post("/logout")
def logout(request: Request, response: Response, user: dict = Depends(security.current_user)):
    sid = getattr(request.state, "jti", user.get("sid", ""))
    security.revoke_token(sid, "logout")
    ip, ua, cid = _client_meta(request)
    with db.session(write=True) as con:
        iam.log_auth(con, "logout", "success", "Sitzung beendet", user_id=user["user_id"],
                     username=user["usr"], ip=ip, ua=ua, cid=cid, session_id=sid)
    security.clear_cookie(response)
    return {"ok": True}


@router.post("/session/rotate")
def rotate(request: Request, response: Response, user: dict = Depends(security.current_user)):
    ip, ua, cid = _client_meta(request)
    with db.session() as con:
        row = db.one(con, "SELECT * FROM users WHERE id=?", (user["user_id"],))
    session = security.rotate_session(user.get("sid", ""), row, ip, ua)
    security.set_cookie(response, session["token"], int(iam.policy_value("session_idle_minutes")) * 60)
    with db.session(write=True) as con:
        iam.log_auth(con, "session_rotated", "success", "Sitzung rotiert", user_id=user["user_id"],
                     username=user["usr"], ip=ip, ua=ua, cid=cid, session_id=session["sid"])
    return {"token": session["token"], "sid": session["sid"], "csrf_token": session["csrf"],
            "expires_at": session["expires_at"]}


@router.post("/session/refresh")
def refresh_session(request: Request, response: Response,
                    user: dict = Depends(security.current_user)):
    ip, ua, cid = _client_meta(request)
    with db.session() as con:
        row = db.one(con, "SELECT * FROM users WHERE id=?", (user["user_id"],))
    session = security.rotate_session(user.get("sid", ""), row, ip, ua)
    security.set_cookie(response, session["token"], int(iam.policy_value("session_idle_minutes")) * 60)
    with db.session(write=True) as con:
        iam.log_auth(con, "session_refreshed", "success", "Sitzung erneuert",
                     user_id=user["user_id"], username=user["usr"], ip=ip, ua=ua, cid=cid,
                     session_id=session["sid"])
    return {"token": session["token"], "sid": session["sid"], "csrf_token": session["csrf"],
            "expires_at": session["expires_at"]}


@router.get("/sessions")
def my_sessions(user: dict = Depends(security.current_user)):
    with db.session() as con:
        rows = db.rows(con, "SELECT jti,created_at,expires_at,last_seen_at,absolute_expires_at,"
                            "ip,user_agent,revoked,revoked_at,revoke_reason,scope FROM sessions "
                            "WHERE user_id=? ORDER BY created_at DESC LIMIT 100", (user["user_id"],))
    for row in rows:
        row["current"] = row["jti"] == user.get("sid")
    return {"items": rows, "total": len(rows)}


@router.delete("/sessions/{sid}")
def revoke_my_session(sid: str, request: Request, user: dict = Depends(security.current_user)):
    ip, ua, cid = _client_meta(request)
    with db.session(write=True) as con:
        row = db.one(con, "SELECT user_id FROM sessions WHERE jti=?", (sid,))
        if not row or row["user_id"] != user["user_id"]:
            fail(status.HTTP_404_NOT_FOUND, "Sitzung nicht gefunden")
        con.execute("UPDATE sessions SET revoked=1,revoked_at=?,revoke_reason='self_revoke' "
                    "WHERE jti=? AND revoked=0", (db.now(), sid))
        iam.log_auth(con, "session_revoked", "success", "Sitzung widerrufen",
                     user_id=user["user_id"], username=user["usr"], ip=ip, ua=ua, cid=cid,
                     session_id=sid, severity="warning")
    return {"ok": True}


@router.delete("/sessions")
def revoke_all_my_sessions(request: Request, response: Response,
                           user: dict = Depends(security.current_user)):
    ip, ua, cid = _client_meta(request)
    with db.session(write=True) as con:
        count = iam.revoke_sessions(con, user["user_id"], "self_revoke_all", user.get("sid", ""))
        iam.log_auth(con, "sessions_revoked_all", "success", f"{count} Sitzungen widerrufen",
                     user_id=user["user_id"], username=user["usr"], ip=ip, ua=ua, cid=cid,
                     severity="warning")
    return {"ok": True, "revoked": count}


@router.get("/login-history")
def my_login_history(user: dict = Depends(security.current_user),
                     limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)):
    with db.session() as con:
        total = db.one(con, "SELECT COUNT(*) AS n FROM login_history WHERE user_id=?",
                       (user["user_id"],))["n"]
        items = db.rows(con, "SELECT ts,result,ip,user_agent,method,failure_reason,correlation_id,session_id "
                             "FROM login_history WHERE user_id=? ORDER BY id DESC LIMIT ? OFFSET ?",
                        (user["user_id"], limit, offset))
    return {"total": total, "items": items}


@router.get("/security-log")
def my_security_log(user: dict = Depends(security.current_user),
                    limit: int = Query(50, ge=1, le=200)):
    with db.session() as con:
        items = db.rows(con, "SELECT ts,event_type,result,ip,user_agent,description,correlation_id "
                             "FROM auth_events WHERE user_id=? ORDER BY id DESC LIMIT ?",
                        (user["user_id"], limit))
    return {"items": items}


@router.post("/mfa/setup")
def mfa_setup(data: MfaSetup, request: Request, user: dict = Depends(security.current_user)):
    ip, ua, cid = _client_meta(request)
    problem = None
    secret = ""
    with db.session(write=True) as con:
        row = db.one(con, "SELECT * FROM users WHERE id=?", (user["user_id"],))
        if not row or not security.verify_password(data.password, row["salt"], row["password_hash"]):
            problem = (status.HTTP_401_UNAUTHORIZED, "Passwort ungültig")
        elif row["mfa_enabled"]:
            ok, _, reason = _verify_second_factor(con, row, data, ip, ua, cid, consume=False)
            if not ok:
                problem = (status.HTTP_401_UNAUTHORIZED, reason)
        if not problem:
            secret = security.new_totp_secret()
            con.execute("UPDATE users SET mfa_secret=?,mfa_enabled=0 WHERE id=?",
                        (security.encrypt_secret(secret), user["user_id"]))
            con.execute("DELETE FROM mfa_recovery_codes WHERE user_id=?", (user["user_id"],))
            iam.log_auth(con, "mfa_setup", "warning", "MFA-Secret neu erzeugt",
                         user_id=user["user_id"], username=user["usr"], ip=ip, ua=ua, cid=cid,
                         severity="warning")
    if problem:
        fail(*problem)
    return {"secret": secret, "uri": security.totp_uri(secret, user["usr"]),
            "qr_svg": security.qr_svg(secret, user["usr"])}


@router.post("/mfa/enable")
def mfa_enable(data: MfaEnable, request: Request, user: dict = Depends(security.current_user)):
    ip, ua, cid = _client_meta(request)
    problem = None
    codes: list[str] = []
    with db.session(write=True) as con:
        row = db.one(con, "SELECT * FROM users WHERE id=?", (user["user_id"],))
        if not row or not row["mfa_secret"]:
            problem = (status.HTTP_400_BAD_REQUEST, "Zuerst MFA einrichten")
        else:
            ok, _, reason = _verify_second_factor(con, row, data, ip, ua, cid, consume=False)
            if not ok:
                problem = (status.HTTP_400_BAD_REQUEST, reason)
        if not problem:
            con.execute("UPDATE users SET mfa_enabled=1 WHERE id=?", (user["user_id"],))
            codes = iam.generate_recovery_codes(con, user["user_id"])
            iam.log_auth(con, "mfa_enabled", "success", "MFA aktiviert, Recovery-Codes erzeugt",
                         user_id=user["user_id"], username=user["usr"], ip=ip, ua=ua, cid=cid,
                         severity="warning")
    if problem:
        fail(*problem)
    return {"ok": True, "recovery_codes": codes,
            "notice": "Recovery-Codes einmal anzeigen und sicher aufbewahren."}


@router.post("/mfa/recovery-codes")
def regenerate_recovery_codes(data: RecoveryRegenerate, request: Request,
                              user: dict = Depends(security.current_user)):
    ip, ua, cid = _client_meta(request)
    problem = None
    codes: list[str] = []
    with db.session(write=True) as con:
        row = db.one(con, "SELECT * FROM users WHERE id=?", (user["user_id"],))
        if not row or not row["mfa_enabled"]:
            problem = (status.HTTP_400_BAD_REQUEST, "MFA ist nicht aktiv")
        elif not security.verify_password(data.password, row["salt"], row["password_hash"]):
            problem = (status.HTTP_401_UNAUTHORIZED, "Passwort ungültig")
        else:
            ok, _, reason = _verify_second_factor(con, row, data, ip, ua, cid, consume=False)
            if not ok:
                problem = (status.HTTP_401_UNAUTHORIZED, reason)
        if not problem:
            codes = iam.generate_recovery_codes(con, user["user_id"])
            iam.log_auth(con, "recovery_codes_regenerated", "warning", "Recovery-Codes neu erzeugt",
                         user_id=user["user_id"], username=user["usr"], ip=ip, ua=ua, cid=cid,
                         severity="warning")
    if problem:
        fail(*problem)
    return {"recovery_codes": codes}


@router.get("/mfa/recovery-codes")
def recovery_code_status(user: dict = Depends(security.current_user)):
    with db.session() as con:
        total = db.one(con, "SELECT COUNT(*) AS n FROM mfa_recovery_codes WHERE user_id=?",
                       (user["user_id"],))["n"]
        unused = db.one(con, "SELECT COUNT(*) AS n FROM mfa_recovery_codes WHERE user_id=? AND used_at IS NULL",
                        (user["user_id"],))["n"]
    return {"total": total, "unused": unused}


@router.post("/mfa/disable")
def mfa_disable(data: MfaDisable, request: Request, user: dict = Depends(security.current_user)):
    ip, ua, cid = _client_meta(request)
    problem = None
    with db.session(write=True) as con:
        row = db.one(con, "SELECT * FROM users WHERE id=?", (user["user_id"],))
        if not row or not security.verify_password(data.password, row["salt"], row["password_hash"]):
            problem = (status.HTTP_401_UNAUTHORIZED, "Passwort ungültig")
        else:
            ok, _, reason = _verify_second_factor(con, row, data, ip, ua, cid, consume=False)
            if not ok:
                problem = (status.HTTP_401_UNAUTHORIZED, reason)
        if not problem:
            con.execute("UPDATE users SET mfa_enabled=0,mfa_secret=NULL,failed_mfa=0,"
                        "mfa_locked_until=NULL WHERE id=?", (user["user_id"],))
            con.execute("DELETE FROM mfa_recovery_codes WHERE user_id=?", (user["user_id"],))
            iam.revoke_sessions(con, user["user_id"], "mfa_disabled")
            iam.log_auth(con, "mfa_disabled", "warning", "MFA deaktiviert, alle Sitzungen widerrufen",
                         user_id=user["user_id"], username=user["usr"], ip=ip, ua=ua, cid=cid,
                         severity="critical")
    if problem:
        fail(*problem)
    return {"ok": True, "relogin_required": True}


@router.post("/password")
def change_password(data: PasswordChange, request: Request, response: Response,
                    user: dict = Depends(security.current_user)):
    ip, ua, cid = _client_meta(request)
    problem = None
    with db.session(write=True) as con:
        row = db.one(con, "SELECT * FROM users WHERE id=?", (user["user_id"],))
        if not row or not security.verify_password(data.old_password, row["salt"], row["password_hash"]):
            problem = (status.HTTP_400_BAD_REQUEST, "Altes Passwort falsch")
        else:
            try:
                iam.validate_password(con, data.new_password, row)
            except ValueError as exc:
                problem = (status.HTTP_400_BAD_REQUEST, str(exc))
        if not problem:
            con.execute("UPDATE users SET salt='',password_hash=?,must_change_password=0,updated_at=? WHERE id=?",
                        (security.hash_password(data.new_password)[1], db.now(), user["user_id"]))
            iam.record_password(con, user["user_id"], iam.password_fingerprint(data.new_password))
            iam.revoke_sessions(con, user["user_id"], "password_changed")
            iam.log_auth(con, "password_changed", "success", "Passwort geändert, alle Sitzungen widerrufen",
                         user_id=user["user_id"], username=user["usr"], ip=ip, ua=ua, cid=cid,
                         severity="warning")
    if problem:
        fail(*problem)
    bootstrap = config.DATA_DIR / "admin-bootstrap.txt"
    try:
        bootstrap.unlink(missing_ok=True)
    except OSError:
        pass
    security.clear_cookie(response)
    return {"ok": True, "relogin_required": True}


@router.post("/password-reset/request", status_code=status.HTTP_202_ACCEPTED)
def request_password_reset(data: PasswordResetRequest, request: Request):
    ip, ua, cid = _client_meta(request)
    with db.session(write=True) as con:
        row = _lookup_user(con, data.username)
        con.execute("INSERT INTO password_reset_requests(ts,user_id,username,ip,status) VALUES(?,?,?,?,'open')",
                    (db.now(), row["id"] if row else None, (row["username"] if row else data.username)[:120], ip))
        if row:
            iam.log_auth(con, "password_reset_requested", "info", "Passwort-Reset angefordert",
                         user_id=row["id"], username=row["username"], ip=ip, ua=ua, cid=cid,
                         severity="warning")
            iam.notify_security(con, "Passwort-Reset angefordert",
                                f"Für {row['username']} wurde ein Reset angefordert.",
                                "high", "user", str(row["id"]))
    return {"accepted": True,
            "notice": "Kein E-Mail-Versand konfiguriert. Ein Super Admin muss den Reset freigeben."}


@router.get("/permissions")
def permissions(user: dict = Depends(security.current_user)):
    return {"role": user.get("role", ""), "roles": user.get("roles", []),
            "permissions": sorted(user.get("permissions", set()))}
