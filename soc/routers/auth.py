"""Anmeldung, Sitzungen, MFA und Selbstbedienung für Passwörter."""
from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel

from .. import db, security
from ..api_helpers import actor, client_ip, fail

router = APIRouter(prefix="/api/auth", tags=["auth"])


class Login(BaseModel):
    username: str
    password: str
    mfa_code: str = ""


class PasswordChange(BaseModel):
    old_password: str
    new_password: str


class MfaSetup(BaseModel):
    password: str
    code: str = ""


class MfaEnable(BaseModel):
    code: str


@router.post("/login")
def login(data: Login, request: Request):
    invalid_password = False
    with db.session(write=True) as con:
        row = db.one(con, "SELECT * FROM users WHERE username=? COLLATE NOCASE", (data.username.strip(),))
        if not row or not row["active"]:
            fail(status.HTTP_401_UNAUTHORIZED, "Ungültige Zugangsdaten")
        locked = row["locked_until"]
        if locked and datetime.fromisoformat(locked.replace("Z", "+00:00")) > datetime.now(timezone.utc):
            fail(status.HTTP_429_TOO_MANY_REQUESTS, "Konto vorübergehend gesperrt")
        if not security.verify_password(data.password, row["salt"], row["password_hash"]):
            failed = row["failed_logins"] + 1
            lock = None
            if failed >= 5:
                lock = (datetime.now(timezone.utc) + timedelta(minutes=15)).isoformat(timespec="seconds")
            con.execute("UPDATE users SET failed_logins=?, locked_until=? WHERE id=?",
                        (0 if lock else failed, lock, row["id"]))
            db.audit(con, row["username"], "login_failed", "auth", "", "Falsches Passwort",
                     row["id"], client_ip(request), "warning")
            invalid_password = True
        else:
            if row["mfa_enabled"]:
                secret = security.decrypt_secret(row["mfa_secret"] or "")
                if not data.mfa_code or not security.verify_totp(secret, data.mfa_code):
                    fail(status.HTTP_401_UNAUTHORIZED, "MFA-Code ungültig oder fehlt")
            con.execute("UPDATE users SET failed_logins=0, locked_until=NULL, last_login=? WHERE id=?",
                        (db.now(), row["id"]))
            user = dict(row)
            db.audit(con, row["username"], "login", "auth", "", "Anmeldung erfolgreich",
                     row["id"], client_ip(request))
    if invalid_password:
        fail(status.HTTP_401_UNAUTHORIZED, "Ungültige Zugangsdaten")
    token, jti = security.create_token(user, client_ip(request))
    return {
        "token": token, "jti": jti,
        "user": {"id": user["id"], "username": user["username"], "role": user["role"],
                 "role_label": security.ROLE_LABELS.get(user["role"], user["role"]),
                 "full_name": user["full_name"], "mfa_enabled": bool(user["mfa_enabled"])},
        "permissions": sorted(security.ROLE_PERMISSIONS.get(user["role"], set())),
    }


@router.get("/me")
def me(user: dict = Depends(security.current_user)):
    with db.session() as con:
        row = db.one(con, "SELECT id,username,role,full_name,email,mfa_enabled,last_login,created_at "
                          "FROM users WHERE id=?", (user["user_id"],))
    if not row:
        fail(status.HTTP_401_UNAUTHORIZED, "Benutzer nicht gefunden")
    row["role_label"] = security.ROLE_LABELS.get(row["role"], row["role"])
    row["permissions"] = sorted(security.ROLE_PERMISSIONS.get(row["role"], set()))
    row["mfa_enabled"] = bool(row["mfa_enabled"])
    return row


@router.post("/logout")
def logout(request: Request, user: dict = Depends(security.current_user)):
    security.revoke_token(getattr(request.state, "jti", user.get("jti", "")))
    with db.session(write=True) as con:
        db.audit(con, user["usr"], "logout", "auth", "", "Sitzung beendet", user["user_id"],
                 client_ip(request))
    return {"ok": True}


@router.post("/mfa/setup")
def mfa_setup(data: MfaSetup, request: Request, user: dict = Depends(security.current_user)):
    with db.session(write=True) as con:
        row = db.one(con, "SELECT password_hash,salt,mfa_secret,mfa_enabled FROM users WHERE id=?",
                     (user["user_id"],))
        if not row or not security.verify_password(data.password, row["salt"], row["password_hash"]):
            fail(status.HTTP_401_UNAUTHORIZED, "Passwort ungültig")
        if row["mfa_enabled"]:
            current = security.decrypt_secret(row["mfa_secret"] or "")
            if not data.code or not security.verify_totp(current, data.code):
                fail(status.HTTP_401_UNAUTHORIZED, "Aktueller MFA-Code ungültig")
    secret = security.new_totp_secret()
    with db.session(write=True) as con:
        con.execute("UPDATE users SET mfa_secret=?, mfa_enabled=0 WHERE id=?",
                    (security.encrypt_secret(secret), user["user_id"]))
        db.audit(con, user["usr"], "mfa_setup", "auth", "", "MFA-Secret neu erzeugt",
                 user["user_id"], client_ip(request), "warning")
    return {"secret": secret, "uri": security.totp_uri(secret, user["usr"])}


@router.post("/mfa/enable")
def mfa_enable(data: MfaEnable, request: Request, user: dict = Depends(security.current_user)):
    with db.session(write=True) as con:
        row = db.one(con, "SELECT mfa_secret FROM users WHERE id=?", (user["user_id"],))
        if not row or not row["mfa_secret"]:
            fail(status.HTTP_400_BAD_REQUEST, "Zuerst MFA einrichten")
        if not security.verify_totp(security.decrypt_secret(row["mfa_secret"]), data.code):
            fail(status.HTTP_400_BAD_REQUEST, "Code ungültig")
        con.execute("UPDATE users SET mfa_enabled=1 WHERE id=?", (user["user_id"],))
        db.audit(con, user["usr"], "mfa_enabled", "auth", "", "MFA aktiviert",
                 user["user_id"], client_ip(request), "warning")
    return {"ok": True}


@router.post("/password")
def change_password(data: PasswordChange, request: Request,
                    user: dict = Depends(security.current_user)):
    if len(data.new_password) < 12:
        fail(status.HTTP_400_BAD_REQUEST, "Passwort muss mindestens 12 Zeichen haben")
    with db.session(write=True) as con:
        row = db.one(con, "SELECT password_hash,salt FROM users WHERE id=?", (user["user_id"],))
        if not row:
            fail(status.HTTP_401_UNAUTHORIZED, "Benutzer nicht gefunden")
        if not security.verify_password(data.old_password, row["salt"], row["password_hash"]):
            fail(status.HTTP_400_BAD_REQUEST, "Altes Passwort falsch")
        salt, digest = security.hash_password(data.new_password)
        con.execute("UPDATE users SET password_hash=?, salt=? WHERE id=?",
                    (digest, salt, user["user_id"]))
        con.execute("UPDATE sessions SET revoked=1 WHERE user_id=? AND jti<>?",
                    (user["user_id"], user.get("jti", "")))
        db.audit(con, user["usr"], "password_changed", "auth", "", "Passwort geändert",
                 user["user_id"], client_ip(request), "warning")
    return {"ok": True}


@router.get("/permissions")
def permissions(user: dict = Depends(security.current_user)):
    return {"role": user["role"], "permissions": sorted(security.ROLE_PERMISSIONS.get(user["role"], set()))}
