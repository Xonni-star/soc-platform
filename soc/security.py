"""Authentifizierung, RBAC, MFA und sichere Speicherung von Secrets."""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import secrets
import struct
import time
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from . import config, db

bearer = HTTPBearer(auto_error=False, scheme_name="Bearer")

PERMISSIONS = {
    "events.read", "events.ingest", "events.ack",
    "alerts.read", "alerts.manage",
    "incidents.read", "incidents.create", "incidents.update", "incidents.assign",
    "incidents.escalate", "incidents.resolve", "incidents.delete_evidence",
    "intel.read", "intel.write", "intel.reputation",
    "network.read", "network.write",
    "endpoints.read", "endpoints.write",
    "vulns.read", "vulns.write",
    "soar.read", "soar.write", "soar.approve",
    "analytics.read", "reports.export", "audit.read",
    "admin.users", "admin.roles", "admin.sources", "admin.integrations", "admin.config",
}

ROLE_PERMISSIONS = {
    "admin": set(PERMISSIONS),
    "soc_manager": {
        "events.read", "alerts.read", "alerts.manage", "incidents.read", "incidents.create",
        "incidents.update", "incidents.assign", "incidents.escalate", "incidents.resolve",
        "intel.read", "intel.write", "intel.reputation", "network.read", "network.write",
        "endpoints.read", "vulns.read", "vulns.write", "soar.read", "soar.write",
        "soar.approve", "analytics.read", "reports.export", "audit.read",
        "admin.users", "admin.sources", "admin.integrations",
    },
    "analyst_l3": {
        "events.read", "events.ack", "alerts.read", "alerts.manage", "incidents.read",
        "incidents.create", "incidents.update", "incidents.assign", "incidents.escalate",
        "incidents.resolve", "intel.read", "intel.write", "intel.reputation", "network.read",
        "endpoints.read", "vulns.read", "soar.read", "soar.write", "soar.approve",
        "analytics.read", "reports.export", "audit.read",
    },
    "analyst_l2": {
        "events.read", "events.ack", "alerts.read", "alerts.manage", "incidents.read",
        "incidents.create", "incidents.update", "incidents.assign", "incidents.resolve",
        "intel.read", "intel.write", "intel.reputation", "network.read", "endpoints.read",
        "vulns.read", "soar.read", "analytics.read", "reports.export",
    },
    "analyst_l1": {
        "events.read", "events.ack", "alerts.read", "alerts.manage", "incidents.read",
        "incidents.create", "incidents.update", "intel.read", "network.read",
        "endpoints.read", "vulns.read", "soar.read", "analytics.read",
    },
    "auditor": {
        "events.read", "alerts.read", "incidents.read", "intel.read", "network.read",
        "endpoints.read", "vulns.read", "soar.read", "analytics.read", "reports.export",
        "audit.read",
    },
    "read_only": {
        "events.read", "alerts.read", "incidents.read", "intel.read", "network.read",
        "endpoints.read", "vulns.read", "analytics.read",
    },
}

ROLE_LABELS = {
    "admin": "Administrator", "soc_manager": "SOC Manager",
    "analyst_l1": "Security Analyst L1", "analyst_l2": "Security Analyst L2",
    "analyst_l3": "Security Analyst L3", "auditor": "Auditor", "read_only": "Read Only",
}


def hash_password(password: str, iterations: int = 260_000) -> tuple[str, str]:
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), iterations)
    return salt, f"pbkdf2_sha256${iterations}${base64.b64encode(digest).decode()}"


def verify_password(password: str, salt: str, encoded: str) -> bool:
    try:
        algo, iterations, digest_b64 = encoded.split("$", 2)
        if algo != "pbkdf2_sha256":
            return False
        digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt),
                                     int(iterations))
        return hmac.compare_digest(base64.b64encode(digest).decode(), digest_b64)
    except Exception:
        return False


def has_permission(role: str, permission: str) -> bool:
    return permission in ROLE_PERMISSIONS.get(role, set())


def create_token(user: dict, ip: str = "") -> tuple[str, str]:
    jti = secrets.token_urlsafe(18)
    issued = datetime.now(timezone.utc)
    payload = {
        "sub": str(user["id"]), "usr": user["username"], "role": user["role"],
        "jti": jti, "iat": issued,
        "exp": issued + timedelta(minutes=config.JWT_EXPIRE_MINUTES),
    }
    token = jwt.encode(payload, config.jwt_secret(), algorithm="HS256")
    with db.session(write=True) as con:
        con.execute(
            "INSERT INTO sessions(jti,user_id,created_at,expires_at,ip) VALUES(?,?,?,?,?)",
            (jti, user["id"], db.now(), payload["exp"].isoformat(), ip[:64]))
    return token, jti


def decode_token(token: str) -> dict:
    payload = jwt.decode(token, config.jwt_secret(), algorithms=["HS256"])
    with db.session() as con:
        row = db.one(con, "SELECT s.*, u.active, u.role, u.username, u.id AS uid FROM sessions s "
                          "JOIN users u ON u.id=s.user_id WHERE s.jti=?", (payload.get("jti"),))
    if not row or row["revoked"] or not row["active"]:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Sitzung ungültig")
    if row["role"] != payload.get("role"):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Berechtigung geändert")
    payload["user_id"] = row["uid"]
    return payload


def revoke_token(jti: str):
    with db.session(write=True) as con:
        con.execute("UPDATE sessions SET revoked=1 WHERE jti=?", (jti,))


async def current_user(request: Request, credentials: HTTPAuthorizationCredentials | None = Depends(bearer)) -> dict:
    if not credentials:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentifizierung erforderlich",
                            headers={"WWW-Authenticate": "Bearer"})
    try:
        payload = decode_token(credentials.credentials)
    except jwt.PyJWTError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Ungültiger Token")
    request.state.jti = payload.get("jti")
    return payload


def require(permission: str):
    async def dependency(user: dict = Depends(current_user)) -> dict:
        if not has_permission(user.get("role", ""), permission):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                                detail=f"Berechtigung '{permission}' fehlt")
        return user
    return dependency


def require_any(*permissions: str):
    async def dependency(user: dict = Depends(current_user)) -> dict:
        if not any(has_permission(user.get("role", ""), p) for p in permissions):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Berechtigung fehlt")
        return user
    return dependency


# --- MFA (TOTP RFC 6238) -------------------------------------------------

def new_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def totp_uri(secret: str, username: str) -> str:
    return (f"otpauth://totp/SOC:{username}?secret={secret}"
            f"&issuer=SecurityOps%20SOC&algorithm=SHA1&digits=6&period=30")


def verify_totp(secret: str, code: str, window: int = 1) -> bool:
    try:
        padded = secret + "=" * (-len(secret) % 8)
        key = base64.b32decode(padded, casefold=True)
        counter = int(time.time()) // 30
        for offset in range(-window, window + 1):
            msg = struct.pack(">Q", counter + offset)
            digest = hmac.new(key, msg, hashlib.sha1).digest()
            pos = digest[-1] & 0x0F
            value = (struct.unpack(">I", digest[pos:pos + 4])[0] & 0x7FFFFFFF) % 1_000_000
            if hmac.compare_digest(f"{value:06d}", str(code or "")):
                return True
    except (binascii.Error, ValueError, TypeError):
        return False
    return False


# --- Verschlüsselte Secrets ---------------------------------------------

def encrypt(value: str) -> str:
    from cryptography.fernet import Fernet
    return Fernet(config.fernet_key().encode()).encrypt(value.encode()).decode()


def decrypt(value: str) -> str:
    from cryptography.fernet import Fernet
    return Fernet(config.fernet_key().encode()).decrypt(value.encode()).decode()


def encrypt_secret(value: str) -> str:
    return encrypt(value) if value else ""


def decrypt_secret(value: str) -> str:
    if not value:
        return ""
    try:
        return decrypt(value)
    except Exception:
        return value


def masked(value: str) -> str:
    if not value:
        return ""
    if len(value) <= 6:
        return "*" * len(value)
    return value[:3] + "*" * (len(value) - 6) + value[-3:]


def safe_config(raw: str) -> dict:
    try:
        cfg = json.loads(raw or "{}")
    except (ValueError, TypeError):
        cfg = {}
    for key, value in list(cfg.items()):
        if any(term in key.lower() for term in ("key", "token", "secret", "password")) and value:
            cfg[key] = masked(str(value))
    return cfg
