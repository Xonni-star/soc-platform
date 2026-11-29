"""Authentifizierung, RBAC, MFA und sichere Speicherung von Secrets."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from datetime import datetime, timedelta, timezone

import jwt
import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from fastapi import Depends, HTTPException, Request, Response, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from . import config, db, iam
from .iam_catalog import PERMISSIONS as CATALOG_PERMISSIONS, canonical_permission, is_super_role

bearer = HTTPBearer(auto_error=False, scheme_name="Bearer")

# Rückwärtskompatible Importmenge für bestehende Module und Tests.
PERMISSIONS = set(CATALOG_PERMISSIONS) | {
    "events.read", "events.ingest", "events.ack", "alerts.read", "alerts.manage",
    "incidents.read", "incidents.create", "incidents.update", "incidents.assign",
    "incidents.escalate", "incidents.resolve", "incidents.delete_evidence",
    "intel.read", "intel.write", "intel.reputation", "network.read", "network.write",
    "endpoints.read", "endpoints.write", "vulns.read", "vulns.write",
    "soar.read", "soar.write", "soar.approve", "analytics.read", "reports.export",
    "audit.read", "admin.users", "admin.roles", "admin.sources", "admin.integrations", "admin.config",
}

ROLE_LABELS = {
    "admin": "SUPER ADMIN", "soc_admin": "SOC ADMINISTRATOR", "soc_manager": "SOC MANAGER",
    "analyst_l1": "SECURITY ANALYST L1", "analyst_l2": "SECURITY ANALYST L2",
    "analyst_l3": "SECURITY ANALYST L3", "auditor": "SOC AUDITOR", "read_only": "READ ONLY",
}

_PBKDF2 = "pbkdf2_sha256"
_ARGON = PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1, hash_len=32, salt_len=16)
_JWT_ISSUER = "securityops-soc"
_JWT_AUDIENCE = "soc-api"
_COOKIE_NAME = "soc_session"


# --- Passwörter -----------------------------------------------------------

def hash_password(password: str, iterations: int = 260_000) -> tuple[str, str]:
    """Argon2id; das zweite Element trägt den vollständigen PHC-Hash.

    Das alte ``salt``-Feld bleibt für PBKDF2-Legacyhashes erhalten und ist bei
    Argon2id leer, da der Salt im PHC-String enthalten ist.
    """
    del iterations
    return "", _ARGON.hash(password)


def verify_password(password: str, salt: str, encoded: str) -> bool:
    if not encoded:
        return False
    if encoded.startswith("$argon2"):
        try:
            return _ARGON.verify(encoded, password)
        except (VerifyMismatchError, VerificationError, InvalidHashError, ValueError):
            return False
    try:
        algo, rounds, digest_b64 = encoded.split("$", 2)
        if algo != _PBKDF2:
            return False
        digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), int(rounds))
        return hmac.compare_digest(base64.b64encode(digest).decode(), digest_b64)
    except (ValueError, TypeError):
        return False


def needs_rehash(salt: str, encoded: str) -> bool:
    if not encoded.startswith("$argon2"):
        return True
    try:
        return _ARGON.check_needs_rehash(encoded)
    except Exception:
        return True


# --- Rechte --------------------------------------------------------------

def has_permission(user_or_role: dict | str | None, permission: str) -> bool:
    wanted = canonical_permission(permission)
    if not wanted:
        return False
    if isinstance(user_or_role, dict):
        perms = user_or_role.get("permissions")
        if perms is not None:
            return wanted in {canonical_permission(str(p)) for p in perms}
        uid = user_or_role.get("user_id") or user_or_role.get("id")
        if uid:
            with db.session() as con:
                return wanted in iam.effective_permissions(con, int(uid))
        role = user_or_role.get("role", "")
    else:
        role = user_or_role or ""
    if is_super_role(role):
        return True
    from .iam_catalog import ROLE_PERMISSIONS
    return wanted in {canonical_permission(p) for p in ROLE_PERMISSIONS.get(role, set())}


# --- Sessions und JWT -----------------------------------------------------

def _now() -> datetime:
    return datetime.now(timezone.utc)


def new_csrf() -> tuple[str, str]:
    token = secrets.token_urlsafe(32)
    return token, hashlib.sha256(token.encode()).hexdigest()


def verify_csrf(expected_hash: str, supplied: str | None) -> bool:
    if not expected_hash or not supplied:
        return False
    return hmac.compare_digest(expected_hash, hashlib.sha256(supplied.encode()).hexdigest())


def create_session(user: dict, ip: str = "", ua: str = "", scope: str = "full") -> dict:
    with db.session() as con:
        idle = int(iam.get_policy(con, "session_idle_minutes"))
        absolute = int(iam.get_policy(con, "session_absolute_hours"))
        roles = iam.roles_for_user(con, int(user["id"]))
        permissions = sorted(iam.effective_permissions(con, int(user["id"])))
        version = int(user.get("iam_version") or 1)
    sid = secrets.token_urlsafe(24)
    csrf, csrf_hash = new_csrf()
    issued = _now()
    idle_exp = issued + timedelta(minutes=idle)
    absolute_exp = issued + timedelta(hours=absolute)
    issued_ts = int(issued.timestamp())
    payload = {
        "sub": str(user["id"]), "usr": user["username"], "role": user["role"],
        "roles": roles, "permissions": permissions,
        "sid": sid, "ver": version, "scope": scope, "typ": "access",
        "iss": _JWT_ISSUER, "aud": _JWT_AUDIENCE,
        "iat": issued_ts, "nbf": issued_ts,
        "exp": int(absolute_exp.timestamp()), "idle_exp": int(idle_exp.timestamp()),
        "aexp": int(absolute_exp.timestamp()),
    }
    token = jwt.encode(payload, config.jwt_secret(), algorithm="HS256")
    with db.session(write=True) as con:
        con.execute(
            "INSERT INTO sessions(jti,user_id,created_at,expires_at,revoked,ip,last_seen_at,"
            "absolute_expires_at,user_agent,csrf_hash,version,scope) "
            "VALUES(?,?,?,?,0,?,?,?,?,?,?,?)",
            (sid, user["id"], db.now(), idle_exp.isoformat(), ip[:64], db.now(),
             absolute_exp.isoformat(), ua[:240], csrf_hash, version, scope))
    return {"token": token, "sid": sid, "csrf": csrf, "expires_at": idle_exp.isoformat(),
            "absolute_expires_at": absolute_exp.isoformat(), "roles": roles,
            "permissions": permissions, "scope": scope}


def create_token(user: dict, ip: str = "") -> tuple[str, str]:
    """Kompatibilitätswrapper für bestehende Aufrufer."""
    session = create_session(user, ip)
    return session["token"], session["sid"]


def rotate_session(old_sid: str, user: dict, ip: str = "", ua: str = "") -> dict:
    with db.session(write=True) as con:
        con.execute(
            "UPDATE sessions SET revoked=1,revoked_at=?,revoke_reason='rotation' "
            "WHERE jti=? AND revoked=0", (db.now(), old_sid))
    return create_session(user, ip, ua)


def decode_token(token: str) -> dict:
    payload = jwt.decode(
        token, config.jwt_secret(), algorithms=["HS256"],
        audience=_JWT_AUDIENCE, issuer=_JWT_ISSUER,
        options={"require": ["exp", "iat", "sub", "sid", "ver"]})
    with db.session() as con:
        row = db.one(
            con, "SELECT s.*, u.active, u.status, u.iam_version, u.username, u.id AS uid "
                 "FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.jti=?",
            (payload.get("sid"),))
    if not row or row["revoked"] or not row["active"] or row["status"] != "active":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Sitzung ungültig")
    now = _now()
    absolute = iam.parse_ts(row["absolute_expires_at"])
    seen = iam.parse_ts(row["last_seen_at"])
    if absolute and absolute <= now:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Sitzung abgelaufen")
    if seen:
        with db.session() as con:
            idle = int(iam.get_policy(con, "session_idle_minutes"))
        if seen < now - timedelta(minutes=idle):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Sitzung inaktiv")
    if int(row["iam_version"] or 1) != int(payload.get("ver", 1)):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Berechtigung geändert")
    payload["user_id"] = row["uid"]
    payload["usr"] = row["username"]
    payload["session"] = row
    payload["scope"] = row["scope"]
    payload["sid"] = row["jti"]
    return payload


def touch_session(sid: str) -> None:
    with db.session(write=True) as con:
        con.execute("UPDATE sessions SET last_seen_at=? WHERE jti=? AND revoked=0", (db.now(), sid))


def revoke_token(jti: str, reason: str = "logout") -> None:
    with db.session(write=True) as con:
        con.execute("UPDATE sessions SET revoked=1,revoked_at=?,revoke_reason=? "
                    "WHERE jti=? AND revoked=0", (db.now(), reason[:120], jti))


def set_cookie(response: Response, token: str, max_age_seconds: int) -> None:
    response.set_cookie(
        _COOKIE_NAME, token, max_age=max_age_seconds, httponly=True, secure=True,
        samesite="strict", path="/")


def clear_cookie(response: Response) -> None:
    response.delete_cookie(_COOKIE_NAME, path="/", httponly=True, secure=True, samesite="strict")


def extract_token(request: Request) -> tuple[str, str]:
    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        return header[7:].strip(), "bearer"
    cookie = request.cookies.get(_COOKIE_NAME, "")
    return cookie, "cookie"


async def current_user(request: Request, _credentials: HTTPAuthorizationCredentials | None = Depends(bearer)) -> dict:
    token, source = extract_token(request)
    if not token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
                            detail="Authentifizierung erforderlich",
                            headers={"WWW-Authenticate": "Bearer"})
    try:
        payload = decode_token(token)
    except jwt.PyJWTError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Ungültiger Token")
    session = payload["session"]
    if source == "cookie" and request.method.upper() not in {"GET", "HEAD", "OPTIONS"}:
        supplied = request.headers.get("x-csrf-token", "")
        if not verify_csrf(session.get("csrf_hash") or "", supplied):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="CSRF-Prüfung fehlgeschlagen")
        origin = request.headers.get("origin", "")
        if origin and origin != f"{request.url.scheme}://{request.url.netloc}":
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Ungültiger Origin")
    touch_session(payload["sid"])
    with db.session() as con:
        roles = iam.roles_for_user(con, int(payload["user_id"]))
        perms = iam.effective_permissions(con, int(payload["user_id"]))
    payload["roles"] = roles
    payload["permissions"] = perms
    payload["role"] = roles[0] if roles else payload.get("role", "")
    request.state.jti = payload["sid"]
    request.state.session_id = payload["sid"]
    request.state.auth_source = source
    return payload


def require(permission: str):
    async def dependency(request: Request, user: dict = Depends(current_user)) -> dict:
        if user.get("scope") not in {"full", None}:
            with db.session(write=True) as con:
                iam.log_auth(con, "authorization_denied", "denied",
                             "Zugriff vor Abschluss von MFA/Passwortwechsel gesperrt",
                             user_id=user.get("user_id"), username=user.get("usr", ""),
                             ip=(request.client.host if request.client else ""),
                             ua=iam.user_agent(request), cid=iam.correlation_id(request),
                             session_id=user.get("sid", ""), severity="warning")
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                                detail="MFA-Einrichtung oder Passwortwechsel erforderlich")
        if not has_permission(user, permission):
            with db.session(write=True) as con:
                iam.log_auth(con, "authorization_denied", "denied",
                             f"Berechtigung '{canonical_permission(permission)}' fehlt",
                             user_id=user.get("user_id"), username=user.get("usr", ""),
                             ip=(request.client.host if request.client else ""),
                             ua=iam.user_agent(request), cid=iam.correlation_id(request),
                             session_id=user.get("sid", ""),
                             severity="warning")
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                                detail=f"Berechtigung '{permission}' fehlt")
        return user
    return dependency


def require_any(*permissions: str):
    async def dependency(user: dict = Depends(current_user)) -> dict:
        if not any(has_permission(user, p) for p in permissions):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Berechtigung fehlt")
        return user
    return dependency


# --- MFA (RFC 6238 über pyotp) -------------------------------------------

def new_totp_secret() -> str:
    return pyotp.random_base32(length=32)


def totp_uri(secret: str, username: str) -> str:
    return pyotp.TOTP(secret, digits=6, interval=30).provisioning_uri(
        name=f"{username}@securityops-soc", issuer_name="SecurityOps SOC")


def verify_totp(secret: str, code: str, window: int = 1) -> bool:
    try:
        return pyotp.TOTP(secret, digits=6, interval=30).verify((code or "").strip(), valid_window=window)
    except (ValueError, TypeError):
        return False


def totp_counter() -> int:
    return int(_now().timestamp()) // 30


def totp_matching_counter(secret: str, code: str, window: int = 1) -> int | None:
    """Gibt den bestätigten TOTP-Zeitschritt zurück, nicht die aktuelle Uhrzeit.

    Damit bleibt die Replay-Sperre auch dann wirksam, wenn ein Code am Ende
    seines 30-Sekunden-Fensters eingegeben und im nächsten Fenster erneut
    verwendet wird (pyotp erlaubt beide Fenster).
    """
    stripped = str(code or "").strip()
    if not secret or not stripped:
        return None
    try:
        totp = pyotp.TOTP(secret, digits=6, interval=30)
        current = totp_counter()
        for delta in range(-window, window + 1):
            step = current + delta
            if hmac.compare_digest(totp.at(step * totp.interval), stripped):
                return step
    except (ValueError, TypeError):
        return None
    return None


def qr_svg(secret: str, username: str) -> str:
    import io
    import qrcode
    from qrcode.image.svg import SvgPathImage
    qr = qrcode.QRCode(box_size=6, border=2, image_factory=SvgPathImage,
                       error_correction=qrcode.constants.ERROR_CORRECT_M)
    qr.add_data(totp_uri(secret, username))
    qr.make(fit=True)
    buffer = io.BytesIO()
    qr.make_image().save(buffer)
    return buffer.getvalue().decode("utf-8")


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
