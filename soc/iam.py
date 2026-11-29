"""IAM-Kernfunktionen: Policies, effektive Rechte, Login-Schutz und Audit.

Alle Funktionen arbeiten bewusst serverseitig. Das Frontend erhält nur eine
Kopie der effektiven Rechte für die Darstellung; autorisiert wird ausschließlich
hier bzw. über ``security.require``.
"""
from __future__ import annotations

import json
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import Request

from . import config, db
from .iam_catalog import (
    CRITICAL_PERMISSIONS, PERMISSIONS, ROLE_LABELS, ROLE_PERMISSIONS,
    canonical_permission, is_super_role,
)

DEFAULT_POLICIES: dict[str, object] = {
    "password_min_length": 12,
    "password_max_length": 128,
    "password_reuse_history": 3,
    "lockout_threshold": 5,
    "lockout_minutes": 15,
    "ip_lockout_threshold": 50,
    "ip_lockout_minutes": 15,
    "mfa_failed_threshold": 5,
    "session_idle_minutes": 30,
    "session_absolute_hours": 12,
    "mfa_required_roles": [],
    "mfa_required_for_admins": False,
    "inactive_account_days": 180,
    "security_notifications": True,
    "audit_retention_days": 365,
}

_BOOL_POLICIES = frozenset({"mfa_required_for_admins", "security_notifications"})

_LIMITS: dict[str, tuple[int, int]] = {
    "password_min_length": (8, 128),
    "password_max_length": (12, 256),
    "password_reuse_history": (0, 24),
    "lockout_threshold": (3, 20),
    "lockout_minutes": (1, 1440),
    "ip_lockout_threshold": (5, 200),
    "ip_lockout_minutes": (1, 1440),
    "mfa_failed_threshold": (3, 20),
    "session_idle_minutes": (5, 1440),
    "session_absolute_hours": (1, 168),
    "inactive_account_days": (0, 3650),
    "audit_retention_days": (30, 3650),
}


def parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None


def policy_value(key: str):
    with db.session() as con:
        return get_policy(con, key)


def get_policy(con, key: str):
    row = db.one(con, "SELECT value FROM security_policies WHERE key=?", (key,))
    if row:
        try:
            return json.loads(row["value"])
        except (ValueError, TypeError):
            return DEFAULT_POLICIES.get(key)
    return DEFAULT_POLICIES.get(key)


def all_policies(con) -> dict[str, object]:
    result = dict(DEFAULT_POLICIES)
    for row in db.rows(con, "SELECT key,value FROM security_policies"):
        try:
            result[row["key"]] = json.loads(row["value"])
        except (ValueError, TypeError):
            pass
    return result


def set_policy(con, key: str, value, actor: str, actor_id: int | None, ip: str) -> None:
    if key not in DEFAULT_POLICIES:
        raise ValueError("Unbekannte Richtlinie")
    if key == "mfa_required_roles":
        if not isinstance(value, list) or any(not isinstance(x, str) for x in value):
            raise ValueError("Rollenliste erwartet")
        unknown = sorted(set(value) - set(ROLE_LABELS))
        if unknown:
            raise ValueError("Unbekannte Rollen: " + ", ".join(unknown))
        value = sorted(set(value))
    elif key in _BOOL_POLICIES:
        if not isinstance(value, bool):
            raise ValueError("Boolean erwartet")
    elif key in _LIMITS:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError("Ganzzahl erwartet")
        low, high = _LIMITS[key]
        if not low <= value <= high:
            raise ValueError(f"Wert muss zwischen {low} und {high} liegen")
    else:
        raise ValueError("Richtlinie nicht beschreibbar")
    con.execute(
        "INSERT OR REPLACE INTO security_policies(key,value,updated_at,updated_by) VALUES(?,?,?,?)",
        (key, json.dumps(value), db.now(), actor_id))
    db.audit(con, actor, "policy_updated", "security_policies", key, json.dumps(value),
             actor_id, ip, "warning")


def roles_for_user(con, user_id: int) -> list[str]:
    rows = db.rows(con, "SELECT ur.role_key FROM user_roles ur "
                        "JOIN roles r ON r.role_key=ur.role_key "
                        "WHERE ur.user_id=? AND r.active=1 ORDER BY ur.role_key", (user_id,))
    roles = [r["role_key"] for r in rows]
    primary = db.one(con, "SELECT role FROM users WHERE id=?", (user_id,))
    if primary and primary["role"] not in roles:
        roles.insert(0, primary["role"])
    return roles


def effective_permissions(con, user_id: int) -> set[str]:
    roles = roles_for_user(con, user_id)
    if any(is_super_role(r) for r in roles):
        return set(PERMISSIONS)
    result: set[str] = set()
    for role in roles:
        for row in db.rows(con, "SELECT permission FROM role_permissions WHERE role_key=?", (role,)):
            result.add(canonical_permission(row["permission"]))
        # Systemrollen behalten ihre Katalogrechte, falls eine Migration noch
        # nicht alle Zeilen nachgezogen hat.
        if role in ROLE_PERMISSIONS:
            result |= {canonical_permission(p) for p in ROLE_PERMISSIONS[role]}
    for row in db.rows(con, "SELECT permission,effect FROM user_permissions WHERE user_id=?",
                       (user_id,)):
        perm = canonical_permission(row["permission"])
        if row["effect"] == "allow":
            result.add(perm)
        else:
            result.discard(perm)
    return result & set(PERMISSIONS)


def mfa_required(con, user_id: int) -> bool:
    row = db.one(con, "SELECT role,mfa_required FROM users WHERE id=?", (user_id,))
    if not row:
        return True
    if row["mfa_required"]:
        return True
    roles = roles_for_user(con, user_id)
    forced = set(get_policy(con, "mfa_required_roles") or [])
    if forced.intersection(roles):
        return True
    if get_policy(con, "mfa_required_for_admins") and any(is_super_role(r) for r in roles):
        return True
    return False


def mfa_required_for(user_id: int) -> bool:
    """Kompatibilitätshelper für Aufrufer ohne aktive DB-Verbindung."""
    with db.session() as con:
        return mfa_required(con, user_id)


def is_reused_password(con, user_id: int, password_hash: str, keep: int) -> bool:
    if keep <= 0:
        return False
    rows = db.rows(con, "SELECT hash FROM password_history WHERE user_id=? ORDER BY id DESC LIMIT ?",
                   (user_id, keep))
    return any(r["hash"] == password_hash for r in rows)


def record_password(con, user_id: int, password_hash: str) -> None:
    con.execute("INSERT INTO password_history(user_id,hash,created_at) VALUES(?,?,?)",
                (user_id, password_hash, db.now()))


def validate_password(con, password: str, user_row: dict | None = None) -> None:
    minimum = int(get_policy(con, "password_min_length"))
    maximum = int(get_policy(con, "password_max_length"))
    if len(password) < minimum:
        raise ValueError(f"Passwort muss mindestens {minimum} Zeichen haben")
    if len(password) > maximum:
        raise ValueError(f"Passwort darf höchstens {maximum} Zeichen haben")
    if user_row and password.strip().lower() in {
        str(user_row.get("username", "")).lower(), str(user_row.get("email", "")).lower()
    }:
        raise ValueError("Passwort darf nicht Benutzername oder E-Mail entsprechen")
    if user_row and is_reused_password(con, user_row["id"], password_fingerprint(password),
                                       int(get_policy(con, "password_reuse_history"))):
        raise ValueError("Passwort wurde kürzlich bereits verwendet")


def password_fingerprint(password: str) -> str:
    """Deterministischer HMAC zur Wiederverwendungsprüfung, kein Passwort-Hash."""
    import hashlib
    import hmac
    return hmac.new(config.jwt_secret().encode(), password.encode(), hashlib.sha256).hexdigest()


def correlation_id(request: Request | None = None) -> str:
    if request:
        value = (request.headers.get("x-correlation-id") or "").strip()
        if value and len(value) <= 64 and all(c.isalnum() or c in "-_" for c in value):
            return value
    return uuid.uuid4().hex


def user_agent(request: Request | None = None) -> str:
    if not request:
        return ""
    return (request.headers.get("user-agent") or "")[:240]


def log_auth(con, event_type: str, result: str, description: str, *, user_id: int | None = None,
             username: str = "", ip: str = "", ua: str = "", cid: str | None = None,
             session_id: str = "", metadata: dict | None = None, severity: str = "info") -> None:
    con.execute(
        "INSERT INTO auth_events(ts,user_id,username,event_type,result,ip,user_agent,description,"
        "correlation_id,session_id,metadata) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        (db.now(), user_id, username[:120], event_type[:80], result[:40], ip[:64], ua[:240],
         description[:1000], (cid or correlation_id())[:64], session_id[:120],
         json.dumps(metadata or {}, ensure_ascii=False)))
    db.audit(con, username or "system", event_type, "auth", session_id or str(user_id or ""),
             description[:500], user_id, ip, severity)


def log_login(con, *, user_id: int | None, username: str, result: str, ip: str, ua: str,
              method: str, cid: str, session_id: str = "", reason: str = "") -> None:
    con.execute(
        "INSERT INTO login_history(ts,user_id,username,result,ip,user_agent,method,"
        "failure_reason,correlation_id,session_id) VALUES(?,?,?,?,?,?,?,?,?,?)",
        (db.now(), user_id, username[:120], result[:40], ip[:64], ua[:240], method[:40],
         reason[:300], cid[:64], session_id[:120]))


def unusual_login(con, user_id: int, ip: str, ua: str) -> bool:
    rows = db.rows(con, "SELECT ip,user_agent FROM login_history WHERE user_id=? AND result='success' "
                        "ORDER BY id DESC LIMIT 20", (user_id,))
    if not rows:
        return False
    known_ips = {r["ip"] for r in rows if r["ip"]}
    known_agents = {r["user_agent"] for r in rows if r["user_agent"]}
    return bool(ip and ip not in known_ips) or bool(ua and ua not in known_agents)


def throttle_status(con, key: str):
    row = db.one(con, "SELECT attempts,window_start,locked_until FROM auth_throttle WHERE key=?",
                 (key[:160],))
    if not row:
        return False, 0
    locked = parse_ts(row["locked_until"])
    if locked and locked > datetime.now(timezone.utc):
        return True, int((locked - datetime.now(timezone.utc)).total_seconds())
    return False, 0


def throttle_fail(con, key: str, threshold: int, minutes: int) -> bool:
    key = key[:160]
    now = datetime.now(timezone.utc)
    row = db.one(con, "SELECT attempts,window_start FROM auth_throttle WHERE key=?", (key,))
    start = parse_ts(row["window_start"]) if row else None
    if not start or start < now - timedelta(minutes=minutes):
        attempts = 1
        start = now
        locked_until = None
    else:
        attempts = (row["attempts"] or 0) + 1
        locked_until = None
    if attempts >= threshold:
        locked_until = now + timedelta(minutes=minutes)
        attempts = 0
    con.execute(
        "INSERT OR REPLACE INTO auth_throttle(key,attempts,window_start,locked_until) VALUES(?,?,?,?)",
        (key, attempts, start.isoformat(timespec="seconds"),
         locked_until.isoformat(timespec="seconds") if locked_until else None))
    return locked_until is not None


def throttle_clear(con, key: str) -> None:
    con.execute("DELETE FROM auth_throttle WHERE key=?", (key[:160],))


def notify_security(con, title: str, description: str, priority: str = "high",
                    ref_type: str = "auth", ref_id: str = "") -> None:
    if not get_policy(con, "security_notifications"):
        return
    from .notifications import create
    create(con, title, description, priority=priority, ref_type=ref_type, ref_id=ref_id)


def revoke_sessions(con, user_id: int, reason: str, except_jti: str = "") -> int:
    cur = con.execute(
        "UPDATE sessions SET revoked=1,revoked_at=?,revoke_reason=? "
        "WHERE user_id=? AND revoked=0 AND jti<>?",
        (db.now(), reason[:120], user_id, except_jti))
    con.execute("UPDATE users SET iam_version=iam_version+1 WHERE id=?", (user_id,))
    return cur.rowcount


def generate_recovery_codes(con, user_id: int, count: int = 10) -> list[str]:
    from .security import hash_password
    codes = [secrets.token_hex(6).upper() for _ in range(count)]
    con.execute("DELETE FROM mfa_recovery_codes WHERE user_id=?", (user_id,))
    for code in codes:
        salt, digest = hash_password(code)
        con.execute(
            "INSERT INTO mfa_recovery_codes(user_id,code_hash,salt,created_at) VALUES(?,?,?,?)",
            (user_id, digest, salt, db.now()))
    return codes


def verify_recovery_code(con, user_id: int, code: str) -> bool:
    from .security import verify_password
    for row in db.rows(con, "SELECT id,code_hash,salt FROM mfa_recovery_codes "
                            "WHERE user_id=? AND used_at IS NULL", (user_id,)):
        if verify_password(code or "", row["salt"], row["code_hash"]):
            cur = con.execute(
                "UPDATE mfa_recovery_codes SET used_at=?,used_by_session=? WHERE id=? AND used_at IS NULL",
                (db.now(), "", row["id"]))
            return cur.rowcount == 1
    return False


def assert_assignable(con, caller: dict, roles: list[str]) -> None:
    """Verhindert, dass Nicht-Super-Admins kritische Rollen vergeben."""
    caller_roles = caller.get("roles") or [caller.get("role", "")]
    if any(is_super_role(r) for r in caller_roles):
        return
    if not roles:
        return
    caller_perms = caller.get("permissions") or set()
    if "roles.manage" in {canonical_permission(p) for p in caller_perms}:
        return
    forbidden = {r for r in roles if is_super_role(r) or r == "soc_admin"}
    if forbidden:
        raise PermissionError("Diese Rolle darf nur ein Super Admin vergeben")


def assert_permission_grantable(caller: dict, permissions: list[str]) -> None:
    caller_roles = caller.get("roles") or [caller.get("role", "")]
    if any(is_super_role(r) for r in caller_roles):
        return
    requested = {canonical_permission(p) for p in permissions}
    if requested.intersection(CRITICAL_PERMISSIONS):
        raise PermissionError("Kritische Berechtigungen darf nur ein Super Admin vergeben")


def prune_auth_logs(con, retention_days: int) -> int:
    cutoff = (datetime.now(timezone.utc) - timedelta(days=retention_days)).isoformat(timespec="seconds")
    removed = 0
    for table in ("auth_events", "login_history"):
        removed += con.execute(f"DELETE FROM {table} WHERE ts<?", (cutoff,)).rowcount
    removed += con.execute(
        "DELETE FROM auth_throttle WHERE locked_until IS NOT NULL AND locked_until<?", (cutoff,)).rowcount
    return removed
