"""Phase-3-Sicherheitstests: Argon2id, MFA, RBAC, Sessions, Policies und Audit."""
from __future__ import annotations

import base64
import hashlib
import secrets
import uuid

import pyotp
import pytest
from argon2 import PasswordHasher

from soc import config, db, iam, security


def unique(prefix: str) -> str:
    return prefix + "-" + uuid.uuid4().hex[:8]


def auth(token: str) -> dict[str, str]:
    return {"Authorization": "Bearer " + token}


def login(client, username: str, password: str, **extra):
    return client.post("/api/auth/login", json={"username": username, "password": password, **extra})


def create_user(client, admin_headers, role: str = "analyst_l1", password: str = "Phase3Passw0rd!",
                **extra):
    username = unique(role)
    response = client.post("/api/admin/users", headers=admin_headers, json={
        "username": username, "password": password, "role": role, **extra})
    assert response.status_code == 201, response.text
    return username, response.json()["id"]


def setup_mfa(client, token: str, password: str):
    headers = auth(token)
    response = client.post("/api/auth/mfa/setup", headers=headers, json={"password": password})
    assert response.status_code == 200, response.text
    secret = response.json()["secret"]
    enabled = client.post("/api/auth/mfa/enable", headers=headers,
                          json={"code": pyotp.TOTP(secret).now()})
    assert enabled.status_code == 200, enabled.text
    return secret, enabled.json()["recovery_codes"]


@pytest.fixture(autouse=True)
def isolated_auth_state(client):
    with db.session(write=True) as con:
        con.execute("DELETE FROM auth_throttle")
    client.cookies.clear()
    yield
    client.cookies.clear()
    with db.session(write=True) as con:
        con.execute("DELETE FROM auth_throttle")


def test_argon2id_hashing_and_pbkdf2_migration():
    password = "CorrectHorseBatteryStaple9!"
    salt, digest = security.hash_password(password)
    assert salt == ""
    assert digest.startswith("$argon2id$")
    assert security.verify_password(password, salt, digest)
    assert not security.verify_password("falsch", salt, digest)
    assert not security.needs_rehash(salt, digest)

    legacy_salt = secrets.token_hex(16)
    legacy_digest = base64.b64encode(
        hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(legacy_salt), 260_000)
    ).decode()
    legacy = f"pbkdf2_sha256$260000${legacy_digest}"
    assert security.verify_password(password, legacy_salt, legacy)
    assert not security.verify_password("falsch", legacy_salt, legacy)
    assert security.needs_rehash(legacy_salt, legacy)
    assert PasswordHasher().verify(security.hash_password(password)[1], password)


def test_password_policy_and_reuse(client, admin_headers):
    username, _ = create_user(client, admin_headers)
    short = client.post("/api/admin/users", headers=admin_headers, json={
        "username": unique("short"), "password": "kurz", "role": "read_only"})
    assert short.status_code == 400
    token = login(client, username, "Phase3Passw0rd!").json()["token"]
    headers = auth(token)
    same_as_user = client.post("/api/auth/password", headers=headers, json={
        "old_password": "Phase3Passw0rd!", "new_password": username})
    assert same_as_user.status_code == 400
    reused = client.post("/api/auth/password", headers=headers, json={
        "old_password": "Phase3Passw0rd!", "new_password": "Phase3Passw0rd!"})
    assert reused.status_code == 400
    changed = client.post("/api/auth/password", headers=headers, json={
        "old_password": "Phase3Passw0rd!", "new_password": "AnderePhase3Passw0rd!"})
    assert changed.status_code == 200 and changed.json()["relogin_required"]
    assert login(client, username, "Phase3Passw0rd!").status_code == 401
    assert login(client, username, "AnderePhase3Passw0rd!").status_code == 200


def test_role_matrix_and_privilege_escalation_is_blocked(client, admin_headers):
    password = "Phase3Passw0rd!"
    users = {}
    for role in ("soc_manager", "soc_admin", "analyst_l1", "auditor", "read_only"):
        username, _ = create_user(client, admin_headers, role, password)
        response = login(client, username, password)
        assert response.status_code == 200, response.text
        users[role] = auth(response.json()["token"])

    l1 = users["analyst_l1"]
    assert client.get("/api/events", headers=l1).status_code == 200
    assert client.get("/api/audit", headers=l1).status_code == 403
    assert client.get("/api/admin/users", headers=l1).status_code == 403
    assert client.post("/api/admin/users", headers=l1, json={
        "username": unique("escalation"), "password": password, "role": "admin"}).status_code == 403
    target = client.get("/api/admin/users", headers=admin_headers).json()["items"][0]["id"]
    assert client.put(f"/api/admin/users/{target}", headers=l1, json={"role": "admin"}).status_code == 403

    assert client.get("/api/audit", headers=users["auditor"]).status_code == 200
    assert client.get("/api/admin/security-log", headers=users["auditor"]).status_code == 200
    assert client.post("/api/admin/users", headers=users["auditor"], json={
        "username": unique("auditor-write"), "password": password}).status_code == 403

    assert client.get("/api/admin/status", headers=users["soc_manager"]).status_code == 200
    assert client.get("/api/admin/users", headers=users["soc_manager"]).status_code == 200
    assert client.post("/api/admin/users", headers=users["soc_manager"], json={
        "username": unique("manager-admin"), "password": password, "role": "admin"}).status_code == 403
    assert client.post("/api/admin/users", headers=users["soc_manager"], json={
        "username": unique("manager-user"), "password": password, "role": "analyst_l1"}).status_code == 403

    assert client.get("/api/admin/policies", headers=users["soc_admin"]).status_code == 200
    assert client.put("/api/admin/policies/lockout_threshold", headers=users["soc_admin"],
                      json={"value": 7}).status_code == 403
    assert client.patch("/api/admin/roles/analyst_l1", headers=users["soc_admin"],
                        json={"permissions": ["users.delete"]}).status_code == 403
    assert client.post("/api/admin/users", headers=users["soc_admin"], json={
        "username": unique("admin-admin"), "password": password, "role": "admin"}).status_code == 403
    assert client.post("/api/admin/users", headers=users["soc_admin"], json={
        "username": unique("socadmin-user"), "password": password, "role": "analyst_l1"}).status_code == 201


ROLE_ACCESS = {
    # role: events, users, audit, security_log, roles, policies, status, ingest
    "admin":        (True,  True,  True,  True,  True,  True,  True,  True),
    "soc_admin":    (True,  True,  False, True,  True,  True,  True,  False),
    "soc_manager":  (True,  True,  False, False, False, False, True,  False),
    "analyst_l1":   (True,  False, False, False, False, False, False, False),
    "analyst_l2":   (True,  False, False, False, False, False, False, False),
    "analyst_l3":   (True,  False, True,  False, False, False, False, False),
    "auditor":      (True,  True,  True,  True,  True,  True,  True,  False),
    "read_only":    (True,  False, False, False, False, False, False, False),
}


@pytest.mark.parametrize("role,access", ROLE_ACCESS.items())
def test_each_role_is_isolated_on_direct_api_calls(client, admin_headers, role, access):
    password = "RoleMatrixPassw0rd!"
    if role == "admin":
        headers = admin_headers
    else:
        username, _ = create_user(client, admin_headers, role, password)
        response = login(client, username, password)
        assert response.status_code == 200, response.text
        headers = auth(response.json()["token"])

    checks = {
        "events": client.get("/api/events", headers=headers),
        "users": client.get("/api/admin/users", headers=headers),
        "audit": client.get("/api/audit", headers=headers),
        "security_log": client.get("/api/admin/security-log", headers=headers),
        "roles": client.get("/api/admin/roles", headers=headers),
        "policies": client.get("/api/admin/policies", headers=headers),
        "status": client.get("/api/admin/status", headers=headers),
        "ingest": client.post("/api/ingest", headers=headers, json={
            "payload": {"message": "rollenmatrix"}, "source": "pytest", "format": "json"}),
    }
    for name, expected in zip(checks, access):
        response = checks[name]
        assert (response.status_code == 200) is expected, (
            f"{role}: {name} -> {response.status_code} {response.text}")

    if role != "admin":
        target = client.get("/api/admin/users", headers=admin_headers).json()["items"][0]["id"]
        assert client.put(f"/api/admin/users/{target}", headers=headers,
                          json={"role": "admin"}).status_code == 403
        assert client.post("/api/admin/users", headers=headers, json={
            "username": unique("escalation-" + role), "password": password,
            "role": "admin"}).status_code == 403
        assert client.post(f"/api/admin/users/{target}/permissions", headers=headers, json={
            "permission": "roles.manage", "effect": "allow"}).status_code == 403


def test_mfa_totp_replay_recovery_and_disable(client, admin_headers):
    password = "Phase3MfaPassw0rd!"
    username, user_id = create_user(client, admin_headers, "analyst_l2", password)
    token = login(client, username, password).json()["token"]
    headers = auth(token)
    setup = client.post("/api/auth/mfa/setup", headers=headers, json={"password": password})
    assert setup.status_code == 200 and setup.json()["secret"]
    assert "<svg" in setup.json()["qr_svg"]
    secret = setup.json()["secret"]
    enabled = client.post("/api/auth/mfa/enable", headers=headers,
                          json={"code": pyotp.TOTP(secret).now()})
    assert enabled.status_code == 200, enabled.text
    codes = enabled.json()["recovery_codes"]

    with db.session() as con:
        stored = db.rows(con, "SELECT code_hash,salt,used_at FROM mfa_recovery_codes WHERE user_id=?", (user_id,))
    assert len(stored) == 10
    assert all(row["code_hash"].startswith("$argon2id$") for row in stored)
    assert all(code not in {row["code_hash"] for row in stored} for code in codes)

    assert login(client, username, password).status_code == 401
    assert login(client, username, password, mfa_code="000000").status_code == 401
    code = pyotp.TOTP(secret).now()
    ok = login(client, username, password, mfa_code=code)
    assert ok.status_code == 200, ok.text
    assert login(client, username, password, mfa_code=code).status_code == 401

    recovered = login(client, username, password, recovery_code=codes[0])
    assert recovered.status_code == 200, recovered.text
    assert login(client, username, password, recovery_code=codes[0]).status_code == 401

    disabled = client.post("/api/auth/mfa/disable", headers=auth(recovered.json()["token"]), json={
        "password": password, "code": "", "recovery_code": codes[1]})
    assert disabled.status_code == 200, disabled.text
    assert login(client, username, password).status_code == 200


def test_session_cookies_csrf_rotation_and_revocation(client, admin_headers):
    password = "Phase3SessionPassw0rd!"
    username, user_id = create_user(client, admin_headers, "analyst_l1", password)
    response = login(client, username, password)
    assert response.status_code == 200
    cookie_header = " ".join(response.headers.get_list("set-cookie"))
    for attribute in ("HttpOnly", "Secure", "SameSite=strict", "Path=/", "Max-Age"):
        assert attribute in cookie_header, cookie_header
    csrf = response.json()["csrf_token"]
    assert client.get("/api/auth/me").status_code == 200
    assert client.post("/api/auth/logout").status_code == 403
    rotated = client.post("/api/auth/session/rotate", headers={"X-CSRF-Token": csrf}, json={})
    assert rotated.status_code == 200, rotated.text
    token = rotated.json()["token"]
    sid = rotated.json()["sid"]
    assert client.delete(f"/api/auth/sessions/{sid}", headers=auth(token)).status_code == 200
    assert client.get("/api/auth/me", headers=auth(token)).status_code == 401

    token_a = login(client, username, password).json()["token"]
    token_b = login(client, username, password).json()["token"]
    revoked = client.delete(f"/api/admin/users/{user_id}/sessions", headers=admin_headers)
    assert revoked.status_code == 200 and revoked.json()["revoked"] >= 2
    assert client.get("/api/auth/me", headers=auth(token_a)).status_code == 401
    assert client.get("/api/auth/me", headers=auth(token_b)).status_code == 401


def test_password_reset_scope_and_emergency_access(client, admin_headers):
    password = "Phase3ResetPassw0rd!"
    username, user_id = create_user(client, admin_headers, "analyst_l1", password)
    requested = client.post("/api/auth/password-reset/request", json={"username": username})
    assert requested.status_code == 202
    pending = client.get("/api/admin/password-reset-requests", headers=admin_headers).json()["items"]
    assert any(row["username"] == username and row["status"] == "open" for row in pending)
    reset = client.post(f"/api/admin/users/{user_id}/password-reset", headers=admin_headers)
    assert reset.status_code == 200, reset.text
    temporary = reset.json()["temporary_password"]
    scoped = login(client, username, temporary)
    assert scoped.status_code == 200 and scoped.json()["scope"] == "password_reset"
    scoped_headers = auth(scoped.json()["token"])
    assert client.get("/api/events", headers=scoped_headers).status_code == 403
    assert client.get("/api/auth/me", headers=scoped_headers).status_code == 200
    changed = client.post("/api/auth/password", headers=scoped_headers, json={
        "old_password": temporary, "new_password": "NachResetPhase3Passw0rd!"})
    assert changed.status_code == 200, changed.text
    assert login(client, username, "NachResetPhase3Passw0rd!").json()["scope"] == "full"

    emergency_user, emergency_id = create_user(client, admin_headers, "admin", password)
    issued = client.post(f"/api/admin/users/{emergency_id}/emergency-code", headers=admin_headers)
    assert issued.status_code == 200, issued.text
    code = issued.json()["recovery_code"]
    emergency = client.post("/api/auth/emergency", json={"username": emergency_user, "recovery_code": code})
    assert emergency.status_code == 200 and emergency.json()["scope"] == "password_reset"
    assert client.post("/api/auth/emergency", json={
        "username": emergency_user, "recovery_code": code}).status_code == 401
    events = client.get("/api/admin/security-log", headers=admin_headers,
                        params={"event_type": "emergency_access_used"}).json()["items"]
    assert events and events[0]["result"] == "success"
    with db.session() as con:
        row = db.one(con, "SELECT emergency_code_used_at,must_change_password FROM users WHERE id=?",
                     (emergency_id,))
    assert row["emergency_code_used_at"] and row["must_change_password"] == 1


def test_policies_are_enforced_server_side(client, admin_headers):
    before = client.get("/api/admin/policies", headers=admin_headers).json()["items"]["password_min_length"]
    try:
        assert client.put("/api/admin/policies/password_min_length", headers=admin_headers,
                          json={"value": 14}).status_code == 200
        assert client.put("/api/admin/policies/password_min_length", headers=admin_headers,
                          json={"value": True}).status_code == 400
        too_short = client.post("/api/admin/users", headers=admin_headers, json={
            "username": unique("policy"), "password": "KurzPassw0rd!", "role": "read_only"})
        assert too_short.status_code == 400
    finally:
        client.put("/api/admin/policies/password_min_length", headers=admin_headers,
                   json={"value": before})


def test_direct_permission_grants_and_denies_are_enforced(client, admin_headers):
    password = "Phase3GrantPassw0rd!"
    username, user_id = create_user(client, admin_headers, "analyst_l1", password)
    granted = client.post(f"/api/admin/users/{user_id}/permissions", headers=admin_headers, json={
        "permission": "events.ingest", "effect": "allow"})
    assert granted.status_code == 201, granted.text
    token = login(client, username, password).json()["token"]
    headers = auth(token)
    assert "events.ingest" in client.get("/api/auth/permissions", headers=headers).json()["permissions"]
    ingested = client.post("/api/ingest", headers=headers, json={
        "payload": {"message": "phase3 direct grant"}, "source": "pytest", "format": "json"})
    assert ingested.status_code == 200, ingested.text
    denied = client.post(f"/api/admin/users/{user_id}/permissions", headers=admin_headers, json={
        "permission": "events.read", "effect": "deny"})
    assert denied.status_code == 201
    assert client.get("/api/events", headers=headers).status_code == 401

    soc_admin, _ = create_user(client, admin_headers, "soc_admin", password)
    soc_token = login(client, soc_admin, password).json()["token"]
    assert client.post(f"/api/admin/users/{user_id}/permissions", headers=auth(soc_token), json={
        "permission": "users.delete", "effect": "allow"}).status_code == 403


def test_security_log_fields_and_no_user_write_path(client, admin_headers):
    password = "Phase3AuditPassw0rd!"
    username, _ = create_user(client, admin_headers, "analyst_l1", password)
    token = login(client, username, password, mfa_code="").json()["token"]
    login(client, username, "falsch")
    failed = client.post("/api/auth/login", headers={"X-Correlation-ID": "phase3-corr-123"}, json={
        "username": username, "password": "falsch"})
    assert failed.status_code == 401
    denied = client.get("/api/admin/users", headers=auth(token))
    assert denied.status_code == 403
    items = client.get("/api/admin/security-log", headers=admin_headers,
                       params={"event_type": "authorization_denied"}).json()["items"]
    assert items and items[0]["username"] == username
    for field in ("ts", "event_type", "result", "description", "correlation_id", "ip"):
        assert field in items[0]
    correlated = client.get("/api/admin/security-log", headers=admin_headers,
                            params={"event_type": "login_failed"}).json()["items"]
    assert any(row["correlation_id"] == "phase3-corr-123" for row in correlated)
    assert client.post("/api/auth/security-log", headers=auth(token), json={}).status_code == 405
    assert client.delete("/api/admin/security-log", headers=auth(token)).status_code == 405


def test_mfa_failure_counter_locks_temporarily(client, admin_headers):
    password = "Phase3MfaLockPassw0rd!"
    username, _ = create_user(client, admin_headers, "analyst_l1", password)
    token = login(client, username, password).json()["token"]
    secret, codes = setup_mfa(client, token, password)
    for _ in range(5):
        assert login(client, username, password, mfa_code="000000").status_code == 401
    locked = login(client, username, password, mfa_code=pyotp.TOTP(secret).now())
    assert locked.status_code == 429, locked.text
    with db.session() as con:
        row = db.one(con, "SELECT mfa_locked_until FROM users WHERE username=?", (username,))
    assert row["mfa_locked_until"]
    assert codes
