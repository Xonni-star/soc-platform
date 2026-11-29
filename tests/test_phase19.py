"""Phase 19 – Identity Intelligence & Access Security.

Alle Prüfungen laufen im isolierten SOC_DATA_DIR. P3-Benutzer-, Rollen- und
Authentifizierungsverwaltung bleibt die einzige Quelle für Identitäten; P19
liest, korreliert, bewertet und dokumentiert, ändert aber keine Konten, MFA,
Passwörter oder Berechtigungen.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from soc import config, db, iam_catalog

ROOT = Path(__file__).resolve().parents[1]

IDENTITY_GET_PATHS = (
    "/api/identity/overview", "/api/identity/identities", "/api/identity/roles",
    "/api/identity/permissions", "/api/identity/effective-access",
    "/api/identity/privileged", "/api/identity/mfa-posture", "/api/identity/sessions",
    "/api/identity/logins", "/api/identity/auth-events", "/api/identity/links",
    "/api/identity/dependencies", "/api/identity/secrets", "/api/identity/rotation",
    "/api/identity/dormant", "/api/identity/risk-snapshots", "/api/identity/snapshots",
    "/api/identity/findings", "/api/identity/reviews", "/api/identity/reviews/items",
    "/api/identity/recommendations", "/api/identity/audit", "/api/identity/settings",
)

IDENTITY_API_PATHS = IDENTITY_GET_PATHS + (
    "/api/identity/identities/{user_id}", "/api/identity/links/sync",
    "/api/identity/dependencies/{dependency_uid}", "/api/identity/findings/{finding_uid}",
    "/api/identity/reviews/items/{review_item_uid}",
    "/api/identity/reviews/{review_uid}/close",
    "/api/identity/recommendations/{recommendation_uid}",
    "/api/identity/identities/{user_id}/report",
)

IDENTITY_VIEWS = (
    "identity-dashboard", "identity-inventory", "role-catalog", "permission-catalog",
    "effective-access", "privileged-access", "mfa-posture", "session-monitor",
    "login-activity", "auth-events", "identity-systems", "access-dependencies",
    "secrets-inventory", "secret-rotation", "dormant-accounts", "risk-scoring",
    "identity-findings", "access-reviews", "identity-audit", "identity-settings",
)

P19_TABLES = (
    "p19_identities", "p19_links", "p19_dependencies", "p19_findings",
    "p19_reviews", "p19_review_items", "p19_recommendations",
    "p19_risk_snapshots", "p19_settings", "p19_audit_events",
)


@pytest.fixture(scope="module")
def p19_read_only_headers(client, admin_headers):
    username = "phase19-readonly"
    password = "Phase19ReadOnly!"
    created = client.post("/api/admin/users", headers=admin_headers, json={
        "username": username, "password": password, "role": "read_only",
        "roles": [], "full_name": "PHASE19 Leser"})
    assert created.status_code in (201, 200, 409), created.text
    login = client.post("/api/auth/login", json={"username": username, "password": password})
    assert login.status_code == 200, login.text
    return {"Authorization": "Bearer " + login.json()["token"]}


@pytest.fixture(scope="module")
def p19_target(client, admin_headers):
    """Echte P3-Identität mit Anmeldung und Session als Korrelationsbasis."""
    username = "phase19-target"
    password = "Phase19Target!"
    created = client.post("/api/admin/users", headers=admin_headers, json={
        "username": username, "password": password, "role": "analyst_l1",
        "roles": [], "full_name": "PHASE19 Zielidentität"})
    assert created.status_code in (201, 200, 409), created.text
    login = client.post("/api/auth/login", json={"username": username, "password": password})
    assert login.status_code == 200, login.text
    with db.session(write=True) as con:
        user = db.one(con, "SELECT id,username FROM users WHERE username=?", (username,))
        assert user
        con.execute("UPDATE login_history SET ip=?,failure_reason=? WHERE user_id=?",
                    ("192.0.2.31", "password=hunter2-PHASE19", user["id"]))
        con.execute("UPDATE sessions SET ip=?,user_agent=? WHERE user_id=?",
                    ("192.0.2.31", "authorization: Bearer PHASE19-SESSION", user["id"]))
        con.execute("INSERT INTO auth_events(ts,user_id,username,event_type,result,ip,user_agent,"
                    "description,correlation_id,session_id,metadata) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                    ("2026-11-29T10:00:00+00:00", user["id"], username, "phase19_marker",
                     "success", "192.0.2.31", "PHASE19", "token=supersecret-PHASE19",
                     "PHASE19-CORR", "PHASE19-SESSION",
                     json.dumps({"token": "supersecret-PHASE19", "password": "hunter2"})))
    return {"id": user["id"], "username": username}


@pytest.fixture(scope="module")
def p19_local_system(client, admin_headers):
    with db.session(write=True) as con:
        con.execute("INSERT OR IGNORE INTO assets(id,name,type,ip,owner,criticality,status,agent_version) "
                    "VALUES(?,?,?,?,?,?,?,?)",
                    ("PHASE19-A1", "phase19-web-01", "server", "192.0.2.31", "phase19",
                     "high", "active", "1.0"))
        con.execute("INSERT OR IGNORE INTO ingest_tokens(id,source_id,label,token_hash,created_at,"
                    "created_by,last_used_at,revoked) VALUES(?,?,?,?,?,?,?,?)",
                    ("PHASE19-TOKEN-1", "phase19-source", "password=hunter2-PHASE19",
                     "supersecret-token-hash-PHASE19", "2020-01-01T00:00:00+00:00",
                     "phase19-target", "2020-01-02T00:00:00+00:00", 0))
        con.execute("INSERT INTO source_credentials(source_id,label,username,secret_encrypted,"
                    "created_at,created_by,revoked) VALUES(?,?,?,?,?,?,?)",
                    ("phase19-source", "token=supersecret-PHASE19", "phase19-target",
                     "encrypted-blob-PHASE19", "2020-01-01T00:00:00+00:00", "phase19-target", 0))
    synced = client.post("/api/identity/links/sync", headers=admin_headers,
                         json={"reason": "PHASE19-TEST lokale Systeme"})
    assert synced.status_code == 200, synced.text
    return {"asset_id": "PHASE19-A1", "sync": synced.json()}


def _audit(action: str) -> list[dict]:
    with db.session() as con:
        rows = db.rows(con, "SELECT * FROM audit_log WHERE action=? ORDER BY id DESC", (action,))
    return [json.loads(r["detail"] or "{}") for r in rows]


def _user_snapshot(username: str) -> dict:
    with db.session() as con:
        return db.one(con, "SELECT id,username,role,full_name,email,mfa_enabled,mfa_required,"
                           "must_change_password,status,active,iam_version,updated_at "
                           "FROM users WHERE username=?", (username,))


@pytest.mark.phase19
def test_schema_v19_is_additive_and_idempotent():
    db.init_db()
    db.init_db()
    with db.session() as con:
        assert int(db.one(con, "SELECT value FROM schema_meta WHERE key='version'")["value"]) >= 19
        tables = [r["name"] for r in db.rows(con,
                  "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'p19_%'")]
        assert sorted(tables) == sorted(P19_TABLES)
        for table in P19_TABLES:
            assert db.one(con, f"SELECT COUNT(*) n FROM {table}")["n"] >= 0
        settings = {r["key"]: r["value"] for r in db.rows(con, "SELECT key,value FROM p19_settings")}
        assert settings["identity.allow_account_changes"] == "0"
        assert db.one(con, "SELECT name FROM sqlite_master WHERE type='table' AND name='identity_users'") is None
    assert config.IDENTITY_ALLOW_ACCOUNT_CHANGES is False
    assert config.IDENTITY_MAX_REVIEW_ITEMS > 0


@pytest.mark.phase19
def test_openapi_contains_complete_identity_api_without_user_management(client, admin_headers):
    schema = client.get("/openapi.json", headers=admin_headers)
    assert schema.status_code == 200, schema.text
    paths = schema.json()["paths"]
    for path in IDENTITY_API_PATHS:
        assert path in paths, path
    assert "/api/identity/sessions/{jti}/revoke" not in paths
    assert "/api/identity/users" not in paths
    assert "/api/identity/roles/{role_key}" not in paths
    assert "/api/identity/identities/{user_id}/mfa" not in paths
    for permission in ("identity.view", "identity.review.manage", "identity.export",
                       "identity.settings.manage"):
        assert permission in iam_catalog.PERMISSIONS
    assert "identity.review.manage" in iam_catalog.CRITICAL_PERMISSIONS
    assert "identity.settings.manage" in iam_catalog.CRITICAL_PERMISSIONS


@pytest.mark.phase19
def test_all_identity_endpoints_require_authentication(client):
    saved = list(client.cookies.jar)
    client.cookies.clear()
    try:
        for path in IDENTITY_GET_PATHS:
            assert client.get(path).status_code in (401, 403), path
        assert client.post("/api/identity/refresh", json={"reason": "PHASE19-TEST"}).status_code in (401, 403)
        assert client.post("/api/identity/reviews", json={"title": "x"}).status_code in (401, 403)
        assert client.post("/api/identity/settings", json={"updates": {}}).status_code in (401, 403)
    finally:
        for cookie in saved:
            client.cookies.set(cookie.name, cookie.value, domain=cookie.domain, path=cookie.path)


@pytest.mark.phase19
def test_read_only_can_view_but_cannot_mutate(client, p19_read_only_headers):
    for path in ("/api/identity/overview", "/api/identity/identities",
                 "/api/identity/roles", "/api/identity/permissions",
                 "/api/identity/mfa-posture", "/api/identity/sessions",
                 "/api/identity/secrets", "/api/identity/audit", "/api/identity/settings"):
        assert client.get(path, headers=p19_read_only_headers).status_code == 200, path
    denied = [
        client.post("/api/identity/refresh", headers=p19_read_only_headers,
                    json={"reason": "PHASE19-TEST"}),
        client.post("/api/identity/reviews", headers=p19_read_only_headers,
                    json={"title": "PHASE19-TEST"}),
        client.post("/api/identity/settings", headers=p19_read_only_headers,
                    json={"updates": {}}),
        client.post("/api/identity/links", headers=p19_read_only_headers, json={
            "user_id": 1, "system_type": "asset", "system_ref": "x"}),
        client.post("/api/identity/links/sync", headers=p19_read_only_headers, json={}),
    ]
    assert all(r.status_code == 403 for r in denied), [r.status_code for r in denied]
    assert "identity.view" in iam_catalog.ROLE_PERMISSIONS["read_only"]
    assert "identity.review.manage" not in iam_catalog.ROLE_PERMISSIONS["read_only"]


@pytest.mark.phase19
def test_p3_identities_roles_and_permissions_are_read_only_sources(client, admin_headers, p19_target):
    items = client.get("/api/identity/identities?limit=500", headers=admin_headers).json()["items"]
    target = next(i for i in items if i["username"] == p19_target["username"])
    assert target["role"] == "analyst_l1"
    detail = client.get("/api/identity/identities/" + str(p19_target["id"]),
                        headers=admin_headers).json()
    assert detail["username"] == p19_target["username"]
    for forbidden in ("password_hash", "salt", "mfa_secret", "emergency_code_hash",
                      "csrf_hash", "totp_last_counter"):
        assert forbidden not in detail
    access = client.get("/api/identity/effective-access?user_id=" + str(p19_target["id"]),
                        headers=admin_headers).json()
    assert "identity.view" in access["permissions"]
    assert "identity.review.manage" not in access["permissions"]
    assert "identity.view" in iam_catalog.ROLE_PERMISSIONS["analyst_l1"]
    roles = client.get("/api/identity/roles", headers=admin_headers).json()["items"]
    assert any(r["role_key"] == "read_only" and r["permissions"] > 0 for r in roles)
    permissions = client.get("/api/identity/permissions?limit=1000", headers=admin_headers).json()
    assert any(p["permission"] == "identity.view" and p["critical"] is False for p in permissions["items"])
    assert any(p["permission"] == "identity.review.manage" and p["critical"] is True
               for p in permissions["items"])
    before = _user_snapshot(p19_target["username"])
    assert client.post("/api/identity/refresh", headers=admin_headers,
                       json={"reason": "PHASE19-TEST Korrelation"}).status_code == 200
    assert _user_snapshot(p19_target["username"]) == before


@pytest.mark.phase19
def test_effective_access_includes_direct_deny_from_p3(client, admin_headers, p19_target):
    with db.session(write=True) as con:
        con.execute("INSERT OR REPLACE INTO user_permissions(user_id,permission,effect,granted_at) "
                    "VALUES(?,?,?,?)", (p19_target["id"], "identity.view", "deny", db.now()))
    access = client.get("/api/identity/effective-access?user_id=" + str(p19_target["id"]),
                        headers=admin_headers).json()
    assert "identity.view" not in access["permissions"]
    assert any(p["permission"] == "identity.view" and p["effect"] == "deny"
               for p in access["direct_permissions"])
    with db.session(write=True) as con:
        con.execute("DELETE FROM user_permissions WHERE user_id=? AND permission='identity.view'",
                    (p19_target["id"],))


@pytest.mark.phase19
def test_sessions_logins_and_auth_events_are_redacted(client, admin_headers, p19_target):
    sessions = client.get("/api/identity/sessions?active_only=true&limit=200",
                          headers=admin_headers).text
    assert "MASKED-" in sessions
    assert "PHASE19-SESSION" not in sessions
    logins = client.get("/api/identity/logins?limit=200", headers=admin_headers).text
    assert "hunter2-PHASE19" not in logins
    auth = client.get("/api/identity/auth-events?limit=200", headers=admin_headers)
    assert auth.status_code == 200, auth.text
    assert "supersecret-PHASE19" not in auth.text
    assert '"[REDACTED]"' in auth.text
    item = next(i for i in auth.json()["items"] if i.get("correlation_id") == "PHASE19-CORR")
    assert item["metadata"] == "[REDACTED]"
    assert "token" in item["metadata_keys"] and "password" in item["metadata_keys"]
    posture = client.get("/api/identity/mfa-posture", headers=admin_headers).json()["items"]
    target = next(i for i in posture if i["username"] == p19_target["username"])
    assert target["secret"] in ("vorhanden", "nicht gesetzt")
    assert "MFA-Werte werden nie angezeigt" in target["note"]


@pytest.mark.phase19
def test_system_links_come_from_real_login_and_session_ips(client, admin_headers, p19_local_system):
    links = client.get("/api/identity/links?limit=200", headers=admin_headers).json()["items"]
    assert any(l["system_ref"] == "PHASE19-A1" and l["verified"] == 1 and
               l["source"] == "login_history" for l in links)
    assert _audit("identity_links_synced")[0]["reason"] == "PHASE19-TEST lokale Systeme"
    again = client.post("/api/identity/links/sync", headers=admin_headers,
                        json={"reason": "PHASE19-TEST erneut"})
    assert again.json()["created"] == 0
    manual = client.post("/api/identity/links", headers=admin_headers, json={
        "user_id": 1, "system_type": "system", "system_ref": "PHASE19-MANUAL",
        "access_level": "read", "evidence": "password=hunter2-PHASE19",
        "reason": "PHASE19-TEST manuelle Verknüpfung"})
    assert manual.status_code == 200, manual.text
    assert manual.json()["verified"] is False
    found = next(l for l in client.get("/api/identity/links?limit=200",
                                       headers=admin_headers).json()["items"]
                 if l["system_ref"] == "PHASE19-MANUAL")
    assert "hunter2-PHASE19" not in found["evidence"]
    assert found["evidence"] == "[REDACTED]"


@pytest.mark.phase19
def test_dependencies_include_cmdb_relations_and_prevent_self_reference(client, admin_headers):
    with db.session(write=True) as con:
        con.execute("INSERT OR IGNORE INTO p18_ci(ci_uid,name,ci_type,ip,owner,criticality,status,"
                    "verified,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                    ("PHASE19-CI-A", "phase19-ci-a", "server", "192.0.2.32", "phase19",
                     "high", "active", 1, db.now(), db.now()))
        from_ci = int(con.execute("SELECT id FROM p18_ci WHERE ci_uid='PHASE19-CI-A'").fetchone()[0])
        con.execute("INSERT OR IGNORE INTO p18_ci(ci_uid,name,ci_type,ip,owner,criticality,status,"
                    "verified,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                    ("PHASE19-CI-B", "phase19-ci-b", "server", "192.0.2.33", "phase19",
                     "high", "active", 1, db.now(), db.now()))
        to_ci = int(con.execute("SELECT id FROM p18_ci WHERE ci_uid='PHASE19-CI-B'").fetchone()[0])
        con.execute("INSERT OR IGNORE INTO p18_relations(relation_uid,from_ci,to_ci,relation_type,"
                    "criticality,description,created_at) VALUES(?,?,?,?,?,?,?)",
                    ("PHASE19-REL-1", from_ci, to_ci, "depends_on", "high",
                     "PHASE19-TEST CMDB", db.now()))
    created = client.post("/api/identity/dependencies", headers=admin_headers, json={
        "from_type": "user", "from_ref": "phase19-target", "to_type": "ci",
        "to_ref": "PHASE19-CI-A", "relation_type": "accesses", "criticality": "high",
        "description": "PHASE19-TEST Abhängigkeit",
        "reason": "PHASE19-TEST Abhängigkeit angelegt"})
    assert created.status_code == 200, created.text
    uid = created.json()["dependency_uid"]
    assert uid.startswith("PHASE19-DEP-")
    assert client.post("/api/identity/dependencies", headers=admin_headers, json={
        "from_type": "user", "from_ref": "phase19-target", "to_type": "ci",
        "to_ref": "PHASE19-CI-A", "relation_type": "accesses",
        "reason": "PHASE19-TEST Duplikat"}).status_code == 400
    assert client.post("/api/identity/dependencies", headers=admin_headers, json={
        "from_type": "ci", "from_ref": "PHASE19-CI-A", "to_type": "ci",
        "to_ref": "PHASE19-CI-A", "relation_type": "accesses",
        "reason": "PHASE19-TEST Selbstbezug"}).status_code == 400
    items = client.get("/api/identity/dependencies?limit=200", headers=admin_headers).json()["items"]
    assert any(i["dependency_uid"] == uid and i["source"] == "identity" for i in items)
    assert any(i["source"] == "cmdb" and i["from_ref"] == "PHASE19-CI-A" for i in items)
    deleted = client.request("DELETE", "/api/identity/dependencies/" + uid,
                             headers=admin_headers, json={"reason": "PHASE19-TEST Entfernung"})
    assert deleted.status_code == 200, deleted.text
    assert _audit("identity_dependency_deleted")[0]["reason"] == "PHASE19-TEST Entfernung"


@pytest.mark.phase19
def test_risk_refresh_creates_findings_snapshots_and_audit(client, admin_headers, p19_target):
    with db.session(write=True) as con:
        con.execute("UPDATE users SET mfa_required=1,mfa_enabled=0,failed_logins=4,"
                    "last_login='2020-01-01T00:00:00+00:00' WHERE id=?", (p19_target["id"],))
    response = client.post("/api/identity/refresh", headers=admin_headers,
                           json={"reason": "PHASE19-TEST Risikobewertung"})
    assert response.status_code == 200, response.text
    assert response.json()["snapshots"] >= 1
    detail = client.get("/api/identity/identities/" + str(p19_target["id"]),
                        headers=admin_headers).json()
    assert "mfa_required_but_disabled" in detail["factors"]
    assert "repeated_authentication_failures" in detail["factors"]
    assert detail["risk_level"] in ("high", "critical")
    findings = client.get("/api/identity/findings?limit=200", headers=admin_headers).json()["items"]
    categories = {f["category"] for f in findings}
    assert {"mfa_gap", "auth_failures"}.issubset(categories)
    assert all("password=" not in f["evidence"] for f in findings)
    second = client.post("/api/identity/refresh", headers=admin_headers,
                         json={"reason": "PHASE19-TEST erneut"})
    assert second.json()["findings_created"] == 0
    snapshots = client.get("/api/identity/risk-snapshots?limit=200",
                           headers=admin_headers).json()["items"]
    assert any(s["username"] == p19_target["username"] and s["risk_score"] >= 70 for s in snapshots)
    identity_snapshots = client.get("/api/identity/snapshots?limit=200",
                                    headers=admin_headers).json()["items"]
    assert any(s["username"] == p19_target["username"] for s in identity_snapshots)
    assert any(a["reason"] == "PHASE19-TEST Risikobewertung"
               for a in _audit("identity_refreshed"))


@pytest.mark.phase19
def test_finding_decision_requires_reason_and_is_audited(client, admin_headers):
    finding = next(f for f in client.get("/api/identity/findings?limit=200",
                                         headers=admin_headers).json()["items"]
                   if f["category"] == "mfa_gap")
    denied = client.patch("/api/identity/findings/" + finding["finding_uid"],
                          headers=admin_headers, json={"status": "closed", "reason": ""})
    assert denied.status_code == 400
    response = client.patch("/api/identity/findings/" + finding["finding_uid"],
                            headers=admin_headers,
                            json={"status": "acknowledged", "reason": "PHASE19-TEST Finding"})
    assert response.status_code == 200, response.text
    assert _audit("identity_finding_updated")[0]["new"]["status"] == "acknowledged"


@pytest.mark.phase19
def test_access_reviews_produce_recommendations_without_p3_changes(client, admin_headers):
    before = _user_snapshot("phase19-target")
    created = client.post("/api/identity/reviews", headers=admin_headers, json={
        "title": "PHASE19 Review", "scope": "mfa_gap", "owner": "phase19-owner",
        "due_date": "2026-12-31", "reason": "PHASE19-TEST Review"})
    assert created.status_code == 200, created.text
    review_uid = created.json()["review_uid"]
    assert review_uid.startswith("PHASE19-REV-")
    assert created.json()["items"] >= 1
    too_early = client.post("/api/identity/reviews/" + review_uid + "/close",
                            headers=admin_headers, json={"reason": "PHASE19-TEST zu früh"})
    assert too_early.status_code == 400
    items = client.get("/api/identity/reviews/items?review_uid=" + review_uid,
                       headers=admin_headers).json()["items"]
    assert items and all(i["decision"] == "pending" for i in items)
    for item in items:
        decided = client.patch("/api/identity/reviews/items/" + item["review_item_uid"],
                               headers=admin_headers,
                               json={"decision": "propose_revoke",
                                     "reason": "PHASE19-TEST Empfehlung"})
        assert decided.status_code == 200, decided.text
    duplicate = client.patch("/api/identity/reviews/items/" + items[0]["review_item_uid"],
                             headers=admin_headers,
                             json={"decision": "keep", "reason": "PHASE19-TEST doppelt"})
    assert duplicate.status_code == 400
    closed = client.post("/api/identity/reviews/" + review_uid + "/close",
                         headers=admin_headers, json={"reason": "PHASE19-TEST Abschluss"})
    assert closed.status_code == 200, closed.text
    recommendation = next(r for r in client.get("/api/identity/recommendations?limit=200",
                                                 headers=admin_headers).json()["items"]
                          if r["user_id"] == before["id"])
    accepted = client.patch("/api/identity/recommendations/" + recommendation["recommendation_uid"],
                            headers=admin_headers,
                            json={"decision": "accepted", "reason": "PHASE19-TEST Angenommen"})
    assert accepted.status_code == 200, accepted.text
    assert "keine Konto-, MFA- oder Berechtigungsänderungen" in accepted.json()["note"]
    assert _user_snapshot("phase19-target") == before
    with db.session() as con:
        assert db.one(con, "SELECT COUNT(*) n FROM p19_recommendations WHERE status='accepted'")["n"] >= 1
    assert _audit("identity_review_closed")[0]["reason"] == "PHASE19-TEST Abschluss"


@pytest.mark.phase19
def test_secrets_are_metadata_only(client, admin_headers):
    response = client.get("/api/identity/secrets?limit=200", headers=admin_headers)
    assert response.status_code == 200, response.text
    assert "supersecret-token-hash-PHASE19" not in response.text
    assert "encrypted-blob-PHASE19" not in response.text
    assert "hunter2-PHASE19" not in response.text
    items = response.json()["items"]
    assert any(i["kind"] == "ingest_token" and i["rotation_state"] == "veraltet" for i in items)
    assert any(i["kind"] == "source_credential" for i in items)
    assert all(i["value"] == "[NIEMALS IM KLARTEXT]" and i["hash"] == "[REDACTED]" for i in items)
    rotation = client.get("/api/identity/rotation?limit=200", headers=admin_headers).json()
    assert rotation["stale"] >= 1
    assert "rotiert keine Geheimnisse" in rotation["note"]


@pytest.mark.phase19
def test_dormant_accounts_report_unknown_timestamps(client, admin_headers):
    data = client.get("/api/identity/dormant?limit=200", headers=admin_headers).json()
    assert data["threshold_days"] >= 1
    assert any(d["username"] == "phase19-target" and d["days"] >= data["threshold_days"]
               for d in data["items"])


@pytest.mark.phase19
def test_reports_are_real_downloads_and_audited(client, admin_headers, p19_target):
    user_id = p19_target["id"]
    report = client.post("/api/identity/identities/" + str(user_id) + "/report",
                         headers=admin_headers, json={"format": "json",
                                                      "reason": "PHASE19-TEST JSON-Bericht"})
    assert report.status_code == 200, report.text
    assert report.headers["content-type"].startswith("application/json")
    assert p19_target["username"] in report.text
    content = json.loads(report.text)
    assert content["identity"]["username"] == p19_target["username"]
    assert "password_hash" not in json.dumps(content)
    csv = client.post("/api/identity/identities/" + str(user_id) + "/report",
                      headers=admin_headers, json={"format": "csv",
                                                   "reason": "PHASE19-TEST CSV-Bericht"})
    assert csv.status_code == 200
    assert csv.headers["content-type"].startswith("text/csv")
    assert p19_target["username"] in csv.text
    assert client.post("/api/identity/identities/" + str(user_id) + "/report",
                       headers=admin_headers, json={"format": "exe",
                                                    "reason": "PHASE19-TEST"}).status_code == 400
    own = client.get("/api/identity/audit?limit=200", headers=admin_headers).json()["items"]
    assert sum(1 for a in own if a["action"] == "identity_report_created") >= 2


@pytest.mark.phase19
def test_settings_allow_only_safe_limits_and_account_changes_stay_off(client, admin_headers):
    response = client.post("/api/identity/settings", headers=admin_headers, json={
        "updates": {"identity.dormant_days": "120"}, "reason": "PHASE19-TEST Grenzwert"})
    assert response.status_code == 200, response.text
    assert any(i["key"] == "identity.dormant_days" and i["value"] == "120"
               for i in response.json()["items"])
    assert response.json()["account_changes_allowed"] is False
    assert _audit("identity_settings_updated")[0]["new"]["items"][0]["old"] != "unbekannt"
    denied = client.post("/api/identity/settings", headers=admin_headers, json={
        "updates": {"identity.allow_account_changes": "1"}, "reason": "PHASE19-TEST"})
    assert denied.status_code == 400
    with db.session() as con:
        assert db.one(con, "SELECT value FROM p19_settings WHERE key='identity.allow_account_changes'")["value"] == "0"
    assert config.IDENTITY_ALLOW_ACCOUNT_CHANGES is False


@pytest.mark.phase19
def test_strict_models_and_explicit_not_found(client, admin_headers):
    bad = client.post("/api/identity/reviews", headers=admin_headers,
                      json={"title": "PHASE19", "unknown": True})
    assert bad.status_code == 422
    assert client.get("/api/identity/identities/999999", headers=admin_headers).status_code == 404
    assert client.patch("/api/identity/findings/PHASE19-FND-UNKNOWN", headers=admin_headers,
                        json={"status": "closed", "reason": "PHASE19-TEST"}).status_code == 404
    assert client.patch("/api/identity/reviews/items/PHASE19-RVI-UNKNOWN", headers=admin_headers,
                        json={"decision": "keep", "reason": "PHASE19-TEST"}).status_code == 404
    assert client.patch("/api/identity/recommendations/PHASE19-REC-UNKNOWN", headers=admin_headers,
                        json={"decision": "accepted", "reason": "PHASE19-TEST"}).status_code == 404
    assert client.request("DELETE", "/api/identity/dependencies/PHASE19-DEP-UNKNOWN",
                          headers=admin_headers, json={"reason": "PHASE19-TEST"}).status_code == 404


@pytest.mark.phase19
def test_central_audit_contains_identity_actions(client, admin_headers):
    central = client.get("/api/audit?limit=1000", headers=admin_headers)
    assert central.status_code == 200
    actions = {a["action"] for a in central.json().get("items", [])}
    for action in ("identity_refreshed", "identity_links_synced", "identity_link_created",
                   "identity_dependency_created", "identity_dependency_deleted",
                   "identity_finding_updated", "identity_review_created",
                   "identity_review_closed", "identity_recommendation_decided",
                   "identity_report_created", "identity_settings_updated"):
        assert action in actions, action
    for row in central.json()["items"]:
        if row["action"].startswith("identity_"):
            detail = json.loads(row["detail"] or "{}")
            assert "reason" in detail and "old" in detail and "new" in detail


@pytest.mark.phase19
def test_frontend_contains_twenty_real_identity_views():
    html = (ROOT / "static/index.html").read_text()
    js = (ROOT / "static/js/app.js").read_text()
    for view in IDENTITY_VIEWS:
        assert f'data-view="{view}"' in html, view
        assert f"'{view}':" in js, view
        assert f"VIEWS['{view}']" in js, view
        assert f"'{view}': 'identity.view'" in js, view
    assert "SOC IDENTITY INTELLIGENCE" in html
    assert "data-idn" in js
    assert "handleIdnClick" in js
    assert "IDENTITY_ALLOW_ACCOUNT_CHANGES = False" in (ROOT / "soc/config.py").read_text()
