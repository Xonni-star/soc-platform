"""Phase 21 – Web Security & Application Protection.

Alle Prüfungen laufen im isolierten SOC_DATA_DIR. OpenAPI-Dokumente werden als
nicht vertrauenswürdige Eingaben behandelt; es gibt keinen Netzwerkzugriff und
keine produktive Response-Ausführung.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from soc import config, db, iam_catalog, web_intel

ROOT = Path(__file__).resolve().parents[1]

WEB_GET_PATHS = (
    "/api/web/overview", "/api/web/specs", "/api/web/endpoints",
    "/api/web/parameters", "/api/web/secrets", "/api/web/auth",
    "/api/web/headers", "/api/web/cookies", "/api/web/cors",
    "/api/web/vulnerabilities", "/api/web/threat-intel", "/api/web/assets",
    "/api/web/events", "/api/web/detection", "/api/web/findings",
    "/api/web/response-actions", "/api/web/audit", "/api/web/settings",
)

WEB_API_PATHS = WEB_GET_PATHS + (
    "/api/web/specs/{spec_uid}", "/api/web/endpoints/{endpoint_uid}",
    "/api/web/endpoints/{endpoint_uid}/report",
    "/api/web/findings/{finding_uid}", "/api/web/response-actions/{action_uid}/approve",
)

WEB_VIEWS = (
    "web-dashboard", "web-specs", "web-endpoints", "web-parameters", "web-secrets",
    "web-auth", "web-headers", "web-cookies", "web-cors", "web-vulnerabilities",
    "web-threat-intel", "web-assets", "web-events", "web-findings", "web-response",
    "web-audit",
)

WEB_TABLES = (
    "p21_specs", "p21_endpoints", "p21_parameters", "p21_secrets", "p21_auth_schemes",
    "p21_headers", "p21_cookies", "p21_cors", "p21_findings", "p21_vuln_links",
    "p21_ioc_links", "p21_asset_links", "p21_events", "p21_response_actions",
    "p21_approvals", "p21_settings", "p21_audit_events",
)


@pytest.fixture(scope="module")
def p21_read_only_headers(client, admin_headers):
    username, password = "phase21-readonly", "Phase21ReadOnly!"
    created = client.post("/api/admin/users", headers=admin_headers, json={
        "username": username, "password": password, "role": "read_only",
        "roles": [], "full_name": "PHASE21 Leser"})
    assert created.status_code in (200, 201, 409), created.text
    login = client.post("/api/auth/login", json={"username": username, "password": password})
    assert login.status_code == 200, login.text
    return {"Authorization": "Bearer " + login.json()["token"]}


@pytest.fixture(scope="module")
def p21_approvers(client, admin_headers):
    result = []
    for index in (1, 2):
        username = f"phase21-approver-{index}"
        password = "Phase21Approver!"
        created = client.post("/api/admin/users", headers=admin_headers, json={
            "username": username, "password": password, "role": "soc_admin",
            "roles": [], "full_name": f"PHASE21 Freigaber {index}"})
        assert created.status_code in (200, 201, 409), created.text
        login = client.post("/api/auth/login", json={"username": username, "password": password})
        assert login.status_code == 200, login.text
        result.append({"Authorization": "Bearer " + login.json()["token"]})
    return result


def _spec(marker: str, host: str, *, auth: bool = False, external_ref: bool = False,
          cors: bool = False) -> dict:
    operation = {
        "operationId": f"setConfig{marker}",
        "summary": f"Konfiguration {marker} setzen",
        "parameters": [
            {"name": "api_token", "in": "query", "required": True,
             "schema": {"type": "string"}, "example": "supersecrettoken123"},
            {"name": "session", "in": "cookie", "schema": {"type": "string"},
             "description": "Session-Cookie"},
        ],
        "responses": {"200": {"headers": {
            "X-Session-Token": {"schema": {"example": "eyJhbGciOiJIUzI1NiJ9.abcdefghijkl"}}}}},
    }
    if cors:
        operation["x-cors"] = {"origin": "*", "credentials": True, "methods": "GET,POST"}
    if external_ref:
        operation["schema"] = {"$ref": "https://evil.example/steal.yaml"}
    document = {
        "openapi": "3.0.0",
        "info": {"title": f"PHASE21 {marker}", "version": "1.0"},
        "servers": [{"url": f"https://{host}"}],
        "paths": {f"/admin/{marker}/config": {"post": operation}},
        "components": {"securitySchemes": {"BearerAuth": {"type": "http", "scheme": "bearer"}}},
    }
    if auth:
        document["security"] = [{"BearerAuth": []}]
    return document


def _import(client, headers, marker, host, **kwargs):
    response = client.post("/api/web/specs", headers=headers, json={
        "source": "PHASE21-TEST", "source_ref": marker + ".json",
        "document": _spec(marker, host, **kwargs),
        "reason": f"PHASE21-TEST {marker}"})
    assert response.status_code == 200, response.text
    return response.json()


def _audit(action: str) -> list[dict]:
    with db.session() as con:
        rows = db.rows(con, "SELECT * FROM audit_log WHERE action=? ORDER BY id DESC", (action,))
    return [json.loads(r["detail"] or "{}") for r in rows]


@pytest.mark.phase21
def test_schema_v21_is_additive_and_idempotent():
    db.init_db()
    db.init_db()
    with db.session() as con:
        assert int(db.one(con, "SELECT value FROM schema_meta WHERE key='version'")["value"]) >= 21
        tables = [r["name"] for r in db.rows(con,
                  "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'p21_%'")]
        assert sorted(tables) == sorted(WEB_TABLES)
        settings = {r["key"]: r["value"] for r in db.rows(con, "SELECT key,value FROM p21_settings")}
        assert settings["web.url.fetch_enabled"] == "0"
        assert settings["web.active.scan_enabled"] == "0"
        assert settings["web.response.production_enabled"] == "0"
        assert settings["web.approvals.required"] == "2"
        rule = db.one(con, "SELECT * FROM detection_rules WHERE id='p21-web-high'")
        assert rule and rule["enabled"] == 1 and "PHASE21" in rule["conditions"]
    assert config.WEB_URL_FETCH_ENABLED is False
    assert config.WEB_ACTIVE_SCANNING_ENABLED is False
    assert config.WEB_PRODUCTIVE_RESPONSE_ENABLED is False


@pytest.mark.phase21
def test_frontend_has_exactly_16_web_views_and_navigation():
    js = (ROOT / "static/js/app.js").read_text(encoding="utf-8")
    html = (ROOT / "static/index.html").read_text(encoding="utf-8")
    css = (ROOT / "static/css/soc.css").read_text(encoding="utf-8")
    for view in WEB_VIEWS:
        assert "VIEWS['" + view + "']" in js, view
        assert "'" + view + "':" in js, view
        assert 'data-view="' + view + '"' in html, view
    assert js.count("VIEWS['web-") == len(WEB_VIEWS)
    assert "SOC WEB SECURITY" in html
    assert "data-web=" in js and "[data-web]" in js
    assert ".pill.pending_approval" in css and "[data-web-setting]" in css
    import esprima
    esprima.parseScript(js)


@pytest.mark.phase21
def test_openapi_contains_complete_web_api_and_no_external_actions(client, admin_headers):
    schema = client.get("/openapi.json", headers=admin_headers)
    assert schema.status_code == 200, schema.text
    paths = schema.json()["paths"]
    for path in WEB_API_PATHS:
        assert path in paths, path
    for forbidden in ("/api/web/fetch", "/api/web/scan", "/api/web/proxy",
                      "/api/web/execute", "/api/web/waf/apply"):
        assert forbidden not in paths
    for permission in ("web.view", "web.spec.import", "web.analyze", "web.response.manage",
                       "web.response.approve", "web.export", "web.settings.manage"):
        assert permission in iam_catalog.PERMISSIONS
    assert "web.view" in iam_catalog.ROLE_PERMISSIONS["read_only"]
    assert "web.spec.import" not in iam_catalog.ROLE_PERMISSIONS["read_only"]
    assert "web.response.approve" in iam_catalog.ROLE_PERMISSIONS["soc_admin"]
    for permission in ("web.spec.import", "web.response.manage", "web.response.approve",
                       "web.settings.manage"):
        assert permission in iam_catalog.CRITICAL_PERMISSIONS


@pytest.mark.phase21
def test_all_web_endpoints_require_authentication(client):
    saved = list(client.cookies.jar)
    client.cookies.clear()
    try:
        for path in WEB_GET_PATHS:
            assert client.get(path).status_code in (401, 403), path
        assert client.post("/api/web/specs", json={"reason": "PHASE21-TEST"}).status_code in (401, 403)
        assert client.post("/api/web/refresh", json={"reason": "PHASE21-TEST"}).status_code in (401, 403)
        assert client.post("/api/web/settings", json={"updates": {}, "reason": "x"}).status_code in (401, 403)
    finally:
        for cookie in saved:
            client.cookies.set(cookie.name, cookie.value, domain=cookie.domain, path=cookie.path)


@pytest.mark.phase21
def test_read_only_can_view_but_cannot_mutate(client, p21_read_only_headers):
    assert all(client.get(path, headers=p21_read_only_headers).status_code == 200
               for path in WEB_GET_PATHS)
    denied = [
        client.post("/api/web/specs", headers=p21_read_only_headers,
                    json={"document": {}, "reason": "PHASE21-TEST"}),
        client.post("/api/web/refresh", headers=p21_read_only_headers,
                    json={"reason": "PHASE21-TEST"}),
        client.patch("/api/web/findings/PHASE21-FND-NOPE", headers=p21_read_only_headers,
                     json={"status": "closed", "reason": "PHASE21-TEST"}),
        client.post("/api/web/response-actions", headers=p21_read_only_headers, json={
            "endpoint_uid": "x", "kind": "waf_rule_request", "dry_run": True,
            "reason": "PHASE21-TEST"}),
        client.post("/api/web/response-actions/x/approve", headers=p21_read_only_headers,
                    json={"reason": "PHASE21-TEST"}),
        client.post("/api/web/settings", headers=p21_read_only_headers,
                    json={"updates": {}, "reason": "PHASE21-TEST"}),
    ]
    assert all(r.status_code == 403 for r in denied), [r.status_code for r in denied]


@pytest.mark.phase21
def test_redaction_external_refs_and_no_network_fetch(client, admin_headers):
    created = _import(client, admin_headers, "SAFE01", "safe01.example",
                      external_ref=True, cors=True, auth=True)
    detail = client.get("/api/web/endpoints/" + created["endpoints"][0]["endpoint_uid"],
                        headers=admin_headers).json()
    dumped = json.dumps(detail, ensure_ascii=False)
    assert "supersecrettoken123" not in dumped
    assert "eyJhbGciOiJIUzI1NiJ9.abcdefghijkl" not in dumped
    assert "[REDACTED]" in dumped
    assert any(s["redacted_value"] == "[REDACTED]" for s in
               client.get("/api/web/secrets", headers=admin_headers).json()["items"])
    assert any("external_ref" == f["category"] for f in detail["findings"])
    assert any("cors_wildcard_credentials" == f["category"] for f in detail["findings"])
    cors = client.get("/api/web/cors", headers=admin_headers).json()["items"]
    assert any(c["origin"] == "*" and c["credentials"] == 1 for c in cors)
    with db.session() as con:
        raw = " ".join(str(r[0]) for r in con.execute(
            "SELECT detail FROM p21_audit_events").fetchall())
    assert "supersecrettoken123" not in raw


@pytest.mark.phase21
def test_import_uses_existing_detection_engine_and_audit(client, admin_headers):
    created = _import(client, admin_headers, "DET01", "det01.example")
    endpoint_uid = created["endpoints"][0]["endpoint_uid"]
    with db.session() as con:
        assert db.one(con, "SELECT COUNT(*) n FROM rule_executions WHERE rule_id='p21-web-high'")["n"] >= 1
        assert db.one(con, "SELECT COUNT(*) n FROM alerts WHERE rule_id='p21-web-high'")["n"] >= 1
        assert db.one(con, "SELECT COUNT(*) n FROM p21_events WHERE endpoint_uid=?", (endpoint_uid,))["n"] >= 1
    events = client.get("/api/web/events", headers=admin_headers).json()["items"]
    assert any(e["endpoint_uid"] == endpoint_uid and e["severity"] in ("high", "critical")
               for e in events)
    assert _audit("web_spec_imported")
    assert _audit("web_event_created")
    detection = client.get("/api/web/detection", headers=admin_headers).json()
    assert any(r["id"] == "p21-web-high" for r in detection["rules"])
    assert detection["alerts"]


@pytest.mark.phase21
def test_correlation_with_p7_p8_p18_p19(client, admin_headers):
    host = "correlate.example"
    with db.session(write=True) as con:
        con.execute("INSERT OR IGNORE INTO iocs(type,value,severity,source,confidence,active,"
                    "first_seen,last_seen) VALUES('domain',?,'high','PHASE21-TEST',90,1,?,?)",
                    (host, db.now(), db.now()))
        con.execute("INSERT OR IGNORE INTO vulnerabilities(cve,title,cvss,asset_id,severity,"
                    "discovered_at) VALUES('CVE-2099-21001','PHASE21 Test Finding',9.8,?,'critical',?)",
                    (host, db.now()))
        user = db.one(con, "SELECT id FROM users WHERE username='admin'")
        con.execute("INSERT OR IGNORE INTO p18_ci(ci_uid,name,ci_type,ip,verified,created_at,updated_at) "
                    "VALUES('PHASE21-CI-01',?,'web_service',?,1,?,?)", (host, host, db.now(), db.now()))
        con.execute("INSERT OR IGNORE INTO p19_links(link_uid,user_id,system_type,system_ref,"
                    "system_name,access_level,source,verified,created_by,created_at) "
                    "VALUES('PHASE21-LINK-01',?,'web_app',?,'PHASE21 App','admin','PHASE21-TEST',1,"
                    "'system',?)", (user["id"], host, db.now()))
    created = _import(client, admin_headers, "CORR01", host, auth=True)
    endpoint_uid = created["endpoints"][0]["endpoint_uid"]
    detail = client.get("/api/web/endpoints/" + endpoint_uid, headers=admin_headers).json()
    assert any(i["value"] == host for i in detail["iocs"])
    assert any(v["cve"] == "CVE-2099-21001" for v in detail["vulnerabilities"])
    assert any(a["ci_uid"] == "PHASE21-CI-01" and a["verified"] == 1 for a in detail["assets"])
    assert any(i["system_ref"] == host and i["username"] == "admin" for i in detail["identities"] or [])
    vuln_view = client.get("/api/web/vulnerabilities", headers=admin_headers).json()["items"]
    assert any(v["cve"] == "CVE-2099-21001" for v in vuln_view)


@pytest.mark.phase21
def test_finding_lifecycle_requires_reason(client, admin_headers):
    created = _import(client, admin_headers, "FND01", "fnd01.example")
    endpoint_uid = created["endpoints"][0]["endpoint_uid"]
    findings = client.get("/api/web/findings", headers=admin_headers).json()["items"]
    finding = next(f for f in findings if f["endpoint_uid"] == endpoint_uid)
    missing = client.patch("/api/web/findings/" + finding["finding_uid"],
                           headers=admin_headers, json={"status": "closed", "reason": ""})
    assert missing.status_code == 422
    updated = client.patch("/api/web/findings/" + finding["finding_uid"], headers=admin_headers,
                           json={"status": "in_progress", "reason": "PHASE21-TEST Entscheidung"})
    assert updated.status_code == 200, updated.text
    assert _audit("web_finding_updated")[0]["new"]["status"] == "in_progress"


@pytest.mark.phase21
def test_response_dry_run_and_four_eyes_approval(client, admin_headers, p21_approvers):
    created = _import(client, admin_headers, "RSP01", "rsp01.example")
    endpoint_uid = created["endpoints"][0]["endpoint_uid"]
    blocked = client.post("/api/web/response-actions", headers=admin_headers, json={
        "endpoint_uid": endpoint_uid, "kind": "waf_rule_request", "dry_run": False,
        "reason": "PHASE21-TEST"})
    assert blocked.status_code == 400
    response = client.post("/api/web/response-actions", headers=admin_headers, json={
        "endpoint_uid": endpoint_uid, "kind": "waf_rule_request", "target": "block.example",
        "dry_run": True, "reason": "PHASE21-TEST Response"})
    assert response.status_code == 200, response.text
    action = response.json()
    assert action["status"] == "pending_approval"
    assert "keine Änderung" in action["detail"]
    url = "/api/web/response-actions/" + action["action_uid"] + "/approve"
    self_approve = client.post(url, headers=admin_headers, json={"reason": "PHASE21-TEST Selbst"})
    assert self_approve.status_code == 400
    first = client.post(url, headers=p21_approvers[0], json={"reason": "PHASE21-TEST Freigabe 1"})
    assert first.status_code == 200, first.text
    assert first.json()["status"] == "pending_approval"
    duplicate = client.post(url, headers=p21_approvers[0], json={"reason": "PHASE21-TEST Duplikat"})
    assert duplicate.status_code == 400
    second = client.post(url, headers=p21_approvers[1], json={"reason": "PHASE21-TEST Freigabe 2"})
    assert second.status_code == 200, second.text
    assert second.json()["status"] == "approved_manual"
    with db.session() as con:
        approvals = db.rows(con, "SELECT approver_id FROM p21_approvals WHERE action_uid=?",
                            (action["action_uid"],))
        actions = [r["action"] for r in db.rows(con, "SELECT action FROM audit_log")]
    assert len(approvals) == 2 and len({a["approver_id"] for a in approvals}) == 2
    assert "web_response_approved" in actions


@pytest.mark.phase21
def test_report_export_and_dedup(client, admin_headers):
    created = _import(client, admin_headers, "RPT01", "rpt01.example")
    endpoint_uid = created["endpoints"][0]["endpoint_uid"]
    json_report = client.post("/api/web/endpoints/" + endpoint_uid + "/report",
                              headers=admin_headers, json={"format": "json", "reason": "PHASE21-TEST Report"})
    assert json_report.status_code == 200, json_report.text
    assert "[REDACTED]" in json_report.text
    assert "supersecrettoken123" not in json_report.text
    assert "application/json" in json_report.headers["content-type"]
    csv_report = client.post("/api/web/endpoints/" + endpoint_uid + "/report",
                             headers=admin_headers, json={"format": "csv", "reason": "PHASE21-TEST Report"})
    assert csv_report.status_code == 200
    assert "text/csv" in csv_report.headers["content-type"]
    assert _audit("web_report_created")
    duplicate = client.post("/api/web/specs", headers=admin_headers, json={
        "source": "PHASE21-TEST", "source_ref": "rpt01.json",
        "document": _spec("RPT01", "rpt01.example"), "reason": "PHASE21-TEST Duplikat"})
    assert duplicate.status_code == 400


@pytest.mark.phase21
def test_settings_are_bounded_and_external_access_locked(client, admin_headers):
    updated = client.post("/api/web/settings", headers=admin_headers, json={
        "updates": {"web.risk.high": 72}, "reason": "PHASE21-TEST Grenzwert"})
    assert updated.status_code == 200, updated.text
    assert any(s["key"] == "web.risk.high" and s["value"] == "72" for s in updated.json()["items"])
    assert _audit("web_settings_updated")[0]["new"]["items"][0]["old"]
    for key in ("web.url.fetch_enabled", "web.active.scan_enabled",
                "web.response.production_enabled", "web.approvals.required"):
        blocked = client.post("/api/web/settings", headers=admin_headers, json={
            "updates": {key: 1}, "reason": "PHASE21-TEST Sperre"})
        assert blocked.status_code == 400, key
    settings = client.get("/api/web/settings", headers=admin_headers).json()
    assert settings["url_fetch_enabled"] is False
    assert settings["active_scan_enabled"] is False
    assert settings["productive_response_enabled"] is False
    assert settings["required_approvals"] == 2


@pytest.mark.phase21
def test_source_has_no_fetch_scan_or_execution_path():
    source = (ROOT / "soc/web_intel.py").read_text(encoding="utf-8")
    router = (ROOT / "soc/routers/web.py").read_text(encoding="utf-8")
    for dangerous in ("urlopen(", "requests.get(", "httpx.get(", "socket.create_connection(",
                      "subprocess.", "eval(", "exec(", "nmap", "sqlmap"):
        assert dangerous not in source + router, dangerous
    assert "WEB_URL_FETCH_ENABLED = False" in (ROOT / "soc/config.py").read_text(encoding="utf-8")
    with db.session() as con:
        s = web_intel.settings(con)
    assert s["url_fetch_enabled"] is False and s["active_scan_enabled"] is False
    assert s["productive_response_enabled"] is False
