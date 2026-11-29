"""Phase 22 – Cloud Security & Cloud Infrastructure Protection.

Alle Prüfungen laufen im isolierten SOC_DATA_DIR. Cloud-Inventare sind
nicht vertrauenswürdige lokale Eingaben; es gibt keine Cloud-API-Aufrufe,
kein aktives Scannen und keine produktive Response-Ausführung.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from soc import config, db, iam_catalog

ROOT = Path(__file__).resolve().parents[1]

CLOUD_GET_PATHS = (
    "/api/cloud/overview", "/api/cloud/connectors", "/api/cloud/inventories",
    "/api/cloud/resources", "/api/cloud/services", "/api/cloud/identities",
    "/api/cloud/permissions", "/api/cloud/networks", "/api/cloud/storages",
    "/api/cloud/encryption", "/api/cloud/secrets", "/api/cloud/configs",
    "/api/cloud/compliance", "/api/cloud/vulnerabilities", "/api/cloud/threat-intel",
    "/api/cloud/assets", "/api/cloud/risk", "/api/cloud/events", "/api/cloud/detection",
    "/api/cloud/findings", "/api/cloud/response-actions", "/api/cloud/audit",
    "/api/cloud/settings",
)

CLOUD_API_PATHS = CLOUD_GET_PATHS + (
    "/api/cloud/resources/{resource_uid}", "/api/cloud/resources/{resource_uid}/report",
    "/api/cloud/findings/{finding_uid}", "/api/cloud/response-actions/{action_uid}/approve",
)

CLOUD_VIEWS = (
    "cloud-dashboard", "cloud-connectors", "cloud-inventories", "cloud-resources",
    "cloud-services", "cloud-identities", "cloud-permissions", "cloud-networks",
    "cloud-storages", "cloud-encryption", "cloud-secrets", "cloud-configs",
    "cloud-compliance", "cloud-vulnerabilities", "cloud-threat-intel", "cloud-assets",
    "cloud-risk", "cloud-events", "cloud-findings", "cloud-response", "cloud-audit",
)

CLOUD_TABLES = (
    "p22_connectors", "p22_inventories", "p22_resources", "p22_services",
    "p22_cloud_identities", "p22_permissions", "p22_networks", "p22_storages",
    "p22_encryption", "p22_secrets", "p22_configs", "p22_compliance_links",
    "p22_vuln_links", "p22_ioc_links", "p22_asset_links", "p22_risk_links",
    "p22_events", "p22_findings", "p22_response_actions", "p22_approvals",
    "p22_settings", "p22_audit_events",
)


@pytest.fixture(scope="module")
def cloud_read_only_headers(client, admin_headers):
    username, password = "phase22-readonly", "Phase22ReadOnly!"
    created = client.post("/api/admin/users", headers=admin_headers, json={
        "username": username, "password": password, "role": "read_only",
        "roles": [], "full_name": "PHASE22 Leser"})
    assert created.status_code in (200, 201, 409), created.text
    login = client.post("/api/auth/login", json={"username": username, "password": password})
    assert login.status_code == 200, login.text
    return {"Authorization": "Bearer " + login.json()["token"]}


@pytest.fixture(scope="module")
def cloud_approvers(client, admin_headers):
    result = []
    for index in (1, 2):
        username = f"phase22-approver-{index}"
        password = "Phase22Approver!"
        created = client.post("/api/admin/users", headers=admin_headers, json={
            "username": username, "password": password, "role": "soc_admin",
            "roles": [], "full_name": f"PHASE22 Freigaber {index}"})
        assert created.status_code in (200, 201, 409), created.text
        login = client.post("/api/auth/login", json={"username": username, "password": password})
        assert login.status_code == 200, login.text
        result.append({"Authorization": "Bearer " + login.json()["token"]})
    return result


def _inventory(marker: str, *, host: str = "cloud-correlate.example", public: bool = True) -> dict:
    return {
        "name": f"PHASE22 {marker}",
        "provider": "aws",
        "account_ref": "123456789012",
        "resources": [{
            "id": f"i-{marker.lower()}-0001", "name": f"{marker.lower()}-host",
            "type": "vm", "region": "eu-central-1", "public": public,
            "encryption": "none", "tags": ["CIS-PHASE22-11"],
            "attributes": {"ip": host, "owner": "cloud-team",
                           "password": "plaintext-secret-998877"},
            "services": [{"name": "ssh", "exposure": "public"}],
            "identities": [{
                "principal_ref": f"arn:aws:iam::123456789012:user/{marker.lower()}-admin",
                "name": "Cloud Admin", "type": "user", "access_level": "admin",
                "permissions": [{"name": "*", "scope": "*", "effect": "allow"}]}],
            "networks": [{"cidr": "0.0.0.0/0", "ports": "22", "public": True}],
            "storage": [{"name": f"{marker.lower()}-bucket", "encryption": "none", "public": True}],
            "configs": [{"key": "api_token", "value": "eyJhbGciOiJIUzI1NiJ9.abcdefghijkl"}],
        }],
    }


def _import(client, headers, marker: str, **kwargs):
    response = client.post("/api/cloud/inventories", headers=headers, json={
        "source": "PHASE22-TEST", "source_ref": marker + ".json",
        "document": _inventory(marker, **kwargs),
        "reason": f"PHASE22-TEST {marker}"})
    assert response.status_code == 200, response.text
    return response.json()


def _audit(action: str) -> list[dict]:
    with db.session() as con:
        rows = db.rows(con, "SELECT * FROM audit_log WHERE action=? ORDER BY id DESC", (action,))
    return [json.loads(r["detail"] or "{}") for r in rows]


@pytest.mark.phase22
def test_schema_v22_is_additive_and_idempotent():
    db.init_db()
    db.init_db()
    with db.session() as con:
        assert int(db.one(con, "SELECT value FROM schema_meta WHERE key='version'")["value"]) >= 22
        tables = [r["name"] for r in db.rows(con,
                  "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'p22_%'")]
        assert sorted(tables) == sorted(CLOUD_TABLES)
        settings = {r["key"]: r["value"] for r in db.rows(con, "SELECT key,value FROM p22_settings")}
        assert settings["cloud.api.fetch_enabled"] == "0"
        assert settings["cloud.active.scan_enabled"] == "0"
        assert settings["cloud.response.production_enabled"] == "0"
        assert settings["cloud.approvals.required"] == "2"
        rule = db.one(con, "SELECT * FROM detection_rules WHERE id='p22-cloud-high'")
        assert rule and rule["enabled"] == 1 and "PHASE22" in rule["conditions"]
    assert config.CLOUD_API_FETCH_ENABLED is False
    assert config.CLOUD_ACTIVE_SCAN_ENABLED is False
    assert config.CLOUD_PRODUCTIVE_RESPONSE_ENABLED is False


@pytest.mark.phase22
def test_cloud_service_has_no_network_or_execution_paths():
    source = (ROOT / "soc/cloud_intel.py").read_text(encoding="utf-8")
    for forbidden in ("import requests", "from requests", "import httpx", "from httpx",
                      "import urllib", "from urllib", "import socket", "subprocess",
                      "os.system", "eval(", "exec("):
        assert forbidden not in source, forbidden
    assert "detection.evaluate_event(" in source
    assert "soar.evaluate(" in source


@pytest.mark.phase22
def test_frontend_has_exactly_21_cloud_views_and_navigation():
    js = (ROOT / "static/js/app.js").read_text(encoding="utf-8")
    html = (ROOT / "static/index.html").read_text(encoding="utf-8")
    css = (ROOT / "static/css/soc.css").read_text(encoding="utf-8")
    for view in CLOUD_VIEWS:
        assert "VIEWS['" + view + "']" in js, view
        assert "'" + view + "':" in js, view
        assert 'data-view="' + view + '"' in html, view
    assert js.count("VIEWS['cloud-") == len(CLOUD_VIEWS)
    assert "SOC CLOUD SECURITY" in html
    assert "data-cloud=" in js and "[data-cloud]" in js
    assert ".pill.pending_approval" in css and "[data-cloud-setting]" in css
    import esprima
    esprima.parseScript(js)


@pytest.mark.phase22
def test_openapi_contains_complete_cloud_api_and_no_external_actions(client, admin_headers):
    schema = client.get("/openapi.json", headers=admin_headers)
    assert schema.status_code == 200, schema.text
    paths = schema.json()["paths"]
    for path in CLOUD_API_PATHS:
        assert path in paths, path
    for forbidden in ("/api/cloud/fetch", "/api/cloud/scan", "/api/cloud/connect",
                      "/api/cloud/apply", "/api/cloud/execute"):
        assert forbidden not in paths
    for permission in ("cloud.view", "cloud.connector.prepare", "cloud.inventory.import",
                       "cloud.analyze", "cloud.response.manage", "cloud.response.approve",
                       "cloud.export", "cloud.settings.manage"):
        assert permission in iam_catalog.PERMISSIONS
    assert "cloud.view" in iam_catalog.ROLE_PERMISSIONS["read_only"]
    assert "cloud.inventory.import" not in iam_catalog.ROLE_PERMISSIONS["read_only"]
    assert "cloud.response.approve" in iam_catalog.ROLE_PERMISSIONS["soc_admin"]
    for permission in ("cloud.connector.prepare", "cloud.inventory.import",
                       "cloud.response.manage", "cloud.response.approve", "cloud.settings.manage"):
        assert permission in iam_catalog.CRITICAL_PERMISSIONS


@pytest.mark.phase22
def test_all_cloud_endpoints_require_authentication(client):
    saved = list(client.cookies.jar)
    client.cookies.clear()
    try:
        for path in CLOUD_GET_PATHS:
            assert client.get(path).status_code in (401, 403), path
        assert client.post("/api/cloud/inventories", json={"reason": "PHASE22-TEST"}).status_code in (401, 403)
        assert client.post("/api/cloud/refresh", json={"reason": "PHASE22-TEST"}).status_code in (401, 403)
        assert client.post("/api/cloud/settings", json={"updates": {}, "reason": "x"}).status_code in (401, 403)
    finally:
        for cookie in saved:
            client.cookies.set(cookie.name, cookie.value, domain=cookie.domain, path=cookie.path)


@pytest.mark.phase22
def test_read_only_can_view_but_cannot_mutate(client, cloud_read_only_headers):
    assert all(client.get(path, headers=cloud_read_only_headers).status_code == 200
               for path in CLOUD_GET_PATHS)
    denied = [
        client.post("/api/cloud/connectors", headers=cloud_read_only_headers,
                    json={"provider": "aws", "account_ref": "x", "reason": "PHASE22-TEST"}),
        client.post("/api/cloud/inventories", headers=cloud_read_only_headers,
                    json={"document": {}, "reason": "PHASE22-TEST"}),
        client.post("/api/cloud/refresh", headers=cloud_read_only_headers,
                    json={"reason": "PHASE22-TEST"}),
        client.post("/api/cloud/response-actions", headers=cloud_read_only_headers, json={
            "resource_uid": "x", "kind": "network_policy_request", "dry_run": True,
            "reason": "PHASE22-TEST"}),
        client.post("/api/cloud/response-actions/x/approve", headers=cloud_read_only_headers,
                    json={"reason": "PHASE22-TEST"}),
        client.post("/api/cloud/settings", headers=cloud_read_only_headers,
                    json={"updates": {}, "reason": "PHASE22-TEST"}),
    ]
    assert all(r.status_code == 403 for r in denied), [r.status_code for r in denied]


@pytest.mark.phase22
def test_connector_preparation_is_never_verified(client, admin_headers):
    created = client.post("/api/cloud/connectors", headers=admin_headers, json={
        "provider": "azure", "account_ref": "subscription-phase22-test",
        "auth_mode": "managed_identity", "credential_ref": "super-secret-ref-123456",
        "endpoint_hint": "https://management.example.invalid",
        "reason": "PHASE22-TEST Connector vorbereitet"})
    assert created.status_code == 200, created.text
    connector = created.json()
    assert connector["status"] == "prepared_unverified"
    assert connector["verified"] == 0 and connector["enabled"] == 0
    assert connector["credential_ref"] == "[REDACTED]"
    assert connector["credential_fingerprint"]
    assert "super-secret-ref-123456" not in json.dumps(connector, ensure_ascii=False)
    duplicate = client.post("/api/cloud/connectors", headers=admin_headers, json={
        "provider": "azure", "account_ref": "subscription-phase22-test",
        "auth_mode": "managed_identity", "reason": "PHASE22-TEST Duplikat"})
    assert duplicate.status_code == 400
    forbidden = client.post("/api/cloud/connectors", headers=admin_headers, json={
        "provider": "digitalocean", "account_ref": "x", "reason": "PHASE22-TEST"})
    assert forbidden.status_code == 400
    assert _audit("cloud_connector_prepared")


@pytest.mark.phase22
def test_import_redaction_and_no_plaintext_secrets(client, admin_headers):
    created = _import(client, admin_headers, "SAFE01")
    uid = created["resource_uid"]
    detail = client.get("/api/cloud/resources/" + uid, headers=admin_headers).json()
    dumped = json.dumps(detail, ensure_ascii=False)
    assert "plaintext-secret-998877" not in dumped
    assert "eyJhbGciOiJIUzI1NiJ9.abcdefghijkl" not in dumped
    assert "[REDACTED]" in dumped
    secrets = client.get("/api/cloud/secrets", headers=admin_headers).json()["items"]
    assert any(s["redacted_value"] == "[REDACTED]" and s["fingerprint"] for s in secrets)
    configs = client.get("/api/cloud/configs", headers=admin_headers).json()["items"]
    assert any(c["key"] == "api_token" and c["value_redacted"] == "[REDACTED]" for c in configs)
    with db.session() as con:
        raw = " ".join(str(r[0]) for r in con.execute("SELECT detail FROM p22_audit_events").fetchall())
    assert "plaintext-secret-998877" not in raw
    assert "eyJhbGciOiJIUzI1NiJ9.abcdefghijkl" not in raw


@pytest.mark.phase22
def test_import_uses_existing_detection_engine_and_audit(client, admin_headers):
    created = _import(client, admin_headers, "DET01")
    uid = created["resource_uid"]
    with db.session() as con:
        assert db.one(con, "SELECT COUNT(*) n FROM rule_executions WHERE rule_id='p22-cloud-high'")["n"] >= 1
        assert db.one(con, "SELECT COUNT(*) n FROM alerts WHERE rule_id='p22-cloud-high'")["n"] >= 1
        assert db.one(con, "SELECT COUNT(*) n FROM p22_events WHERE resource_uid=?", (uid,))["n"] >= 1
    events = client.get("/api/cloud/events", headers=admin_headers).json()["items"]
    assert any(e["resource_uid"] == uid and e["severity"] in ("high", "critical") for e in events)
    assert _audit("cloud_inventory_imported")
    assert _audit("cloud_event_created")
    detection = client.get("/api/cloud/detection", headers=admin_headers).json()
    assert any(r["id"] == "p22-cloud-high" for r in detection["rules"])
    assert detection["alerts"]


@pytest.mark.phase22
def test_correlation_with_p7_p8_p11_p12_p18_p19(client, admin_headers):
    host = "cloud-correlate.example"
    with db.session(write=True) as con:
        con.execute("INSERT OR IGNORE INTO iocs(type,value,severity,source,confidence,active,"
                    "first_seen,last_seen) VALUES('domain',?,'high','PHASE22-TEST',90,1,?,?)",
                    (host, db.now(), db.now()))
        con.execute("INSERT OR IGNORE INTO vulnerabilities(cve,title,cvss,asset_id,severity,"
                    "discovered_at) VALUES('CVE-2099-22001','PHASE22 Test Finding',9.8,?,'critical',?)",
                    (host, db.now()))
        user = db.one(con, "SELECT id FROM users WHERE username='admin'")
        con.execute("INSERT OR IGNORE INTO p18_ci(ci_uid,name,ci_type,ip,verified,created_at,updated_at) "
                    "VALUES('PHASE22-CI-01',?,'cloud_vm',?,1,?,?)", (host, host, db.now(), db.now()))
        con.execute("INSERT OR IGNORE INTO risk_assessments(assessment_uid,ts,asset_id,category,"
                    "score,level,created_by) VALUES('PHASE22-RA-01',?,?,'cloud',92,'high','system')",
                    (db.now(), 'PHASE22-CI-01'))
        framework = db.one(con, "SELECT id FROM compliance_frameworks LIMIT 1")
        assert framework, "P12 muss mindestens ein Framework enthalten"
        con.execute("INSERT OR IGNORE INTO compliance_controls(id,framework_id,code,title,active) "
                    "VALUES('CIS-PHASE22-11',?,?,?,1)",
                    (framework["id"], "CIS-PHASE22-11", "Identitäten Inventar"))
        con.execute("INSERT OR IGNORE INTO p19_links(link_uid,user_id,system_type,system_ref,"
                    "system_name,access_level,source,verified,created_by,created_at) "
                    "VALUES('PHASE22-LINK-01',?,'cloud_vm',?,'PHASE22 Cloud','admin','PHASE22-TEST',1,"
                    "'system',?)", (user["id"], host, db.now()))
    created = _import(client, admin_headers, "CORR01", host=host)
    detail = client.get("/api/cloud/resources/" + created["resource_uid"],
                        headers=admin_headers).json()
    assert any(i["value"] == host for i in detail["iocs"])
    assert any(v["cve"] == "CVE-2099-22001" for v in detail["vulnerabilities"])
    assert any(a["ci_uid"] == "PHASE22-CI-01" and a["verified"] == 1 for a in detail["assets"])
    assert any(r["level"] == "high" for r in detail["risks"])
    assert any(c["control_id"] == "CIS-PHASE22-11" for c in detail["compliance"])
    assert any(i["system_ref"] == host and i["username"] == "admin" for i in detail["p19_identities"])
    identity_items = client.get("/api/cloud/identities", headers=admin_headers).json()["items"]
    assert any(link["system_ref"] == host and link["username"] == "admin"
               for identity in identity_items for link in identity["p19_links"])
    vuln_view = client.get("/api/cloud/vulnerabilities", headers=admin_headers).json()["items"]
    assert any(v["cve"] == "CVE-2099-22001" and v["risk_level"] == "high" for v in vuln_view)


@pytest.mark.phase22
def test_finding_lifecycle_requires_reason(client, admin_headers):
    created = _import(client, admin_headers, "FND01")
    findings = client.get("/api/cloud/findings", headers=admin_headers).json()["items"]
    finding = next(f for f in findings if f["resource_uid"] == created["resource_uid"])
    missing = client.patch("/api/cloud/findings/" + finding["finding_uid"],
                           headers=admin_headers, json={"status": "closed", "reason": ""})
    assert missing.status_code == 422
    updated = client.patch("/api/cloud/findings/" + finding["finding_uid"], headers=admin_headers,
                           json={"status": "in_progress", "reason": "PHASE22-TEST Entscheidung"})
    assert updated.status_code == 200, updated.text
    assert _audit("cloud_finding_updated")[0]["new"]["status"] == "in_progress"


@pytest.mark.phase22
def test_response_dry_run_and_four_eyes_approval(client, admin_headers, cloud_approvers):
    created = _import(client, admin_headers, "RSP01")
    uid = created["resource_uid"]
    blocked = client.post("/api/cloud/response-actions", headers=admin_headers, json={
        "resource_uid": uid, "kind": "network_policy_request", "dry_run": False,
        "reason": "PHASE22-TEST"})
    assert blocked.status_code == 400
    response = client.post("/api/cloud/response-actions", headers=admin_headers, json={
        "resource_uid": uid, "kind": "network_policy_request", "target": "0.0.0.0/0",
        "dry_run": True, "reason": "PHASE22-TEST Response"})
    assert response.status_code == 200, response.text
    action = response.json()
    assert action["status"] == "pending_approval"
    assert "keine Änderung" in action["detail"]
    url = "/api/cloud/response-actions/" + action["action_uid"] + "/approve"
    self_approve = client.post(url, headers=admin_headers, json={"reason": "PHASE22-TEST Selbst"})
    assert self_approve.status_code == 400
    first = client.post(url, headers=cloud_approvers[0], json={"reason": "PHASE22-TEST Freigabe 1"})
    assert first.status_code == 200, first.text
    assert first.json()["status"] == "pending_approval"
    duplicate = client.post(url, headers=cloud_approvers[0], json={"reason": "PHASE22-TEST Duplikat"})
    assert duplicate.status_code == 400
    second = client.post(url, headers=cloud_approvers[1], json={"reason": "PHASE22-TEST Freigabe 2"})
    assert second.status_code == 200, second.text
    assert second.json()["status"] == "approved_manual"
    with db.session() as con:
        approvals = db.rows(con, "SELECT approver_id FROM p22_approvals WHERE action_uid=?",
                            (action["action_uid"],))
    assert len(approvals) == 2 and len({a["approver_id"] for a in approvals}) == 2
    assert _audit("cloud_response_approved")


@pytest.mark.phase22
def test_report_export_and_dedup(client, admin_headers):
    created = _import(client, admin_headers, "RPT01")
    uid = created["resource_uid"]
    json_report = client.post("/api/cloud/resources/" + uid + "/report",
                              headers=admin_headers, json={"format": "json", "reason": "PHASE22-TEST Report"})
    assert json_report.status_code == 200, json_report.text
    assert "[REDACTED]" in json_report.text
    assert "plaintext-secret-998877" not in json_report.text
    assert "application/json" in json_report.headers["content-type"]
    csv_report = client.post("/api/cloud/resources/" + uid + "/report",
                             headers=admin_headers, json={"format": "csv", "reason": "PHASE22-TEST Report"})
    assert csv_report.status_code == 200
    assert "text/csv" in csv_report.headers["content-type"]
    assert _audit("cloud_report_created")
    duplicate = client.post("/api/cloud/inventories", headers=admin_headers, json={
        "source": "PHASE22-TEST", "source_ref": "rpt01.json",
        "document": _inventory("RPT01"), "reason": "PHASE22-TEST Duplikat"})
    assert duplicate.status_code == 400


@pytest.mark.phase22
def test_settings_are_bounded_and_external_access_locked(client, admin_headers):
    updated = client.post("/api/cloud/settings", headers=admin_headers, json={
        "updates": {"cloud.risk.high": 70}, "reason": "PHASE22-TEST Grenzwert"})
    assert updated.status_code == 200, updated.text
    assert any(s["key"] == "cloud.risk.high" and s["value"] == "70" for s in updated.json()["items"])
    assert _audit("cloud_settings_updated")[0]["new"]["items"][0]["old"]
    for key in ("cloud.api.fetch_enabled", "cloud.active.scan_enabled",
                "cloud.response.production_enabled", "cloud.approvals.required"):
        blocked = client.post("/api/cloud/settings", headers=admin_headers, json={
            "updates": {key: 0}, "reason": "PHASE22-TEST Sperre"})
        assert blocked.status_code == 400, key


@pytest.mark.phase22
def test_refresh_uses_existing_correlations(client, admin_headers):
    refreshed = client.post("/api/cloud/refresh", headers=admin_headers,
                            json={"reason": "PHASE22-TEST Rekorrelation"})
    assert refreshed.status_code == 200, refreshed.text
    assert refreshed.json()["resources"] >= 1
    assert _audit("cloud_analysis_refreshed")
