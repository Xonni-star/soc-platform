"""Phase 18 – Asset Intelligence, CMDB und EASM.

Alle Daten liegen im isolierten SOC_DATA_DIR. Discovery-Quellen sind inaktiv,
Importe bleiben unverifiziert, es gibt keine Netzwerkzugriffe und keine
vorgetäuschten Integrationen.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from soc import config, db

ROOT = Path(__file__).resolve().parents[1]

ASSET_PATHS = (
    "/api/assets/overview", "/api/assets/items", "/api/assets/relations",
    "/api/assets/service-map", "/api/assets/sources", "/api/assets/discovered",
    "/api/assets/scans", "/api/assets/exposures", "/api/assets/vulnerabilities",
    "/api/assets/network", "/api/assets/risk", "/api/assets/gaps",
    "/api/assets/changes", "/api/assets/audit", "/api/assets/settings",
)

ASSET_VIEWS = (
    "assets-dashboard", "assets-cmdb", "assets-sync", "assets-relations",
    "assets-service-map", "assets-changes", "assets-sources", "assets-discovered",
    "assets-imports", "assets-exposures", "assets-vulnerabilities", "assets-network",
    "assets-risk", "assets-reconciliation", "assets-gaps", "assets-scans",
    "assets-adoption", "assets-reports", "assets-settings", "assets-audit",
)


@pytest.fixture(scope="module")
def p18_read_only_headers(client, admin_headers):
    username = "phase18-readonly"
    password = "Phase18ReadOnly!"
    created = client.post("/api/admin/users", headers=admin_headers, json={
        "username": username, "password": password, "role": "read_only",
        "roles": [], "full_name": "PHASE18 Leser"})
    assert created.status_code in (201, 200, 409), created.text
    login = client.post("/api/auth/login", json={"username": username, "password": password})
    assert login.status_code == 200, login.text
    return {"Authorization": "Bearer " + login.json()["token"]}


@pytest.fixture(scope="module")
def p18_local_records(client, admin_headers):
    """Echte lokale Datensätze als Grundlage für Sync und Exposure-Ableitung."""
    with db.session(write=True) as con:
        con.execute("INSERT OR IGNORE INTO assets(id,name,type,ip,owner,criticality,status,agent_version) "
                    "VALUES(?,?,?,?,?,?,?,?)",
                    ("PHASE18-A1", "range-web-01", "server", "192.0.2.30", "phase18",
                     "high", "active", "1.0"))
        con.execute("INSERT OR IGNORE INTO vulnerabilities(cve,title,cvss,asset_id,severity,discovered_at) "
                    "VALUES(?,?,?,?,?,?)",
                    ("CVE-PHASE18-0001", "PHASE18 synthetische Lücke", 7.5,
                     "PHASE18-A1", "high", "2026-11-29T10:00:00+00:00"))
        con.execute("INSERT OR IGNORE INTO asset_risk_profiles(asset_id,ts,risk_score,risk_level,data_quality) "
                    "VALUES(?,?,?,?,?)",
                    ("PHASE18-A1", "2026-11-29T10:00:00+00:00", 66.5, "high", 1.0))
        con.execute("INSERT OR IGNORE INTO network_connections(ts,src_ip,dst_ip,dst_port,protocol,asset_id,suspicious) "
                    "VALUES(?,?,?,?,?,?,?)",
                    ("2026-11-29T10:00:00+00:00", "198.51.100.23", "192.0.2.30", "443",
                     "tcp", "PHASE18-A1", 1))
        con.execute("INSERT OR IGNORE INTO events(event_uid,ts,received_at,source,event_type,severity,title,asset_id) "
                    "VALUES(?,?,?,?,?,?,?,?)",
                    ("PHASE18-EVENT-0001", "2026-11-29T10:00:00+00:00",
                     "2026-11-29T10:00:01+00:00", "phase18-test", "sim_phase18_marker",
                     "high", "PHASE18 Testmarker", "PHASE18-A1"))
    response = client.post("/api/assets/sync-assets", headers=admin_headers,
                           json={"reason": "PHASE18-TEST lokale Assets"})
    assert response.status_code == 200, response.text
    return {"asset_id": "PHASE18-A1", "event_uid": "PHASE18-EVENT-0001",
            "cve": "CVE-PHASE18-0001", "sync": response.json()}


@pytest.fixture(scope="module")
def p18_ci(client, admin_headers, p18_local_records):
    response = client.post("/api/assets/items", headers=admin_headers, json={
        "name": "PHASE18-CI-TEST", "ci_type": "server", "ip": "198.51.100.40",
        "environment": "test", "owner": "phase18", "criticality": "high",
        "status": "active", "attributes": {"zone": "range", "owner_team": "soc"},
        "reason": "PHASE18-TEST CIs"})
    assert response.status_code == 200, response.text
    return response.json()


@pytest.fixture(scope="module")
def p18_source(client, admin_headers):
    response = client.post("/api/assets/sources", headers=admin_headers, json={
        "name": "PHASE18 Importquelle", "kind": "import", "endpoint": "inaktiv",
        "reason": "PHASE18-TEST Quelle"})
    assert response.status_code == 200, response.text
    return response.json()


def _audit(action: str) -> list[dict]:
    with db.session() as con:
        rows = db.rows(con, "SELECT * FROM audit_log WHERE action=? ORDER BY id DESC", (action,))
    return [json.loads(r["detail"] or "{}") for r in rows]


@pytest.mark.phase18
def test_schema_v18_is_additive_and_idempotent():
    db.init_db()
    db.init_db()
    with db.session() as con:
        assert int(db.one(con, "SELECT value FROM schema_meta WHERE key='version'")["value"]) >= 18
        for table in ("p18_ci", "p18_relations", "p18_changes", "p18_attribute_history",
                      "p18_sources", "p18_discovered", "p18_exposures", "p18_reconciliation",
                      "p18_scans", "p18_settings", "p18_audit_events"):
            assert db.one(con, f"SELECT COUNT(*) n FROM {table}")["n"] >= 0
        settings = {r["key"]: r["value"] for r in db.rows(con, "SELECT key,value FROM p18_settings")}
        assert settings["assets.allow_outbound"] == "0"


@pytest.mark.phase18
def test_openapi_contains_complete_asset_api(client, admin_headers):
    schema = client.get("/openapi.json", headers=admin_headers)
    assert schema.status_code == 200, schema.text
    paths = schema.json()["paths"]
    for path in ASSET_PATHS:
        assert path in paths, path
    for path in ("/api/assets/items/{ci_uid}", "/api/assets/items/{ci_uid}/report",
                 "/api/assets/items/{ci_uid}/export", "/api/assets/relations/{relation_uid}",
                 "/api/assets/sources/{source_uid}/import",
                 "/api/assets/discovered/{discovery_uid}/adopt"):
        assert path in paths, path


@pytest.mark.phase18
def test_all_asset_endpoints_require_authentication(client):
    saved = list(client.cookies.jar)
    client.cookies.clear()
    try:
        for path in ASSET_PATHS:
            assert client.get(path).status_code in (401, 403), path
        assert client.post("/api/assets/items", json={"name": "x"}).status_code in (401, 403)
    finally:
        for cookie in saved:
            client.cookies.set(cookie.name, cookie.value, domain=cookie.domain,
                               path=cookie.path)


@pytest.mark.phase18
def test_read_only_can_view_but_cannot_mutate(client, p18_read_only_headers):
    for path in ("/api/assets/overview", "/api/assets/items", "/api/assets/exposures",
                 "/api/assets/audit", "/api/assets/settings"):
        assert client.get(path, headers=p18_read_only_headers).status_code == 200, path
    denied = [
        client.post("/api/assets/items", headers=p18_read_only_headers, json={"name": " illegal"}),
        client.post("/api/assets/sync-assets", headers=p18_read_only_headers, json={}),
        client.post("/api/assets/relations", headers=p18_read_only_headers, json={}),
        client.post("/api/assets/settings", headers=p18_read_only_headers, json={"updates": {}}),
    ]
    assert all(r.status_code == 403 for r in denied), [r.status_code for r in denied]


@pytest.mark.phase18
def test_existing_assets_are_synced_as_verified_cis(client, admin_headers, p18_local_records):
    items = client.get("/api/assets/items?limit=500", headers=admin_headers).json()["items"]
    ci = next(i for i in items if i["asset_id"] == "PHASE18-A1")
    assert ci["ci_uid"].startswith("PHASE18-CI-")
    assert ci["name"] == "range-web-01"
    assert ci["ip"] == "192.0.2.30"
    assert ci["verified"] == 1
    assert ci["source"] == "assets"
    assert ci["vulnerabilities"] >= 1
    detail = _audit("assets_synced")[0]
    assert detail["reason"] == "PHASE18-TEST lokale Assets"
    assert "created" in detail["new"]


@pytest.mark.phase18
def test_ci_creation_update_history_and_invalid_fields(client, admin_headers, p18_ci):
    assert p18_ci["ci_uid"].startswith("PHASE18-CI-")
    assert p18_ci["verified"] == 0
    assert p18_ci["attributes"] == {"zone": "range", "owner_team": "soc"}
    assert _audit("assets_ci_created")[0]["new"]["verified"] is False
    update = client.patch("/api/assets/items/" + p18_ci["ci_uid"], headers=admin_headers, json={
        "updates": {"owner": "phase18-team", "attributes": {"zone": "prod"}},
        "reason": "PHASE18-TEST Attributänderung"})
    assert update.status_code == 200, update.text
    assert update.json()["owner"] == "phase18-team"
    assert update.json()["attributes"] == {"zone": "prod"}
    detail = client.get("/api/assets/items/" + p18_ci["ci_uid"], headers=admin_headers).json()
    assert [h for h in detail["changes"] if h["new_value"] == "phase18-team"]
    with db.session() as con:
        history = db.rows(con, "SELECT * FROM p18_attribute_history WHERE ci_id=?", (detail["id"],))
        assert any(h["key"] == "zone" and h["value"] == '"prod"' for h in history)
    bad = client.patch("/api/assets/items/" + p18_ci["ci_uid"], headers=admin_headers, json={
        "updates": {"verified": True}, "reason": "PHASE18-TEST"})
    assert bad.status_code == 400
    bad_ip = client.post("/api/assets/items", headers=admin_headers, json={
        "name": "PHASE18 bad ip", "ip": "999.1.1.1", "reason": "PHASE18-TEST"})
    assert bad_ip.status_code == 400


@pytest.mark.phase18
def test_relations_service_map_and_cycle_protection(client, admin_headers, p18_ci, p18_local_records):
    items = client.get("/api/assets/items?limit=500", headers=admin_headers).json()["items"]
    synced = next(i for i in items if i["asset_id"] == "PHASE18-A1")
    relation = client.post("/api/assets/relations", headers=admin_headers, json={
        "from_uid": synced["ci_uid"], "to_uid": p18_ci["ci_uid"],
        "relation_type": "depends_on", "criticality": "high",
        "description": "PHASE18-TEST Abhängigkeit", "reason": "PHASE18-TEST Relation"})
    assert relation.status_code == 200, relation.text
    uid = relation.json()["relation_uid"]
    assert uid.startswith("PHASE18-REL-")
    cyc = client.post("/api/assets/relations", headers=admin_headers, json={
        "from_uid": p18_ci["ci_uid"], "to_uid": synced["ci_uid"],
        "relation_type": "depends_on", "reason": "PHASE18-TEST Zyklus"})
    assert cyc.status_code == 400
    assert client.post("/api/assets/relations", headers=admin_headers, json={
        "from_uid": p18_ci["ci_uid"], "to_uid": p18_ci["ci_uid"],
        "relation_type": "depends_on", "reason": "PHASE18-TEST"}).status_code == 400
    edges = client.get("/api/assets/service-map", headers=admin_headers).json()["edges"]
    assert any(e["relation_uid"] == uid for e in edges)
    deleted = client.request("DELETE", "/api/assets/relations/" + uid, headers=admin_headers,
                             json={"reason": "PHASE18-TEST Entfernung"})
    assert deleted.status_code == 200, deleted.text
    assert not any(e["relation_uid"] == uid for e in
                   client.get("/api/assets/service-map", headers=admin_headers).json()["edges"])
    assert _audit("assets_relation_deleted")[0]["reason"] == "PHASE18-TEST Entfernung"


@pytest.mark.phase18
def test_untrusted_import_is_validated_never_verified(client, admin_headers, p18_source):
    source_uid = p18_source["source_uid"]
    assert p18_source["verified"] is False and p18_source["enabled"] is False
    response = client.post("/api/assets/sources/" + source_uid + "/import", headers=admin_headers, json={
        "records": [{"name": "phase18-import-01", "ip": "203.0.113.50", "ci_type": "server",
                     "ports": [443], "evidence": "PHASE18-TEST Import"}],
        "reason": "PHASE18-TEST Import"})
    assert response.status_code == 200, response.text
    assert response.json()["verified"] is False
    found = client.get("/api/assets/discovered?source_uid=" + source_uid,
                       headers=admin_headers).json()["items"]
    assert any(f["name"] == "phase18-import-01" and f["ports"] == ["443"] and
               f["verified"] == 0 for f in found)
    assert client.post("/api/assets/sources/" + source_uid + "/import", headers=admin_headers, json={
        "records": [{"name": "bad", "ip": "10.0.0.1", "command": "rm -rf /"}],
        "reason": "PHASE18-TEST"}).status_code == 400
    assert client.post("/api/assets/sources/" + source_uid + "/import", headers=admin_headers, json={
        "records": [{"name": "bad", "ip": "10.0.0.999"}], "reason": "PHASE18-TEST"}).status_code == 400
    scans = client.get("/api/assets/scans?limit=100", headers=admin_headers).json()["items"]
    assert any(s["kind"] == "untrusted_import" and "created" in s["result"] for s in scans)
    assert _audit("assets_import_completed")[0]["new"]["verified"] is False


@pytest.mark.phase18
def test_exposures_come_from_real_tables_and_imports(client, admin_headers, p18_local_records):
    response = client.post("/api/assets/exposures/refresh", headers=admin_headers,
                           json={"reason": "PHASE18-TEST Exposures"})
    assert response.status_code == 200, response.text
    items = client.get("/api/assets/exposures?limit=500", headers=admin_headers).json()["items"]
    assert any(e["value"] == "CVE-PHASE18-0001" and e["verified"] == 1 and
               e["source"] == "vulnerabilities" for e in items)
    assert any(e["value"] == "PHASE18-EVENT-0001" and e["verified"] == 1 for e in items)
    assert any(e["kind"] == "suspicious_connection" and e["verified"] == 1 for e in items)
    assert any(e["kind"] == "unverified_discovery" and e["verified"] == 0 for e in items)
    assert client.get("/api/assets/exposures?kind=vulnerability",
                      headers=admin_headers).json()["items"]


@pytest.mark.phase18
def test_reconciliation_gaps_and_unverified_adoption(client, admin_headers, p18_source):
    response = client.post("/api/assets/reconciliation", headers=admin_headers,
                           json={"reason": "PHASE18-TEST Abgleich"})
    assert response.status_code == 200, response.text
    gaps = client.get("/api/assets/gaps?limit=200", headers=admin_headers).json()
    unmatched = gaps["unmatched_discoveries"]
    assert any(d["name"] == "phase18-import-01" for d in unmatched)
    assert any("environment unbekannt" in g["missing"] or "kein Risikoprofil" in g["missing"]
               for g in gaps["items"])
    uid = next(d["discovery_uid"] for d in unmatched if d["name"] == "phase18-import-01")
    adopted = client.post("/api/assets/discovered/" + uid + "/adopt", headers=admin_headers,
                          json={"reason": "PHASE18-TEST Übernahme"})
    assert adopted.status_code == 200, adopted.text
    assert adopted.json()["verified"] is False
    detail = client.get("/api/assets/items/" + adopted.json()["ci_uid"],
                        headers=admin_headers).json()
    assert detail["source"] == "untrusted_import" and detail["source_ref"] == uid
    assert _audit("assets_discovery_adopted")[0]["new"]["verified"] is False


@pytest.mark.phase18
def test_correlated_views_use_existing_soc_data(client, admin_headers, p18_local_records):
    vulns = client.get("/api/assets/vulnerabilities?limit=200", headers=admin_headers).json()["items"]
    assert any(v["cve"] == "CVE-PHASE18-0001" and v["ci_uid"].startswith("PHASE18-CI-") for v in vulns)
    network = client.get("/api/assets/network?limit=200", headers=admin_headers).json()["items"]
    assert any(n["src_ip"] == "198.51.100.23" and n["dst_ip"] == "192.0.2.30" for n in network)
    risk = client.get("/api/assets/risk?limit=200", headers=admin_headers).json()["items"]
    assert any(r["asset_id"] == "PHASE18-A1" and r["risk_score"] == 66.5 for r in risk)


@pytest.mark.phase18
def test_change_history_and_asset_audit_contain_actor_reason_and_changes(client, admin_headers):
    changes = client.get("/api/assets/changes?limit=200", headers=admin_headers).json()["items"]
    assert any(c["reason"] == "PHASE18-TEST Attributänderung" for c in changes)
    own = client.get("/api/assets/audit?limit=200", headers=admin_headers).json()["items"]
    actions = {a["action"] for a in own}
    for action in ("assets_ci_created", "assets_ci_updated", "assets_synced",
                   "assets_relation_created", "assets_relation_deleted",
                   "assets_import_completed", "assets_exposures_refreshed",
                   "assets_reconciled", "assets_discovery_adopted"):
        assert action in actions, action
    for row in own:
        detail = json.loads(row["detail"] or "{}")
        assert "old" in detail and "new" in detail


@pytest.mark.phase18
def test_reports_and_exports_are_real_downloads(client, admin_headers, p18_ci):
    report = client.post("/api/assets/items/" + p18_ci["ci_uid"] + "/report", headers=admin_headers,
                         json={"format": "json", "reason": "PHASE18-TEST Bericht"})
    assert report.status_code == 200, report.text
    assert report.headers["content-type"].startswith("application/json")
    assert "PHASE18-CI-TEST" in report.text
    csv_export = client.post("/api/assets/items/" + p18_ci["ci_uid"] + "/export", headers=admin_headers,
                             json={"format": "csv", "reason": "PHASE18-TEST Export"})
    assert csv_export.status_code == 200
    assert csv_export.headers["content-type"].startswith("text/csv")
    assert "PHASE18-CI-TEST" in csv_export.text
    assert client.post("/api/assets/items/" + p18_ci["ci_uid"] + "/report", headers=admin_headers,
                       json={"format": "exe", "reason": "PHASE18-TEST"}).status_code == 400


@pytest.mark.phase18
def test_settings_allow_only_safe_limits_and_outbound_stays_off(client, admin_headers):
    response = client.post("/api/assets/settings", headers=admin_headers, json={
        "updates": {"assets.retention_days": "180"}, "reason": "PHASE18-TEST Grenzwert"})
    assert response.status_code == 200, response.text
    assert any(i["key"] == "assets.retention_days" and i["value"] == "180" for i in response.json()["items"])
    assert response.json()["outbound_allowed"] is False
    assert _audit("assets_settings_updated")[0]["new"]["items"][0]["old"] != "unbekannt"
    denied = client.post("/api/assets/settings", headers=admin_headers, json={
        "updates": {"assets.allow_outbound": "1"}, "reason": "PHASE18-TEST"})
    assert denied.status_code == 400
    with db.session() as con:
        assert db.one(con, "SELECT value FROM p18_settings WHERE key='assets.allow_outbound'")["value"] == "0"
    assert config.ASSET_OUTBOUND_ALLOWED is False


@pytest.mark.phase18
def test_strict_models_and_explicit_not_found(client, admin_headers):
    bad = client.post("/api/assets/items", headers=admin_headers,
                      json={"name": "PHASE18", "unknown": True})
    assert bad.status_code == 422
    assert client.get("/api/assets/items/PHASE18-CI-UNKNOWN", headers=admin_headers).status_code == 404
    assert client.post("/api/assets/sources/PHASE18-SRC-UNKNOWN/import", headers=admin_headers,
                       json={"records": [{"name": "x"}], "reason": "PHASE18-TEST"}).status_code == 404
    assert client.request("DELETE", "/api/assets/relations/PHASE18-REL-UNKNOWN", headers=admin_headers,
                          json={"reason": "PHASE18-TEST"}).status_code == 404


@pytest.mark.phase18
def test_central_audit_contains_asset_actions(client, admin_headers):
    central = client.get("/api/audit?limit=1000", headers=admin_headers)
    assert central.status_code == 200
    actions = {a["action"] for a in central.json().get("items", [])}
    assert "assets_ci_created" in actions
    assert "assets_settings_updated" in actions


@pytest.mark.phase18
def test_frontend_contains_twenty_real_asset_views():
    html = (ROOT / "static/index.html").read_text()
    js = (ROOT / "static/js/app.js").read_text()
    for view in ASSET_VIEWS:
        assert f'data-view="{view}"' in html, view
        assert f"'{view}':" in js, view
        assert f"VIEWS['{view}']" in js, view
        assert f"'{view}': 'assets.view'" in js, view
    assert "SOC ASSET INTELLIGENCE" in html
    assert "data-ass" in js
    assert "handleAssClick" in js
