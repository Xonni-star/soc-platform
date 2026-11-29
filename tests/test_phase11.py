"""Phase 11 – Intelligence & Risk Center: echte Daten, RBAC, Audit, Historie.

Alle Tests laufen mit dem isolierten SOC_DATA_DIR aus conftest.py und
verwenden eindeutige PHASE11-* Marker. Produktive Daten werden nicht berührt.
"""
from __future__ import annotations

import json
import time

import pytest

from soc import db, risk_engine


@pytest.mark.phase11
def test_schema_v11_is_idempotent_and_seeds_config():
    db.init_db()
    db.init_db()
    with db.session() as con:
        assert int(db.one(con, "SELECT value FROM schema_meta WHERE key='version'")["value"]) >= 11
        assert db.one(con, "SELECT COUNT(*) n FROM risk_config")["n"] >= 15
        assert db.one(con, "SELECT value FROM risk_config WHERE key='score.model_version'")["value"] == "1.0"
        for table in ("security_score_snapshots", "risk_assessments", "risk_history",
                      "intelligence_feed", "intelligence_correlations", "security_recommendations",
                      "risk_cases", "risk_case_links", "risk_case_actions", "posture_assessments",
                      "detection_coverage"):
            assert db.one(con, f"SELECT COUNT(*) n FROM {table}")["n"] >= 0


@pytest.mark.phase11
def test_risk_engine_does_not_invent_data_for_unknown_asset():
    with db.session() as con:
        result = risk_engine.assess_asset(con, "PHASE11-DOES-NOT-EXIST")
        assert "error" in result


@pytest.mark.phase11
def test_security_score_is_bounded_explained_and_historized(client, admin_headers):
    r = client.post("/api/intelligence/recalculate", headers=admin_headers)
    assert r.status_code == 200, r.text
    data = r.json()
    score = data["score"]
    assert 0 <= score["score"] <= 100
    assert score["grade"] in ("critical", "high", "elevated", "normal", "unknown")
    assert isinstance(score["factors"], list) and score["factors"]
    assert "data_quality" in score and "sources" in score
    current = client.get("/api/intelligence/score", headers=admin_headers)
    assert current.status_code == 200
    assert current.json()["available"] is True
    history = client.get("/api/intelligence/score/history", headers=admin_headers)
    assert history.status_code == 200
    assert any(h["score"] == score["score"] for h in history.json()["items"])


@pytest.mark.phase11
def test_risk_calculation_uses_real_asset_data_and_keeps_history(client, admin_headers):
    asset_id = "PHASE11-ASSET-1"
    with db.session(write=True) as con:
        con.execute("INSERT OR REPLACE INTO assets(id,name,type,ip,criticality,status,is_demo,last_seen) "
                    "VALUES(?,?,?,?,?,?,0,?)",
                    (asset_id, "phase11-web-01", "server", "192.0.2.111", "critical", "compromised", db.now()))
        con.execute("INSERT OR REPLACE INTO vulnerabilities(cve,title,cvss,asset_id,severity,"
                    "exploitability,patch_status,discovered_at,closed_at,is_demo) "
                    "VALUES('CVE-2026-PHASE11','Phase11 critical vulnerability',9.8,?,'critical',"
                    "'confirmed','open',?,NULL,0)", (asset_id, db.now()))
        con.execute("INSERT OR IGNORE INTO iocs(type,value,severity,source,confidence,first_seen,"
                    "last_seen,active,is_demo) VALUES('ip','192.0.2.111','critical','PHASE11-TEST',90,?,?,1,0)",
                    (db.now(), db.now()))
    r = client.post("/api/intelligence/risk/calculate", headers=admin_headers)
    assert r.status_code == 200, r.text
    result = next((x for x in r.json()["items"] if x["asset_id"] == asset_id), None)
    assert result is not None
    assert result["score"] > 0
    assert result["level"] in ("critical", "high")
    with db.session() as con:
        uid = db.one(con, "SELECT assessment_uid FROM risk_assessments WHERE asset_id=? "
                          "ORDER BY id DESC LIMIT 1", (asset_id,))["assessment_uid"]
    detail = client.get(f"/api/intelligence/risk/{uid}", headers=admin_headers)
    assert detail.status_code == 200
    history = client.get(f"/api/intelligence/risk/history/{asset_id}", headers=admin_headers)
    assert history.status_code == 200
    assert history.json()["items"]


@pytest.mark.phase11
def test_risk_detail_contains_factors_evidence_and_sources(client, admin_headers):
    with db.session() as con:
        row = db.one(con, "SELECT assessment_uid FROM risk_assessments ORDER BY id DESC LIMIT 1")
    r = client.get(f"/api/intelligence/risk/{row['assessment_uid']}", headers=admin_headers)
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["factors"] and isinstance(data["factors"], list)
    assert "vulnerability" in [f["key"] for f in data["factors"]]
    assert data["sources"]
    assert "evidence" in data


@pytest.mark.phase11
def test_missing_data_reduces_quality_and_is_not_positive(client, admin_headers):
    with db.session(write=True) as con:
        con.execute("INSERT OR REPLACE INTO assets(id,name,type,ip,criticality,status,is_demo,last_seen) "
                    "VALUES('PHASE11-STALE','phase11-stale','server','','low','unknown',0,NULL)")
    with db.session() as con:
        cfg = risk_engine.config_values(con)
        result = risk_engine.assess_asset(con, "PHASE11-STALE", cfg)
    assert result["data_quality"] < 100
    assert any("veraltet" in x or "unbekannt" in x for x in result["limitations"])


@pytest.mark.phase11
def test_feed_aggregates_real_findings_with_links(client, admin_headers):
    r = client.post("/api/intelligence/feed/refresh", headers=admin_headers)
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["count"] >= 1
    assert any(e["source_module"] in ("vulnerabilities", "alerts", "incidents") for e in data["items"])
    filtered = client.get("/api/intelligence/feed?category=Schwachstelle", headers=admin_headers)
    assert filtered.status_code == 200
    assert all(e["category"] == "Schwachstelle" for e in filtered.json()["items"])


@pytest.mark.phase11
def test_posture_categories_are_calculated_and_historized(client, admin_headers):
    r = client.get("/api/intelligence/posture", headers=admin_headers)
    assert r.status_code == 200, r.text
    items = r.json()["items"]
    assert {i["category"] for i in items} == set(risk_engine.POSTURE_CATEGORIES)
    assert all(0 <= i["score"] <= 100 for i in items)
    history = client.get("/api/intelligence/posture/history?category=Incident%20Management",
                         headers=admin_headers)
    assert history.status_code == 200
    assert history.json()["items"]


@pytest.mark.phase11
def test_mitre_coverage_distinguishes_rule_states(client, admin_headers):
    r = client.post("/api/intelligence/mitre/refresh", headers=admin_headers)
    assert r.status_code == 200, r.text
    coverage = client.get("/api/intelligence/mitre/coverage", headers=admin_headers)
    assert coverage.status_code == 200
    items = coverage.json()["items"]
    assert items
    assert all(i["status"] in ("regel_vorhanden", "regel_getestet", "regel_ausgeloest",
                               "durch_ereignisse_bestaetigt", "unbekannt") for i in items)
    assert "nicht zuverlässige Erkennung" in coverage.json()["note"]


@pytest.mark.phase11
def test_recommendations_are_data_based_and_status_is_audited(client, admin_headers):
    r = client.post("/api/intelligence/recommendations/refresh", headers=admin_headers)
    assert r.status_code == 200, r.text
    items = r.json()["items"]
    assert any(i["category"] == "vulnerability" for i in items)
    with db.session() as con:
        rec = db.one(con, "SELECT id,rec_uid FROM security_recommendations WHERE source='automatic' "
                          "ORDER BY id DESC LIMIT 1")
    changed = client.post(f"/api/intelligence/recommendations/{rec['id']}/status",
                          headers=admin_headers, json={"status": "in Bearbeitung", "reason": "PHASE11-TEST"})
    assert changed.status_code == 200, changed.text
    with db.session() as con:
        assert db.one(con, "SELECT status FROM security_recommendations WHERE id=?", (rec["id"],))["status"] == \
            "in Bearbeitung"
        assert db.one(con, "SELECT COUNT(*) n FROM audit_log WHERE action='recommendation_status_changed' "
                           "AND entity_id=?", (rec["rec_uid"],))["n"] >= 1


@pytest.mark.phase11
def test_correlations_require_multiple_signals(client, admin_headers):
    r = client.post("/api/intelligence/correlations/run?window_minutes=1440", headers=admin_headers)
    assert r.status_code == 200, r.text
    items = r.json()["items"]
    assert all(len(i["evidence"]["factors"]) >= 2 for i in items)
    listed = client.get("/api/intelligence/correlations", headers=admin_headers)
    assert listed.status_code == 200
    assert listed.json()["items"]


@pytest.mark.phase11
def test_risk_case_lifecycle_is_audited_and_reversible(client, admin_headers):
    created = client.post("/api/intelligence/risk-cases", headers=admin_headers,
                          json={"title": "PHASE11 Risk Case", "description": "Testfall",
                                "owner": "phase11-owner", "priority": "Zeitnah"})
    assert created.status_code == 201, created.text
    case_id = created.json()["id"]
    uid = created.json()["case_uid"]
    linked = client.post(f"/api/intelligence/risk-cases/{case_id}/link", headers=admin_headers,
                         json={"link_type": "risiko", "ref_module": "risk_assessments", "ref_id": "PHASE11"})
    assert linked.status_code == 201
    commented = client.post(f"/api/intelligence/risk-cases/{case_id}/comment", headers=admin_headers,
                            json={"comment": "PHASE11-TEST Kommentar"})
    assert commented.status_code == 201
    closed = client.post(f"/api/intelligence/risk-cases/{case_id}/status", headers=admin_headers,
                         json={"status": "Geschlossen", "reason": "PHASE11-TEST Abschluss"})
    assert closed.status_code == 200, closed.text
    reopened = client.post(f"/api/intelligence/risk-cases/{case_id}/status", headers=admin_headers,
                           json={"status": "Analyse", "reason": "PHASE11-TEST erneut geöffnet"})
    assert reopened.status_code == 200
    detail = client.get(f"/api/intelligence/risk-cases/{case_id}", headers=admin_headers)
    assert detail.status_code == 200
    assert len(detail.json()["links"]) >= 1
    assert len(detail.json()["actions"]) >= 4
    with db.session() as con:
        assert db.one(con, "SELECT COUNT(*) n FROM audit_log WHERE entity=? AND entity_id=?",
                      ("intelligence", uid))["n"] >= 4


@pytest.mark.phase11
def test_risk_case_closure_requires_reason(client, admin_headers):
    created = client.post("/api/intelligence/risk-cases", headers=admin_headers,
                          json={"title": "PHASE11 Reason Required", "priority": "Beobachten"})
    case_id = created.json()["id"]
    rejected = client.post(f"/api/intelligence/risk-cases/{case_id}/status", headers=admin_headers,
                           json={"status": "Geschlossen", "reason": ""})
    assert rejected.status_code == 400


@pytest.mark.phase11
def test_risk_acceptance_needs_approver_and_is_audited(client, admin_headers):
    created = client.post("/api/intelligence/risk-cases", headers=admin_headers,
                          json={"title": "PHASE11 Akzeptanz", "priority": "Beobachten"})
    case_id = created.json()["id"]
    r = client.post(f"/api/intelligence/risk-cases/{case_id}/accept", headers=admin_headers,
                    json={"reason": "PHASE11-TEST Risikoakzeptanz", "approver": "PHASE11-APPROVER",
                          "expires_at": "2027-01-01"})
    assert r.status_code == 200, r.text
    with db.session() as con:
        row = db.one(con, "SELECT status,closure_reason FROM risk_cases WHERE id=?", (case_id,))
        assert row["status"] == "Akzeptiert"
        assert "PHASE11-APPROVER" in row["closure_reason"]
        assert db.one(con, "SELECT COUNT(*) n FROM audit_log WHERE action='risk_accepted' "
                           "AND detail LIKE '%PHASE11-APPROVER%'")["n"] >= 1


@pytest.mark.phase11
def test_config_changes_are_bounded_and_audited(client, admin_headers):
    old = client.get("/api/intelligence/config", headers=admin_headers)
    assert old.status_code == 200
    current = next(i["value"] for i in old.json()["items"] if i["key"] == "risk.weight.vulnerability")
    r = client.put("/api/intelligence/config/risk.weight.vulnerability", headers=admin_headers,
                   json={"value": "13.5"})
    assert r.status_code == 200, r.text
    invalid = client.put("/api/intelligence/config/risk.weight.vulnerability", headers=admin_headers,
                         json={"value": "999"})
    assert invalid.status_code == 400
    unknown = client.put("/api/intelligence/config/not.a.key", headers=admin_headers, json={"value": "1"})
    assert unknown.status_code == 404
    restore = client.put("/api/intelligence/config/risk.weight.vulnerability", headers=admin_headers,
                         json={"value": current})
    assert restore.status_code == 200
    with db.session() as con:
        assert db.one(con, "SELECT COUNT(*) n FROM audit_log WHERE action='risk_config_updated' "
                           "AND entity_id='risk.weight.vulnerability'")["n"] >= 2


@pytest.mark.phase11
def test_executive_and_asset_intelligence_return_real_data(client, admin_headers):
    ex = client.get("/api/intelligence/executive", headers=admin_headers)
    assert ex.status_code == 200, ex.text
    assert "security_score" in ex.json()
    asset = client.get("/api/intelligence/assets/PHASE11-ASSET-1", headers=admin_headers)
    assert asset.status_code == 200, asset.text
    data = asset.json()
    assert data["asset"]["name"] == "phase11-web-01"
    assert any(r["type"] == "schwachstelle" for r in data["relations"])
    missing = client.get("/api/intelligence/assets/PHASE11-NOT-THERE", headers=admin_headers)
    assert missing.status_code == 404


@pytest.mark.phase11
def test_export_formats_are_authenticated_and_audited(client, admin_headers):
    for fmt in ("json", "csv", "pdf"):
        r = client.post(f"/api/intelligence/reports/export?format={fmt}&period_days=30",
                        headers=admin_headers)
        assert r.status_code == 200, r.text
        assert len(r.content) > 20
    with db.session() as con:
        assert db.one(con, "SELECT COUNT(*) n FROM audit_log WHERE action='intelligence_report_exported'")["n"] >= 3


@pytest.mark.phase11
def test_rbac_denies_write_without_permission(client, admin_headers):
    # Ungültiger Token und fehlender Token müssen serverseitig abgewiesen werden.
    cookies = dict(client.cookies)
    client.cookies.clear()
    try:
        denied = client.post("/api/intelligence/recalculate",
                             headers={"Authorization": "Bearer invalid"})
        assert denied.status_code in (401, 403)
        no_token = client.get("/api/intelligence/dashboard")
        assert no_token.status_code in (401, 403)
    finally:
        client.cookies.update(cookies)


@pytest.mark.phase11
def test_read_only_role_cannot_mutate_intelligence(client, admin_headers):
    username = "phase11-readonly"
    with db.session(write=True) as con:
        existing = db.one(con, "SELECT id FROM users WHERE username=?", (username,))
        if not existing:
            from soc.security import hash_password
            pwd, enc = hash_password("Phase11Read0nly!")
            con.execute("INSERT INTO users(username,password_hash,salt,role,status,active,created_at) "
                        "VALUES(?,?,?,'read_only','active',1,?)", (username, enc, pwd, db.now()))
    login = client.post("/api/auth/login", json={"username": username, "password": "Phase11Read0nly!"})
    assert login.status_code == 200, login.text
    headers = {"Authorization": "Bearer " + login.json()["token"]}
    assert client.get("/api/intelligence/dashboard", headers=headers).status_code == 200
    assert client.post("/api/intelligence/recalculate", headers=headers).status_code == 403
    assert client.post("/api/intelligence/risk-cases", headers=headers,
                       json={"title": "PHASE11 forbidden"}).status_code == 403
