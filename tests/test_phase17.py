"""Phase 17 – digitales Forensiksystem mit Beweiskette und echter Integrität.

Alle Daten liegen im isolierten ``SOC_DATA_DIR`` aus conftest.py und tragen
eindeutige ``PHASE17-*``-Marker. Es werden keine externen Systeme, keine KI und
keine echten Dateien außerhalb des Forensikverzeichnisses verwendet.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from soc import config, db, forensics

ROOT = Path(__file__).resolve().parents[1]

FORENSICS_PATHS = (
    "/api/forensics/overview", "/api/forensics/cases", "/api/forensics/evidence",
    "/api/forensics/verifications", "/api/forensics/custody", "/api/forensics/analyses",
    "/api/forensics/findings", "/api/forensics/artifacts", "/api/forensics/timeline",
    "/api/forensics/holds", "/api/forensics/linked/alerts", "/api/forensics/linked/incidents",
    "/api/forensics/search", "/api/forensics/reports", "/api/forensics/exports",
    "/api/forensics/audit", "/api/forensics/settings",
)

FORENSICS_VIEWS = (
    "forensics-dashboard", "forensics-cases", "forensics-evidence", "forensics-verifications",
    "forensics-integrity", "forensics-custody", "forensics-analysis", "forensics-metadata",
    "forensics-findings", "forensics-artifacts", "forensics-timeline", "forensics-correlation",
    "forensics-holds", "forensics-alerts", "forensics-incidents", "forensics-search",
    "forensics-reports", "forensics-exports", "forensics-audit", "forensics-settings",
)


@pytest.fixture(scope="module")
def p17_read_only_headers(client, admin_headers):
    username = "phase17-readonly"
    password = "Phase17ReadOnly!"
    created = client.post("/api/admin/users", headers=admin_headers, json={
        "username": username, "password": password, "role": "read_only",
        "roles": [], "full_name": "PHASE17 Leser"})
    assert created.status_code in (201, 200, 409), created.text
    login = client.post("/api/auth/login", json={"username": username, "password": password})
    assert login.status_code == 200, login.text
    return {"Authorization": "Bearer " + login.json()["token"]}


@pytest.fixture(scope="module")
def p17_case(client, admin_headers):
    created = client.post("/api/forensics/cases", headers=admin_headers, json={
        "title": "PHASE17-TEST Forensischer Fall", "description": "isolierter Testfall",
        "case_type": "intrusion", "priority": "high", "incident_id": None,
        "lead": "phase17", "reason": "PHASE17-TEST Fallanlage"})
    assert created.status_code == 200, created.text
    data = created.json()
    assert data["case_uid"].startswith("PHASE17-CASE-")
    return data


@pytest.fixture(scope="module")
def p17_event(client, admin_headers, p17_case):
    """Echter Datenbanksatz als Quelle für die Beweiserhebung."""
    uid = "PHASE17-EVENT-0001"
    with db.session(write=True) as con:
        existing = db.one(con, "SELECT id FROM events WHERE event_uid=?", (uid,))
        if not existing:
            con.execute("INSERT INTO events(event_uid,ts,received_at,source,event_type,severity,title,description,"
                        "src_ip,host_name) VALUES(?,?,?,?,?,?,?,?,?,?)",
                        (uid, "2026-11-29T10:00:00+00:00", "2026-11-29T10:00:02+00:00",
                         "phase17-test", "sim_phase17_marker", "high", "PHASE17 Testmarker",
                         "harmloser synthetischer Datensatz 198.51.100.77", "198.51.100.77", "range-phase17"))
            event_id = int(con.execute("SELECT last_insert_rowid()").fetchone()[0])
            con.execute("INSERT INTO alerts(alert_uid,ts,event_id,rule_id,title,severity,reason,"
                        "correlation_id) VALUES(?,?,?,?,?,?,?,?)",
                        ("PHASE17-ALERT-0001", "2026-11-29T10:00:05+00:00", event_id, "PHASE17-RULE",
                         "PHASE17 Testalarm", "high", "PHASE17-TEST", "PHASE17-TEST"))
        else:
            event_id = int(existing["id"])
        incident_uid = "PHASE17-INCIDENT-0001"
        incident = db.one(con, "SELECT id FROM incidents WHERE incident_uid=?", (incident_uid,))
        if not incident:
            con.execute("INSERT INTO incidents(incident_uid,title,description,severity,status,detected_at,"
                        "created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)",
                        (incident_uid, "PHASE17 Testincident", "PHASE17-TEST", "high", "Neu",
                         "2026-11-29T10:00:00+00:00", "2026-11-29T10:00:00+00:00",
                         "2026-11-29T10:00:00+00:00"))
            incident_id = int(con.execute("SELECT last_insert_rowid()").fetchone()[0])
        else:
            incident_id = int(incident["id"])
        con.execute("INSERT OR IGNORE INTO incident_events(incident_id,event_id) VALUES(?,?)",
                    (incident_id, event_id))
        con.execute("UPDATE p17_cases SET incident_id=? WHERE case_uid=?",
                    (incident_id, p17_case["case_uid"]))
    return {"event_uid": uid, "event_id": event_id, "incident_id": incident_id}


def _audit(action: str) -> list[dict]:
    with db.session() as con:
        rows = db.rows(con, "SELECT * FROM audit_log WHERE action=? ORDER BY id DESC", (action,))
    return [json.loads(r["detail"] or "{}") for r in rows]


@pytest.mark.phase17
def test_schema_v17_is_additive_and_idempotent():
    db.init_db()
    db.init_db()
    with db.session() as con:
        assert int(db.one(con, "SELECT value FROM schema_meta WHERE key='version'")["value"]) >= 17
        for table in ("p17_cases", "p17_evidence", "p17_custody_events", "p17_verifications",
                      "p17_analyses", "p17_findings", "p17_artifacts", "p17_timeline",
                      "p17_legal_holds", "p17_reports", "p17_exports", "p17_settings",
                      "p17_audit_events"):
            assert db.one(con, f"SELECT COUNT(*) n FROM {table}")["n"] >= 0
        assert db.one(con, "SELECT value FROM p17_settings WHERE key='forensics.hash_algorithm'")["value"] == "sha-256"


@pytest.mark.phase17
def test_openapi_contains_complete_forensics_api(client, admin_headers):
    schema = client.get("/openapi.json", headers=admin_headers)
    assert schema.status_code == 200, schema.text
    paths = schema.json()["paths"]
    for path in FORENSICS_PATHS:
        assert path in paths, path
    assert "/api/forensics/cases/{case_uid}/acquire" in paths
    assert "/api/forensics/evidence/{evidence_uid}/verify" in paths
    assert "/api/forensics/reports/{report_uid}/download" in paths


@pytest.mark.phase17
def test_all_forensics_endpoints_require_authentication(client):
    saved = list(client.cookies.jar)
    client.cookies.clear()
    try:
        for path in FORENSICS_PATHS:
            assert client.get(path).status_code in (401, 403), path
        assert client.post("/api/forensics/cases", json={"title": "x"}).status_code in (401, 403)
    finally:
        for cookie in saved:
            client.cookies.set(cookie.name, cookie.value, domain=cookie.domain, path=cookie.path)


@pytest.mark.phase17
def test_read_only_can_view_but_cannot_mutate(client, p17_read_only_headers):
    for path in ("/api/forensics/overview", "/api/forensics/cases", "/api/forensics/evidence",
                 "/api/forensics/audit"):
        assert client.get(path, headers=p17_read_only_headers).status_code == 200, path
    denied = [
        client.post("/api/forensics/cases", headers=p17_read_only_headers,
                    json={"title": "PHASE17 illegal"}),
        client.post("/api/forensics/evidence/verify-all", headers=p17_read_only_headers, json={}),
        client.post("/api/forensics/analyses?evidence_uid=x", headers=p17_read_only_headers,
                    json={"analysis_type": "metadata"}),
        client.post("/api/forensics/settings", headers=p17_read_only_headers, json={"updates": {}}),
    ]
    assert all(r.status_code == 403 for r in denied), [r.status_code for r in denied]


@pytest.mark.phase17
def test_case_creation_linked_to_real_incident_and_audited(client, admin_headers, p17_event):
    with db.session() as con:
        incident = db.one(con, "SELECT id FROM incidents WHERE incident_uid='PHASE17-INCIDENT-0001'")
    if not incident:
        pytest.skip("Incident-Fixture noch nicht angelegt")
    response = client.post("/api/forensics/cases", headers=admin_headers, json={
        "title": "PHASE17-TEST Incidentfall", "description": "Fall mit Incidentbezug",
        "case_type": "intrusion", "priority": "critical", "incident_id": incident["id"],
        "lead": "phase17", "reason": "PHASE17-TEST Verknüpfung"})
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["incident_id"] == incident["id"]
    assert data["case_uid"].startswith("PHASE17-CASE-")
    detail = _audit("forensics_case_created")[0]
    assert detail["reason"] == "PHASE17-TEST Verknüpfung"
    assert detail["new"]["incident_id"] == incident["id"]
    assert detail["old"] == {}
    update = client.patch("/api/forensics/cases/" + data["case_uid"], headers=admin_headers,
                          json={"updates": {"status": "in_progress", "priority": "medium"},
                                "reason": "PHASE17-TEST Status"})
    assert update.status_code == 200, update.text
    assert update.json()["status"] == "in_progress"
    assert _audit("forensics_case_updated")[0]["new"]["status"] == "in_progress"


@pytest.mark.phase17
def test_acquire_record_uses_canonical_hash_and_custody(client, admin_headers, p17_case, p17_event):
    response = client.post("/api/forensics/cases/" + p17_case["case_uid"] + "/acquire",
                           headers=admin_headers, json={
                               "source_type": "event", "source_ref": p17_event["event_uid"],
                               "reason": "PHASE17-TEST Beweiserhebung"})
    assert response.status_code == 200, response.text
    evidence = response.json()
    assert evidence["evidence_uid"].startswith("PHASE17-EVD-")
    assert evidence["hash_status"] == "verified"
    assert evidence["source_ref"] == p17_event["event_uid"]
    with db.session() as con:
        row = db.one(con, "SELECT * FROM p17_evidence WHERE evidence_uid=?", (evidence["evidence_uid"],))
        record = json.loads(row["payload"])["record"]
        expected = hashlib.sha256(forensics._canonical(record)).hexdigest()
        assert expected == row["hash_sha256"]
        custody = db.rows(con, "SELECT * FROM p17_custody_events WHERE evidence_id=?", (row["id"],))
        assert custody and custody[0]["action"] == "acquired"
        assert custody[0]["hash_after"] == row["hash_sha256"]
        assert custody[0]["reason"] == "PHASE17-TEST Beweiserhebung"
    assert _audit("forensics_evidence_acquired")[0]["new"]["hash_sha256"] == expected
    assert evidence["evidence_uid"] in [x["evidence_uid"] for x in
                                        client.get("/api/forensics/evidence?limit=500",
                                                   headers=admin_headers).json()["items"]]


@pytest.mark.phase17
def test_collect_incident_creates_evidence_from_linked_records(client, admin_headers, p17_case, p17_event):
    response = client.post("/api/forensics/cases/" + p17_case["case_uid"] + "/collect-incident",
                           headers=admin_headers, json={
                               "incident_id": p17_event["incident_id"],
                               "reason": "PHASE17-TEST Incident-Sicherung"})
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["count"] >= 3
    with db.session() as con:
        for uid in data["evidence_uids"]:
            assert db.one(con, "SELECT id FROM p17_evidence WHERE evidence_uid=?", (uid,))
    assert client.post("/api/forensics/cases/" + p17_case["case_uid"] + "/collect-incident",
                       headers=admin_headers, json={"incident_id": 999999, "reason": "PHASE17-TEST"}).status_code == 404


@pytest.mark.phase17
def test_upload_is_safe_sanitized_and_hashed(client, admin_headers, p17_case):
    payload = b"PHASE17 synthetic content 192.0.2.44\n"
    response = client.post("/api/forensics/cases/" + p17_case["case_uid"] +
                           "/upload?reason=PHASE17-TEST%20Upload",
                           headers=admin_headers,
                           files={"file": ("../../outside.log", payload, "text/plain")})
    assert response.status_code == 200, response.text
    evidence = response.json()
    assert evidence["original_name"] == "outside.log"
    assert evidence["hash_sha256"] == hashlib.sha256(payload).hexdigest()
    with db.session() as con:
        row = db.one(con, "SELECT * FROM p17_evidence WHERE evidence_uid=?", (evidence["evidence_uid"],))
    path = (config.DATA_DIR / row["storage_path"]).resolve()
    assert config.FORENSICS_DIR.resolve() in path.parents
    assert path.read_bytes() == payload
    assert not (config.DATA_DIR / "outside.log").exists()
    assert client.post("/api/forensics/cases/" + p17_case["case_uid"] +
                       "/upload?reason=PHASE17-TEST", headers=admin_headers,
                       files={"file": ("evil.exe", b"MZ", "application/octet-stream")}).status_code == 400


@pytest.mark.phase17
def test_verify_detects_mismatch_and_verify_all(client, admin_headers, p17_case):
    upload = client.post("/api/forensics/cases/" + p17_case["case_uid"] +
                         "/upload?reason=PHASE17-TEST%20Integritaet", headers=admin_headers,
                         files={"file": ("integrity.log", b"PHASE17 original\n", "text/plain")})
    assert upload.status_code == 200, upload.text
    uid = upload.json()["evidence_uid"]
    ok = client.post("/api/forensics/evidence/" + uid + "/verify", headers=admin_headers,
                     json={"reason": "PHASE17-TEST Erstprüfung"})
    assert ok.status_code == 200 and ok.json()["outcome"] == "verified"
    with db.session() as con:
        row = db.one(con, "SELECT * FROM p17_evidence WHERE evidence_uid=?", (uid,))
        path = config.DATA_DIR / row["storage_path"]
        original = path.read_bytes()
        path.write_bytes(original + b"tampered\n")
    bad = client.post("/api/forensics/evidence/" + uid + "/verify", headers=admin_headers,
                      json={"reason": "PHASE17-TEST Manipulation"})
    assert bad.status_code == 200 and bad.json()["outcome"] == "mismatch"
    assert bad.json()["actual_hash"] != bad.json()["expected_hash"]
    with db.session() as con:
        assert db.one(con, "SELECT hash_status FROM p17_evidence WHERE evidence_uid=?",
                      (uid,))["hash_status"] == "mismatch"
        logs = db.rows(con, "SELECT * FROM p17_verifications WHERE evidence_id=(SELECT id FROM p17_evidence "
                            "WHERE evidence_uid=?) ORDER BY id", (uid,))
        assert [r["outcome"] for r in logs] == ["verified", "mismatch"]
    all_result = client.post("/api/forensics/evidence/verify-all", headers=admin_headers,
                             json={"reason": "PHASE17-TEST Gesamtprüfung"})
    assert all_result.status_code == 200, all_result.text
    assert all_result.json()["checked"] >= 5
    assert all_result.json()["mismatch"] >= 1
    assert client.get("/api/forensics/evidence?hash_status=mismatch",
                      headers=admin_headers).json()["items"]


@pytest.mark.phase17
def test_all_analysis_types_produce_real_findings_and_artifacts(client, admin_headers, p17_event):
    items = client.get("/api/forensics/evidence?limit=500", headers=admin_headers).json()["items"]
    event_evidence = next(e for e in items if e["source_ref"] == p17_event["event_uid"])
    uid = event_evidence["evidence_uid"]
    results = {}
    for kind in ("metadata", "indicators", "strings", "entropy", "timeline", "correlation"):
        response = client.post("/api/forensics/analyses?evidence_uid=" + uid, headers=admin_headers,
                               json={"analysis_type": kind, "reason": "PHASE17-TEST " + kind})
        assert response.status_code == 200, (kind, response.text)
        results[kind] = response.json()
        assert results[kind]["analysis_type"] == kind
        assert results[kind]["findings"] >= 1
    assert results["indicators"]["artifacts_created"] >= 1
    assert results["entropy"]["entropy_bits_per_byte"] >= 0
    assert results["timeline"]["timestamps"]
    assert len(client.get("/api/forensics/analyses?limit=500", headers=admin_headers).json()["items"]) >= 6
    assert client.get("/api/forensics/findings?limit=500", headers=admin_headers).json()["items"]
    assert client.post("/api/forensics/analyses?evidence_uid=" + uid, headers=admin_headers,
                       json={"analysis_type": "unknown", "reason": "PHASE17-TEST"}).status_code == 400


@pytest.mark.phase17
def test_correlation_finds_shared_artifact_across_evidence(client, admin_headers, p17_case):
    first = client.post("/api/forensics/cases/" + p17_case["case_uid"] + "/upload?reason=PHASE17-TEST%20Korr1",
                        headers=admin_headers, files={"file": ("corr1.log", b"host 198.51.100.99", "text/plain")})
    second = client.post("/api/forensics/cases/" + p17_case["case_uid"] + "/upload?reason=PHASE17-TEST%20Korr2",
                         headers=admin_headers, files={"file": ("corr2.log", b"same 198.51.100.99", "text/plain")})
    assert first.status_code == second.status_code == 200
    uids = [first.json()["evidence_uid"], second.json()["evidence_uid"]]
    for uid in uids:
        indicators = client.post("/api/forensics/analyses?evidence_uid=" + uid, headers=admin_headers,
                                 json={"analysis_type": "indicators", "reason": "PHASE17-TEST Indikatoren"})
        assert indicators.status_code == 200, indicators.text
    correlation = client.post("/api/forensics/analyses?evidence_uid=" + uids[0], headers=admin_headers,
                              json={"analysis_type": "correlation", "reason": "PHASE17-TEST Korrelation"})
    assert correlation.status_code == 200, correlation.text
    assert correlation.json()["match_count"] >= 1
    assert any(m["evidence_uid"] == uids[1] for m in correlation.json()["matches"])
    assert client.get("/api/forensics/artifacts?artifact_type=ipv4",
                      headers=admin_headers).json()["items"]


@pytest.mark.phase17
def test_timeline_legal_hold_and_custody_actions(client, admin_headers, p17_case):
    timeline = client.get("/api/forensics/timeline?case_uid=" + p17_case["case_uid"],
                          headers=admin_headers)
    assert timeline.status_code == 200 and timeline.json()["items"]
    evidence = client.get("/api/forensics/evidence?case_uid=" + p17_case["case_uid"] + "&limit=1",
                          headers=admin_headers).json()["items"][0]
    uid = evidence["evidence_uid"]
    transfer = client.post("/api/forensics/evidence/" + uid + "/transfer", headers=admin_headers,
                           json={"holder_to": "PHASE17 Analyst", "reason": "PHASE17-TEST Übergabe"})
    assert transfer.status_code == 200, transfer.text
    assert any(c["action"] == "transferred" for c in
               client.get("/api/forensics/custody?evidence_uid=" + uid,
                          headers=admin_headers).json()["items"])
    hold = client.post("/api/forensics/cases/" + p17_case["case_uid"] + "/holds", headers=admin_headers,
                       json={"evidence_uid": uid, "reason": "PHASE17-TEST Aufbewahrung"})
    assert hold.status_code == 200, hold.text
    hold_uid = hold.json()["hold_uid"]
    with db.session() as con:
        assert db.one(con, "SELECT legal_hold FROM p17_cases WHERE case_uid=?",
                      (p17_case["case_uid"],))["legal_hold"] == 1
    seal = client.patch("/api/forensics/evidence/" + uid + "/seal", headers=admin_headers,
                        json={"sealed": True, "reason": "PHASE17-TEST Siegel"})
    assert seal.status_code == 200 and seal.json()["sealed"] is True
    unseal = client.patch("/api/forensics/evidence/" + uid + "/seal", headers=admin_headers,
                          json={"sealed": False, "reason": "PHASE17-TEST Entsiegelung"})
    assert unseal.status_code == 400
    release = client.post("/api/forensics/holds/" + hold_uid + "/release", headers=admin_headers,
                          json={"reason": "PHASE17-TEST Freigabe"})
    assert release.status_code == 200 and release.json()["active"] is False
    assert client.post("/api/forensics/holds/" + hold_uid + "/release", headers=admin_headers,
                       json={"reason": "PHASE17-TEST erneut"}).status_code == 400
    unseal = client.patch("/api/forensics/evidence/" + uid + "/seal", headers=admin_headers,
                          json={"sealed": False, "reason": "PHASE17-TEST Entsiegelung"})
    assert unseal.status_code == 200 and unseal.json()["sealed"] is False
    assert any(h["hold_uid"] == hold_uid for h in
               client.get("/api/forensics/holds", headers=admin_headers).json()["items"])


@pytest.mark.phase17
def test_linked_alerts_incidents_and_search(client, admin_headers, p17_case, p17_event):
    alerts = client.get("/api/forensics/linked/alerts?case_uid=" + p17_case["case_uid"],
                        headers=admin_headers)
    incidents = client.get("/api/forensics/linked/incidents?case_uid=" + p17_case["case_uid"],
                           headers=admin_headers)
    assert alerts.status_code == 200 and incidents.status_code == 200
    assert any(a["alert_uid"] == "PHASE17-ALERT-0001" for a in alerts.json()["items"])
    assert any(i["incident_uid"] == "PHASE17-INCIDENT-0001" for i in incidents.json()["items"])
    found = client.get("/api/forensics/search?q=PHASE17-TEST", headers=admin_headers)
    assert found.status_code == 200, found.text
    assert found.json()["cases"]
    assert client.get("/api/forensics/search?q=x", headers=admin_headers).status_code == 400


@pytest.mark.phase17
def test_reports_and_exports_are_real_downloads(client, admin_headers, p17_case):
    created = client.post("/api/forensics/cases/" + p17_case["case_uid"] + "/reports",
                          headers=admin_headers, json={"format": "json", "reason": "PHASE17-TEST Bericht"})
    assert created.status_code == 200, created.text
    report_uid = created.json()["report_uid"]
    download = client.get("/api/forensics/reports/" + report_uid + "/download", headers=admin_headers)
    assert download.status_code == 200
    assert download.headers["content-type"].startswith("application/json")
    assert "PHASE17" in download.text
    csv_report = client.post("/api/forensics/cases/" + p17_case["case_uid"] + "/reports",
                             headers=admin_headers, json={"format": "csv", "reason": "PHASE17-TEST CSV"})
    assert csv_report.status_code == 200
    export = client.post("/api/forensics/cases/" + p17_case["case_uid"] + "/exports",
                         headers=admin_headers, json={"format": "csv", "reason": "PHASE17-TEST Export"})
    assert export.status_code == 200, export.text
    download_export = client.get("/api/forensics/exports/" + export.json()["export_uid"] + "/download",
                                 headers=admin_headers)
    assert download_export.status_code == 200
    assert download_export.headers["content-type"].startswith("text/csv")
    assert client.post("/api/forensics/cases/" + p17_case["case_uid"] + "/reports",
                       headers=admin_headers, json={"format": "exe", "reason": "PHASE17-TEST"}).status_code == 400
    assert client.get("/api/forensics/reports/unknown/download", headers=admin_headers).status_code == 404


@pytest.mark.phase17
def test_settings_allow_only_safe_limits_and_audit_changes(client, admin_headers):
    response = client.post("/api/forensics/settings", headers=admin_headers, json={
        "updates": {"forensics.retention_days": "180"}, "reason": "PHASE17-TEST Grenzwert"})
    assert response.status_code == 200, response.text
    assert any(i["value"] == "180" for i in response.json()["items"])
    assert _audit("forensics_settings_updated")[0]["new"]["items"][0]["old"] != "unbekannt"
    denied = client.post("/api/forensics/settings", headers=admin_headers, json={
        "updates": {"forensics.hash_algorithm": "md5"}, "reason": "PHASE17-TEST"})
    assert denied.status_code == 400
    with db.session() as con:
        assert db.one(con, "SELECT value FROM p17_settings WHERE key='forensics.hash_algorithm'")["value"] == "sha-256"
    assert config.FORENSICS_HASH_ALGORITHM == "sha-256"


@pytest.mark.phase17
def test_strict_models_and_explicit_not_found(client, admin_headers):
    bad = client.post("/api/forensics/cases", headers=admin_headers,
                      json={"title": "PHASE17", "unknown": True})
    assert bad.status_code == 422
    assert client.get("/api/forensics/cases/PHASE17-CASE-UNKNOWN", headers=admin_headers).status_code == 404
    assert client.get("/api/forensics/evidence/PHASE17-EVD-UNKNOWN", headers=admin_headers).status_code == 404
    closed = client.post("/api/forensics/cases", headers=admin_headers, json={
        "title": "PHASE17-TEST geschlossen", "reason": "PHASE17-TEST"})
    uid = closed.json()["case_uid"]
    client.patch("/api/forensics/cases/" + uid, headers=admin_headers,
                 json={"updates": {"status": "closed"}, "reason": "PHASE17-TEST"})
    denied = client.post("/api/forensics/cases/" + uid + "/acquire", headers=admin_headers,
                         json={"source_type": "event", "source_ref": "PHASE17-EVENT-0001",
                               "reason": "PHASE17-TEST"})
    assert denied.status_code == 400


@pytest.mark.phase17
def test_audit_has_central_and_forensic_chain(client, admin_headers):
    central = client.get("/api/audit?limit=1000", headers=admin_headers)
    assert central.status_code == 200
    assert any(a.get("action", "").startswith("forensics_") for a in central.json().get("items", []))
    chain = client.get("/api/forensics/audit?limit=200", headers=admin_headers).json()["items"]
    actions = {a["action"] for a in chain}
    for action in ("forensics_case_created", "forensics_evidence_acquired", "forensics_evidence_verified",
                   "forensics_custody_transferred", "forensics_analysis_created",
                   "forensics_legal_hold", "forensics_report_created", "forensics_export_created"):
        assert action in actions, action
    details = [json.loads(a["detail"] or "{}") for a in chain]
    assert all(d.get("reason") and "old" in d and "new" in d for d in details)


@pytest.mark.phase17
def test_frontend_contains_twenty_real_forensics_views():
    html = (ROOT / "static/index.html").read_text()
    js = (ROOT / "static/js/app.js").read_text()
    for view in FORENSICS_VIEWS:
        assert f'data-view="{view}"' in html, view
        assert f"'{view}':" in js, view
        assert f"VIEWS['{view}']" in js, view
        assert f"'{view}': 'forensics.view'" in js, view
    assert "SOC DIGITAL FORENSICS" in html
    assert "data-frn" in js
    assert "handleFrnClick" in js
