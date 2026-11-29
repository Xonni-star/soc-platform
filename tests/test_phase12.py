"""Phase 12 – Governance, Compliance und Audit.

Alle Tests verwenden ausschließlich das isolierte SOC_DATA_DIR aus conftest.py
und eindeutige PHASE12-* Marker. Es werden keine Konformität, Zertifizierung
oder externe Prüfergebnisse simuliert. Produktive Daten unter data/ bleiben
unberührt.
"""
from __future__ import annotations

import pytest

from soc import db, governance


@pytest.mark.phase12
def test_schema_v12_is_idempotent_and_seeds_real_frameworks():
    db.init_db()
    db.init_db()
    with db.session() as con:
        version = int(db.one(con, "SELECT value FROM schema_meta WHERE key='version'")["value"])
        assert version >= 12
        assert db.one(con, "SELECT COUNT(*) n FROM compliance_frameworks WHERE active=1")["n"] >= 5
        assert db.one(con, "SELECT COUNT(*) n FROM compliance_controls WHERE active=1")["n"] >= 27
        assert db.one(con, "SELECT COUNT(*) n FROM control_crosswalks")["n"] >= 20
        assert db.one(con, "SELECT COUNT(*) n FROM compliance_policies WHERE source='security_policies'")["n"] >= 1
        for table in ("control_evidence", "control_assessments", "compliance_audits", "audit_findings",
                      "remediation_tasks", "compliance_monitoring", "compliance_calendar", "compliance_reports"):
            assert db.one(con, f"SELECT COUNT(*) n FROM {table}")["n"] >= 0
        assert db.one(con, "SELECT id FROM compliance_frameworks WHERE id='iso27001'")["id"] == "iso27001"
        assert db.one(con, "SELECT id FROM compliance_controls WHERE id='ISO-A.5.15'")["id"] == "ISO-A.5.15"


@pytest.mark.phase12
def test_control_without_verified_check_remains_unknown():
    control_id = "PHASE12-UNKNOWN-CONTROL"
    with db.session(write=True) as con:
        con.execute("INSERT OR REPLACE INTO compliance_controls(id,framework_id,code,title,description,"
                    "category,check_key,owner,frequency_days,active,system,created_at,updated_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?,1,1,?,?)",
                    (control_id, "iso27001", "PHASE12-U", "Nachweis nicht verfügbar",
                     "Phase-12-Test: kein automatisierter Nachweis", "Test", "not_available_check",
                     "phase12-owner", 90, db.now(), db.now()))
        result = [x for x in governance.evaluate_controls(con, "iso27001")
                  if x["control_id"] == control_id]
        assert len(result) == 1
        assert result[0]["status"] == "unknown"
        assert result[0]["score"] == 0
        assert result[0]["method"] == "unavailable"
        assert any("Kein automatisierter Nachweis" in x for x in result[0]["limitations"])


@pytest.mark.phase12
def test_control_evaluation_uses_real_data_and_is_audited(client, admin_headers):
    r = client.post("/api/governance/controls/evaluate", headers=admin_headers,
                    json={"framework_id": "iso27001"})
    assert r.status_code == 200, r.text
    items = r.json()["items"]
    assert items
    assert all(i["status"] in governance.ASSESSMENT_STATUSES for i in items)
    assert all(0 <= i["score"] <= 100 for i in items)
    assert all(isinstance(i["evidence"], list) and isinstance(i["limitations"], list) for i in items)
    with db.session() as con:
        row = db.one(con, "SELECT assessment_uid FROM control_assessments WHERE control_id=? "
                          "ORDER BY id DESC LIMIT 1", ("ISO-A.5.15",))
        assert row
        assert db.one(con, "SELECT COUNT(*) n FROM audit_log WHERE action='compliance_controls_evaluated' "
                           "AND entity_id='iso27001' AND actor_id IS NOT NULL")["n"] >= 1
    detail = client.get(f"/api/governance/controls/{row['assessment_uid']}", headers=admin_headers)
    assert detail.status_code == 404  # Die Detailroute erwartet die Control-ID, nicht die Assessment-UID.
    detail = client.get("/api/governance/controls/ISO-A.5.15", headers=admin_headers)
    assert detail.status_code == 200, detail.text
    assert detail.json()["assessments"]


@pytest.mark.phase12
def test_evidence_must_reference_an_existing_soc_object(client, admin_headers):
    r = client.post("/api/governance/evidence", headers=admin_headers, json={
        "control_id": "ISO-A.5.15", "source_module": "roles", "source_ref": "soc_admin",
        "title": "PHASE12 Rollenachweis", "detail": "PHASE12-TEST"})
    assert r.status_code == 201, r.text
    uid = r.json()["evidence_uid"]
    missing = client.post("/api/governance/evidence", headers=admin_headers, json={
        "control_id": "ISO-A.5.15", "source_module": "roles", "source_ref": "PHASE12-DOES-NOT-EXIST"})
    assert missing.status_code == 404
    listed = client.get("/api/governance/evidence?control_id=ISO-A.5.15", headers=admin_headers)
    assert listed.status_code == 200
    assert any(e["evidence_uid"] == uid for e in listed.json()["items"])
    with db.session() as con:
        assert db.one(con, "SELECT COUNT(*) n FROM audit_log WHERE action='compliance_evidence_added' "
                           "AND entity_id=?", (uid,))["n"] == 1


@pytest.mark.phase12
def test_policy_creation_needs_explicit_approval(client, admin_headers):
    created = client.post("/api/governance/policies", headers=admin_headers, json={
        "title": "PHASE12 Richtlinie", "scope": "ISMS", "version": "1.0",
        "owner": "phase12-owner", "review_due": "2027-02-01", "content": "PHASE12-TEST Richtlinientext"})
    assert created.status_code == 201, created.text
    uid = created.json()["policy_uid"]
    assert created.json()["status"] == "Entwurf"
    with db.session() as con:
        policy_id = db.one(con, "SELECT id FROM compliance_policies WHERE policy_uid=?", (uid,))["id"]
    rejected = client.post(f"/api/governance/policies/{policy_id}/approve", headers=admin_headers,
                           json={"reason": ""})
    assert rejected.status_code == 422
    approved = client.post(f"/api/governance/policies/{policy_id}/approve", headers=admin_headers,
                           json={"reason": "PHASE12-TEST Freigabe", "approver": "PHASE12-APPROVER"})
    assert approved.status_code == 200, approved.text
    with db.session() as con:
        row = db.one(con, "SELECT * FROM compliance_policies WHERE id=?", (policy_id,))
        assert row["status"] == "Genehmigt"
        assert row["approved_by"] == "PHASE12-APPROVER"
        assert row["approved_at"]
        assert db.one(con, "SELECT COUNT(*) n FROM audit_log WHERE action='compliance_policy_approved' "
                           "AND entity_id=? AND detail LIKE '%PHASE12-APPROVER%'", (uid,))["n"] >= 1


@pytest.mark.phase12
def test_audit_finding_and_remediation_lifecycle(client, admin_headers):
    audit = client.post("/api/governance/audits", headers=admin_headers, json={
        "title": "PHASE12 Audit", "framework_id": "iso27001", "scope": "PHASE12-TEST",
        "auditor": "PHASE12-AUDITOR", "due_at": "2027-03-01"})
    assert audit.status_code == 201, audit.text
    audit_uid = audit.json()["audit_uid"]
    with db.session() as con:
        audit_id = db.one(con, "SELECT id FROM compliance_audits WHERE audit_uid=?", (audit_uid,))["id"]
    finding = client.post("/api/governance/findings", headers=admin_headers, json={
        "audit_id": audit_id, "control_id": "ISO-A.5.15", "title": "PHASE12 Finding",
        "description": "PHASE12-TEST Feststellung", "severity": "high",
        "owner": "phase12-owner", "due_at": "2027-03-15"})
    assert finding.status_code == 201, finding.text
    finding_uid = finding.json()["finding_uid"]
    with db.session() as con:
        finding_id = db.one(con, "SELECT id FROM audit_findings WHERE finding_uid=?", (finding_uid,))["id"]
    remediation = client.post("/api/governance/remediation", headers=admin_headers, json={
        "finding_id": finding_id, "title": "PHASE12 Maßnahme", "owner": "phase12-owner",
        "due_at": "2027-03-20", "priority": "hoch", "measures": "PHASE12-TEST Maßnahme"})
    assert remediation.status_code == 201, remediation.text
    task_uid = remediation.json()["task_uid"]

    bad_finding = client.post(f"/api/governance/findings/{finding_id}/status", headers=admin_headers,
                              json={"status": "geschlossen", "reason": ""})
    assert bad_finding.status_code == 400
    bad_task = client.post("/api/governance/remediation/0/status", headers=admin_headers,
                           json={"status": "abgeschlossen", "reason": "PHASE12-TEST"})
    assert bad_task.status_code == 404

    with db.session() as con:
        task_id = db.one(con, "SELECT id FROM remediation_tasks WHERE task_uid=?", (task_uid,))["id"]
    closed_task = client.post(f"/api/governance/remediation/{task_id}/status", headers=admin_headers,
                              json={"status": "abgeschlossen", "reason": "PHASE12-TEST Maßnahme abgeschlossen"})
    assert closed_task.status_code == 200, closed_task.text
    closed_finding = client.post(f"/api/governance/findings/{finding_id}/status", headers=admin_headers,
                                 json={"status": "geschlossen", "reason": "PHASE12-TEST Finding geschlossen"})
    assert closed_finding.status_code == 200, closed_finding.text
    closed_audit = client.post(f"/api/governance/audits/{audit_id}/status", headers=admin_headers,
                               json={"status": "Abgeschlossen", "reason": "PHASE12-TEST Audit abgeschlossen"})
    assert closed_audit.status_code == 200, closed_audit.text
    with db.session() as con:
        assert db.one(con, "SELECT status,completed_at FROM remediation_tasks WHERE id=?", (task_id,))["status"] == "abgeschlossen"
        assert db.one(con, "SELECT status FROM audit_findings WHERE id=?", (finding_id,))["status"] == "geschlossen"
        assert db.one(con, "SELECT status FROM compliance_audits WHERE id=?", (audit_id,))["status"] == "Abgeschlossen"
        for action in ("compliance_audit_created", "compliance_finding_created",
                       "compliance_remediation_created", "compliance_finding_status_changed",
                       "compliance_remediation_status_changed", "compliance_audit_status_changed"):
            assert db.one(con, "SELECT COUNT(*) n FROM audit_log WHERE action=? AND actor_id IS NOT NULL",
                          (action,))["n"] >= 1


@pytest.mark.phase12
def test_monitoring_and_calendar_are_derived_from_real_records(client, admin_headers):
    run = client.post("/api/governance/monitoring/run", headers=admin_headers,
                      json={"framework_id": "iso27001"})
    assert run.status_code == 200, run.text
    assert run.json()["count"] >= 1
    listed = client.get("/api/governance/monitoring", headers=admin_headers)
    assert listed.status_code == 200
    assert listed.json()["items"]
    first = client.post("/api/governance/calendar/refresh", headers=admin_headers)
    second = client.post("/api/governance/calendar/refresh", headers=admin_headers)
    assert first.status_code == 200 and second.status_code == 200
    cal = client.get("/api/governance/calendar", headers=admin_headers)
    assert cal.status_code == 200
    entries = cal.json()["items"]
    assert any(e["event_type"] in ("policy", "audit", "finding", "remediation") for e in entries)
    with db.session() as con:
        assert db.one(con, "SELECT COUNT(*) n FROM audit_log WHERE action='compliance_monitoring_run'")["n"] >= 1
        assert db.one(con, "SELECT COUNT(*) n FROM audit_log WHERE action='compliance_calendar_refreshed'")["n"] >= 2


@pytest.mark.phase12
def test_crosswalks_refresh_is_idempotent(client, admin_headers):
    first = client.post("/api/governance/crosswalks/refresh", headers=admin_headers)
    second = client.post("/api/governance/crosswalks/refresh", headers=admin_headers)
    assert first.status_code == 200 and second.status_code == 200
    assert second.json()["added"] == 0
    listed = client.get("/api/governance/crosswalks", headers=admin_headers)
    assert listed.status_code == 200
    assert any(c["relation"] == "equivalent_check" for c in listed.json()["items"])


@pytest.mark.phase12
def test_dashboard_explicitly_denies_compliance_confirmation(client, admin_headers):
    r = client.get("/api/governance/dashboard", headers=admin_headers)
    assert r.status_code == 200, r.text
    data = r.json()
    assert "Keine Compliance-Bestätigung" in data["statement"]
    assert 0 <= data["score"] <= 100
    assert set(governance.ASSESSMENT_STATUSES).issubset(set(data["counts"]))
    assert data["model_version"] == governance.MODEL_VERSION
    assert len(data["frameworks"]) >= 5


@pytest.mark.phase12
def test_export_formats_are_authenticated_and_audited(client, admin_headers):
    for fmt, prefix in (("json", b"{"), ("csv", "\ufeff".encode()), ("pdf", b"%PDF")):
        r = client.post(f"/api/governance/reports/export?format={fmt}&period_days=30",
                        headers=admin_headers)
        assert r.status_code == 200, r.text
        assert r.content.startswith(prefix), (fmt, r.content[:20])
        assert len(r.content) > 20
    invalid = client.post("/api/governance/reports/export?format=xlsx", headers=admin_headers)
    assert invalid.status_code == 400
    with db.session() as con:
        assert db.one(con, "SELECT COUNT(*) n FROM audit_log WHERE action='compliance_report_exported'")["n"] >= 3
        assert db.one(con, "SELECT COUNT(*) n FROM compliance_reports WHERE created_by IS NOT NULL")["n"] >= 3


@pytest.mark.phase12
def test_invalid_statuses_are_rejected(client, admin_headers):
    assert client.post("/api/governance/audits/999/status", headers=admin_headers,
                       json={"status": "Unbekannt", "reason": "PHASE12-TEST"}).status_code == 400
    assert client.post("/api/governance/findings/999/status", headers=admin_headers,
                       json={"status": "Unbekannt", "reason": "PHASE12-TEST"}).status_code == 400
    assert client.post("/api/governance/remediation/999/status", headers=admin_headers,
                       json={"status": "Unbekannt", "reason": "PHASE12-TEST"}).status_code == 400
    assert client.post("/api/governance/findings", headers=admin_headers,
                       json={"audit_id": 999, "title": "PHASE12 invalid", "severity": "unknown"}).status_code == 400


@pytest.mark.phase12
def test_rbac_denies_unauthenticated_and_read_only_mutations(client, admin_headers):
    # Session-Cookies temporär entfernen, aber alle Einträge (auch mehrere
    # Domains aus vorherigen Test-Logins) exakt wiederherstellen.
    saved = [(c.name, c.value, c.domain, c.path) for c in client.cookies.jar]
    client.cookies.clear()
    try:
        assert client.get("/api/governance/dashboard").status_code in (401, 403)
        assert client.post("/api/governance/controls/evaluate",
                           headers={"Authorization": "Bearer invalid"}, json={}).status_code in (401, 403)
    finally:
        for name, value, domain, path in saved:
            client.cookies.set(name, value, domain=domain, path=path)

    username = "phase12-readonly"
    with db.session(write=True) as con:
        if not db.one(con, "SELECT id FROM users WHERE username=?", (username,)):
            from soc.security import hash_password
            password, encoded = hash_password("Phase12Read0nly!")
            con.execute("INSERT INTO users(username,password_hash,salt,role,status,active,created_at) "
                        "VALUES(?,?,?,'read_only','active',1,?)", (username, encoded, password, db.now()))
    login = client.post("/api/auth/login", json={"username": username, "password": "Phase12Read0nly!"})
    assert login.status_code == 200, login.text
    headers = {"Authorization": "Bearer " + login.json()["token"]}
    assert client.get("/api/governance/dashboard", headers=headers).status_code == 403
    assert client.post("/api/governance/controls/evaluate", headers=headers, json={}).status_code == 403
    assert client.post("/api/governance/audits", headers=headers,
                       json={"title": "PHASE12 forbidden"}).status_code == 403
    assert client.post("/api/governance/policies/1/approve", headers=headers,
                       json={"reason": "PHASE12 forbidden"}).status_code == 403
