"""Phase 15 – SOC Quality Assurance, Reliability und Continuous Improvement.

Alle Tests laufen ausschließlich im isolierten ``SOC_DATA_DIR`` aus conftest.py
und verwenden eindeutige ``PHASE15-*``-Marker. Produktivdaten unter ``data/``
werden nicht verändert. Testläufe werden nie echt gestartet; der Runner wird
mit einer kontrollierten Fake-Popen geprüft.
"""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from soc import config, db, quality

ROOT = Path(__file__).resolve().parents[1]

QUALITY_PATHS = (
    "/api/quality/overview", "/api/quality/modules", "/api/quality/detection",
    "/api/quality/data", "/api/quality/integrations", "/api/quality/soar",
    "/api/quality/performance", "/api/quality/slo", "/api/quality/security",
    "/api/quality/ai/recommendations", "/api/quality/test/profiles",
    "/api/quality/test/cases", "/api/quality/test/runs", "/api/quality/issues",
    "/api/quality/rcas", "/api/quality/improvements", "/api/quality/changes",
    "/api/quality/reports", "/api/quality/settings",
)

QA_VIEWS = (
    "qa-dashboard", "qa-modules", "qa-tests", "qa-runner", "qa-detection",
    "qa-data", "qa-integrations", "qa-soar", "qa-performance", "qa-slo",
    "qa-issues", "qa-rca", "qa-improvements", "qa-changes", "qa-security",
    "qa-reports", "qa-settings",
)


@pytest.fixture(scope="module")
def p15_read_only_headers(client, admin_headers):
    username = "phase15-readonly"
    password = "Phase15ReadOnly!"
    created = client.post("/api/admin/users", headers=admin_headers, json={
        "username": username, "password": password, "role": "read_only",
        "roles": [], "full_name": "PHASE15 Leser"})
    assert created.status_code in (201, 200, 409), created.text
    login = client.post("/api/auth/login", json={"username": username, "password": password})
    assert login.status_code == 200, login.text
    return {"Authorization": "Bearer " + login.json()["token"]}


@pytest.fixture
def p15_alert_id():
    with db.session(write=True) as con:
        con.execute("INSERT INTO alerts(alert_uid,ts,rule_id,title,severity,status,reason) "
                    "VALUES(?,?,?,?,?,?,?)",
                    ("PHASE15-ALERT-1", db.now(), "PHASE15-RULE",
                     "PHASE15-TEST Alarm", "high", "new", "PHASE15-TEST"))
        row = db.one(con, "SELECT id FROM alerts WHERE alert_uid='PHASE15-ALERT-1'")
    return int(row["id"])


def _audits(action: str) -> list[dict]:
    with db.session() as con:
        rows = db.rows(con, "SELECT * FROM audit_log WHERE action=? ORDER BY id DESC", (action,))
    return [json.loads(row["detail"] or "{}") for row in rows]


@pytest.mark.phase15
def test_schema_v15_is_idempotent_and_contains_quality_tables():
    db.init_db()
    db.init_db()
    with db.session() as con:
        version = int(db.one(con, "SELECT value FROM schema_meta WHERE key='version'")["value"])
        assert version >= 15
        for table in ("quality_snapshots", "quality_test_runs", "quality_issues",
                      "quality_issue_events", "quality_rcas", "quality_improvements",
                      "quality_changes", "quality_detection_reviews",
                      "quality_slo_targets", "quality_slo_evaluations",
                      "quality_reports", "quality_settings"):
            assert db.one(con, f"SELECT COUNT(*) n FROM {table}")["n"] >= 0
        columns = {r["name"] for r in db.rows(con, "PRAGMA table_info(quality_reports)")}
        assert "content" in columns


@pytest.mark.phase15
def test_openapi_exposes_complete_quality_api(client, admin_headers):
    schema = client.get("/openapi.json", headers=admin_headers)
    assert schema.status_code == 200, schema.text
    paths = set(schema.json()["paths"])
    assert set(QUALITY_PATHS) <= paths
    assert "/api/quality/test/runs/{run_uid}/cancel" in paths
    assert "/api/quality/reports/{report_uid}/download" in paths


@pytest.mark.phase15
def test_all_quality_endpoints_require_authentication(client):
    saved = list(client.cookies.jar)
    client.cookies.clear()
    try:
        for path in QUALITY_PATHS:
            r = client.get(path)
            assert r.status_code in (401, 403), (path, r.status_code)
        assert client.post("/api/quality/test/runs",
                           json={"profile": "phase15"}).status_code in (401, 403)
    finally:
        for cookie in saved:
            client.cookies.set(cookie.name, cookie.value, domain=cookie.domain,
                               path=cookie.path)


@pytest.mark.phase15
def test_read_only_role_can_read_but_cannot_mutate_quality_data(
        client, p15_read_only_headers):
    h = p15_read_only_headers
    for path in ("/api/quality/overview", "/api/quality/modules",
                 "/api/quality/test/profiles", "/api/quality/issues",
                 "/api/quality/slo", "/api/quality/reports", "/api/quality/settings"):
        assert client.get(path, headers=h).status_code == 200, path
    denied = [
        client.post("/api/quality/test/runs", headers=h, json={"profile": "phase15"}),
        client.post("/api/quality/detection/reviews", headers=h,
                    json={"alert_id": 1, "verdict": "true_positive"}),
        client.post("/api/quality/issues", headers=h, json={"title": "PHASE15-DENIED"}),
        client.post("/api/quality/slo/targets", headers=h,
                    json={"name": "PHASE15-DENIED", "metric_key": "pipeline.latency_ms",
                          "target_value": 10}),
        client.post("/api/quality/settings", headers=h,
                    json={"updates": {"quality.dashboard.cache_seconds": 1}}),
        client.post("/api/quality/reports", headers=h, json={"kind": "overview"}),
    ]
    assert all(r.status_code == 403 for r in denied), [r.status_code for r in denied]


@pytest.mark.phase15
def test_overview_counts_match_real_database(client, admin_headers):
    r = client.get("/api/quality/overview", headers=admin_headers)
    assert r.status_code == 200, r.text
    data = r.json()
    with db.session() as con:
        expected = {
            "test_runs": db.one(con, "SELECT COUNT(*) n FROM quality_test_runs")["n"],
            "active_issues": db.one(con, "SELECT COUNT(*) n FROM quality_issues "
                                        "WHERE status IN ('open','in_progress')")["n"],
            "slo_targets": db.one(con, "SELECT COUNT(*) n FROM quality_slo_targets WHERE enabled=1")["n"],
            "detection_reviews": db.one(con, "SELECT COUNT(*) n FROM quality_detection_reviews")["n"],
        }
    for key, value in expected.items():
        assert data["counts"][key] == value, key
    assert isinstance(data["limitations"], list)
    assert data["generated_at"]


@pytest.mark.phase15
def test_module_scores_keep_unknown_states_explicit(client, admin_headers):
    r = client.get("/api/quality/modules", headers=admin_headers)
    assert r.status_code == 200, r.text
    items = r.json()["items"]
    assert len(items) >= 10
    for item in items:
        assert set(("module", "status", "reason", "value")) <= set(item)
        if item["value"] is None:
            assert item["status"] == "unbekannt"
            assert item["reason"]


@pytest.mark.phase15
def test_test_profiles_are_server_side_allowlist_only(client, admin_headers):
    r = client.get("/api/quality/test/profiles", headers=admin_headers)
    assert r.status_code == 200, r.text
    profiles = {p["id"]: p for p in r.json()["items"]}
    assert set(profiles) == {"phase15", "regression", "security", "full"}
    for p in profiles.values():
        assert p["isolated"] is True
        assert p["allow_custom_arguments"] is False
        assert p["marker"].startswith("PHASE15-")
        assert "--" not in p["command"]


@pytest.mark.phase15
def test_test_cases_detect_phase15_markers(client, admin_headers):
    r = client.get("/api/quality/test/cases", headers=admin_headers)
    assert r.status_code == 200, r.text
    data = r.json()
    cases = {c["file"]: c for c in data["items"]}
    assert "test_phase15.py" in cases
    assert "PHASE15" in cases["test_phase15.py"]["markers"] + (
        ["PHASE15"] if cases["test_phase15.py"]["phase15"] else [])
    assert data["total_tests"] >= 1


@pytest.mark.phase15
def test_runner_environment_is_isolated_and_ai_disabled(tmp_path):
    env = quality._env_for_run(str(tmp_path))
    assert env["SOC_DATA_DIR"] == str(tmp_path)
    assert env["SOC_AI_ENABLED"] == "0"
    assert env["SOC_AI_ALLOW_EXTERNAL"] == "0"
    assert env["SOC_AI_ALLOW_PRIVATE"] == "0"
    assert set(env) <= {"PATH", "PYTHONPATH", "HOME", "LANG", "PYTHONUNBUFFERED",
                        "PYTHONDONTWRITEBYTECODE", "SOC_DATA_DIR", "SOC_ADMIN_USER",
                        "SOC_ADMIN_PASSWORD", "SOC_JWT_SECRET", "SOC_DEMO_ALLOWED",
                        "SOC_SYSLOG_ENABLED", "SOC_AI_ENABLED", "SOC_AI_ALLOW_EXTERNAL",
                        "SOC_AI_ALLOW_PRIVATE"}
    assert "PASSWORD" not in "".join(k for k in env if k not in ("SOC_ADMIN_PASSWORD",))


@pytest.mark.phase15
def test_invalid_test_profile_is_rejected(client, admin_headers):
    r = client.post("/api/quality/test/runs", headers=admin_headers,
                    json={"profile": "bash -c whoami", "reason": "PHASE15-TEST"})
    assert r.status_code == 400, r.text
    assert "freigegeben" in r.json()["detail"]


@pytest.mark.phase15
def test_runner_uses_only_allowlisted_pytest_arguments(client, admin_headers, monkeypatch):
    started = []

    class FakeThread:
        def __init__(self, *args, **kwargs):
            started.append((args, kwargs))

        def start(self):
            pass

    monkeypatch.setattr(quality.threading, "Thread", FakeThread)
    created = client.post("/api/quality/test/runs", headers=admin_headers,
                          json={"profile": "phase15", "reason": "PHASE15-TEST Runner"})
    assert created.status_code == 200, created.text
    uid = created.json()["run_uid"]
    with db.session() as con:
        row = db.one(con, "SELECT id,command,data_dir FROM quality_test_runs WHERE run_uid=?", (uid,))
    assert row["id"]
    assert "-m pytest" in row["command"]
    assert "phase15" in row["command"]
    assert "shell" not in row["command"]
    assert len(started) == 1
    assert started[0][1]["args"][0] == row["id"]

    captured = {}

    class FakePopen:
        def __init__(self, argv, **kwargs):
            captured["argv"] = argv
            captured["kwargs"] = kwargs
            self.pid = 1
            self.returncode = 0

        def communicate(self, timeout=None):
            self.returncode = 0
            return "PHASE15-TEST 1 passed", ""

        def poll(self):
            return 0

    monkeypatch.setattr(quality.subprocess, "Popen", FakePopen)
    quality._execute_test_run(int(row["id"]), "phase15", row["data_dir"])
    assert captured["argv"][:3] == [quality.sys.executable, "-m", "pytest"]
    assert "phase15" in captured["argv"]
    assert captured["kwargs"]["cwd"] == str(ROOT)
    assert captured["kwargs"]["env"]["SOC_DATA_DIR"] == row["data_dir"]
    assert captured["kwargs"]["env"]["SOC_AI_ENABLED"] == "0"
    assert "shell" not in captured["kwargs"]
    with db.session() as con:
        finished = db.one(con, "SELECT status,summary FROM quality_test_runs WHERE id=?", (row["id"],))
    assert finished["status"] == "passed"
    assert json.loads(finished["summary"])["passed"] == 1
    audits = _audits("quality_test_finished")
    assert audits and all("ts" in a and "old" in a and "new" in a for a in audits)


@pytest.mark.phase15
def test_cancel_request_is_audited(client, admin_headers):
    with db.session(write=True) as con:
        con.execute("INSERT INTO quality_test_runs(run_uid,profile,command,status,requested_by,"
                    "requested_by_id,reason,started_at,data_dir) VALUES(?,?,?,?,?,?,?,?,?)",
                    ("PHASE15-CANCEL", "phase15", "pytest -m phase15", "running",
                     "admin", 1, "PHASE15-TEST", db.now(), str(ROOT / "data")))
    r = client.post("/api/quality/test/runs/PHASE15-CANCEL/cancel", headers=admin_headers,
                    json={"reason": "PHASE15-TEST Abbruch"})
    assert r.status_code == 200, r.text
    with db.session() as con:
        row = db.one(con, "SELECT cancel_requested FROM quality_test_runs WHERE run_uid='PHASE15-CANCEL'")
    assert row["cancel_requested"] == 1
    audits = [a for a in _audits("quality_test_cancelled") if a.get("reason") == "PHASE15-TEST Abbruch"]
    assert audits


@pytest.mark.phase15
def test_detection_review_uses_real_alert_and_audit(client, admin_headers, p15_alert_id):
    r = client.post("/api/quality/detection/reviews", headers=admin_headers, json={
        "alert_id": p15_alert_id, "verdict": "true_positive",
        "reason": "PHASE15-TEST Review", "proposed_tuning": "keine"})
    assert r.status_code == 200, r.text
    assert r.json()["alert_id"] == p15_alert_id
    reviews = client.get("/api/quality/detection", headers=admin_headers).json()["reviews"]
    assert any(x["alert_id"] == p15_alert_id for x in reviews)
    audits = [a for a in _audits("quality_detection_review_created")
              if a["new"].get("alert_id") == p15_alert_id]
    assert audits and audits[0]["reason"]


@pytest.mark.phase15
def test_issue_lifecycle_and_idor(client, admin_headers):
    created = client.post("/api/quality/issues", headers=admin_headers, json={
        "title": "PHASE15-TEST Issue", "description": "isolierter Test",
        "severity": "high", "category": "test", "owner": "PHASE15",
        "reason": "PHASE15-TEST Issue angelegt"})
    assert created.status_code == 200, created.text
    uid = created.json()["issue_uid"]
    detail = client.get("/api/quality/issues/" + uid, headers=admin_headers)
    assert detail.status_code == 200, detail.text
    assert detail.json()["events"][0]["event_type"] == "created"
    updated = client.patch("/api/quality/issues/" + uid, headers=admin_headers,
                           json={"updates": {"status": "in_progress"},
                                 "reason": "PHASE15-TEST Status"})
    assert updated.status_code == 200, updated.text
    missing = client.get("/api/quality/issues/PHASE15-DOES-NOT-EXIST", headers=admin_headers)
    assert missing.status_code == 404
    audits = [a for a in _audits("quality_issue_updated") if a["new"].get("status") == "in_progress"]
    assert audits and audits[0]["reason"] == "PHASE15-TEST Status"


@pytest.mark.phase15
def test_rca_improvement_change_and_slo_are_audited(client, admin_headers):
    issue = client.post("/api/quality/issues", headers=admin_headers,
                        json={"title": "PHASE15-TEST RCA-Basis", "reason": "PHASE15-TEST"}).json()
    with db.session() as con:
        iid = db.one(con, "SELECT id FROM quality_issues WHERE issue_uid=?",
                     (issue["issue_uid"],))["id"]
    rca = client.post("/api/quality/rcas", headers=admin_headers, json={
        "issue_id": iid, "problem_statement": "PHASE15-TEST Problem",
        "root_cause": "PHASE15-TEST Ursache", "reason": "PHASE15-TEST RCA"})
    assert rca.status_code == 200, rca.text
    improvement = client.post("/api/quality/improvements", headers=admin_headers, json={
        "title": "PHASE15-TEST Verbesserung", "issue_id": iid,
        "reason": "PHASE15-TEST Improvement"})
    assert improvement.status_code == 200, improvement.text
    change = client.post("/api/quality/changes", headers=admin_headers, json={
        "title": "PHASE15-TEST Änderung", "risk": "low",
        "reason": "PHASE15-TEST Change"})
    assert change.status_code == 200, change.text
    verified = client.patch("/api/quality/changes/" + change.json()["change_uid"],
                            headers=admin_headers,
                            json={"updates": {"verification_result": "passed"},
                                  "reason": "PHASE15-TEST Verifikation"})
    assert verified.status_code == 200, verified.text
    slo = client.post("/api/quality/slo/targets", headers=admin_headers, json={
        "name": "PHASE15-TEST SLO", "metric_key": "pipeline.latency_ms",
        "target_value": 5000, "reason": "PHASE15-TEST SLO"})
    assert slo.status_code == 200, slo.text
    evaluation = client.post("/api/quality/slo/evaluate", headers=admin_headers,
                             json={"reason": "PHASE15-TEST Auswertung"})
    assert evaluation.status_code == 200, evaluation.text
    for action in ("quality_rca_created", "quality_improvement_created",
                   "quality_change_created", "quality_change_updated",
                   "quality_slo_target_created", "quality_slo_evaluated"):
        assert _audits(action), action


@pytest.mark.phase15
def test_report_generation_and_download_use_persisted_content(client, admin_headers):
    created = client.post("/api/quality/reports", headers=admin_headers, json={
        "kind": "overview", "format": "csv", "days": 7,
        "reason": "PHASE15-TEST Report"})
    assert created.status_code == 200, created.text
    assert created.headers["content-type"].startswith("text/csv")
    with db.session() as con:
        rows = db.rows(con, "SELECT report_uid,LENGTH(content) n FROM quality_reports "
                            "WHERE report_uid LIKE '%REPORT-%' ORDER BY id DESC LIMIT 1")
    assert rows and rows[0]["n"] > 0
    uid = rows[0]["report_uid"]
    downloaded = client.get("/api/quality/reports/" + uid + "/download", headers=admin_headers)
    assert downloaded.status_code == 200, downloaded.text[:200]
    assert len(downloaded.content) == rows[0]["n"]
    assert any(a.get("reason") == "PHASE15-TEST Report" for a in _audits("quality_report_created"))


@pytest.mark.phase15
def test_settings_reject_automatic_ai_application(client, admin_headers):
    rejected = client.post("/api/quality/settings", headers=admin_headers, json={
        "updates": {"quality.ai.auto_apply": 1}, "reason": "PHASE15-TEST"})
    assert rejected.status_code == 400, rejected.text
    assert "nicht erlaubt" in rejected.json()["detail"]
    denied = client.post("/api/quality/settings", headers=admin_headers, json={
        "updates": {"unknown.setting": 1}, "reason": "PHASE15-TEST"})
    assert denied.status_code == 400


@pytest.mark.phase15
def test_frontend_navigation_and_views_are_wired():
    html = (ROOT / "static/index.html").read_text(encoding="utf-8")
    js = (ROOT / "static/js/app.js").read_text(encoding="utf-8")
    css = (ROOT / "static/css/soc.css").read_text(encoding="utf-8")
    assert "SOC QUALITY ASSURANCE" in html
    assert 'data-nav-group="quality"' in html
    for view in QA_VIEWS:
        assert 'data-view="' + view + '"' in html, view
        assert "'" + view + "':" in js, view
        assert "VIEWS['" + view + "']" in js, view
    assert "quality.view" in js
    assert "handleQaClick" in js
    assert ".grid.four" in css


@pytest.mark.phase15
def test_no_placeholder_or_demo_flags_in_quality_service():
    text = (ROOT / "soc/quality.py").read_text(encoding="utf-8")
    assert "shell=True" not in text
    assert "quality.demo" not in text
    assert "auto_apply': 1" not in text
    assert config.QUALITY_TEST_MAX_OUTPUT_BYTES > 0
