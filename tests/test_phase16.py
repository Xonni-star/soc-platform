"""Phase 16 – sichere SOC Cyber Range und Detection-Validierung.

Alle Tests laufen ausschließlich im isolierten ``SOC_DATA_DIR`` aus conftest.py
und verwenden eindeutige ``PHASE16-*``-Marker. Es werden keine echten Angriffe,
keine fremden IPs, keine Netzwerkzugriffe und keine SOAR-Aktionen ausgeführt.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from soc import config, cyber_range, db

ROOT = Path(__file__).resolve().parents[1]

RANGE_PATHS = (
    "/api/range/overview", "/api/range/scenarios", "/api/range/rules",
    "/api/range/rules/history", "/api/range/runs", "/api/range/validation",
    "/api/range/metrics", "/api/range/mitre/matrix", "/api/range/audit",
    "/api/range/reports", "/api/range/settings",
)

RANGE_VIEWS = (
    "range-dashboard", "range-scenarios", "range-runs", "range-events",
    "range-expected", "range-detections", "range-validation", "range-metrics",
    "range-mitre", "range-gaps", "range-timeline", "range-replay",
    "range-rules", "range-rule-history", "range-alerts", "range-reports",
    "range-audit", "range-settings",
)


@pytest.fixture(scope="module")
def p16_read_only_headers(client, admin_headers):
    username = "phase16-readonly"
    password = "Phase16ReadOnly!"
    created = client.post("/api/admin/users", headers=admin_headers, json={
        "username": username, "password": password, "role": "read_only",
        "roles": [], "full_name": "PHASE16 Leser"})
    assert created.status_code in (201, 200, 409), created.text
    login = client.post("/api/auth/login", json={"username": username, "password": password})
    assert login.status_code == 200, login.text
    return {"Authorization": "Bearer " + login.json()["token"]}


@pytest.fixture
def p16_run(client, admin_headers):
    created = client.post("/api/range/runs", headers=admin_headers, json={
        "scenario_uid": "P16-SC-AUTH", "reason": "PHASE16-TEST autorisierter Lauf"})
    assert created.status_code == 200, created.text
    return created.json()


def _audits(action: str) -> list[dict]:
    with db.session() as con:
        rows = db.rows(con, "SELECT * FROM audit_log WHERE action=? ORDER BY id DESC", (action,))
    return [json.loads(row["detail"] or "{}") for row in rows]


@pytest.mark.phase16
def test_schema_v16_is_idempotent_and_contains_range_tables():
    db.init_db()
    db.init_db()
    with db.session() as con:
        version = int(db.one(con, "SELECT value FROM schema_meta WHERE key='version'")["value"])
        assert version >= 16
        for table in ("p16_mitre_techniques", "p16_scenarios", "p16_rules", "p16_rule_history",
                      "p16_runs", "p16_generated_events", "p16_expected_detections",
                      "p16_actual_detections", "p16_validation_results",
                      "p16_validation_metrics", "p16_settings", "p16_audit_events"):
            assert db.one(con, f"SELECT COUNT(*) n FROM {table}")["n"] >= 0
        assert db.one(con, "SELECT COUNT(*) n FROM p16_scenarios")["n"] >= 8
        assert db.one(con, "SELECT COUNT(*) n FROM p16_rules")["n"] >= 8


@pytest.mark.phase16
def test_openapi_exposes_complete_range_api(client, admin_headers):
    schema = client.get("/openapi.json", headers=admin_headers)
    assert schema.status_code == 200, schema.text
    paths = set(schema.json()["paths"])
    assert set(RANGE_PATHS) <= paths
    assert "/api/range/runs/{run_uid}/cancel" in paths
    assert "/api/range/runs/{run_uid}/timeline" in paths
    assert "/api/range/runs/{run_uid}/replay" in paths
    assert "/api/range/runs/{run_uid}/events" in paths


@pytest.mark.phase16
def test_all_range_endpoints_require_authentication(client):
    saved = list(client.cookies.jar)
    client.cookies.clear()
    try:
        for path in RANGE_PATHS:
            r = client.get(path)
            assert r.status_code in (401, 403), (path, r.status_code)
        assert client.post("/api/range/runs",
                           json={"scenario_uid": "P16-SC-AUTH"}).status_code in (401, 403)
    finally:
        for cookie in saved:
            client.cookies.set(cookie.name, cookie.value, domain=cookie.domain,
                               path=cookie.path)


@pytest.mark.phase16
def test_read_only_can_observe_but_cannot_simulate_or_change(
        client, p16_read_only_headers):
    h = p16_read_only_headers
    for path in ("/api/range/overview", "/api/range/scenarios", "/api/range/runs",
                 "/api/range/metrics", "/api/range/mitre/matrix", "/api/range/settings"):
        assert client.get(path, headers=h).status_code == 200, path
    denied = [
        client.post("/api/range/runs", headers=h,
                    json={"scenario_uid": "P16-SC-AUTH", "reason": "PHASE16-DENIED"}),
        client.post("/api/range/runs/PHASE16-MISSING/cancel", headers=h,
                    json={"reason": "PHASE16-DENIED"}),
        client.patch("/api/range/rules/P16-R-AUTH", headers=h,
                     json={"enabled": False, "reason": "PHASE16-DENIED"}),
        client.post("/api/range/settings", headers=h,
                    json={"updates": {"range.max_events_per_run": 10},
                          "reason": "PHASE16-DENIED"}),
        client.get("/api/range/reports", headers=h),
    ]
    assert all(r.status_code == 403 for r in denied), [r.status_code for r in denied]


@pytest.mark.phase16
def test_scenarios_and_rules_use_only_harmless_synthetic_markers(
        client, admin_headers):
    scenarios = client.get("/api/range/scenarios", headers=admin_headers).json()
    rules = client.get("/api/range/rules", headers=admin_headers).json()
    assert scenarios["total"] >= 8 and rules["total"] >= 8
    for scenario in scenarios["items"]:
        assert scenario["scenario_uid"].startswith("P16-SC-")
        assert scenario["event_count"] > 0 and scenario["expected_count"] > 0
    for rule in rules["items"]:
        assert rule["category"] == "simulation"
        assert rule["conditions"].get("event_type")
        assert str(rule["conditions"]["event_type"][0]).startswith("sim_")
    for ip in cyber_range.SIMULATED_SOURCE_IPS:
        assert cyber_range._source_allowed(ip)
    assert all("PHASE16" in t["title"] for templates in cyber_range.SCENARIO_EVENTS.values()
               for t in templates)
    assert all("no " in t["detail"] for templates in cyber_range.SCENARIO_EVENTS.values()
               for t in templates)


@pytest.mark.phase16
def test_run_is_deterministic_namespace_scoped_and_audited(client, admin_headers, p16_run):
    run_uid = p16_run["run_uid"]
    assert run_uid.startswith("PHASE16-RUN-")
    assert p16_run["namespace"] == "PHASE16-RANGE:" + run_uid
    assert p16_run["egress_enabled"] == 0
    assert p16_run["destructive_actions_allowed"] == 0
    assert p16_run["simulated_only"] == 1
    assert p16_run["status"] == "completed"
    with db.session() as con:
        events = db.rows(con, "SELECT * FROM p16_generated_events WHERE run_id=? ORDER BY sequence",
                         (p16_run["id"],))
        assert events
        for event in events:
            assert event["namespace"] == p16_run["namespace"]
            assert event["source_ip"] in cyber_range.SIMULATED_SOURCE_IPS
            payload = json.loads(event["payload"])
            assert payload["simulated"] is True
            assert payload["egress"] is False
            assert payload["destructive"] is False
        alerts = db.rows(con, "SELECT * FROM alerts WHERE correlation_id=?", (p16_run["namespace"][:64],))
        assert alerts and all(a["is_demo"] == 1 for a in alerts)
        assert all(run_uid in a["reason"] for a in alerts)
        assert db.one(con, "SELECT COUNT(*) n FROM soar_executions")["n"] == 0
    assert _audits("range_run_started")
    assert _audits("range_run_completed")
    assert _audits("range_alert_created")


@pytest.mark.phase16
def test_ground_truth_precedes_detections_and_allows_recompute(
        client, admin_headers, p16_run):
    detail = client.get("/api/range/runs/" + p16_run["run_uid"], headers=admin_headers)
    assert detail.status_code == 200, detail.text
    d = detail.json()
    assert d["expected"] and d["actual"] and d["validation"] and d["metrics"]
    with db.session() as con:
        expectations = db.rows(con, "SELECT * FROM p16_expected_detections WHERE run_id=?",
                               (p16_run["id"],))
        assert expectations and all(e["rationale"] and e["window_seconds"] > 0
                                    for e in expectations)
        assert all(v["expectation_id"] in {e["id"] for e in expectations}
                   for v in d["validation"])
        m = db.one(con, "SELECT * FROM p16_validation_metrics WHERE run_id=?", (p16_run["id"],))
        tp = m["true_positive"]
        fp = m["false_positive"]
        fn = m["false_negative"]
        assert m["precision"] == pytest.approx(tp / (tp + fp))
        assert m["recall"] == pytest.approx(tp / (tp + fn))
        assert m["f1"] == pytest.approx(2 * tp / (2 * tp + fp + fn))
        assert m["coverage"] == pytest.approx(tp / (tp + fn))
        assert m["detection_latency_ms"] > 0
        assert 0 < m["alert_generation_success_rate"] <= 1
        assert all(v["outcome"] == "true_positive" for v in d["validation"])


@pytest.mark.phase16
def test_timeline_and_replay_do_not_create_new_events(client, admin_headers, p16_run):
    uid = p16_run["run_uid"]
    timeline = client.get(f"/api/range/runs/{uid}/timeline", headers=admin_headers)
    assert timeline.status_code == 200, timeline.text
    data = timeline.json()
    assert data["replay_only"] is True and data["egress"] is False
    assert all(step["simulated"] for step in data["steps"])
    assert any(s["kind"] == "event" for s in data["steps"])
    assert any(s["kind"] == "detection" for s in data["steps"])
    with db.session() as con:
        before = db.one(con, "SELECT COUNT(*) n FROM p16_generated_events")["n"]
    replay = client.post(f"/api/range/runs/{uid}/replay", headers=admin_headers)
    assert replay.status_code == 200, replay.text
    assert [s["step"] for s in replay.json()["replay"]] == list(
        range(1, len(data["steps"]) + 1))
    with db.session() as con:
        assert db.one(con, "SELECT COUNT(*) n FROM p16_generated_events")["n"] == before


@pytest.mark.phase16
def test_disabled_rule_produces_false_negative_and_mitre_gap(client, admin_headers):
    patch = client.patch("/api/range/rules/P16-R-STORAGE", headers=admin_headers,
                         json={"enabled": False, "reason": "PHASE16-TEST Lücke simulieren"})
    assert patch.status_code == 200, patch.text
    try:
        created = client.post("/api/range/runs", headers=admin_headers,
                              json={"scenario_uid": "P16-SC-STORAGE",
                                    "reason": "PHASE16-TEST FN"})
        assert created.status_code == 200, created.text
        run = created.json()
        assert run["summary"]["false_negative"] == 1
        assert run["summary"]["recall"] == 0
        matrix = client.get("/api/range/mitre/matrix", headers=admin_headers).json()
        assert any(g["code"] == "T1530" for g in matrix["gaps"])
        assert _audits("range_rule_toggled")
    finally:
        client.patch("/api/range/rules/P16-R-STORAGE", headers=admin_headers,
                     json={"enabled": True, "reason": "PHASE16-TEST Regel wiederherstellen"})


@pytest.mark.phase16
def test_unexpected_rule_match_counts_as_false_positive(client, admin_headers):
    with db.session(write=True) as con:
        con.execute("INSERT OR REPLACE INTO p16_rules(rule_id,name,conditions,severity,mitre,"
                    "category,enabled,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)",
                    ("PHA16-FP-RULE", "PHASE16 unexpected rule",
                     '{"event_type":["sim_auth_failed"],"severity":["high"]}',
                     "high", "T1110", "simulation", 1, db.now(), db.now()))
    try:
        created = client.post("/api/range/runs", headers=admin_headers,
                              json={"scenario_uid": "P16-SC-AUTH",
                                    "reason": "PHASE16-TEST FP"})
        assert created.status_code == 200, created.text
        run = created.json()
        assert run["summary"]["false_positive"] >= 1
        assert run["summary"]["precision"] < 1
        results = client.get("/api/range/validation?run_uid=" + run["run_uid"],
                             headers=admin_headers).json()
        assert any(v["outcome"] == "false_positive" for v in results["items"])
    finally:
        with db.session(write=True) as con:
            con.execute("DELETE FROM p16_rules WHERE rule_id='PHA16-FP-RULE'")


@pytest.mark.phase16
def test_cancel_request_is_audited_and_stops_simulation(client, admin_headers):
    with db.session(write=True) as con:
        con.execute("INSERT INTO p16_runs(run_uid,scenario_id,scenario_uid,status,namespace,seed,"
                    "reason,requested_by,started_at) VALUES(?,?,?,?,?,?,?,?,?)",
                    ("PHASE16-CANCEL", 1, "P16-SC-RECON", "running",
                     "PHASE16-RANGE:PHASE16-CANCEL", 42, "PHASE16-TEST",
                     "admin", db.now()))
    r = client.post("/api/range/runs/PHASE16-CANCEL/cancel", headers=admin_headers,
                    json={"reason": "PHASE16-TEST Abbruch"})
    assert r.status_code == 200, r.text
    with db.session() as con:
        assert db.one(con, "SELECT cancel_requested FROM p16_runs WHERE run_uid='PHASE16-CANCEL'")[
            "cancel_requested"] == 1
    assert [a for a in _audits("range_run_cancelled")
            if a.get("reason") == "PHASE16-TEST Abbruch"]

    # Wirksamer Abbruch im Loop: Flag vor dem nächsten Event setzen.
    with db.session(write=True) as con:
        con.execute("INSERT INTO p16_runs(run_uid,scenario_id,scenario_uid,status,namespace,seed,"
                    "reason,requested_by,started_at,cancel_requested) VALUES(?,?,?,?,?,?,?,?,?,?)",
                    ("PHASE16-CANCEL-LOOP", 1, "P16-SC-AUTH", "running",
                     "PHASE16-RANGE:PHASE16-CANCEL-LOOP", 7, "PHASE16-TEST",
                     "admin", db.now(), 1))
        run_id = db.one(con, "SELECT id FROM p16_runs WHERE run_uid='PHASE16-CANCEL-LOOP'")["id"]
        scenario = db.one(con, "SELECT * FROM p16_scenarios WHERE scenario_uid='P16-SC-AUTH'")
        cyber_range._simulate(con, run_id, "PHASE16-CANCEL-LOOP",
                              "PHASE16-RANGE:PHASE16-CANCEL-LOOP", scenario,
                              cyber_range.SCENARIO_EVENTS["P16-SC-AUTH"], 7,
                              "admin", "127.0.0.1", None)
        status = db.one(con, "SELECT status,summary FROM p16_runs WHERE id=?", (run_id,))
    assert status["status"] == "cancelled"
    assert json.loads(status["summary"])["cancelled"] is True


@pytest.mark.phase16
def test_isolation_cannot_be_switched_on(client, admin_headers, monkeypatch):
    denied = client.post("/api/range/settings", headers=admin_headers,
                         json={"updates": {"range.egress_allowed": "1"},
                               "reason": "PHASE16-TEST"})
    assert denied.status_code == 400, denied.text
    monkeypatch.setattr(cyber_range.config, "RANGE_EGRESS_ALLOWED", True)
    with db.session() as con:
        with pytest.raises(ValueError, match="egress"):
            cyber_range._assert_isolation(con)
    monkeypatch.undo()
    assert config.RANGE_EGRESS_ALLOWED is False
    assert config.RANGE_DESTRUCTIVE_ACTIONS_ALLOWED is False
    assert config.RANGE_SIMULATED_ONLY is True


@pytest.mark.phase16
def test_missing_run_and_unknown_scenario_are_explicit(client, admin_headers):
    missing = client.get("/api/range/runs/PHASE16-NOT-EXISTENT", headers=admin_headers)
    assert missing.status_code == 404
    unknown = client.post("/api/range/runs", headers=admin_headers,
                          json={"scenario_uid": "PHASE16-NO-SUCH-SCENARIO",
                                "reason": "PHASE16-TEST"})
    assert unknown.status_code == 404
    assert "nicht" in unknown.json()["detail"]


@pytest.mark.phase16
def test_report_uses_only_range_sources(client, admin_headers):
    r = client.get("/api/range/reports?days=7", headers=admin_headers)
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["kind"] == "range_validation"
    assert data["simulated_only"] is True
    assert set(data["sources"]) == {"p16_runs", "p16_validation_results",
                                    "p16_validation_metrics", "p16_mitre_techniques"}
    assert data["generated_at"]


@pytest.mark.phase16
def test_frontend_wires_all_eighteen_cyber_range_views():
    html = (ROOT / "static/index.html").read_text()
    js = (ROOT / "static/js/app.js").read_text()
    css = (ROOT / "static/css/soc.css").read_text()
    assert 'data-nav-group="range"' in html
    assert 'data-section="range"' in html
    assert "SOC CYBER RANGE" in html and "SOC CYBER RANGE" in css
    for view in RANGE_VIEWS:
        assert f'data-view="{view}"' in html, view
        assert f"'{view}':" in js, view
        assert f"VIEWS['{view}']" in js, view
    assert "handleRngClick" in js and "[data-rng]" in js
    assert "data-act=\"refresh\"" in js
