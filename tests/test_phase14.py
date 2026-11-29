"""Phase 14 – Mission Control und operative Command-Operationen.

Alle Tests laufen ausschließlich im isolierten ``SOC_DATA_DIR`` aus conftest.py
und verwenden eindeutige ``PHASE14-*``-Marker. Es gibt keine Demo-, Platzhalter-
oder Providerdaten; produktive Daten unter ``data/`` werden nicht verändert.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from soc import command_center, config, db

ROOT = Path(__file__).resolve().parents[1]

COMMAND_PATHS = (
    "/api/command/overview", "/api/command/status", "/api/command/settings",
    "/api/command/wall", "/api/command/analysts", "/api/command/teams",
    "/api/command/tasks", "/api/command/escalation/rules",
    "/api/command/escalation/events", "/api/command/infrastructure",
    "/api/command/analytics", "/api/command/notifications",
    "/api/command/notifications/routes", "/api/command/shifts",
)


@pytest.fixture(scope="module")
def p14_read_only_headers(client, admin_headers):
    username = "phase14-readonly"
    password = "Phase14ReadOnly!"
    created = client.post("/api/admin/users", headers=admin_headers, json={
        "username": username, "password": password, "role": "read_only",
        "roles": [], "full_name": "PHASE14 Leser"})
    if created.status_code not in (201, 200, 409):
        pytest.fail(created.text)
    login = client.post("/api/auth/login", json={"username": username, "password": password})
    assert login.status_code == 200, login.text
    return {"Authorization": "Bearer " + login.json()["token"]}


@pytest.fixture(scope="module")
def p14_incident_id(client, admin_headers):
    created = client.post("/api/incidents", headers=admin_headers, json={
        "title": "PHASE14-TEST Incident", "description": "PHASE14 isolierter Testdata-Satz",
        "severity": "high", "priority_code": "P2"})
    assert created.status_code in (200, 201), created.text
    return created.json()["id"]


def _audit_detail(action: str, entity: str | None = None) -> list[dict]:
    clause = ""
    args: list = []
    if entity:
        clause = " AND entity=?"
        args.append(entity)
    with db.session() as con:
        rows = db.rows(con, "SELECT * FROM audit_log WHERE action=?" + clause +
                       " ORDER BY id DESC", [action] + args)
    result = []
    for row in rows:
        try:
            detail = json.loads(row["detail"] or "{}")
        except (TypeError, ValueError):
            detail = {}
        result.append({"row": row, "detail": detail})
    return result


@pytest.mark.phase14
def test_schema_v14_is_idempotent_and_contains_only_needed_tables():
    db.init_db()
    db.init_db()
    with db.session() as con:
        version = int(db.one(con, "SELECT value FROM schema_meta WHERE key='version'")["value"])
        assert version >= 14
        for table in ("command_status", "command_settings", "analyst_status",
                      "analyst_availability", "operation_task_dependencies",
                      "incident_command_roles", "command_notification_routes",
                      "shifts", "shift_assignments", "shift_handovers"):
            assert db.one(con, f"SELECT COUNT(*) n FROM {table}")["n"] >= 0
        columns = {row["name"] for row in db.rows(
            con, "PRAGMA table_info(escalation_rules)")}
        assert {"next_rule_id", "cooldown_minutes", "max_level", "updated_by"} <= columns
        indexes = {row["name"] for row in db.rows(
            con, "SELECT name FROM sqlite_master WHERE type='index'")}
        assert {"idx_command_status_ts", "idx_analyst_availability_user",
                "idx_task_dependencies_depends_on", "idx_incident_command_roles_user",
                "idx_shifts_time", "idx_shift_assignments_user"} <= indexes


@pytest.mark.phase14
def test_openapi_exposes_complete_command_api(client, admin_headers):
    schema = client.get("/openapi.json", headers=admin_headers)
    assert schema.status_code == 200, schema.text
    paths = set(schema.json()["paths"])
    assert set(COMMAND_PATHS) <= paths
    for suffix in ("/status", "/settings", "/tasks", "/teams", "/escalation/rules",
                   "/notifications/routes", "/shifts"):
        assert any(p.startswith("/api/command") and p.endswith(suffix) for p in paths)


@pytest.mark.phase14
def test_all_command_endpoints_require_authentication(client, admin_headers):
    saved_cookies = list(client.cookies.jar)
    client.cookies.clear()
    try:
        for path in COMMAND_PATHS:
            r = client.get(path)
            assert r.status_code in (401, 403), (path, r.status_code)
        assert client.post("/api/command/status",
                           json={"status": "critical", "reason": "PHASE14-TEST"}).status_code in (401, 403)
        assert client.post("/api/command/status", headers={"Authorization": "Bearer invalid"},
                           json={"status": "critical", "reason": "PHASE14-TEST"}).status_code in (401, 403)
    finally:
        for cookie in saved_cookies:
            client.cookies.set(cookie.name, cookie.value, domain=cookie.domain,
                               path=cookie.path)


@pytest.mark.phase14
def test_read_only_role_can_read_but_cannot_mutate_command_data(
        client, admin_headers, p14_read_only_headers):
    headers = p14_read_only_headers
    # Read-only darf operative Daten lesen, aber keinerlei Command-Aktion ausführen.
    for path in ("/api/command/overview", "/api/command/wall", "/api/command/analysts",
                 "/api/command/settings", "/api/command/shifts", "/api/command/infrastructure"):
        assert client.get(path, headers=headers).status_code == 200, path
    denied = [
        client.post("/api/command/status", headers=headers,
                    json={"status": "critical", "reason": "PHASE14-TEST"}),
        client.post("/api/command/settings", headers=headers,
                    json={"updates": {"wall.default_limit": 10}}),
        client.post("/api/command/teams", headers=headers,
                    json={"id": "PHASE14-DENIED", "name": "PHASE14-DENIED"}),
        client.post("/api/command/tasks", headers=headers,
                    json={"incident_id": 1, "title": "PHASE14-DENIED"}),
        client.post("/api/command/notifications/send", headers=headers,
                    json={"event_type": "incident_created", "title": "PHASE14-DENIED",
                          "recipient": "admin"}),
    ]
    assert all(r.status_code == 403 for r in denied), [r.status_code for r in denied]


@pytest.mark.phase14
def test_dashboard_wall_and_analytics_report_real_values_and_unknowns(client, admin_headers):
    overview = client.get("/api/command/overview", headers=admin_headers)
    assert overview.status_code == 200, overview.text
    data = overview.json()
    with db.session() as con:
        expected = {
            "events_total": db.one(con, "SELECT COUNT(*) n FROM events")["n"],
            "alerts_new": db.one(con, "SELECT COUNT(*) n FROM alerts WHERE status='new'")["n"],
            "incidents_total": db.one(con, "SELECT COUNT(*) n FROM incidents")["n"],
            "tasks_open": db.one(con, "SELECT COUNT(*) n FROM incident_tasks WHERE status!='done'")["n"],
        }
    for key, value in expected.items():
        assert data["kpis"][key] == value, key
    assert isinstance(data["limitations"], list)
    assert isinstance(data["sources_connected"], list)

    wall = client.get("/api/command/wall?limit=2&offset=0&kind=incident", headers=admin_headers)
    assert wall.status_code == 200, wall.text
    wall_data = wall.json()
    assert wall_data["limit"] == 2 and wall_data["offset"] == 0
    assert len(wall_data["items"]) <= 2
    assert wall_data["filters"]["kind"] == "incident"
    assert all(item["kind"] == "incident" for item in wall_data["items"])
    for key in ("last_updated_at", "generated_at", "stale", "total", "data_available"):
        assert key in wall_data
    page2 = client.get("/api/command/wall?limit=2&offset=2&kind=incident", headers=admin_headers)
    assert page2.status_code == 200
    assert page2.json()["offset"] == 2
    assert page2.json()["total"] == wall_data["total"]
    if len(wall_data["items"]) == 2:
        assert {i["id"] for i in wall_data["items"]} != {i["id"] for i in page2.json()["items"]}

    analytics = client.get("/api/command/analytics?days=30", headers=admin_headers)
    assert analytics.status_code == 200, analytics.text
    a = analytics.json()
    for key in ("mtd", "mtta", "mttr", "mtr"):
        metric = a[key]
        assert isinstance(metric["available"], bool)
        if not metric["available"]:
            assert metric["average_minutes"] is None
            assert metric["reason"]
        else:
            assert metric["sample"] > 0 and metric["average_minutes"] >= 0
    assert isinstance(a["trend"], list)
    assert a["sla"]["compliance_percent"] is None or 0 <= a["sla"]["compliance_percent"] <= 100
    too_long = client.get("/api/command/analytics?days=9999", headers=admin_headers)
    assert too_long.status_code == 400


@pytest.mark.phase14
def test_status_and_settings_are_audited_with_old_new_and_reason(client, admin_headers):
    reason = "PHASE14-TEST Lagebewertung " + str(db.now())
    response = client.post("/api/command/status", headers=admin_headers,
                           json={"status": "degraded", "reason": reason})
    assert response.status_code == 200, response.text
    status_data = client.get("/api/command/status", headers=admin_headers).json()
    assert status_data["manual_status"]["reason"] == reason
    entries = _audit_detail("command_status_changed", "command_status")
    assert entries
    latest = entries[0]
    assert latest["row"]["actor_id"] is not None
    assert latest["detail"]["new"]["status"] == "degraded"
    assert "old" in latest["detail"] and "status" in latest["detail"]["old"]
    assert latest["detail"]["reason"] == reason
    assert latest["row"]["ts"]

    response = client.post("/api/command/settings", headers=admin_headers, json={
        "updates": {"status.warning_new_alerts": 7, "wall.default_limit": 60}})
    assert response.status_code == 200, response.text
    assert response.json()["status.warning_new_alerts"] == 7
    assert response.json()["wall.default_limit"] == 60
    settings_audit = _audit_detail("command_settings_updated", "command_settings")
    assert settings_audit
    assert "status.warning_new_alerts" in settings_audit[0]["detail"]["new"]

    mass_assignment = client.post("/api/command/settings", headers=admin_headers, json={
        "updates": {"wall.default_limit": 50, "role": "admin", "password_hash": "x"}})
    assert mass_assignment.status_code == 400
    assert client.get("/api/command/settings", headers=admin_headers).json()[
        "wall.default_limit"] == 60
    bad_status = client.post("/api/command/status", headers=admin_headers,
                             json={"status": "unknown-status", "reason": "PHASE14-TEST"})
    assert bad_status.status_code == 400
    no_reason = client.post("/api/command/status", headers=admin_headers,
                           json={"status": "critical", "reason": ""})
    assert no_reason.status_code == 400


@pytest.mark.phase14
def test_analyst_status_idor_and_availability_are_validated(client, admin_headers):
    me = client.get("/api/auth/me", headers=admin_headers).json()
    user_id = int(me["id"])
    response = client.patch(f"/api/command/analysts/{user_id}/status", headers=admin_headers,
                            json={"status": "on_incident", "note": "PHASE14-TEST Diensthabender"})
    assert response.status_code == 200, response.text
    listed = client.get("/api/command/analysts", headers=admin_headers).json()["items"]
    mine = [x for x in listed if x["id"] == user_id][0]
    assert mine["status"] == "on_incident"

    assert client.patch("/api/command/analysts/99999999/status", headers=admin_headers,
                        json={"status": "available"}).status_code == 404
    read_only_id = None
    with db.session() as con:
        row = db.one(con, "SELECT id FROM users WHERE username='phase14-readonly'")
        if row:
            read_only_id = row["id"]
    if read_only_id:
        forbidden = client.patch(f"/api/command/analysts/{read_only_id}/status",
                                 headers=admin_headers, json={"status": "available"})
        assert forbidden.status_code == 400
        assert "SOC-Analyst" in forbidden.text

    availability = client.post(f"/api/command/analysts/{user_id}/availability",
                               headers=admin_headers, json={
                                   "starts_at": "2030-01-01T00:00:00+00:00",
                                   "ends_at": "2030-01-02T00:00:00+00:00",
                                   "status": "on_call", "reason": "PHASE14-TEST Bereitschaft"})
    assert availability.status_code == 200, availability.text
    availability_id = availability.json()["id"]
    bad_window = client.post(f"/api/command/analysts/{user_id}/availability",
                             headers=admin_headers, json={
                                 "starts_at": "2030-01-02T00:00:00+00:00",
                                 "ends_at": "2030-01-01T00:00:00+00:00"})
    assert bad_window.status_code == 400
    assert client.delete(f"/api/command/analysts/availability/{availability_id}",
                         headers=admin_headers).status_code == 200
    assert _audit_detail("analyst_status_changed", "analysts")
    assert _audit_detail("analyst_availability_created", "analysts")


@pytest.mark.phase14
def test_task_dependencies_and_completion_are_protected_against_cycles(client, admin_headers,
                                                                      p14_incident_id):
    first = client.post("/api/command/tasks", headers=admin_headers, json={
        "incident_id": p14_incident_id, "title": "PHASE14-TEST Aufgabe A",
        "priority": "P2", "assigned_to": "admin"})
    assert first.status_code in (200, 201), first.text
    second = client.post("/api/command/tasks", headers=admin_headers, json={
        "incident_id": p14_incident_id, "title": "PHASE14-TEST Aufgabe B",
        "priority": "P3", "assigned_to": "admin"})
    assert second.status_code in (200, 201), second.text
    a, b = first.json()["id"], second.json()["id"]

    assert client.post(f"/api/command/tasks/{a}/dependencies", headers=admin_headers,
                       json={"depends_on": a}).status_code == 400
    assert client.post(f"/api/command/tasks/{a}/dependencies", headers=admin_headers,
                       json={"depends_on": 99999999}).status_code == 404
    assert client.post(f"/api/command/tasks/{a}/dependencies", headers=admin_headers,
                       json={"depends_on": b}).status_code == 200
    assert client.post(f"/api/command/tasks/{b}/dependencies", headers=admin_headers,
                       json={"depends_on": a}).status_code == 400
    blocked = client.post(f"/api/command/tasks/{a}/complete", headers=admin_headers)
    assert blocked.status_code == 400
    assert client.delete(f"/api/command/tasks/{a}/dependencies/{b}",
                         headers=admin_headers).status_code == 200
    assert client.post(f"/api/command/tasks/{a}/complete", headers=admin_headers).status_code == 200

    updates = client.patch(f"/api/command/tasks/{b}", headers=admin_headers, json={
        "updates": {"title": "PHASE14-TEST geändert", "status": "in_progress",
                    "incident_id": 99999999}})
    assert updates.status_code == 400
    assert client.get("/api/command/tasks?limit=500", headers=admin_headers).status_code == 200


@pytest.mark.phase14
def test_escalation_rules_reject_cycles_and_mass_assignment(client, admin_headers):
    prefix = "PHASE14-REGEL-" + db.now().replace(":", "").replace("-", "")
    base = {
        "name": prefix + "-A", "trigger_type": "response_warning", "priority_code": "P2",
        "threshold_minutes": 10, "level": 1, "max_level": 3, "cooldown_minutes": 5,
        "target_role": "", "target_users": ["admin"],
    }
    simulation = client.post("/api/command/escalation/rules/simulate", headers=admin_headers,
                             json=base)
    assert simulation.status_code == 200, simulation.text
    assert simulation.json()["valid"] is True, simulation.json()["warnings"]
    assert client.post("/api/command/escalation/rules/simulate", headers=admin_headers,
                       json={**base, "trigger_type": "unknown_trigger"}).status_code == 400

    first = client.post("/api/command/escalation/rules", headers=admin_headers,
                        json={**base, "name": prefix + "-1"})
    assert first.status_code in (200, 201), first.text
    rule_a = first.json()["id"]
    second = client.post("/api/command/escalation/rules", headers=admin_headers, json={
        **base, "name": prefix + "-2", "trigger_type": "work_warning", "level": 2})
    assert second.status_code in (200, 201), second.text
    rule_b = second.json()["id"]

    chained = client.patch(f"/api/command/escalation/rules/{rule_a}", headers=admin_headers,
                           json={"next_rule_id": rule_b})
    assert chained.status_code == 200, chained.text
    cycle = client.patch(f"/api/command/escalation/rules/{rule_b}", headers=admin_headers,
                         json={"next_rule_id": rule_a})
    assert cycle.status_code == 400
    self_ref = client.patch(f"/api/command/escalation/rules/{rule_a}", headers=admin_headers,
                            json={"next_rule_id": rule_a})
    assert self_ref.status_code == 400
    mass = client.patch(f"/api/command/escalation/rules/{rule_a}", headers=admin_headers,
                        json={"max_level": 99})
    assert mass.status_code == 400
    unknown = client.post("/api/command/escalation/rules", headers=admin_headers,
                          json={**base, "actor": "admin", "active": "1 OR 1=1"})
    assert unknown.status_code == 400
    assert client.post(f"/api/command/escalation/rules/{rule_a}/toggle", headers=admin_headers,
                       json={"active": False}).status_code == 200
    assert _audit_detail("escalation_rule_created", "escalation_rules")
    assert _audit_detail("escalation_rule_updated", "escalation_rules")


@pytest.mark.phase14
def test_notification_routes_and_sending_use_real_recipients(client, admin_headers,
                                                             p14_read_only_headers):
    unique_event = "task_due"
    route = client.post("/api/command/notifications/routes", headers=admin_headers, json={
        "event_type": unique_event, "role": "soc_manager", "channels": ["in_app"]})
    assert route.status_code in (200, 201), route.text
    route_id = route.json()["id"]
    duplicate = client.post("/api/command/notifications/routes", headers=admin_headers, json={
        "event_type": unique_event, "role": "soc_manager", "channels": ["in_app"]})
    assert duplicate.status_code == 400
    bad_channel = client.post("/api/command/notifications/routes", headers=admin_headers, json={
        "event_type": "comment_mention", "role": "analyst_l1", "channels": ["webhook"]})
    assert bad_channel.status_code == 400

    sent = client.post("/api/command/notifications/send", headers=admin_headers, json={
        "event_type": unique_event, "title": "PHASE14-TEST Benachrichtigung",
        "body": "PHASE14-TEST Körper", "role": "admin", "priority": "info"})
    assert sent.status_code == 200, sent.text
    assert sent.json()["results"]
    assert sent.json()["sent"] >= 1
    assert client.get("/api/command/notifications?role=admin&q=PHASE14",
                      headers=admin_headers).status_code == 200
    updated = client.patch(f"/api/command/notifications/routes/{route_id}",
                           headers=admin_headers, json={"channels": ["email"]})
    assert updated.status_code == 200
    assert client.delete(f"/api/command/notifications/routes/{route_id}",
                         headers=admin_headers).status_code == 200
    assert _audit_detail("notification_route_created", "command_notification_routes")
    assert _audit_detail("command_notification_sent", "notifications")


@pytest.mark.phase14
def test_shift_handover_requires_assigned_users_and_receiver_confirmation(
        client, admin_headers):
    me = client.get("/api/auth/me", headers=admin_headers).json()
    shift_id = "PHASE14-SHIFT-" + db.now().replace(":", "").replace("-", "")[:14]
    start = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat(timespec="seconds")
    end = (datetime.now(timezone.utc) + timedelta(days=1, hours=8)).isoformat(timespec="seconds")
    created = client.post("/api/command/shifts", headers=admin_headers, json={
        "id": shift_id, "name": "PHASE14-TEST Schicht",
        "starts_at": start, "ends_at": end})
    assert created.status_code in (200, 201), created.text
    assert client.post(f"/api/command/shifts/{shift_id}/assign", headers=admin_headers,
                       json={"user_id": me["id"], "role": "lead"}).status_code == 200
    with db.session() as con:
        other = db.one(con, "SELECT id FROM users WHERE id!=? AND status='active' LIMIT 1",
                       (me["id"],))
    assert other, "Für die Übergabe wird ein zweiter aktiver Benutzer benötigt"
    other_id = other["id"]
    assert client.post(f"/api/command/shifts/{shift_id}/assign", headers=admin_headers,
                       json={"user_id": other_id, "role": "member"}).status_code == 200
    assert client.post(f"/api/command/shifts/{shift_id}/assign", headers=admin_headers,
                       json={"user_id": 99999999, "role": "member"}).status_code == 404

    handover = client.post(f"/api/command/shifts/{shift_id}/handovers", headers=admin_headers,
                           json={"from_user_id": me["id"], "to_user_id": other_id,
                                 "summary": "PHASE14-TEST Übergabe",
                                 "open_items": ["PHASE14-TEST Punkt"]})
    assert handover.status_code in (200, 201), handover.text
    handover_id = handover.json()["id"]
    assert client.post(f"/api/command/handovers/{handover_id}/confirm",
                       headers=admin_headers).status_code == 400
    assert client.post(f"/api/command/shifts/{shift_id}/handovers", headers=admin_headers,
                       json={"from_user_id": me["id"], "to_user_id": me["id"],
                             "summary": "PHASE14-TEST ungültig"}).status_code == 400
    shifts = client.get("/api/command/shifts?from_ts=" + start.replace("+", "%2B"),
                        headers=admin_headers)
    assert shifts.status_code == 200, shifts.text
    saved = [x for x in shifts.json()["items"] if x["id"] == shift_id][0]
    assert any(h["id"] == handover_id and h["status"] == "pending" for h in saved["handovers"])
    assert _audit_detail("shift_created", "shifts")
    assert _audit_detail("shift_handover_created", "shift_handovers")


@pytest.mark.phase14
def test_infrastructure_reports_verified_sources_and_no_fake_components(client, admin_headers):
    response = client.get("/api/command/infrastructure", headers=admin_headers)
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["health"]["status"]
    assert isinstance(data["integration_types"], list)
    assert isinstance(data["groups"], list)
    assert isinstance(data["limitations"], list)
    assert "verified" in " ".join(data["limitations"]).lower() or data["integration_types"] == []


@pytest.mark.phase14
def test_frontend_wires_every_view_button_filter_and_live_controls():
    html = (ROOT / "static/index.html").read_text()
    js = (ROOT / "static/js/app.js").read_text()
    css = (ROOT / "static/css/soc.css").read_text()
    views = ("cmd-dashboard", "cmd-wall", "cmd-situation", "cmd-analysts", "cmd-planning",
             "cmd-incident", "cmd-escalation", "cmd-infrastructure", "cmd-analytics",
             "cmd-notifications", "cmd-settings")
    for view in views:
        assert f'data-view="{view}"' in html, view
        assert f"VIEWS['{view}']" in js, view
        assert f"'{view}':" in js, view
    for endpoint in ("overview", "status", "settings", "wall", "analysts", "teams", "tasks",
                     "escalation/rules", "escalation/events", "infrastructure", "analytics",
                     "notifications/routes", "notifications/send", "shifts"):
        assert "/api/command/" + endpoint in js, endpoint
    for marker in ("data-cmd", "handleCmdClick", "handleCmdModal", "cmd-wall-fullscreen",
                   "cmd-handover-confirm", "cmd-wall-next", "setTimeout(() => applyLiveFilter",
                   "now - (S.cmdWallSeq || 0) < 1200", "msg.kind === 'command'",
                   "classList.add('cmd-wall-full')"):
        assert marker in js, marker
    for marker in ("cmd-status-banner", "cmd-wall-meta", "cmd-wall-full", "cmd-note"):
        assert marker in css, marker


@pytest.mark.phase14
def test_config_limits_are_bounded_and_documented(client, admin_headers):
    assert 1 <= config.COMMAND_WALL_DEFAULT_LIMIT <= config.COMMAND_WALL_MAX_ITEMS
    assert config.COMMAND_WALL_STREAM_LIMIT <= config.COMMAND_WALL_MAX_ITEMS
    assert 1 <= config.COMMAND_ANALYTICS_MAX_DAYS <= 365
    assert 1 <= config.COMMAND_SHIFT_PLAN_MAX_DAYS <= 365
    assert config.COMMAND_SNAPSHOT_CACHE_SECONDS >= 0
    oversized = client.get(f"/api/command/wall?limit={config.COMMAND_WALL_MAX_ITEMS + 1}",
                           headers=admin_headers)
    assert oversized.status_code == 400
    assert command_center.ANALYST_ROLES >= {"admin", "soc_manager", "analyst_l1"}
