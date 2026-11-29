"""Phase 10 – SOAR mit echten Regelausführungen und Freigabeentscheidungen.

Kritische Aktionen werden nur vorgemerkt; alle Zustände, Benachrichtigungen
und Audit-Einträge werden gegen die Datenbank geprüft. Es werden keine
Firewall- oder Systemänderungen ausgeführt.
"""
from __future__ import annotations

import json
import uuid

import pytest

from soc import db, soar as soar_core

pytestmark = pytest.mark.phase10


def _uid() -> str:
    return uuid.uuid4().hex[:10]


def _rule_id(prefix: str = "p10-rule") -> str:
    return prefix + "-" + _uid()


def _user_headers(client, admin_headers, role: str, permissions: list[str] | None = None):
    username = "p10-" + role + "-" + _uid()
    password = "Phase10Passw0rd!"
    created = client.post("/api/admin/users", headers=admin_headers, json={
        "username": username, "password": password, "role": role,
        "full_name": "P10 " + role})
    assert created.status_code == 201, created.text
    if permissions:
        with db.session(write=True) as con:
            for permission in permissions:
                con.execute("INSERT OR REPLACE INTO user_permissions"
                            "(user_id,permission,effect,granted_by,granted_at) "
                            "VALUES(?,?,'allow',NULL,?)", (created.json()["id"], permission, db.now()))
    login = client.post("/api/auth/login", json={"username": username, "password": password})
    assert login.status_code == 200, login.text
    return {"Authorization": "Bearer " + login.json()["token"]}, username, created.json()["id"]


def _create_rule(client, admin_headers, rule_id: str, actions: list[dict],
                 trigger: dict | None = None, enabled: bool = True):
    response = client.post("/api/soar/rules", headers=admin_headers, json={
        "id": rule_id, "name": "P10 Regel " + rule_id,
        "trigger": trigger or {"event_type": ["p10-never"], "severity": ["critical"]},
        "actions": actions, "enabled": enabled})
    assert response.status_code == 201, response.text
    return response


def _cleanup_rule(rule_id: str) -> None:
    with db.session(write=True) as con:
        con.execute("DELETE FROM soar_executions WHERE rule_id=?", (rule_id,))
        con.execute("DELETE FROM notifications WHERE ref_type='soar' AND ref_id=?", (rule_id,))
        con.execute("DELETE FROM soar_rules WHERE id=?", (rule_id,))


def _insert_event(marker: str, src_ip: str, severity: str = "high",
                  event_type: str = "auth_failed") -> dict:
    with db.session(write=True) as con:
        event_uid = marker + "-" + _uid()
        con.execute("INSERT INTO events(event_uid,ts,received_at,source,event_type,severity,title,src_ip) "
                    "VALUES(?,?,?,?,?,?,?,?)",
                    (event_uid, db.now(), db.now(), "p10", event_type, severity,
                     "P10 Ereignis", src_ip))
        return dict(db.one(con, "SELECT * FROM events WHERE event_uid=?", (event_uid,)))


def _insert_incident(marker: str) -> int:
    with db.session(write=True) as con:
        uid = "INC-P10-" + _uid()
        con.execute("INSERT INTO incidents(incident_uid,title,severity,detected_at,created_at,updated_at) "
                    "VALUES(?,?,?,?,?,?)", (uid, "P10 Incident " + marker, "high",
                                           db.now(), db.now(), db.now()))
        return int(con.execute("SELECT last_insert_rowid()").fetchone()[0])


def _audit(action: str, entity_id: str) -> list[dict]:
    with db.session() as con:
        return db.rows(con, "SELECT * FROM audit_log WHERE action=? AND entity_id=? ORDER BY id DESC",
                       (action, entity_id))


@pytest.mark.phase10
def test_rule_create_upsert_json_fields_toggle_and_strict_toggle_body(client, admin_headers):
    rule_id = _rule_id()
    trigger = {"event_type": ["auth_failed"], "severity": ["high"], "min_count": 2}
    actions = [{"type": "notify", "target": "all", "value": "P10"}]
    assert _create_rule(client, admin_headers, rule_id, actions, trigger).status_code == 201
    changed_actions = [{"type": "enrich_ioc", "value": "p10-update"}]
    assert _create_rule(client, admin_headers, rule_id, changed_actions, trigger).status_code == 201
    with db.session() as con:
        row = db.one(con, "SELECT * FROM soar_rules WHERE id=?", (rule_id,))
    assert row and json.loads(row["trigger"]) == trigger
    assert json.loads(row["actions"]) == changed_actions
    assert row["enabled"] == 1

    bad = client.put(f"/api/soar/rules/{rule_id}/enabled", headers=admin_headers, json={})
    assert bad.status_code == 422
    toggled = client.put(f"/api/soar/rules/{rule_id}/enabled", headers=admin_headers,
                         json={"enabled": False})
    assert toggled.status_code == 200 and toggled.json()["enabled"] is False
    with db.session() as con:
        assert db.one(con, "SELECT enabled FROM soar_rules WHERE id=?", (rule_id,))["enabled"] == 0
    assert _audit("soar_rule_toggle", rule_id)
    _cleanup_rule(rule_id)


@pytest.mark.phase10
def test_trigger_matches_severity_event_type_and_min_count(client, admin_headers):
    marker = _uid()
    src_ip = "198.19.10." + str(uuid.uuid4().int % 100 + 10)
    events = [_insert_event(marker, src_ip) for _ in range(3)]
    event = events[-1]
    with db.session() as con:
        assert soar_core._trigger_matches(con, event, {"severity": ["high"],
                                                        "event_type": ["auth_failed"]}) is True
        assert soar_core._trigger_matches(con, event, {"severity": ["critical"]}) is False
        assert soar_core._trigger_matches(con, event, {"event_type": ["network_scan"]}) is False
        assert soar_core._trigger_matches(con, event, {"min_count": 3, "window_seconds": 300,
                                                       "event_type": ["auth_failed"]}) is True
        assert soar_core._trigger_matches(con, event, {"min_count": 4, "window_seconds": 300,
                                                       "event_type": ["auth_failed"]}) is False
    with db.session(write=True) as con:
        con.execute("DELETE FROM events WHERE event_uid LIKE ?", (marker + "-%",))


@pytest.mark.phase10
def test_noncritical_actions_execute_with_real_notification_and_comment(client, admin_headers):
    marker = _uid()
    rule_id = _rule_id("p10-noncritical")
    src_ip = "198.19.11." + str(uuid.uuid4().int % 100 + 10)
    _create_rule(client, admin_headers, rule_id, [
        {"type": "priority", "value": "critical"},
        {"type": "notify", "target": "all", "value": "P10 Hinweis " + marker},
        {"type": "comment", "value": "P10 Kommentar " + marker},
        {"type": "enrich_ioc", "value": "p10-ioc-" + marker},
    ], {"event_type": ["auth_failed"], "severity": ["high"]})
    event = _insert_event(marker, src_ip)
    incident_id = _insert_incident(marker)
    try:
        with db.session(write=True) as con:
            results = soar_core.evaluate(con, event, [], incident_id)
        assert results == [("priority", "executed"), ("notify", "executed"),
                           ("comment", "executed"), ("enrich_ioc", "executed")]
        with db.session() as con:
            executions = db.rows(con, "SELECT * FROM soar_executions WHERE rule_id=? ORDER BY id", (rule_id,))
            comment = db.one(con, "SELECT text,author FROM incident_comments WHERE incident_id=? "
                                  "AND text LIKE ?", (incident_id, "%" + marker + "%"))
            notice = db.one(con, "SELECT recipient,title,body,priority FROM notifications "
                                 "WHERE title LIKE ? AND ref_type='' ORDER BY id DESC LIMIT 1",
                            ("%SOC-Alarm%",))
            incident = db.one(con, "SELECT severity FROM incidents WHERE id=?", (incident_id,))
            firewall = db.one(con, "SELECT COUNT(*) AS n FROM firewall_rules WHERE comment LIKE ?",
                              ("%" + marker + "%",))
        assert len(executions) == 4 and all(row["status"] == "executed" for row in executions)
        assert comment and comment["author"] == "soar" and marker in comment["text"]
        assert notice and notice["recipient"] == "all" and marker in notice["body"]
        assert incident["severity"] == "critical"
        assert firewall["n"] == 0
    finally:
        _cleanup_rule(rule_id)
        with db.session(write=True) as con:
            con.execute("DELETE FROM incident_comments WHERE incident_id=?", (incident_id,))
            con.execute("DELETE FROM incidents WHERE id=?", (incident_id,))
            con.execute("DELETE FROM events WHERE event_uid=?", (event["event_uid"],))


@pytest.mark.phase10
def test_all_critical_actions_stay_pending_without_system_changes(client, admin_headers):
    marker = _uid()
    rule_id = _rule_id("p10-critical")
    src_ip = "198.19.12." + str(uuid.uuid4().int % 100 + 10)
    _create_rule(client, admin_headers, rule_id, [
        {"type": "block_ip", "target": src_ip},
        {"type": "isolate_endpoint", "target": "host-p10-" + marker},
        {"type": "change_firewall", "target": src_ip, "value": "deny " + marker},
    ], {"event_type": ["auth_failed"], "severity": ["high"]})
    event = _insert_event(marker, src_ip)
    try:
        with db.session(write=True) as con:
            results = soar_core.evaluate(con, event, [], None)
        assert [status for _, status in results] == ["pending_approval"] * 3
        with db.session() as con:
            rows = db.rows(con, "SELECT * FROM soar_executions WHERE rule_id=? ORDER BY id", (rule_id,))
            firewall = db.one(con, "SELECT COUNT(*) AS n FROM firewall_rules WHERE src=? OR comment LIKE ?",
                              (src_ip, "%" + marker + "%"))
        assert {row["action"] for row in rows} == soar_core.CRITICAL_ACTIONS
        assert len(rows) == 3
        assert all(row["status"] == "pending_approval" for row in rows)
        assert all("keine Firewall- oder Systemänderung" in row["detail"] for row in rows)
        assert all(not row["approved_by"] and not row["approval_ts"] for row in rows)
        assert firewall["n"] == 0
    finally:
        _cleanup_rule(rule_id)
        with db.session(write=True) as con:
            con.execute("DELETE FROM events WHERE event_uid=?", (event["event_uid"],))


@pytest.mark.phase10
def test_approval_sets_manual_state_and_audits_reason(client, admin_headers):
    rule_id = _rule_id("p10-approve")
    _create_rule(client, admin_headers, rule_id, [{"type": "block_ip", "target": "198.19.13.9"}],
                 {"event_type": ["auth_failed"], "severity": ["high"]})
    event = _insert_event("approve", "198.19.13.9")
    try:
        with db.session(write=True) as con:
            soar_core.evaluate(con, event, [], None)
            execution = db.one(con, "SELECT id FROM soar_executions WHERE rule_id=?", (rule_id,))
        reason = "P10 Freigabe " + _uid()
        response = client.post(f"/api/soar/executions/{execution['id']}/approve",
                               headers=admin_headers, json={"reason": reason})
        assert response.status_code == 200, response.text
        with db.session() as con:
            row = db.one(con, "SELECT * FROM soar_executions WHERE id=?", (execution["id"],))
            audit = db.one(con, "SELECT * FROM audit_log WHERE action='soar_approval_granted' "
                                "AND entity_id=? ORDER BY id DESC LIMIT 1", (str(execution["id"]),))
        assert row["status"] == "approved_manual" and row["approved_by"] == "admin"
        assert row["approval_ts"] and "ausschließlich manuell" in row["detail"]
        assert audit and audit["actor"] == "admin" and audit["detail"] == reason
    finally:
        _cleanup_rule(rule_id)
        with db.session(write=True) as con:
            con.execute("DELETE FROM events WHERE event_uid=?", (event["event_uid"],))


@pytest.mark.phase10
def test_denial_sets_denied_and_audits_reason(client, admin_headers):
    rule_id = _rule_id("p10-deny")
    _create_rule(client, admin_headers, rule_id, [{"type": "isolate_endpoint", "target": "host-p10"}],
                 {"event_type": ["auth_failed"], "severity": ["high"]})
    event = _insert_event("deny", "198.19.14.9")
    try:
        with db.session(write=True) as con:
            soar_core.evaluate(con, event, [], None)
            execution = db.one(con, "SELECT id FROM soar_executions WHERE rule_id=?", (rule_id,))
        reason = "P10 Ablehnung " + _uid()
        response = client.post(f"/api/soar/executions/{execution['id']}/deny",
                               headers=admin_headers, json={"reason": reason})
        assert response.status_code == 200, response.text
        with db.session() as con:
            row = db.one(con, "SELECT * FROM soar_executions WHERE id=?", (execution["id"],))
            audit = db.one(con, "SELECT * FROM audit_log WHERE action='soar_approval_denied' "
                                "AND entity_id=? ORDER BY id DESC LIMIT 1", (str(execution["id"]),))
        assert row["status"] == "denied" and row["detail"] == "Freigabe verweigert; keine Aktion ausgeführt"
        assert audit and audit["actor"] == "admin" and audit["detail"] == reason
    finally:
        _cleanup_rule(rule_id)
        with db.session(write=True) as con:
            con.execute("DELETE FROM events WHERE event_uid=?", (event["event_uid"],))


@pytest.mark.phase10
def test_duplicate_unknown_and_noncritical_decisions_are_rejected(client, admin_headers):
    rule_id = _rule_id("p10-invalid")
    _create_rule(client, admin_headers, rule_id, [
        {"type": "block_ip", "target": "198.19.15.9"},
        {"type": "notify", "target": "all", "value": "P10"},
    ], {"event_type": ["auth_failed"], "severity": ["high"]})
    event = _insert_event("invalid", "198.19.15.9")
    try:
        with db.session(write=True) as con:
            soar_core.evaluate(con, event, [], None)
            critical = db.one(con, "SELECT id FROM soar_executions WHERE rule_id=? AND action='block_ip'",
                              (rule_id,))
            plain = db.one(con, "SELECT id FROM soar_executions WHERE rule_id=? AND action='notify'",
                           (rule_id,))
        assert client.post(f"/api/soar/executions/{critical['id']}/approve",
                           headers=admin_headers, json={}).status_code == 200
        assert client.post(f"/api/soar/executions/{critical['id']}/approve",
                           headers=admin_headers, json={}).status_code == 400
        assert client.post(f"/api/soar/executions/{critical['id']}/deny",
                           headers=admin_headers, json={}).status_code == 400
        assert client.post(f"/api/soar/executions/{plain['id']}/approve",
                           headers=admin_headers, json={}).status_code == 400
        assert client.post("/api/soar/executions/99999999/approve",
                           headers=admin_headers, json={}).status_code == 400
    finally:
        _cleanup_rule(rule_id)
        with db.session(write=True) as con:
            con.execute("DELETE FROM events WHERE event_uid=?", (event["event_uid"],))


@pytest.mark.phase10
def test_critical_execution_creates_high_priority_soar_notification(client, admin_headers):
    rule_id = _rule_id("p10-notify")
    src_ip = "198.19.16." + str(uuid.uuid4().int % 100 + 10)
    _create_rule(client, admin_headers, rule_id, [{"type": "change_firewall", "target": src_ip}],
                 {"event_type": ["auth_failed"], "severity": ["high"]})
    event = _insert_event("notify", src_ip)
    try:
        with db.session(write=True) as con:
            soar_core.evaluate(con, event, [], None)
        with db.session() as con:
            notice = db.one(con, "SELECT * FROM notifications WHERE ref_type='soar' AND ref_id=? "
                                 "ORDER BY id DESC LIMIT 1", (rule_id,))
        assert notice and notice["recipient"] == "all"
        assert notice["priority"] in ("high", "critical") and notice["priority"] == "critical"
        assert notice["title"].startswith("Freigabe erforderlich:")
        assert "change_firewall" in notice["body"]
    finally:
        _cleanup_rule(rule_id)
        with db.session(write=True) as con:
            con.execute("DELETE FROM events WHERE event_uid=?", (event["event_uid"],))


@pytest.mark.phase10
def test_execution_filter_and_stats_against_real_rows(client, admin_headers):
    rule_id = _rule_id("p10-stats")
    src_ip = "198.19.17." + str(uuid.uuid4().int % 100 + 10)
    _create_rule(client, admin_headers, rule_id, [
        {"type": "notify", "target": "all", "value": "P10 Stats"},
        {"type": "block_ip", "target": src_ip},
    ], {"event_type": ["auth_failed"], "severity": ["high"]})
    event = _insert_event("stats", src_ip)
    try:
        with db.session(write=True) as con:
            soar_core.evaluate(con, event, [], None)
        pending = client.get("/api/soar/executions", headers=admin_headers,
                             params={"status": "pending_approval", "limit": 500})
        assert pending.status_code == 200, pending.text
        own = [row for row in pending.json()["items"] if row["rule_id"] == rule_id]
        assert len(own) == 1 and all(row["status"] == "pending_approval" for row in pending.json()["items"])
        stats = client.get("/api/soar/stats", headers=admin_headers)
        assert stats.status_code == 200, stats.text
        payload = stats.json()
        with db.session() as con:
            expected_pending = db.one(con, "SELECT COUNT(*) AS n FROM soar_executions "
                                           "WHERE status='pending_approval'")["n"]
            expected_actions = {row["action"]: row["n"] for row in db.rows(
                con, "SELECT action,COUNT(*) AS n FROM soar_executions GROUP BY action")}
        assert payload["pending"] == expected_pending
        assert payload["rules"] >= 1 and payload["executed"] >= 1
        for row in payload["by_action"]:
            assert expected_actions.get(row["action"], 0) == row["n"]
        assert {"notify", "block_ip"} <= {row["action"] for row in payload["by_action"]}
    finally:
        _cleanup_rule(rule_id)
        with db.session(write=True) as con:
            con.execute("DELETE FROM events WHERE event_uid=?", (event["event_uid"],))


@pytest.mark.phase10
def test_soar_rbac_separates_view_execute_and_approve(client, admin_headers):
    readonly, readonly_user, readonly_id = _user_headers(client, admin_headers, "read_only",
                                                          ["soar.view"])
    auditor, auditor_user, _ = _user_headers(client, admin_headers, "auditor")
    manager, manager_user, _ = _user_headers(client, admin_headers, "soc_manager")
    analyst, analyst_user, _ = _user_headers(client, admin_headers, "analyst_l3")
    assert readonly_id
    rule_id = _rule_id("p10-rbac")
    pending_ids = []
    for role in ("manager", "analyst"):
        with db.session(write=True) as con:
            con.execute("INSERT INTO soar_executions(ts,rule_id,action,target,status,detail) "
                        "VALUES(?,?,'block_ip','198.19.18.9','pending_approval','P10 RBAC')",
                        (db.now(), rule_id))
            pending_ids.append(int(con.execute("SELECT last_insert_rowid()").fetchone()[0]))

    for headers in (readonly, auditor, manager, analyst):
        assert client.get("/api/soar/rules", headers=headers).status_code == 200
    for headers in (readonly, auditor, manager):
        response = client.post("/api/soar/rules", headers=headers, json={
            "id": rule_id + "-denied", "name": "P10 verweigert", "trigger": {}, "actions": []})
        assert response.status_code == 403, response.text
    assert client.post("/api/soar/rules", headers=analyst, json={
        "id": rule_id, "name": "P10 Analyst", "trigger": {}, "actions": []}).status_code == 201

    assert client.post(f"/api/soar/executions/{pending_ids[0]}/approve",
                       headers=readonly, json={}).status_code == 403
    assert client.post(f"/api/soar/executions/{pending_ids[0]}/approve",
                       headers=auditor, json={}).status_code == 403
    assert client.post(f"/api/soar/executions/{pending_ids[0]}/approve",
                       headers=manager, json={"reason": "P10 Manager"}).status_code == 200
    assert client.post(f"/api/soar/executions/{pending_ids[1]}/approve",
                       headers=analyst, json={"reason": "P10 Analyst"}).status_code == 200

    with db.session() as con:
        denials = db.rows(con, "SELECT username,ip FROM auth_events "
                               "WHERE event_type='authorization_denied' AND username IN (?,?)",
                          (readonly_user, auditor_user))
        audit = db.rows(con, "SELECT action,actor,entity FROM audit_log "
                             "WHERE action='authorization_denied' AND actor IN (?,?)",
                        (readonly_user, auditor_user))
    assert {row["username"] for row in denials} == {readonly_user, auditor_user}
    assert all(row["ip"] == "testclient" for row in denials)
    assert audit and {row["actor"] for row in audit} == {readonly_user, auditor_user}
    assert manager_user and analyst_user
    _cleanup_rule(rule_id)
    _cleanup_rule(rule_id + "-denied")


@pytest.mark.phase10
def test_rule_and_decision_audits_carry_actor_reason_entity_and_id(client, admin_headers):
    headers, username, _ = _user_headers(client, admin_headers, "analyst_l3")
    rule_id = _rule_id("p10-audit")
    _create_rule(client, headers, rule_id, [
        {"type": "block_ip", "target": "198.19.19.9"},
        {"type": "isolate_endpoint", "target": "host-p10-audit"},
    ], {"event_type": ["auth_failed"], "severity": ["high"]})
    try:
        assert client.put(f"/api/soar/rules/{rule_id}/enabled", headers=headers,
                          json={"enabled": False}).status_code == 200
        with db.session(write=True) as con:
            for index in range(2):
                con.execute("INSERT INTO soar_executions(ts,rule_id,action,target,status,detail) "
                            "VALUES(?,?,'block_ip','198.19.19.9','pending_approval','P10 Audit')",
                            (db.now(), rule_id))
            rows = db.rows(con, "SELECT id FROM soar_executions WHERE rule_id=? ORDER BY id", (rule_id,))
        approve_reason = "P10 Grund Freigabe " + _uid()
        deny_reason = "P10 Grund Ablehnung " + _uid()
        assert client.post(f"/api/soar/executions/{rows[0]['id']}/approve", headers=headers,
                           json={"reason": approve_reason}).status_code == 200
        assert client.post(f"/api/soar/executions/{rows[1]['id']}/deny", headers=headers,
                           json={"reason": deny_reason}).status_code == 200
        with db.session() as con:
            approved = db.one(con, "SELECT approved_by FROM soar_executions WHERE id=?", (rows[0]["id"],))
            save = db.one(con, "SELECT * FROM audit_log WHERE action='soar_rule_saved' AND entity_id=? "
                               "ORDER BY id DESC LIMIT 1", (rule_id,))
            toggle = db.one(con, "SELECT * FROM audit_log WHERE action='soar_rule_toggle' AND entity_id=? "
                                 "ORDER BY id DESC LIMIT 1", (rule_id,))
            allow = db.one(con, "SELECT * FROM audit_log WHERE action='soar_approval_granted' "
                                "AND entity_id=? ORDER BY id DESC LIMIT 1", (str(rows[0]["id"]),))
            deny = db.one(con, "SELECT * FROM audit_log WHERE action='soar_approval_denied' "
                               "AND entity_id=? ORDER BY id DESC LIMIT 1", (str(rows[1]["id"]),))
        assert approved["approved_by"] == username
        for row in (save, toggle, allow, deny):
            assert row and row["actor"] == username and row["entity"] in ("soar_rules", "soar_executions")
        assert save["entity_id"] == rule_id and toggle["entity_id"] == rule_id
        assert allow["entity_id"] == str(rows[0]["id"]) and allow["detail"] == approve_reason
        assert deny["entity_id"] == str(rows[1]["id"]) and deny["detail"] == deny_reason
    finally:
        _cleanup_rule(rule_id)
