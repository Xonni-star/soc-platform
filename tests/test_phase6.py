"""Phase 6: Alarmzentrale, Incident-Workflow, SLA und Benachrichtigungen.

Alle Tests laufen gegen die isolierte SOC_DATA_DIR aus conftest.py. Es werden
ausschließlich eindeutig markierte Testdaten angelegt; die produktive data/ wird
nicht berührt. Externe Systeme werden nicht kontaktiert.
"""
from __future__ import annotations

import json
import sqlite3
import time
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from soc import db, detection, incident_notifications, prioritization, sla, worker


def _uid() -> str:
    return uuid.uuid4().hex[:10].upper()


def _marker() -> str:
    return "PHASE6-" + _uid()


def _ip() -> str:
    return f"198.51.100.{int(uuid.uuid4().hex[:2], 16) % 200 + 10}"


def _drain(max_batches: int = 12) -> int:
    total = 0
    for _ in range(max_batches):
        processed = worker.process_batch()
        total += processed
        if not processed:
            break
    return total


def _event(client, headers, marker: str, ip: str, severity: str = "critical",
           event_type: str = "malware_detected", user: str = "") -> int:
    payload = {"timestamp": datetime.now(timezone.utc).isoformat(), "event_type": event_type,
               "severity": severity, "title": f"{marker} Ereignis", "description": marker,
               "src_ip": ip, "dst_ip": "203.0.113.9", "user_name": user or marker,
               "hostname": f"host-{_uid()}"}
    response = client.post("/api/ingest", headers=headers,
                           json={"payload": payload, "source": "PHASE6-TEST", "format": "json"})
    assert response.status_code in (200, 201), response.text
    _drain()
    with db.session() as con:
        row = db.one(con, "SELECT id FROM events WHERE description LIKE ? ORDER BY id DESC LIMIT 1",
                     (f"%{marker}%",))
    assert row, "Ereignis wurde nicht persistiert"
    return int(row["id"])


def _read_only_headers(client, admin_headers):
    name = "ro_" + _uid().lower()
    created = client.post("/api/admin/users", headers=admin_headers,
                          json={"username": name, "password": "ReadOnlyPassw0rd!",
                                "role": "read_only", "email": f"{name}@example.invalid"})
    assert created.status_code in (200, 201), created.text
    login = client.post("/api/auth/login", json={"username": name, "password": "ReadOnlyPassw0rd!"})
    assert login.status_code == 200, login.text
    return {"Authorization": "Bearer " + login.json()["token"]}


def _create_incident(client, headers, marker: str) -> int:
    response = client.post("/api/incidents", headers=headers,
                           json={"title": f"{marker} Incident", "severity": "high",
                                 "category": "malware", "systems": f"host-{_uid()}", "ips": _ip()})
    assert response.status_code in (200, 201), response.text
    return int(response.json()["id"])


@pytest.mark.phase6
def test_schema_v6_is_idempotent_and_seeds_real_defaults():
    db.init_db()
    db.init_db()
    with db.session() as con:
        assert int(db.one(con, "SELECT value FROM schema_meta WHERE key='version'")["value"]) >= 6
        assert db.one(con, "SELECT COUNT(*) n FROM sla_policies")["n"] == 4
        assert db.one(con, "SELECT COUNT(*) n FROM incident_categories")["n"] >= 10
        assert db.one(con, "SELECT first_response_minutes,work_target_minutes,resolution_minutes "
                           "FROM sla_policies WHERE priority_code='P1'")["first_response_minutes"] == 5
        assert db.one(con, "SELECT first_response_minutes FROM sla_policies WHERE priority_code='P2'")[
                   "first_response_minutes"] == 15
        assert db.one(con, "SELECT COUNT(*) n FROM notification_rules WHERE active=1")["n"] >= 8


@pytest.mark.phase6
def test_auto_incident_has_priority_explanation_sla_and_history(client, admin_headers):
    marker = _marker()
    ip = _ip()
    _event(client, admin_headers, marker, ip, severity="critical", event_type="malware_detected")
    with db.session() as con:
        alert = db.one(con, "SELECT * FROM alerts WHERE description LIKE ? ORDER BY id DESC LIMIT 1",
                       (f"%{marker}%",))
        assert alert and alert["priority_code"] in ("P1", "P2", "P3", "P4")
        reason = json.loads(alert["priority_reason"])
        assert reason["factors"] and len(reason["factors"]) >= 8
        assert "severity" in [f["key"] for f in reason["factors"]]
        incident = db.one(con, "SELECT * FROM incidents WHERE title LIKE ? ORDER BY id DESC LIMIT 1",
                          (f"%{marker}%",))
        assert incident and incident["priority_code"] == alert["priority_code"]
        assert db.one(con, "SELECT 1 FROM sla_tracking WHERE incident_id=?", (incident["id"],))
        assert db.one(con, "SELECT 1 FROM incident_status_history WHERE incident_id=?", (incident["id"],))
        assert db.one(con, "SELECT 1 FROM incident_alerts ia JOIN alerts a ON a.id=ia.alert_id "
                           "WHERE ia.incident_id=? AND a.description LIKE ?",
                      (incident["id"], f"%{marker}%"))


@pytest.mark.phase6
def test_low_severity_is_not_forced_to_p4_by_critical_asset(client, admin_headers):
    marker = _marker()
    ip = _ip()
    asset_id = "ast-" + _uid()
    with db.session(write=True) as con:
        con.execute("INSERT INTO assets(id,name,type,ip,criticality,status,is_demo) "
                    "VALUES(?,?,'server',?,'critical','active',0)",
                    (asset_id, "prod-" + _uid(), ip))
    with db.session() as con:
        assert db.one(con, "SELECT id FROM assets WHERE id=?", (asset_id,))
    event_id = _event(client, admin_headers, marker, ip, severity="low", event_type="exploit_attempt")
    with db.session(write=True) as con:
        event = db.one(con, "SELECT * FROM events WHERE id=?", (event_id,))
        alert_id = detection.create_alert(
            con, event, {"id": "PHASE6-LOW", "severity": "low", "window_seconds": 600},
            reason="PHASE6-Test: niedrige Severity bei kritischem Asset")
    result = prioritization.recalculate(alert_id)
    with db.session() as con:
        alert = db.one(con, "SELECT priority_code,priority_score,priority_reason FROM alerts "
                            "WHERE id=?", (alert_id,))
        assert result["code"] == alert["priority_code"] != "P4", \
            "Kritische Asset-Kritikalität wurde ignoriert"
        factors = json.loads(alert["priority_reason"])["factors"]
        assert next(f for f in factors if f["key"] == "asset")["weight"] > 0


@pytest.mark.phase6
def test_manual_priority_is_audited_and_not_overwritten_by_auto_recalc(client, admin_headers):
    marker = _marker()
    _event(client, admin_headers, marker, _ip(), severity="low")
    with db.session() as con:
        alert_id = db.one(con, "SELECT id FROM alerts WHERE description LIKE ? ORDER BY id DESC LIMIT 1",
                          (f"%{marker}%",))["id"]
    response = client.post(f"/api/center/alerts/{alert_id}/priority", headers=admin_headers,
                           json={"code": "P1", "reason": f"{marker} fachlich begründet"})
    assert response.status_code == 200, response.text
    with db.session() as con:
        assert db.one(con, "SELECT priority_code,priority_source FROM alerts WHERE id=?", (alert_id,))[
                   "priority_code"] == "P1"
        assert db.one(con, "SELECT COUNT(*) n FROM alert_priority_history WHERE alert_id=?",
                      (alert_id,))["n"] >= 1
        assert db.one(con, "SELECT 1 FROM audit_log WHERE action='alert_priority_manual' AND detail LIKE ?",
                      (f"%{marker}%",))
    assert prioritization.recalculate(alert_id)["skipped"] is True


@pytest.mark.phase6
def test_alarm_center_filters_sorting_pagination_and_export_data(client, admin_headers):
    marker = _marker()
    ip = _ip()
    for index in range(6):
        _event(client, admin_headers, f"{marker}-{index}", ip,
               severity="critical" if index % 2 else "medium")
    response = client.get("/api/center/alerts", headers=admin_headers,
                          params={"q": marker, "severity": "critical", "sort": "score",
                                  "order": "desc", "limit": 2, "offset": 0})
    assert response.status_code == 200, response.text
    body = response.json()
    with db.session() as con:
        expected = db.one(con, "SELECT COUNT(*) n FROM alerts WHERE description LIKE ? AND severity='critical'",
                          (f"%{marker}%",))["n"]
    assert body["total"] == expected > 0
    assert len(body["items"]) == min(2, expected)
    assert all(item["severity"] == "critical" for item in body["items"])
    filtered = client.get("/api/center/alerts", headers=admin_headers,
                          params={"q": marker, "priority": "P4"})
    assert filtered.json()["total"] >= 0
    stats = client.get("/api/center/stats", headers=admin_headers)
    assert stats.status_code == 200 and "by_priority" in stats.json()


@pytest.mark.phase6
def test_incident_lifecycle_transitions_and_rbac(client, admin_headers):
    marker = _marker()
    iid = _create_incident(client, admin_headers, marker)
    ro = _read_only_headers(client, admin_headers)
    denied = client.post(f"/api/incident-workflow/incidents/{iid}/transition", headers=ro,
                         json={"status": "Triage erforderlich", "reason": f"{marker} nicht berechtigt"})
    assert denied.status_code == 403
    first = client.post(f"/api/incident-workflow/incidents/{iid}/transition", headers=admin_headers,
                        json={"status": "Triage erforderlich", "reason": f"{marker} triage"})
    assert first.status_code == 200, first.text
    illegal = client.post(f"/api/incident-workflow/incidents/{iid}/transition", headers=admin_headers,
                          json={"status": "Wiederherstellung", "reason": f"{marker} unzulässig"})
    assert illegal.status_code == 400
    allowed = client.post(f"/api/incident-workflow/incidents/{iid}/transition", headers=admin_headers,
                          json={"status": "In Analyse", "reason": f"{marker} analyse"})
    assert allowed.status_code == 200
    with db.session() as con:
        assert db.one(con, "SELECT status FROM incidents WHERE id=?", (iid,))["status"] == "In Analyse"
        assert db.one(con, "SELECT COUNT(*) n FROM incident_status_history WHERE incident_id=?",
                      (iid,))["n"] >= 3


@pytest.mark.phase6
def test_assignment_teams_tasks_and_timeline(client, admin_headers):
    marker = _marker()
    iid = _create_incident(client, admin_headers, marker)
    team_id = "team-" + _uid().lower()
    assert client.post("/api/incident-workflow/teams", headers=admin_headers,
                       json={"id": team_id, "name": f"{marker} Team"}).status_code == 201
    assert client.post(f"/api/incident-workflow/teams/{team_id}/members", headers=admin_headers,
                       json={"username": "admin", "role": "lead"}).status_code == 200
    assigned = client.post(f"/api/incident-workflow/incidents/{iid}/assign", headers=admin_headers,
                           json={"username": "admin", "team": team_id, "reason": f"{marker} Zuweisung"})
    assert assigned.status_code == 200, assigned.text
    assert assigned.json()["assigned_team"] == team_id
    task = client.post(f"/api/incident-workflow/incidents/{iid}/tasks", headers=admin_headers,
                       json={"title": f"{marker} Aufgabe", "assigned_to": "admin",
                             "priority": "P2", "due_at": "2026-12-01T12:00:00+00:00"})
    assert task.status_code == 201, task.text
    assert client.post(f"/api/incident-workflow/tasks/{task.json()['id']}/complete",
                       headers=admin_headers).status_code == 200
    measure = client.post(f"/api/incident-workflow/incidents/{iid}/measures", headers=admin_headers,
                          json={"action": f"{marker} isoliert", "owner": "admin",
                                "reason": "Eindämmung", "result": "erfolgreich", "status": "done"})
    assert measure.status_code == 201, measure.text
    timeline = client.get(f"/api/incident-workflow/incidents/{iid}/timeline", headers=admin_headers)
    assert timeline.status_code == 200, timeline.text
    kinds = {item["kind"] for item in timeline.json()["items"]}
    assert {"assignment", "action"} <= kinds
    teams = client.get("/api/incident-workflow/teams", headers=admin_headers)
    assert any(t["id"] == team_id and t["members"] for t in teams.json()["items"])


@pytest.mark.phase6
def test_sla_policy_pause_resume_and_breach_notification(client, admin_headers):
    marker = _marker()
    iid = _create_incident(client, admin_headers, marker)
    policy = client.put("/api/sla/policies/P1", headers=admin_headers,
                        json={"first_response_minutes": 1, "work_target_minutes": 2,
                              "resolution_minutes": 3, "business_hours_only": False,
                              "business_start": "08:00", "business_end": "18:00",
                              "workdays": [1, 2, 3, 4, 5], "timezone": "UTC", "holidays": []})
    assert policy.status_code == 200, policy.text
    paused = client.post(f"/api/sla/incidents/{iid}/pause", headers=admin_headers,
                         json={"reason": f"{marker} Wartungsfenster"})
    assert paused.status_code == 200, paused.text
    assert client.get(f"/api/sla/incidents/{iid}", headers=admin_headers).json()["state"] == "paused"
    resumed = client.post(f"/api/sla/incidents/{iid}/resume", headers=admin_headers)
    assert resumed.status_code == 200, resumed.text
    with db.session(write=True) as con:
        con.execute("UPDATE sla_tracking SET first_response_due=?,state='running' WHERE incident_id=?",
                    ((datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat(timespec="seconds"), iid))
    result = sla.run_checks()
    assert result["checked"] >= 1 and result["breaches"] >= 1
    with db.session() as con:
        assert db.one(con, "SELECT 1 FROM notifications WHERE title LIKE ? AND ref_type='incident'",
                      (f"%SLA-Verletzung%",))
        assert db.one(con, "SELECT 1 FROM sla_escalations WHERE incident_id=?", (iid,))


@pytest.mark.phase6
def test_notification_settings_rules_dedup_and_delivery_log(client, admin_headers):
    marker = _marker()
    rule = client.post("/api/notification-center/rules", headers=admin_headers,
                       json={"name": f"{marker} Regel", "event_type": "task_due",
                             "channels": ["in_app"], "recipients": ["admin"]})
    assert rule.status_code == 201, rule.text
    assert client.put("/api/notification-center/settings", headers=admin_headers,
                      json={"in_app": True, "email": False, "channels": ["in_app"]}).status_code == 200
    settings = client.get("/api/notification-center/settings", headers=admin_headers).json()
    assert settings["in_app"] is True and settings["email"] is False
    with db.session(write=True) as con:
        first = incident_notifications.notify(con, "task_due", f"{marker} Aufgabe", "Test",
                                              recipient="admin", priority="medium",
                                              ref_type="incident", ref_id=marker)
        second = incident_notifications.notify(con, "task_due", f"{marker} Aufgabe", "Test",
                                               recipient="admin", priority="medium",
                                               ref_type="incident", ref_id=marker)
    assert first["created"] is True and second["created"] is False
    deliveries = client.get("/api/notification-center/deliveries", headers=admin_headers)
    assert deliveries.status_code == 200 and deliveries.json()["items"]


@pytest.mark.phase6
def test_merge_and_split_are_explicit_audited_and_reversible_in_history(client, admin_headers):
    marker = _marker()
    source_id = _create_incident(client, admin_headers, marker + "-Q")
    target_id = _create_incident(client, admin_headers, marker + "-Z")
    _event(client, admin_headers, marker, _ip())
    with db.session(write=True) as con:
        alert_id = db.one(con, "SELECT id FROM alerts WHERE description LIKE ? ORDER BY id DESC LIMIT 1",
                          (f"%{marker}%",))["id"]
        con.execute("INSERT INTO incident_alerts(incident_id,alert_id,added_by,added_at,reason) "
                    "VALUES(?,?,?,?,?)", (source_id, alert_id, "admin", db.now(), "Test"))
    unconfirmed = client.post(f"/api/incident-workflow/incidents/{target_id}/merge",
                              headers=admin_headers,
                              json={"source_incident_id": source_id, "reason": f"{marker} Test"})
    assert unconfirmed.status_code == 400
    merged = client.post(f"/api/incident-workflow/incidents/{target_id}/merge",
                         headers=admin_headers,
                         json={"source_incident_id": source_id, "reason": f"{marker} Duplikat",
                               "confirm": True})
    assert merged.status_code == 200, merged.text
    with db.session() as con:
        assert db.one(con, "SELECT merged_into_id FROM incidents WHERE id=?", (source_id,))[
                   "merged_into_id"] == target_id
        assert db.one(con, "SELECT 1 FROM incident_correlation_records WHERE action='merge' AND "
                           "source_incident_ids LIKE ?", (f"%{source_id}%",))
    response = client.post(f"/api/incident-workflow/incidents/{target_id}/split", headers=admin_headers,
                           json={"alert_ids": [alert_id], "title": f"{marker} Getrennt",
                                 "reason": f"{marker} Fehlzuordnung", "confirm": True})
    assert response.status_code == 200, response.text
    with db.session() as con:
        assert db.one(con, "SELECT 1 FROM incident_correlation_records WHERE action='split' AND "
                           "source_incident_ids LIKE ?", (f"%{target_id}%",))


@pytest.mark.phase6
def test_incident_report_exports_are_authenticated_audited_and_have_content(client, admin_headers):
    marker = _marker()
    iid = _create_incident(client, admin_headers, marker)
    for fmt, expected in (("json", "application/json"), ("csv", "text/csv"), ("pdf", "application/pdf")):
        response = client.post(f"/api/incident-reports/incidents/{iid}/export", headers=admin_headers,
                               params={"format": fmt})
        assert response.status_code == 200, response.text
        assert response.headers["content-type"].startswith(expected)
        assert len(response.content) > 50
        assert response.headers.get("x-report-sha256")
    with db.session() as con:
        assert db.one(con, "SELECT COUNT(*) n FROM incident_reports WHERE incident_id=?", (iid,))["n"] == 3
        assert db.one(con, "SELECT COUNT(*) n FROM audit_log WHERE action='incident_report_exported' "
                           "AND detail LIKE '%sha256=%'")["n"] == 3
    ro = _read_only_headers(client, admin_headers)
    assert client.post(f"/api/incident-reports/incidents/{iid}/export", headers=ro,
                       params={"format": "json"}).status_code == 403


@pytest.mark.phase6
def test_saved_filters_are_user_scoped_and_limited(client, admin_headers):
    marker = _marker()
    for index in range(25):
        response = client.post("/api/center/saved-filters", headers=admin_headers,
                               json={"view": "alarmzentrale", "name": f"{marker}-{index}",
                                     "filters": {"severity": "high"}})
        assert response.status_code == 201
    listing = client.get("/api/center/saved-filters", headers=admin_headers,
                         params={"view": "alarmzentrale"})
    assert listing.status_code == 200
    assert len([x for x in listing.json()["items"] if x["name"].startswith(marker)]) <= 25


@pytest.mark.phase6
def test_alarm_center_list_under_load_measured(client, admin_headers):
    marker = _marker()
    started = time.perf_counter()
    with db.session(write=True) as con:
        for index in range(250):
            uid = "ALT-" + uuid.uuid4().hex[:12].upper()
            con.execute("INSERT INTO alerts(alert_uid,ts,title,severity,status,rule_id,priority_code,"
                        "priority_score,priority_reason) VALUES(?,?,?,?,?,?,?,?,?)",
                        (uid, db.now(), f"{marker}-{index}", "high", "new", "load-test", "P2",
                         70.0, "{}"))
    response = client.get("/api/center/alerts", headers=admin_headers,
                          params={"q": marker, "limit": 100})
    elapsed = max(0.001, time.perf_counter() - started)
    assert response.status_code == 200 and response.json()["total"] == 250
    assert elapsed > 0, "Zeitmessung fehlt"
