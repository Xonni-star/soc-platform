"""Regressionsprüfung für Audit-Befunde: Kennzeichnung, RBAC, Workflow und Sicherheit."""
from __future__ import annotations

import time
import uuid

from soc import db, integrations, worker


def _unique(prefix: str) -> str:
    return prefix + "-" + uuid.uuid4().hex[:8]


def test_alert_status_vocabulary_is_consistent(client, admin_headers):
    data = client.get("/api/alerts", headers=admin_headers).json()
    assert data["statuses"] == ["new", "acknowledged", "in_progress", "resolved"]


def test_incident_child_routes_return_404_for_missing_parent(client, admin_headers):
    assert client.post("/api/incidents/9999999/comments", headers=admin_headers,
                       json={"text": "test"}).status_code == 404
    assert client.post("/api/incidents/9999999/evidence", headers=admin_headers,
                       json={"name": "a", "content": "b"}).status_code == 404
    assert client.put("/api/incidents/9999999/report", headers=admin_headers,
                      json={"final_report": "test"}).status_code == 404


def test_vulnerability_close_sets_closed_at(client, admin_headers):
    cve = "CVE-2099-" + uuid.uuid4().hex[:5].upper()
    created = client.post("/api/vulnerabilities", headers=admin_headers, json={
        "cve": cve, "title": "Regression test", "cvss": 5.0, "patch_status": "open"})
    assert created.status_code == 201, created.text
    rows = client.get("/api/vulnerabilities", headers=admin_headers).json()["items"]
    vuln_id = next(row["id"] for row in rows if row["cve"] == cve)
    updated = client.put(f"/api/vulnerabilities/{vuln_id}", headers=admin_headers,
                         json={"patch_status": "closed"})
    assert updated.status_code == 200, updated.text
    with db.session() as con:
        row = db.one(con, "SELECT patch_status,closed_at,is_demo FROM vulnerabilities WHERE cve=?", (cve,))
    assert row["patch_status"] == "closed" and row["closed_at"]
    assert row["is_demo"] == 0


def test_soar_toggle_requires_explicit_boolean(client, admin_headers):
    response = client.put("/api/soar/rules/block-ip/enabled", headers=admin_headers, json={})
    assert response.status_code == 422


def test_notification_reads_are_per_user(client, admin_headers):
    username = _unique("notify")
    password = "NotifyPassw0rd!"
    created = client.post("/api/admin/users", headers=admin_headers, json={
        "username": username, "password": password, "role": "analyst_l1"})
    assert created.status_code == 201
    second = client.post("/api/auth/login", json={"username": username, "password": password}).json()
    second_headers = {"Authorization": "Bearer " + second["token"]}
    with db.session(write=True) as con:
        cur = con.execute("INSERT INTO notifications(ts,recipient,title,body) VALUES(?,?,?,?)",
                          (db.now(), "all", "Regression broadcast", "Test"))
        nid = cur.lastrowid
    admin_items = client.get("/api/notifications", headers=admin_headers).json()["items"]
    assert next(n for n in admin_items if n["id"] == nid)["read_by_user"] == 0
    assert client.post(f"/api/notifications/{nid}/read", headers=admin_headers).status_code == 200
    admin_items = client.get("/api/notifications", headers=admin_headers).json()["items"]
    assert next(n for n in admin_items if n["id"] == nid)["read_by_user"] == 1
    unread = client.get("/api/notifications?unread_only=true", headers=admin_headers).json()["items"]
    assert not any(n["id"] == nid for n in unread)
    second_items = client.get("/api/notifications", headers=second_headers).json()["items"]
    assert next(n for n in second_items if n["id"] == nid)["read_by_user"] == 0


def test_failed_login_counter_survives_request(client, admin_headers):
    username = _unique("lockout")
    password = "LockoutPassw0rd!"
    assert client.post("/api/admin/users", headers=admin_headers, json={
        "username": username, "password": password, "role": "analyst_l1"}).status_code == 201
    for _ in range(5):
        assert client.post("/api/auth/login", json={"username": username, "password": "wrong"}).status_code == 401
    users = client.get("/api/admin/users", headers=admin_headers).json()["items"]
    row = next(u for u in users if u["username"] == username)
    assert row["locked_until"]
    assert client.post("/api/auth/login", json={"username": username, "password": password}).status_code == 429


def test_ssrf_targets_are_rejected():
    assert integrations._validate_remote_url("https://8.8.8.8/api") == "https://8.8.8.8/api"
    for bad in ("http://127.0.0.1:8080", "http://169.254.169.254/latest/meta-data",
                "file:///etc/passwd", "https://user:pass@example.com"):
        try:
            integrations._validate_remote_url(bad)
        except ValueError:
            continue
        raise AssertionError(f"SSRF-Ziel nicht abgewiesen: {bad}")


def _wait_for_demo_ingest_event(timeout: float = 6.0) -> dict | None:
    """Wartet auf das tatsächliche DB-Ergebnis statt des Worker-Timings."""
    deadline = time.monotonic() + timeout
    row = None
    while time.monotonic() < deadline:
        worker.process_batch()
        with db.session() as con:
            row = db.one(con, "SELECT source,is_demo FROM events WHERE source='DEMO-FEED' "
                              "AND event_type='generic' ORDER BY id DESC LIMIT 1")
        if row is not None:
            break
        time.sleep(0.05)
    return row


def test_demo_ingest_event_is_labeled_and_clear_removes_it(client, admin_headers):
    seeded = client.post("/api/admin/demo/seed", headers=admin_headers)
    assert seeded.status_code == 200
    row = _wait_for_demo_ingest_event()
    assert row is not None
    cleared = client.post("/api/admin/demo/clear", headers=admin_headers)
    assert cleared.status_code == 200
    with db.session() as con:
        assert db.one(con, "SELECT COUNT(*) AS n FROM events WHERE is_demo=1")["n"] == 0
        assert db.one(con, "SELECT COUNT(*) AS n FROM raw_events WHERE is_demo=1 "
                           "OR source_id='DEMO-FEED' OR source_type='demo'")["n"] == 0


def test_admin_source_patch_returns_404_for_unknown_id(client, admin_headers):
    response = client.put("/api/admin/sources/does-not-exist", headers=admin_headers,
                          json={"enabled": False})
    assert response.status_code == 404, response.text
