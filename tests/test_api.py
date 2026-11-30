"""End-to-End-Tests der API: RBAC, Ingestion, DEMO-Lifecycle, Reports, WebSocket."""
from __future__ import annotations

import uuid

import pytest
from starlette.websockets import WebSocketDisconnect

from soc import config, db, worker


def _unique(prefix: str) -> str:
    return prefix + "-" + uuid.uuid4().hex[:8]


def test_unauthenticated_requests_are_rejected(client):
    # Der session-weite TestClient kann aus früheren Modulen noch ein
    # Auth-Cookie tragen; für diesen Test muss die Anfrage wirklich ohne
    # Credentials erfolgen.
    client.cookies.clear()
    assert client.get("/api/events").status_code == 401
    assert client.get("/api/admin/users").status_code == 401


def test_rbac_read_only_cannot_write(client, admin_headers):
    username = _unique("readonly")
    password = "ReadOnlyPassw0rd!"
    created = client.post("/api/admin/users", headers=admin_headers, json={
        "username": username, "password": password, "role": "read_only",
        "full_name": "Read Only Tester"})
    assert created.status_code == 201, created.text
    login = client.post("/api/auth/login", json={"username": username, "password": password})
    assert login.status_code == 200, login.text
    headers = {"Authorization": "Bearer " + login.json()["token"]}
    assert client.get("/api/events", headers=headers).status_code == 200
    denied = client.post("/api/alerts/1/ack", headers=headers)
    assert denied.status_code == 403, denied.text
    assert client.get("/api/audit", headers=headers).status_code == 403
    assert client.post("/api/admin/demo/seed", headers=headers).status_code == 403


def test_ingest_token_and_pipeline(client, admin_headers):
    marker = "INGEST-" + uuid.uuid4().hex[:10]
    token_path = config.DATA_DIR / "ingest-token.txt"
    assert token_path.exists()
    token = token_path.read_text().strip()
    response = client.post("/api/ingest/token", headers={"X-Ingest-Token": token}, json={
        "payload": {"message": f"{marker} suspicious login from 198.19.0.9", "severity": "high"},
        "source": "pytest-agent", "format": "json"})
    assert response.status_code == 200, response.text
    # Der Hintergrund-Worker kann den Batch bereits verarbeitet haben; dann liefert
    # process_batch() 0, obwohl das Event sichtbar ist. Entscheidend ist das Ergebnis.
    processed = worker.process_batch()
    events = client.get("/api/events", headers=admin_headers, params={"q": marker, "demo": "all"})
    if events.status_code != 200 or events.json()["total"] < 1:
        processed += worker.process_batch()
        events = client.get("/api/events", headers=admin_headers, params={"q": marker, "demo": "all"})
    assert processed >= 1 or events.json()["total"] >= 1
    assert events.status_code == 200 and events.json()["total"] >= 1
    row = events.json()["items"][0]
    assert row["is_demo"] == 0
    assert row["severity"] == "high"


def test_demo_seed_is_labeled_and_clear_keeps_live_data(client, admin_headers):
    marker = "LIVE-" + uuid.uuid4().hex[:10]
    token = (config.DATA_DIR / "ingest-token.txt").read_text().strip()
    client.post("/api/ingest/token", headers={"X-Ingest-Token": token}, json={
        "payload": {"message": marker, "severity": "low"}, "source": "pytest-live"})
    worker.process_batch()
    with db.session() as con:
        live_before = db.one(con, "SELECT COUNT(*) AS n FROM events WHERE is_demo=0")["n"]

    seeded = client.post("/api/admin/demo/seed", headers=admin_headers)
    assert seeded.status_code == 200, seeded.text
    counts = seeded.json()["counts"]
    assert counts["events"] > 0 and counts["alerts"] > 0
    demo_events = client.get("/api/events", headers=admin_headers, params={"demo": "only", "limit": 5})
    assert demo_events.status_code == 200
    # seed_demo() enqueued bewusst einen DEMO-Ingest-Test. Der Hintergrund-Worker
    # kann dieses raw_event zwischen Zähler-Snapshot und GET zu einem weiteren
    # is_demo=1-Event verarbeiten. Die Kennzeichnung und Vollständigkeit bleiben
    # identisch geprüft; nur die exakte Anzahl ist nicht synchron garantiert.
    assert demo_events.json()["total"] >= counts["events"]
    assert all(row["source"] == "DEMO-FEED" and row["is_demo"] == 1
               for row in demo_events.json()["items"])

    cleared = client.post("/api/admin/demo/clear", headers=admin_headers)
    assert cleared.status_code == 200 and cleared.json()["removed"] > 0
    with db.session() as con:
        assert db.one(con, "SELECT COUNT(*) AS n FROM events WHERE is_demo=1")["n"] == 0
        assert db.one(con, "SELECT COUNT(*) AS n FROM events WHERE is_demo=0")["n"] >= live_before
    overview = client.get("/api/analytics/overview", headers=admin_headers).json()
    assert overview["counts"]["demo_events"] == 0


def test_incident_workflow_and_audit(client, admin_headers):
    created = client.post("/api/incidents", headers=admin_headers, json={
        "title": "Pytest Incident", "severity": "high", "description": "Workflow-Test"})
    assert created.status_code == 201, created.text
    iid = created.json()["id"]
    assert client.get(f"/api/incidents/{iid}", headers=admin_headers).status_code == 200
    assert client.post(f"/api/incidents/{iid}/comments", headers=admin_headers,
                       json={"text": "Erster Analysekommentar"}).status_code == 201
    assert client.post(f"/api/incidents/{iid}/evidence", headers=admin_headers,
                       json={"name": "log.txt", "content": "Beweisinhalt"}).status_code == 201
    assert client.put(f"/api/incidents/{iid}/report", headers=admin_headers,
                      json={"final_report": "Abschlussbericht Pytest"}).status_code == 200
    status = client.post(f"/api/incidents/{iid}/status", headers=admin_headers,
                         json={"status": "Gelöst", "reason": "Behoben"})
    assert status.status_code == 200 and status.json()["status"] == "Gelöst"
    detail = client.get(f"/api/incidents/{iid}", headers=admin_headers).json()
    assert detail["comments"][0]["text"] == "Erster Analysekommentar"
    assert detail["evidence"][0]["name"] == "log.txt"
    assert detail["final_report"] == "Abschlussbericht Pytest"

    audit = client.get("/api/audit", headers=admin_headers, params={"action": "incident_status"})
    assert audit.status_code == 200 and audit.json()["total"] >= 1


def test_reports_are_exported(client, admin_headers):
    pdf = client.get("/api/reports/situation.pdf", headers=admin_headers)
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF")
    csv = client.get("/api/reports/export/events.csv", headers=admin_headers)
    assert csv.status_code == 200 and "text/csv" in csv.headers["content-type"]
    assert b"event_uid" in csv.content


def test_websocket_requires_token_and_sends_hello(client, admin_token):
    with client.websocket_connect("/ws/live") as ws:
        ws.send_json({"type": "auth", "token": admin_token})
        message = ws.receive_json()
        assert message["kind"] == "hello"
        assert message["user"] == "admin"


def test_websocket_rejects_invalid_auth(client):
    with client.websocket_connect("/ws/live") as ws:
        ws.send_json({"type": "auth", "token": "ungueltig"})
        with pytest.raises(WebSocketDisconnect) as exc:
            ws.receive_json()
        assert exc.value.code == 4401
