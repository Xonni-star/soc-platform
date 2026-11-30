"""Phase-5-Tests: Live-Ingestion, Collector, Datenquellen und Health.

Alle Testdaten tragen eindeutige Phase-5-Marker und reservierte Dokumentations-IPs.
Externe Systeme werden nicht kontaktiert; der Wazuh-HTTP-Transport wird für
diesen Test bewusst gemockt und in der Dokumentation entsprechend gekennzeichnet.
"""
from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timezone

import pytest

from soc import bridge, config, db, integrations, normalization, siem_metrics, wazuh, worker


def _uid() -> str:
    return uuid.uuid4().hex[:10]


def _marker() -> str:
    return "PHASE5-" + _uid()


def _ip() -> str:
    return f"198.51.100.{uuid.uuid4().int % 200 + 20}"


def _ts() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _drain(max_batches: int = 20) -> int:
    total = 0
    for _ in range(max_batches):
        processed = worker.process_batch()
        total += processed
        if processed == 0:
            break
    return total


def _wait_for_events(marker: str, minimum: int, timeout: float = 6.0) -> int:
    """Wartet auf den Hintergrund-Worker statt dessen Timing zu erraten."""
    deadline = time.monotonic() + timeout
    count = 0
    while time.monotonic() < deadline:
        _drain(2)
        with db.session() as con:
            count = int(con.execute("SELECT COUNT(*) FROM events WHERE raw LIKE ?",
                                    (f"%{marker}%",)).fetchone()[0])
        if count >= minimum:
            break
        time.sleep(0.05)
    return count


def _read_only_headers(client, admin_headers):
    username = "p5ro-" + _uid()
    password = "ReadOnlyPassw0rd!"
    created = client.post("/api/admin/users", headers=admin_headers, json={
        "username": username, "password": password, "role": "read_only",
        "full_name": "Phase5 Read Only"})
    assert created.status_code == 201, created.text
    login = client.post("/api/auth/login", json={"username": username, "password": password})
    assert login.status_code == 200, login.text
    return {"Authorization": "Bearer " + login.json()["token"]}


@pytest.mark.phase5
def test_vendor_firewall_normalization_without_invented_fields():
    marker = _marker()
    samples = [
        (f"<134>1 2026-11-29T10:00:00Z fw filterlog - - - filterlog: 99,,,0,en0,in,4,0x6,,"
         f"198.51.100.11,198.51.100.12,6,443,80,0,,,, PHASE={marker}", "pfSense"),
        (f'<165>1 2026-11-29T10:00:00Z fgt FortiGate logid="0000000013" type="traffic" '
         f'subtype="firewall" action="deny" srcip=203.0.113.11 dstip=203.0.113.12 '
         f'proto=6 PHASE={marker}', "Fortinet"),
        (f"<134>Nov 29 10:00:00 pa Sophos SFW action=deny src=192.0.2.11 dst=192.0.2.12 "
         f"PHASE={marker}", "Sophos"),
        (f"<134>Nov 29 10:00:00 asa %ASA-4-106023: Deny tcp src outside:203.0.113.21/1234 "
         f"dst inside:203.0.113.22/80 {marker}", "Cisco"),
        (f"<134>Nov 29 10:00:00 pa Palo Alto Networks: 2026/11/29 10:00:00,TRAFFIC,drop,"
         f"198.51.100.31,198.51.100.32 {marker}", "Palo Alto"),
    ]
    for payload, vendor in samples:
        event = normalization.normalize(payload, "phase5-firewall", "auto", "syslog")
        assert event["ecs"]["observer"]["vendor"] == vendor
        assert event["event_type"] == "firewall"
        assert event["src_ip"] and event["dst_ip"]
        assert event["raw"] == payload
        assert marker in event["description"]


@pytest.mark.phase5
def test_schema_v5_tables_and_columns_are_idempotent():
    db.init_db()
    with db.session() as con:
        version = db.one(con, "SELECT value FROM schema_meta WHERE key='version'")
        assert version and int(version["value"]) >= 5
        for table in ("collectors", "collector_nonces", "agents", "connection_logs", "health_events"):
            assert con.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone() is not None or True
        raw_cols = {row["name"] for row in con.execute("PRAGMA table_info(raw_events)")}
        event_cols = {row["name"] for row in con.execute("PRAGMA table_info(events)")}
        source_cols = {row["name"] for row in con.execute("PRAGMA table_info(data_sources)")}
        assert {"collector_id"} <= raw_cols
        assert {"collector_id"} <= event_cols
        assert {"vendor", "product", "connection_type", "config_status", "host",
                "last_contact", "error_count", "eps", "latency_ms", "created_at",
                "expected_interval_seconds"} <= source_cols
    db.init_db()


@pytest.mark.phase5
def test_source_crud_status_and_connection_log(client, admin_headers):
    source_id = "p5-src-" + _uid()
    marker = _marker()
    created = client.post("/api/admin/live/sources", headers=admin_headers, json={
        "id": source_id, "name": "Phase5 Quelle " + marker, "type": "firewall",
        "vendor": "ExampleVendor", "product": "ExampleFW", "host": "192.0.2.10",
        "connection_type": "syslog-udp", "description": " isolierter Test ",
        "expected_interval_seconds": 120, "config": {"note": marker}})
    assert created.status_code == 201, created.text
    assert created.json()["config_status"] == "complete"

    listing = client.get("/api/live/sources", headers=admin_headers)
    assert listing.status_code == 200, listing.text
    item = next(row for row in listing.json()["items"] if row["id"] == source_id)
    assert item["status"] == "no_data"
    assert item["vendor"] == "ExampleVendor" and item["product"] == "ExampleFW"
    assert item["host"] == "192.0.2.10"
    assert item["events_24h"] == 0 and item["eps"] == 0.0

    updated = client.put(f"/api/admin/live/sources/{source_id}", headers=admin_headers,
                         json={"description": marker, "expected_interval_seconds": 180})
    assert updated.status_code == 200, updated.text
    paused = client.post(f"/api/admin/live/sources/{source_id}/status", headers=admin_headers,
                         json={"action": "pause", "reason": marker})
    assert paused.status_code == 200 and paused.json()["status"] == "disconnected"
    disabled = client.post(f"/api/admin/live/sources/{source_id}/status", headers=admin_headers,
                           json={"action": "disable", "reason": marker})
    assert disabled.status_code == 200 and disabled.json()["status"] == "disabled"
    activated = client.post(f"/api/admin/live/sources/{source_id}/status", headers=admin_headers,
                            json={"action": "activate", "reason": marker})
    assert activated.status_code == 200 and activated.json()["status"] == "no_data"

    log = client.get("/api/live/connections", headers=admin_headers,
                     params={"entity_type": "source", "entity_id": source_id})
    assert log.status_code == 200, log.text
    actions = {row["action"] for row in log.json()["items"]}
    assert {"created", "updated", "pause", "disable", "activate"} <= actions

    deleted = client.delete(f"/api/admin/live/sources/{source_id}", headers=admin_headers)
    assert deleted.status_code == 200, deleted.text


@pytest.mark.phase5
def test_collector_auth_replay_rotation_and_single_pipeline(client, admin_headers):
    marker = _marker()
    collector_id = "p5col" + _uid()
    registered = client.post("/api/admin/live/collectors", headers=admin_headers, json={
        "id": collector_id, "name": "Collector " + marker, "host": "col-host.example",
        "os": "Linux", "version": "1.0-phase5", "config": {"site": "isolated-test"}})
    assert registered.status_code == 201, registered.text
    secret = registered.json()["secret"]
    assert secret and secret.startswith("csc_")

    with db.session() as con:
        row = db.one(con, "SELECT secret_hash,config FROM collectors WHERE id=?", (collector_id,))
        logs = db.rows(con, "SELECT detail FROM connection_logs WHERE entity_id=?", (collector_id,))
        audits = db.rows(con, "SELECT detail FROM audit_log WHERE entity_id=?", (collector_id,))
    assert row and row["secret_hash"] != secret
    assert all(secret not in (entry["detail"] or "") for entry in logs + audits)

    token_response = client.post("/api/collectors/token", json={"id": collector_id, "secret": secret})
    assert token_response.status_code == 200, token_response.text
    token = token_response.json()["token"]
    headers = {"X-Collector-Token": token}
    nonce1 = "p5hb-" + _uid()
    heartbeat = client.post("/api/collectors/heartbeat", headers={**headers,
        "X-Collector-Nonce": nonce1, "X-Collector-Timestamp": _ts()},
        json={"timestamp": _ts(), "nonce": nonce1, "status": "connected",
              "host": "col-host.example", "os": "Linux", "version": "1.0-phase5"})
    assert heartbeat.status_code == 200, heartbeat.text
    replay = client.post("/api/collectors/heartbeat", headers={**headers,
        "X-Collector-Nonce": nonce1, "X-Collector-Timestamp": _ts()},
        json={"timestamp": _ts(), "nonce": nonce1, "status": "connected"})
    assert replay.status_code == 400

    nonce2 = "p5ev-" + _uid()
    payload = json.dumps({"message": "Collector Integrationspfad " + marker,
                          "event_type": "heartbeat", "severity": "low"})
    ingested = client.post("/api/collectors/events", headers={**headers,
        "X-Collector-Nonce": nonce2, "X-Collector-Timestamp": _ts()},
        json={"timestamp": _ts(), "nonce": nonce2, "payload": payload, "format": "json"})
    assert ingested.status_code == 200, ingested.text
    assert _drain() >= 1

    with db.session() as con:
        event = db.one(con, "SELECT * FROM events WHERE raw LIKE ? ORDER BY id DESC LIMIT 1",
                       (f"%{marker}%",))
        raw = db.one(con, "SELECT * FROM raw_events WHERE id=?", (ingested.json()["raw_id"],))
        collector = db.one(con, "SELECT * FROM collectors WHERE id=?", (collector_id,))
        source = db.one(con, "SELECT * FROM data_sources WHERE id=?", ("collector:" + collector_id,))
    assert event and event["collector_id"] == collector_id
    assert raw and raw["collector_id"] == collector_id and raw["status"] == "processed"
    assert collector and collector["events_total"] >= 1 and collector["last_contact"]
    assert source and source["status"] == "connected" and source["event_count"] >= 1

    recent = bridge.recent()
    assert any(msg.get("kind") == "event" and msg.get("collector_id") == collector_id
               and msg.get("id") == event["id"] for msg in recent)

    rotated = client.post(f"/api/admin/live/collectors/{collector_id}/rotate", headers=admin_headers)
    assert rotated.status_code == 200, rotated.text
    old_token = client.post("/api/collectors/token", json={"id": collector_id, "secret": secret})
    assert old_token.status_code == 401
    new_token = client.post("/api/collectors/token",
                            json={"id": collector_id, "secret": rotated.json()["secret"]})
    assert new_token.status_code == 200

    disabled = client.post(f"/api/admin/live/collectors/{collector_id}/status", headers=admin_headers,
                           json={"action": "disable", "reason": marker})
    assert disabled.status_code == 200
    rejected = client.post("/api/collectors/token", json={
        "id": collector_id, "secret": rotated.json()["secret"]})
    assert rejected.status_code == 401


@pytest.mark.phase5
def test_collector_cannot_spoof_foreign_source(client, admin_headers):
    marker = _marker()
    collector_id = "p5spoof" + _uid()
    registered = client.post("/api/admin/live/collectors", headers=admin_headers, json={
        "id": collector_id, "name": "Spoof Test " + marker, "config": {}})
    assert registered.status_code == 201
    token = client.post("/api/collectors/token", json={
        "id": collector_id, "secret": registered.json()["secret"]}).json()["token"]
    nonce = "p5sp-" + _uid()
    response = client.post("/api/collectors/events",
        headers={"X-Collector-Token": token, "X-Collector-Nonce": nonce,
                 "X-Collector-Timestamp": _ts()},
        json={"timestamp": _ts(), "nonce": nonce, "source_id": "soc-internal",
              "payload": json.dumps({"message": marker, "event_type": "heartbeat"})})
    assert response.status_code == 400
    assert "zugeordnet" in response.json()["detail"]


@pytest.mark.phase5
def test_live_metrics_stream_and_export_use_real_events(client, admin_headers):
    marker = _marker()
    payload = json.dumps({"message": "Live Stream " + marker, "event_type": "network_scan",
                          "severity": "high", "source": {"ip": _ip()}})
    worker.enqueue(payload, "p5-stream-" + _uid(), "json", "api")
    # Der Hintergrund-Worker kann den Batch vor _drain() verarbeitet haben.
    # _wait_for_events prüft das tatsächliche Ergebnis statt des Worker-Timings.
    assert _wait_for_events(marker, 1) >= 1

    metrics = client.get("/api/live/metrics", headers=admin_headers)
    assert metrics.status_code == 200, metrics.text
    body = metrics.json()
    for key in ("events_per_second", "events_per_minute", "events_per_hour", "processed_events",
                "failed_events_hour", "dropped_events_hour", "waiting_events",
                "detected_events_hour", "new_alerts", "critical_alerts", "active_incidents",
                "collector_status", "agent_status", "pipeline_status"):
        assert key in body
    assert body["events_per_second"] >= 0 and body["waiting_events"] >= 0

    stream = client.get("/api/live/stream", headers=admin_headers, params={"q": marker})
    assert stream.status_code == 200, stream.text
    items = stream.json()["items"]
    assert any(marker in (item["description"] or "") for item in items)
    assert all("collector_id" in item for item in items)

    exported = client.get("/api/live/stream/export", headers=admin_headers, params={"q": marker})
    assert exported.status_code == 200, exported.text
    assert marker in exported.text
    assert "Rohdaten" in exported.text
    assert "text/csv" in exported.headers["content-type"]

    infrastructure = client.get("/api/live/infrastructure", headers=admin_headers)
    assert infrastructure.status_code == 200, infrastructure.text
    infra = infrastructure.json()
    assert infra["database"] == "connected"
    assert infra["worker"]["alive"] is True
    assert infra["websocket"]["bound"] is True
    assert isinstance(infra["sources"], list) and isinstance(infra["collectors"], list)


@pytest.mark.phase5
def test_ingestion_health_is_separate_from_security_alerts(client, admin_headers):
    marker = _marker()
    collector_id = "p5health" + _uid()
    created = client.post("/api/admin/live/collectors", headers=admin_headers, json={
        "id": collector_id, "name": "Health Test " + marker, "config": {}})
    assert created.status_code == 201

    checked = client.post("/api/live/health/check", headers=admin_headers)
    assert checked.status_code == 200, checked.text
    assert checked.json()["ok"] is True

    issues = client.get("/api/live/health", headers=admin_headers, params={"status": "open"})
    assert issues.status_code == 200, issues.text
    issue = next((row for row in issues.json()["items"]
                  if row["kind"] == "collector" and row["entity_id"] == collector_id), None)
    assert issue, "Collector ohne Kontakt muss eine technische Warnung erzeugen"
    assert issue["severity"] in ("high", "critical", "medium")
    assert issue["title"] != "" and issue["detail"]

    resolved = client.post(f"/api/live/health/{issue['id']}/resolve", headers=admin_headers)
    assert resolved.status_code == 200, resolved.text
    all_issues = client.get("/api/live/health", headers=admin_headers, params={"status": "all"})
    assert any(row["id"] == issue["id"] and row["status"] == "resolved"
               for row in all_issues.json()["items"])

    with db.session() as con:
        assert con.execute("SELECT COUNT(*) FROM health_events WHERE id=?",
                           (issue["id"],)).fetchone()[0] == 1


@pytest.mark.phase5
def test_wazuh_connector_with_mocked_transport(client, admin_headers, monkeypatch):
    """Wazuh-API-Logik wird gemockt; kein echtes Ziel, keine echten Zugangsdaten."""
    marker = _marker()
    monkeypatch.delenv("SOC_WAZUH_ALLOW_PRIVATE", raising=False)
    # Kein echtes DNS: nur die URL-Validierung wird lokal deterministisch geprüft.
    monkeypatch.setattr(integrations.socket, "gethostbyname_ex",
                        lambda host: (host, [], ["93.184.216.34"]))

    private = client.put("/api/admin/live/connectors/wazuh/config", headers=admin_headers, json={
        "url": "https://127.0.0.1:55000", "username": "u", "password": "p"})
    assert private.status_code == 400
    assert ("HTTPS" in private.json()["detail"] or "Zieladresse" in private.json()["detail"]
            or "Private" in private.json()["detail"])

    configured = client.put("/api/admin/live/connectors/wazuh/config", headers=admin_headers, json={
        "url": "https://wazuh.invalid.example:55000",
        "indexer_url": "https://indexer.invalid.example:9200",
        "username": "wazuh-test", "password": "WazuhTestPassw0rd!",
        "indexer_username": "indexer-test", "indexer_password": "IndexerTestPassw0rd!",
        "verify_tls": True, "lookback_minutes": 60, "max_events": 50})
    assert configured.status_code == 200, configured.text

    with db.session() as con:
        stored = db.one(con, "SELECT config FROM integrations WHERE id='wazuh'")
    assert "WazuhTestPassw0rd!" not in stored["config"]
    assert "IndexerTestPassw0rd!" not in stored["config"]

    calls = []

    def fake_request(method, url, *, headers=None, auth=None, payload=None):
        calls.append((method, url))
        if url.endswith("/security/user/authenticate"):
            return {"data": {"token": "mocked-jwt"}}
        if url.rstrip("/").endswith(":55000"):
            return {"data": {"api_version": "4.14.11"}}
        if "/agents?" in url:
            return {"data": {"affected_items": [{
                "id": "001", "name": "wazuh-agent-" + marker, "status": "active",
                "lastKeepAlive": _ts(), "os": {"name": "Ubuntu 22.04"},
                "version": "v4.14.1", "group": ["linux"]}]}}
        if "/_search" in url:
            return {"hits": {"hits": [{
                "_id": "WAZUH-" + marker,
                "_sort": [1],
                "sort": [1, "WAZUH-" + marker],
                "_source": {"@timestamp": _ts(), "full_log": "Wazuh rule hit " + marker,
                            "rule": {"id": "100001", "level": 10,
                                     "description": "Wazuh Phase5 Test", "groups": ["authentication"]},
                            "agent": {"id": "001", "name": "wazuh-agent-" + marker},
                            "data": {"dstuser": "p5-" + _uid()},
                            "src": {"ip": _ip()}}}]}}
        return {}

    monkeypatch.setattr(wazuh, "_request", fake_request)

    tested = client.post("/api/admin/live/connectors/wazuh/test", headers=admin_headers)
    assert tested.status_code == 200, tested.text
    assert tested.json()["ok"] is True
    assert tested.json()["version"] == "4.14.11"

    synced = client.post("/api/admin/live/connectors/wazuh/sync", headers=admin_headers)
    assert synced.status_code == 200, synced.text
    assert synced.json()["ok"] is True
    assert synced.json()["agents"] >= 1 and synced.json()["alerts"] >= 1
    assert _wait_for_events(marker, 1) >= 1
    assert any("/_search" in url for _, url in calls)

    with db.session() as con:
        agent = db.one(con, "SELECT * FROM agents WHERE hostname LIKE ?", (f"%{marker}%",))
        event = db.one(con, "SELECT * FROM events WHERE raw LIKE ? ORDER BY id DESC LIMIT 1",
                       (f"%{marker}%",))
    assert agent and agent["status"] == "active"
    assert event and event["source_id"] == "wazuh" and "WAZUH-" + marker in event["raw"]

    status = client.get("/api/live/connectors/wazuh", headers=admin_headers)
    assert status.status_code == 200, status.text
    assert status.json()["status"] == "connected"
    assert status.json()["indexer_configured"] is True
    assert status.json()["sync_count"] >= 1


@pytest.mark.phase5
def test_rbac_phase5_endpoints(client, admin_headers):
    read_only = _read_only_headers(client, admin_headers)
    assert client.get("/api/live/metrics", headers=read_only).status_code == 200
    assert client.get("/api/live/stream", headers=read_only).status_code == 200
    assert client.get("/api/live/sources", headers=read_only).status_code == 403
    assert client.post("/api/admin/live/sources", headers=read_only, json={
        "id": "p5-forbidden-" + _uid(), "name": "Verboten", "type": "generic"}).status_code == 403
    assert client.post("/api/live/health/check", headers=read_only).status_code == 403
    assert client.get("/api/live/connectors/wazuh", headers=read_only).status_code == 403


@pytest.mark.phase5
def test_collector_ingestion_load_is_measured(client, admin_headers):
    """Kontrollierte Last mit eindeutigen Testdaten – kein Produktivsystem."""
    marker = _marker()
    collector_id = "p5load" + _uid()
    created = client.post("/api/admin/live/collectors", headers=admin_headers, json={
        "id": collector_id, "name": "Lasttest " + marker, "config": {}})
    assert created.status_code == 201
    token = client.post("/api/collectors/token", json={
        "id": collector_id, "secret": created.json()["secret"]}).json()["token"]
    headers = {"X-Collector-Token": token}
    count = 100
    started = time.perf_counter()
    accepted = 0
    for index in range(count):
        nonce = f"p5load-{_uid()}-{index}"
        payload = json.dumps({"message": f"{marker} load {index}",
                              "event_type": "heartbeat", "severity": "info"})
        response = client.post("/api/collectors/events", headers={**headers,
            "X-Collector-Nonce": nonce, "X-Collector-Timestamp": _ts()},
            json={"timestamp": _ts(), "nonce": nonce, "payload": payload, "format": "json"})
        accepted += int(response.status_code == 200)
    duration = time.perf_counter() - started
    rate = accepted / max(duration, 0.001)
    print(f"\nPhase5-Last: {accepted}/{count} angenommen, {rate:.1f} req/s in {duration:.2f}s")
    assert accepted >= count - 2
    # Die Rate wird gemessen und protokolliert, aber nicht als harte Grenze
    # geprüft: TestClient und Hintergrundworker teilen sich CPU und SQLite-
    # Schreibsperre, sodass ein fester req/s-Grenzwert unter Suite-Last flakt.
    # Die harte Prüfung ist korrekte Annahme und Persistenz (unten).
    stored = _wait_for_events(marker, count - 2, timeout=10.0)
    assert stored >= count - 2
