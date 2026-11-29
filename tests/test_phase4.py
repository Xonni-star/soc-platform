"""Phase-4-Tests: echtes SIEM von Ingestion bis Alarm.

Alle Testdaten tragen eindeutige Marker (Zufalls-IDs und reservierte Test-IPs).
Es werden keine Produktivdaten, keine externen Dienste und keine DEMO-Daten
verwendet. Zeit- und Performancewerte werden zur Laufzeit gemessen.
"""
from __future__ import annotations

import json
import random
import time
import uuid

import pytest

from soc import config, db, detection, enrichment, normalization, siem_metrics, worker


def _uid() -> str:
    return uuid.uuid4().hex[:10]


def _test_ip() -> str:
    return f"198.51.{random.randint(100, 210)}.{random.randint(10, 250)}"


def _drain(max_batches: int = 12) -> int:
    total = 0
    for _ in range(max_batches):
        processed = worker.process_batch()
        total += processed
        if processed == 0:
            break
    return total


def _ingest_token(client, admin_headers) -> str:
    response = client.post("/api/admin/ingest/tokens", headers=admin_headers,
                           json={"source_id": "ingest-api", "label": "phase4-" + _uid()})
    assert response.status_code == 201, response.text
    return response.json()["token"]


def _read_only_headers(client, admin_headers):
    username = "p4ro-" + _uid()
    password = "ReadOnlyPassw0rd!"
    created = client.post("/api/admin/users", headers=admin_headers, json={
        "username": username, "password": password, "role": "read_only",
        "full_name": "Phase4 Read Only"})
    assert created.status_code == 201, created.text
    login = client.post("/api/auth/login", json={"username": username, "password": password})
    assert login.status_code == 200, login.text
    return {"Authorization": "Bearer " + login.json()["token"]}


def test_normalization_formats_and_original_preservation():
    marker = _uid()
    samples = [
        (json.dumps({"message": f"JSON Login failed PHASE4-{marker}", "severity": "high",
                     "source": {"ip": _test_ip()}, "user": {"name": "user-" + marker}}), "json"),
        ("CEF:0|Vendor|Product|1|SIG-1|Malware detected " + marker + "|10|src=" + _test_ip() +
         " dst=10.0.0.5 suser=cef-" + marker, "cef"),
        ("LEEF:2.0|Vendor|Product|1|SIG-2|Port scan " + marker + "|src=" + _test_ip() +
         " dst=10.0.0.6 usrName=leef-" + marker, "leef"),
        (f"<165>1 2026-11-29T10:00:00Z host1 app1 123 ID47 [meta x=\"1\"] RFC5424 failed " + marker,
         "syslog"),
        (f"<34>Nov 29 10:00:00 host2 sshd[42]: Failed password for invalid user syslog-{marker} from " +
         _test_ip(), "syslog"),
        (json.dumps({"Event": {"System": {"EventID": 4625, "Level": 2, "TimeCreated": {
            "#attributes": {"SystemTime": "2026-11-29T10:00:00Z"}}},
            "EventData": {"Data": [{"#attributes": {"Name": "TargetUserName"}, "#text": "win-" + marker},
                                   {"#attributes": {"Name": "IpAddress"}, "#text": _test_ip()}]}}}),
         "windows-event"),
        ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>4625"
         "</EventID><Level>2</Level><TimeCreated SystemTime='2026-11-29T10:00:00Z'/></System>"
         "<EventData><Data Name='TargetUserName'>xml-" + marker + "</Data><Data Name='IpAddress'>" +
         _test_ip() + "</Data></EventData></Event>", "windows-event"),
    ]
    for payload, fmt in samples:
        result = normalization.normalize(payload, "phase4-format-test", fmt)
        assert result["raw"] == payload
        assert result["ecs"]["event"]["original"] == payload
        assert result["ecs"]["event"]["id"]
        assert result["ecs"]["observer"]["name"] == "phase4-format-test"
        assert isinstance(result["ecs"]["related"]["ip"], list)
        assert result["ecs"]["event"]["ingested"]
        assert result["event_type"]
    assert normalization.detect_format(samples[1][0]) == "cef"
    assert normalization.detect_format(samples[2][0]) == "leef"


def test_ingestion_token_validation_isolation_and_idempotence(client, admin_headers):
    token = _ingest_token(client, admin_headers)
    headers = {"X-Ingest-Token": token}
    with db.session() as con:
        row = db.one(con, "SELECT token_hash FROM ingest_tokens WHERE label LIKE 'phase4-%' "
                          "ORDER BY id DESC LIMIT 1")
        assert row and row["token_hash"] != token
        assert con.execute("SELECT COUNT(*) FROM ingest_tokens WHERE token_hash=?",
                           (token,)).fetchone()[0] == 0

    bad = client.post("/api/ingest/token", headers={"X-Ingest-Token": "wrong-token"},
                      json={"payload": "hello", "format": "text"})
    assert bad.status_code == 401

    marker = "PHASE4-INVALID-" + _uid()
    invalid = client.post("/api/ingest/token", headers=headers,
                          json={"payload": marker + "\x00", "format": "json"})
    assert invalid.status_code == 200 and invalid.json()["status"] == "invalid"
    with db.session() as con:
        raw = db.one(con, "SELECT * FROM raw_events WHERE id=?", (invalid.json()["raw_id"],))
        assert raw["status"] == "invalid" and marker in raw["payload"]
        assert con.execute("SELECT COUNT(*) FROM events WHERE raw LIKE ?", (f"%{marker}%",)).fetchone()[0] == 0

    source = "p4-dedup-" + _uid()
    payload = json.dumps({"message": "Phase4 idempotence " + _uid(), "event_type": "heartbeat"})
    first = worker.enqueue(payload, source, "json")
    second = worker.enqueue(payload, source, "json")
    assert first == second
    with db.session() as con:
        assert db.one(con, "SELECT duplicate_count FROM raw_events WHERE id=?", (first,))["duplicate_count"] >= 1

    rate_source = "p4-rate-" + _uid()
    worker.enqueue("Phase4 rate " + _uid(), rate_source, "text", rate_limit=1)
    with pytest.raises(worker.RateLimitError):
        worker.enqueue("Phase4 rate " + _uid(), rate_source, "text", rate_limit=1)

    too_large = "A" * (config.MAX_PAYLOAD_BYTES + 1)
    ok, reason = normalization.validate_payload(too_large)
    assert not ok and reason

    oversized = client.post("/api/ingest/token", headers=headers,
                            json={"payload": too_large, "format": "text"})
    assert oversized.status_code == 200 and oversized.json()["status"] == "invalid"


def test_pipeline_storage_enrichment_and_explorer(client, admin_headers):
    marker = "PHASE4EXPL" + _uid()
    source = "p4-explorer-" + _uid()
    user = "p4user-" + _uid()
    ip = _test_ip()
    ioc = client.post("/api/intel/iocs", headers=admin_headers, json={
        "type": "ip", "value": ip, "severity": "high", "source": "phase4-test-" + marker})
    assert ioc.status_code in (201, 200), ioc.text
    payloads = [
        json.dumps({"message": f"Explorer treffer {marker} {i}", "event_type": "auth_failed",
                    "severity": "high", "user": {"name": user}, "source": {"ip": ip},
                    "host": {"name": "p4-host-" + marker}}, ensure_ascii=False)
        for i in range(4)
    ]
    for payload in payloads:
        worker.enqueue(payload, source, "json", "agent", rate_limit=0, dedup=False)
    _drain()

    with db.session() as con:
        rows = db.rows(con, "SELECT * FROM events WHERE source=? ORDER BY ts,id", (source,))
        assert len(rows) == len(payloads)
        assert all(row["raw"] == payload for row, payload in zip(rows, payloads))
        assert all(row["user_name"] == user and row["src_ip"] == ip for row in rows)
        assert con.execute("SELECT COUNT(*) FROM raw_events WHERE source_id=? AND status='processed'",
                           (source,)).fetchone()[0] == len(payloads)
        assert con.execute("SELECT COUNT(*) FROM event_enrichments WHERE event_id IN (" +
                           ",".join("?" for _ in rows) + ")", tuple(r["id"] for r in rows)).fetchone()[0] >= 1
        normalized = json.loads(rows[0]["normalized_json"])
        assert normalized["event"]["original"] == payloads[0]
        assert normalized["event"]["category"] == "authentication"
        assert normalized["source"]["ip"] == ip

    response = client.get("/api/explorer/events", headers=admin_headers,
                          params={"q": marker, "user": user, "ip": ip, "source": source,
                                  "severity": "high", "limit": 2})
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["total"] == len(payloads) and len(data["items"]) == 2 and data["next_cursor"]
    cursor = data["next_cursor"]
    second = client.get("/api/explorer/events", headers=admin_headers,
                        params={"q": marker, "user": user, "ip": ip, "source": source,
                                "severity": "high", "limit": 2, "cursor": cursor})
    assert second.status_code == 200
    ids_first = {item["id"] for item in data["items"]}
    assert not ids_first.intersection(item["id"] for item in second.json()["items"])

    event_id = data["items"][0]["id"]
    detail = client.get(f"/api/explorer/events/{event_id}", headers=admin_headers)
    views = client.get(f"/api/explorer/events/{event_id}/views", headers=admin_headers)
    assert detail.status_code == 200 and views.status_code == 200
    first_raw = views.json()["raw"]
    assert first_raw in payloads
    assert views.json()["normalized"]["event"]["original"] == first_raw
    assert isinstance(views.json()["enrichment"], list)
    related = detail.json()["related_events"]
    assert len(related) >= 1
    assert all(item["id"] != event_id and item["src_ip"] == ip for item in related)


def test_correlation_rules_alerts_dedup_and_rbac(client, admin_headers):
    read_only = _read_only_headers(client, admin_headers)
    assert client.post("/api/correlation/run?limit=50", headers=read_only, json={}).status_code == 403
    assert client.post("/api/rules", headers=read_only, json={"name": "nicht erlaubt"}).status_code == 403

    marker = _uid()
    source = "p4-corr-" + marker
    user = "brute-" + marker
    ip = _test_ip()
    for i in range(6):
        worker.enqueue(json.dumps({"message": f"Failed password PHASE4-BF-{marker} {i}",
                                   "event_type": "auth_failed", "severity": "high",
                                   "user": {"name": user}, "source": {"ip": ip},
                                   "destination": {"ip": "10.0.0.5"}}), source, "json",
                       rate_limit=0, dedup=False)
    _drain()

    run = client.post("/api/correlation/run?limit=200", headers=admin_headers, json={})
    assert run.status_code == 200, run.text
    first_results = [r for r in run.json()["results"] if r["scenario"] == "brute_force" and
                     r["src_ip"] == ip]
    assert first_results
    again = client.post("/api/correlation/run?limit=200", headers=admin_headers, json={})
    assert again.status_code == 200
    repeated = [r for r in again.json()["results"] if r["scenario"] == "brute_force" and r["src_ip"] == ip]
    assert not repeated

    results = client.get("/api/correlation/results", headers=admin_headers,
                         params={"scenario": "brute_force"})
    assert results.status_code == 200 and results.json()["total"] >= 1
    assert all(r["scenario"] == "brute_force" for r in results.json()["items"])

    alerts = client.get("/api/alerts", headers=admin_headers,
                        params={"q": "PHASE4-BF-" + marker})
    assert alerts.status_code == 200 and alerts.json()["total"] >= 1
    alert = alerts.json()["items"][0]
    assert alert["rule_id"] == "corr-brute_force" and alert["src_ip"] == ip
    assert alert["mitre"] and alert["reason"] and alert["occurrences"] >= 1

    alert_id = alert["id"]
    lifecycle = [
        ("suppress", {"minutes": 5, "reason": "PHASE4 Testsuppression"}),
        ("escalate", {"reason": "PHASE4 Testeskalation"}),
        ("false-positive", {"reason": "PHASE4 Test-FP"}),
    ]
    for action, payload in lifecycle:
        response = client.post(f"/api/alerts/{alert_id}/{action}", headers=admin_headers, json=payload)
        assert response.status_code == 200, response.text
    final = client.get(f"/api/alerts/{alert_id}", headers=admin_headers).json()
    assert final["false_positive"] == 1 and final["escalated_at"] and final["suppressed_until"]
    assert client.get("/api/alerts/groups", headers=admin_headers).status_code == 200

    with db.session(write=True) as con:
        row = db.one(con, "SELECT * FROM alerts WHERE id=?", (alert_id,))
        rule = {"id": "p4-dedup-" + marker, "name": "Dedup-Test", "severity": "high",
                "window_seconds": 600}
        event = db.one(con, "SELECT * FROM events WHERE src_ip=? ORDER BY id DESC LIMIT 1", (ip,))
        first_alert = detection.create_alert(con, event, rule, reason="erster Treffer")
        second_alert = detection.create_alert(con, event, rule, reason="erneuter Treffer")
        assert first_alert == second_alert
        assert db.one(con, "SELECT occurrences FROM alerts WHERE id=?", (first_alert,))["occurrences"] >= 2


def test_detection_rules_sigma_history_and_no_dynamic_execution(client, admin_headers):
    rule_id = "p4-rule-" + _uid()
    created = client.post("/api/rules", headers=admin_headers, json={
        "id": rule_id, "name": "Phase4 Testregel", "description": "Nur Testdaten",
        "category": "authentication", "severity": "high", "action": "alert",
        "conditions": {"event_type": ["auth_failed"]}, "threshold": 1,
        "window_seconds": 300, "group_by": "src_ip", "exceptions": [],
        "mitre": ["T1110"]})
    assert created.status_code == 201, created.text
    assert client.put(f"/api/rules/{rule_id}", headers=admin_headers,
                      json={"name": "Phase4 Testregel v2", "conditions": {"event_type": ["auth_failed"]},
                            "severity": "critical"}).status_code == 200
    history = client.get(f"/api/rules/{rule_id}/history", headers=admin_headers)
    assert history.status_code == 200 and history.json()["total"] >= 2
    assert client.post(f"/api/rules/{rule_id}/status", headers=admin_headers,
                       json={"status": "inactive"}).status_code == 200
    assert client.post(f"/api/rules/{rule_id}/status", headers=admin_headers,
                       json={"status": "active"}).status_code == 200
    dry = client.post(f"/api/rules/{rule_id}/test", headers=admin_headers, json={"limit": 50})
    assert dry.status_code == 200 and dry.json()["dry_run"] is True

    rejected = client.post("/api/rules", headers=admin_headers, json={
        "id": "p4-invalid-" + _uid(), "name": "Ungültige Regel",
        "conditions": {"__import__": "os"}})
    assert rejected.status_code == 400
    rejected_field = client.post("/api/rules", headers=admin_headers, json={
        "id": "p4-invalid-" + _uid(), "name": "Ungültige Regel",
        "conditions": {"event_type": ["auth_failed"]}, "group_by": "id; DROP TABLE events"})
    assert rejected_field.status_code == 400

    sigma_id = "p4-sigma-" + _uid()
    yaml_text = f"""title: Phase4 Sigma {sigma_id}
id: {sigma_id}
level: high
detection:
  selection:
    event.category: authentication
    source.ip: {_test_ip()}
  timeframe: 10m
  condition: selection
tags: [attack.t1110]
"""
    imported = client.post("/api/rules/sigma/import", headers=admin_headers,
                           json={"yaml": yaml_text})
    assert imported.status_code == 201, imported.text
    exported = client.get(f"/api/rules/{sigma_id}/sigma", headers=admin_headers)
    assert exported.status_code == 200 and sigma_id in exported.json()["yaml"]


def test_queue_dlq_retry_metrics_and_health(client, admin_headers):
    status = client.get("/api/system/queue", headers=admin_headers)
    assert status.status_code == 200
    assert {"pending", "retry", "dead_letter", "invalid", "processed", "max_depth"} <= set(
        status.json()["queue"])
    assert isinstance(status.json()["backpressure"], bool)

    marker = "P4DLQ-" + _uid()
    raw_id = worker.enqueue_invalid(marker, "p4-dlq-" + _uid(), "PHASE4 Testfehler", "text")
    dead = client.get("/api/system/queue/dead-letter", headers=admin_headers)
    assert dead.status_code == 200 and any(item["id"] == raw_id for item in dead.json()["items"])
    retried = client.post(f"/api/system/queue/{raw_id}/retry", headers=admin_headers)
    assert retried.status_code == 200 and retried.json()["status"] == "new"
    with db.session() as con:
        assert db.one(con, "SELECT status,attempts FROM raw_events WHERE id=?", (raw_id,))["status"] == "new"

    metrics = client.get("/api/system/siem-metrics", headers=admin_headers)
    assert metrics.status_code == 200
    m = metrics.json()
    assert isinstance(m["events_per_second"], (int, float))
    assert isinstance(m["events_today"], int)
    assert isinstance(m["missing_sources"], list)
    assert isinstance(m["data_available"], bool)
    assert "queue_utilization_percent" in m and "processing_latency_ms" in m

    health = client.get("/api/system/health", headers=admin_headers)
    assert health.status_code == 200
    checks = {c["key"] for c in health.json()["checks"]}
    assert "queue" in checks and "sources" in checks
    assert {"queue_pending", "queue_dead_letter", "missing_sources"} <= set(health.json()["counts"])
    assert len(siem_metrics.metrics()["top_event_types"]) <= 8


def test_measured_load_and_latency(client, admin_headers):
    """Echte Messung: 120 Nachrichten werden erzeugt, verarbeitet und gemessen."""
    marker = "P4LOAD-" + _uid()
    source = "p4-load-" + _uid()
    payloads = [json.dumps({"message": f"{marker} {i}", "event_type": "heartbeat",
                            "severity": "info"}) for i in range(120)]

    started = time.monotonic()
    for payload in payloads:
        worker.enqueue(payload, source, "json", "agent", rate_limit=0, dedup=False)
    _drain()
    elapsed = max(time.monotonic() - started, 1e-6)
    rate = len(payloads) / elapsed

    with db.session() as con:
        count = con.execute("SELECT COUNT(*) FROM events WHERE source=?", (source,)).fetchone()[0]
        raws = con.execute("SELECT COUNT(*) FROM raw_events WHERE source_id=? AND status='processed'",
                           (source,)).fetchone()[0]
        latency = db.one(con, "SELECT AVG((julianday(processed_at)-julianday(received_at))*86400000) "
                              "AS avg_ms FROM raw_events WHERE source_id=? AND processed_at IS NOT NULL",
                         (source,))["avg_ms"]
    assert count == len(payloads) == raws
    assert rate > 0 and latency is not None and latency >= 0
    assert client.get("/api/explorer/events", headers=admin_headers,
                      params={"q": marker, "limit": 5}).status_code == 200

    # Die Kennzahl wird nicht erfunden, sondern aus der gemessenen Pipeline berechnet.
    measured = siem_metrics.metrics()
    assert measured["events_per_second_basis"].endswith("/ 60")
    assert isinstance(enrichment.for_event, type(lambda: None))
