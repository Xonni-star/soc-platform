"""Phase 9 – SIEM-Betrieb mit echten Queue-, Health- und Korrelationsdaten.

Zeitbasierte und externe Effekte werden über vorhandene Konfigurationswerte
beeinflusst; alle Zähler und Warnungen werden gegen die Datenbank geprüft.
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from soc import config, db, detection, health as health_core, ingestion_health, siem_metrics, worker
from soc.app import _ws_visible

pytestmark = pytest.mark.phase9


def _uid() -> str:
    return uuid.uuid4().hex[:10]


def _old(days: int = 5) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")


def _ago(seconds: int = 10) -> str:
    return (datetime.now(timezone.utc) - timedelta(seconds=seconds)).isoformat(timespec="seconds")


def _user_headers(client, admin_headers, role: str):
    username = "p9-" + role + "-" + _uid()
    password = "Phase9Passw0rd!"
    created = client.post("/api/admin/users", headers=admin_headers, json={
        "username": username, "password": password, "role": role,
        "full_name": "P9 " + role})
    assert created.status_code == 201, created.text
    login = client.post("/api/auth/login", json={"username": username, "password": password})
    assert login.status_code == 200, login.text
    return {"Authorization": "Bearer " + login.json()["token"]}, username


def _drain(max_batches: int = 12) -> int:
    total = 0
    for _ in range(max_batches):
        processed = worker.process_batch()
        total += processed
        if processed == 0:
            break
    return total


@pytest.mark.phase9
def test_enqueue_validation_and_dedup_counters(client, admin_headers, monkeypatch):
    source = "p9-dedup-" + _uid()
    with pytest.raises(worker.IngestError):
        worker.enqueue("x" * (config.MAX_PAYLOAD_BYTES + 1), source, "text")
    monkeypatch.setattr(config, "RATE_LIMIT_PER_MINUTE", 1000)
    payload = json.dumps({"message": "P9 Dedup " + _uid(), "event_type": "info",
                          "severity": "low"}, ensure_ascii=False)
    first = worker.enqueue(payload, source, "json", "api", rate_limit=0, dedup=True)
    second = worker.enqueue(payload, source, "json", "api", rate_limit=0, dedup=True)
    third = worker.enqueue(payload, source, "json", "api", rate_limit=0, dedup=False)
    assert first == second and third != first
    with db.session() as con:
        rows = db.rows(con, "SELECT * FROM raw_events WHERE dedup_key<>'' AND source_id=?", (source,))
        assert len(rows) == 1
        assert rows[0]["duplicate_count"] >= 1
        assert db.one(con, "SELECT COUNT(*) AS n FROM raw_events WHERE id=? AND dedup_key=''", (third,))["n"] == 1


@pytest.mark.phase9
def test_rate_limit_backpressure_and_queue_status(monkeypatch):
    rate_source = "p9-rate-" + _uid()
    monkeypatch.setattr(config, "MAX_QUEUE_DEPTH", 20000)
    monkeypatch.setattr(config, "RATE_LIMIT_PER_MINUTE", 1000)
    worker.enqueue(json.dumps({"message": "P9 Rate " + _uid()}), rate_source, "json", rate_limit=1)
    with pytest.raises(worker.RateLimitError):
        worker.enqueue(json.dumps({"message": "P9 Rate " + _uid()}), rate_source, "json", rate_limit=1)

    marker = "p9-pressure-" + _uid()
    with db.session(write=True) as con:
        for index in range(3):
            con.execute(
                "INSERT INTO raw_events(ts,source_id,format,source_type,payload,status,received_at,"
                "next_attempt_at) VALUES(?,?,'json','api',?,'retry',?,?)",
                (db.now(), marker, marker + str(index), db.now(), _old(-1)))
        pending = db.one(con, "SELECT COUNT(*) AS n FROM raw_events WHERE status IN "
                              "('new','retry','processing')")["n"]
    monkeypatch.setattr(config, "MAX_QUEUE_DEPTH", pending)
    with pytest.raises(worker.QueueFullError):
        worker.enqueue(json.dumps({"message": "P9 Full " + _uid()}),
                       "p9-full-" + _uid(), "json", rate_limit=0)
    status = worker.status()
    assert status["backpressure"] is True
    assert status["queue"]["max_depth"] == pending
    assert status["queue"]["pending"] >= pending
    with db.session(write=True) as con:
        con.execute("DELETE FROM raw_events WHERE source_id=?", (marker,))


@pytest.mark.phase9
def test_retry_backoff_dlq_and_high_notification(client, admin_headers, monkeypatch):
    marker = "p9-retry-" + _uid()
    original = worker.normalization.normalize

    def failing(payload, *args, **kwargs):
        if marker in str(payload):
            raise RuntimeError("P9 simulierte Verarbeitungsstörung")
        return original(payload, *args, **kwargs)

    monkeypatch.setattr(worker.normalization, "normalize", failing)
    monkeypatch.setattr(config, "MAX_BATCH_SIZE", 1)
    monkeypatch.setattr(config, "MAX_ATTEMPTS", 2)
    monkeypatch.setattr(config, "RETRY_DELAY_SECONDS", 2)
    payload = json.dumps({"message": marker, "event_type": "info", "severity": "low"})
    raw_id = worker.enqueue(payload, "p9-retry-source-" + _uid(), "json",
                            priority=10, rate_limit=0, dedup=False)
    worker.process_batch()
    with db.session() as con:
        first = db.one(con, "SELECT status,attempts,next_attempt_at,error FROM raw_events WHERE id=?", (raw_id,))
    assert first["status"] == "retry" and first["attempts"] == 1
    assert first["next_attempt_at"] and "P9 simulierte" in first["error"]

    for _ in range(3):
        with db.session(write=True) as con:
            current = db.one(con, "SELECT status FROM raw_events WHERE id=?", (raw_id,))
            if current["status"] == "dead":
                break
            con.execute("UPDATE raw_events SET next_attempt_at=? WHERE id=?", (_ago(), raw_id))
        worker.process_batch()
    with db.session() as con:
        final = db.one(con, "SELECT status,attempts,error FROM raw_events WHERE id=?", (raw_id,))
        notice = db.one(con, "SELECT priority,ref_type,ref_id FROM notifications "
                             "WHERE ref_type='raw_event' AND ref_id=? ORDER BY id DESC LIMIT 1", (str(raw_id),))
    assert final["status"] == "dead" and final["attempts"] == 2
    assert final["error"].startswith("DLQ:")
    assert notice and notice["priority"] == "high"


@pytest.mark.phase9
def test_heartbeat_state_accumulates_counters(client, monkeypatch):
    worker_id = "p9-worker-" + _uid()
    monkeypatch.setattr(worker, "_worker_id", worker_id)
    with db.session(write=True) as con:
        worker._heartbeat_state(con, 2, 1)
        worker._heartbeat_state(con, 3, 2)
        row = db.one(con, "SELECT * FROM worker_state WHERE worker_id=?", (worker_id,))
        con.execute("DELETE FROM worker_state WHERE worker_id=?", (worker_id,))
    # Der Hintergrund-Worker nutzt denselben gepatchten _worker_id und kann
    # zwischenzeitlich weitere Zähler inkrementieren. Die zwei Aufrufe dieses
    # Tests addieren jedoch garantiert 5/3; alles darüber ist zulässig.
    assert row["processed_total"] >= 5 and row["error_total"] >= 3
    assert row["status"] == "running" and row["last_seen"] and row["last_batch_at"]


@pytest.mark.phase9
def test_cleanup_respects_retention_and_keeps_open_health_events(monkeypatch):
    monkeypatch.setattr(config, "RETENTION_DAYS", 1)
    marker = "p9-cleanup-" + _uid()
    stale_fingerprint = "p9-stale-fp-" + _uid()
    open_fingerprint = "p9-open-fp-" + _uid()
    with db.session(write=True) as con:
        con.execute("INSERT INTO events(event_uid,ts,received_at,source,event_type,severity,title) "
                    "VALUES(?,?,?,?,?,?,?)",
                    (marker + "-old", _old(5), _old(5), marker, "info", "low", "alt"))
        con.execute("INSERT INTO events(event_uid,ts,received_at,source,event_type,severity,title) "
                    "VALUES(?,?,?,?,?,?,?)",
                    (marker + "-new", db.now(), db.now(), marker, "info", "low", "neu"))
        con.execute("INSERT INTO health_events(kind,severity,title,detail,status,fingerprint,created_at) "
                    "VALUES('p9','medium','alt gelöst','', 'resolved',?,?)",
                    (stale_fingerprint, _old(5)))
        con.execute("INSERT INTO health_events(kind,severity,title,detail,status,fingerprint,created_at) "
                    "VALUES('p9','medium','alt offen','', 'open',?,?)",
                    (open_fingerprint, _old(5)))
    worker.cleanup()
    with db.session() as con:
        remaining = [row["event_uid"] for row in db.rows(con, "SELECT event_uid FROM events WHERE source=?",
                                                         (marker,))]
        statuses = {row["fingerprint"]: row["status"] for row in db.rows(
            con, "SELECT fingerprint,status FROM health_events WHERE fingerprint IN (?,?)",
            (stale_fingerprint, open_fingerprint))}
    assert remaining == [marker + "-new"]
    assert stale_fingerprint not in statuses
    assert statuses[open_fingerprint] == "open"
    with db.session(write=True) as con:
        con.execute("DELETE FROM health_events WHERE fingerprint=?", (open_fingerprint,))
        con.execute("DELETE FROM events WHERE source=?", (marker,))


@pytest.mark.phase9
def test_port_scan_and_lateral_movement_create_correlated_alerts(client, admin_headers):
    marker = _uid()
    scan_ip = "198.18.100." + str(uuid.uuid4().int % 100 + 10)
    lateral_ip = "10.98." + str(uuid.uuid4().int % 200 + 1) + ".10"
    with db.session(write=True) as con:
        for port in range(1, 13):
            con.execute("INSERT INTO events(event_uid,ts,received_at,source,event_type,severity,title,src_ip,dst_ip,dst_port) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?)",
                        (f"p9-scan-{marker}-{port}", db.now(), db.now(), "p9-scan",
                         "network_scan", "low", "P9 Port Scan", scan_ip, "198.18.100.200", str(port)))
        for index, host in enumerate(("10.98.1.11", "10.98.1.12", "10.98.1.13", "10.98.1.14")):
            con.execute("INSERT INTO events(event_uid,ts,received_at,source,event_type,severity,title,src_ip,dst_ip,user_name) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?)",
                        (f"p9-lat-{marker}-{index}", db.now(), db.now(), "p9-lateral",
                         "auth_success", "low", "P9 Lateral", lateral_ip, host, "p9-user-" + marker))
        events = db.rows(con, "SELECT * FROM events WHERE event_uid LIKE ? OR event_uid LIKE ? ORDER BY id",
                         (f"p9-scan-{marker}-%", f"p9-lat-{marker}-%"))
        scan_results = detection.correlate_events(con, list(events), "port_scan")
        lateral_results = detection.correlate_events(con, list(events), "lateral_movement")

    scan = next(r for r in scan_results if r["scenario"] == "port_scan" and r["src_ip"] == scan_ip)
    lateral = next(r for r in lateral_results if r["scenario"] == "lateral_movement" and r["src_ip"] == lateral_ip)
    assert scan["mitre"] == "T1046" and lateral["mitre"] == "T1021"
    with db.session() as con:
        for result in (scan, lateral):
            alert = db.one(con, "SELECT * FROM alerts WHERE dedup_key LIKE ? ORDER BY id DESC LIMIT 1",
                           ("corr-" + result["scenario"] + "%",))
            assert alert and alert["correlation_id"] == result["corr_uid"]
            assert alert["mitre"] == result["mitre"]


@pytest.mark.phase9
def test_correlation_dedup_key_and_500_event_cap(client, admin_headers):
    marker = "p9-corr-" + _uid()
    source_ip = "198.18.101." + str(uuid.uuid4().int % 100 + 10)
    with db.session(write=True) as con:
        for port in range(1, 13):
            con.execute("INSERT INTO events(event_uid,ts,received_at,source,event_type,severity,title,src_ip,dst_ip,dst_port) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?)",
                        (f"{marker}-dedup-{port}", db.now(), db.now(), marker, "network_scan",
                         "low", "P9 Cap", source_ip, "198.18.101.200", str(port)))
        events = db.rows(con, "SELECT * FROM events WHERE event_uid LIKE ? ORDER BY id", (f"{marker}-dedup-%",))
        first = detection.correlate_events(con, list(events), "port_scan")
        second = detection.correlate_events(con, list(events), "port_scan")
        dedup_keys = [row["dedup_key"] for row in db.rows(
            con, "SELECT dedup_key FROM correlation_results WHERE src_ip=?", (source_ip,))]
    assert len(first) == 1 and second == []
    assert len(dedup_keys) == 1 and dedup_keys[0] == first[0]["dedup_key"]

    ignored_ip = "198.18.102." + str(uuid.uuid4().int % 100 + 10)
    filler_ip = "198.18.103." + str(uuid.uuid4().int % 100 + 10)
    with db.session(write=True) as con:
        for port in range(1, 13):
            con.execute("INSERT INTO events(event_uid,ts,received_at,source,event_type,severity,title,src_ip,dst_ip,dst_port) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?)",
                        (f"{marker}-ignored-{port}", db.now(), db.now(), marker, "network_scan",
                         "low", "P9 Ignoriert", ignored_ip, "198.18.102.200", str(port)))
        for index in range(498):
            con.execute("INSERT INTO events(event_uid,ts,received_at,source,event_type,severity,title,src_ip) "
                        "VALUES(?,?,?,?,?,?,?,?)",
                        (f"{marker}-filler-{index}", db.now(), db.now(), marker, "info",
                         "low", "P9 Füller", filler_ip))
        oversized = db.rows(con, "SELECT * FROM events WHERE event_uid LIKE ? ORDER BY id",
                            (f"{marker}-%",))
        capped = detection.correlate_events(con, list(oversized), "port_scan")
        assert db.one(con, "SELECT COUNT(*) AS n FROM correlation_results WHERE src_ip=?",
                      (ignored_ip,))["n"] == 0
    assert capped == []
    with db.session(write=True) as con:
        con.execute("DELETE FROM alerts WHERE event_id IN (SELECT id FROM events WHERE source=?)", (marker,))
        con.execute("DELETE FROM correlation_results WHERE src_ip IN (?,?)", (source_ip, ignored_ip))
        con.execute("DELETE FROM events WHERE source=?", (marker,))


@pytest.mark.phase9
def test_is_demo_flag_survives_ingestion(client, admin_headers):
    source = "p9-demo-" + _uid()
    payload = json.dumps({"message": "P9 Demo " + _uid(), "event_type": "info",
                          "severity": "low"}, ensure_ascii=False)
    raw_id = worker.enqueue(payload, source, "json", "demo", is_demo=True,
                            rate_limit=0, dedup=False)
    _drain(2)
    with db.session() as con:
        raw = db.one(con, "SELECT is_demo,status FROM raw_events WHERE id=?", (raw_id,))
        event = db.one(con, "SELECT is_demo,source_id FROM events WHERE source_id=? ORDER BY id DESC LIMIT 1",
                       (source,))
    assert raw["is_demo"] == 1 and raw["status"] == "processed"
    assert event and event["is_demo"] == 1


@pytest.mark.phase9
def test_ingestion_health_fingerprint_detail_update_and_resolve(client, admin_headers):
    entity_id = "p9-health-" + _uid()
    with db.session(write=True) as con:
        assert ingestion_health._open(con, "p9test", "medium", "P9 Health", "erste Fassung",
                                      "source", entity_id) is True
        assert ingestion_health._open(con, "p9test", "high", "P9 Health", "zweite Fassung",
                                      "source", entity_id) is False
        issue = db.one(con, "SELECT * FROM health_events WHERE entity_id=? AND status='open'", (entity_id,))
    assert issue and issue["detail"] == "zweite Fassung" and issue["severity"] == "high"
    assert ingestion_health.resolve(issue["id"], "p9-resolver") is True
    assert ingestion_health.resolve(issue["id"], "p9-resolver") is False
    with db.session() as con:
        resolved = db.one(con, "SELECT status,resolved_at FROM health_events WHERE id=?", (issue["id"],))
        audit = db.one(con, "SELECT action,actor,entity FROM audit_log WHERE action='health_event_resolved' "
                            "AND entity_id=? ORDER BY id DESC LIMIT 1", (str(issue["id"]),))
    assert resolved["status"] == "resolved" and resolved["resolved_at"]
    assert audit and audit["actor"] == "p9-resolver" and audit["entity"] == "health_events"


@pytest.mark.phase9
def test_health_snapshot_reports_real_findings_without_invented_availability(client, admin_headers):
    before = health_core.snapshot()
    assert "availability_percent" not in before
    assert {"status", "availability", "findings", "checks", "counts", "missing_sources"} <= set(before)
    assert {check["key"] for check in before["checks"]} >= {"database", "pipeline", "websocket", "sources", "queue"}
    assert all({"level", "key", "title", "detail"} <= set(finding) for finding in before["findings"])
    alert_uid = "p9-alert-" + _uid()
    with db.session(write=True) as con:
        con.execute("INSERT INTO alerts(alert_uid,ts,rule_id,title,severity,status,description) "
                    "VALUES(?,?,?,?,?,'new','P9 Availability')",
                    (alert_uid, db.now(), "p9-health", "P9 Availability", "critical"))
        con.execute("INSERT INTO soar_executions(ts,rule_id,action,target,status,detail) "
                    "VALUES(?,?,'block_ip','198.51.100.9','pending_approval','P9 Freigabe')",
                    (db.now(), "p9-health-" + _uid()))
    after = health_core.snapshot()
    assert after["availability"] == before["availability"]
    assert any(f["key"] == "soar_pending" for f in after["findings"])
    assert after["counts"]["soar_pending"] >= 1
    with db.session(write=True) as con:
        con.execute("DELETE FROM alerts WHERE alert_uid=?", (alert_uid,))
        con.execute("DELETE FROM soar_executions WHERE rule_id LIKE 'p9-health-%'")


@pytest.mark.phase9
def test_ws_visibility_uses_real_role_permissions():
    messages = {
        "health": ("system.view", False, False, True),
        "metrics": ("analytics.view", True, True, True),
        "intel": ("intel.read", False, True, True),
        "assets": ("assets.view", True, True, True),
        "collector": ("sources.view", False, False, True),
        "unknown": ("events.view", True, True, True),
    }
    roles = {"read_only", "analyst_l3", "auditor"}
    for kind, (_permission, read_only, analyst_l3, auditor) in messages.items():
        expected = {"read_only": read_only, "analyst_l3": analyst_l3, "auditor": auditor}
        for role, allowed in expected.items():
            assert role in roles
            assert _ws_visible({"role": role}, {"kind": kind}) is allowed, (kind, role)


@pytest.mark.phase9
def test_siem_metrics_use_controlled_events_and_stale_source(client, admin_headers):
    marker = "p9-metrics-" + _uid()
    source_ip = "198.18.104." + str(uuid.uuid4().int % 100 + 10)
    stale_source = "p9-stale-" + _uid()
    with db.session(write=True) as con:
        for index in range(3):
            con.execute("INSERT INTO events(event_uid,ts,received_at,source,event_type,severity,title,src_ip) "
                        "VALUES(?,?,?,?,?,?,?,?)",
                        (f"{marker}-{index}", db.now(), db.now(), marker, "p9metric",
                         "low", "P9 Metrics", source_ip))
        con.execute("INSERT INTO data_sources(id,name,type,status,enabled,last_success) "
                    "VALUES(?,?,'test','connected',1,?)",
                    (stale_source, "P9 Stale", _old(3)))
    try:
        metrics = siem_metrics.metrics()
        assert any(row["src_ip"] == source_ip and row["n"] >= 3 for row in metrics["top_source_ips"])
        assert metrics["events_by_severity"].get("low", 0) >= 3
        assert any(row["id"] == stale_source for row in metrics["missing_sources"])
        assert metrics["events_per_second_basis"].endswith("/ 60")
    finally:
        with db.session(write=True) as con:
            con.execute("DELETE FROM events WHERE source=?", (marker,))
            con.execute("DELETE FROM data_sources WHERE id=?", (stale_source,))


@pytest.mark.phase9
def test_queue_rbac_and_denials_are_audited(client, admin_headers):
    readonly, readonly_user = _user_headers(client, admin_headers, "read_only")
    auditor, auditor_user = _user_headers(client, admin_headers, "auditor")
    manager, manager_user = _user_headers(client, admin_headers, "soc_admin")
    marker = "p9-queue-" + _uid()
    with db.session(write=True) as con:
        con.execute("INSERT INTO raw_events(ts,source_id,format,payload,status,error,received_at) "
                    "VALUES(?,?,'json',?,'dead','P9 DLQ',?)",
                    (db.now(), marker, marker, db.now()))
        raw_id = con.execute("SELECT last_insert_rowid()").fetchone()[0]

    assert client.get("/api/system/queue", headers=readonly).status_code == 403
    assert client.post(f"/api/system/queue/{raw_id}/retry", headers=readonly, json={}).status_code == 403
    assert client.get("/api/system/queue", headers=auditor).status_code == 200
    assert client.post(f"/api/system/queue/{raw_id}/retry", headers=auditor, json={}).status_code == 403
    assert client.get("/api/system/queue", headers=manager).status_code == 200
    retried = client.post(f"/api/system/queue/{raw_id}/retry", headers=manager, json={})
    assert retried.status_code == 200, retried.text
    assert retried.json()["status"] == "new"
    with db.session() as con:
        row = db.one(con, "SELECT status FROM raw_events WHERE id=?", (raw_id,))
        denials = db.rows(con, "SELECT username,ip,description FROM auth_events "
                               "WHERE event_type='authorization_denied' AND username IN (?,?)",
                          (readonly_user, auditor_user))
        audit = db.rows(con, "SELECT action,actor,ip FROM audit_log WHERE action='authorization_denied' "
                             "AND actor IN (?,?)", (readonly_user, auditor_user))
    # Der Hintergrund-Worker kann den retried Eintrag zwischen HTTP-Antwort und
    # dieser Abfrage bereits verarbeiten (new -> processing -> processed).
    # Entscheidend ist, dass der Retry ihn aus dem Fehlerzustand 'dead' gelöst
    # und erneut eingereiht hat; der Antwortwert 'new' wird oben geprüft.
    assert row["status"] in ("new", "processing", "processed"), row["status"]
    assert {row["username"] for row in denials} == {readonly_user, auditor_user}
    assert all(row["ip"] == "testclient" for row in denials)
    assert audit and {row["actor"] for row in audit} == {readonly_user, auditor_user}
