"""P36 – echte Request-Messung, Perzentile und SLO-Bewertung."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from soc import __version__, db, performance_monitoring as pm
from soc.app import app

pytestmark = pytest.mark.phase36


@pytest.fixture(autouse=True)
def isolated_measurements():
    pm.reset()
    yield
    pm.reset()


def _healthy() -> dict:
    return {"database": "connected", "worker_alive": True,
            "counts": {"queue_utilization_percent": 10.0}}


def test_real_http_requests_are_measured(client):
    for _ in range(3):
        assert client.get("/api/health/live").status_code == 200
    result = pm.summary()
    assert result["data_available"] is True
    assert result["samples"] == 3
    assert result["status_counts"]["2xx"] == 3
    assert result["duration_ms"]["min"] > 0
    endpoint = result["by_endpoint"][0]
    assert endpoint["endpoint"] == "GET /api/health/live"
    assert endpoint["requests"] == 3


def test_percentiles_and_path_normalization_use_only_real_samples():
    pm.record("GET", "/api/alerts/42?token=secret", 200, 10)
    pm.record("GET", "/api/alerts/43", 204, 20)
    pm.record("GET", "/api/alerts/44", 500, 30)
    result = pm.summary()
    assert {item["endpoint"] for item in result["by_endpoint"]} == {"GET /api/alerts/:id"}
    assert result["duration_ms"]["p50"] == 20.0
    assert result["duration_ms"]["p95"] == 29.0
    assert result["duration_ms"]["p99"] == 29.8
    assert result["error_rates_percent"]["5xx"] == 33.33
    assert "token=secret" not in str(result)


def test_sample_buffer_is_bounded():
    for index in range(pm.SAMPLE_LIMIT + 50):
        pm.record("GET", "/api/health/live", 200, index % 7)
    assert pm.summary()["samples"] == pm.SAMPLE_LIMIT
    assert pm.summary()["sample_limit"] == pm.SAMPLE_LIMIT


def test_empty_window_is_explicitly_unknown():
    assert pm.summary()["data_available"] is False
    assert "Keine Messwerte" in pm.summary()["message"]
    assert pm.percentile([], 0.95) is None


def test_slo_without_samples_is_insufficient_not_successful():
    status = pm.slo_status(health=_healthy())
    by_objective = {item["objective"]: item for item in status["checks"]}
    assert by_objective["api_p95_latency_ms"]["status"] == "insufficient_data"
    assert by_objective["api_5xx_rate_percent"]["status"] == "insufficient_data"
    assert by_objective["database_connected"]["status"] == "met"
    assert by_objective["worker_alive"]["status"] == "met"
    assert status["insufficient_data"] == 2


def test_slo_detects_measured_slow_internal_errors():
    for _ in range(pm.SLO_MIN_SAMPLES + 5):
        pm.record("GET", "/api/alerts", 500, 800)
    status = pm.slo_status(health=_healthy())
    by_objective = {item["objective"]: item for item in status["checks"]}
    assert by_objective["api_p95_latency_ms"]["status"] == "violated"
    assert by_objective["api_p95_latency_ms"]["observed"] == 800.0
    assert by_objective["api_5xx_rate_percent"]["status"] == "violated"
    assert by_objective["api_5xx_rate_percent"]["observed"] == 100.0
    assert status["violated"] == 2


def test_monitoring_endpoints_reflect_real_requests(client, admin_headers):
    for _ in range(5):
        assert client.get("/api/health/live").status_code == 200
    performance = client.get("/api/monitoring/performance", headers=admin_headers)
    assert performance.status_code == 200, performance.text
    assert performance.json()["samples"] >= 5
    assert performance.json()["duration_ms"]["min"] > 0

    slo = client.get("/api/monitoring/slo", headers=admin_headers)
    assert slo.status_code == 200, slo.text
    assert len(slo.json()["checks"]) == 5

    snapshot = client.get("/api/monitoring/snapshot", headers=admin_headers)
    assert snapshot.status_code == 200, snapshot.text
    assert snapshot.json()["runtime"]["version"] == __version__
    assert snapshot.json()["requests"]["data_available"] is True

    # Ein frischer Client verhindert, dass das session-weite Cookie-Jar anderer
    # Tests beeinflusst wird (mehrere soc_session-Cookies -> CookieConflict).
    # WICHTIG: kein `with`-Kontext, denn dessen Lifespan-Shutdown würde den
    # globalen Worker-Thread stoppen und spätere Phasentests brechen.
    anonymous = TestClient(app, base_url="https://testserver")
    try:
        assert anonymous.get("/api/monitoring/performance").status_code == 401
        assert anonymous.get("/api/monitoring/slo").status_code == 401
        assert anonymous.get("/api/monitoring/snapshot").status_code == 401
    finally:
        anonymous.close()


def test_read_only_may_view_performance_but_not_system_slo(client, admin_headers):
    # Der Login darf das session-weite Cookie-Jar anderer Tests nicht verändern.
    # Daher läuft dieser Test mit einem eigenen, isolierten TestClient.
    ro_client = TestClient(app, base_url="https://testserver")
    try:
        created_here = False
        login = ro_client.post("/api/auth/login", json={
            "username": "demo_p36_readonly", "password": "P36ReadonlyPassw0rd!"})
        if login.status_code != 200:
            created = client.post("/api/admin/users", headers=admin_headers, json={
                "username": "demo_p36_readonly", "password": "P36ReadonlyPassw0rd!",
                "role": "read_only", "roles": ["read_only"], "full_name": "P36 Read Only"})
            assert created.status_code in (201, 409), created.text
            created_here = created.status_code == 201
            login = ro_client.post("/api/auth/login", json={
                "username": "demo_p36_readonly", "password": "P36ReadonlyPassw0rd!"})
        assert login.status_code == 200, login.text
        headers = {"Authorization": "Bearer " + login.json()["token"]}
        assert ro_client.get("/api/monitoring/performance", headers=headers).status_code == 200
        assert ro_client.get("/api/monitoring/slo", headers=headers).status_code == 403
        assert ro_client.get("/api/monitoring/snapshot", headers=headers).status_code == 403
    finally:
        ro_client.close()
        if created_here:
            with db.session(write=True) as con:
                con.execute("DELETE FROM sessions WHERE user_id=(SELECT id FROM users "
                            "WHERE username=? COLLATE NOCASE)", ("demo_p36_readonly",))
                con.execute("DELETE FROM users WHERE username=? COLLATE NOCASE",
                            ("demo_p36_readonly",))
