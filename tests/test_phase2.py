"""Phase-2-Tests: Designsystem-Shell, Suche, Health und Benachrichtigungen."""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote

import pytest

from soc import db

ROOT = Path(__file__).resolve().parents[1]


def _unique(prefix: str) -> str:
    return prefix + uuid.uuid4().hex[:10].lower()


def _insert_event(marker: str) -> str:
    uid = "EVT-" + uuid.uuid4().hex[:12].upper()
    now = db.now()
    with db.session(write=True) as con:
        con.execute(
            "INSERT INTO events(event_uid,ts,received_at,source,source_type,target,src_ip,dst_ip,"
            "dst_port,event_type,severity,title,description,raw,status,is_demo) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (uid, now, now, "PHASE2-TEST", "test", "host-1", "198.51.100.77", "192.0.2.10",
             "443", "phase2_probe", "low", "Phase2 Probe " + marker,
             "Suchtest " + marker, "{}", "new", 0))
    return uid


def test_global_search_respects_permissions(client, admin_headers):
    marker = _unique("phase2suche")
    _insert_event(marker)
    password = "Phase2Passw0rd!"
    created = client.post("/api/admin/users", headers=admin_headers, json={
        "username": marker, "password": password, "role": "read_only",
        "full_name": "Phase2 Sichtbarkeit"})
    assert created.status_code == 201, created.text

    admin_search = client.get("/api/search?q=" + marker, headers=admin_headers)
    assert admin_search.status_code == 200
    admin_groups = {g["key"] for g in admin_search.json()["groups"]}
    assert {"events", "users"} <= admin_groups
    assert any(marker in i["title"] for i in admin_search.json()["groups"][0]["items"])

    login = client.post("/api/auth/login", json={"username": marker, "password": password})
    assert login.status_code == 200
    read_headers = {"Authorization": "Bearer " + login.json()["token"]}
    read_search = client.get("/api/search?q=" + marker, headers=read_headers)
    assert read_search.status_code == 200
    read_groups = {g["key"] for g in read_search.json()["groups"]}
    assert "events" in read_groups
    assert "users" not in read_groups
    assert "Benutzer" not in [g["label"] for g in read_search.json()["groups"]]


def test_global_search_requires_two_characters(client, admin_headers):
    response = client.get("/api/search?q=a", headers=admin_headers)
    assert response.status_code == 200
    data = response.json()
    assert data["total"] == 0 and data["groups"] == []
    assert "zwei Zeichen" in data["hint"]


def test_system_health_status_and_availability_have_distinct_meanings(client, admin_headers):
    before = client.get("/api/system/health", headers=admin_headers)
    assert before.status_code == 200
    initial = before.json()
    assert initial["status"] in {"normal", "warning", "critical"}
    assert initial["availability"] in {"normal", "warning", "critical"}
    assert {"database", "pipeline", "websocket", "sources"} <= {
        c["key"] for c in initial["checks"]}
    assert all({"level", "key", "title", "detail"} <= set(f) for f in initial["findings"])
    assert "availability_percent" not in initial

    title = "Phase2 kritischer Test " + _unique("inc")
    created = client.post("/api/incidents", headers=admin_headers, json={
        "title": title, "severity": "critical", "category": "phase2",
        "systems": "host-1", "ips": "198.51.100.77"})
    assert created.status_code == 201, created.text

    after = client.get("/api/system/health", headers=admin_headers).json()
    assert after["counts"]["critical_incidents"] >= initial["counts"]["critical_incidents"] + 1
    assert after["status"] == "critical"
    assert any(f["key"] == "critical_incidents" for f in after["findings"])
    if after["availability"] == "critical":
        assert any(c["key"] in {"database", "pipeline", "sources"} and c["status"] == "error"
                   for c in after["checks"])


def test_notification_priority_history_and_reference(client, admin_headers):
    uid_ref = "INC-" + uuid.uuid4().hex[:10].upper()
    with db.session(write=True) as con:
        from soc import notifications
        notifications.create(con, "Phase2 Priorität " + uid_ref, "Prüfung der Verlaufsfilter",
                              priority="high", ref_type="incident", ref_id=uid_ref)

    history = client.get("/api/notifications?ref_type=incident&limit=500", headers=admin_headers)
    assert history.status_code == 200
    item = next((n for n in history.json()["items"] if n["ref_id"] == uid_ref), None)
    assert item is not None
    assert item["priority"] == "high"
    assert item["ref_type"] == "incident"
    assert item["read_by_user"] == 0
    assert isinstance(history.json()["total"], int)

    future = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat(timespec="seconds")
    future_query = "/api/notifications?from_date=" + quote(future)
    assert client.get(future_query, headers=admin_headers).json()["total"] == 0

    assert client.post(f"/api/notifications/{item['id']}/read", headers=admin_headers).status_code == 200
    unread = client.get("/api/notifications?unread_only=true&limit=500", headers=admin_headers).json()
    assert not any(n["id"] == item["id"] for n in unread["items"])
    history_after = client.get("/api/notifications?ref_type=incident&limit=500",
                               headers=admin_headers).json()
    read_item = next(n for n in history_after["items"] if n["id"] == item["id"])
    assert read_item["read_by_user"] == 1 and read_item["read_at"]


def test_phase2_shell_contract():
    html = (ROOT / "static/index.html").read_text()
    required_ids = (
        "breadcrumb", "global-search", "search-results", "notif-btn", "notif-panel",
        "notif-list", "notif-count", "quick-critical", "critical-count", "pill-status",
        "pill-sources", "settings-btn", "profile-btn", "collapse-btn", "menu-toggle",
        "sidebar", "main", "modal-root", "toast-root",
    )
    for element_id in required_ids:
        assert f'id="{element_id}"' in html, element_id
    for group in ("COMMAND CENTER", "SECURITY OPERATIONS", "AUTOMATION", "ANALYSE",
                  "ADMINISTRATION"):
        assert group in html, group
    assert html.count("data-view=") >= 21
    assert 'id="crumb"' not in html and 'id="view-title"' not in html
    assert "cdn" not in html.lower()

    ui = (ROOT / "static/js/ui.js").read_text()
    assert "window.SOCUI" in ui
    for helper in ("kpiCard", "table", "toolbar", "breadcrumb", "loading", "errorState",
                   "empty", "modalHead", "tabs", "status", "priority"):
        assert helper in ui, helper
    charts = (ROOT / "static/js/charts.js").read_text()
    assert "window.SOCCharts" in charts and "sparkline" in charts
    app = (ROOT / "static/js/app.js").read_text()
    for view in ("dashboard", "live", "alarms", "incidents", "analytics", "audit", "sources"):
        assert f"VIEWS.{view}" in app, view
    assert "/api/search" in app and "/api/system/health" in app and "/api/notifications" in app
    assert "@media" in (ROOT / "static/css/soc.css").read_text()


def test_javascript_syntax():
    esprima = pytest.importorskip("esprima")
    for path in sorted((ROOT / "static/js").glob("*.js")):
        esprima.parseScript(path.read_text())
