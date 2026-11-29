"""Phase 8 – Vulnerability-/Exposure-Management mit echten Risikoberechnungen.

Alle CVEs, Assets und Indikatoren sind zufällig markiert. Die Risikowerte
werden gegen die tatsächlich gespeicherten Zeilen und die Risikoformel geprüft.
"""
from __future__ import annotations

import uuid
from datetime import date

import pytest

from soc import db, security
from soc.routers import vulnerabilities as vuln_router

pytestmark = pytest.mark.phase8


def _uid() -> str:
    return uuid.uuid4().hex[:10]


def _cve() -> str:
    return "CVE-2099-" + _uid().upper()


def _user_headers(client, admin_headers, role: str):
    username = "p8-" + role + "-" + _uid()
    password = "Phase8Passw0rd!"
    created = client.post("/api/admin/users", headers=admin_headers, json={
        "username": username, "password": password, "role": role,
        "full_name": "P8 " + role})
    assert created.status_code == 201, created.text
    login = client.post("/api/auth/login", json={"username": username, "password": password})
    assert login.status_code == 200, login.text
    return {"Authorization": "Bearer " + login.json()["token"]}, username, created.json()["id"]


def _grant(user_id: int, permission: str) -> None:
    with db.session(write=True) as con:
        con.execute("INSERT OR REPLACE INTO user_permissions(user_id,permission,effect,granted_by,granted_at) "
                    "VALUES(?,?,'allow',NULL,?)", (user_id, permission, db.now()))


def _item(items: list[dict], cve: str) -> dict:
    return next(item for item in items if item["cve"] == cve)


def _audit(action: str, entity_id: str) -> list[dict]:
    with db.session() as con:
        return db.rows(con, "SELECT * FROM audit_log WHERE action=? AND entity_id=? ORDER BY id DESC",
                       (action, entity_id))


@pytest.mark.phase8
def test_vulnerability_schema_unique_and_base_columns(client, admin_headers):
    with db.session() as con:
        columns = {row["name"] for row in db.rows(con, "PRAGMA table_info(vulnerabilities)")}
        assert {"id", "cve", "title", "cvss", "asset_id", "severity", "exploitability",
                "patch_status", "discovered_at", "closed_at", "is_demo"} <= columns
        unique_indexes = []
        for index in db.rows(con, "PRAGMA index_list(vulnerabilities)"):
            if not index["unique"]:
                continue
            unique_indexes.append([row["name"] for row in
                                   db.rows(con, f"PRAGMA index_info({index['name']})")])
        assert ["cve", "asset_id"] in unique_indexes, unique_indexes


@pytest.mark.phase8
def test_risk_score_is_deterministic_and_capped():
    sample = {"cvss": 7.5, "exploitability": "known", "criticality": "high", "threat_hits": 2}
    expected = round(7.5 * 10 * 1.4 * 1.25 * 1.2, 1)
    assert vuln_router.risk_score(sample) == expected
    assert vuln_router.risk_score(dict(sample)) == expected
    assert vuln_router.risk_score({**sample, "threat_hits": 0}) < expected
    assert vuln_router.risk_score({"cvss": 0, "exploitability": "public",
                                   "criticality": "critical", "threat_hits": 5}) == 0.0
    assert vuln_router.risk_score({"cvss": 1000, "exploitability": "public",
                                   "criticality": "critical", "threat_hits": 1}) == 1000.0


@pytest.mark.phase8
def test_list_uses_asset_criticality_and_only_active_iocs(client, admin_headers):
    asset_id = "P8-A-" + _uid()
    cve = _cve()
    ioc_value = "p8-ioc-" + _uid()
    with db.session(write=True) as con:
        con.execute("INSERT INTO assets(id,name,type,criticality,status) VALUES(?,?,?,?,?)",
                    (asset_id, "p8-critical-" + _uid(), "server", "critical", "active"))
    created = client.post("/api/vulnerabilities", headers=admin_headers, json={
        "cve": cve, "title": "P8 Risiko", "cvss": 5.0, "asset_id": asset_id,
        "exploitability": "public"})
    assert created.status_code == 201, created.text
    ioc = client.post("/api/intel/iocs", headers=admin_headers,
                      json={"type": "file", "value": ioc_value, "tags": cve})
    assert ioc.status_code == 201, ioc.text
    with db.session() as con:
        ioc_id = db.one(con, "SELECT id FROM iocs WHERE value=?", (ioc_value,))["id"]

    items = client.get("/api/vulnerabilities", headers=admin_headers).json()["items"]
    row = _item(items, cve)
    assert row["criticality"] == "critical" and row["threat_hits"] >= 1
    assert row["risk"] == vuln_router.risk_score(row) == 180.0

    assert client.delete(f"/api/intel/iocs/{ioc_id}", headers=admin_headers).status_code == 200
    items = client.get("/api/vulnerabilities", headers=admin_headers).json()["items"]
    row = _item(items, cve)
    assert row["threat_hits"] == 0 and row["risk"] == 150.0


@pytest.mark.phase8
def test_risk_ordering_and_overdue_for_open_and_closed(client, admin_headers):
    high_asset = "P8-HIGH-" + _uid()
    low_asset = "P8-LOW-" + _uid()
    high_cve = _cve()
    low_cve = _cve()
    yesterday = "2020-01-01"
    with db.session(write=True) as con:
        con.execute("INSERT INTO assets(id,name,type,criticality,status) VALUES(?,?,?,?,?)",
                    (high_asset, "p8-high-" + _uid(), "server", "critical", "active"))
        con.execute("INSERT INTO assets(id,name,type,criticality,status) VALUES(?,?,?,?,?)",
                    (low_asset, "p8-low-" + _uid(), "server", "low", "active"))
    for cve, asset_id, cvss in ((high_cve, high_asset, 9.0), (low_cve, low_asset, 2.0)):
        response = client.post("/api/vulnerabilities", headers=admin_headers, json={
            "cve": cve, "title": "P8 Sortierung", "cvss": cvss, "asset_id": asset_id,
            "exploitability": "public", "due_date": yesterday})
        assert response.status_code == 201, response.text
    items = client.get("/api/vulnerabilities", headers=admin_headers).json()["items"]
    high = _item(items, high_cve)
    assert high["overdue"] is True
    updated = client.put(f"/api/vulnerabilities/{high['id']}", headers=admin_headers,
                         json={"patch_status": "closed"})
    assert updated.status_code == 200, updated.text
    items = client.get("/api/vulnerabilities", headers=admin_headers).json()["items"]
    high = _item(items, high_cve)
    low = _item(items, low_cve)
    assert high["overdue"] is False and low["overdue"] is True
    assert high["closed_at"] is not None and low["closed_at"] is None
    assert items.index(high) < items.index(low)


@pytest.mark.phase8
def test_invalid_cvss_and_patch_status_are_rejected_without_rows(client, admin_headers):
    bad_values = []
    for cvss in (-1.0, 11.0):
        cve = _cve()
        response = client.post("/api/vulnerabilities", headers=admin_headers, json={
            "cve": cve, "title": "P8 ungültig", "cvss": cvss})
        assert response.status_code == 400, response.text
        bad_values.append(cve)
    bad_status_cve = _cve()
    response = client.post("/api/vulnerabilities", headers=admin_headers, json={
        "cve": bad_status_cve, "title": "P8 ungültiger Status", "cvss": 5.0,
        "patch_status": "unknown"})
    assert response.status_code == 400, response.text
    with db.session() as con:
        for cve in bad_values + [bad_status_cve]:
            assert db.one(con, "SELECT COUNT(*) AS n FROM vulnerabilities WHERE cve=?", (cve,))["n"] == 0


@pytest.mark.phase8
def test_upsert_same_cve_asset_updates_and_new_asset_inserts(client, admin_headers):
    cve = _cve()
    asset_a = "P8-UPSERT-A-" + _uid()
    asset_b = "P8-UPSERT-B-" + _uid()
    for title, cvss, asset_id in (("erste Fassung", 3.0, asset_a),
                                  ("zweite Fassung", 7.0, asset_a),
                                  ("anderes Asset", 4.0, asset_b)):
        response = client.post("/api/vulnerabilities", headers=admin_headers, json={
            "cve": cve, "title": title, "cvss": cvss, "asset_id": asset_id})
        assert response.status_code == 201, response.text
    with db.session() as con:
        rows = db.rows(con, "SELECT * FROM vulnerabilities WHERE cve=? ORDER BY asset_id", (cve,))
    assert len(rows) == 2
    first = next(row for row in rows if row["asset_id"] == asset_a)
    assert first["title"] == "zweite Fassung" and first["cvss"] == 7.0


@pytest.mark.phase8
def test_closed_at_lifecycle_and_invalid_updates(client, admin_headers):
    cve = _cve()
    assert client.post("/api/vulnerabilities", headers=admin_headers, json={
        "cve": cve, "title": "P8 Lifecycle", "cvss": 6.0}).status_code == 201
    with db.session() as con:
        vuln_id = db.one(con, "SELECT id FROM vulnerabilities WHERE cve=?", (cve,))["id"]
    closed = client.put(f"/api/vulnerabilities/{vuln_id}", headers=admin_headers,
                        json={"patch_status": "closed"})
    assert closed.status_code == 200, closed.text
    with db.session() as con:
        assert db.one(con, "SELECT closed_at FROM vulnerabilities WHERE id=?", (vuln_id,))["closed_at"]
    reopened = client.put(f"/api/vulnerabilities/{vuln_id}", headers=admin_headers,
                          json={"patch_status": "open"})
    assert reopened.status_code == 200, reopened.text
    with db.session() as con:
        assert db.one(con, "SELECT closed_at FROM vulnerabilities WHERE id=?", (vuln_id,))["closed_at"] is None
    assert client.put(f"/api/vulnerabilities/{vuln_id}", headers=admin_headers, json={}).status_code == 400
    assert client.put(f"/api/vulnerabilities/{vuln_id}", headers=admin_headers,
                      json={"patch_status": "nonsense"}).status_code == 400
    with db.session() as con:
        row = db.one(con, "SELECT patch_status FROM vulnerabilities WHERE id=?", (vuln_id,))
    assert row["patch_status"] == "open"


@pytest.mark.phase8
def test_stats_against_real_rows(client, admin_headers):
    marker = "p8stats-" + _uid()
    specs = [
        (marker + "a", "open", None),
        (marker + "b", "in_progress", None),
        (marker + "c", "patched", None),
        (marker + "d", "critical", None),
        (marker + "e", "open", "2020-01-01"),
    ]
    for number, (suffix, status, due) in enumerate(specs):
        payload = {"cve": "CVE-2099-" + suffix.upper(), "title": "P8 Stats", "cvss": 5.0,
                   "patch_status": "open" if status == "critical" else status}
        if status == "critical":
            payload["severity"] = "critical"
        if due:
            payload["due_date"] = due
        response = client.post("/api/vulnerabilities", headers=admin_headers, json=payload)
        assert response.status_code == 201, response.text
    stats = client.get("/api/vulnerabilities/stats", headers=admin_headers).json()
    with db.session() as con:
        expected = {
            "open": db.one(con, "SELECT COUNT(*) AS n FROM vulnerabilities WHERE closed_at IS NULL")["n"],
            "critical": db.one(con, "SELECT COUNT(*) AS n FROM vulnerabilities WHERE severity='critical' "
                                    "AND closed_at IS NULL")["n"],
            "overdue": db.one(con, "SELECT COUNT(*) AS n FROM vulnerabilities WHERE due_date<? "
                                   "AND closed_at IS NULL", (date.today().isoformat(),))["n"],
            "by_status": {row["patch_status"]: row["n"] for row in db.rows(con,
                "SELECT patch_status, COUNT(*) AS n FROM vulnerabilities WHERE closed_at IS NULL "
                "GROUP BY patch_status")},
        }
    assert stats["open"] == expected["open"]
    assert stats["critical"] == expected["critical"]
    assert stats["overdue"] == expected["overdue"]
    assert {row["patch_status"]: row["n"] for row in stats["by_status"]} == expected["by_status"]


@pytest.mark.phase8
def test_rbac_separates_view_manage_and_soar_execute(client, admin_headers):
    readonly, _, readonly_id = _user_headers(client, admin_headers, "read_only")
    auditor, _, _ = _user_headers(client, admin_headers, "auditor")
    analyst, _, analyst_id = _user_headers(client, admin_headers, "analyst_l2")
    responder, _, _ = _user_headers(client, admin_headers, "analyst_l3")
    manager, _, _ = _user_headers(client, admin_headers, "soc_manager")
    # Die Rollenkataloge von Phase 8 sehen view/manage nicht für jede Leserolle vor.
    # Die Tests vergeben die benötigten Rechte gezielt über user_permissions und prüfen
    # damit die echte Endpunkt- und Alias-Durchsetzung ohne globale RBAC-Änderung.
    _grant(readonly_id, "vulnerability.view")
    _grant(analyst_id, "vulnerability.manage")
    assert security.canonical_permission("vulns.write") == "vulnerability.manage"
    assert security.has_permission({"permissions": ["vulns.write"]}, "vulnerability.manage")

    cve = _cve()
    assert client.post("/api/vulnerabilities", headers=admin_headers, json={
        "cve": cve, "title": "P8 RBAC", "cvss": 5.0}).status_code == 201
    with db.session() as con:
        vuln_id = db.one(con, "SELECT id FROM vulnerabilities WHERE cve=?", (cve,))["id"]

    for headers in (readonly, auditor, analyst, responder, manager):
        assert client.get("/api/vulnerabilities", headers=headers).status_code == 200
    for headers in (readonly, auditor, responder, manager):
        assert client.post("/api/vulnerabilities", headers=headers, json={
            "cve": _cve(), "title": "P8 RBAC", "cvss": 5.0}).status_code == 403, headers
        assert client.put(f"/api/vulnerabilities/{vuln_id}", headers=headers,
                          json={"owner": "nicht erlaubt"}).status_code == 403

    assert client.post("/api/vulnerabilities", headers=analyst, json={
        "cve": _cve(), "title": "P8 RBAC erlaubt", "cvss": 5.0}).status_code == 201
    assert client.put(f"/api/vulnerabilities/{vuln_id}", headers=analyst,
                      json={"owner": "p8-analyst"}).status_code == 200

    # SOAR execute/approve und Vulnerability-Manage sind getrennte Rechte.
    assert client.post("/api/soar/rules", headers=responder, json={
        "id": "p8-soar-" + _uid(), "name": "P8 SOAR", "trigger": {"event_type": ["p8-rbac-unused"]},
        "actions": [{"type": "notify", "target": "all"}]}).status_code == 201
    assert client.post("/api/soar/rules", headers=manager, json={
        "id": "p8-soar-denied-" + _uid(), "name": "P8 SOAR verweigert",
        "trigger": {"event_type": ["p8-rbac-unused"]},
        "actions": [{"type": "notify", "target": "all"}]}).status_code == 403


@pytest.mark.phase8
def test_asset_criticality_change_raises_risk_without_changing_cvss(client, admin_headers):
    asset_id = "P8-CRIT-" + _uid()
    cve = _cve()
    with db.session(write=True) as con:
        con.execute("INSERT INTO assets(id,name,type,criticality,status) VALUES(?,?,?,?,?)",
                    (asset_id, "p8-crit-" + _uid(), "server", "low", "active"))
    assert client.post("/api/vulnerabilities", headers=admin_headers, json={
        "cve": cve, "title": "P8 Criticality", "cvss": 8.0, "asset_id": asset_id,
        "exploitability": "public"}).status_code == 201
    before = _item(client.get("/api/vulnerabilities", headers=admin_headers).json()["items"], cve)
    assert before["criticality"] == "low" and before["risk"] == 128.0
    with db.session(write=True) as con:
        con.execute("UPDATE assets SET criticality='critical' WHERE id=?", (asset_id,))
    after = _item(client.get("/api/vulnerabilities", headers=admin_headers).json()["items"], cve)
    assert after["criticality"] == "critical" and after["risk"] == 240.0
    assert after["cvss"] == before["cvss"]


@pytest.mark.phase8
def test_post_and_put_write_vulnerability_audit_with_actor_and_ip(client, admin_headers):
    cve = _cve()
    created = client.post("/api/vulnerabilities", headers=admin_headers, json={
        "cve": cve, "title": "P8 Audit", "cvss": 5.0})
    assert created.status_code == 201, created.text
    with db.session() as con:
        vuln_id = db.one(con, "SELECT id FROM vulnerabilities WHERE cve=?", (cve,))["id"]
    updated = client.put(f"/api/vulnerabilities/{vuln_id}", headers=admin_headers,
                         json={"owner": "p8-owner-" + _uid()})
    assert updated.status_code == 200, updated.text
    added = _audit("vulnerability_added", cve)
    changed = _audit("vulnerability_updated", str(vuln_id))
    assert added and changed
    assert all(row["actor"] == "admin" and row["actor_id"] is not None
               and row["ip"] == "testclient" and row["entity"] == "vulnerabilities"
               for row in added + changed)
