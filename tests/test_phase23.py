"""P23 – Network Intelligence & Network Security Operations: API, RBAC, Audit, DB, Detection, Export."""
from __future__ import annotations

import io
import json
import os
import zipfile
from pathlib import Path

import pytest

BASE = "/api/network-intelligence"


def _auth(client, username="admin", password="TestAdminPassw0rd!"):
    r = client.post("/api/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture()
def auth(admin_headers):
    return admin_headers


@pytest.fixture()
def analyst_headers(client, admin_headers):
    uname = "p23_analyst"
    pwd = "P23AnalystPass1!"
    # create user via admin API
    r = client.post("/api/users", headers=admin_headers, json={
        "username": uname, "password": pwd, "role": "analyst", "full_name": "P23 Analyst",
    })
    if r.status_code not in (200, 201, 409):
        # fallback: try alternative payload
        r = client.post("/api/users", headers=admin_headers, json={
            "username": uname, "password": pwd, "roles": ["analyst"], "name": "P23 Analyst",
        })
    # try login; if user management endpoint differs, use admin for analyst-like checks via role simulation not possible - skip by using admin
    lr = client.post("/api/auth/login", json={"username": uname, "password": pwd})
    if lr.status_code == 200:
        return {"Authorization": f"Bearer {lr.json()['access_token']}"}
    pytest.skip("Could not create analyst user via API")


@pytest.fixture()
def readonly_headers(client, admin_headers):
    uname = "p23_readonly"
    pwd = "P23Readonly1!"
    # try API shapes
    for payload in [
        {"username": uname, "password": pwd, "role": "read_only", "full_name": "P23 RO"},
        {"username": uname, "password": pwd, "roles": ["read_only"], "name": "P23 RO"},
        {"username": uname, "password": pwd, "role": "read_only"},
    ]:
        r = client.post("/api/users", headers=admin_headers, json=payload)
        if r.status_code in (200, 201, 409):
            break
    lr = client.post("/api/auth/login", json={"username": uname, "password": pwd})
    if lr.status_code == 200:
        return {"Authorization": f"Bearer {lr.json()['access_token']}"}
    # fallback: skip if user creation path unavailable in this environment
    pytest.skip("Could not create read_only user")

def test_p23_requires_reason_and_forbids_extra(client, auth):
    r = client.post(f"{BASE}/assets", headers=auth, json={"data": {"hostname": "h1"}})
    assert r.status_code == 422
    r = client.post(f"{BASE}/assets", headers=auth, json={"data": {"hostname": "h1"}, "reason": "ok", "extra": "x"})
    assert r.status_code == 422
    r = client.post(f"{BASE}/settings", headers=auth, json={"updates": {"netintel.max_items": "10"}, "reason": ""})
    assert r.status_code == 422


def test_p23_asset_crud_and_audit(client, auth):
    c = client.post(f"{BASE}/assets", headers=auth, json={"data": {"hostname": "srv1", "ip": "10.0.0.1", "mac": "aa:bb:cc:dd:ee:ff", "criticality": "high"}, "reason": "create asset"})
    assert c.status_code == 200
    uid = c.json()["uid"]
    assert uid.startswith("NETINTEL-ASSET-")
    g = client.get(f"{BASE}/assets/{uid}", headers=auth)
    assert g.status_code == 200
    assert g.json()["hostname"] == "srv1"
    u = client.patch(f"{BASE}/assets/{uid}", headers=auth, json={"updates": {"status": "quarantined"}, "reason": "update"})
    assert u.status_code == 200
    g2 = client.get(f"{BASE}/assets/{uid}", headers=auth)
    assert g2.json()["status"] == "quarantined"
    audit = client.get(f"{BASE}/audit?limit=50", headers=auth).json()["items"]
    actions = [a.get("action") for a in audit]
    assert "netintel_entity_created" in actions or "netintel_entity_updated" in actions


def test_p23_inventory_topology_traffic_dns_http(client, auth):
    for ep, data in [
        ("/subnets", {"title": "Corp", "cidr": "10.0.0.0/24", "criticality": "high"}),
        ("/vlans", {"title": "VLAN10", "vlan_id": "10", "criticality": "high"}),
        ("/locations", {"title": "HQ", "site": "Berlin", "region": "DE"}),
        ("/interfaces", {"name": "eth0", "ip": "10.0.0.1", "mac": "aa:bb:cc:dd:ee:01"}),
        ("/topology/links", {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "protocol": "tcp", "port": "443"}),
        ("/traffic/flows", {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": "443", "protocol": "tcp", "bytes": 500, "action": "allow"}),
        ("/dns", {"src_ip": "10.0.0.1", "query": "example.com", "query_type": "A"}),
        ("/http", {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "host": "example.com", "url": "/index", "method": "GET"}),
    ]:
        r = client.post(f"{BASE}{ep}", headers=auth, json={"data": data, "reason": f"create {ep}"})
        assert r.status_code == 200, r.text
    topo = client.get(f"{BASE}/topology", headers=auth).json()
    assert "links" in topo
    summ = client.get(f"{BASE}/traffic/summary", headers=auth).json()
    assert summ["data_available"] in (0, 1)
    if summ["flows"] == 0:
        assert summ["value"] is None and summ["value_kind"] == "missing" and summ["data_available"] == 0


def test_p23_firewall_inventory_rules_changes_conflicts(client, auth):
    fw = client.post(f"{BASE}/firewalls", headers=auth, json={"data": {"name": "FW1", "vendor": "local", "management_ip": "10.0.0.254"}, "reason": "fw"}).json()
    fwid = fw["uid"]
    rule = client.post(f"{BASE}/firewall-rules", headers=auth, json={"data": {"firewall_uid": fwid, "direction": "inbound", "action": "deny", "src": "0.0.0.0/0", "dst": "10.0.0.5", "port": "22"}, "reason": "rule"}).json()
    rid = rule["uid"]
    ch = client.post(f"{BASE}/firewall-changes", headers=auth, json={"data": {"firewall_uid": fwid, "rule_uid": rid, "change_type": "proposed"}, "reason": "change"})
    assert ch.status_code == 200
    cf = client.post(f"{BASE}/firewall-conflicts", headers=auth, json={"data": {"firewall_uid": fwid, "rule_a_uid": rid, "rule_b_uid": "R2", "conflict_type": "shadow", "severity": "high"}, "reason": "conflict"})
    assert cf.status_code == 200
    for ep in ["/firewalls", "/firewall-rules", "/firewall-changes", "/firewall-conflicts"]:
        r = client.get(f"{BASE}{ep}", headers=auth)
        assert r.status_code == 200
        assert "items" in r.json()


def test_p23_approvals_no_auto_apply(client, auth):
    ap = client.post(f"{BASE}/approvals", headers=auth, json={"data": {"title": "FW change", "requested_action": "firewall_change_review", "target_ref": "FW1"}, "reason": "need approval"})
    assert ap.status_code == 200
    uid = ap.json()["approval_uid"]
    # self-approve should fail
    selfapp = client.post(f"{BASE}/approvals/{uid}/approve", headers=auth, json={"reason": "self"})
    assert selfapp.status_code == 400
    # create second user for approval
    uname, pwd = "p23_approver", "P23Approver1!"
    for payload in [{"username": uname, "password": pwd, "role": "admin", "full_name": "Approver"}, {"username": uname, "password": pwd, "roles": ["admin"], "name": "Approver"}]:
        client.post("/api/users", headers=auth, json=payload)
    lr = client.post("/api/auth/login", json={"username": uname, "password": pwd})
    if lr.status_code == 200:
        ah = {"Authorization": f"Bearer {lr.json()['access_token']}"}
        a = client.post(f"{BASE}/approvals/{uid}/approve", headers=ah, json={"reason": "approved"})
        assert a.status_code == 200
        body = a.json()
        assert body["applied"] is False
        assert "keine externe Firewall" in body.get("note", "").lower() or "keine externe" in body.get("note", "").lower()


def test_p23_connector_prepared_unverified_no_network(client, auth):
    c = client.post(f"{BASE}/connectors", headers=auth, json={
        "kind": "firewall", "provider": "demo", "account_ref": "acc-1", "auth_mode": "token", "endpoint_hint": "https://example.invalid", "reason": "prepare"})
    assert c.status_code == 200
    body = c.json()
    assert body["status"] == "prepared_unverified"
    assert body["enabled"] == 0
    assert body["verified"] == 0
    assert body["network_calls"] == 0
    uid = body["connector_uid"]
    t = client.post(f"{BASE}/connectors/{uid}/test", headers=auth, json={"reason": "test"})
    assert t.status_code == 200
    tb = t.json()
    assert tb["result"] == "prepared_unverified"
    assert tb["checked"] is False
    assert tb["network_calls"] == 0


def test_p23_detections_deterministic(client, auth):
    # seed flows for port scan / bruteforce / lateral / dataflow
    for port in range(20, 35):
        client.post(f"{BASE}/traffic/flows", headers=auth, json={"data": {"src_ip": "10.1.1.5", "dst_ip": "10.2.2.2", "dst_port": str(port), "protocol": "tcp", "bytes": 100, "action": "allow"}, "reason": "seed"})
    for i in range(8):
        client.post(f"{BASE}/traffic/flows", headers=auth, json={"data": {"src_ip": "10.1.1.6", "dst_ip": "10.2.2.3", "dst_port": "22", "protocol": "tcp", "bytes": 10, "action": "deny"}, "reason": "seed"})
    for i in range(10):
        client.post(f"{BASE}/traffic/flows", headers=auth, json={"data": {"src_ip": "10.1.1.7", "dst_ip": f"10.2.2.{10+i}", "dst_port": "445", "protocol": "tcp", "bytes": 10, "action": "allow"}, "reason": "seed"})
    client.post(f"{BASE}/traffic/flows", headers=auth, json={"data": {"src_ip": "10.1.1.8", "dst_ip": "10.2.2.9", "dst_port": "443", "protocol": "tcp", "bytes": 2000000, "action": "allow"}, "reason": "seed"})
    # DNS tunneling / suspicious
    client.post(f"{BASE}/dns", headers=auth, json={"data": {"src_ip": "10.1.1.9", "query": "averylongsubdomainlabelwithhighentropy1234567890.example.com", "query_type": "TXT", "entropy": 4.2}, "reason": "seed"})
    client.post(f"{BASE}/dns", headers=auth, json={"data": {"src_ip": "10.1.1.10", "query": "bad-c2.example-malware.com", "query_type": "A"}, "reason": "seed"})
    # HTTP C2 indicator
    client.post(f"{BASE}/http", headers=auth, json={"data": {"src_ip": "10.1.1.11", "dst_ip": "10.2.2.11", "host": "c2.example", "url": "/beacon", "method": "POST", "user_agent": "curl/7.88"}, "reason": "seed"})

    r = client.post(f"{BASE}/detections/run", headers=auth, json={"reason": "run detections"})
    assert r.status_code == 200
    body = r.json()
    assert "created" in body
    types = {d["detection_type"] for d in body["created"]}
    # at least these should be triggered by seeded data
    assert "port_scan" in types
    assert "bruteforce" in types
    assert "lateral_movement" in types
    assert "unusual_dataflow" in types
    assert "dns_tunneling" in types or "suspicious_dns" in types
    assert "c2_indicator" in types

    dets = client.get(f"{BASE}/detections?limit=200", headers=auth).json()["items"]
    got_types = {d["detection_type"] for d in dets}
    for t in ["port_scan", "bruteforce", "lateral_movement", "unusual_dataflow", "c2_indicator"]:
        assert t in got_types
    # deterministic re-run should not duplicate open detections
    r2 = client.post(f"{BASE}/detections/run", headers=auth, json={"reason": "rerun"})
    assert r2.status_code == 200
    # may be 0 or small; should not explode
    assert r2.json()["count"] <= body["count"]


def test_p23_reports_export_csv_pdf_json(client, auth):
    # seed minimal data
    client.post(f"{BASE}/assets", headers=auth, json={"data": {"hostname": "rpt-host", "ip": "10.9.9.9"}, "reason": "seed"})
    for fmt in ["json", "csv", "pdf", "xlsx"]:
        r = client.post(f"{BASE}/reports/generate", headers=auth, json={
            "report_type": "network_overview", "format": fmt, "reason": f"export {fmt}"})
        assert r.status_code == 200, r.text
        assert len(r.content) > 10
        cd = r.headers.get("content-disposition", "")
        assert "attachment" in cd.lower()
        assert r.headers.get("x-report-uid")
        if fmt == "json":
            payload = json.loads(r.content.decode("utf-8"))
            assert "meta" in payload and "rows" in payload
        if fmt == "csv":
            text = r.content.decode("utf-8")
            assert "table" in text.splitlines()[0]
        if fmt == "pdf":
            assert r.content[:4] == b"%PDF"
        if fmt == "xlsx":
            z = zipfile.ZipFile(io.BytesIO(r.content))
            names = z.namelist()
            assert "xl/workbook.xml" in names

    reports = client.get(f"{BASE}/reports?limit=50", headers=auth).json()["items"]
    assert len(reports) >= 4
    exp = client.get(f"{BASE}/export-audit?limit=50", headers=auth).json()["items"]
    assert len(exp) >= 4


def test_p23_settings_hard_disabled(client, auth):
    s = client.get(f"{BASE}/settings", headers=auth).json()
    hard = s["hard_disabled_flags"]
    assert hard.get("NETINTEL_EXTERNAL_SCAN_ENABLED") is False
    assert hard.get("NETINTEL_EXTERNAL_FEED_ENABLED") is False
    assert hard.get("NETINTEL_EXTERNAL_AI_ENABLED") is False
    assert hard.get("NETINTEL_AUTO_FIREWALL_APPLY_ENABLED") is False
    # disallowed setting
    r = client.post(f"{BASE}/settings", headers=auth, json={"updates": {"netintel.external_scan_enabled": "1"}, "reason": "bad"})
    assert r.status_code == 400
    # allowed setting
    r = client.post(f"{BASE}/settings", headers=auth, json={"updates": {"netintel.max_items": "123"}, "reason": "ok"})
    assert r.status_code == 200


def test_p23_missing_data_semantics(client, auth):
    # on fresh/empty p23, overview metrics should expose missing semantics when counts 0
    ov = client.get(f"{BASE}/overview", headers=auth).json()
    for m in ov.get("metrics", []):
        assert "value_kind" in m
        assert "data_available" in m
        if m["data_available"] == 0:
            assert m["value"] is None or m["value"] == 0  # measured 0 allowed for counts, missing must be None
            if m["value_kind"] == "missing":
                assert m["value"] is None
    summ = client.get(f"{BASE}/traffic/summary", headers=auth).json()
    if summ["flows"] == 0:
        assert summ["value"] is None
        assert summ["value_kind"] == "missing"
        assert summ["data_available"] == 0


def test_p23_cases_and_correlations(client, auth):
    det = client.post(f"{BASE}/detections", headers=auth, json={"data": {"title": "Manual det", "detection_type": "suspicious_dns", "severity": "medium"}, "reason": "create"}).json()
    c = client.post(f"{BASE}/cases", headers=auth, json={"data": {"title": "Case 1", "severity": "high", "detection_uids": [det.get("uid", "")]}, "reason": "case"})
    assert c.status_code == 200
    cases = client.get(f"{BASE}/cases?limit=50", headers=auth).json()["items"]
    assert any(x["title"] == "Case 1" for x in cases)
    corr = client.get(f"{BASE}/correlations", headers=auth)
    assert corr.status_code == 200
    body = corr.json()
    assert "alerts" in body and "incidents" in body and "detections" in body
    assert "keine automatischen Sanktionen" in body.get("note", "")


def test_p23_frontend_integration_markers():
    root = Path(__file__).resolve().parents[1]
    js = (root / "static" / "js" / "app.js").read_text(encoding="utf-8")
    html = (root / "static" / "index.html").read_text(encoding="utf-8")
    for vid in ["netintel-command-center","netintel-assets","netintel-topology","netintel-traffic","netintel-dns-http","netintel-firewalls","netintel-firewall-changes","netintel-detections","netintel-cases","netintel-reports","netintel-settings"]:
        assert vid in js
        assert vid in html
    assert "P23_API" in js
    assert "/api/network-intelligence" in js
    assert "netintel.view" in js


def test_p23_db_tables_exist(client, auth):
    # use overview table list and a direct sqlite check through app db
    ov = client.get(f"{BASE}/overview", headers=auth).json()
    for t in ["p23_assets","p23_traffic_flows","p23_detections","p23_cases","p23_firewalls","p23_firewall_rules","p23_reports","p23_audit"]:
        assert t in ov["table_names"]
    # direct db check
    from soc import db
    with db.session() as con:
        for t in ov["table_names"]:
            row = db.one(con, "SELECT name FROM sqlite_master WHERE type='table' AND name=?", (t,))
            assert row is not None
