"""Phase 7 – Threat Intelligence mit echten Zustands- und Verhaltensprüfungen.

Alle Indikatoren, Feeds und Akteure tragen zufällige Marker. Externe
Reputations- und Feed-Anfragen werden ausschließlich gemockt ausgeführt.
"""
from __future__ import annotations

import json
import sqlite3
import uuid

import pytest

from soc import db, detection, integrations, security

pytestmark = pytest.mark.phase7


def _uid() -> str:
    return uuid.uuid4().hex[:12]


def _user_headers(client, admin_headers, role: str):
    username = "p7-" + role + "-" + _uid()
    password = "Phase7Passw0rd!"
    created = client.post("/api/admin/users", headers=admin_headers, json={
        "username": username, "password": password, "role": role,
        "full_name": "P7 " + role})
    assert created.status_code == 201, created.text
    login = client.post("/api/auth/login", json={"username": username, "password": password})
    assert login.status_code == 200, login.text
    return {"Authorization": "Bearer " + login.json()["token"]}, username, created.json()["id"]


def _audit(action: str, entity_id: str) -> list[dict]:
    with db.session() as con:
        return db.rows(con, "SELECT * FROM audit_log WHERE action=? AND entity_id=? ORDER BY id DESC",
                       (action, entity_id))


class _FakeResponse:
    def __init__(self, payload, ok: bool = True, status_code: int = 200):
        self._payload = payload
        self.ok = ok
        self.status_code = status_code
        self.text = json.dumps(payload)

    def raise_for_status(self):
        if not self.ok:
            raise RuntimeError("HTTP-Fehler")

    def json(self):
        return self._payload


@pytest.mark.phase7
def test_ioc_schema_unique_and_delete_deactivates(client, admin_headers):
    with db.session() as con:
        unique_indexes = []
        for index in db.rows(con, "PRAGMA index_list(iocs)"):
            if not index["unique"]:
                continue
            columns = [row["name"] for row in
                       db.rows(con, f"PRAGMA index_info({index['name']})")]
            unique_indexes.append(columns)
        assert ["type", "value"] in unique_indexes, unique_indexes

    value = "p7-schema-" + _uid() + ".example"
    created = client.post("/api/intel/iocs", headers=admin_headers,
                          json={"type": "domain", "value": value})
    assert created.status_code == 201, created.text
    with db.session() as con:
        row = db.one(con, "SELECT * FROM iocs WHERE type='domain' AND value=?", (value,))
    assert row and row["active"] == 1
    with pytest.raises(sqlite3.IntegrityError):
        with db.session(write=True) as con:
            con.execute("INSERT INTO iocs(type,value,first_seen,last_seen) VALUES('domain',?,?,?)",
                        (value, db.now(), db.now()))

    deleted = client.delete(f"/api/intel/iocs/{row['id']}", headers=admin_headers)
    assert deleted.status_code == 200, deleted.text
    with db.session() as con:
        still = db.one(con, "SELECT * FROM iocs WHERE id=?", (row["id"],))
    assert still is not None and still["active"] == 0


@pytest.mark.phase7
def test_ioc_validation_confidence_clamp_and_audit(client, admin_headers):
    marker = _uid()
    bad = client.post("/api/intel/iocs", headers=admin_headers,
                      json={"type": "unknown", "value": "p7-bad-" + marker})
    assert bad.status_code == 400
    empty = client.post("/api/intel/iocs", headers=admin_headers,
                        json={"type": "ip", "value": "   "})
    assert empty.status_code == 400

    high = "p7-high-" + marker + ".example"
    low = "p7-low-" + marker + ".example"
    assert client.post("/api/intel/iocs", headers=admin_headers, json={
        "type": "domain", "value": high, "confidence": 500}).status_code == 201
    assert client.post("/api/intel/iocs", headers=admin_headers, json={
        "type": "domain", "value": low, "confidence": -20}).status_code == 201
    with db.session() as con:
        assert db.one(con, "SELECT confidence FROM iocs WHERE value=?", (high,))["confidence"] == 100
        assert db.one(con, "SELECT confidence FROM iocs WHERE value=?", (low,))["confidence"] == 0
    for value in (high, low):
        rows = _audit("ioc_added", value)
        assert rows and all(r["actor"] == "admin" and r["ip"] == "testclient"
                            and r["entity"] == "iocs" and r["actor_id"] is not None for r in rows)


@pytest.mark.phase7
def test_ioc_filters_and_stats_only_count_active(client, admin_headers):
    marker = "p7-filter-" + _uid()
    values = [f"{marker}-{i}.example" for i in range(3)]
    for value in values:
        response = client.post("/api/intel/iocs", headers=admin_headers,
                               json={"type": "domain", "value": value, "tags": marker})
        assert response.status_code == 201, response.text
    first = client.get("/api/intel/iocs", headers=admin_headers,
                       params={"q": marker, "type": "domain"}).json()
    assert first["total"] == 3 and {i["value"] for i in first["items"]} == set(values)
    limited = client.get("/api/intel/iocs", headers=admin_headers,
                         params={"q": marker, "type": "domain", "limit": 2, "offset": 0}).json()
    second = client.get("/api/intel/iocs", headers=admin_headers,
                        params={"q": marker, "type": "domain", "limit": 2, "offset": 2}).json()
    assert limited["total"] == second["total"] == 3
    assert len(limited["items"]) == 2 and len(second["items"]) == 1
    assert not {i["value"] for i in limited["items"]} & {i["value"] for i in second["items"]}

    ioc_id = next(i["id"] for i in first["items"] if i["value"] == values[0])
    assert client.delete(f"/api/intel/iocs/{ioc_id}", headers=admin_headers).status_code == 200
    filtered = client.get("/api/intel/iocs", headers=admin_headers,
                          params={"q": marker, "type": "domain"}).json()
    # Die Liste zeigt den deaktivierten Datensatz weiterhin, markiert ihn aber als inaktiv.
    assert {i["value"] for i in filtered["items"]} == set(values)
    assert next(i["active"] for i in filtered["items"] if i["value"] == values[0]) == 0
    stats = client.get("/api/intel/stats", headers=admin_headers).json()
    with db.session() as con:
        active_total = db.one(con, "SELECT COUNT(*) AS n FROM iocs WHERE active=1")["n"]
        active_domains = db.one(con, "SELECT COUNT(*) AS n FROM iocs WHERE active=1 AND type='domain'")["n"]
    assert stats["iocs"] == active_total
    assert next(r["n"] for r in stats["by_type"] if r["type"] == "domain") == active_domains


@pytest.mark.phase7
def test_feed_creation_is_not_configured_and_audited(client, admin_headers):
    feed_id = "p7-feed-" + _uid()
    response = client.post("/api/intel/feeds", headers=admin_headers,
                           json={"id": feed_id, "name": "P7 Feed", "url": "", "type": "json"})
    assert response.status_code == 201, response.text
    with db.session() as con:
        row = db.one(con, "SELECT * FROM threat_feeds WHERE id=?", (feed_id,))
    assert row and row["status"] == "not_configured" and row["count"] == 0 and row["last_sync"] is None
    feed_rows = _audit("feed_added", feed_id)
    assert feed_rows and all(r["actor"] == "admin" and r["ip"] == "testclient"
                             and r["entity"] == "threat_feeds" for r in feed_rows)


@pytest.mark.phase7
def test_feed_sync_without_url_or_integration_makes_no_request(client, admin_headers, monkeypatch):
    calls = []

    def forbidden(*args, **kwargs):
        calls.append((args, kwargs))
        raise AssertionError("Es darf keine externe Anfrage geben")

    monkeypatch.setattr(integrations.requests, "get", forbidden)
    monkeypatch.setattr(integrations, "connected_types", lambda: set())
    feed_ids = ["p7-no-url-" + _uid(), "p7-no-int-" + _uid()]
    assert client.post("/api/intel/feeds", headers=admin_headers,
                       json={"id": feed_ids[0], "name": "P7 leer", "url": "", "type": "json"}).status_code == 201
    assert client.post("/api/intel/feeds", headers=admin_headers,
                       json={"id": feed_ids[1], "name": "P7 ohne Integration",
                             "url": "https://feeds.invalid.example/list.json", "type": "otx"}).status_code == 201
    for feed_id in feed_ids:
        result = client.post(f"/api/intel/feeds/{feed_id}/sync", headers=admin_headers)
        assert result.status_code == 200, result.text
        assert result.json()["ok"] is False
    assert calls == []
    with db.session() as con:
        for feed_id in feed_ids:
            row = db.one(con, "SELECT status,count,last_sync FROM threat_feeds WHERE id=?", (feed_id,))
            assert row["count"] == 0 and row["last_sync"] is None and row["status"] == "not_configured"


@pytest.mark.phase7
def test_feed_sync_imports_mock_data_and_audits(client, admin_headers, monkeypatch):
    feed_id = "p7-sync-" + _uid()
    feed_name = "P7 Sync " + _uid()
    url = "https://feeds.invalid.example/p7.json"
    assert client.post("/api/intel/feeds", headers=admin_headers,
                       json={"id": feed_id, "name": feed_name, "url": url, "type": "json"}).status_code == 201
    monkeypatch.setattr(integrations.socket, "gethostbyname_ex",
                        lambda host: (host, [], ["93.184.216.34"]))
    calls = []

    def fake_get(requested_url, **kwargs):
        calls.append(requested_url)
        return _FakeResponse([
            {"indicator": "p7-import-a-" + _uid() + ".example", "type": "domain"},
            {"value": "p7-import-b-" + _uid() + ".example", "type": "hash"},
        ])

    monkeypatch.setattr(integrations.requests, "get", fake_get)
    result = client.post(f"/api/intel/feeds/{feed_id}/sync", headers=admin_headers)
    assert result.status_code == 200, result.text
    assert result.json() == {"ok": True, "message": "2 Indikatoren importiert"}
    assert calls == [url]
    with db.session() as con:
        feed = db.one(con, "SELECT * FROM threat_feeds WHERE id=?", (feed_id,))
        assert feed["status"] == "connected" and feed["count"] == 2 and feed["last_sync"]
        imported = db.rows(con, "SELECT * FROM iocs WHERE source=? AND tags='feed'", (feed_name[:100],))
        assert len(imported) == 2
        assert {row["type"] for row in imported} == {"domain", "hash"}
        assert all(row["confidence"] == 60 and row["active"] == 1 for row in imported)
    audit = _audit("feed_synced", feed_id)
    assert audit and all(r["actor"] == "admin" and r["ip"] == "testclient"
                         and r["entity"] == "threat_feeds" and "2" in r["detail"] for r in audit)


@pytest.mark.phase7
def test_reputation_requires_ip_and_real_provider(client, admin_headers, monkeypatch):
    empty = client.post("/api/intel/reputation", headers=admin_headers, json={"ip": "   "})
    assert empty.status_code == 400

    with db.session(write=True) as con:
        previous = db.rows(con, "SELECT id,status FROM integrations WHERE type IN ('abuseipdb','virustotal')")
        con.execute("UPDATE integrations SET status='error' WHERE type IN ('abuseipdb','virustotal')")
    try:
        unconnected = client.post("/api/intel/reputation", headers=admin_headers,
                                  json={"ip": "198.51.100.17"})
        assert unconnected.status_code == 200, unconnected.text
        assert unconnected.json()["connected"] is False
    finally:
        with db.session(write=True) as con:
            for row in previous:
                con.execute("UPDATE integrations SET status=? WHERE id=?", (row["status"], row["id"]))

    integration_id = "p7-abuse-" + _uid()
    token = "p7-token-" + _uid()
    with db.session(write=True) as con:
        con.execute("INSERT INTO integrations(id,name,type,status,config,error,description) "
                    "VALUES(?,?,?,?,?,?,?)",
                    (integration_id, "P7 AbuseIPDB", "abuseipdb", "connected",
                     json.dumps({"api_key": security.encrypt(token)}), "", "Testanbieter"))
    monkeypatch.setattr(integrations.socket, "gethostbyname_ex",
                        lambda host: (host, [], ["93.184.216.34"]))
    seen = []

    def fake_get(url, **kwargs):
        seen.append((url, kwargs.get("params")))
        assert kwargs["headers"]["Key"] == token
        return _FakeResponse({"data": {"abuseConfidenceScore": 87, "totalReports": 4,
                                       "countryCode": "DE"}})

    monkeypatch.setattr(integrations.requests, "get", fake_get)
    try:
        result = client.post("/api/intel/reputation", headers=admin_headers,
                             json={"ip": "198.51.100.17"})
        assert result.status_code == 200, result.text
        payload = result.json()
        assert payload["connected"] is True and payload["provider"] == "AbuseIPDB"
        assert payload["score"] == 87 and payload["reports"] == 4
        assert seen and seen[0][1]["ipAddress"] == "198.51.100.17"
    finally:
        with db.session(write=True) as con:
            con.execute("DELETE FROM integrations WHERE id=?", (integration_id,))


@pytest.mark.phase7
def test_actors_and_mitre_are_idempotent_sorted_and_seeded(client, admin_headers):
    uid = _uid()
    actor_a = "p7-actor-a-" + uid
    actor_z = "p7-actor-z-" + uid
    first = client.post("/api/intel/actors", headers=admin_headers,
                        json={"name": actor_a, "aliases": "first", "description": "P7"})
    assert first.status_code == 201, first.text
    again = client.post("/api/intel/actors", headers=admin_headers,
                        json={"name": actor_a, "aliases": "second", "description": "P7"})
    assert again.status_code == 201, again.text
    assert client.post("/api/intel/actors", headers=admin_headers,
                       json={"name": actor_z}).status_code == 201
    with db.session() as con:
        row = db.one(con, "SELECT * FROM threat_actors WHERE name=?", (actor_a,))
        assert row["aliases"] == "first"
        assert db.one(con, "SELECT COUNT(*) AS n FROM threat_actors WHERE name=?", (actor_a,))["n"] == 1
    names = [item["name"] for item in client.get("/api/intel/actors", headers=admin_headers).json()["items"]]
    assert names == sorted(names)
    assert actor_a in names and actor_z in names
    techniques = {item["code"]: item for item in
                  client.get("/api/intel/mitre", headers=admin_headers).json()["items"]}
    for code in ("T1110", "T1046", "T1204"):
        assert code in techniques and techniques[code]["name"] and techniques[code]["tactic"]


@pytest.mark.phase7
def test_domain_url_hash_iocs_match_case_insensitively_once(client, admin_headers):
    marker = _uid()
    values = {
        "domain": "p7-domain-" + marker + ".example",
        "url": "https://p7-url-" + marker + ".example/path",
        "hash": "a" * 32 + marker[:4],
    }
    for kind, value in values.items():
        assert client.post("/api/intel/iocs", headers=admin_headers,
                           json={"type": kind, "value": value}).status_code == 201
    event = {
        "src_ip": "198.18.0.44", "dst_ip": "198.18.0.45",
        "title": values["domain"].upper() + " gesichtet",
        "description": values["url"].upper() + " geöffnet",
        "raw": json.dumps({"payload": values["hash"].upper()}),
    }
    with db.session() as con:
        hits = detection.ioc_matches(con, event)
    for kind, value in values.items():
        own = [hit for hit in hits if hit["value"] == value]
        assert len(own) == 1, (kind, own)
        assert own[0]["type"] == kind
    assert len(hits) == len(values), hits


@pytest.mark.phase7
def test_deactivated_ioc_no_longer_matches(client, admin_headers):
    ip = "198.18.1." + str(uuid.uuid4().int % 200 + 20)
    created = client.post("/api/intel/iocs", headers=admin_headers,
                          json={"type": "ip", "value": ip, "severity": "high"})
    assert created.status_code == 201, created.text
    with db.session() as con:
        row = db.one(con, "SELECT id FROM iocs WHERE type='ip' AND value=?", (ip,))
        event = {"src_ip": ip, "dst_ip": "", "title": "", "description": "", "raw": ""}
        assert any(hit["value"] == ip for hit in detection.ioc_matches(con, event))
    assert client.delete(f"/api/intel/iocs/{row['id']}", headers=admin_headers).status_code == 200
    with db.session() as con:
        assert not any(hit["value"] == ip for hit in detection.ioc_matches(con, event))


@pytest.mark.phase7
def test_intel_rbac_and_alias_normalization(client, admin_headers):
    readonly, _, _ = _user_headers(client, admin_headers, "read_only")
    analyst, _, _ = _user_headers(client, admin_headers, "analyst_l2")
    auditor, _, _ = _user_headers(client, admin_headers, "auditor")
    value = "p7-rbac-" + _uid() + ".example"
    # Die bindende RBAC-Inventur erlaubt read_only keinen Threat-Intel-Zugriff.
    assert client.get("/api/intel/iocs", headers=readonly).status_code == 403
    for headers in (analyst, auditor):
        assert client.get("/api/intel/iocs", headers=headers).status_code == 200
    for headers in (readonly, auditor):
        response = client.post("/api/intel/iocs", headers=headers,
                               json={"type": "domain", "value": value})
        assert response.status_code == 403, response.text
    created = client.post("/api/intel/iocs", headers=analyst,
                          json={"type": "domain", "value": value})
    assert created.status_code == 201, created.text
    with db.session() as con:
        ioc_id = db.one(con, "SELECT id FROM iocs WHERE value=?", (value,))["id"]
    deleted = client.delete(f"/api/intel/iocs/{ioc_id}", headers=analyst)
    assert deleted.status_code == 200, deleted.text
    assert security.canonical_permission("intel.write") == "threat_intelligence.manage"
    assert security.has_permission({"permissions": ["intel.write"]}, "threat_intelligence.manage")
    assert security.has_permission({"role": "analyst_l2"}, "intel.write")
    assert not security.has_permission({"role": "auditor"}, "intel.write")


@pytest.mark.phase7
def test_all_mutating_intel_actions_audit_actor_ip_and_entity(client, admin_headers, monkeypatch):
    headers, username, user_id = _user_headers(client, admin_headers, "analyst_l2")
    uid = _uid()
    ioc_value = "p7-audit-" + uid + ".example"
    feed_id = "p7-audit-feed-" + uid
    actor_name = "p7-audit-actor-" + uid

    assert client.post("/api/intel/iocs", headers=headers,
                       json={"type": "domain", "value": ioc_value}).status_code == 201
    with db.session() as con:
        ioc_id = db.one(con, "SELECT id FROM iocs WHERE value=?", (ioc_value,))["id"]
    assert client.delete(f"/api/intel/iocs/{ioc_id}", headers=headers).status_code == 200
    assert client.post("/api/intel/feeds", headers=headers,
                       json={"id": feed_id, "name": "P7 Audit Feed",
                             "url": "https://feeds.invalid.example/p7.json", "type": "json"}).status_code == 201
    assert client.post("/api/intel/actors", headers=headers,
                       json={"name": actor_name}).status_code == 201

    monkeypatch.setattr(integrations.socket, "gethostbyname_ex",
                        lambda host: (host, [], ["93.184.216.34"]))
    monkeypatch.setattr(integrations.requests, "get",
                        lambda url, **kwargs: _FakeResponse([{"indicator": "p7-audit-import-" + uid}]))
    synced = client.post(f"/api/intel/feeds/{feed_id}/sync", headers=headers)
    assert synced.status_code == 200 and synced.json()["ok"] is True, synced.text

    expected = [
        ("ioc_added", "iocs", ioc_value),
        ("ioc_deactivated", "iocs", str(ioc_id)),
        ("feed_added", "threat_feeds", feed_id),
        ("feed_synced", "threat_feeds", feed_id),
        ("actor_added", "threat_actors", actor_name),
    ]
    for action, entity, entity_id in expected:
        rows = _audit(action, entity_id)
        assert rows, (action, entity_id)
        assert any(r["actor"] == username and r["actor_id"] == user_id and r["ip"] == "testclient"
                   and r["entity"] == entity for r in rows), (action, rows)
