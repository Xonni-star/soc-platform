"""Tests für Korrelation, Incidents, SOAR-Freigaben und Datenbankpipeline."""
from __future__ import annotations

import uuid

from soc import db, detection, soar, worker


def _event(ip: str, etype: str = "auth_failed", severity: str = "high") -> dict:
    uid = uuid.uuid4().hex[:12]
    return {
        "event_uid": "TEST-" + uid,
        "ts": db.now(), "source": "pytest", "source_type": "test", "target": "testhost",
        "src_ip": ip, "dst_ip": "192.0.2.10", "dst_port": "22",
        "event_type": etype, "severity": severity,
        "title": f"{etype} from {ip}", "description": "TEST-Ereignis",
        "raw": "{}", "mitre": "", "is_demo": 0,
    }


def _insert(con, event: dict) -> dict:
    cur = con.execute(
        "INSERT INTO events(event_uid,ts,received_at,source,source_type,target,src_ip,dst_ip,dst_port,"
        "event_type,severity,title,description,raw,status,mitre,is_demo) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (event["event_uid"], event["ts"], db.now(), event["source"], event["source_type"],
         event["target"], event["src_ip"], event["dst_ip"], event["dst_port"], event["event_type"],
         event["severity"], event["title"], event["description"], event["raw"], "new",
         event["mitre"], event["is_demo"]))
    event["id"] = cur.lastrowid
    return event


def test_bruteforce_rule_creates_alert_and_incident():
    ip = "198.51.100." + str(uuid.uuid4().int % 200 + 20)
    with db.session(write=True) as con:
        for _ in range(6):
            event = _insert(con, _event(ip))
        alerts, incident_id = detection.evaluate_event(con, event)
        assert alerts, "Es sollte mindestens ein Alarm erzeugt werden"
        assert incident_id, "Brute Force sollte einen Incident eröffnen"
        incident = db.one(con, "SELECT * FROM incidents WHERE id=?", (incident_id,))
        assert incident["status"] == "Neu"
        assert incident["is_demo"] == 0
        assert db.one(con, "SELECT COUNT(*) AS n FROM incident_events WHERE incident_id=?",
                      (incident_id,))["n"] >= 1


def test_cidr_ioc_is_matched():
    ip = "203.0.113." + str(uuid.uuid4().int % 200 + 20)
    with db.session(write=True) as con:
        con.execute("INSERT OR IGNORE INTO iocs(type,value,severity,source,confidence,first_seen,last_seen,tags) "
                    "VALUES('cidr','203.0.113.0/24','high','pytest',90,?,?,'test')", (db.now(), db.now()))
        hits = detection.ioc_matches(con, {"src_ip": ip, "dst_ip": "", "title": "", "description": "", "raw": ""})
        assert any(h["type"] == "cidr" for h in hits)


def test_critical_soar_action_requires_approval_and_changes_nothing():
    ip = "192.0.2." + str(uuid.uuid4().int % 200 + 20)
    with db.session(write=True) as con:
        before = db.one(con, "SELECT COUNT(*) AS n FROM firewall_rules")["n"]
        for _ in range(3):
            event = _insert(con, _event(ip, "malware", "critical"))
        executed = soar.evaluate(con, event, [], None)
        assert any(action == "block_ip" and status == "pending_approval" for action, status in executed)
        row = db.one(con, "SELECT * FROM soar_executions WHERE rule_id='block-ip' "
                          "AND status='pending_approval' ORDER BY id DESC LIMIT 1")
        assert row and row["target"] == ip
        ok, detail = soar.approve(con, row["id"], "pytest-operator", True)
        assert ok and "manuell" in detail
        assert db.one(con, "SELECT COUNT(*) AS n FROM firewall_rules")["n"] == before
        assert db.one(con, "SELECT status FROM soar_executions WHERE id=?", (row["id"],))["status"] == "approved_manual"


def test_worker_enqueue_processes_live_event_without_demo_flag():
    marker = "PYTEST-" + uuid.uuid4().hex[:10]
    rid = worker.enqueue(
        '{"message":"%s failed login from 198.18.0.44","severity":"high"}' % marker,
        "pytest-source", "json", "test")
    assert rid > 0
    processed = worker.process_batch()
    assert processed >= 1
    with db.session() as con:
        row = db.one(con, "SELECT * FROM events WHERE description LIKE ? ORDER BY id DESC LIMIT 1",
                     (f"%{marker}%",))
    assert row and row["is_demo"] == 0
    assert row["src_ip"] == "198.18.0.44"
