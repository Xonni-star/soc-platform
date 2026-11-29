"""Explizit gekennzeichnete DEMODATEN – niemals als Live-Telemetrie ausgeben."""
from __future__ import annotations

import json
import random
import uuid
from datetime import datetime, timedelta, timezone

from . import db, detection, worker

DEMO_SOURCE = "DEMO-FEED"


def is_empty() -> bool:
    with db.session() as con:
        return db.one(con, "SELECT 1 FROM events LIMIT 1") is None


def clear_demo() -> int:
    removed = 0
    with db.session(write=True) as con:
        demo_events = [row["id"] for row in db.rows(con, "SELECT id FROM events WHERE is_demo=1")]
        demo_incidents = [row["id"] for row in db.rows(con, "SELECT id FROM incidents WHERE is_demo=1")]
        for table in ("incident_events", "incident_comments", "incident_evidence",
                      "incident_actions", "incident_escalations"):
            con.execute(f"DELETE FROM {table} WHERE incident_id IN ({','.join('?' for _ in demo_incidents) or '0'})",
                        tuple(demo_incidents))
        if demo_events:
            placeholders = ",".join("?" for _ in demo_events)
            con.execute(f"DELETE FROM incident_events WHERE event_id IN ({placeholders})", tuple(demo_events))
            con.execute(f"DELETE FROM alerts WHERE event_id IN ({placeholders})", tuple(demo_events))
        for table in ("alerts", "events", "incidents", "iocs", "assets", "vulnerabilities",
                      "network_connections"):
            cur = con.execute(f"DELETE FROM {table} WHERE is_demo=1")
            removed += cur.rowcount
        cur = con.execute("DELETE FROM raw_events WHERE is_demo=1 OR source_id=? OR source_type='demo'",
                          (DEMO_SOURCE,))
        removed += cur.rowcount
        con.execute("DELETE FROM data_sources WHERE id='demo-feed' AND status='demo'")
        con.execute("DELETE FROM threat_feeds WHERE id='demo-feed' AND status='demo'")
        db.audit(con, "system", "demo_cleared", "demo", "", f"{removed} DEMO-Datensätze entfernt")
    return removed


def seed_demo() -> dict:
    rng = random.Random(20261128)
    clear_demo()
    now = datetime.now(timezone.utc)
    templates = [
        ("auth_failed", "high", "Failed password for invalid user admin from {ip} port {port} ssh2",
         "T1110"),
        ("auth_failed", "medium", "IMAP LOGIN authentication failure from {ip}", "T1110"),
        ("network_scan", "medium", "SYN scan from {ip} to ports {port},443,993,25", "T1046"),
        ("auth_success", "low", "Accepted publickey for userOps from {ip}", "T1078"),
        ("malware", "critical", "EDR: suspicious executable blocked on HOST-07 ({ip})", "T1204"),
        ("exploit_attempt", "high", "WAF: CVE-2026-1234 exploit attempt from {ip}", "T1059"),
        ("firewall", "low", "Firewall dropped inbound packet from {ip} to port {port}", "T1046"),
        ("heartbeat", "info", "DEMO agent heartbeat", ""),
    ]
    ips = ["198.51.100.11", "198.51.100.23", "203.0.113.44", "203.0.113.77",
           "192.0.2.15", "192.0.2.88"]
    with db.session(write=True) as con:
        con.execute("INSERT OR IGNORE INTO data_sources(id,name,type,status,config,last_success,"
                    "event_count,enabled,description) VALUES('demo-feed',?,?,?,?,?,?,?,?)",
                    ("DEMO-FEED", "demo", "demo", json.dumps({"labeled": True}), db.now(), 0, 1,
                     "DEMODATEN – synthetisch, nicht mit produktiver Telemetrie verwechseln"))
        con.execute("INSERT OR IGNORE INTO threat_feeds(id,name,url,type,status,last_sync,count,error) "
                    "VALUES('demo-feed','DEMO Indikatorliste','','manual','demo',?,0,'')", (db.now(),))
        for i in range(80):
            etype, sev, message, mitre = templates[i % len(templates)]
            ip = rng.choice(ips)
            ts = (now - timedelta(minutes=rng.randint(0, 1440))).isoformat(timespec="seconds")
            event = {
                "event_uid": "DEMO-" + uuid.uuid4().hex[:10].upper(),
                "ts": ts, "source": DEMO_SOURCE, "source_type": "demo", "target": "DEMO-HOST",
                "src_ip": ip, "dst_ip": "192.168.0.171", "dst_port": str(rng.choice([22, 25, 80, 443, 993])),
                "event_type": etype, "severity": sev, "title": message.format(ip=ip, port=2200 + i),
                "description": "SYNTHETISCHE DEMODATEN – " + message.format(ip=ip, port=2200 + i),
                "raw": json.dumps({"demo": True, "event_type": etype, "message": message.format(ip=ip, port=i)}),
                "mitre": mitre, "is_demo": 1,
            }
            cur = con.execute(
                "INSERT INTO events(event_uid,ts,received_at,source,source_type,target,src_ip,dst_ip,"
                "dst_port,event_type,severity,title,description,raw,status,mitre,asset_id,is_demo) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (event["event_uid"], event["ts"], db.now(), event["source"], event["source_type"],
                 event["target"], event["src_ip"], event["dst_ip"], event["dst_port"],
                 event["event_type"], event["severity"], event["title"], event["description"],
                 event["raw"], "new", event["mitre"], "", 1))
            event["id"] = cur.lastrowid
            detection.evaluate_event(con, event)
        for idx, ip in enumerate(ips[:4]):
            con.execute("INSERT OR IGNORE INTO iocs(type,value,severity,source,confidence,first_seen,"
                        "last_seen,tags,is_demo) VALUES('ip',?,?,?,?,?,?,?,1)",
                        (ip, "high" if idx % 2 else "critical", "DEMO-FEED", 80, db.now(), db.now(), "demo"))
        for idx, name in enumerate(["DEMO-WEB-01", "DEMO-DB-01", "DEMO-WKS-07"]):
            con.execute("INSERT OR IGNORE INTO assets(id,name,type,os,ip,owner,criticality,status,"
                        "last_seen,is_demo) VALUES(?,?,?,?,?,?,?,?,?,1)",
                        (f"DEMO-A{idx+1}", name, "server" if idx < 2 else "endpoint",
                         "Debian 12" if idx == 0 else "Windows 11", f"192.168.10.{10+idx}",
                         "DEMO-Team", "high" if idx == 1 else "medium",
                         "online" if idx != 2 else "offline", db.now()))
        con.execute("INSERT OR IGNORE INTO vulnerabilities(cve,title,cvss,asset_id,severity,exploitability,"
                    "patch_status,owner,due_date,measures,discovered_at,is_demo) "
                    "VALUES('CVE-2026-DEMO1','DEMO: OpenSSL Schwachstelle',9.8,'DEMO-A1','critical',"
                    "'public','open','DEMO-Team',?, 'Patch vorgemerkt',?,1)",
                    ((now + timedelta(days=7)).date().isoformat(), db.now()))
        con.execute("INSERT OR IGNORE INTO vulnerabilities(cve,title,cvss,asset_id,severity,exploitability,"
                    "patch_status,owner,due_date,measures,discovered_at,is_demo) "
                    "VALUES('CVE-2026-DEMO2','DEMO: SMB Signing fehlerhaft',6.5,'DEMO-A3','medium',"
                    "'local','in_progress','DEMO-Team',?, 'GPO angepasst',?,1)",
                    ((now + timedelta(days=30)).date().isoformat(), db.now()))
        for idx in range(8):
            con.execute("INSERT INTO network_connections(ts,src_ip,dst_ip,dst_port,protocol,bytes,asset_id,"
                        "suspicious,is_demo) VALUES(?,?,?,?,?,?,?,?,1)",
                        (db.now(), rng.choice(ips), "192.168.0.171", str(rng.choice([22, 443, 993])),
                         "TCP", rng.randint(500, 90000), "DEMO-A1", 1 if idx < 3 else 0))
        db.audit(con, "system", "demo_seeded", "demo", "", "80 DEMO-Ereignisse und Referenzdaten erzeugt",
                 severity="warning")
    worker.enqueue(json.dumps({"id": "DEMO-INGEST", "timestamp": db.now(),
                               "event_type": "generic", "severity": "info",
                               "message": "DEMO Ingest-Test"}), "DEMO-FEED", "json", "demo", True)
    with db.session() as con:
        counts = {
            "events": db.one(con, "SELECT COUNT(*) AS n FROM events WHERE is_demo=1")["n"],
            "alerts": db.one(con, "SELECT COUNT(*) AS n FROM alerts WHERE is_demo=1")["n"],
            "incidents": db.one(con, "SELECT COUNT(*) AS n FROM incidents WHERE is_demo=1")["n"],
        }
    return counts
