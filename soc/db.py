"""SQLite-Speicher, Schema und Migrationen der eigenständigen SOC-Plattform."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone

from . import config

_local = threading.local()

SCHEMA_VERSION = 2

SCHEMA = r"""
CREATE TABLE IF NOT EXISTS schema_meta (
  key TEXT PRIMARY KEY, value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL,
  salt TEXT NOT NULL,
  role TEXT NOT NULL,
  full_name TEXT NOT NULL DEFAULT '',
  email TEXT NOT NULL DEFAULT '',
  mfa_secret TEXT,
  mfa_enabled INTEGER NOT NULL DEFAULT 0,
  active INTEGER NOT NULL DEFAULT 1,
  failed_logins INTEGER NOT NULL DEFAULT 0,
  locked_until TEXT,
  created_at TEXT NOT NULL,
  last_login TEXT
);
CREATE TABLE IF NOT EXISTS sessions (
  jti TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0,
  ip TEXT NOT NULL DEFAULT '',
  FOREIGN KEY(user_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  actor TEXT NOT NULL,
  actor_id INTEGER,
  action TEXT NOT NULL,
  entity TEXT NOT NULL,
  entity_id TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  ip TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT 'info'
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  encrypted INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS data_sources (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  type TEXT NOT NULL,
  status TEXT NOT NULL,
  config TEXT NOT NULL DEFAULT '{}',
  last_success TEXT,
  last_error TEXT,
  event_count INTEGER NOT NULL DEFAULT 0,
  enabled INTEGER NOT NULL DEFAULT 1,
  description TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS integrations (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  type TEXT NOT NULL,
  status TEXT NOT NULL,
  config TEXT NOT NULL DEFAULT '{}',
  last_test TEXT,
  error TEXT,
  description TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS raw_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  source_id TEXT NOT NULL,
  format TEXT NOT NULL,
  source_type TEXT NOT NULL DEFAULT '',
  is_demo INTEGER NOT NULL DEFAULT 0,
  payload TEXT NOT NULL,
  status TEXT NOT NULL,
  error TEXT NOT NULL DEFAULT '',
  received_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_raw_status ON raw_events(status);

CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_uid TEXT NOT NULL UNIQUE,
  ts TEXT NOT NULL,
  received_at TEXT NOT NULL,
  source TEXT NOT NULL,
  source_type TEXT NOT NULL DEFAULT '',
  target TEXT NOT NULL DEFAULT '',
  src_ip TEXT NOT NULL DEFAULT '',
  dst_ip TEXT NOT NULL DEFAULT '',
  dst_port TEXT NOT NULL DEFAULT '',
  event_type TEXT NOT NULL,
  severity TEXT NOT NULL,
  title TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  raw TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'new',
  mitre TEXT NOT NULL DEFAULT '',
  asset_id TEXT NOT NULL DEFAULT '',
  is_demo INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_severity ON events(severity);
CREATE INDEX IF NOT EXISTS idx_events_src ON events(src_ip);
CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type);

CREATE TABLE IF NOT EXISTS iocs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  type TEXT NOT NULL,
  value TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'medium',
  source TEXT NOT NULL DEFAULT '',
  confidence INTEGER NOT NULL DEFAULT 50,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  tags TEXT NOT NULL DEFAULT '',
  active INTEGER NOT NULL DEFAULT 1,
  is_demo INTEGER NOT NULL DEFAULT 0,
  UNIQUE(type, value)
);
CREATE TABLE IF NOT EXISTS threat_feeds (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  url TEXT NOT NULL DEFAULT '',
  type TEXT NOT NULL,
  status TEXT NOT NULL,
  last_sync TEXT,
  count INTEGER NOT NULL DEFAULT 0,
  error TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS threat_actors (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL UNIQUE,
  aliases TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '',
  mitre TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS mitre_techniques (
  code TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  tactic TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  alert_uid TEXT NOT NULL UNIQUE,
  ts TEXT NOT NULL,
  event_id INTEGER,
  rule_id TEXT NOT NULL,
  title TEXT NOT NULL,
  severity TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'new',
  assignee TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '',
  mitre TEXT NOT NULL DEFAULT '',
  is_demo INTEGER NOT NULL DEFAULT 0,
  FOREIGN KEY(event_id) REFERENCES events(id)
);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);

CREATE TABLE IF NOT EXISTS incidents (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_uid TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL,
  category TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'Neu',
  assigned_to TEXT NOT NULL DEFAULT '',
  detected_at TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  closed_at TEXT,
  systems TEXT NOT NULL DEFAULT '',
  ips TEXT NOT NULL DEFAULT '',
  final_report TEXT NOT NULL DEFAULT '',
  is_demo INTEGER NOT NULL DEFAULT 0,
  detection_minutes REAL
);
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);
CREATE TABLE IF NOT EXISTS incident_events (
  incident_id INTEGER NOT NULL,
  event_id INTEGER NOT NULL,
  PRIMARY KEY(incident_id, event_id),
  FOREIGN KEY(incident_id) REFERENCES incidents(id),
  FOREIGN KEY(event_id) REFERENCES events(id)
);
CREATE TABLE IF NOT EXISTS incident_comments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_id INTEGER NOT NULL,
  ts TEXT NOT NULL,
  author TEXT NOT NULL,
  text TEXT NOT NULL,
  FOREIGN KEY(incident_id) REFERENCES incidents(id)
);
CREATE TABLE IF NOT EXISTS incident_evidence (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_id INTEGER NOT NULL,
  ts TEXT NOT NULL,
  author TEXT NOT NULL,
  name TEXT NOT NULL,
  content TEXT NOT NULL,
  FOREIGN KEY(incident_id) REFERENCES incidents(id)
);
CREATE TABLE IF NOT EXISTS incident_actions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_id INTEGER NOT NULL,
  ts TEXT NOT NULL,
  author TEXT NOT NULL,
  action TEXT NOT NULL,
  result TEXT NOT NULL DEFAULT '',
  FOREIGN KEY(incident_id) REFERENCES incidents(id)
);
CREATE TABLE IF NOT EXISTS incident_escalations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_id INTEGER NOT NULL,
  ts TEXT NOT NULL,
  author TEXT NOT NULL,
  from_status TEXT NOT NULL,
  to_status TEXT NOT NULL,
  reason TEXT NOT NULL DEFAULT '',
  FOREIGN KEY(incident_id) REFERENCES incidents(id)
);

CREATE TABLE IF NOT EXISTS assets (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  type TEXT NOT NULL,
  os TEXT NOT NULL DEFAULT '',
  ip TEXT NOT NULL DEFAULT '',
  mac TEXT NOT NULL DEFAULT '',
  location TEXT NOT NULL DEFAULT '',
  owner TEXT NOT NULL DEFAULT '',
  criticality TEXT NOT NULL DEFAULT 'medium',
  status TEXT NOT NULL DEFAULT 'unknown',
  agent_version TEXT NOT NULL DEFAULT '',
  last_seen TEXT,
  is_demo INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS network_connections (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  src_ip TEXT NOT NULL,
  dst_ip TEXT NOT NULL,
  dst_port TEXT NOT NULL DEFAULT '',
  protocol TEXT NOT NULL DEFAULT '',
  bytes INTEGER NOT NULL DEFAULT 0,
  asset_id TEXT NOT NULL DEFAULT '',
  suspicious INTEGER NOT NULL DEFAULT 0,
  is_demo INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS firewall_rules (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  direction TEXT NOT NULL,
  action TEXT NOT NULL,
  src TEXT NOT NULL,
  dst TEXT NOT NULL DEFAULT '',
  port TEXT NOT NULL DEFAULT '',
  comment TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL,
  approved_by TEXT NOT NULL DEFAULT '',
  applied INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS vulnerabilities (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  cve TEXT NOT NULL,
  title TEXT NOT NULL,
  cvss REAL NOT NULL,
  asset_id TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL,
  exploitability TEXT NOT NULL DEFAULT 'unknown',
  patch_status TEXT NOT NULL DEFAULT 'open',
  owner TEXT NOT NULL DEFAULT '',
  due_date TEXT NOT NULL DEFAULT '',
  measures TEXT NOT NULL DEFAULT '',
  discovered_at TEXT NOT NULL,
  closed_at TEXT,
  is_demo INTEGER NOT NULL DEFAULT 0,
  UNIQUE(cve, asset_id)
);

CREATE TABLE IF NOT EXISTS detection_rules (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1,
  conditions TEXT NOT NULL,
  severity TEXT NOT NULL,
  action TEXT NOT NULL DEFAULT 'alert',
  mitre TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS soar_rules (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1,
  trigger TEXT NOT NULL,
  actions TEXT NOT NULL,
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS soar_executions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  event_id INTEGER,
  action TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '',
  approved_by TEXT NOT NULL DEFAULT '',
  approval_ts TEXT
);
CREATE TABLE IF NOT EXISTS notifications (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  recipient TEXT NOT NULL,
  title TEXT NOT NULL,
  body TEXT NOT NULL DEFAULT '',
  priority TEXT NOT NULL DEFAULT 'info',
  ref_type TEXT NOT NULL DEFAULT '',
  ref_id TEXT NOT NULL DEFAULT '',
  read INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS notification_reads (
  notification_id INTEGER NOT NULL,
  username TEXT NOT NULL,
  read_at TEXT NOT NULL,
  PRIMARY KEY(notification_id, username),
  FOREIGN KEY(notification_id) REFERENCES notifications(id)
);
CREATE INDEX IF NOT EXISTS idx_notifications_recipient ON notifications(recipient);
"""


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect() -> sqlite3.Connection:
    con = sqlite3.connect(config.DB_PATH, timeout=30, check_same_thread=False)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA busy_timeout=30000")
    return con


@contextmanager
def session(write: bool = False):
    con = connect()
    try:
        yield con
        if write:
            con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()


def rows(con, sql: str, args=()) -> list[dict]:
    return [dict(r) for r in con.execute(sql, args).fetchall()]


def one(con, sql: str, args=()):
    r = con.execute(sql, args).fetchone()
    return dict(r) if r else None


def audit(con, actor: str, action: str, entity: str, entity_id="", detail="",
          actor_id=None, ip="", severity="info"):
    con.execute(
        "INSERT INTO audit_log(ts,actor,actor_id,action,entity,entity_id,detail,ip,severity) "
        "VALUES(?,?,?,?,?,?,?,?,?)",
        (now(), actor, actor_id, action, entity, str(entity_id), str(detail)[:2000], ip, severity))


def init_db():
    with session(write=True) as con:
        con.executescript(SCHEMA)
        columns = {row["name"] for row in con.execute("PRAGMA table_info(raw_events)")}
        if "source_type" not in columns:
            con.execute("ALTER TABLE raw_events ADD COLUMN source_type TEXT NOT NULL DEFAULT ''")
        if "is_demo" not in columns:
            con.execute("ALTER TABLE raw_events ADD COLUMN is_demo INTEGER NOT NULL DEFAULT 0")
        notification_columns = {row["name"] for row in con.execute("PRAGMA table_info(notifications)")}
        if "priority" not in notification_columns:
            con.execute("ALTER TABLE notifications ADD COLUMN priority TEXT NOT NULL DEFAULT 'info'")
        con.execute("INSERT OR REPLACE INTO schema_meta(key,value) VALUES('version',?)",
                    (str(SCHEMA_VERSION),))
        _seed_static(con)
        _seed_admin(con)
        _seed_sources(con)


def _seed_static(con):
    mitre = [
        ("T1110", "Brute Force", "Credential Access", "Wiederholte-Anmeldeversuche gegen SSH, SMTP oder IMAP."),
        ("T1046", "Network Service Discovery", "Discovery", "Port-Scans und Dienst-Erkundung."),
        ("T1078", "Valid Accounts", "Defense Evasion", "Erfolgreiche Anmeldung mit kompromittierten Zugangsdaten."),
        ("T1595", "Active Scanning", "Reconnaissance", "Aktive Erkundung externer Infrastruktur."),
        ("T1059", "Command and Scripting Interpreter", "Execution", "Ausführung von Skripten oder Shell-Kommandos."),
        ("T1204", "User Execution", "Execution", "Benutzergeführtes Öffnen schädlicher Inhalte."),
    ]
    for code, name, tactic, desc in mitre:
        con.execute("INSERT OR IGNORE INTO mitre_techniques(code,name,tactic,description) VALUES(?,?,?,?)",
                    (code, name, tactic, desc))
    rules = [
        ("auth-bruteforce", "Brute Force Erkennung",
         {"event_type": ["auth_failed"], "count": 5, "window_seconds": 300, "group_by": "src_ip"},
         "high", "alert_incident", "T1110"),
        ("port-scan", "Port Scan Erkennung",
         {"event_type": ["network_scan", "connection_attempt"], "distinct_field": "dst_port",
          "count": 12, "window_seconds": 120, "group_by": "src_ip"},
         "medium", "alert", "T1046"),
        ("ioc-hit", "Bekannter schädlicher Indikator",
         {"ioc_match": True}, "critical", "alert_incident", "T1595"),
        ("malware", "Malware-Erkennung",
         {"event_type": ["malware", "malware_detected"]}, "critical", "alert_incident", "T1204"),
        ("exploit", "Exploit-Versuch",
         {"event_type": ["exploit_attempt", "exploit"]}, "high", "alert_incident", "T1059"),
        ("auth-success-after-fail", "Erfolgreiche Anmeldung nach Fehlversuchen",
         {"event_type": ["auth_success"], "previous_failed": 3, "window_seconds": 600,
          "group_by": "src_ip"}, "high", "alert", "T1078"),
    ]
    for rid, name, cond, sev, action, mitre in rules:
        con.execute(
            "INSERT OR IGNORE INTO detection_rules(id,name,description,enabled,conditions,severity,action,mitre,created_by,created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?)",
            (rid, name, "Regelbasierte Korrelation aus normalisierten Ereignissen", 1,
             json.dumps(cond), sev, action, mitre, "system", now()))
    soar = [
        ("auto-priority-critical", "Kritische Alarme priorisieren",
         "Setzt kritische Vorfälle sofort auf Priorität critical und benachrichtigt das SOC-Management.",
         {"severity": ["critical"], "min_count": 1, "window_seconds": 60},
         [{"type": "priority", "value": "critical"}, {"type": "notify", "target": "soc-manager"}]),
        ("repeat-attack-dedupe", "Wiederkehrende Angriffe zusammenfassen",
         "Kommentiert gehäufte Authentication-Failures und Port-Scans im bestehenden Incident.",
         {"event_type": ["auth_failed", "network_scan"], "count": 5, "window_seconds": 300,
          "group_by": "src_ip"},
         [{"type": "comment", "value": "Wiederholtes Muster erkannt"}]),
        ("block-ip", "IP-Sperre nach bestätigtem Critical-Alarm",
         "Meldet eine IP-Sperre als freigabepflichtig vor; führt selbst keine Sperre durch.",
         {"severity": ["critical"], "min_count": 3, "window_seconds": 300},
         [{"type": "block_ip", "approval_required": True}]),
    ]
    for sid, name, desc, trigger, actions in soar:
        con.execute(
            "INSERT OR IGNORE INTO soar_rules(id,name,description,enabled,trigger,actions,created_by,created_at) "
            "VALUES(?,?,?,?,?,?,?,?)",
            (sid, name, desc, 1, json.dumps(trigger), json.dumps(actions), "system", now()))


def _seed_admin(con):
    username = os.getenv(config.ADMIN_USER_ENV, "admin")
    if con.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
        return
    from .security import hash_password
    password = os.getenv(config.ADMIN_PASSWORD_ENV)
    bootstrap = False
    if not password:
        import secrets
        password = secrets.token_urlsafe(18)
        bootstrap = True
    salt, digest = hash_password(password)
    con.execute(
        "INSERT INTO users(username,password_hash,salt,role,full_name,email,created_at) VALUES(?,?,?,?,?,?,?)",
        (username, digest, salt, "admin", "SOC Administrator",
         os.getenv(config.ADMIN_EMAIL_ENV, "admin@soc.local"), now()))
    audit(con, "system", "bootstrap_admin", "users", username,
          "Administrator angelegt" + (" (Zufallspasswort)" if bootstrap else ""), severity="warning")
    if bootstrap:
        path = config.DATA_DIR / "admin-bootstrap.txt"
        path.write_text(f"Benutzer: {username}\nPasswort: {password}\n")
        try:
            path.chmod(0o600)
        except OSError:
            pass


INTEGRATION_DEFS = [
    ("misp", "MISP", "misp", "Threat-Intelligence-Plattform"),
    ("opencti", "OpenCTI", "opencti", "Cyber-Threat-Intelligence-Plattform"),
    ("abuseipdb", "AbuseIPDB", "abuseipdb", "IP-Reputation und Missbrauchsmeldungen"),
    ("virustotal", "VirusTotal", "virustotal", "Datei-, Domain- und IP-Reputation"),
    ("otx", "AlienVault OTX", "otx", "Threat-Feeds und Pulse-IOCs"),
    ("wazuh", "Wazuh", "wazuh", "Endpoint- und Log-Telemetrie"),
]


def _seed_sources(con):
    con.execute(
        "INSERT OR IGNORE INTO data_sources(id,name,type,status,config,last_success,event_count,enabled,description) "
        "VALUES('soc-internal','SOC Internal','self','connected',?,?,0,1,?)",
        (json.dumps({"heartbeat_seconds": 60}), now(),
         "Eigene Heartbeat- und Systemereignisse der SOC-Plattform"))
    con.execute(
        "INSERT OR IGNORE INTO data_sources(id,name,type,status,config,enabled,description) "
        "VALUES('ingest-api','HTTP Ingest API','api','not_configured','{}',1,?)",
        ("REST-Endpunkt; Status wird nach erfolgreich verarbeitetem Event auf verbunden gesetzt",))
    con.execute(
        "INSERT OR IGNORE INTO data_sources(id,name,type,status,config,enabled,description) "
        "VALUES('syslog','Syslog Listener','syslog','not_configured','{}',0,?)",
        ("RFC3164/RFC5424 Syslog; aktivierbar über SOC_SYSLOG_ENABLED",))
    for iid, name, typ, desc in INTEGRATION_DEFS:
        con.execute(
            "INSERT OR IGNORE INTO integrations(id,name,type,status,config,description) VALUES(?,?,?,?,?,?)",
            (iid, name, typ, "not_configured", "{}", desc))
