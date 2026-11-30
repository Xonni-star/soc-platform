"""SQLite-Speicher, Schema und Migrationen der eigenständigen SOC-Plattform."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone

from . import config, db_hardening

_local = threading.local()

SCHEMA_VERSION = 29


SCHEMA = r"""
CREATE TABLE IF NOT EXISTS schema_meta (
  key TEXT PRIMARY KEY, value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL,
  salt TEXT NOT NULL DEFAULT '',
  role TEXT NOT NULL DEFAULT 'read_only',
  full_name TEXT NOT NULL DEFAULT '',
  first_name TEXT NOT NULL DEFAULT '',
  last_name TEXT NOT NULL DEFAULT '',
  email TEXT NOT NULL DEFAULT '',
  mfa_secret TEXT,
  mfa_enabled INTEGER NOT NULL DEFAULT 0,
  mfa_required INTEGER NOT NULL DEFAULT 0,
  must_change_password INTEGER NOT NULL DEFAULT 0,
  totp_last_counter INTEGER NOT NULL DEFAULT 0,
  failed_logins INTEGER NOT NULL DEFAULT 0,
  failed_mfa INTEGER NOT NULL DEFAULT 0,
  mfa_locked_until TEXT,
  locked_until TEXT,
  emergency_code_hash TEXT,
  emergency_code_salt TEXT,
  emergency_code_used_at TEXT,
  status TEXT NOT NULL DEFAULT 'active',
  active INTEGER NOT NULL DEFAULT 1,
  iam_version INTEGER NOT NULL DEFAULT 1,
  updated_at TEXT,
  archived_at TEXT,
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
  user_agent TEXT NOT NULL DEFAULT '',
  last_seen_at TEXT,
  absolute_expires_at TEXT,
  csrf_hash TEXT NOT NULL DEFAULT '',
  version INTEGER NOT NULL DEFAULT 1,
  scope TEXT NOT NULL DEFAULT 'full',
  revoked_at TEXT,
  revoke_reason TEXT NOT NULL DEFAULT '',
  FOREIGN KEY(user_id) REFERENCES users(id)
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON sessions(expires_at);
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
-- Phase 4: Verwaltung der Ingestion-Endpunkte und Zugangsdaten
CREATE TABLE IF NOT EXISTS ingest_endpoints (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  type TEXT NOT NULL,
  bind_host TEXT NOT NULL DEFAULT '127.0.0.1',
  bind_port INTEGER NOT NULL DEFAULT 0,
  source_id TEXT NOT NULL DEFAULT '',
  format TEXT NOT NULL DEFAULT 'auto',
  enabled INTEGER NOT NULL DEFAULT 1,
  auth_mode TEXT NOT NULL DEFAULT 'token',
  max_payload_bytes INTEGER NOT NULL DEFAULT 65536,
  rate_limit_per_minute INTEGER NOT NULL DEFAULT 600,
  config TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'not_configured',
  last_success TEXT,
  last_error TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  created_by TEXT NOT NULL DEFAULT 'system'
);
CREATE TABLE IF NOT EXISTS ingest_tokens (
  id TEXT PRIMARY KEY,
  source_id TEXT NOT NULL,
  label TEXT NOT NULL DEFAULT '',
  token_hash TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL,
  created_by TEXT NOT NULL DEFAULT 'system',
  last_used_at TEXT,
  revoked INTEGER NOT NULL DEFAULT 0,
  expires_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_ingest_tokens_source ON ingest_tokens(source_id);
CREATE TABLE IF NOT EXISTS source_credentials (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  source_id TEXT NOT NULL,
  label TEXT NOT NULL DEFAULT '',
  username TEXT NOT NULL DEFAULT '',
  secret_encrypted TEXT NOT NULL,
  created_at TEXT NOT NULL,
  created_by TEXT NOT NULL DEFAULT 'system',
  revoked INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_source_credentials_source ON source_credentials(source_id);
CREATE TABLE IF NOT EXISTS worker_state (
  worker_id TEXT PRIMARY KEY,
  started_at TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'starting',
  processed_total INTEGER NOT NULL DEFAULT 0,
  error_total INTEGER NOT NULL DEFAULT 0,
  last_batch_at TEXT,
  last_batch_seconds REAL NOT NULL DEFAULT 0,
  queue_depth INTEGER NOT NULL DEFAULT 0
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

-- Phase 5: zentrale Verwaltung von Datenquellen, Collector, Agenten und Integrationsprotokollen.
CREATE TABLE IF NOT EXISTS collectors (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  host TEXT NOT NULL DEFAULT '',
  os TEXT NOT NULL DEFAULT '',
  version TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'connecting',
  enabled INTEGER NOT NULL DEFAULT 1,
  secret_hash TEXT NOT NULL DEFAULT '',
  cred_version INTEGER NOT NULL DEFAULT 1,
  last_contact TEXT,
  events_total INTEGER NOT NULL DEFAULT 0,
  bytes_total INTEGER NOT NULL DEFAULT 0,
  error_count INTEGER NOT NULL DEFAULT 0,
  last_error TEXT NOT NULL DEFAULT '',
  config TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  created_by TEXT NOT NULL DEFAULT 'system',
  rotated_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_collectors_status ON collectors(status, enabled);
CREATE TABLE IF NOT EXISTS collector_nonces (
  collector_id TEXT NOT NULL,
  nonce TEXT NOT NULL,
  ts TEXT NOT NULL,
  PRIMARY KEY(collector_id, nonce)
);
CREATE INDEX IF NOT EXISTS idx_collector_nonces_ts ON collector_nonces(ts);
CREATE TABLE IF NOT EXISTS agents (
  id TEXT PRIMARY KEY,
  source_id TEXT NOT NULL DEFAULT '',
  collector_id TEXT NOT NULL DEFAULT '',
  hostname TEXT NOT NULL DEFAULT '',
  os TEXT NOT NULL DEFAULT '',
  version TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'unknown',
  last_contact TEXT,
  groups TEXT NOT NULL DEFAULT '',
  config TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_agents_source ON agents(source_id);
CREATE INDEX IF NOT EXISTS idx_agents_collector ON agents(collector_id);
CREATE TABLE IF NOT EXISTS connection_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  entity_type TEXT NOT NULL,
  entity_id TEXT NOT NULL,
  action TEXT NOT NULL,
  status TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_conn_logs_entity ON connection_logs(entity_type, entity_id, id);
CREATE TABLE IF NOT EXISTS health_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL,
  severity TEXT NOT NULL,
  title TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '',
  entity_type TEXT NOT NULL DEFAULT '',
  entity_id TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'open',
  fingerprint TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  resolved_at TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_health_open_fp ON health_events(fingerprint) WHERE status = 'open';
CREATE INDEX IF NOT EXISTS idx_health_created ON health_events(created_at);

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
  received_at TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  next_attempt_at TEXT,
  last_error_at TEXT,
  processed_at TEXT,
  dedup_key TEXT NOT NULL DEFAULT '',
  duplicate_count INTEGER NOT NULL DEFAULT 0,
  ingest_endpoint_id TEXT NOT NULL DEFAULT '',
  source_ip TEXT NOT NULL DEFAULT '',
  collector_id TEXT NOT NULL DEFAULT '',
  priority INTEGER NOT NULL DEFAULT 0,
  payload_size INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_raw_status ON raw_events(status);
CREATE INDEX IF NOT EXISTS idx_raw_pending ON raw_events(status, next_attempt_at, id);
CREATE INDEX IF NOT EXISTS idx_raw_received ON raw_events(received_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_raw_dedup ON raw_events(dedup_key) WHERE dedup_key != '';
CREATE INDEX IF NOT EXISTS idx_raw_collector ON raw_events(collector_id);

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
  is_demo INTEGER NOT NULL DEFAULT 0,
  normalized_json TEXT NOT NULL DEFAULT '',
  user_name TEXT NOT NULL DEFAULT '',
  host_name TEXT NOT NULL DEFAULT '',
  source_id TEXT NOT NULL DEFAULT '',
  ingest_endpoint_id TEXT NOT NULL DEFAULT '',
  collector_id TEXT NOT NULL DEFAULT '',
  latency_ms REAL NOT NULL DEFAULT 0,
  enrichment_status TEXT NOT NULL DEFAULT 'pending'
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_severity ON events(severity);
CREATE INDEX IF NOT EXISTS idx_events_src ON events(src_ip);
CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type);
CREATE INDEX IF NOT EXISTS idx_events_user ON events(user_name);
CREATE INDEX IF NOT EXISTS idx_events_host ON events(host_name);
CREATE INDEX IF NOT EXISTS idx_events_source_id ON events(source_id);
CREATE INDEX IF NOT EXISTS idx_events_received ON events(received_at);
CREATE INDEX IF NOT EXISTS idx_events_collector ON events(collector_id);

-- Phase 4: getrennte Anreicherungsdaten (Original und Normalisierung bleiben unberührt)
CREATE TABLE IF NOT EXISTS event_enrichments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_id INTEGER NOT NULL,
  enrichment_type TEXT NOT NULL,
  provider TEXT NOT NULL DEFAULT '',
  value TEXT NOT NULL DEFAULT '{}',
  confidence INTEGER NOT NULL DEFAULT 0,
  trusted INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  FOREIGN KEY(event_id) REFERENCES events(id)
);
CREATE INDEX IF NOT EXISTS idx_enrich_event ON event_enrichments(event_id);
CREATE INDEX IF NOT EXISTS idx_enrich_type ON event_enrichments(enrichment_type);

-- Phase 4: persistierte Korrelationsergebnisse
CREATE TABLE IF NOT EXISTS correlation_results (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  corr_uid TEXT NOT NULL UNIQUE,
  scenario TEXT NOT NULL,
  severity TEXT NOT NULL,
  title TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  rule_id TEXT NOT NULL DEFAULT '',
  event_ids TEXT NOT NULL DEFAULT '[]',
  event_count INTEGER NOT NULL DEFAULT 0,
  src_ip TEXT NOT NULL DEFAULT '',
  dst_ip TEXT NOT NULL DEFAULT '',
  mitre TEXT NOT NULL DEFAULT '',
  dedup_key TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  is_demo INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_corr_scenario ON correlation_results(scenario, created_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_corr_dedup ON correlation_results(dedup_key) WHERE dedup_key != '';

-- Phase 4: Nachvollziehbare Regelausführung
CREATE TABLE IF NOT EXISTS rule_executions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  event_id INTEGER,
  matched INTEGER NOT NULL DEFAULT 0,
  detail TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_rule_exec_ts ON rule_executions(ts);
CREATE INDEX IF NOT EXISTS idx_rule_exec_rule ON rule_executions(rule_id);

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
  reason TEXT NOT NULL DEFAULT '',
  src_ip TEXT NOT NULL DEFAULT '',
  dst_ip TEXT NOT NULL DEFAULT '',
  systems TEXT NOT NULL DEFAULT '',
  event_ids TEXT NOT NULL DEFAULT '[]',
  dedup_key TEXT NOT NULL DEFAULT '',
  group_key TEXT NOT NULL DEFAULT '',
  false_positive INTEGER NOT NULL DEFAULT 0,
  suppressed_until TEXT,
  escalated_at TEXT,
  occurrences INTEGER NOT NULL DEFAULT 1,
  last_seen_at TEXT,
  priority INTEGER NOT NULL DEFAULT 0,
  correlation_id TEXT NOT NULL DEFAULT '',
  FOREIGN KEY(event_id) REFERENCES events(id)
);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
CREATE INDEX IF NOT EXISTS idx_alerts_dedup ON alerts(dedup_key);
CREATE INDEX IF NOT EXISTS idx_alerts_group ON alerts(group_key);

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
  created_at TEXT NOT NULL,
  category TEXT NOT NULL DEFAULT 'general',
  version INTEGER NOT NULL DEFAULT 1,
  threshold INTEGER NOT NULL DEFAULT 0,
  window_seconds INTEGER NOT NULL DEFAULT 300,
  group_by TEXT NOT NULL DEFAULT 'src_ip',
  exceptions TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'active',
  updated_at TEXT,
  updated_by TEXT NOT NULL DEFAULT 'system',
  sigma TEXT NOT NULL DEFAULT '',
  eval_count INTEGER NOT NULL DEFAULT 0,
  hit_count INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS detection_rule_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  rule_id TEXT NOT NULL,
  version INTEGER NOT NULL,
  action TEXT NOT NULL,
  changed_by TEXT NOT NULL DEFAULT 'system',
  changed_at TEXT NOT NULL,
  snapshot TEXT NOT NULL DEFAULT '{}',
  detail TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_rule_history_rule ON detection_rule_history(rule_id, version);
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

-- Phase 3: IAM, RBAC, Policies und Sicherheitsprotokoll
CREATE TABLE IF NOT EXISTS roles (
  role_key TEXT PRIMARY KEY,
  label TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  system_role INTEGER NOT NULL DEFAULT 0,
  active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS role_permissions (
  role_key TEXT NOT NULL,
  permission TEXT NOT NULL,
  PRIMARY KEY(role_key, permission),
  FOREIGN KEY(role_key) REFERENCES roles(role_key) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_role_permissions_role ON role_permissions(role_key);
CREATE TABLE IF NOT EXISTS user_roles (
  user_id INTEGER NOT NULL,
  role_key TEXT NOT NULL,
  assigned_by INTEGER,
  assigned_at TEXT NOT NULL,
  PRIMARY KEY(user_id, role_key),
  FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
  FOREIGN KEY(role_key) REFERENCES roles(role_key) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_user_roles_user ON user_roles(user_id);
CREATE TABLE IF NOT EXISTS user_permissions (
  user_id INTEGER NOT NULL,
  permission TEXT NOT NULL,
  effect TEXT NOT NULL CHECK(effect IN ('allow','deny')),
  granted_by INTEGER,
  granted_at TEXT NOT NULL,
  PRIMARY KEY(user_id, permission),
  FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS security_policies (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  updated_by INTEGER
);
CREATE TABLE IF NOT EXISTS auth_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  user_id INTEGER,
  username TEXT NOT NULL DEFAULT '',
  event_type TEXT NOT NULL,
  result TEXT NOT NULL DEFAULT 'info',
  ip TEXT NOT NULL DEFAULT '',
  user_agent TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '',
  correlation_id TEXT NOT NULL DEFAULT '',
  session_id TEXT NOT NULL DEFAULT '',
  metadata TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_auth_events_ts ON auth_events(ts);
CREATE INDEX IF NOT EXISTS idx_auth_events_user ON auth_events(user_id);
CREATE INDEX IF NOT EXISTS idx_auth_events_type ON auth_events(event_type);
CREATE TABLE IF NOT EXISTS login_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  user_id INTEGER,
  username TEXT NOT NULL DEFAULT '',
  result TEXT NOT NULL,
  ip TEXT NOT NULL DEFAULT '',
  user_agent TEXT NOT NULL DEFAULT '',
  method TEXT NOT NULL DEFAULT 'password',
  failure_reason TEXT NOT NULL DEFAULT '',
  correlation_id TEXT NOT NULL DEFAULT '',
  session_id TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_login_history_user ON login_history(user_id);
CREATE INDEX IF NOT EXISTS idx_login_history_ts ON login_history(ts);
CREATE TABLE IF NOT EXISTS auth_throttle (
  key TEXT PRIMARY KEY,
  attempts INTEGER NOT NULL DEFAULT 0,
  window_start TEXT NOT NULL,
  locked_until TEXT
);
CREATE TABLE IF NOT EXISTS mfa_recovery_codes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  code_hash TEXT NOT NULL,
  salt TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  used_at TEXT,
  used_by_session TEXT NOT NULL DEFAULT '',
  FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_recovery_user ON mfa_recovery_codes(user_id);
CREATE TABLE IF NOT EXISTS password_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  hash TEXT NOT NULL,
  created_at TEXT NOT NULL,
  FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_password_history_user ON password_history(user_id);
CREATE TABLE IF NOT EXISTS password_reset_requests (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  user_id INTEGER,
  username TEXT NOT NULL DEFAULT '',
  ip TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'open',
  handled_by INTEGER,
  handled_at TEXT
);
"""

# Phase 6 – Alarmzentrale, Incident-Management, SLA, Eskalation und Benachrichtigungen.
# Die Tabellen werden in init_db() idempotent angelegt; bestehende Daten bleiben erhalten.
SCHEMA6 = r"""
CREATE TABLE IF NOT EXISTS teams (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS team_members (
  team_id TEXT NOT NULL,
  user_id INTEGER NOT NULL,
  role TEXT NOT NULL DEFAULT 'member',
  added_at TEXT NOT NULL,
  PRIMARY KEY(team_id, user_id),
  FOREIGN KEY(team_id) REFERENCES teams(id) ON DELETE CASCADE,
  FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS alert_priority_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  alert_id INTEGER NOT NULL,
  old_code TEXT NOT NULL DEFAULT '',
  new_code TEXT NOT NULL,
  old_score REAL NOT NULL DEFAULT 0,
  new_score REAL NOT NULL DEFAULT 0,
  reason TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT 'system',
  ts TEXT NOT NULL,
  FOREIGN KEY(alert_id) REFERENCES alerts(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_alert_priority_hist ON alert_priority_history(alert_id, id);
CREATE TABLE IF NOT EXISTS alert_status_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  alert_id INTEGER NOT NULL,
  old_status TEXT NOT NULL DEFAULT '',
  new_status TEXT NOT NULL,
  reason TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT 'system',
  ts TEXT NOT NULL,
  FOREIGN KEY(alert_id) REFERENCES alerts(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_alert_status_hist ON alert_status_history(alert_id, id);
CREATE TABLE IF NOT EXISTS incident_status_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_id INTEGER NOT NULL,
  from_status TEXT NOT NULL DEFAULT '',
  to_status TEXT NOT NULL,
  reason TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT 'system',
  ts TEXT NOT NULL,
  FOREIGN KEY(incident_id) REFERENCES incidents(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_incident_status_hist ON incident_status_history(incident_id, id);
CREATE TABLE IF NOT EXISTS incident_assignment_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_id INTEGER NOT NULL,
  field TEXT NOT NULL,
  old_value TEXT NOT NULL DEFAULT '',
  new_value TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT 'system',
  ts TEXT NOT NULL,
  FOREIGN KEY(incident_id) REFERENCES incidents(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS incident_alerts (
  incident_id INTEGER NOT NULL,
  alert_id INTEGER NOT NULL,
  added_by TEXT NOT NULL DEFAULT 'system',
  added_at TEXT NOT NULL,
  reason TEXT NOT NULL DEFAULT '',
  PRIMARY KEY(incident_id, alert_id),
  FOREIGN KEY(incident_id) REFERENCES incidents(id) ON DELETE CASCADE,
  FOREIGN KEY(alert_id) REFERENCES alerts(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_incident_alerts_alert ON incident_alerts(alert_id);
CREATE TABLE IF NOT EXISTS incident_tasks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_id INTEGER NOT NULL,
  title TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  assigned_to TEXT NOT NULL DEFAULT '',
  due_at TEXT,
  priority TEXT NOT NULL DEFAULT 'P3',
  status TEXT NOT NULL DEFAULT 'open',
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  completed_at TEXT,
  FOREIGN KEY(incident_id) REFERENCES incidents(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_incident_tasks_status ON incident_tasks(status, due_at);
CREATE TABLE IF NOT EXISTS incident_categories (
  key TEXT PRIMARY KEY,
  label TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  mitre_tactics TEXT NOT NULL DEFAULT '[]',
  mitre_techniques TEXT NOT NULL DEFAULT '[]',
  active INTEGER NOT NULL DEFAULT 1,
  system INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS incident_creation_rules (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  trigger_type TEXT NOT NULL,
  conditions TEXT NOT NULL DEFAULT '{}',
  category TEXT NOT NULL DEFAULT 'Unknown',
  priority_code TEXT NOT NULL DEFAULT 'P3',
  cooldown_minutes INTEGER NOT NULL DEFAULT 15,
  active INTEGER NOT NULL DEFAULT 1,
  system INTEGER NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS incident_correlation_records (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_id INTEGER NOT NULL,
  alert_ids TEXT NOT NULL DEFAULT '[]',
  score REAL NOT NULL DEFAULT 0,
  reasons TEXT NOT NULL DEFAULT '{}',
  action TEXT NOT NULL DEFAULT 'associate',
  source_incident_ids TEXT NOT NULL DEFAULT '[]',
  actor TEXT NOT NULL DEFAULT 'system',
  ts TEXT NOT NULL,
  FOREIGN KEY(incident_id) REFERENCES incidents(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_incident_correlation_ts ON incident_correlation_records(ts);
CREATE TABLE IF NOT EXISTS sla_policies (
  priority_code TEXT PRIMARY KEY,
  first_response_minutes INTEGER NOT NULL,
  work_target_minutes INTEGER NOT NULL,
  resolution_minutes INTEGER NOT NULL,
  business_hours_only INTEGER NOT NULL DEFAULT 0,
  business_start TEXT NOT NULL DEFAULT '08:00',
  business_end TEXT NOT NULL DEFAULT '18:00',
  workdays TEXT NOT NULL DEFAULT '[1,2,3,4,5]',
  timezone TEXT NOT NULL DEFAULT 'UTC',
  holidays TEXT NOT NULL DEFAULT '[]',
  active INTEGER NOT NULL DEFAULT 1,
  updated_at TEXT NOT NULL,
  updated_by TEXT NOT NULL DEFAULT 'system'
);
CREATE TABLE IF NOT EXISTS sla_tracking (
  incident_id INTEGER PRIMARY KEY,
  priority_code TEXT NOT NULL DEFAULT 'P3',
  first_response_due TEXT,
  first_response_at TEXT,
  work_due TEXT,
  work_at TEXT,
  resolution_due TEXT,
  resolved_at TEXT,
  paused_seconds INTEGER NOT NULL DEFAULT 0,
  pause_started_at TEXT,
  state TEXT NOT NULL DEFAULT 'running',
  escalation_level INTEGER NOT NULL DEFAULT 0,
  last_warned_at TEXT,
  breach_notified INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY(incident_id) REFERENCES incidents(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_sla_state ON sla_tracking(state, first_response_due);
CREATE TABLE IF NOT EXISTS sla_pauses (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_id INTEGER NOT NULL,
  started_at TEXT NOT NULL,
  ended_at TEXT,
  seconds INTEGER NOT NULL DEFAULT 0,
  reason TEXT NOT NULL,
  actor TEXT NOT NULL DEFAULT 'system',
  FOREIGN KEY(incident_id) REFERENCES incidents(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_sla_pauses_incident ON sla_pauses(incident_id, id);
CREATE TABLE IF NOT EXISTS escalation_rules (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  trigger_type TEXT NOT NULL,
  priority_code TEXT NOT NULL DEFAULT '',
  threshold_minutes INTEGER NOT NULL DEFAULT 0,
  level INTEGER NOT NULL DEFAULT 1,
  target_team TEXT NOT NULL DEFAULT '',
  target_role TEXT NOT NULL DEFAULT '',
  target_users TEXT NOT NULL DEFAULT '[]',
  active INTEGER NOT NULL DEFAULT 1,
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sla_escalations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_id INTEGER NOT NULL,
  rule_id INTEGER,
  level INTEGER NOT NULL DEFAULT 1,
  from_team TEXT NOT NULL DEFAULT '',
  to_team TEXT NOT NULL DEFAULT '',
  trigger_type TEXT NOT NULL DEFAULT 'manual',
  reason TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT 'system',
  ts TEXT NOT NULL,
  FOREIGN KEY(incident_id) REFERENCES incidents(id) ON DELETE CASCADE,
  FOREIGN KEY(rule_id) REFERENCES escalation_rules(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_sla_escalations_incident ON sla_escalations(incident_id, id);
CREATE TABLE IF NOT EXISTS notification_rules (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  event_type TEXT NOT NULL,
  priority_code TEXT NOT NULL DEFAULT '',
  channels TEXT NOT NULL DEFAULT '["in_app"]',
  recipients TEXT NOT NULL DEFAULT '[]',
  active INTEGER NOT NULL DEFAULT 1,
  system INTEGER NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS notification_settings (
  user_id INTEGER PRIMARY KEY,
  in_app INTEGER NOT NULL DEFAULT 1,
  email INTEGER NOT NULL DEFAULT 0,
  channels TEXT NOT NULL DEFAULT '["in_app"]',
  updated_at TEXT NOT NULL,
  FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS notification_deliveries (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  notification_id INTEGER NOT NULL,
  channel TEXT NOT NULL,
  recipient TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  error TEXT NOT NULL DEFAULT '',
  attempts INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  delivered_at TEXT,
  FOREIGN KEY(notification_id) REFERENCES notifications(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_notification_deliveries_status ON notification_deliveries(status, id);
CREATE TABLE IF NOT EXISTS notification_dedup (
  key TEXT PRIMARY KEY,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS saved_filters (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  view TEXT NOT NULL,
  name TEXT NOT NULL,
  filters TEXT NOT NULL DEFAULT '{}',
  sort TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(user_id, view, name),
  FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS incident_reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_id INTEGER NOT NULL,
  format TEXT NOT NULL,
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  sha256 TEXT NOT NULL DEFAULT '',
  size_bytes INTEGER NOT NULL DEFAULT 0,
  FOREIGN KEY(incident_id) REFERENCES incidents(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_incident_reports_incident ON incident_reports(incident_id, id);
"""

# Phase 11 – Intelligence & Risk Center.
# Alle Bewertungen werden als Snapshots historisiert; Berechnungsregeln und
# Gewichtungen liegen konfigurierbar in risk_config. Keine Demo- oder Fantasiewerte.
SCHEMA11 = r"""
CREATE TABLE IF NOT EXISTS risk_config (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  updated_by TEXT NOT NULL DEFAULT 'system',
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS security_score_snapshots (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  scope TEXT NOT NULL DEFAULT 'global',
  asset_group TEXT NOT NULL DEFAULT '',
  period TEXT NOT NULL DEFAULT 'current',
  score REAL NOT NULL,
  grade TEXT NOT NULL,
  factors TEXT NOT NULL DEFAULT '[]',
  data_quality REAL NOT NULL DEFAULT 0,
  data_quality_level TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  created_by TEXT NOT NULL DEFAULT 'system'
);
CREATE INDEX IF NOT EXISTS idx_score_snapshots_scope ON security_score_snapshots(scope, ts);
CREATE TABLE IF NOT EXISTS risk_assessments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  assessment_uid TEXT NOT NULL UNIQUE,
  ts TEXT NOT NULL,
  asset_id TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL,
  score REAL NOT NULL,
  level TEXT NOT NULL,
  inherent_score REAL NOT NULL DEFAULT 0,
  residual_score REAL NOT NULL DEFAULT 0,
  factors TEXT NOT NULL DEFAULT '[]',
  evidence TEXT NOT NULL DEFAULT '[]',
  recommendations TEXT NOT NULL DEFAULT '[]',
  data_quality REAL NOT NULL DEFAULT 0,
  data_quality_level TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  created_by TEXT NOT NULL DEFAULT 'system'
);
CREATE INDEX IF NOT EXISTS idx_risk_assessments_asset ON risk_assessments(asset_id, ts);
CREATE INDEX IF NOT EXISTS idx_risk_assessments_category ON risk_assessments(category, level);
CREATE TABLE IF NOT EXISTS risk_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  assessment_id INTEGER NOT NULL,
  asset_id TEXT NOT NULL DEFAULT '',
  ts TEXT NOT NULL,
  event TEXT NOT NULL,
  old_score REAL,
  new_score REAL NOT NULL,
  old_level TEXT,
  new_level TEXT NOT NULL,
  measures TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT 'system',
  reason TEXT NOT NULL DEFAULT '',
  FOREIGN KEY(assessment_id) REFERENCES risk_assessments(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_risk_history_asset ON risk_history(asset_id, ts);
CREATE TABLE IF NOT EXISTS intelligence_feed (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  category TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'info',
  source_module TEXT NOT NULL,
  source_ref TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '',
  asset_id TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'new',
  link_view TEXT NOT NULL DEFAULT '',
  link_param TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_intel_feed_ts ON intelligence_feed(ts DESC);
CREATE INDEX IF NOT EXISTS idx_intel_feed_filters ON intelligence_feed(category, severity, status);
CREATE TABLE IF NOT EXISTS intelligence_correlations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  rule TEXT NOT NULL,
  kind TEXT NOT NULL,
  confidence TEXT NOT NULL,
  source_module TEXT NOT NULL,
  source_ref TEXT NOT NULL DEFAULT '',
  related_module TEXT NOT NULL DEFAULT '',
  related_ref TEXT NOT NULL DEFAULT '',
  asset_id TEXT NOT NULL DEFAULT '',
  evidence TEXT NOT NULL DEFAULT '[]',
  window_seconds INTEGER NOT NULL DEFAULT 0,
  false_positive INTEGER NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL DEFAULT 'system'
);
CREATE INDEX IF NOT EXISTS idx_intel_corr_asset ON intelligence_correlations(asset_id, ts);
CREATE TABLE IF NOT EXISTS security_recommendations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  rec_uid TEXT NOT NULL UNIQUE,
  ts TEXT NOT NULL,
  title TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  rationale TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL DEFAULT 'general',
  asset_id TEXT NOT NULL DEFAULT '',
  risk_id INTEGER,
  priority TEXT NOT NULL DEFAULT 'beobachten',
  expected_effect TEXT NOT NULL DEFAULT '',
  effort TEXT NOT NULL DEFAULT '',
  owner TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'offen',
  source TEXT NOT NULL DEFAULT 'automatic',
  created_by TEXT NOT NULL DEFAULT 'system',
  updated_at TEXT NOT NULL,
  FOREIGN KEY(risk_id) REFERENCES risk_assessments(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_recommendations_status ON security_recommendations(status, priority);
CREATE TABLE IF NOT EXISTS risk_cases (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  case_uid TEXT NOT NULL UNIQUE,
  ts TEXT NOT NULL,
  title TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'Neu',
  owner TEXT NOT NULL DEFAULT '',
  priority TEXT NOT NULL DEFAULT 'Zeitnah',
  due_at TEXT,
  created_by TEXT NOT NULL DEFAULT 'system',
  updated_at TEXT NOT NULL,
  closed_at TEXT,
  closure_reason TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_risk_cases_status ON risk_cases(status, due_at);
CREATE TABLE IF NOT EXISTS risk_case_links (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  case_id INTEGER NOT NULL,
  link_type TEXT NOT NULL,
  ref_module TEXT NOT NULL,
  ref_id TEXT NOT NULL,
  added_by TEXT NOT NULL DEFAULT 'system',
  added_at TEXT NOT NULL,
  FOREIGN KEY(case_id) REFERENCES risk_cases(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_risk_case_links_case ON risk_case_links(case_id, link_type);
CREATE TABLE IF NOT EXISTS risk_case_actions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  case_id INTEGER NOT NULL,
  ts TEXT NOT NULL,
  actor TEXT NOT NULL DEFAULT 'system',
  action TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '',
  FOREIGN KEY(case_id) REFERENCES risk_cases(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_risk_case_actions_case ON risk_case_actions(case_id, ts);
CREATE TABLE IF NOT EXISTS posture_assessments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  category TEXT NOT NULL,
  score REAL NOT NULL,
  level TEXT NOT NULL,
  affected_systems INTEGER NOT NULL DEFAULT 0,
  open_issues INTEGER NOT NULL DEFAULT 0,
  trend TEXT NOT NULL DEFAULT 'unknown',
  data_quality REAL NOT NULL DEFAULT 0,
  recommendations TEXT NOT NULL DEFAULT '[]',
  sources TEXT NOT NULL DEFAULT '[]',
  created_by TEXT NOT NULL DEFAULT 'system'
);
CREATE INDEX IF NOT EXISTS idx_posture_category ON posture_assessments(category, ts);
CREATE TABLE IF NOT EXISTS detection_coverage (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  technique_code TEXT NOT NULL,
  rule_id TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'unknown',
  evidence_ref TEXT NOT NULL DEFAULT '',
  last_detected TEXT,
  updated_at TEXT NOT NULL,
  UNIQUE(technique_code, rule_id)
);
CREATE INDEX IF NOT EXISTS idx_detection_coverage_technique ON detection_coverage(technique_code, status);
CREATE TABLE IF NOT EXISTS asset_risk_profiles (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  asset_id TEXT NOT NULL,
  ts TEXT NOT NULL,
  risk_score REAL NOT NULL,
  risk_level TEXT NOT NULL,
  factors TEXT NOT NULL DEFAULT '[]',
  sources TEXT NOT NULL DEFAULT '[]',
  data_quality REAL NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL DEFAULT 'system'
);
CREATE INDEX IF NOT EXISTS idx_asset_risk_asset ON asset_risk_profiles(asset_id, ts);
"""


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect() -> sqlite3.Connection:
    con = sqlite3.connect(config.DB_PATH, timeout=30, check_same_thread=False)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA busy_timeout=30000")
    db_hardening.configure_connection(con)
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


def log_connection(con, entity_type: str, entity_id: str, action: str, status: str,
                   detail: str = "", actor: str = "system") -> None:
    con.execute(
        "INSERT INTO connection_logs(entity_type,entity_id,action,status,detail,actor,created_at) "
        "VALUES(?,?,?,?,?,?,?)",
        (entity_type[:40], str(entity_id)[:160], action[:80], status[:40], str(detail)[:1000],
         actor[:120], now()))


def _ensure_columns(con, table: str, definitions: dict[str, str]) -> None:
    existing = {row["name"] for row in con.execute(f"PRAGMA table_info({table})")}
    for name, definition in definitions.items():
        if name not in existing:
            con.execute(f"ALTER TABLE {table} ADD COLUMN {name} {definition}")


SCHEMA12 = r"""
CREATE TABLE IF NOT EXISTS compliance_frameworks (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  version TEXT NOT NULL DEFAULT '',
  scope TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT '',
  active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS compliance_controls (
  id TEXT PRIMARY KEY,
  framework_id TEXT NOT NULL,
  code TEXT NOT NULL,
  title TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL DEFAULT '',
  check_key TEXT NOT NULL DEFAULT '',
  owner TEXT NOT NULL DEFAULT '',
  frequency_days INTEGER NOT NULL DEFAULT 90,
  active INTEGER NOT NULL DEFAULT 1,
  system INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY(framework_id) REFERENCES compliance_frameworks(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_compliance_controls_fw ON compliance_controls(framework_id, code);
CREATE TABLE IF NOT EXISTS control_evidence (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  evidence_uid TEXT NOT NULL UNIQUE,
  control_id TEXT NOT NULL,
  ts TEXT NOT NULL,
  source_module TEXT NOT NULL,
  source_ref TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  sha256 TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT 'system',
  created_by TEXT NOT NULL DEFAULT 'system'
);
CREATE INDEX IF NOT EXISTS idx_control_evidence_control ON control_evidence(control_id, ts);
CREATE TABLE IF NOT EXISTS control_assessments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  assessment_uid TEXT NOT NULL UNIQUE,
  control_id TEXT NOT NULL,
  ts TEXT NOT NULL,
  status TEXT NOT NULL,
  score REAL NOT NULL DEFAULT 0,
  evidence_count INTEGER NOT NULL DEFAULT 0,
  gaps TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  source_refs TEXT NOT NULL DEFAULT '[]',
  assessed_by TEXT NOT NULL DEFAULT 'system',
  method TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_control_assessments_control ON control_assessments(control_id, ts);
CREATE TABLE IF NOT EXISTS compliance_policies (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  policy_uid TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL,
  scope TEXT NOT NULL DEFAULT '',
  version TEXT NOT NULL DEFAULT '1.0',
  status TEXT NOT NULL DEFAULT 'Entwurf',
  owner TEXT NOT NULL DEFAULT '',
  approved_by TEXT NOT NULL DEFAULT '',
  approved_at TEXT,
  review_due TEXT,
  content TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT 'manual',
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS compliance_audits (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  audit_uid TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL,
  framework_id TEXT NOT NULL DEFAULT '',
  scope TEXT NOT NULL DEFAULT '',
  auditor TEXT NOT NULL DEFAULT '',
  started_at TEXT NOT NULL,
  due_at TEXT,
  status TEXT NOT NULL DEFAULT 'Neu',
  conclusion TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  closed_at TEXT
);
CREATE TABLE IF NOT EXISTS audit_findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  finding_uid TEXT NOT NULL UNIQUE,
  audit_id INTEGER NOT NULL,
  control_id TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT 'medium',
  status TEXT NOT NULL DEFAULT 'offen',
  owner TEXT NOT NULL DEFAULT '',
  due_at TEXT,
  evidence_ref TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  closed_at TEXT,
  closure_reason TEXT NOT NULL DEFAULT '',
  FOREIGN KEY(audit_id) REFERENCES compliance_audits(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS remediation_tasks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  task_uid TEXT NOT NULL UNIQUE,
  finding_id INTEGER NOT NULL,
  title TEXT NOT NULL,
  owner TEXT NOT NULL DEFAULT '',
  due_at TEXT,
  status TEXT NOT NULL DEFAULT 'offen',
  priority TEXT NOT NULL DEFAULT 'normal',
  measures TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  completed_at TEXT,
  closure_reason TEXT NOT NULL DEFAULT '',
  FOREIGN KEY(finding_id) REFERENCES audit_findings(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS compliance_monitoring (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  check_uid TEXT NOT NULL UNIQUE,
  control_id TEXT NOT NULL DEFAULT '',
  ts TEXT NOT NULL,
  result TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '',
  metrics TEXT NOT NULL DEFAULT '{}',
  actor TEXT NOT NULL DEFAULT 'system'
);
CREATE INDEX IF NOT EXISTS idx_compliance_monitoring_control ON compliance_monitoring(control_id, ts);
CREATE TABLE IF NOT EXISTS control_crosswalks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  source_control TEXT NOT NULL,
  target_control TEXT NOT NULL,
  relation TEXT NOT NULL,
  rationale TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  UNIQUE(source_control, target_control, relation)
);
CREATE TABLE IF NOT EXISTS compliance_calendar (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_uid TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL,
  event_type TEXT NOT NULL,
  ref_id TEXT NOT NULL DEFAULT '',
  due_at TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'offen',
  owner TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS compliance_reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  report_uid TEXT NOT NULL UNIQUE,
  ts TEXT NOT NULL,
  framework_id TEXT NOT NULL DEFAULT '',
  period_days INTEGER NOT NULL DEFAULT 30,
  format TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  size_bytes INTEGER NOT NULL,
  created_by TEXT NOT NULL DEFAULT 'system'
);
"""


SCHEMA13 = r"""
CREATE TABLE IF NOT EXISTS ai_providers (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  kind TEXT NOT NULL DEFAULT 'openai_compatible',
  base_url TEXT NOT NULL DEFAULT '',
  model TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 0,
  timeout_seconds REAL NOT NULL DEFAULT 10,
  max_tokens INTEGER NOT NULL DEFAULT 1024,
  temperature REAL NOT NULL DEFAULT 0.2,
  secret_encrypted TEXT NOT NULL DEFAULT '',
  secret_configured INTEGER NOT NULL DEFAULT 0,
  verified INTEGER NOT NULL DEFAULT 0,
  last_verified_at TEXT,
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  last_error TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS ai_sessions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  session_uid TEXT NOT NULL UNIQUE,
  user_id INTEGER,
  title TEXT NOT NULL DEFAULT 'Analyse',
  context_type TEXT NOT NULL DEFAULT '',
  context_ref TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  closed_at TEXT
);
CREATE TABLE IF NOT EXISTS ai_messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  message_uid TEXT NOT NULL UNIQUE,
  session_id INTEGER NOT NULL,
  role TEXT NOT NULL,
  content TEXT NOT NULL,
  tool_name TEXT NOT NULL DEFAULT '',
  provider_id TEXT NOT NULL DEFAULT '',
  model TEXT NOT NULL DEFAULT '',
  prompt_hash TEXT NOT NULL DEFAULT '',
  usage TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  FOREIGN KEY(session_id) REFERENCES ai_sessions(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_ai_messages_session ON ai_messages(session_id, id);
CREATE TABLE IF NOT EXISTS ai_tool_calls (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  call_uid TEXT NOT NULL UNIQUE,
  session_id INTEGER NOT NULL,
  tool_name TEXT NOT NULL,
  access_class TEXT NOT NULL,
  input_hash TEXT NOT NULL,
  result_hash TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '',
  approval_uid TEXT NOT NULL DEFAULT '',
  result TEXT NOT NULL DEFAULT '{}',
  requested_by TEXT NOT NULL DEFAULT 'system',
  approved_by TEXT NOT NULL DEFAULT '',
  approved_at TEXT,
  created_at TEXT NOT NULL,
  FOREIGN KEY(session_id) REFERENCES ai_sessions(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS ai_approvals (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  approval_uid TEXT NOT NULL UNIQUE,
  session_id INTEGER NOT NULL,
  tool_name TEXT NOT NULL,
  access_class TEXT NOT NULL,
  payload_hash TEXT NOT NULL,
  rationale TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending',
  requested_by TEXT NOT NULL DEFAULT 'system',
  requester_id INTEGER,
  approver TEXT NOT NULL DEFAULT '',
  approver_id INTEGER,
  decision_reason TEXT NOT NULL DEFAULT '',
  expires_at TEXT NOT NULL,
  decided_at TEXT,
  created_at TEXT NOT NULL,
  FOREIGN KEY(session_id) REFERENCES ai_sessions(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS ai_knowledge_documents (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  doc_uid TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL,
  source_module TEXT NOT NULL DEFAULT 'manual',
  source_ref TEXT NOT NULL DEFAULT '',
  content TEXT NOT NULL,
  chunk_count INTEGER NOT NULL DEFAULT 0,
  sha256 TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1,
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ai_knowledge_chunks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  document_id INTEGER NOT NULL,
  chunk_index INTEGER NOT NULL,
  content TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  UNIQUE(document_id, chunk_index),
  FOREIGN KEY(document_id) REFERENCES ai_knowledge_documents(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS ai_citations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id INTEGER NOT NULL,
  message_id INTEGER,
  document_uid TEXT NOT NULL,
  source_module TEXT NOT NULL DEFAULT 'manual',
  source_ref TEXT NOT NULL DEFAULT '',
  snippet TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  FOREIGN KEY(session_id) REFERENCES ai_sessions(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS ai_injection_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_uid TEXT NOT NULL UNIQUE,
  session_uid TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL,
  pattern TEXT NOT NULL,
  action TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ai_provider_health (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  provider_id TEXT NOT NULL,
  ts TEXT NOT NULL,
  status TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '',
  latency_ms INTEGER NOT NULL DEFAULT 0,
  actor TEXT NOT NULL DEFAULT 'system'
);
CREATE TABLE IF NOT EXISTS ai_settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  updated_by TEXT NOT NULL DEFAULT 'system'
);
"""


# Phase 14 – Command Center: nur Daten, die in P1–P13 nicht vorhanden sind.
# Events, Alerts, Incidents, Aufgaben, Teams, SLA, Benachrichtigungen und
# Integrationen bleiben die einzigen Quellen; hier liegen nur operative
# Zustände, Zuordnungen und Schichtinformationen.
SCHEMA14 = r"""
CREATE TABLE IF NOT EXISTS command_status (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  status TEXT NOT NULL,
  reason TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT 'system',
  actor_id INTEGER,
  ts TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_command_status_ts ON command_status(id DESC);
CREATE TABLE IF NOT EXISTS command_settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL,
  updated_by TEXT NOT NULL DEFAULT 'system'
);
CREATE TABLE IF NOT EXISTS analyst_status (
  user_id INTEGER PRIMARY KEY,
  status TEXT NOT NULL DEFAULT 'unknown',
  note TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL,
  updated_by TEXT NOT NULL DEFAULT 'system',
  FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS analyst_availability (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  starts_at TEXT NOT NULL,
  ends_at TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'available',
  reason TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  created_by TEXT NOT NULL DEFAULT 'system',
  FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
  CHECK(ends_at > starts_at)
);
CREATE INDEX IF NOT EXISTS idx_analyst_availability_user ON analyst_availability(user_id, starts_at, ends_at);
CREATE TABLE IF NOT EXISTS operation_task_dependencies (
  task_id INTEGER NOT NULL,
  depends_on INTEGER NOT NULL,
  created_at TEXT NOT NULL,
  created_by TEXT NOT NULL DEFAULT 'system',
  PRIMARY KEY(task_id, depends_on),
  FOREIGN KEY(task_id) REFERENCES incident_tasks(id) ON DELETE CASCADE,
  FOREIGN KEY(depends_on) REFERENCES incident_tasks(id) ON DELETE CASCADE,
  CHECK(task_id <> depends_on)
);
CREATE INDEX IF NOT EXISTS idx_task_dependencies_depends_on ON operation_task_dependencies(depends_on);
CREATE TABLE IF NOT EXISTS incident_command_roles (
  incident_id INTEGER NOT NULL,
  role TEXT NOT NULL,
  user_id INTEGER NOT NULL,
  assigned_by TEXT NOT NULL DEFAULT 'system',
  assigned_at TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1,
  PRIMARY KEY(incident_id, role),
  FOREIGN KEY(incident_id) REFERENCES incidents(id) ON DELETE CASCADE,
  FOREIGN KEY(user_id) REFERENCES users(id)
);
CREATE INDEX IF NOT EXISTS idx_incident_command_roles_user ON incident_command_roles(user_id, active);
CREATE TABLE IF NOT EXISTS command_notification_routes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_type TEXT NOT NULL,
  role TEXT NOT NULL,
  channels TEXT NOT NULL DEFAULT '["in_app"]',
  active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  created_by TEXT NOT NULL DEFAULT 'system',
  updated_at TEXT NOT NULL,
  UNIQUE(event_type, role)
);
CREATE TABLE IF NOT EXISTS shifts (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  team_id TEXT NOT NULL DEFAULT '',
  starts_at TEXT NOT NULL,
  ends_at TEXT NOT NULL,
  notes TEXT NOT NULL DEFAULT '',
  active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  created_by TEXT NOT NULL DEFAULT 'system',
  CHECK(ends_at > starts_at)
);
CREATE INDEX IF NOT EXISTS idx_shifts_time ON shifts(starts_at, ends_at);
CREATE TABLE IF NOT EXISTS shift_assignments (
  shift_id TEXT NOT NULL,
  user_id INTEGER NOT NULL,
  role TEXT NOT NULL DEFAULT 'member',
  assigned_at TEXT NOT NULL,
  assigned_by TEXT NOT NULL DEFAULT 'system',
  PRIMARY KEY(shift_id, user_id),
  FOREIGN KEY(shift_id) REFERENCES shifts(id) ON DELETE CASCADE,
  FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_shift_assignments_user ON shift_assignments(user_id, shift_id);
CREATE TABLE IF NOT EXISTS shift_handovers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  shift_id TEXT NOT NULL,
  from_user_id INTEGER NOT NULL,
  to_user_id INTEGER NOT NULL,
  summary TEXT NOT NULL DEFAULT '',
  open_items TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'pending',
  created_at TEXT NOT NULL,
  confirmed_at TEXT,
  confirmed_by INTEGER,
  FOREIGN KEY(shift_id) REFERENCES shifts(id) ON DELETE CASCADE,
  FOREIGN KEY(from_user_id) REFERENCES users(id),
  FOREIGN KEY(to_user_id) REFERENCES users(id),
  CHECK(from_user_id <> to_user_id)
);
CREATE INDEX IF NOT EXISTS idx_shift_handovers_shift ON shift_handovers(shift_id, status, id);
"""


# Phase 15 – SOC Quality Assurance. Die Tabellen speichern ausschließlich
# Qualitätsaussagen, Bewertungen und Runner-Ergebnisse. Events, Alerts,
# Incidents, SLA, SOAR, Risk, Governance und Audit bleiben die einzigen
# fachlichen Datenquellen und werden nicht dupliziert.
SCHEMA15 = r"""
CREATE TABLE IF NOT EXISTS quality_snapshots (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scope TEXT NOT NULL,
  key TEXT NOT NULL,
  value REAL,
  details TEXT NOT NULL DEFAULT '{}',
  data_available INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_quality_snapshots_scope ON quality_snapshots(scope, key, created_at);

CREATE TABLE IF NOT EXISTS quality_test_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_uid TEXT NOT NULL UNIQUE,
  profile TEXT NOT NULL,
  command TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'queued',
  requested_by TEXT NOT NULL DEFAULT 'system',
  requested_by_id INTEGER,
  reason TEXT NOT NULL DEFAULT '',
  started_at TEXT NOT NULL,
  finished_at TEXT,
  duration_ms INTEGER,
  exit_code INTEGER,
  stdout TEXT NOT NULL DEFAULT '',
  stderr TEXT NOT NULL DEFAULT '',
  summary TEXT NOT NULL DEFAULT '{}',
  data_dir TEXT NOT NULL DEFAULT '',
  cancel_requested INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_quality_runs_status ON quality_test_runs(status, id DESC);
CREATE INDEX IF NOT EXISTS idx_quality_runs_profile ON quality_test_runs(profile, id DESC);

CREATE TABLE IF NOT EXISTS quality_issues (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  issue_uid TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL DEFAULT 'unknown',
  severity TEXT NOT NULL DEFAULT 'medium',
  status TEXT NOT NULL DEFAULT 'open',
  source_kind TEXT NOT NULL DEFAULT '',
  source_id TEXT NOT NULL DEFAULT '',
  owner TEXT NOT NULL DEFAULT '',
  evidence TEXT NOT NULL DEFAULT '{}',
  recommendation TEXT NOT NULL DEFAULT '',
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  due_at TEXT,
  closed_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_quality_issues_status ON quality_issues(status, severity, id DESC);
CREATE INDEX IF NOT EXISTS idx_quality_issues_source ON quality_issues(source_kind, source_id);

CREATE TABLE IF NOT EXISTS quality_issue_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  issue_id INTEGER NOT NULL,
  event_type TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  old_value TEXT NOT NULL DEFAULT '',
  new_value TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  FOREIGN KEY(issue_id) REFERENCES quality_issues(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_quality_issue_events_issue ON quality_issue_events(issue_id, id);

CREATE TABLE IF NOT EXISTS quality_rcas (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  rca_uid TEXT NOT NULL UNIQUE,
  issue_id INTEGER NOT NULL,
  method TEXT NOT NULL DEFAULT '5_why',
  problem_statement TEXT NOT NULL,
  contributing_factors TEXT NOT NULL DEFAULT '[]',
  root_cause TEXT NOT NULL DEFAULT '',
  corrective_action TEXT NOT NULL DEFAULT '',
  evidence TEXT NOT NULL DEFAULT '{}',
  confidence TEXT NOT NULL DEFAULT 'unknown',
  status TEXT NOT NULL DEFAULT 'draft',
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  reviewed_by TEXT NOT NULL DEFAULT '',
  reviewed_at TEXT,
  FOREIGN KEY(issue_id) REFERENCES quality_issues(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_quality_rcas_issue ON quality_rcas(issue_id, id DESC);

CREATE TABLE IF NOT EXISTS quality_improvements (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  improvement_uid TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  issue_id INTEGER,
  rca_id INTEGER,
  status TEXT NOT NULL DEFAULT 'planned',
  priority TEXT NOT NULL DEFAULT 'medium',
  owner TEXT NOT NULL DEFAULT '',
  success_criteria TEXT NOT NULL DEFAULT '',
  measured_effect TEXT NOT NULL DEFAULT '',
  due_at TEXT,
  started_at TEXT,
  completed_at TEXT,
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY(issue_id) REFERENCES quality_issues(id) ON DELETE SET NULL,
  FOREIGN KEY(rca_id) REFERENCES quality_rcas(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_quality_improvements_status ON quality_improvements(status, priority, id DESC);

CREATE TABLE IF NOT EXISTS quality_changes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  change_uid TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL,
  change_type TEXT NOT NULL DEFAULT 'configuration',
  scope TEXT NOT NULL DEFAULT '',
  risk TEXT NOT NULL DEFAULT 'unknown',
  verification_result TEXT NOT NULL DEFAULT 'unknown',
  rollback_available INTEGER NOT NULL DEFAULT 0,
  improvement_id INTEGER,
  detail TEXT NOT NULL DEFAULT '',
  implemented_at TEXT,
  verified_at TEXT,
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  FOREIGN KEY(improvement_id) REFERENCES quality_improvements(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_quality_changes_time ON quality_changes(created_at, id DESC);

CREATE TABLE IF NOT EXISTS quality_detection_reviews (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  alert_id INTEGER NOT NULL,
  verdict TEXT NOT NULL,
  reason TEXT NOT NULL DEFAULT '',
  proposed_tuning TEXT NOT NULL DEFAULT '',
  reviewer TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  FOREIGN KEY(alert_id) REFERENCES alerts(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_quality_reviews_alert ON quality_detection_reviews(alert_id, id DESC);

CREATE TABLE IF NOT EXISTS quality_slo_targets (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  target_uid TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  metric_key TEXT NOT NULL,
  scope TEXT NOT NULL DEFAULT 'global',
  comparator TEXT NOT NULL DEFAULT 'min',
  target_value REAL NOT NULL,
  window_minutes INTEGER NOT NULL DEFAULT 60,
  enabled INTEGER NOT NULL DEFAULT 1,
  owner TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS quality_slo_evaluations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  target_id INTEGER NOT NULL,
  window_start TEXT NOT NULL,
  window_end TEXT NOT NULL,
  observed_value REAL,
  target_value REAL NOT NULL,
  met INTEGER NOT NULL DEFAULT 0,
  data_available INTEGER NOT NULL DEFAULT 0,
  sample_count INTEGER NOT NULL DEFAULT 0,
  details TEXT NOT NULL DEFAULT '{}',
  evaluated_at TEXT NOT NULL,
  FOREIGN KEY(target_id) REFERENCES quality_slo_targets(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_quality_slo_evals_target ON quality_slo_evaluations(target_id, window_end DESC);

CREATE TABLE IF NOT EXISTS quality_reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  report_uid TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL,
  format TEXT NOT NULL,
  filename TEXT NOT NULL,
  filters TEXT NOT NULL DEFAULT '{}',
  content BLOB,
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_quality_reports_created ON quality_reports(created_at, id DESC);

CREATE TABLE IF NOT EXISTS quality_settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL,
  updated_by TEXT NOT NULL DEFAULT 'system'
);
"""


SCHEMA16 = r"""
CREATE TABLE IF NOT EXISTS p16_mitre_techniques (
  code TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  tactic TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS p16_scenarios (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scenario_uid TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL DEFAULT 'generic',
  difficulty TEXT NOT NULL DEFAULT 'basic',
  mitre TEXT NOT NULL DEFAULT '[]',
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p16_rules (
  rule_id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  conditions TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'medium',
  mitre TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL DEFAULT 'simulation',
  enabled INTEGER NOT NULL DEFAULT 1,
  version INTEGER NOT NULL DEFAULT 1,
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p16_rule_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  rule_id TEXT NOT NULL,
  action TEXT NOT NULL,
  old_value TEXT NOT NULL DEFAULT '',
  new_value TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  FOREIGN KEY(rule_id) REFERENCES p16_rules(rule_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_p16_history_rule ON p16_rule_history(rule_id, id DESC);
CREATE TABLE IF NOT EXISTS p16_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_uid TEXT NOT NULL UNIQUE,
  scenario_id INTEGER NOT NULL,
  scenario_uid TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'queued',
  namespace TEXT NOT NULL UNIQUE,
  seed INTEGER NOT NULL,
  reason TEXT NOT NULL DEFAULT '',
  requested_by TEXT NOT NULL DEFAULT 'system',
  requested_by_id INTEGER,
  started_at TEXT NOT NULL,
  finished_at TEXT,
  summary TEXT NOT NULL DEFAULT '{}',
  egress_enabled INTEGER NOT NULL DEFAULT 0,
  destructive_actions_allowed INTEGER NOT NULL DEFAULT 0,
  simulated_only INTEGER NOT NULL DEFAULT 1,
  cancel_requested INTEGER NOT NULL DEFAULT 0,
  FOREIGN KEY(scenario_id) REFERENCES p16_scenarios(id)
);
CREATE INDEX IF NOT EXISTS idx_p16_runs_status ON p16_runs(status, id DESC);
CREATE TABLE IF NOT EXISTS p16_generated_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id INTEGER NOT NULL,
  event_uid TEXT NOT NULL UNIQUE,
  sequence INTEGER NOT NULL,
  ts TEXT NOT NULL,
  event_type TEXT NOT NULL,
  title TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  source_ip TEXT NOT NULL DEFAULT '',
  target_host TEXT NOT NULL DEFAULT '',
  user_name TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT 'low',
  mitre TEXT NOT NULL DEFAULT '',
  payload TEXT NOT NULL DEFAULT '{}',
  namespace TEXT NOT NULL,
  FOREIGN KEY(run_id) REFERENCES p16_runs(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_p16_events_run ON p16_generated_events(run_id, sequence);
CREATE INDEX IF NOT EXISTS idx_p16_events_type ON p16_generated_events(event_type, ts);
CREATE TABLE IF NOT EXISTS p16_expected_detections (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id INTEGER NOT NULL,
  expectation_uid TEXT NOT NULL UNIQUE,
  rule_id TEXT NOT NULL,
  mitre TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT 'medium',
  window_seconds INTEGER NOT NULL DEFAULT 300,
  rationale TEXT NOT NULL DEFAULT '',
  FOREIGN KEY(run_id) REFERENCES p16_runs(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_p16_expected_run ON p16_expected_detections(run_id, id);
CREATE TABLE IF NOT EXISTS p16_actual_detections (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id INTEGER NOT NULL,
  detection_uid TEXT NOT NULL UNIQUE,
  expectation_id INTEGER,
  event_uid TEXT NOT NULL,
  alert_id INTEGER,
  rule_id TEXT NOT NULL,
  mitre TEXT NOT NULL DEFAULT '',
  detected_at TEXT NOT NULL,
  latency_ms REAL NOT NULL DEFAULT 0,
  alert_generated INTEGER NOT NULL DEFAULT 0,
  reason TEXT NOT NULL DEFAULT '',
  FOREIGN KEY(run_id) REFERENCES p16_runs(id) ON DELETE CASCADE,
  FOREIGN KEY(expectation_id) REFERENCES p16_expected_detections(id) ON DELETE SET NULL,
  FOREIGN KEY(alert_id) REFERENCES alerts(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_p16_actual_run ON p16_actual_detections(run_id, rule_id);
CREATE TABLE IF NOT EXISTS p16_validation_results (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id INTEGER NOT NULL,
  expectation_id INTEGER,
  outcome TEXT NOT NULL,
  rule_id TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  FOREIGN KEY(run_id) REFERENCES p16_runs(id) ON DELETE CASCADE,
  FOREIGN KEY(expectation_id) REFERENCES p16_expected_detections(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_p16_validation_run ON p16_validation_results(run_id, outcome);
CREATE TABLE IF NOT EXISTS p16_validation_metrics (
  run_id INTEGER PRIMARY KEY,
  true_positive INTEGER NOT NULL DEFAULT 0,
  false_positive INTEGER NOT NULL DEFAULT 0,
  false_negative INTEGER NOT NULL DEFAULT 0,
  true_negative INTEGER NOT NULL DEFAULT 0,
  precision REAL,
  recall REAL,
  f1 REAL,
  detection_latency_ms REAL,
  coverage REAL,
  alert_generation_success_rate REAL,
  calculated_at TEXT NOT NULL,
  FOREIGN KEY(run_id) REFERENCES p16_runs(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS p16_settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL,
  updated_by TEXT NOT NULL DEFAULT 'system'
);
CREATE TABLE IF NOT EXISTS p16_audit_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_uid TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL,
  actor TEXT NOT NULL DEFAULT 'system',
  detail TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p16_audit_run ON p16_audit_events(run_uid, id DESC);
"""


SCHEMA17 = r"""
CREATE TABLE IF NOT EXISTS p17_cases (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  case_uid TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  case_type TEXT NOT NULL DEFAULT 'investigation',
  status TEXT NOT NULL DEFAULT 'open',
  priority TEXT NOT NULL DEFAULT 'medium',
  incident_id INTEGER,
  lead TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  closed_at TEXT,
  legal_hold INTEGER NOT NULL DEFAULT 0,
  summary TEXT NOT NULL DEFAULT '{}',
  FOREIGN KEY(incident_id) REFERENCES incidents(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_p17_cases_status ON p17_cases(status, id DESC);
CREATE TABLE IF NOT EXISTS p17_evidence (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  evidence_uid TEXT NOT NULL UNIQUE,
  case_id INTEGER NOT NULL,
  source_type TEXT NOT NULL,
  source_ref TEXT NOT NULL DEFAULT '',
  artifact_type TEXT NOT NULL DEFAULT 'record',
  title TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  acquired_at TEXT NOT NULL,
  acquired_by TEXT NOT NULL DEFAULT 'system',
  acquisition_method TEXT NOT NULL DEFAULT 'record_snapshot',
  hash_sha256 TEXT NOT NULL DEFAULT '',
  hash_algorithm TEXT NOT NULL DEFAULT 'sha-256',
  size_bytes INTEGER NOT NULL DEFAULT 0,
  mime_type TEXT NOT NULL DEFAULT 'application/json',
  storage_path TEXT NOT NULL DEFAULT '',
  original_name TEXT NOT NULL DEFAULT '',
  hash_status TEXT NOT NULL DEFAULT 'unverified',
  verified_at TEXT,
  sealed INTEGER NOT NULL DEFAULT 0,
  legal_hold INTEGER NOT NULL DEFAULT 0,
  payload TEXT NOT NULL DEFAULT '{}',
  FOREIGN KEY(case_id) REFERENCES p17_cases(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_p17_evidence_case ON p17_evidence(case_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_p17_evidence_hash ON p17_evidence(hash_sha256);
CREATE TABLE IF NOT EXISTS p17_custody_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  evidence_id INTEGER NOT NULL,
  case_id INTEGER NOT NULL,
  action TEXT NOT NULL,
  actor TEXT NOT NULL DEFAULT 'system',
  actor_id INTEGER,
  ip TEXT NOT NULL DEFAULT '',
  holder_from TEXT NOT NULL DEFAULT '',
  holder_to TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  hash_before TEXT NOT NULL DEFAULT '',
  hash_after TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  FOREIGN KEY(evidence_id) REFERENCES p17_evidence(id) ON DELETE CASCADE,
  FOREIGN KEY(case_id) REFERENCES p17_cases(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_p17_custody_evidence ON p17_custody_events(evidence_id, id);
CREATE TABLE IF NOT EXISTS p17_verifications (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  evidence_id INTEGER NOT NULL,
  expected_hash TEXT NOT NULL DEFAULT '',
  actual_hash TEXT NOT NULL DEFAULT '',
  outcome TEXT NOT NULL,
  actor TEXT NOT NULL DEFAULT 'system',
  reason TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  FOREIGN KEY(evidence_id) REFERENCES p17_evidence(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_p17_verify_evidence ON p17_verifications(evidence_id, id DESC);
CREATE TABLE IF NOT EXISTS p17_analyses (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  analysis_uid TEXT NOT NULL UNIQUE,
  evidence_id INTEGER NOT NULL,
  case_id INTEGER NOT NULL,
  analysis_type TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'completed',
  parameters TEXT NOT NULL DEFAULT '{}',
  result TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  FOREIGN KEY(evidence_id) REFERENCES p17_evidence(id) ON DELETE CASCADE,
  FOREIGN KEY(case_id) REFERENCES p17_cases(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_p17_analysis_evidence ON p17_analyses(evidence_id, id DESC);
CREATE TABLE IF NOT EXISTS p17_findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  analysis_id INTEGER NOT NULL,
  evidence_id INTEGER NOT NULL,
  case_id INTEGER NOT NULL,
  kind TEXT NOT NULL,
  title TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT 'info',
  created_at TEXT NOT NULL,
  FOREIGN KEY(analysis_id) REFERENCES p17_analyses(id) ON DELETE CASCADE,
  FOREIGN KEY(evidence_id) REFERENCES p17_evidence(id) ON DELETE CASCADE,
  FOREIGN KEY(case_id) REFERENCES p17_cases(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_p17_findings_case ON p17_findings(case_id, id DESC);
CREATE TABLE IF NOT EXISTS p17_artifacts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  artifact_uid TEXT NOT NULL UNIQUE,
  case_id INTEGER NOT NULL,
  evidence_id INTEGER NOT NULL,
  artifact_type TEXT NOT NULL,
  value TEXT NOT NULL,
  source TEXT NOT NULL DEFAULT '',
  first_seen TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  FOREIGN KEY(case_id) REFERENCES p17_cases(id) ON DELETE CASCADE,
  FOREIGN KEY(evidence_id) REFERENCES p17_evidence(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_p17_artifacts_case ON p17_artifacts(case_id, artifact_type);
CREATE INDEX IF NOT EXISTS idx_p17_artifacts_value ON p17_artifacts(value);
CREATE TABLE IF NOT EXISTS p17_timeline (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  case_id INTEGER NOT NULL,
  evidence_id INTEGER,
  ts TEXT NOT NULL,
  source_type TEXT NOT NULL,
  title TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  FOREIGN KEY(case_id) REFERENCES p17_cases(id) ON DELETE CASCADE,
  FOREIGN KEY(evidence_id) REFERENCES p17_evidence(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_p17_timeline_case ON p17_timeline(case_id, ts);
CREATE TABLE IF NOT EXISTS p17_legal_holds (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  hold_uid TEXT NOT NULL UNIQUE,
  case_id INTEGER NOT NULL,
  evidence_id INTEGER,
  reason TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  released_at TEXT,
  release_reason TEXT NOT NULL DEFAULT '',
  FOREIGN KEY(case_id) REFERENCES p17_cases(id) ON DELETE CASCADE,
  FOREIGN KEY(evidence_id) REFERENCES p17_evidence(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_p17_holds_case ON p17_legal_holds(case_id, released_at);
CREATE TABLE IF NOT EXISTS p17_reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  report_uid TEXT NOT NULL UNIQUE,
  case_id INTEGER NOT NULL,
  kind TEXT NOT NULL DEFAULT 'case_report',
  format TEXT NOT NULL DEFAULT 'json',
  content BLOB,
  filename TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  reason TEXT NOT NULL DEFAULT '',
  FOREIGN KEY(case_id) REFERENCES p17_cases(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_p17_reports_case ON p17_reports(case_id, id DESC);
CREATE TABLE IF NOT EXISTS p17_exports (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  export_uid TEXT NOT NULL UNIQUE,
  case_id INTEGER NOT NULL,
  format TEXT NOT NULL DEFAULT 'json',
  content BLOB,
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  reason TEXT NOT NULL DEFAULT '',
  FOREIGN KEY(case_id) REFERENCES p17_cases(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS p17_settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL,
  updated_by TEXT NOT NULL DEFAULT 'system'
);
CREATE TABLE IF NOT EXISTS p17_audit_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  case_uid TEXT NOT NULL DEFAULT '',
  evidence_uid TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL,
  actor TEXT NOT NULL DEFAULT 'system',
  detail TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p17_audit_case ON p17_audit_events(case_uid, id DESC);
"""


SCHEMA18 = r"""
CREATE TABLE IF NOT EXISTS p18_ci (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ci_uid TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  ci_type TEXT NOT NULL,
  asset_id TEXT,
  ip TEXT NOT NULL DEFAULT '',
  environment TEXT NOT NULL DEFAULT 'unknown',
  owner TEXT NOT NULL DEFAULT 'unbekannt',
  criticality TEXT NOT NULL DEFAULT 'unknown',
  status TEXT NOT NULL DEFAULT 'unknown',
  source TEXT NOT NULL DEFAULT 'manual',
  source_ref TEXT NOT NULL DEFAULT '',
  verified INTEGER NOT NULL DEFAULT 0,
  attributes TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY(asset_id) REFERENCES assets(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_p18_ci_type ON p18_ci(ci_type, status);
CREATE INDEX IF NOT EXISTS idx_p18_ci_ip ON p18_ci(ip);
CREATE TABLE IF NOT EXISTS p18_relations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  relation_uid TEXT NOT NULL UNIQUE,
  from_ci INTEGER NOT NULL,
  to_ci INTEGER NOT NULL,
  relation_type TEXT NOT NULL,
  criticality TEXT NOT NULL DEFAULT 'unknown',
  description TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  FOREIGN KEY(from_ci) REFERENCES p18_ci(id) ON DELETE CASCADE,
  FOREIGN KEY(to_ci) REFERENCES p18_ci(id) ON DELETE CASCADE,
  UNIQUE(from_ci,to_ci,relation_type)
);
CREATE INDEX IF NOT EXISTS idx_p18_rel_from ON p18_relations(from_ci);
CREATE TABLE IF NOT EXISTS p18_changes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ci_id INTEGER,
  change_uid TEXT NOT NULL UNIQUE,
  action TEXT NOT NULL,
  field TEXT NOT NULL DEFAULT '',
  old_value TEXT NOT NULL DEFAULT '',
  new_value TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT 'system',
  reason TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  FOREIGN KEY(ci_id) REFERENCES p18_ci(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_p18_changes_ci ON p18_changes(ci_id, id DESC);
CREATE TABLE IF NOT EXISTS p18_attribute_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ci_id INTEGER NOT NULL,
  key TEXT NOT NULL,
  value TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  FOREIGN KEY(ci_id) REFERENCES p18_ci(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS p18_sources (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  source_uid TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  kind TEXT NOT NULL,
  endpoint TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 0,
  verified INTEGER NOT NULL DEFAULT 0,
  last_import_at TEXT,
  last_error TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p18_discovered (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  discovery_uid TEXT NOT NULL UNIQUE,
  source_id INTEGER NOT NULL,
  name TEXT NOT NULL,
  ip TEXT NOT NULL DEFAULT '',
  ci_type TEXT NOT NULL DEFAULT 'unknown',
  os TEXT NOT NULL DEFAULT 'unbekannt',
  ports TEXT NOT NULL DEFAULT '[]',
  evidence TEXT NOT NULL DEFAULT '',
  observed_at TEXT NOT NULL,
  verified INTEGER NOT NULL DEFAULT 0,
  raw TEXT NOT NULL DEFAULT '{}',
  FOREIGN KEY(source_id) REFERENCES p18_sources(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_p18_discovered_ip ON p18_discovered(ip);
CREATE TABLE IF NOT EXISTS p18_exposures (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  exposure_uid TEXT NOT NULL UNIQUE,
  ci_id INTEGER,
  discovered_id INTEGER,
  kind TEXT NOT NULL,
  value TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT 'unknown',
  evidence TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT 'unbekannt',
  verified INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  FOREIGN KEY(ci_id) REFERENCES p18_ci(id) ON DELETE SET NULL,
  FOREIGN KEY(discovered_id) REFERENCES p18_discovered(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_p18_exposures_kind ON p18_exposures(kind);
CREATE TABLE IF NOT EXISTS p18_reconciliation (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ci_id INTEGER,
  discovered_id INTEGER,
  outcome TEXT NOT NULL,
  match_key TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  FOREIGN KEY(ci_id) REFERENCES p18_ci(id) ON DELETE CASCADE,
  FOREIGN KEY(discovered_id) REFERENCES p18_discovered(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS p18_scans (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_uid TEXT NOT NULL UNIQUE,
  source_id INTEGER,
  kind TEXT NOT NULL,
  input TEXT NOT NULL DEFAULT '{}',
  result TEXT NOT NULL DEFAULT '{}',
  actor TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  FOREIGN KEY(source_id) REFERENCES p18_sources(id) ON DELETE SET NULL
);
CREATE TABLE IF NOT EXISTS p18_settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL,
  updated_by TEXT NOT NULL DEFAULT 'system'
);
CREATE TABLE IF NOT EXISTS p18_audit_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ci_uid TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL,
  actor TEXT NOT NULL DEFAULT 'system',
  detail TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p18_audit_ci ON p18_audit_events(ci_uid, id DESC);
"""


SCHEMA19 = r"""
CREATE TABLE IF NOT EXISTS p19_identities (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  snapshot_uid TEXT NOT NULL UNIQUE,
  user_id INTEGER NOT NULL,
  username TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'unknown',
  status TEXT NOT NULL DEFAULT 'unknown',
  risk_score REAL NOT NULL DEFAULT 0,
  risk_level TEXT NOT NULL DEFAULT 'unknown',
  factors TEXT NOT NULL DEFAULT '[]',
  data_quality REAL NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p19_identity_user ON p19_identities(user_id, id DESC);
CREATE TABLE IF NOT EXISTS p19_links (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  link_uid TEXT NOT NULL UNIQUE,
  user_id INTEGER NOT NULL,
  system_type TEXT NOT NULL,
  system_ref TEXT NOT NULL,
  system_name TEXT NOT NULL DEFAULT '',
  access_level TEXT NOT NULL DEFAULT 'unbekannt',
  source TEXT NOT NULL DEFAULT 'manual',
  evidence TEXT NOT NULL DEFAULT '',
  verified INTEGER NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  UNIQUE(user_id, system_type, system_ref)
);
CREATE INDEX IF NOT EXISTS idx_p19_links_user ON p19_links(user_id);
CREATE TABLE IF NOT EXISTS p19_dependencies (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  dependency_uid TEXT NOT NULL UNIQUE,
  from_type TEXT NOT NULL,
  from_ref TEXT NOT NULL,
  to_type TEXT NOT NULL,
  to_ref TEXT NOT NULL,
  relation_type TEXT NOT NULL,
  criticality TEXT NOT NULL DEFAULT 'unknown',
  description TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  UNIQUE(from_type,from_ref,to_type,to_ref,relation_type)
);
CREATE TABLE IF NOT EXISTS p19_findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  finding_uid TEXT NOT NULL UNIQUE,
  category TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'unknown',
  user_id INTEGER,
  username TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL,
  evidence TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'open',
  owner TEXT NOT NULL DEFAULT 'unbekannt',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  resolved_at TEXT,
  resolution_reason TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_p19_findings_status ON p19_findings(status, severity);
CREATE TABLE IF NOT EXISTS p19_reviews (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  review_uid TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL,
  scope TEXT NOT NULL DEFAULT 'all',
  owner TEXT NOT NULL DEFAULT 'unbekannt',
  due_date TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'open',
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  closed_at TEXT
);
CREATE TABLE IF NOT EXISTS p19_review_items (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  review_item_uid TEXT NOT NULL UNIQUE,
  review_id INTEGER NOT NULL,
  user_id INTEGER NOT NULL,
  username TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'unknown',
  decision TEXT NOT NULL DEFAULT 'pending',
  reviewer TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  decided_at TEXT,
  created_at TEXT NOT NULL,
  FOREIGN KEY(review_id) REFERENCES p19_reviews(id) ON DELETE CASCADE,
  UNIQUE(review_id,user_id)
);
CREATE INDEX IF NOT EXISTS idx_p19_review_items_review ON p19_review_items(review_id);
CREATE TABLE IF NOT EXISTS p19_recommendations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  recommendation_uid TEXT NOT NULL UNIQUE,
  finding_uid TEXT NOT NULL DEFAULT '',
  user_id INTEGER,
  action TEXT NOT NULL,
  rationale TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'proposed',
  decided_by TEXT NOT NULL DEFAULT '',
  decided_at TEXT,
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT 'Empfehlung; keine automatische Änderung an P3'
);
CREATE TABLE IF NOT EXISTS p19_risk_snapshots (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  snapshot_uid TEXT NOT NULL UNIQUE,
  user_id INTEGER NOT NULL,
  username TEXT NOT NULL,
  risk_score REAL NOT NULL,
  risk_level TEXT NOT NULL,
  factors TEXT NOT NULL DEFAULT '[]',
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p19_settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL,
  updated_by TEXT NOT NULL DEFAULT 'system'
);
CREATE TABLE IF NOT EXISTS p19_audit_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  object_uid TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL,
  actor TEXT NOT NULL DEFAULT 'system',
  detail TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p19_audit_object ON p19_audit_events(object_uid, id DESC);
"""


SCHEMA20 = r"""
CREATE TABLE IF NOT EXISTS p20_messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  message_uid TEXT NOT NULL UNIQUE,
  source TEXT NOT NULL DEFAULT 'manual',
  source_ref TEXT NOT NULL DEFAULT '',
  received_at TEXT NOT NULL,
  subject TEXT NOT NULL DEFAULT '',
  sender TEXT NOT NULL DEFAULT '',
  sender_domain TEXT NOT NULL DEFAULT '',
  reply_to TEXT NOT NULL DEFAULT '',
  message_id TEXT NOT NULL DEFAULT '',
  recipients TEXT NOT NULL DEFAULT '[]',
  headers TEXT NOT NULL DEFAULT '{}',
  body_text TEXT NOT NULL DEFAULT '',
  body_hash TEXT NOT NULL,
  size_bytes INTEGER NOT NULL DEFAULT 0,
  classification TEXT NOT NULL DEFAULT 'unbekannt',
  risk_score REAL NOT NULL DEFAULT 0,
  risk_level TEXT NOT NULL DEFAULT 'unbekannt',
  verdict TEXT NOT NULL DEFAULT 'unbekannt',
  status TEXT NOT NULL DEFAULT 'new',
  campaign_uid TEXT NOT NULL DEFAULT '',
  event_id INTEGER,
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_p20_message_dedup ON p20_messages(source, body_hash);
CREATE INDEX IF NOT EXISTS idx_p20_message_sender ON p20_messages(sender_domain, received_at);
CREATE INDEX IF NOT EXISTS idx_p20_message_campaign ON p20_messages(campaign_uid);

CREATE TABLE IF NOT EXISTS p20_headers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  message_uid TEXT NOT NULL,
  header_name TEXT NOT NULL,
  header_value TEXT NOT NULL DEFAULT '',
  suspicious INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  FOREIGN KEY(message_uid) REFERENCES p20_messages(message_uid),
  UNIQUE(message_uid, header_name)
);
CREATE INDEX IF NOT EXISTS idx_p20_headers_message ON p20_headers(message_uid);

CREATE TABLE IF NOT EXISTS p20_attachments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  attachment_uid TEXT NOT NULL UNIQUE,
  message_uid TEXT NOT NULL,
  filename TEXT NOT NULL DEFAULT '',
  content_type TEXT NOT NULL DEFAULT '',
  size_bytes INTEGER NOT NULL DEFAULT 0,
  sha256 TEXT NOT NULL DEFAULT '',
  extension TEXT NOT NULL DEFAULT '',
  disposition TEXT NOT NULL DEFAULT '',
  flags TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL,
  FOREIGN KEY(message_uid) REFERENCES p20_messages(message_uid),
  UNIQUE(message_uid, sha256, filename)
);
CREATE INDEX IF NOT EXISTS idx_p20_attachments_hash ON p20_attachments(sha256);

CREATE TABLE IF NOT EXISTS p20_urls (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  url_uid TEXT NOT NULL UNIQUE,
  message_uid TEXT NOT NULL,
  url TEXT NOT NULL,
  host TEXT NOT NULL DEFAULT '',
  scheme TEXT NOT NULL DEFAULT '',
  port TEXT NOT NULL DEFAULT '',
  path_hash TEXT NOT NULL DEFAULT '',
  is_private INTEGER NOT NULL DEFAULT 0,
  is_ip_address INTEGER NOT NULL DEFAULT 0,
  risk_flags TEXT NOT NULL DEFAULT '[]',
  risk_score REAL NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  FOREIGN KEY(message_uid) REFERENCES p20_messages(message_uid),
  UNIQUE(message_uid, url)
);
CREATE INDEX IF NOT EXISTS idx_p20_urls_host ON p20_urls(host);

CREATE TABLE IF NOT EXISTS p20_senders (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sender_key TEXT NOT NULL UNIQUE,
  sender TEXT NOT NULL DEFAULT '',
  domain TEXT NOT NULL DEFAULT '',
  messages INTEGER NOT NULL DEFAULT 0,
  first_seen TEXT,
  last_seen TEXT,
  max_risk REAL NOT NULL DEFAULT 0,
  verdict TEXT NOT NULL DEFAULT 'unbekannt',
  reputation TEXT NOT NULL DEFAULT 'unbekannt',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS p20_recipients (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  recipient TEXT NOT NULL UNIQUE,
  messages INTEGER NOT NULL DEFAULT 0,
  first_seen TEXT,
  last_seen TEXT,
  user_id INTEGER,
  username TEXT NOT NULL DEFAULT '',
  matched_source TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS p20_identity_links (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  message_uid TEXT NOT NULL,
  user_id INTEGER NOT NULL,
  username TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'unbekannt',
  match_source TEXT NOT NULL DEFAULT '',
  address TEXT NOT NULL DEFAULT '',
  confidence TEXT NOT NULL DEFAULT 'unknown',
  risk_level TEXT NOT NULL DEFAULT 'unbekannt',
  created_at TEXT NOT NULL,
  FOREIGN KEY(message_uid) REFERENCES p20_messages(message_uid),
  UNIQUE(message_uid, user_id, match_source)
);
CREATE INDEX IF NOT EXISTS idx_p20_identity_user ON p20_identity_links(user_id);

CREATE TABLE IF NOT EXISTS p20_activity (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  activity_uid TEXT NOT NULL UNIQUE,
  message_uid TEXT NOT NULL,
  url_uid TEXT NOT NULL DEFAULT '',
  user_id INTEGER,
  username TEXT NOT NULL DEFAULT '',
  source_table TEXT NOT NULL,
  source_id TEXT NOT NULL DEFAULT '',
  event_type TEXT NOT NULL DEFAULT '',
  ts TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  FOREIGN KEY(message_uid) REFERENCES p20_messages(message_uid)
);
CREATE INDEX IF NOT EXISTS idx_p20_activity_message ON p20_activity(message_uid, ts);

CREATE TABLE IF NOT EXISTS p20_campaigns (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  campaign_uid TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL DEFAULT '',
  subject_pattern TEXT NOT NULL DEFAULT '',
  sender_domain TEXT NOT NULL DEFAULT '',
  url_host TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'open',
  message_count INTEGER NOT NULL DEFAULT 0,
  first_seen TEXT,
  last_seen TEXT,
  confidence TEXT NOT NULL DEFAULT 'low',
  owner TEXT NOT NULL DEFAULT 'unbekannt',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS p20_campaign_messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  campaign_uid TEXT NOT NULL,
  message_uid TEXT NOT NULL,
  created_at TEXT NOT NULL,
  FOREIGN KEY(campaign_uid) REFERENCES p20_campaigns(campaign_uid),
  FOREIGN KEY(message_uid) REFERENCES p20_messages(message_uid),
  UNIQUE(campaign_uid, message_uid)
);

CREATE TABLE IF NOT EXISTS p20_findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  finding_uid TEXT NOT NULL UNIQUE,
  message_uid TEXT NOT NULL,
  campaign_uid TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'medium',
  title TEXT NOT NULL DEFAULT '',
  evidence TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'open',
  owner TEXT NOT NULL DEFAULT 'unbekannt',
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY(message_uid) REFERENCES p20_messages(message_uid)
);
CREATE INDEX IF NOT EXISTS idx_p20_findings_status ON p20_findings(status, severity);

CREATE TABLE IF NOT EXISTS p20_iocs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ioc_uid TEXT NOT NULL UNIQUE,
  message_uid TEXT NOT NULL,
  ioc_type TEXT NOT NULL,
  value TEXT NOT NULL,
  source TEXT NOT NULL DEFAULT 'message_analysis',
  confidence INTEGER NOT NULL DEFAULT 50,
  status TEXT NOT NULL DEFAULT 'observed',
  created_at TEXT NOT NULL,
  FOREIGN KEY(message_uid) REFERENCES p20_messages(message_uid),
  UNIQUE(message_uid, ioc_type, value)
);

CREATE TABLE IF NOT EXISTS p20_threat_matches (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  match_uid TEXT NOT NULL UNIQUE,
  message_uid TEXT NOT NULL,
  ioc_uid TEXT NOT NULL DEFAULT '',
  ioc_type TEXT NOT NULL DEFAULT '',
  value TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT 'iocs',
  confidence INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  FOREIGN KEY(message_uid) REFERENCES p20_messages(message_uid),
  UNIQUE(message_uid, ioc_type, value, source)
);

CREATE TABLE IF NOT EXISTS p20_injection_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  injection_uid TEXT NOT NULL UNIQUE,
  message_uid TEXT NOT NULL,
  pattern TEXT NOT NULL DEFAULT '',
  snippet TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL DEFAULT 'entfernt',
  created_at TEXT NOT NULL,
  FOREIGN KEY(message_uid) REFERENCES p20_messages(message_uid),
  UNIQUE(message_uid, pattern)
);

CREATE TABLE IF NOT EXISTS p20_response_actions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  action_uid TEXT NOT NULL UNIQUE,
  message_uid TEXT NOT NULL,
  kind TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '',
  dry_run INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'dry_run',
  requested_by TEXT NOT NULL DEFAULT 'system',
  approved_by TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  soar_execution_id INTEGER,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY(message_uid) REFERENCES p20_messages(message_uid)
);
CREATE INDEX IF NOT EXISTS idx_p20_response_message ON p20_response_actions(message_uid);

CREATE TABLE IF NOT EXISTS p20_settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL,
  updated_by TEXT NOT NULL DEFAULT 'system'
);

CREATE TABLE IF NOT EXISTS p20_audit_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  object_uid TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL,
  actor TEXT NOT NULL DEFAULT 'system',
  detail TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p20_audit_object ON p20_audit_events(object_uid, id DESC);
"""

SCHEMA21 = r"""
-- Phase 21: Web Security & Application Protection. OpenAPI-Spezifikationen
-- werden ausschließlich als nicht vertrauenswürdige lokale Dokumente behandelt.
CREATE TABLE IF NOT EXISTS p21_specs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  spec_uid TEXT NOT NULL UNIQUE,
  source TEXT NOT NULL DEFAULT 'manual',
  source_ref TEXT NOT NULL DEFAULT '',
  name TEXT NOT NULL DEFAULT 'unbekannt',
  version TEXT NOT NULL DEFAULT 'unbekannt',
  basename TEXT NOT NULL DEFAULT '',
  spec_hash TEXT NOT NULL,
  spec_bytes INTEGER NOT NULL DEFAULT 0,
  paths_count INTEGER NOT NULL DEFAULT 0,
  endpoint_count INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'imported',
  imported_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  UNIQUE(source, spec_hash)
);

CREATE TABLE IF NOT EXISTS p21_endpoints (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  endpoint_uid TEXT NOT NULL UNIQUE,
  spec_uid TEXT NOT NULL,
  path TEXT NOT NULL,
  host TEXT NOT NULL DEFAULT '',
  method TEXT NOT NULL,
  operation_id TEXT NOT NULL DEFAULT '',
  summary TEXT NOT NULL DEFAULT '',
  tags TEXT NOT NULL DEFAULT '[]',
  auth_required INTEGER NOT NULL DEFAULT 0,
  deprecated INTEGER NOT NULL DEFAULT 0,
  risk_score REAL NOT NULL DEFAULT 0,
  risk_level TEXT NOT NULL DEFAULT 'unbekannt',
  created_at TEXT NOT NULL,
  FOREIGN KEY(spec_uid) REFERENCES p21_specs(spec_uid),
  UNIQUE(spec_uid, method, path)
);
CREATE INDEX IF NOT EXISTS idx_p21_endpoints_spec ON p21_endpoints(spec_uid, risk_level);

CREATE TABLE IF NOT EXISTS p21_parameters (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  param_uid TEXT NOT NULL UNIQUE,
  endpoint_uid TEXT NOT NULL,
  spec_uid TEXT NOT NULL,
  name TEXT NOT NULL DEFAULT '',
  location TEXT NOT NULL DEFAULT '',
  required INTEGER NOT NULL DEFAULT 0,
  schema_type TEXT NOT NULL DEFAULT '',
  example_redacted TEXT NOT NULL DEFAULT '',
  secret_like INTEGER NOT NULL DEFAULT 0,
  risk_score REAL NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  FOREIGN KEY(endpoint_uid) REFERENCES p21_endpoints(endpoint_uid),
  UNIQUE(endpoint_uid, location, name)
);
CREATE INDEX IF NOT EXISTS idx_p21_params_secret ON p21_parameters(secret_like);

CREATE TABLE IF NOT EXISTS p21_secrets (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  secret_uid TEXT NOT NULL UNIQUE,
  endpoint_uid TEXT NOT NULL,
  spec_uid TEXT NOT NULL,
  location TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL DEFAULT '',
  redacted_value TEXT NOT NULL DEFAULT '[REDACTED]',
  fingerprint TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  FOREIGN KEY(endpoint_uid) REFERENCES p21_endpoints(endpoint_uid),
  UNIQUE(endpoint_uid, location, fingerprint)
);

CREATE TABLE IF NOT EXISTS p21_auth_schemes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scheme_uid TEXT NOT NULL UNIQUE,
  spec_uid TEXT NOT NULL,
  name TEXT NOT NULL DEFAULT '',
  scheme_type TEXT NOT NULL DEFAULT '',
  scheme_name TEXT NOT NULL DEFAULT '',
  location TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'unbekannt',
  created_at TEXT NOT NULL,
  FOREIGN KEY(spec_uid) REFERENCES p21_specs(spec_uid),
  UNIQUE(spec_uid, name)
);

CREATE TABLE IF NOT EXISTS p21_headers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  header_uid TEXT NOT NULL UNIQUE,
  spec_uid TEXT NOT NULL,
  endpoint_uid TEXT NOT NULL DEFAULT '',
  name TEXT NOT NULL DEFAULT '',
  value_redacted TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL DEFAULT 'response',
  status TEXT NOT NULL DEFAULT 'unbekannt',
  created_at TEXT NOT NULL,
  FOREIGN KEY(spec_uid) REFERENCES p21_specs(spec_uid),
  UNIQUE(spec_uid, endpoint_uid, name, category)
);

CREATE TABLE IF NOT EXISTS p21_cookies (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  cookie_uid TEXT NOT NULL UNIQUE,
  endpoint_uid TEXT NOT NULL,
  name TEXT NOT NULL DEFAULT '',
  flags TEXT NOT NULL DEFAULT '[]',
  missing_flags TEXT NOT NULL DEFAULT '[]',
  risk_score REAL NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  FOREIGN KEY(endpoint_uid) REFERENCES p21_endpoints(endpoint_uid),
  UNIQUE(endpoint_uid, name)
);

CREATE TABLE IF NOT EXISTS p21_cors (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  cors_uid TEXT NOT NULL UNIQUE,
  spec_uid TEXT NOT NULL,
  endpoint_uid TEXT NOT NULL DEFAULT '',
  origin TEXT NOT NULL DEFAULT '',
  credentials INTEGER NOT NULL DEFAULT 0,
  methods TEXT NOT NULL DEFAULT '',
  risk_score REAL NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  FOREIGN KEY(spec_uid) REFERENCES p21_specs(spec_uid),
  UNIQUE(spec_uid, endpoint_uid, origin)
);

CREATE TABLE IF NOT EXISTS p21_findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  finding_uid TEXT NOT NULL UNIQUE,
  spec_uid TEXT NOT NULL DEFAULT '',
  endpoint_uid TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'medium',
  title TEXT NOT NULL DEFAULT '',
  evidence TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'open',
  owner TEXT NOT NULL DEFAULT 'unbekannt',
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY(endpoint_uid) REFERENCES p21_endpoints(endpoint_uid)
);
CREATE INDEX IF NOT EXISTS idx_p21_findings_status ON p21_findings(status, severity);

CREATE TABLE IF NOT EXISTS p21_vuln_links (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  link_uid TEXT NOT NULL UNIQUE,
  endpoint_uid TEXT NOT NULL,
  vuln_id INTEGER NOT NULL,
  cve TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT 'unbekannt',
  match_source TEXT NOT NULL DEFAULT 'path',
  created_at TEXT NOT NULL,
  FOREIGN KEY(endpoint_uid) REFERENCES p21_endpoints(endpoint_uid),
  UNIQUE(endpoint_uid, vuln_id, match_source)
);

CREATE TABLE IF NOT EXISTS p21_ioc_links (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  link_uid TEXT NOT NULL UNIQUE,
  endpoint_uid TEXT NOT NULL,
  ioc_id INTEGER NOT NULL,
  ioc_type TEXT NOT NULL DEFAULT '',
  value TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT '',
  confidence INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  FOREIGN KEY(endpoint_uid) REFERENCES p21_endpoints(endpoint_uid),
  UNIQUE(endpoint_uid, ioc_id)
);

CREATE TABLE IF NOT EXISTS p21_asset_links (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  link_uid TEXT NOT NULL UNIQUE,
  endpoint_uid TEXT NOT NULL,
  ci_uid TEXT NOT NULL,
  ci_name TEXT NOT NULL DEFAULT '',
  match_source TEXT NOT NULL DEFAULT '',
  verified INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  FOREIGN KEY(endpoint_uid) REFERENCES p21_endpoints(endpoint_uid),
  UNIQUE(endpoint_uid, ci_uid)
);

CREATE TABLE IF NOT EXISTS p21_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_uid TEXT NOT NULL UNIQUE,
  endpoint_uid TEXT NOT NULL,
  spec_uid TEXT NOT NULL,
  event_id INTEGER NOT NULL,
  event_type TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  FOREIGN KEY(endpoint_uid) REFERENCES p21_endpoints(endpoint_uid),
  UNIQUE(endpoint_uid, event_id)
);
CREATE INDEX IF NOT EXISTS idx_p21_events_endpoint ON p21_events(endpoint_uid);

CREATE TABLE IF NOT EXISTS p21_response_actions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  action_uid TEXT NOT NULL UNIQUE,
  endpoint_uid TEXT NOT NULL,
  finding_uid TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '',
  dry_run INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'dry_run',
  requested_by TEXT NOT NULL DEFAULT 'system',
  requested_by_id INTEGER,
  approvals TEXT NOT NULL DEFAULT '[]',
  approved_by TEXT NOT NULL DEFAULT '',
  approved_at TEXT,
  reason TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  soar_execution_id INTEGER,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY(endpoint_uid) REFERENCES p21_endpoints(endpoint_uid)
);
CREATE INDEX IF NOT EXISTS idx_p21_response_status ON p21_response_actions(status);

CREATE TABLE IF NOT EXISTS p21_approvals (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  approval_uid TEXT NOT NULL UNIQUE,
  action_uid TEXT NOT NULL,
  approver TEXT NOT NULL,
  approver_id INTEGER NOT NULL,
  decision TEXT NOT NULL DEFAULT 'approved',
  reason TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  FOREIGN KEY(action_uid) REFERENCES p21_response_actions(action_uid),
  UNIQUE(action_uid, approver_id)
);

CREATE TABLE IF NOT EXISTS p21_settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL,
  updated_by TEXT NOT NULL DEFAULT 'system'
);

CREATE TABLE IF NOT EXISTS p21_audit_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  object_uid TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL,
  actor TEXT NOT NULL DEFAULT 'system',
  detail TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p21_audit_object ON p21_audit_events(object_uid, id DESC);
"""


# Phase 22 – Cloud Security & Cloud Infrastructure Protection.
# Connectoren werden nur vorbereitet und sind nie verifiziert; Inventare stammen
# ausschließlich aus lokalen, nicht vertrauenswürdigen Importen.
SCHEMA22 = r"""
CREATE TABLE IF NOT EXISTS p22_connectors (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  connector_uid TEXT NOT NULL UNIQUE,
  provider TEXT NOT NULL,
  account_ref TEXT NOT NULL DEFAULT '',
  auth_mode TEXT NOT NULL DEFAULT 'unbekannt',
  credential_ref TEXT NOT NULL DEFAULT '',
  credential_fingerprint TEXT NOT NULL DEFAULT '',
  endpoint_hint TEXT NOT NULL DEFAULT '',
  config_status TEXT NOT NULL DEFAULT 'incomplete',
  status TEXT NOT NULL DEFAULT 'prepared_unverified',
  enabled INTEGER NOT NULL DEFAULT 0,
  verified INTEGER NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(provider, account_ref, auth_mode)
);
CREATE INDEX IF NOT EXISTS idx_p22_connectors_provider ON p22_connectors(provider, verified);

CREATE TABLE IF NOT EXISTS p22_inventories (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  inventory_uid TEXT NOT NULL UNIQUE,
  source TEXT NOT NULL DEFAULT 'manual',
  source_ref TEXT NOT NULL DEFAULT '',
  name TEXT NOT NULL DEFAULT 'unbekannt',
  spec_hash TEXT NOT NULL,
  doc_bytes INTEGER NOT NULL DEFAULT 0,
  resources_count INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'imported',
  imported_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  UNIQUE(source, spec_hash)
);

CREATE TABLE IF NOT EXISTS p22_resources (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  resource_uid TEXT NOT NULL UNIQUE,
  inventory_uid TEXT NOT NULL,
  connector_uid TEXT NOT NULL DEFAULT '',
  provider TEXT NOT NULL DEFAULT 'unbekannt',
  account_ref TEXT NOT NULL DEFAULT '',
  resource_type TEXT NOT NULL DEFAULT 'unbekannt',
  name TEXT NOT NULL DEFAULT 'unbekannt',
  region TEXT NOT NULL DEFAULT 'unbekannt',
  resource_id TEXT NOT NULL DEFAULT '',
  risk_score REAL NOT NULL DEFAULT 0,
  risk_level TEXT NOT NULL DEFAULT 'unbekannt',
  verified INTEGER NOT NULL DEFAULT 0,
  attributes TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  FOREIGN KEY(inventory_uid) REFERENCES p22_inventories(inventory_uid),
  UNIQUE(inventory_uid, provider, resource_id, resource_type)
);
CREATE INDEX IF NOT EXISTS idx_p22_resources_risk ON p22_resources(risk_level, risk_score);

CREATE TABLE IF NOT EXISTS p22_services (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  service_uid TEXT NOT NULL UNIQUE,
  resource_uid TEXT NOT NULL,
  service_name TEXT NOT NULL DEFAULT 'unbekannt',
  category TEXT NOT NULL DEFAULT 'unbekannt',
  exposure TEXT NOT NULL DEFAULT 'unbekannt',
  verified INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  FOREIGN KEY(resource_uid) REFERENCES p22_resources(resource_uid),
  UNIQUE(resource_uid, service_name)
);

CREATE TABLE IF NOT EXISTS p22_cloud_identities (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  identity_uid TEXT NOT NULL UNIQUE,
  resource_uid TEXT NOT NULL DEFAULT '',
  provider TEXT NOT NULL DEFAULT 'unbekannt',
  principal_ref TEXT NOT NULL DEFAULT '',
  principal_type TEXT NOT NULL DEFAULT 'unbekannt',
  display_name TEXT NOT NULL DEFAULT 'unbekannt',
  access_level TEXT NOT NULL DEFAULT 'unbekannt',
  source_ref TEXT NOT NULL DEFAULT '',
  verified INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  UNIQUE(provider, principal_ref)
);

CREATE TABLE IF NOT EXISTS p22_permissions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  permission_uid TEXT NOT NULL UNIQUE,
  identity_uid TEXT NOT NULL,
  permission TEXT NOT NULL DEFAULT '',
  scope TEXT NOT NULL DEFAULT '',
  effect TEXT NOT NULL DEFAULT 'unbekannt',
  risk_score REAL NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  FOREIGN KEY(identity_uid) REFERENCES p22_cloud_identities(identity_uid),
  UNIQUE(identity_uid, permission, scope)
);

CREATE TABLE IF NOT EXISTS p22_networks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  network_uid TEXT NOT NULL UNIQUE,
  resource_uid TEXT NOT NULL,
  cidr TEXT NOT NULL DEFAULT '',
  public_access INTEGER NOT NULL DEFAULT 0,
  ports TEXT NOT NULL DEFAULT '',
  protocol TEXT NOT NULL DEFAULT 'unbekannt',
  risk_score REAL NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  FOREIGN KEY(resource_uid) REFERENCES p22_resources(resource_uid),
  UNIQUE(resource_uid, cidr)
);

CREATE TABLE IF NOT EXISTS p22_storages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  storage_uid TEXT NOT NULL UNIQUE,
  resource_uid TEXT NOT NULL,
  bucket_ref TEXT NOT NULL DEFAULT '',
  encryption TEXT NOT NULL DEFAULT 'unbekannt',
  public_access INTEGER NOT NULL DEFAULT 0,
  versioning INTEGER NOT NULL DEFAULT 0,
  risk_score REAL NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  FOREIGN KEY(resource_uid) REFERENCES p22_resources(resource_uid),
  UNIQUE(resource_uid, bucket_ref)
);

CREATE TABLE IF NOT EXISTS p22_encryption (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  encryption_uid TEXT NOT NULL UNIQUE,
  resource_uid TEXT NOT NULL,
  kind TEXT NOT NULL DEFAULT 'unbekannt',
  status TEXT NOT NULL DEFAULT 'unbekannt',
  key_ref TEXT NOT NULL DEFAULT '',
  risk_score REAL NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  FOREIGN KEY(resource_uid) REFERENCES p22_resources(resource_uid),
  UNIQUE(resource_uid, kind)
);

CREATE TABLE IF NOT EXISTS p22_secrets (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  secret_uid TEXT NOT NULL UNIQUE,
  resource_uid TEXT NOT NULL DEFAULT '',
  identity_uid TEXT NOT NULL DEFAULT '',
  location TEXT NOT NULL DEFAULT 'unbekannt',
  kind TEXT NOT NULL DEFAULT 'unbekannt',
  redacted_value TEXT NOT NULL DEFAULT '[REDACTED]',
  fingerprint TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS p22_configs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  config_uid TEXT NOT NULL UNIQUE,
  resource_uid TEXT NOT NULL,
  key TEXT NOT NULL DEFAULT '',
  value_redacted TEXT NOT NULL DEFAULT '[REDACTED]',
  category TEXT NOT NULL DEFAULT 'unbekannt',
  risk_score REAL NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  FOREIGN KEY(resource_uid) REFERENCES p22_resources(resource_uid),
  UNIQUE(resource_uid, key)
);

CREATE TABLE IF NOT EXISTS p22_compliance_links (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  link_uid TEXT NOT NULL UNIQUE,
  resource_uid TEXT NOT NULL,
  control_id TEXT NOT NULL DEFAULT '',
  control_title TEXT NOT NULL DEFAULT 'unbekannt',
  status TEXT NOT NULL DEFAULT 'unbekannt',
  created_at TEXT NOT NULL,
  FOREIGN KEY(resource_uid) REFERENCES p22_resources(resource_uid),
  UNIQUE(resource_uid, control_id)
);

CREATE TABLE IF NOT EXISTS p22_vuln_links (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  link_uid TEXT NOT NULL UNIQUE,
  resource_uid TEXT NOT NULL,
  vuln_id INTEGER NOT NULL,
  cve TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT 'unbekannt',
  match_source TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  FOREIGN KEY(resource_uid) REFERENCES p22_resources(resource_uid),
  UNIQUE(resource_uid, vuln_id, match_source)
);

CREATE TABLE IF NOT EXISTS p22_ioc_links (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  link_uid TEXT NOT NULL UNIQUE,
  resource_uid TEXT NOT NULL,
  ioc_id INTEGER NOT NULL,
  ioc_type TEXT NOT NULL DEFAULT '',
  value TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT '',
  confidence INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  FOREIGN KEY(resource_uid) REFERENCES p22_resources(resource_uid),
  UNIQUE(resource_uid, ioc_id)
);

CREATE TABLE IF NOT EXISTS p22_asset_links (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  link_uid TEXT NOT NULL UNIQUE,
  resource_uid TEXT NOT NULL,
  ci_uid TEXT NOT NULL DEFAULT '',
  ci_name TEXT NOT NULL DEFAULT '',
  match_source TEXT NOT NULL DEFAULT '',
  verified INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  FOREIGN KEY(resource_uid) REFERENCES p22_resources(resource_uid),
  UNIQUE(resource_uid, ci_uid, match_source)
);

CREATE TABLE IF NOT EXISTS p22_risk_links (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  link_uid TEXT NOT NULL UNIQUE,
  resource_uid TEXT NOT NULL,
  assessment_id INTEGER NOT NULL,
  level TEXT NOT NULL DEFAULT 'unbekannt',
  score REAL NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  FOREIGN KEY(resource_uid) REFERENCES p22_resources(resource_uid),
  UNIQUE(resource_uid, assessment_id)
);

CREATE TABLE IF NOT EXISTS p22_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_uid TEXT NOT NULL UNIQUE,
  resource_uid TEXT NOT NULL,
  event_id INTEGER NOT NULL,
  severity TEXT NOT NULL DEFAULT 'unbekannt',
  title TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  FOREIGN KEY(resource_uid) REFERENCES p22_resources(resource_uid),
  UNIQUE(resource_uid, event_uid)
);

CREATE TABLE IF NOT EXISTS p22_findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  finding_uid TEXT NOT NULL UNIQUE,
  resource_uid TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT 'unbekannt',
  title TEXT NOT NULL DEFAULT '',
  evidence TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'open',
  owner TEXT NOT NULL DEFAULT 'unbekannt',
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS p22_response_actions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  action_uid TEXT NOT NULL UNIQUE,
  resource_uid TEXT NOT NULL,
  kind TEXT NOT NULL DEFAULT '',
  target TEXT NOT NULL DEFAULT '',
  dry_run INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'pending_approval',
  requested_by TEXT NOT NULL DEFAULT '',
  requested_by_id INTEGER,
  approvals TEXT NOT NULL DEFAULT '[]',
  approved_by TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY(resource_uid) REFERENCES p22_resources(resource_uid)
);

CREATE TABLE IF NOT EXISTS p22_approvals (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  approval_uid TEXT NOT NULL UNIQUE,
  action_uid TEXT NOT NULL,
  approver TEXT NOT NULL DEFAULT '',
  approver_id INTEGER NOT NULL,
  decision TEXT NOT NULL DEFAULT 'approved',
  reason TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  FOREIGN KEY(action_uid) REFERENCES p22_response_actions(action_uid)
);

CREATE TABLE IF NOT EXISTS p22_settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL,
  updated_by TEXT NOT NULL DEFAULT 'system'
);

CREATE TABLE IF NOT EXISTS p22_audit_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  object_uid TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p22_audit_object ON p22_audit_events(object_uid, id DESC);
"""

# Phase 22 Erweiterung: Provider-/Kontoverwaltung, CSPM-Regelkreislauf,
# Container/Kubernetes/Workload-Details, Investigations, Connector-Health,
# AI/TI-Belege und Berichte. Bleibt additiv und idempotent.
SCHEMA23 = r"""
CREATE TABLE IF NOT EXISTS p22_providers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  provider_uid TEXT NOT NULL UNIQUE,
  provider TEXT NOT NULL UNIQUE,
  display_name TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'prepared_unverified',
  config_status TEXT NOT NULL DEFAULT 'prepared_unverified',
  capabilities TEXT NOT NULL DEFAULT '[]',
  verified INTEGER NOT NULL DEFAULT 0,
  enabled INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS p22_accounts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  account_uid TEXT NOT NULL UNIQUE,
  provider TEXT NOT NULL,
  account_ref TEXT NOT NULL DEFAULT '',
  subscription_ref TEXT NOT NULL DEFAULT '',
  project_ref TEXT NOT NULL DEFAULT '',
  org_ref TEXT NOT NULL DEFAULT '',
  tenant_ref TEXT NOT NULL DEFAULT '',
  name TEXT NOT NULL DEFAULT 'unbekannt',
  owner TEXT NOT NULL DEFAULT 'unbekannt',
  tech_contact TEXT NOT NULL DEFAULT 'unbekannt',
  criticality TEXT NOT NULL DEFAULT 'unbekannt',
  regions TEXT NOT NULL DEFAULT '[]',
  permission_scope TEXT NOT NULL DEFAULT 'unbekannt',
  connection_status TEXT NOT NULL DEFAULT 'prepared_unverified',
  last_sync TEXT,
  last_security_check TEXT,
  source TEXT NOT NULL DEFAULT 'lokales Inventar',
  verified INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(provider, account_ref)
);
CREATE INDEX IF NOT EXISTS idx_p22_accounts_provider ON p22_accounts(provider, verified);

CREATE TABLE IF NOT EXISTS p22_organizations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  org_uid TEXT NOT NULL UNIQUE,
  provider TEXT NOT NULL,
  org_ref TEXT NOT NULL,
  parent_ref TEXT NOT NULL DEFAULT '',
  name TEXT NOT NULL DEFAULT 'unbekannt',
  source TEXT NOT NULL DEFAULT 'lokales Inventar',
  verified INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  UNIQUE(provider, org_ref)
);

CREATE TABLE IF NOT EXISTS p22_subscriptions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  subscription_uid TEXT NOT NULL UNIQUE,
  provider TEXT NOT NULL,
  subscription_ref TEXT NOT NULL,
  account_uid TEXT NOT NULL DEFAULT '',
  name TEXT NOT NULL DEFAULT 'unbekannt',
  source TEXT NOT NULL DEFAULT 'lokales Inventar',
  verified INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  UNIQUE(provider, subscription_ref)
);

CREATE TABLE IF NOT EXISTS p22_projects (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_uid TEXT NOT NULL UNIQUE,
  provider TEXT NOT NULL,
  project_ref TEXT NOT NULL,
  account_uid TEXT NOT NULL DEFAULT '',
  name TEXT NOT NULL DEFAULT 'unbekannt',
  source TEXT NOT NULL DEFAULT 'lokales Inventar',
  verified INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  UNIQUE(provider, project_ref)
);

CREATE TABLE IF NOT EXISTS p22_regions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  region_uid TEXT NOT NULL UNIQUE,
  provider TEXT NOT NULL,
  account_ref TEXT NOT NULL DEFAULT '',
  region TEXT NOT NULL,
  source TEXT NOT NULL DEFAULT 'lokales Inventar',
  verified INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  UNIQUE(provider, account_ref, region)
);

CREATE TABLE IF NOT EXISTS p22_resource_relationships (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  rel_uid TEXT NOT NULL UNIQUE,
  resource_uid TEXT NOT NULL,
  target_type TEXT NOT NULL DEFAULT 'unbekannt',
  target_ref TEXT NOT NULL DEFAULT '',
  relation TEXT NOT NULL DEFAULT 'associated_with',
  source TEXT NOT NULL DEFAULT 'lokales Inventar',
  created_at TEXT NOT NULL,
  UNIQUE(resource_uid, target_type, target_ref, relation)
);

CREATE TABLE IF NOT EXISTS p22_containers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  container_uid TEXT NOT NULL UNIQUE,
  resource_uid TEXT NOT NULL DEFAULT '',
  cluster_uid TEXT NOT NULL DEFAULT '',
  name TEXT NOT NULL DEFAULT 'unbekannt',
  container_id TEXT NOT NULL DEFAULT '',
  image_ref TEXT NOT NULL DEFAULT '',
  host TEXT NOT NULL DEFAULT 'unbekannt',
  runtime TEXT NOT NULL DEFAULT 'unbekannt',
  application TEXT NOT NULL DEFAULT 'unbekannt',
  environment TEXT NOT NULL DEFAULT 'unbekannt',
  status TEXT NOT NULL DEFAULT 'unbekannt',
  criticality TEXT NOT NULL DEFAULT 'unbekannt',
  privileged INTEGER NOT NULL DEFAULT 0,
  root_user INTEGER NOT NULL DEFAULT 0,
  source TEXT NOT NULL DEFAULT 'lokales Inventar',
  verified INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  UNIQUE(resource_uid, name, container_id)
);

CREATE TABLE IF NOT EXISTS p22_images (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  image_uid TEXT NOT NULL UNIQUE,
  resource_uid TEXT NOT NULL DEFAULT '',
  container_uid TEXT NOT NULL DEFAULT '',
  registry TEXT NOT NULL DEFAULT 'unbekannt',
  name TEXT NOT NULL DEFAULT 'unbekannt',
  tag TEXT NOT NULL DEFAULT 'unbekannt',
  digest TEXT NOT NULL DEFAULT '',
  base_image TEXT NOT NULL DEFAULT 'unbekannt',
  cves TEXT NOT NULL DEFAULT '[]',
  signature TEXT NOT NULL DEFAULT 'unbekannt',
  origin TEXT NOT NULL DEFAULT 'unbekannt',
  source TEXT NOT NULL DEFAULT 'lokales Inventar',
  verified INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  UNIQUE(resource_uid, name, tag)
);

CREATE TABLE IF NOT EXISTS p22_container_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_uid TEXT NOT NULL UNIQUE,
  resource_uid TEXT NOT NULL DEFAULT '',
  container_uid TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL DEFAULT 'unbekannt',
  detail TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT 'unbekannt',
  source TEXT NOT NULL DEFAULT 'lokales Inventar',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS p22_k8s_clusters (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  cluster_uid TEXT NOT NULL UNIQUE,
  resource_uid TEXT NOT NULL DEFAULT '',
  provider TEXT NOT NULL DEFAULT 'unbekannt',
  account_ref TEXT NOT NULL DEFAULT '',
  name TEXT NOT NULL DEFAULT 'unbekannt',
  region TEXT NOT NULL DEFAULT 'unbekannt',
  version TEXT NOT NULL DEFAULT 'unbekannt',
  status TEXT NOT NULL DEFAULT 'unbekannt',
  api_exposure TEXT NOT NULL DEFAULT 'unbekannt',
  integration TEXT NOT NULL DEFAULT 'unbekannt',
  source TEXT NOT NULL DEFAULT 'lokales Inventar',
  verified INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS p22_k8s_resources (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  k8s_uid TEXT NOT NULL UNIQUE,
  cluster_uid TEXT NOT NULL,
  kind TEXT NOT NULL DEFAULT 'unbekannt',
  namespace TEXT NOT NULL DEFAULT 'unbekannt',
  name TEXT NOT NULL DEFAULT 'unbekannt',
  privileged INTEGER NOT NULL DEFAULT 0,
  host_network INTEGER NOT NULL DEFAULT 0,
  host_pid INTEGER NOT NULL DEFAULT 0,
  host_path INTEGER NOT NULL DEFAULT 0,
  network_policy INTEGER NOT NULL DEFAULT 0,
  rbac_risk INTEGER NOT NULL DEFAULT 0,
  image_policy INTEGER NOT NULL DEFAULT 0,
  limits INTEGER NOT NULL DEFAULT 0,
  source TEXT NOT NULL DEFAULT 'lokales Inventar',
  created_at TEXT NOT NULL,
  UNIQUE(cluster_uid, kind, namespace, name)
);

CREATE TABLE IF NOT EXISTS p22_k8s_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_uid TEXT NOT NULL UNIQUE,
  cluster_uid TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL DEFAULT 'unbekannt',
  detail TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT 'unbekannt',
  source TEXT NOT NULL DEFAULT 'lokales Inventar',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS p22_workloads (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  workload_uid TEXT NOT NULL UNIQUE,
  resource_uid TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL DEFAULT 'unbekannt',
  name TEXT NOT NULL DEFAULT 'unbekannt',
  runtime TEXT NOT NULL DEFAULT 'unbekannt',
  status TEXT NOT NULL DEFAULT 'unbekannt',
  process_anomaly INTEGER NOT NULL DEFAULT 0,
  network_anomaly INTEGER NOT NULL DEFAULT 0,
  config_change INTEGER NOT NULL DEFAULT 0,
  known_vulnerability INTEGER NOT NULL DEFAULT 0,
  source TEXT NOT NULL DEFAULT 'lokales Inventar',
  created_at TEXT NOT NULL,
  UNIQUE(resource_uid, name, kind)
);

CREATE TABLE IF NOT EXISTS p22_activity (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  activity_uid TEXT NOT NULL UNIQUE,
  ts TEXT NOT NULL,
  provider TEXT NOT NULL DEFAULT 'unbekannt',
  account_ref TEXT NOT NULL DEFAULT '',
  region TEXT NOT NULL DEFAULT 'unbekannt',
  resource_uid TEXT NOT NULL DEFAULT '',
  resource_type TEXT NOT NULL DEFAULT 'unbekannt',
  principal TEXT NOT NULL DEFAULT 'unbekannt',
  action TEXT NOT NULL DEFAULT 'unbekannt',
  src_ip TEXT NOT NULL DEFAULT '',
  result TEXT NOT NULL DEFAULT 'unbekannt',
  severity TEXT NOT NULL DEFAULT 'unbekannt',
  rule_id TEXT NOT NULL DEFAULT '',
  alert_uid TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT 'lokales Inventar',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p22_activity_ts ON p22_activity(ts DESC);

CREATE TABLE IF NOT EXISTS p22_cspm_rules (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  rule_uid TEXT NOT NULL UNIQUE,
  rule_id TEXT NOT NULL UNIQUE,
  version INTEGER NOT NULL DEFAULT 1,
  title TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT 'medium',
  framework TEXT NOT NULL DEFAULT '',
  control_id TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1,
  conditions TEXT NOT NULL DEFAULT '{}',
  remediation TEXT NOT NULL DEFAULT '',
  mitre TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  updated_by TEXT NOT NULL DEFAULT 'system'
);

CREATE TABLE IF NOT EXISTS p22_cspm_results (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  result_uid TEXT NOT NULL UNIQUE,
  rule_id TEXT NOT NULL,
  rule_version INTEGER NOT NULL DEFAULT 1,
  resource_uid TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'unknown',
  severity TEXT NOT NULL DEFAULT 'unbekannt',
  evidence TEXT NOT NULL DEFAULT '',
  exception_id TEXT NOT NULL DEFAULT '',
  checked_at TEXT NOT NULL,
  UNIQUE(rule_id, rule_version, resource_uid)
);
CREATE INDEX IF NOT EXISTS idx_p22_cspm_results_resource ON p22_cspm_results(resource_uid, status);

CREATE TABLE IF NOT EXISTS p22_cspm_exceptions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  exception_uid TEXT NOT NULL UNIQUE,
  rule_id TEXT NOT NULL,
  resource_uid TEXT NOT NULL,
  reason TEXT NOT NULL DEFAULT '',
  owner TEXT NOT NULL DEFAULT 'unbekannt',
  expires_at TEXT,
  status TEXT NOT NULL DEFAULT 'active',
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  UNIQUE(rule_id, resource_uid)
);

CREATE TABLE IF NOT EXISTS p22_cspm_rule_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  history_uid TEXT NOT NULL UNIQUE,
  rule_id TEXT NOT NULL,
  version INTEGER NOT NULL DEFAULT 1,
  action TEXT NOT NULL DEFAULT '',
  old TEXT NOT NULL DEFAULT '{}',
  new TEXT NOT NULL DEFAULT '{}',
  reason TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS p22_cspm_rule_tests (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  test_uid TEXT NOT NULL UNIQUE,
  rule_id TEXT NOT NULL,
  sample TEXT NOT NULL DEFAULT '{}',
  expected TEXT NOT NULL DEFAULT 'fail',
  actual TEXT NOT NULL DEFAULT 'unknown',
  passed INTEGER NOT NULL DEFAULT 0,
  actor TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS p22_remediations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  remediation_uid TEXT NOT NULL UNIQUE,
  finding_uid TEXT NOT NULL,
  owner TEXT NOT NULL DEFAULT 'unbekannt',
  due_at TEXT,
  status TEXT NOT NULL DEFAULT 'open',
  evidence TEXT NOT NULL DEFAULT '',
  retest_result TEXT NOT NULL DEFAULT 'unbekannt',
  retested_at TEXT,
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(finding_uid)
);

CREATE TABLE IF NOT EXISTS p22_investigations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  investigation_uid TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL DEFAULT '',
  incident_uid TEXT NOT NULL DEFAULT '',
  incident_id INTEGER,
  resource_uid TEXT NOT NULL DEFAULT '',
  finding_uid TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'open',
  owner TEXT NOT NULL DEFAULT 'unbekannt',
  summary TEXT NOT NULL DEFAULT '',
  evidence TEXT NOT NULL DEFAULT '[]',
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS p22_investigation_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_uid TEXT NOT NULL UNIQUE,
  investigation_uid TEXT NOT NULL,
  ts TEXT NOT NULL,
  kind TEXT NOT NULL DEFAULT 'note',
  detail TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS p22_connector_syncs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sync_uid TEXT NOT NULL UNIQUE,
  connector_uid TEXT NOT NULL DEFAULT '',
  started_at TEXT NOT NULL,
  finished_at TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'prepared_unverified',
  mode TEXT NOT NULL DEFAULT 'local_import',
  items INTEGER NOT NULL DEFAULT 0,
  error_count INTEGER NOT NULL DEFAULT 0,
  quota_remaining TEXT NOT NULL DEFAULT 'unbekannt',
  rate_limit_status TEXT NOT NULL DEFAULT 'nicht angefragt',
  retry_count INTEGER NOT NULL DEFAULT 0,
  detail TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT 'lokales Inventar'
);

CREATE TABLE IF NOT EXISTS p22_connector_health (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  health_uid TEXT NOT NULL UNIQUE,
  connector_uid TEXT NOT NULL,
  ts TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'prepared_unverified',
  auth_status TEXT NOT NULL DEFAULT 'unbekannt',
  last_success TEXT,
  failed_calls INTEGER NOT NULL DEFAULT 0,
  permission_errors INTEGER NOT NULL DEFAULT 0,
  quota_remaining TEXT NOT NULL DEFAULT 'unbekannt',
  rate_limit_status TEXT NOT NULL DEFAULT 'nicht angefragt',
  detail TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS p22_connector_tests (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  test_uid TEXT NOT NULL UNIQUE,
  connector_uid TEXT NOT NULL,
  ts TEXT NOT NULL,
  result TEXT NOT NULL DEFAULT 'not_performed',
  detail TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT 'system'
);

CREATE TABLE IF NOT EXISTS p22_ti_enrichments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  enrichment_uid TEXT NOT NULL UNIQUE,
  resource_uid TEXT NOT NULL DEFAULT '',
  indicator TEXT NOT NULL DEFAULT '',
  indicator_type TEXT NOT NULL DEFAULT 'unbekannt',
  source TEXT NOT NULL DEFAULT 'unbekannt',
  source_type TEXT NOT NULL DEFAULT 'local_stix',
  confidence INTEGER NOT NULL DEFAULT 0,
  observed_at TEXT NOT NULL DEFAULT '',
  mitre TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  UNIQUE(resource_uid, indicator, source)
);

CREATE TABLE IF NOT EXISTS p22_ai_analyses (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  analysis_uid TEXT NOT NULL UNIQUE,
  resource_uid TEXT NOT NULL DEFAULT '',
  question TEXT NOT NULL DEFAULT '',
  answer TEXT NOT NULL DEFAULT '',
  citations TEXT NOT NULL DEFAULT '[]',
  mode TEXT NOT NULL DEFAULT 'local_deterministic',
  provider_status TEXT NOT NULL DEFAULT 'not_configured',
  injection_flags TEXT NOT NULL DEFAULT '[]',
  actor TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS p22_reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  report_uid TEXT NOT NULL UNIQUE,
  report_type TEXT NOT NULL,
  format TEXT NOT NULL,
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  method TEXT NOT NULL DEFAULT '',
  sources TEXT NOT NULL DEFAULT '[]',
  rows INTEGER NOT NULL DEFAULT 0,
  bytes INTEGER NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p22_reports_type ON p22_reports(report_type, id DESC);
"""

# P24: additiv zu Schema 23. Keine vorhandene Tabelle wird verändert.
SCHEMA24 = r"""
CREATE TABLE IF NOT EXISTS p24_settings (
  key TEXT PRIMARY KEY, value TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL, updated_by TEXT NOT NULL DEFAULT 'system'
);
CREATE TABLE IF NOT EXISTS p24_audit_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  object_uid TEXT NOT NULL DEFAULT '', action TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT 'system', detail TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p24_audit_object ON p24_audit_events(object_uid, id DESC);

CREATE TABLE IF NOT EXISTS p24_sources (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  source_uid TEXT NOT NULL UNIQUE, name TEXT NOT NULL DEFAULT 'unbekannt',
  kind TEXT NOT NULL DEFAULT 'lokales Inventar', location TEXT NOT NULL DEFAULT 'unbekannt',
  owner TEXT NOT NULL DEFAULT 'unbekannt', scope TEXT NOT NULL DEFAULT 'unbekannt',
  connector_uid TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'prepared_unverified',
  connection_status TEXT NOT NULL DEFAULT 'not_connected',
  classification TEXT NOT NULL DEFAULT 'unbekannt', purpose TEXT NOT NULL DEFAULT 'unbekannt',
  verified INTEGER NOT NULL DEFAULT 0, enabled INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p24_owners (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  owner_uid TEXT NOT NULL UNIQUE, name TEXT NOT NULL DEFAULT 'unbekannt',
  organization TEXT NOT NULL DEFAULT 'unbekannt', role TEXT NOT NULL DEFAULT 'unbekannt',
  contact_ref TEXT NOT NULL DEFAULT '', responsibility TEXT NOT NULL DEFAULT 'unbekannt',
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p24_assets (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  asset_uid TEXT NOT NULL UNIQUE, name TEXT NOT NULL DEFAULT 'unbekannt',
  description TEXT NOT NULL DEFAULT '', source_uid TEXT NOT NULL DEFAULT '',
  source_type TEXT NOT NULL DEFAULT 'unbekannt', location TEXT NOT NULL DEFAULT 'unbekannt',
  system_ref TEXT NOT NULL DEFAULT '', owner TEXT NOT NULL DEFAULT 'unbekannt',
  owner_uid TEXT NOT NULL DEFAULT '', organization TEXT NOT NULL DEFAULT 'unbekannt',
  classification TEXT NOT NULL DEFAULT 'unbekannt',
  criticality TEXT NOT NULL DEFAULT 'unbekannt', purpose TEXT NOT NULL DEFAULT 'unbekannt',
  access_control TEXT NOT NULL DEFAULT 'unbekannt', encryption TEXT NOT NULL DEFAULT 'unbekannt',
  public_access INTEGER NOT NULL DEFAULT 0, size_bytes INTEGER NOT NULL DEFAULT 0,
  attributes TEXT NOT NULL DEFAULT '{}', tags TEXT NOT NULL DEFAULT '[]',
  data_types TEXT NOT NULL DEFAULT '[]', risk_score INTEGER NOT NULL DEFAULT 0,
  risk_level TEXT NOT NULL DEFAULT 'unbekannt', status TEXT NOT NULL DEFAULT 'discovered',
  last_detected TEXT NOT NULL DEFAULT '', last_changed TEXT NOT NULL DEFAULT '',
  inventory_uid TEXT NOT NULL DEFAULT '', verified INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p24_assets_class ON p24_assets(classification, risk_level);
CREATE INDEX IF NOT EXISTS idx_p24_assets_source ON p24_assets(source_uid, id DESC);
CREATE TABLE IF NOT EXISTS p24_classifications (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  classification_uid TEXT NOT NULL UNIQUE, code TEXT NOT NULL UNIQUE,
  label TEXT NOT NULL DEFAULT '', rank INTEGER NOT NULL DEFAULT 0,
  custom INTEGER NOT NULL DEFAULT 0, enabled INTEGER NOT NULL DEFAULT 1,
  description TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p24_classification_rules (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  rule_uid TEXT NOT NULL UNIQUE, rule_id TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1,
  title TEXT NOT NULL DEFAULT '', category TEXT NOT NULL DEFAULT '',
  method TEXT NOT NULL DEFAULT 'rule', pattern TEXT NOT NULL DEFAULT '',
  classification TEXT NOT NULL DEFAULT 'confidential', confidence INTEGER NOT NULL DEFAULT 60,
  enabled INTEGER NOT NULL DEFAULT 1, created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
  UNIQUE(rule_id, version)
);
CREATE TABLE IF NOT EXISTS p24_reviews (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  review_uid TEXT NOT NULL UNIQUE, finding_uid TEXT NOT NULL DEFAULT '',
  asset_uid TEXT NOT NULL DEFAULT '', decision TEXT NOT NULL DEFAULT 'pending',
  corrected_classification TEXT NOT NULL DEFAULT '', false_positive INTEGER NOT NULL DEFAULT 0,
  exception_reason TEXT NOT NULL DEFAULT '', reviewer TEXT NOT NULL DEFAULT 'system',
  reason TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p24_findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  finding_uid TEXT NOT NULL UNIQUE, asset_uid TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL DEFAULT '', data_type TEXT NOT NULL DEFAULT '',
  classification TEXT NOT NULL DEFAULT 'unbekannt', method TEXT NOT NULL DEFAULT 'rule',
  rule_id TEXT NOT NULL DEFAULT '', rule_version INTEGER NOT NULL DEFAULT 1,
  confidence INTEGER NOT NULL DEFAULT 0, evidence TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'open', false_positive INTEGER NOT NULL DEFAULT 0,
  reviewed_by TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p24_findings_status ON p24_findings(status, classification);
CREATE TABLE IF NOT EXISTS p24_discovery_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_uid TEXT NOT NULL UNIQUE, source_uid TEXT NOT NULL DEFAULT '',
  asset_uid TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL DEFAULT 'unbekannt',
  detail TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'new',
  actor TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p24_dlp_policies (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  policy_uid TEXT NOT NULL UNIQUE, policy_id TEXT NOT NULL UNIQUE,
  version INTEGER NOT NULL DEFAULT 1, title TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '', classification TEXT NOT NULL DEFAULT 'confidential',
  channels TEXT NOT NULL DEFAULT '[]', destination_categories TEXT NOT NULL DEFAULT '[]',
  condition TEXT NOT NULL DEFAULT '{}', action TEXT NOT NULL DEFAULT 'alert',
  severity TEXT NOT NULL DEFAULT 'medium', priority INTEGER NOT NULL DEFAULT 100,
  enabled INTEGER NOT NULL DEFAULT 1, mode TEXT NOT NULL DEFAULT 'test',
  owner TEXT NOT NULL DEFAULT 'unbekannt', created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p24_policy_versions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  policy_id TEXT NOT NULL, version INTEGER NOT NULL, snapshot TEXT NOT NULL DEFAULT '{}',
  changed_by TEXT NOT NULL DEFAULT 'system', reason TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL, UNIQUE(policy_id, version)
);
CREATE TABLE IF NOT EXISTS p24_policy_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  policy_id TEXT NOT NULL DEFAULT '', action TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT 'system', detail TEXT NOT NULL DEFAULT '{}',
  reason TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p24_policy_exceptions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  exception_uid TEXT NOT NULL UNIQUE, policy_id TEXT NOT NULL DEFAULT '',
  asset_uid TEXT NOT NULL DEFAULT '', user_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '', owner TEXT NOT NULL DEFAULT 'unbekannt',
  expires_at TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'active',
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p24_access_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_uid TEXT NOT NULL UNIQUE, asset_uid TEXT NOT NULL DEFAULT '',
  source_uid TEXT NOT NULL DEFAULT '', user_ref TEXT NOT NULL DEFAULT 'unbekannt',
  service_account INTEGER NOT NULL DEFAULT 0, method TEXT NOT NULL DEFAULT 'unbekannt',
  ts TEXT NOT NULL DEFAULT '', result TEXT NOT NULL DEFAULT 'unbekannt',
  permission_status TEXT NOT NULL DEFAULT 'unbekannt', bytes INTEGER NOT NULL DEFAULT 0,
  origin TEXT NOT NULL DEFAULT 'unbekannt', classification TEXT NOT NULL DEFAULT 'unbekannt',
  correlation_id TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p24_access_user ON p24_access_events(user_ref, ts);
CREATE TABLE IF NOT EXISTS p24_transfer_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_uid TEXT NOT NULL UNIQUE, asset_uid TEXT NOT NULL DEFAULT '',
  source_uid TEXT NOT NULL DEFAULT '', user_ref TEXT NOT NULL DEFAULT 'unbekannt',
  channel TEXT NOT NULL DEFAULT 'unbekannt', destination TEXT NOT NULL DEFAULT 'unbekannt',
  destination_category TEXT NOT NULL DEFAULT 'unbekannt', ts TEXT NOT NULL DEFAULT '',
  bytes INTEGER NOT NULL DEFAULT 0, classification TEXT NOT NULL DEFAULT 'unbekannt',
  correlation_id TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p24_transfer_user ON p24_transfer_events(user_ref, ts);
CREATE TABLE IF NOT EXISTS p24_file_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_uid TEXT NOT NULL UNIQUE, asset_uid TEXT NOT NULL DEFAULT '',
  user_ref TEXT NOT NULL DEFAULT 'unbekannt', action TEXT NOT NULL DEFAULT 'unbekannt',
  path_redacted TEXT NOT NULL DEFAULT '', ts TEXT NOT NULL DEFAULT '',
  bytes INTEGER NOT NULL DEFAULT 0, device_ref TEXT NOT NULL DEFAULT 'unbekannt',
  classification TEXT NOT NULL DEFAULT 'unbekannt', source_uid TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p24_db_servers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  server_uid TEXT NOT NULL UNIQUE, name TEXT NOT NULL DEFAULT 'unbekannt',
  host_ref TEXT NOT NULL DEFAULT '', db_type TEXT NOT NULL DEFAULT 'unbekannt',
  environment TEXT NOT NULL DEFAULT 'unbekannt', owner TEXT NOT NULL DEFAULT 'unbekannt',
  criticality TEXT NOT NULL DEFAULT 'unbekannt', encryption TEXT NOT NULL DEFAULT 'unbekannt',
  backup_status TEXT NOT NULL DEFAULT 'unbekannt', source_uid TEXT NOT NULL DEFAULT '',
  verified INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p24_db_activities (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_uid TEXT NOT NULL UNIQUE, server_uid TEXT NOT NULL DEFAULT '',
  database_name TEXT NOT NULL DEFAULT '', schema_name TEXT NOT NULL DEFAULT '',
  table_name TEXT NOT NULL DEFAULT '', user_ref TEXT NOT NULL DEFAULT 'unbekannt',
  action TEXT NOT NULL DEFAULT 'unbekannt', rows INTEGER NOT NULL DEFAULT 0,
  ts TEXT NOT NULL DEFAULT '', result TEXT NOT NULL DEFAULT 'unbekannt',
  source_uid TEXT NOT NULL DEFAULT '', classification TEXT NOT NULL DEFAULT 'unbekannt',
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p24_behavior_baselines (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  baseline_uid TEXT NOT NULL UNIQUE, user_ref TEXT NOT NULL DEFAULT '',
  channel TEXT NOT NULL DEFAULT '', avg_bytes REAL NOT NULL DEFAULT 0,
  avg_count REAL NOT NULL DEFAULT 0, sample_size INTEGER NOT NULL DEFAULT 0,
  window TEXT NOT NULL DEFAULT '', computed_at TEXT NOT NULL,
  UNIQUE(user_ref, channel)
);
CREATE TABLE IF NOT EXISTS p24_dlp_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_uid TEXT NOT NULL UNIQUE, policy_id TEXT NOT NULL DEFAULT '',
  policy_version INTEGER NOT NULL DEFAULT 1, rule_id TEXT NOT NULL DEFAULT '',
  asset_uid TEXT NOT NULL DEFAULT '', user_ref TEXT NOT NULL DEFAULT 'unbekannt',
  classification TEXT NOT NULL DEFAULT 'unbekannt', data_type TEXT NOT NULL DEFAULT '',
  channel TEXT NOT NULL DEFAULT 'unbekannt', destination TEXT NOT NULL DEFAULT 'unbekannt',
  ts TEXT NOT NULL DEFAULT '', bytes INTEGER NOT NULL DEFAULT 0,
  severity TEXT NOT NULL DEFAULT 'medium', confidence INTEGER NOT NULL DEFAULT 0,
  action TEXT NOT NULL DEFAULT 'alert', status TEXT NOT NULL DEFAULT 'new',
  correlation_id TEXT NOT NULL DEFAULT '', evidence_ref TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p24_dlp_status ON p24_dlp_events(status, severity);
CREATE INDEX IF NOT EXISTS idx_p24_dlp_policy ON p24_dlp_events(policy_id, id DESC);
CREATE TABLE IF NOT EXISTS p24_exfiltration_findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  finding_uid TEXT NOT NULL UNIQUE, asset_uid TEXT NOT NULL DEFAULT '',
  user_ref TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL DEFAULT '',
  score INTEGER NOT NULL DEFAULT 0, level TEXT NOT NULL DEFAULT 'low',
  baseline TEXT NOT NULL DEFAULT '{}', explanation TEXT NOT NULL DEFAULT '',
  evidence_ref TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'open',
  review_status TEXT NOT NULL DEFAULT 'unreviewed', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p24_insider_indicators (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  indicator_uid TEXT NOT NULL UNIQUE, user_ref TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL DEFAULT '', score INTEGER NOT NULL DEFAULT 0,
  level TEXT NOT NULL DEFAULT 'low', rationale TEXT NOT NULL DEFAULT '',
  role_context TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'new',
  review_status TEXT NOT NULL DEFAULT 'unreviewed', reviewer TEXT NOT NULL DEFAULT '',
  review_note TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p24_risk_assessments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  assessment_uid TEXT NOT NULL UNIQUE, asset_uid TEXT NOT NULL DEFAULT '',
  score INTEGER NOT NULL DEFAULT 0, level TEXT NOT NULL DEFAULT 'low',
  factors TEXT NOT NULL DEFAULT '[]', method TEXT NOT NULL DEFAULT 'p24_local_factors',
  p11_link TEXT NOT NULL DEFAULT 'kein Treffer', created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p24_event_links (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  link_uid TEXT NOT NULL UNIQUE, dlp_event_uid TEXT NOT NULL DEFAULT '',
  event_uid TEXT NOT NULL DEFAULT '', event_id INTEGER, alerts TEXT NOT NULL DEFAULT '[]',
  incident_id INTEGER, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p24_incident_links (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  link_uid TEXT NOT NULL UNIQUE, asset_uid TEXT NOT NULL DEFAULT '',
  dlp_event_uid TEXT NOT NULL DEFAULT '', incident_id INTEGER NOT NULL,
  source TEXT NOT NULL DEFAULT 'p24_event', created_at TEXT NOT NULL,
  UNIQUE(dlp_event_uid, incident_id)
);
CREATE TABLE IF NOT EXISTS p24_ioc_links (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  link_uid TEXT NOT NULL UNIQUE, asset_uid TEXT NOT NULL DEFAULT '',
  ioc_id INTEGER, indicator TEXT NOT NULL DEFAULT '', indicator_type TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT 'P7', confidence INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p24_compliance_links (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  link_uid TEXT NOT NULL UNIQUE, asset_uid TEXT NOT NULL DEFAULT '',
  control_id TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT 'P12',
  status TEXT NOT NULL DEFAULT 'unbekannt', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p24_identity_links (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  link_uid TEXT NOT NULL UNIQUE, asset_uid TEXT NOT NULL DEFAULT '',
  user_ref TEXT NOT NULL DEFAULT '', identity_uid TEXT NOT NULL DEFAULT '',
  role TEXT NOT NULL DEFAULT 'unbekannt', risk_level TEXT NOT NULL DEFAULT 'unbekannt',
  source TEXT NOT NULL DEFAULT 'P19', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p24_investigations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  investigation_uid TEXT NOT NULL UNIQUE, title TEXT NOT NULL DEFAULT '',
  incident_id INTEGER, asset_uid TEXT NOT NULL DEFAULT '', user_ref TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'open', summary TEXT NOT NULL DEFAULT '',
  owner TEXT NOT NULL DEFAULT 'unbekannt', created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p24_investigation_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  investigation_uid TEXT NOT NULL DEFAULT '', step TEXT NOT NULL DEFAULT '',
  note TEXT NOT NULL DEFAULT '', actor TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p24_evidence (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  evidence_uid TEXT NOT NULL UNIQUE, investigation_uid TEXT NOT NULL DEFAULT '',
  dlp_event_uid TEXT NOT NULL DEFAULT '', asset_uid TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL DEFAULT 'metadata', hash_sha256 TEXT NOT NULL DEFAULT '',
  metadata TEXT NOT NULL DEFAULT '{}', p17_case_uid TEXT NOT NULL DEFAULT '',
  p17_evidence_uid TEXT NOT NULL DEFAULT '', acquired_by TEXT NOT NULL DEFAULT 'system',
  acquired_at TEXT NOT NULL, integrity TEXT NOT NULL DEFAULT 'verified_local',
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p24_connectors (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  connector_uid TEXT NOT NULL UNIQUE, kind TEXT NOT NULL DEFAULT 'unbekannt',
  provider TEXT NOT NULL DEFAULT 'unbekannt', endpoint TEXT NOT NULL DEFAULT '[REDACTED]',
  credential_ref TEXT NOT NULL DEFAULT '', credential_fingerprint TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'prepared_unverified', enabled INTEGER NOT NULL DEFAULT 0,
  verified INTEGER NOT NULL DEFAULT 0, health TEXT NOT NULL DEFAULT 'nicht abgefragt',
  quota_status TEXT NOT NULL DEFAULT 'nicht abgefragt',
  rate_limit_status TEXT NOT NULL DEFAULT 'nicht abgefragt',
  permission_status TEXT NOT NULL DEFAULT 'unbekannt', last_test TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p24_connector_tests (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  test_uid TEXT NOT NULL UNIQUE, connector_uid TEXT NOT NULL DEFAULT '',
  result TEXT NOT NULL DEFAULT 'prepared_unverified', detail TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p24_connector_syncs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sync_uid TEXT NOT NULL UNIQUE, connector_uid TEXT NOT NULL DEFAULT '',
  items INTEGER NOT NULL DEFAULT 0, errors INTEGER NOT NULL DEFAULT 0,
  retries INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'prepared_unverified',
  detail TEXT NOT NULL DEFAULT '', actor TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p24_response_actions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  action_uid TEXT NOT NULL UNIQUE, asset_uid TEXT NOT NULL DEFAULT '',
  dlp_event_uid TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL DEFAULT '',
  target TEXT NOT NULL DEFAULT '', dry_run INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'pending_approval', requester TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p24_approvals (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  action_uid TEXT NOT NULL DEFAULT '', approver TEXT NOT NULL DEFAULT '',
  actor_id INTEGER, decision TEXT NOT NULL DEFAULT 'approved', reason TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL, UNIQUE(action_uid, approver)
);
CREATE TABLE IF NOT EXISTS p24_ai_analyses (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  analysis_uid TEXT NOT NULL UNIQUE, asset_uid TEXT NOT NULL DEFAULT '',
  question TEXT NOT NULL DEFAULT '', answer TEXT NOT NULL DEFAULT '',
  citations TEXT NOT NULL DEFAULT '[]', mode TEXT NOT NULL DEFAULT 'local_deterministic',
  provider_status TEXT NOT NULL DEFAULT 'no_external_provider',
  injection_flags TEXT NOT NULL DEFAULT '[]', actor TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p24_retention_policies (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  policy_uid TEXT NOT NULL UNIQUE, name TEXT NOT NULL DEFAULT '',
  table_name TEXT NOT NULL DEFAULT '', retention_days INTEGER NOT NULL DEFAULT 365,
  owner TEXT NOT NULL DEFAULT 'unbekannt', status TEXT NOT NULL DEFAULT 'active',
  reason TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p24_retention_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_uid TEXT NOT NULL UNIQUE, policy_uid TEXT NOT NULL DEFAULT '',
  candidates INTEGER NOT NULL DEFAULT 0, deleted INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'documented', actor TEXT NOT NULL DEFAULT 'system',
  reason TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p24_reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  report_uid TEXT NOT NULL UNIQUE, report_type TEXT NOT NULL DEFAULT '',
  format TEXT NOT NULL DEFAULT '', period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '', method TEXT NOT NULL DEFAULT '',
  sources TEXT NOT NULL DEFAULT '[]', rows INTEGER NOT NULL DEFAULT 0,
  bytes INTEGER NOT NULL DEFAULT 0, created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p24_reports_type ON p24_reports(report_type, id DESC);
"""


SCHEMA25 = r"""
CREATE TABLE IF NOT EXISTS p25_sources (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  source_uid TEXT NOT NULL UNIQUE, source TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '', document_hash TEXT NOT NULL DEFAULT '',
  summary TEXT NOT NULL DEFAULT '{}', actor TEXT NOT NULL DEFAULT 'system',
  reason TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p25_settings (
  key TEXT NOT NULL UNIQUE, value TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL, updated_by TEXT NOT NULL DEFAULT 'system'
);
CREATE TABLE IF NOT EXISTS p25_audit_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, event_uid TEXT NOT NULL UNIQUE,
  actor TEXT NOT NULL DEFAULT 'system', actor_id INTEGER,
  action TEXT NOT NULL DEFAULT '', object_uid TEXT NOT NULL DEFAULT '',
  old_values TEXT NOT NULL DEFAULT '{}', new_values TEXT NOT NULL DEFAULT '{}',
  detail TEXT NOT NULL DEFAULT '{}', reason TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p25_audit_action ON p25_audit_events(action, id DESC);
CREATE TABLE IF NOT EXISTS p25_connectors (
  id INTEGER PRIMARY KEY AUTOINCREMENT, connector_uid TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL DEFAULT '', provider TEXT NOT NULL DEFAULT '',
  account_ref TEXT NOT NULL DEFAULT '', auth_mode TEXT NOT NULL DEFAULT '',
  credential_ref TEXT NOT NULL DEFAULT '', credential_fingerprint TEXT NOT NULL DEFAULT '',
  endpoint TEXT NOT NULL DEFAULT '[REDACTED]', status TEXT NOT NULL DEFAULT 'prepared_unverified',
  enabled INTEGER NOT NULL DEFAULT 0, verified INTEGER NOT NULL DEFAULT 0,
  health TEXT NOT NULL DEFAULT 'nicht abgefragt', quota_status TEXT NOT NULL DEFAULT 'nicht abgefragt',
  rate_limit_status TEXT NOT NULL DEFAULT 'nicht abgefragt',
  permission_status TEXT NOT NULL DEFAULT 'unbekannt', created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p25_connector_tests (
  id INTEGER PRIMARY KEY AUTOINCREMENT, test_uid TEXT NOT NULL UNIQUE,
  connector_uid TEXT NOT NULL DEFAULT '', result TEXT NOT NULL DEFAULT 'prepared_unverified',
  detail TEXT NOT NULL DEFAULT '{}', actor TEXT NOT NULL DEFAULT 'system',
  reason TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS p25_business_processes (
  id INTEGER PRIMARY KEY AUTOINCREMENT, process_uid TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '', owner TEXT NOT NULL DEFAULT '',
  department TEXT NOT NULL DEFAULT '', criticality TEXT NOT NULL DEFAULT 'medium',
  priority INTEGER NOT NULL DEFAULT 3, purpose TEXT NOT NULL DEFAULT 'unbekannt',
  status TEXT NOT NULL DEFAULT 'active', tags TEXT NOT NULL DEFAULT '[]',
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p25_processes_criticality ON p25_business_processes(criticality, id DESC);
CREATE TABLE IF NOT EXISTS p25_impact_assessments (
  id INTEGER PRIMARY KEY AUTOINCREMENT, assessment_uid TEXT NOT NULL UNIQUE,
  process_uid TEXT NOT NULL DEFAULT '', financial_impact INTEGER NOT NULL DEFAULT 0,
  operational_impact INTEGER NOT NULL DEFAULT 0, legal_impact INTEGER NOT NULL DEFAULT 0,
  reputational_impact INTEGER NOT NULL DEFAULT 0, impact_score INTEGER NOT NULL DEFAULT 0,
  dependencies TEXT NOT NULL DEFAULT '[]', notes TEXT NOT NULL DEFAULT '',
  assessed_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p25_dependencies (
  id INTEGER PRIMARY KEY AUTOINCREMENT, dependency_uid TEXT NOT NULL UNIQUE,
  process_uid TEXT NOT NULL DEFAULT '', dependency_type TEXT NOT NULL DEFAULT 'system',
  name TEXT NOT NULL DEFAULT '', ref_uid TEXT NOT NULL DEFAULT '',
  criticality TEXT NOT NULL DEFAULT 'medium', status TEXT NOT NULL DEFAULT 'active',
  owner TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p25_dependencies_process ON p25_dependencies(process_uid);
CREATE TABLE IF NOT EXISTS p25_recovery_objectives (
  id INTEGER PRIMARY KEY AUTOINCREMENT, objective_uid TEXT NOT NULL UNIQUE,
  scope_type TEXT NOT NULL DEFAULT 'process', scope_uid TEXT NOT NULL DEFAULT '',
  rto_minutes INTEGER NOT NULL DEFAULT 0, rpo_minutes INTEGER NOT NULL DEFAULT 0,
  actual_rto_minutes INTEGER NOT NULL DEFAULT -1, actual_rpo_minutes INTEGER NOT NULL DEFAULT -1,
  violation INTEGER NOT NULL DEFAULT 0, last_measured_at TEXT, status TEXT NOT NULL DEFAULT 'ok',
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p25_objectives_scope ON p25_recovery_objectives(scope_type, scope_uid);
CREATE TABLE IF NOT EXISTS p25_recovery_metrics (
  id INTEGER PRIMARY KEY AUTOINCREMENT, metric_uid TEXT NOT NULL UNIQUE,
  objective_uid TEXT NOT NULL DEFAULT '', rto_target INTEGER NOT NULL DEFAULT 0,
  rto_actual INTEGER NOT NULL DEFAULT 0, rpo_target INTEGER NOT NULL DEFAULT 0,
  rpo_actual INTEGER NOT NULL DEFAULT 0, delta_rto INTEGER NOT NULL DEFAULT 0,
  delta_rpo INTEGER NOT NULL DEFAULT 0, result TEXT NOT NULL DEFAULT 'ok',
  measured_at TEXT NOT NULL, source TEXT NOT NULL DEFAULT 'lokal', reason TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS p25_contacts (
  id INTEGER PRIMARY KEY AUTOINCREMENT, contact_uid TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL DEFAULT '', role TEXT NOT NULL DEFAULT '',
  email_ref TEXT NOT NULL DEFAULT '[REDACTED]', phone_ref TEXT NOT NULL DEFAULT '[REDACTED]',
  availability TEXT NOT NULL DEFAULT 'unbekannt', owner TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS p25_dr_plans (
  id INTEGER PRIMARY KEY AUTOINCREMENT, plan_uid TEXT NOT NULL UNIQUE,
  plan_id TEXT NOT NULL UNIQUE, title TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
  scope TEXT NOT NULL DEFAULT '', owner TEXT NOT NULL DEFAULT '', priority INTEGER NOT NULL DEFAULT 3,
  rto_minutes INTEGER NOT NULL DEFAULT 0, rpo_minutes INTEGER NOT NULL DEFAULT 0,
  resources TEXT NOT NULL DEFAULT '[]', contacts TEXT NOT NULL DEFAULT '[]',
  escalation TEXT NOT NULL DEFAULT '[]', status TEXT NOT NULL DEFAULT 'draft',
  approval_status TEXT NOT NULL DEFAULT 'pending', last_reviewed_at TEXT,
  next_review_at TEXT, version INTEGER NOT NULL DEFAULT 1,
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p25_plans_status ON p25_dr_plans(status, id DESC);
CREATE TABLE IF NOT EXISTS p25_plan_versions (
  id INTEGER PRIMARY KEY AUTOINCREMENT, version_uid TEXT NOT NULL UNIQUE,
  plan_uid TEXT NOT NULL DEFAULT '', version INTEGER NOT NULL DEFAULT 1,
  snapshot TEXT NOT NULL DEFAULT '{}', changed_by TEXT NOT NULL DEFAULT 'system',
  reason TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p25_recovery_steps (
  id INTEGER PRIMARY KEY AUTOINCREMENT, step_uid TEXT NOT NULL UNIQUE,
  plan_uid TEXT NOT NULL DEFAULT '', sequence INTEGER NOT NULL DEFAULT 0,
  title TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
  phase TEXT NOT NULL DEFAULT '', owner TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'open',
  due_at TEXT, completed_at TEXT, evidence_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p25_steps_plan ON p25_recovery_steps(plan_uid, sequence);
CREATE TABLE IF NOT EXISTS p25_backup_systems (
  id INTEGER PRIMARY KEY AUTOINCREMENT, system_uid TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL DEFAULT '', provider TEXT NOT NULL DEFAULT '', location TEXT NOT NULL DEFAULT '',
  encryption TEXT NOT NULL DEFAULT 'unbekannt', immutable INTEGER NOT NULL DEFAULT 0,
  offline INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'unbekannt',
  integrity TEXT NOT NULL DEFAULT 'unbekannt', last_success_at TEXT, last_failure_at TEXT,
  failures INTEGER NOT NULL DEFAULT 0, retention_days INTEGER NOT NULL DEFAULT 0,
  owner TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p25_backup_jobs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, job_uid TEXT NOT NULL UNIQUE,
  system_uid TEXT NOT NULL DEFAULT '', name TEXT NOT NULL DEFAULT '', schedule TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'unbekannt', last_run_at TEXT, last_success_at TEXT,
  last_failure_at TEXT, failures INTEGER NOT NULL DEFAULT 0, size_bytes INTEGER NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p25_backup_jobs_system ON p25_backup_jobs(system_uid);
CREATE TABLE IF NOT EXISTS p25_backup_snapshots (
  id INTEGER PRIMARY KEY AUTOINCREMENT, snapshot_uid TEXT NOT NULL UNIQUE,
  system_uid TEXT NOT NULL DEFAULT '', job_uid TEXT NOT NULL DEFAULT '', captured_at TEXT,
  size_bytes INTEGER NOT NULL DEFAULT 0, integrity TEXT NOT NULL DEFAULT 'unbekannt',
  encryption TEXT NOT NULL DEFAULT 'unbekannt', immutable INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'unbekannt', hash TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p25_restore_points (
  id INTEGER PRIMARY KEY AUTOINCREMENT, point_uid TEXT NOT NULL UNIQUE,
  system_uid TEXT NOT NULL DEFAULT '', snapshot_uid TEXT NOT NULL DEFAULT '',
  label TEXT NOT NULL DEFAULT '', captured_at TEXT, integrity TEXT NOT NULL DEFAULT 'unbekannt',
  status TEXT NOT NULL DEFAULT 'unbekannt', verified_by TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p25_restore_tests (
  id INTEGER PRIMARY KEY AUTOINCREMENT, test_uid TEXT NOT NULL UNIQUE,
  system_uid TEXT NOT NULL DEFAULT '', point_uid TEXT NOT NULL DEFAULT '', title TEXT NOT NULL DEFAULT '',
  planned_at TEXT, performed_at TEXT, status TEXT NOT NULL DEFAULT 'planned',
  expected_rto INTEGER NOT NULL DEFAULT 0, actual_rto INTEGER NOT NULL DEFAULT -1,
  result TEXT NOT NULL DEFAULT '', issues TEXT NOT NULL DEFAULT '',
  approval_status TEXT NOT NULL DEFAULT 'pending', created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p25_ransomware_cases (
  id INTEGER PRIMARY KEY AUTOINCREMENT, case_uid TEXT NOT NULL UNIQUE,
  crisis_uid TEXT NOT NULL DEFAULT '', title TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'open',
  encryption_activity TEXT NOT NULL DEFAULT 'unbekannt', affected_systems TEXT NOT NULL DEFAULT '[]',
  affected_processes TEXT NOT NULL DEFAULT '[]', affected_data TEXT NOT NULL DEFAULT '[]',
  backup_impact TEXT NOT NULL DEFAULT 'unbekannt', isolation_status TEXT NOT NULL DEFAULT 'unbekannt',
  priority INTEGER NOT NULL DEFAULT 1, owner TEXT NOT NULL DEFAULT '',
  approval_status TEXT NOT NULL DEFAULT 'pending', created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p25_ransomware_steps (
  id INTEGER PRIMARY KEY AUTOINCREMENT, step_uid TEXT NOT NULL UNIQUE,
  case_uid TEXT NOT NULL DEFAULT '', sequence INTEGER NOT NULL DEFAULT 0,
  title TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'open', owner TEXT NOT NULL DEFAULT '',
  completed_at TEXT, evidence_ref TEXT NOT NULL DEFAULT '', reason TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p25_recovery_operations (
  id INTEGER PRIMARY KEY AUTOINCREMENT, operation_uid TEXT NOT NULL UNIQUE,
  plan_uid TEXT NOT NULL DEFAULT '', crisis_uid TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL DEFAULT 'restore', scope TEXT NOT NULL DEFAULT '',
  dry_run INTEGER NOT NULL DEFAULT 1, status TEXT NOT NULL DEFAULT 'pending_approval',
  approval_status TEXT NOT NULL DEFAULT 'pending', started_at TEXT, completed_at TEXT,
  result TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p25_operations_status ON p25_recovery_operations(status, id DESC);

CREATE TABLE IF NOT EXISTS p25_crises (
  id INTEGER PRIMARY KEY AUTOINCREMENT, crisis_uid TEXT NOT NULL UNIQUE,
  crisis_id TEXT NOT NULL UNIQUE, title TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
  crisis_type TEXT NOT NULL DEFAULT 'cyber', status TEXT NOT NULL DEFAULT 'open',
  level INTEGER NOT NULL DEFAULT 1, start_at TEXT, locations TEXT NOT NULL DEFAULT '[]',
  business_units TEXT NOT NULL DEFAULT '[]', systems TEXT NOT NULL DEFAULT '[]',
  lead TEXT NOT NULL DEFAULT '', teams TEXT NOT NULL DEFAULT '[]', summary TEXT NOT NULL DEFAULT '',
  closure_report TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL, closed_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_p25_crises_status ON p25_crises(status, level, id DESC);
CREATE TABLE IF NOT EXISTS p25_crisis_levels (
  id INTEGER PRIMARY KEY AUTOINCREMENT, level_uid TEXT NOT NULL UNIQUE,
  level INTEGER NOT NULL UNIQUE, label TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
  escalation_minutes INTEGER NOT NULL DEFAULT 0, default_roles TEXT NOT NULL DEFAULT '[]', active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS p25_escalation_rules (
  id INTEGER PRIMARY KEY AUTOINCREMENT, rule_uid TEXT NOT NULL UNIQUE,
  level INTEGER NOT NULL DEFAULT 1, trigger TEXT NOT NULL DEFAULT '', target_level INTEGER NOT NULL DEFAULT 2,
  roles TEXT NOT NULL DEFAULT '[]', delay_minutes INTEGER NOT NULL DEFAULT 0,
  active INTEGER NOT NULL DEFAULT 1, created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p25_crisis_teams (
  id INTEGER PRIMARY KEY AUTOINCREMENT, team_uid TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL DEFAULT '', crisis_uid TEXT NOT NULL DEFAULT '', lead TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'prepared', contact_ref TEXT NOT NULL DEFAULT '[REDACTED]',
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p25_team_members (
  id INTEGER PRIMARY KEY AUTOINCREMENT, member_uid TEXT NOT NULL UNIQUE,
  team_uid TEXT NOT NULL DEFAULT '', user_ref TEXT NOT NULL DEFAULT '', name TEXT NOT NULL DEFAULT '',
  role TEXT NOT NULL DEFAULT '', deputy_for TEXT NOT NULL DEFAULT '', availability TEXT NOT NULL DEFAULT 'unbekannt',
  reachability TEXT NOT NULL DEFAULT '[REDACTED]', responsibility TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p25_team_members_team ON p25_team_members(team_uid);
CREATE TABLE IF NOT EXISTS p25_tasks (
  id INTEGER PRIMARY KEY AUTOINCREMENT, task_uid TEXT NOT NULL UNIQUE,
  crisis_uid TEXT NOT NULL DEFAULT '', team_uid TEXT NOT NULL DEFAULT '', title TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'open',
  priority TEXT NOT NULL DEFAULT 'medium', owner TEXT NOT NULL DEFAULT '', due_at TEXT,
  dependencies TEXT NOT NULL DEFAULT '[]', checklist TEXT NOT NULL DEFAULT '[]',
  escalation_status TEXT NOT NULL DEFAULT 'none', completed_at TEXT,
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p25_tasks_status ON p25_tasks(status, priority, id DESC);
CREATE INDEX IF NOT EXISTS idx_p25_tasks_crisis ON p25_tasks(crisis_uid);
CREATE TABLE IF NOT EXISTS p25_task_dependencies (
  id INTEGER PRIMARY KEY AUTOINCREMENT, link_uid TEXT NOT NULL UNIQUE,
  task_uid TEXT NOT NULL DEFAULT '', depends_on TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL DEFAULT 'blocks', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p25_task_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT, history_uid TEXT NOT NULL UNIQUE,
  task_uid TEXT NOT NULL DEFAULT '', old_status TEXT NOT NULL DEFAULT '', new_status TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT 'system', reason TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p25_communications (
  id INTEGER PRIMARY KEY AUTOINCREMENT, communication_uid TEXT NOT NULL UNIQUE,
  crisis_uid TEXT NOT NULL DEFAULT '', template_id TEXT NOT NULL DEFAULT '',
  channel TEXT NOT NULL DEFAULT 'internal', subject TEXT NOT NULL DEFAULT '',
  body TEXT NOT NULL DEFAULT '', audience TEXT NOT NULL DEFAULT 'internal',
  recipients TEXT NOT NULL DEFAULT '[]', status TEXT NOT NULL DEFAULT 'draft',
  delivery_status TEXT NOT NULL DEFAULT 'nicht versendet', acknowledgement TEXT NOT NULL DEFAULT 'nicht bestätigt',
  external INTEGER NOT NULL DEFAULT 0, created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p25_comms_crisis ON p25_communications(crisis_uid, id DESC);
CREATE TABLE IF NOT EXISTS p25_notifications (
  id INTEGER PRIMARY KEY AUTOINCREMENT, notification_uid TEXT NOT NULL UNIQUE,
  communication_uid TEXT NOT NULL DEFAULT '', recipient TEXT NOT NULL DEFAULT '[REDACTED]',
  channel TEXT NOT NULL DEFAULT 'internal', status TEXT NOT NULL DEFAULT 'prepared',
  sent_at TEXT, acknowledged_at TEXT, reason TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p25_templates (
  id INTEGER PRIMARY KEY AUTOINCREMENT, template_uid TEXT NOT NULL UNIQUE,
  template_id TEXT NOT NULL UNIQUE, title TEXT NOT NULL DEFAULT '', channel TEXT NOT NULL DEFAULT 'internal',
  subject TEXT NOT NULL DEFAULT '', body TEXT NOT NULL DEFAULT '', audience TEXT NOT NULL DEFAULT 'internal',
  external_allowed INTEGER NOT NULL DEFAULT 0, active INTEGER NOT NULL DEFAULT 1,
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p25_distribution_groups (
  id INTEGER PRIMARY KEY AUTOINCREMENT, group_uid TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL DEFAULT '', members TEXT NOT NULL DEFAULT '[]', channel TEXT NOT NULL DEFAULT 'internal',
  owner TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS p25_infrastructure (
  id INTEGER PRIMARY KEY AUTOINCREMENT, asset_uid TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL DEFAULT '', asset_type TEXT NOT NULL DEFAULT 'server',
  criticality TEXT NOT NULL DEFAULT 'medium', location TEXT NOT NULL DEFAULT '', owner TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active', recovery_status TEXT NOT NULL DEFAULT 'unknown',
  rto_minutes INTEGER NOT NULL DEFAULT 0, rpo_minutes INTEGER NOT NULL DEFAULT 0,
  last_test_at TEXT, risks TEXT NOT NULL DEFAULT '[]', source_system TEXT NOT NULL DEFAULT 'lokal',
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p25_infra_criticality ON p25_infrastructure(criticality, id DESC);
CREATE TABLE IF NOT EXISTS p25_infra_dependencies (
  id INTEGER PRIMARY KEY AUTOINCREMENT, link_uid TEXT NOT NULL UNIQUE,
  asset_uid TEXT NOT NULL DEFAULT '', depends_on TEXT NOT NULL DEFAULT '',
  dependency_type TEXT NOT NULL DEFAULT 'system', criticality TEXT NOT NULL DEFAULT 'medium',
  status TEXT NOT NULL DEFAULT 'active', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p25_exercises (
  id INTEGER PRIMARY KEY AUTOINCREMENT, exercise_uid TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL DEFAULT '', exercise_type TEXT NOT NULL DEFAULT 'tabletop',
  scenario TEXT NOT NULL DEFAULT '', planned_at TEXT, performed_at TEXT, owner TEXT NOT NULL DEFAULT '',
  participants TEXT NOT NULL DEFAULT '[]', objectives TEXT NOT NULL DEFAULT '[]',
  steps TEXT NOT NULL DEFAULT '[]', status TEXT NOT NULL DEFAULT 'planned', result TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p25_exercise_results (
  id INTEGER PRIMARY KEY AUTOINCREMENT, result_uid TEXT NOT NULL UNIQUE,
  exercise_uid TEXT NOT NULL DEFAULT '', expected TEXT NOT NULL DEFAULT '', actual TEXT NOT NULL DEFAULT '',
  rto_target INTEGER NOT NULL DEFAULT 0, rto_actual INTEGER NOT NULL DEFAULT -1,
  rpo_target INTEGER NOT NULL DEFAULT 0, rpo_actual INTEGER NOT NULL DEFAULT -1,
  issues TEXT NOT NULL DEFAULT '[]', improvements TEXT NOT NULL DEFAULT '[]',
  rating TEXT NOT NULL DEFAULT 'offen', created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p25_suppliers (
  id INTEGER PRIMARY KEY AUTOINCREMENT, supplier_uid TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL DEFAULT '', criticality TEXT NOT NULL DEFAULT 'medium',
  services TEXT NOT NULL DEFAULT '[]', processes TEXT NOT NULL DEFAULT '[]',
  sla TEXT NOT NULL DEFAULT 'unbekannt', emergency_contact TEXT NOT NULL DEFAULT '[REDACTED]',
  outage_history TEXT NOT NULL DEFAULT '[]', recovery_commitment TEXT NOT NULL DEFAULT 'unbekannt',
  redundancy TEXT NOT NULL DEFAULT 'unbekannt', single_point_of_failure INTEGER NOT NULL DEFAULT 0,
  risk_score INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'active', owner TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p25_suppliers_criticality ON p25_suppliers(criticality, id DESC);

CREATE TABLE IF NOT EXISTS p25_timeline_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, event_uid TEXT NOT NULL UNIQUE,
  crisis_uid TEXT NOT NULL DEFAULT '', event_type TEXT NOT NULL DEFAULT '', title TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '{}', actor TEXT NOT NULL DEFAULT 'system',
  object_uid TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p25_timeline_crisis ON p25_timeline_events(crisis_uid, id);
CREATE TABLE IF NOT EXISTS p25_decisions (
  id INTEGER PRIMARY KEY AUTOINCREMENT, decision_uid TEXT NOT NULL UNIQUE,
  crisis_uid TEXT NOT NULL DEFAULT '', decision TEXT NOT NULL DEFAULT '', rationale TEXT NOT NULL DEFAULT '',
  owner TEXT NOT NULL DEFAULT '', affected_systems TEXT NOT NULL DEFAULT '[]', impact TEXT NOT NULL DEFAULT '',
  approval_status TEXT NOT NULL DEFAULT 'pending', documents TEXT NOT NULL DEFAULT '[]',
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p25_decisions_crisis ON p25_decisions(crisis_uid, id DESC);
CREATE TABLE IF NOT EXISTS p25_evidence (
  id INTEGER PRIMARY KEY AUTOINCREMENT, evidence_uid TEXT NOT NULL UNIQUE,
  crisis_uid TEXT NOT NULL DEFAULT '', source_type TEXT NOT NULL DEFAULT '', source_ref TEXT NOT NULL DEFAULT '',
  artifact_type TEXT NOT NULL DEFAULT 'record_snapshot', hash_sha256 TEXT NOT NULL DEFAULT '',
  integrity TEXT NOT NULL DEFAULT 'verified_local', p17_case_uid TEXT NOT NULL DEFAULT '',
  p17_evidence_uid TEXT NOT NULL DEFAULT '', actor TEXT NOT NULL DEFAULT 'system',
  reason TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p25_approvals (
  id INTEGER PRIMARY KEY AUTOINCREMENT, approval_uid TEXT NOT NULL UNIQUE,
  action_uid TEXT NOT NULL DEFAULT '', actor TEXT NOT NULL DEFAULT '', actor_id INTEGER,
  decision TEXT NOT NULL DEFAULT 'approved', reason TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL,
  UNIQUE(action_uid, actor)
);
CREATE TABLE IF NOT EXISTS p25_ai_analyses (
  id INTEGER PRIMARY KEY AUTOINCREMENT, analysis_uid TEXT NOT NULL UNIQUE,
  crisis_uid TEXT NOT NULL DEFAULT '', question TEXT NOT NULL DEFAULT '', answer TEXT NOT NULL DEFAULT '',
  citations TEXT NOT NULL DEFAULT '[]', uncertainties TEXT NOT NULL DEFAULT '[]',
  mode TEXT NOT NULL DEFAULT 'local_deterministic', provider_status TEXT NOT NULL DEFAULT 'no_external_provider',
  injection_flags TEXT NOT NULL DEFAULT '[]', actor TEXT NOT NULL DEFAULT 'system',
  reason TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p25_reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT, report_uid TEXT NOT NULL UNIQUE,
  report_type TEXT NOT NULL DEFAULT '', format TEXT NOT NULL DEFAULT '', period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '', method TEXT NOT NULL DEFAULT '', sources TEXT NOT NULL DEFAULT '[]',
  data_stand TEXT NOT NULL DEFAULT '', rows INTEGER NOT NULL DEFAULT 0, bytes INTEGER NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p25_reports_type ON p25_reports(report_type, id DESC);
CREATE TABLE IF NOT EXISTS p25_event_links (
  id INTEGER PRIMARY KEY AUTOINCREMENT, link_uid TEXT NOT NULL UNIQUE,
  source_type TEXT NOT NULL DEFAULT '', source_ref TEXT NOT NULL DEFAULT '',
  event_uid TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p25_incident_links (
  id INTEGER PRIMARY KEY AUTOINCREMENT, link_uid TEXT NOT NULL UNIQUE,
  source_type TEXT NOT NULL DEFAULT '', source_ref TEXT NOT NULL DEFAULT '',
  incident_uid TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p25_risk_links (
  id INTEGER PRIMARY KEY AUTOINCREMENT, link_uid TEXT NOT NULL UNIQUE,
  source_type TEXT NOT NULL DEFAULT '', source_ref TEXT NOT NULL DEFAULT '',
  assessment_uid TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p25_asset_links (
  id INTEGER PRIMARY KEY AUTOINCREMENT, link_uid TEXT NOT NULL UNIQUE,
  source_type TEXT NOT NULL DEFAULT '', source_ref TEXT NOT NULL DEFAULT '',
  asset_uid TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p25_cloud_links (
  id INTEGER PRIMARY KEY AUTOINCREMENT, link_uid TEXT NOT NULL UNIQUE,
  source_type TEXT NOT NULL DEFAULT '', source_ref TEXT NOT NULL DEFAULT '',
  resource_uid TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p25_data_links (
  id INTEGER PRIMARY KEY AUTOINCREMENT, link_uid TEXT NOT NULL UNIQUE,
  source_type TEXT NOT NULL DEFAULT '', source_ref TEXT NOT NULL DEFAULT '',
  asset_uid TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
);
"""


SCHEMA26 = r"""
CREATE TABLE IF NOT EXISTS p26_sources (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  source_uid TEXT NOT NULL UNIQUE, source TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '', document_hash TEXT NOT NULL DEFAULT '',
  summary TEXT NOT NULL DEFAULT '{}', actor TEXT NOT NULL DEFAULT 'system',
  reason TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p26_settings (
  key TEXT NOT NULL UNIQUE, value TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL, updated_by TEXT NOT NULL DEFAULT 'system'
);
CREATE TABLE IF NOT EXISTS p26_audit_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, event_uid TEXT NOT NULL UNIQUE,
  actor TEXT NOT NULL DEFAULT 'system', actor_id INTEGER,
  action TEXT NOT NULL DEFAULT '', object_uid TEXT NOT NULL DEFAULT '',
  old_values TEXT NOT NULL DEFAULT '{}', new_values TEXT NOT NULL DEFAULT '{}',
  detail TEXT NOT NULL DEFAULT '{}', reason TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p26_audit_action ON p26_audit_events(action, id DESC);
CREATE TABLE IF NOT EXISTS p26_approvals (
  id INTEGER PRIMARY KEY AUTOINCREMENT, approval_uid TEXT NOT NULL UNIQUE,
  action_uid TEXT NOT NULL DEFAULT '', actor TEXT NOT NULL DEFAULT '', actor_id INTEGER,
  decision TEXT NOT NULL DEFAULT 'approved', reason TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  UNIQUE(action_uid, actor)
);
CREATE TABLE IF NOT EXISTS p26_departments (
  id INTEGER PRIMARY KEY AUTOINCREMENT, department_uid TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
  owner TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'active',
  risk_profile TEXT NOT NULL DEFAULT 'normal', tags TEXT NOT NULL DEFAULT '[]',
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p26_employees (
  id INTEGER PRIMARY KEY AUTOINCREMENT, employee_uid TEXT NOT NULL UNIQUE,
  employee_ref TEXT NOT NULL DEFAULT '', department_uid TEXT NOT NULL DEFAULT '',
  role TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'active',
  risk_profile TEXT NOT NULL DEFAULT 'normal', contact_ref TEXT NOT NULL DEFAULT '[REDACTED]',
  manager_ref TEXT NOT NULL DEFAULT '[REDACTED]', tags TEXT NOT NULL DEFAULT '[]',
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p26_employees_dept ON p26_employees(department_uid);
CREATE TABLE IF NOT EXISTS p26_trainings (
  id INTEGER PRIMARY KEY AUTOINCREMENT, training_uid TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL DEFAULT 'general', audience TEXT NOT NULL DEFAULT 'alle',
  status TEXT NOT NULL DEFAULT 'draft', owner TEXT NOT NULL DEFAULT '',
  mandatory INTEGER NOT NULL DEFAULT 0, due_days INTEGER NOT NULL DEFAULT 0,
  tags TEXT NOT NULL DEFAULT '[]', created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p26_courses (
  id INTEGER PRIMARY KEY AUTOINCREMENT, course_uid TEXT NOT NULL UNIQUE,
  training_uid TEXT NOT NULL DEFAULT '', title TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'draft',
  owner TEXT NOT NULL DEFAULT '', estimated_minutes INTEGER NOT NULL DEFAULT 0,
  tags TEXT NOT NULL DEFAULT '[]', created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p26_modules (
  id INTEGER PRIMARY KEY AUTOINCREMENT, module_uid TEXT NOT NULL UNIQUE,
  course_uid TEXT NOT NULL DEFAULT '', title TEXT NOT NULL DEFAULT '',
  content TEXT NOT NULL DEFAULT '', sequence INTEGER NOT NULL DEFAULT 0,
  duration_minutes INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'draft',
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p26_learning_paths (
  id INTEGER PRIMARY KEY AUTOINCREMENT, path_uid TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
  audience TEXT NOT NULL DEFAULT 'alle', status TEXT NOT NULL DEFAULT 'draft',
  owner TEXT NOT NULL DEFAULT '', tags TEXT NOT NULL DEFAULT '[]',
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p26_path_steps (
  id INTEGER PRIMARY KEY AUTOINCREMENT, step_uid TEXT NOT NULL UNIQUE,
  path_uid TEXT NOT NULL DEFAULT '', sequence INTEGER NOT NULL DEFAULT 0,
  step_type TEXT NOT NULL DEFAULT 'course', ref_uid TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '', required INTEGER NOT NULL DEFAULT 1,
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p26_enrollments (
  id INTEGER PRIMARY KEY AUTOINCREMENT, enrollment_uid TEXT NOT NULL UNIQUE,
  employee_uid TEXT NOT NULL DEFAULT '', training_uid TEXT NOT NULL DEFAULT '',
  course_uid TEXT NOT NULL DEFAULT '', path_uid TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'enrolled', enrolled_at TEXT NOT NULL DEFAULT '',
  due_at TEXT NOT NULL DEFAULT '', completed_at TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p26_progress (
  id INTEGER PRIMARY KEY AUTOINCREMENT, progress_uid TEXT NOT NULL UNIQUE,
  enrollment_uid TEXT NOT NULL DEFAULT '', employee_uid TEXT NOT NULL DEFAULT '',
  module_uid TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'not_started',
  progress_percent INTEGER NOT NULL DEFAULT 0, score INTEGER NOT NULL DEFAULT 0,
  last_activity_at TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p26_quizzes (
  id INTEGER PRIMARY KEY AUTOINCREMENT, quiz_uid TEXT NOT NULL UNIQUE,
  course_uid TEXT NOT NULL DEFAULT '', title TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '', passing_score INTEGER NOT NULL DEFAULT 70,
  status TEXT NOT NULL DEFAULT 'draft', created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p26_questions (
  id INTEGER PRIMARY KEY AUTOINCREMENT, question_uid TEXT NOT NULL UNIQUE,
  quiz_uid TEXT NOT NULL DEFAULT '', question TEXT NOT NULL DEFAULT '',
  options TEXT NOT NULL DEFAULT '[]', correct_answer TEXT NOT NULL DEFAULT '',
  explanation TEXT NOT NULL DEFAULT '', points INTEGER NOT NULL DEFAULT 1,
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p26_quiz_attempts (
  id INTEGER PRIMARY KEY AUTOINCREMENT, attempt_uid TEXT NOT NULL UNIQUE,
  quiz_uid TEXT NOT NULL DEFAULT '', employee_uid TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'started', score INTEGER NOT NULL DEFAULT 0,
  passed INTEGER NOT NULL DEFAULT 0, started_at TEXT NOT NULL DEFAULT '',
  completed_at TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p26_answers (
  id INTEGER PRIMARY KEY AUTOINCREMENT, answer_uid TEXT NOT NULL UNIQUE,
  attempt_uid TEXT NOT NULL DEFAULT '', question_uid TEXT NOT NULL DEFAULT '',
  answer TEXT NOT NULL DEFAULT '', correct INTEGER NOT NULL DEFAULT 0,
  points INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p26_certificates (
  id INTEGER PRIMARY KEY AUTOINCREMENT, certificate_uid TEXT NOT NULL UNIQUE,
  employee_uid TEXT NOT NULL DEFAULT '', training_uid TEXT NOT NULL DEFAULT '',
  course_uid TEXT NOT NULL DEFAULT '', title TEXT NOT NULL DEFAULT '',
  issued_at TEXT NOT NULL DEFAULT '', expires_at TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'issued', evidence_ref TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p26_qualifications (
  id INTEGER PRIMARY KEY AUTOINCREMENT, qualification_uid TEXT NOT NULL UNIQUE,
  employee_uid TEXT NOT NULL DEFAULT '', title TEXT NOT NULL DEFAULT '',
  level TEXT NOT NULL DEFAULT 'basic', status TEXT NOT NULL DEFAULT 'active',
  valid_until TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p26_content_items (
  id INTEGER PRIMARY KEY AUTOINCREMENT, content_uid TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL DEFAULT '', content_type TEXT NOT NULL DEFAULT 'article',
  body TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'draft',
  owner TEXT NOT NULL DEFAULT '', tags TEXT NOT NULL DEFAULT '[]',
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p26_content_revisions (
  id INTEGER PRIMARY KEY AUTOINCREMENT, revision_uid TEXT NOT NULL UNIQUE,
  content_uid TEXT NOT NULL DEFAULT '', version INTEGER NOT NULL DEFAULT 1,
  body TEXT NOT NULL DEFAULT '', summary TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p26_campaigns (
  id INTEGER PRIMARY KEY AUTOINCREMENT, campaign_uid TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
  campaign_type TEXT NOT NULL DEFAULT 'awareness', status TEXT NOT NULL DEFAULT 'draft',
  owner TEXT NOT NULL DEFAULT '', start_at TEXT NOT NULL DEFAULT '',
  end_at TEXT NOT NULL DEFAULT '', approval_status TEXT NOT NULL DEFAULT 'pending',
  tags TEXT NOT NULL DEFAULT '[]', created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p26_campaign_audiences (
  id INTEGER PRIMARY KEY AUTOINCREMENT, audience_uid TEXT NOT NULL UNIQUE,
  campaign_uid TEXT NOT NULL DEFAULT '', department_uid TEXT NOT NULL DEFAULT '',
  employee_uid TEXT NOT NULL DEFAULT '', employee_ref TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'selected', created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p26_phishing_templates (
  id INTEGER PRIMARY KEY AUTOINCREMENT, template_uid TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL DEFAULT '', category TEXT NOT NULL DEFAULT 'phishing',
  difficulty TEXT NOT NULL DEFAULT 'medium', subject TEXT NOT NULL DEFAULT '',
  body TEXT NOT NULL DEFAULT '', indicators TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'draft', created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p26_phishing_simulations (
  id INTEGER PRIMARY KEY AUTOINCREMENT, simulation_uid TEXT NOT NULL UNIQUE,
  campaign_uid TEXT NOT NULL DEFAULT '', template_uid TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'prepared',
  dry_run INTEGER NOT NULL DEFAULT 1, external INTEGER NOT NULL DEFAULT 0,
  approval_status TEXT NOT NULL DEFAULT 'pending', scheduled_at TEXT NOT NULL DEFAULT '',
  owner TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p26_phishing_recipients (
  id INTEGER PRIMARY KEY AUTOINCREMENT, recipient_uid TEXT NOT NULL UNIQUE,
  simulation_uid TEXT NOT NULL DEFAULT '', employee_uid TEXT NOT NULL DEFAULT '',
  employee_ref TEXT NOT NULL DEFAULT '', contact_ref TEXT NOT NULL DEFAULT '[REDACTED]',
  status TEXT NOT NULL DEFAULT 'draft', approved INTEGER NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p26_phishing_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, event_uid TEXT NOT NULL UNIQUE,
  simulation_uid TEXT NOT NULL DEFAULT '', recipient_uid TEXT NOT NULL DEFAULT '',
  event_type TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '{}',
  occurred_at TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p26_phishing_reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT, report_uid TEXT NOT NULL UNIQUE,
  simulation_uid TEXT NOT NULL DEFAULT '', employee_uid TEXT NOT NULL DEFAULT '',
  employee_ref TEXT NOT NULL DEFAULT '', report_type TEXT NOT NULL DEFAULT 'phishing',
  status TEXT NOT NULL DEFAULT 'open', summary TEXT NOT NULL DEFAULT '',
  rationale TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p26_social_engineering_scenarios (
  id INTEGER PRIMARY KEY AUTOINCREMENT, scenario_uid TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL DEFAULT '', scenario_type TEXT NOT NULL DEFAULT 'phishing',
  description TEXT NOT NULL DEFAULT '', indicators TEXT NOT NULL DEFAULT '[]',
  mitigation TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'draft',
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p26_human_risks (
  id INTEGER PRIMARY KEY AUTOINCREMENT, risk_uid TEXT NOT NULL UNIQUE,
  employee_uid TEXT NOT NULL DEFAULT '', employee_ref TEXT NOT NULL DEFAULT '',
  department_uid TEXT NOT NULL DEFAULT '', score INTEGER NOT NULL DEFAULT 0,
  risk_level TEXT NOT NULL DEFAULT 'low', factors TEXT NOT NULL DEFAULT '[]',
  explanation TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'open',
  review_status TEXT NOT NULL DEFAULT 'pending', reviewed_by TEXT NOT NULL DEFAULT '',
  review_rationale TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p26_human_risks_level ON p26_human_risks(risk_level, id DESC);
CREATE TABLE IF NOT EXISTS p26_risk_factors (
  id INTEGER PRIMARY KEY AUTOINCREMENT, factor_uid TEXT NOT NULL UNIQUE,
  risk_uid TEXT NOT NULL DEFAULT '', factor_type TEXT NOT NULL DEFAULT '',
  weight INTEGER NOT NULL DEFAULT 0, detail TEXT NOT NULL DEFAULT '{}',
  evidence_ref TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p26_risk_interventions (
  id INTEGER PRIMARY KEY AUTOINCREMENT, intervention_uid TEXT NOT NULL UNIQUE,
  risk_uid TEXT NOT NULL DEFAULT '', action TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'planned', owner TEXT NOT NULL DEFAULT '',
  due_at TEXT NOT NULL DEFAULT '', completed_at TEXT NOT NULL DEFAULT '',
  rationale TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p26_calendar (
  id INTEGER PRIMARY KEY AUTOINCREMENT, calendar_uid TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active', owner TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p26_calendar_entries (
  id INTEGER PRIMARY KEY AUTOINCREMENT, entry_uid TEXT NOT NULL UNIQUE,
  calendar_uid TEXT NOT NULL DEFAULT '', title TEXT NOT NULL DEFAULT '',
  entry_type TEXT NOT NULL DEFAULT 'training', start_at TEXT NOT NULL DEFAULT '',
  end_at TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'planned',
  ref_uid TEXT NOT NULL DEFAULT '', owner TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p26_notifications (
  id INTEGER PRIMARY KEY AUTOINCREMENT, notification_uid TEXT NOT NULL UNIQUE,
  template_id TEXT NOT NULL DEFAULT '', channel TEXT NOT NULL DEFAULT 'internal',
  subject TEXT NOT NULL DEFAULT '', body TEXT NOT NULL DEFAULT '',
  audience TEXT NOT NULL DEFAULT 'internal', recipients TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'prepared', delivery_status TEXT NOT NULL DEFAULT 'nicht versendet',
  acknowledgement TEXT NOT NULL DEFAULT 'nicht bestätigt', external INTEGER NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p26_notification_templates (
  id INTEGER PRIMARY KEY AUTOINCREMENT, template_uid TEXT NOT NULL UNIQUE,
  template_id TEXT NOT NULL UNIQUE, title TEXT NOT NULL DEFAULT '',
  channel TEXT NOT NULL DEFAULT 'internal', subject TEXT NOT NULL DEFAULT '',
  body TEXT NOT NULL DEFAULT '', audience TEXT NOT NULL DEFAULT 'internal',
  external_allowed INTEGER NOT NULL DEFAULT 0, active INTEGER NOT NULL DEFAULT 1,
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p26_governance_records (
  id INTEGER PRIMARY KEY AUTOINCREMENT, record_uid TEXT NOT NULL UNIQUE,
  record_type TEXT NOT NULL DEFAULT 'policy', title TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'draft',
  owner TEXT NOT NULL DEFAULT '', evidence_ref TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p26_consents (
  id INTEGER PRIMARY KEY AUTOINCREMENT, consent_uid TEXT NOT NULL UNIQUE,
  employee_uid TEXT NOT NULL DEFAULT '', employee_ref TEXT NOT NULL DEFAULT '',
  consent_type TEXT NOT NULL DEFAULT 'awareness', status TEXT NOT NULL DEFAULT 'pending',
  granted_at TEXT NOT NULL DEFAULT '', revoked_at TEXT NOT NULL DEFAULT '',
  rationale TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p26_ai_analyses (
  id INTEGER PRIMARY KEY AUTOINCREMENT, analysis_uid TEXT NOT NULL UNIQUE,
  question TEXT NOT NULL DEFAULT '', answer TEXT NOT NULL DEFAULT '',
  citations TEXT NOT NULL DEFAULT '[]', uncertainties TEXT NOT NULL DEFAULT '[]',
  mode TEXT NOT NULL DEFAULT 'local_deterministic',
  provider_status TEXT NOT NULL DEFAULT 'no_external_provider',
  injection_flags TEXT NOT NULL DEFAULT '[]', actor TEXT NOT NULL DEFAULT 'system',
  reason TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p26_reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT, report_uid TEXT NOT NULL UNIQUE,
  report_type TEXT NOT NULL DEFAULT '', format TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '', period_to TEXT NOT NULL DEFAULT '',
  method TEXT NOT NULL DEFAULT '', sources TEXT NOT NULL DEFAULT '[]',
  data_stand TEXT NOT NULL DEFAULT '', rows INTEGER NOT NULL DEFAULT 0,
  bytes INTEGER NOT NULL DEFAULT 0, created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p26_reports_type ON p26_reports(report_type, id DESC);
CREATE TABLE IF NOT EXISTS p26_event_links (
  id INTEGER PRIMARY KEY AUTOINCREMENT, link_uid TEXT NOT NULL UNIQUE,
  source_type TEXT NOT NULL DEFAULT '', source_ref TEXT NOT NULL DEFAULT '',
  event_uid TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p26_connectors (
  id INTEGER PRIMARY KEY AUTOINCREMENT, connector_uid TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL DEFAULT '', provider TEXT NOT NULL DEFAULT '',
  account_ref TEXT NOT NULL DEFAULT '', auth_mode TEXT NOT NULL DEFAULT '',
  credential_ref TEXT NOT NULL DEFAULT '', credential_fingerprint TEXT NOT NULL DEFAULT '',
  endpoint TEXT NOT NULL DEFAULT '[REDACTED]', status TEXT NOT NULL DEFAULT 'prepared_unverified',
  enabled INTEGER NOT NULL DEFAULT 0, verified INTEGER NOT NULL DEFAULT 0,
  health TEXT NOT NULL DEFAULT 'nicht abgefragt', quota_status TEXT NOT NULL DEFAULT 'nicht abgefragt',
  rate_limit_status TEXT NOT NULL DEFAULT 'nicht abgefragt',
  permission_status TEXT NOT NULL DEFAULT 'unbekannt', created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p26_connector_tests (
  id INTEGER PRIMARY KEY AUTOINCREMENT, test_uid TEXT NOT NULL UNIQUE,
  connector_uid TEXT NOT NULL DEFAULT '', result TEXT NOT NULL DEFAULT 'prepared_unverified',
  detail TEXT NOT NULL DEFAULT '{}', actor TEXT NOT NULL DEFAULT 'system',
  reason TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
);
"""


SCHEMA27 = r"""
CREATE TABLE IF NOT EXISTS p27_sources (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  source_uid TEXT NOT NULL UNIQUE, source TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '', document_hash TEXT NOT NULL DEFAULT '',
  summary TEXT NOT NULL DEFAULT '{}', actor TEXT NOT NULL DEFAULT 'system',
  reason TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p27_settings (
  key TEXT NOT NULL UNIQUE, value TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL, updated_by TEXT NOT NULL DEFAULT 'system'
);
CREATE TABLE IF NOT EXISTS p27_audit_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, event_uid TEXT NOT NULL UNIQUE,
  actor TEXT NOT NULL DEFAULT 'system', actor_id INTEGER,
  action TEXT NOT NULL DEFAULT '', object_uid TEXT NOT NULL DEFAULT '',
  old_values TEXT NOT NULL DEFAULT '{}', new_values TEXT NOT NULL DEFAULT '{}',
  detail TEXT NOT NULL DEFAULT '{}', reason TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p27_audit_action ON p27_audit_events(action, id DESC);
CREATE TABLE IF NOT EXISTS p27_approvals (
  id INTEGER PRIMARY KEY AUTOINCREMENT, approval_uid TEXT NOT NULL UNIQUE,
  action_uid TEXT NOT NULL DEFAULT '', action_type TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT '', actor_id INTEGER,
  decision TEXT NOT NULL DEFAULT 'approved', reason TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  UNIQUE(action_uid, actor)
);
CREATE TABLE IF NOT EXISTS p27_connectors (
  id INTEGER PRIMARY KEY AUTOINCREMENT, connector_uid TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL DEFAULT '', provider TEXT NOT NULL DEFAULT '',
  account_ref TEXT NOT NULL DEFAULT '[REDACTED]', auth_mode TEXT NOT NULL DEFAULT '',
  credential_ref TEXT NOT NULL DEFAULT '[REDACTED]',
  credential_fingerprint TEXT NOT NULL DEFAULT '',
  endpoint TEXT NOT NULL DEFAULT '[REDACTED]',
  status TEXT NOT NULL DEFAULT 'prepared_unverified',
  enabled INTEGER NOT NULL DEFAULT 0, verified INTEGER NOT NULL DEFAULT 0,
  health TEXT NOT NULL DEFAULT 'nicht abgefragt',
  quota_status TEXT NOT NULL DEFAULT 'nicht abgefragt',
  rate_limit_status TEXT NOT NULL DEFAULT 'nicht abgefragt',
  permission_status TEXT NOT NULL DEFAULT 'unbekannt',
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p27_connector_tests (
  id INTEGER PRIMARY KEY AUTOINCREMENT, test_uid TEXT NOT NULL UNIQUE,
  connector_uid TEXT NOT NULL DEFAULT '', result TEXT NOT NULL DEFAULT 'prepared_unverified',
  detail TEXT NOT NULL DEFAULT '{}', actor TEXT NOT NULL DEFAULT 'system',
  reason TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p27_findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT, finding_uid TEXT NOT NULL UNIQUE,
  finding_ref TEXT NOT NULL DEFAULT '', vulnerability_ref TEXT NOT NULL DEFAULT '',
  cve_ref TEXT NOT NULL DEFAULT '', asset_ref TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT 'unknown', score INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'open', source TEXT NOT NULL DEFAULT '',
  redacted_detail TEXT NOT NULL DEFAULT '{}', rationale TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p27_findings_status ON p27_findings(status, id DESC);
CREATE TABLE IF NOT EXISTS p27_finding_links (
  id INTEGER PRIMARY KEY AUTOINCREMENT, link_uid TEXT NOT NULL UNIQUE,
  finding_uid TEXT NOT NULL DEFAULT '', source_type TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '', event_uid TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '{}', created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p27_prioritizations (
  id INTEGER PRIMARY KEY AUTOINCREMENT, prioritization_uid TEXT NOT NULL UNIQUE,
  finding_uid TEXT NOT NULL DEFAULT '', finding_ref TEXT NOT NULL DEFAULT '',
  score INTEGER NOT NULL DEFAULT 0, priority TEXT NOT NULL DEFAULT 'medium',
  rationale TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'documented',
  actor TEXT NOT NULL DEFAULT 'system', reason TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p27_exceptions (
  id INTEGER PRIMARY KEY AUTOINCREMENT, exception_uid TEXT NOT NULL UNIQUE,
  finding_uid TEXT NOT NULL DEFAULT '', asset_ref TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '', rationale TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'pending',
  approval_status TEXT NOT NULL DEFAULT 'pending', expires_at TEXT NOT NULL DEFAULT '',
  owner TEXT NOT NULL DEFAULT '', requester TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p27_tasks (
  id INTEGER PRIMARY KEY AUTOINCREMENT, task_uid TEXT NOT NULL UNIQUE,
  finding_uid TEXT NOT NULL DEFAULT '', exception_uid TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'open', priority TEXT NOT NULL DEFAULT 'normal',
  owner TEXT NOT NULL DEFAULT '', due_at TEXT NOT NULL DEFAULT '',
  completed_at TEXT NOT NULL DEFAULT '', rationale TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p27_tasks_status ON p27_tasks(status, id DESC);
CREATE TABLE IF NOT EXISTS p27_task_dependencies (
  id INTEGER PRIMARY KEY AUTOINCREMENT, dependency_uid TEXT NOT NULL UNIQUE,
  task_uid TEXT NOT NULL DEFAULT '', depends_on_task_uid TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active', reason TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p27_asset_groups (
  id INTEGER PRIMARY KEY AUTOINCREMENT, asset_group_uid TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
  owner TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'active',
  tags TEXT NOT NULL DEFAULT '[]', created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p27_asset_group_members (
  id INTEGER PRIMARY KEY AUTOINCREMENT, member_uid TEXT NOT NULL UNIQUE,
  asset_group_uid TEXT NOT NULL DEFAULT '', asset_ref TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active', detail TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p27_policies (
  id INTEGER PRIMARY KEY AUTOINCREMENT, policy_uid TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
  policy_type TEXT NOT NULL DEFAULT 'general', status TEXT NOT NULL DEFAULT 'draft',
  owner TEXT NOT NULL DEFAULT '', rules TEXT NOT NULL DEFAULT '{}',
  approval_status TEXT NOT NULL DEFAULT 'pending', reason TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p27_patch_catalog (
  id INTEGER PRIMARY KEY AUTOINCREMENT, patch_uid TEXT NOT NULL UNIQUE,
  patch_ref TEXT NOT NULL DEFAULT '', title TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL DEFAULT 'general', severity TEXT NOT NULL DEFAULT 'unknown',
  cve_ref TEXT NOT NULL DEFAULT '', asset_ref TEXT NOT NULL DEFAULT '',
  version TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'local', description TEXT NOT NULL DEFAULT '',
  redacted_detail TEXT NOT NULL DEFAULT '{}', created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p27_patch_packages (
  id INTEGER PRIMARY KEY AUTOINCREMENT, package_uid TEXT NOT NULL UNIQUE,
  patch_uid TEXT NOT NULL DEFAULT '', version TEXT NOT NULL DEFAULT '',
  platform TEXT NOT NULL DEFAULT '', source_ref TEXT NOT NULL DEFAULT '[REDACTED]',
  checksum TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'local',
  detail TEXT NOT NULL DEFAULT '{}', created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p27_patch_compliance (
  id INTEGER PRIMARY KEY AUTOINCREMENT, compliance_uid TEXT NOT NULL UNIQUE,
  asset_group_uid TEXT NOT NULL DEFAULT '', patch_uid TEXT NOT NULL DEFAULT '',
  target_count INTEGER NOT NULL DEFAULT 0, compliant_count INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'unknown', rationale TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p27_sla_policies (
  id INTEGER PRIMARY KEY AUTOINCREMENT, sla_policy_uid TEXT NOT NULL UNIQUE,
  severity TEXT NOT NULL DEFAULT 'unknown', target_hours INTEGER NOT NULL DEFAULT 0,
  warn_ratio REAL NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'active',
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p27_sla_tracking (
  id INTEGER PRIMARY KEY AUTOINCREMENT, tracking_uid TEXT NOT NULL UNIQUE,
  finding_uid TEXT NOT NULL DEFAULT '', sla_policy_uid TEXT NOT NULL DEFAULT '',
  due_at TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'on_track',
  breached INTEGER NOT NULL DEFAULT 0, rationale TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p27_maintenance_windows (
  id INTEGER PRIMARY KEY AUTOINCREMENT, window_uid TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
  start_at TEXT NOT NULL DEFAULT '', end_at TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'planned', approval_status TEXT NOT NULL DEFAULT 'pending',
  auto_scheduled INTEGER NOT NULL DEFAULT 0, owner TEXT NOT NULL DEFAULT '',
  rationale TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p27_schedule_entries (
  id INTEGER PRIMARY KEY AUTOINCREMENT, entry_uid TEXT NOT NULL UNIQUE,
  window_uid TEXT NOT NULL DEFAULT '', title TEXT NOT NULL DEFAULT '',
  entry_type TEXT NOT NULL DEFAULT 'maintenance', start_at TEXT NOT NULL DEFAULT '',
  end_at TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'planned',
  ref_uid TEXT NOT NULL DEFAULT '', owner TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p27_change_records (
  id INTEGER PRIMARY KEY AUTOINCREMENT, change_uid TEXT NOT NULL UNIQUE,
  window_uid TEXT NOT NULL DEFAULT '', title TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'draft',
  approval_status TEXT NOT NULL DEFAULT 'pending', owner TEXT NOT NULL DEFAULT '',
  evidence_ref TEXT NOT NULL DEFAULT '', reason TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p27_deployment_plans (
  id INTEGER PRIMARY KEY AUTOINCREMENT, plan_uid TEXT NOT NULL UNIQUE,
  change_uid TEXT NOT NULL DEFAULT '', title TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'draft',
  approval_status TEXT NOT NULL DEFAULT 'pending', dry_run INTEGER NOT NULL DEFAULT 1,
  owner TEXT NOT NULL DEFAULT '', rationale TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p27_plan_steps (
  id INTEGER PRIMARY KEY AUTOINCREMENT, step_uid TEXT NOT NULL UNIQUE,
  plan_uid TEXT NOT NULL DEFAULT '', sequence INTEGER NOT NULL DEFAULT 0,
  action TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'planned', ref_uid TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p27_deployment_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, run_uid TEXT NOT NULL UNIQUE,
  plan_uid TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'prepared',
  approval_status TEXT NOT NULL DEFAULT 'pending', dry_run INTEGER NOT NULL DEFAULT 1,
  external INTEGER NOT NULL DEFAULT 0, execution_enabled INTEGER NOT NULL DEFAULT 0,
  requester TEXT NOT NULL DEFAULT '', started_at TEXT NOT NULL DEFAULT '',
  finished_at TEXT NOT NULL DEFAULT '', result TEXT NOT NULL DEFAULT '',
  rationale TEXT NOT NULL DEFAULT '', reason TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p27_runs_status ON p27_deployment_runs(status, id DESC);
CREATE TABLE IF NOT EXISTS p27_run_targets (
  id INTEGER PRIMARY KEY AUTOINCREMENT, target_uid TEXT NOT NULL UNIQUE,
  run_uid TEXT NOT NULL DEFAULT '', asset_ref TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'planned', result TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p27_rollback_plans (
  id INTEGER PRIMARY KEY AUTOINCREMENT, rollback_uid TEXT NOT NULL UNIQUE,
  run_uid TEXT NOT NULL DEFAULT '', plan_uid TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'draft', approval_status TEXT NOT NULL DEFAULT 'pending',
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p27_rollback_actions (
  id INTEGER PRIMARY KEY AUTOINCREMENT, action_uid TEXT NOT NULL UNIQUE,
  rollback_uid TEXT NOT NULL DEFAULT '', sequence INTEGER NOT NULL DEFAULT 0,
  action TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'planned',
  ref_uid TEXT NOT NULL DEFAULT '', result TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p27_verifications (
  id INTEGER PRIMARY KEY AUTOINCREMENT, verification_uid TEXT NOT NULL UNIQUE,
  run_uid TEXT NOT NULL DEFAULT '', result TEXT NOT NULL DEFAULT '',
  rationale TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'pending',
  verified_by TEXT NOT NULL DEFAULT '', verified_at TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT 'system', reason TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p27_test_results (
  id INTEGER PRIMARY KEY AUTOINCREMENT, test_uid TEXT NOT NULL UNIQUE,
  verification_uid TEXT NOT NULL DEFAULT '', title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'planned', result TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '{}', created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p27_evidence (
  id INTEGER PRIMARY KEY AUTOINCREMENT, evidence_uid TEXT NOT NULL UNIQUE,
  verification_uid TEXT NOT NULL DEFAULT '', finding_uid TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '', evidence_type TEXT NOT NULL DEFAULT 'document',
  artifact_ref TEXT NOT NULL DEFAULT '[REDACTED]', hash TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'recorded', detail TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p27_metrics (
  id INTEGER PRIMARY KEY AUTOINCREMENT, metric_uid TEXT NOT NULL UNIQUE,
  metric_type TEXT NOT NULL DEFAULT '', name TEXT NOT NULL DEFAULT '',
  value REAL NOT NULL DEFAULT 0, unit TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'recorded', detail TEXT NOT NULL DEFAULT '{}',
  period_from TEXT NOT NULL DEFAULT '', period_to TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p27_analytics_snapshots (
  id INTEGER PRIMARY KEY AUTOINCREMENT, snapshot_uid TEXT NOT NULL UNIQUE,
  snapshot_type TEXT NOT NULL DEFAULT '', period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '', summary TEXT NOT NULL DEFAULT '{}',
  metrics TEXT NOT NULL DEFAULT '[]', method TEXT NOT NULL DEFAULT 'local',
  sources TEXT NOT NULL DEFAULT '[]', status TEXT NOT NULL DEFAULT 'recorded',
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p27_lessons_learned (
  id INTEGER PRIMARY KEY AUTOINCREMENT, lesson_uid TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
  recommendation TEXT NOT NULL DEFAULT '', finding_uid TEXT NOT NULL DEFAULT '',
  run_uid TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'open',
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p27_compliance_records (
  id INTEGER PRIMARY KEY AUTOINCREMENT, record_uid TEXT NOT NULL UNIQUE,
  policy_uid TEXT NOT NULL DEFAULT '', exception_uid TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'documented',
  evidence_ref TEXT NOT NULL DEFAULT '', rationale TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p27_notifications (
  id INTEGER PRIMARY KEY AUTOINCREMENT, notification_uid TEXT NOT NULL UNIQUE,
  template_id TEXT NOT NULL DEFAULT '', channel TEXT NOT NULL DEFAULT 'internal',
  subject TEXT NOT NULL DEFAULT '', body TEXT NOT NULL DEFAULT '',
  audience TEXT NOT NULL DEFAULT 'internal', recipients TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'prepared', delivery_status TEXT NOT NULL DEFAULT 'nicht versendet',
  acknowledgement TEXT NOT NULL DEFAULT 'nicht bestätigt', external INTEGER NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p27_notification_templates (
  id INTEGER PRIMARY KEY AUTOINCREMENT, template_uid TEXT NOT NULL UNIQUE,
  template_id TEXT NOT NULL UNIQUE, title TEXT NOT NULL DEFAULT '',
  channel TEXT NOT NULL DEFAULT 'internal', subject TEXT NOT NULL DEFAULT '',
  body TEXT NOT NULL DEFAULT '', audience TEXT NOT NULL DEFAULT 'internal',
  external_allowed INTEGER NOT NULL DEFAULT 0, active INTEGER NOT NULL DEFAULT 1,
  created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p27_ai_analyses (
  id INTEGER PRIMARY KEY AUTOINCREMENT, analysis_uid TEXT NOT NULL UNIQUE,
  question TEXT NOT NULL DEFAULT '', answer TEXT NOT NULL DEFAULT '',
  citations TEXT NOT NULL DEFAULT '[]', uncertainties TEXT NOT NULL DEFAULT '[]',
  mode TEXT NOT NULL DEFAULT 'local_deterministic',
  provider_status TEXT NOT NULL DEFAULT 'no_external_provider',
  injection_flags TEXT NOT NULL DEFAULT '[]', actor TEXT NOT NULL DEFAULT 'system',
  reason TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p27_reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT, report_uid TEXT NOT NULL UNIQUE,
  report_type TEXT NOT NULL DEFAULT '', format TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '', period_to TEXT NOT NULL DEFAULT '',
  method TEXT NOT NULL DEFAULT '', sources TEXT NOT NULL DEFAULT '[]',
  data_stand TEXT NOT NULL DEFAULT '', rows INTEGER NOT NULL DEFAULT 0,
  bytes INTEGER NOT NULL DEFAULT 0, created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p27_reports_type ON p27_reports(report_type, id DESC);
CREATE TABLE IF NOT EXISTS p27_event_links (
  id INTEGER PRIMARY KEY AUTOINCREMENT, link_uid TEXT NOT NULL UNIQUE,
  source_type TEXT NOT NULL DEFAULT '', source_ref TEXT NOT NULL DEFAULT '',
  event_uid TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p27_baselines (
  id INTEGER PRIMARY KEY AUTOINCREMENT, baseline_uid TEXT NOT NULL UNIQUE,
  baseline_type TEXT NOT NULL DEFAULT 'baseline', title TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'documented',
  detail TEXT NOT NULL DEFAULT '{}', created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS p27_export_audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT, export_uid TEXT NOT NULL UNIQUE,
  report_uid TEXT NOT NULL DEFAULT '', format TEXT NOT NULL DEFAULT '',
  rows INTEGER NOT NULL DEFAULT 0, bytes INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'documented', actor TEXT NOT NULL DEFAULT 'system',
  actor_id INTEGER, client_ip TEXT NOT NULL DEFAULT '', reason TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
"""


SCHEMA28 = r"""
CREATE TABLE IF NOT EXISTS p30_sources (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  source_uid TEXT NOT NULL UNIQUE,
  source_type TEXT NOT NULL DEFAULT 'local_json',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_sources_created ON p30_sources(created_at);
CREATE TABLE IF NOT EXISTS p30_settings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  setting_uid TEXT NOT NULL UNIQUE,
  key TEXT NOT NULL UNIQUE,
  value_text TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_settings_created ON p30_settings(created_at);
CREATE TABLE IF NOT EXISTS p30_audit_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  audit_uid TEXT NOT NULL UNIQUE,
  action TEXT NOT NULL DEFAULT '',
  entity TEXT NOT NULL DEFAULT '',
  entity_id TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_audit_events_created ON p30_audit_events(created_at);
CREATE TABLE IF NOT EXISTS p30_approvals (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  approval_uid TEXT NOT NULL UNIQUE,
  action_uid TEXT NOT NULL DEFAULT '',
  approver TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_approvals_created ON p30_approvals(created_at);
CREATE TABLE IF NOT EXISTS p30_connectors (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  connector_uid TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL DEFAULT '',
  provider TEXT NOT NULL DEFAULT '',
  endpoint TEXT NOT NULL DEFAULT '[REDACTED]',
  credential_ref TEXT NOT NULL DEFAULT '[REDACTED]',
  enabled INTEGER NOT NULL DEFAULT 0,
  verified INTEGER NOT NULL DEFAULT 0,
  health TEXT NOT NULL DEFAULT 'nicht abgefragt',
  quota TEXT NOT NULL DEFAULT 'nicht abgefragt',
  rate TEXT NOT NULL DEFAULT 'nicht abgefragt',
  permission_status TEXT NOT NULL DEFAULT 'unbekannt',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_connectors_created ON p30_connectors(created_at);
CREATE TABLE IF NOT EXISTS p30_connector_tests (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  test_uid TEXT NOT NULL UNIQUE,
  connector_uid TEXT NOT NULL DEFAULT '',
  result TEXT NOT NULL DEFAULT 'prepared_unverified',
  checked INTEGER NOT NULL DEFAULT 0,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_connector_tests_created ON p30_connector_tests(created_at);
CREATE TABLE IF NOT EXISTS p30_metric_catalog (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  metric_uid TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL DEFAULT '',
  definition TEXT NOT NULL DEFAULT '',
  unit TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_metric_catalog_created ON p30_metric_catalog(created_at);
CREATE TABLE IF NOT EXISTS p30_metric_definitions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  definition_uid TEXT NOT NULL UNIQUE,
  formula TEXT NOT NULL DEFAULT '',
  measurement_period TEXT NOT NULL DEFAULT '',
  aggregation TEXT NOT NULL DEFAULT '',
  dimensions TEXT NOT NULL DEFAULT '[]',
  owner TEXT NOT NULL DEFAULT 'soc_admin',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_metric_definitions_created ON p30_metric_definitions(created_at);
CREATE TABLE IF NOT EXISTS p30_definition_versions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  version_uid TEXT NOT NULL UNIQUE,
  definition_uid TEXT NOT NULL DEFAULT '',
  version TEXT NOT NULL DEFAULT '1.0',
  snapshot TEXT NOT NULL DEFAULT '{}',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_definition_versions_created ON p30_definition_versions(created_at);
CREATE TABLE IF NOT EXISTS p30_dimensions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  dimension_uid TEXT NOT NULL UNIQUE,
  dimension_key TEXT NOT NULL DEFAULT '',
  allowed_values TEXT NOT NULL DEFAULT '[]',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_dimensions_created ON p30_dimensions(created_at);
CREATE TABLE IF NOT EXISTS p30_data_points (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  point_uid TEXT NOT NULL UNIQUE,
  observed_at TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_data_points_created ON p30_data_points(created_at);
CREATE TABLE IF NOT EXISTS p30_aggregates (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  aggregate_uid TEXT NOT NULL UNIQUE,
  aggregation TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_aggregates_created ON p30_aggregates(created_at);
CREATE TABLE IF NOT EXISTS p30_snapshots (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  snapshot_uid TEXT NOT NULL UNIQUE,
  scope TEXT NOT NULL DEFAULT '',
  data_stand TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_snapshots_created ON p30_snapshots(created_at);
CREATE TABLE IF NOT EXISTS p30_snapshot_series (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  series_uid TEXT NOT NULL UNIQUE,
  snapshot_uid TEXT NOT NULL DEFAULT '',
  position INTEGER NOT NULL DEFAULT 0,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_snapshot_series_created ON p30_snapshot_series(created_at);
CREATE TABLE IF NOT EXISTS p30_targets (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  target_uid TEXT NOT NULL UNIQUE,
  target_value REAL,
  threshold_warn REAL,
  threshold_critical REAL,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_targets_created ON p30_targets(created_at);
CREATE TABLE IF NOT EXISTS p30_slo_evaluations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  evaluation_uid TEXT NOT NULL UNIQUE,
  slo_ref TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_slo_evaluations_created ON p30_slo_evaluations(created_at);
CREATE TABLE IF NOT EXISTS p30_metric_alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  alert_uid TEXT NOT NULL UNIQUE,
  severity TEXT NOT NULL DEFAULT 'info',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_metric_alerts_created ON p30_metric_alerts(created_at);
CREATE TABLE IF NOT EXISTS p30_alert_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  history_uid TEXT NOT NULL UNIQUE,
  alert_uid TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_alert_history_created ON p30_alert_history(created_at);
CREATE TABLE IF NOT EXISTS p30_alert_routes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  route_uid TEXT NOT NULL UNIQUE,
  alert_uid TEXT NOT NULL DEFAULT '',
  role TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_alert_routes_created ON p30_alert_routes(created_at);
CREATE TABLE IF NOT EXISTS p30_event_links (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  link_uid TEXT NOT NULL UNIQUE,
  event_uid TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_event_links_created ON p30_event_links(created_at);
CREATE TABLE IF NOT EXISTS p30_incident_links (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  link_uid TEXT NOT NULL UNIQUE,
  incident_uid TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_incident_links_created ON p30_incident_links(created_at);
CREATE TABLE IF NOT EXISTS p30_operational_metrics (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  metric_uid TEXT NOT NULL UNIQUE,
  events_ingested INTEGER NOT NULL DEFAULT 0,
  events_per_hour REAL,
  latency_p95 REAL,
  queue_depth INTEGER NOT NULL DEFAULT 0,
  error_rate REAL,
  duplicate_ratio REAL,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_operational_metrics_created ON p30_operational_metrics(created_at);
CREATE TABLE IF NOT EXISTS p30_incident_metrics (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  metric_uid TEXT NOT NULL UNIQUE,
  mttd_minutes REAL,
  mtta_minutes REAL,
  mttr_minutes REAL,
  mtr_minutes REAL,
  incidents_open INTEGER NOT NULL DEFAULT 0,
  incidents_critical INTEGER NOT NULL DEFAULT 0,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_incident_metrics_created ON p30_incident_metrics(created_at);
CREATE TABLE IF NOT EXISTS p30_detection_metrics (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  metric_uid TEXT NOT NULL UNIQUE,
  alert_volume INTEGER NOT NULL DEFAULT 0,
  false_positive_rate REAL,
  ack_rate REAL,
  rule_hit_rate REAL,
  detection_coverage REAL,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_detection_metrics_created ON p30_detection_metrics(created_at);
CREATE TABLE IF NOT EXISTS p30_analyst_metrics (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  metric_uid TEXT NOT NULL UNIQUE,
  team TEXT NOT NULL DEFAULT '',
  shift TEXT NOT NULL DEFAULT '',
  workload_index REAL,
  tasks_completed INTEGER NOT NULL DEFAULT 0,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_analyst_metrics_created ON p30_analyst_metrics(created_at);
CREATE TABLE IF NOT EXISTS p30_team_metrics (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  metric_uid TEXT NOT NULL UNIQUE,
  team TEXT NOT NULL DEFAULT '',
  capacity_hours REAL,
  backlog INTEGER NOT NULL DEFAULT 0,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_team_metrics_created ON p30_team_metrics(created_at);
CREATE TABLE IF NOT EXISTS p30_sla_metrics (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  metric_uid TEXT NOT NULL UNIQUE,
  compliance_rate REAL,
  breaches INTEGER NOT NULL DEFAULT 0,
  pauses INTEGER NOT NULL DEFAULT 0,
  escalations INTEGER NOT NULL DEFAULT 0,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_sla_metrics_created ON p30_sla_metrics(created_at);
CREATE TABLE IF NOT EXISTS p30_efficiency_metrics (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  metric_uid TEXT NOT NULL UNIQUE,
  automation_rate REAL,
  dedup_ratio REAL,
  queue_utilization REAL,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_efficiency_metrics_created ON p30_efficiency_metrics(created_at);
CREATE TABLE IF NOT EXISTS p30_soar_metrics (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  metric_uid TEXT NOT NULL UNIQUE,
  rules_active INTEGER NOT NULL DEFAULT 0,
  executions INTEGER NOT NULL DEFAULT 0,
  pending_approvals INTEGER NOT NULL DEFAULT 0,
  automation_rate REAL,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_soar_metrics_created ON p30_soar_metrics(created_at);
CREATE TABLE IF NOT EXISTS p30_threat_intel_metrics (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  metric_uid TEXT NOT NULL UNIQUE,
  active_iocs INTEGER NOT NULL DEFAULT 0,
  feed_freshness_hours REAL,
  correlation_hits INTEGER NOT NULL DEFAULT 0,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_threat_intel_metrics_created ON p30_threat_intel_metrics(created_at);
CREATE TABLE IF NOT EXISTS p30_vulnerability_metrics (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  metric_uid TEXT NOT NULL UNIQUE,
  open_vulns INTEGER NOT NULL DEFAULT 0,
  critical_vulns INTEGER NOT NULL DEFAULT 0,
  overdue_vulns INTEGER NOT NULL DEFAULT 0,
  mean_time_to_remediate REAL,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_vulnerability_metrics_created ON p30_vulnerability_metrics(created_at);
CREATE TABLE IF NOT EXISTS p30_risk_metrics (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  metric_uid TEXT NOT NULL UNIQUE,
  security_score REAL,
  high_risks_open INTEGER NOT NULL DEFAULT 0,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_risk_metrics_created ON p30_risk_metrics(created_at);
CREATE TABLE IF NOT EXISTS p30_compliance_metrics (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  metric_uid TEXT NOT NULL UNIQUE,
  assessment_rate REAL,
  open_findings INTEGER NOT NULL DEFAULT 0,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_compliance_metrics_created ON p30_compliance_metrics(created_at);
CREATE TABLE IF NOT EXISTS p30_quality_metrics (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  metric_uid TEXT NOT NULL UNIQUE,
  quality_score REAL,
  test_pass_rate REAL,
  open_issues INTEGER NOT NULL DEFAULT 0,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_quality_metrics_created ON p30_quality_metrics(created_at);
CREATE TABLE IF NOT EXISTS p30_cost_entries (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  cost_uid TEXT NOT NULL UNIQUE,
  amount REAL,
  currency TEXT NOT NULL DEFAULT 'EUR',
  booked_at TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_cost_entries_created ON p30_cost_entries(created_at);
CREATE TABLE IF NOT EXISTS p30_capacity_entries (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  capacity_uid TEXT NOT NULL UNIQUE,
  available_hours REAL,
  requested_hours REAL,
  queue_pressure REAL,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_capacity_entries_created ON p30_capacity_entries(created_at);
CREATE TABLE IF NOT EXISTS p30_strategy_objectives (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  objective_uid TEXT NOT NULL UNIQUE,
  owner TEXT NOT NULL DEFAULT '',
  target TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_strategy_objectives_created ON p30_strategy_objectives(created_at);
CREATE TABLE IF NOT EXISTS p30_strategy_initiatives (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  initiative_uid TEXT NOT NULL UNIQUE,
  objective_uid TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_strategy_initiatives_created ON p30_strategy_initiatives(created_at);
CREATE TABLE IF NOT EXISTS p30_executive_briefings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  briefing_uid TEXT NOT NULL UNIQUE,
  period TEXT NOT NULL DEFAULT '',
  summary TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_executive_briefings_created ON p30_executive_briefings(created_at);
CREATE TABLE IF NOT EXISTS p30_reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  report_uid TEXT NOT NULL UNIQUE,
  report_type TEXT NOT NULL DEFAULT '',
  format TEXT NOT NULL DEFAULT 'json',
  data_stand TEXT NOT NULL DEFAULT '',
  rows INTEGER NOT NULL DEFAULT 0,
  bytes INTEGER NOT NULL DEFAULT 0,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_reports_created ON p30_reports(created_at);
CREATE TABLE IF NOT EXISTS p30_export_audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  export_uid TEXT NOT NULL UNIQUE,
  report_uid TEXT NOT NULL DEFAULT '',
  client_ip TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_export_audit_created ON p30_export_audit(created_at);
CREATE TABLE IF NOT EXISTS p30_notifications (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  notification_uid TEXT NOT NULL UNIQUE,
  recipient TEXT NOT NULL DEFAULT '',
  delivery_status TEXT NOT NULL DEFAULT 'nicht versendet',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_notifications_created ON p30_notifications(created_at);
CREATE TABLE IF NOT EXISTS p30_ai_analyses (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  analysis_uid TEXT NOT NULL UNIQUE,
  question TEXT NOT NULL DEFAULT '',
  answer TEXT NOT NULL DEFAULT '',
  injection_blocked INTEGER NOT NULL DEFAULT 0,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_ai_analyses_created ON p30_ai_analyses(created_at);
"""


SCHEMA_P23 = r"""
CREATE TABLE IF NOT EXISTS p23_settings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  setting_uid TEXT NOT NULL UNIQUE,
  key TEXT NOT NULL UNIQUE,
  value_text TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p23_settings_created ON p23_settings(created_at);
CREATE TABLE IF NOT EXISTS p23_audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  audit_uid TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'recorded',
  action TEXT NOT NULL DEFAULT '',
  entity TEXT NOT NULL DEFAULT '',
  entity_id TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  reason TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p23_audit_created ON p23_audit(created_at);
CREATE TABLE IF NOT EXISTS p23_assets (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  asset_uid TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  hostname TEXT NOT NULL DEFAULT '',
  ip TEXT NOT NULL DEFAULT '',
  mac TEXT NOT NULL DEFAULT '',
  subnet_uid TEXT NOT NULL DEFAULT '',
  vlan_uid TEXT NOT NULL DEFAULT '',
  location_uid TEXT NOT NULL DEFAULT '',
  device_type TEXT NOT NULL DEFAULT '',
  os TEXT NOT NULL DEFAULT '',
  owner TEXT NOT NULL DEFAULT '',
  criticality TEXT NOT NULL DEFAULT 'medium',
  tags TEXT NOT NULL DEFAULT '[]',
  details TEXT NOT NULL DEFAULT '{}',
  source_module TEXT NOT NULL DEFAULT 'P23',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p23_assets_created ON p23_assets(created_at);
CREATE INDEX IF NOT EXISTS idx_p23_assets_ip ON p23_assets(ip);
CREATE TABLE IF NOT EXISTS p23_interfaces (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  interface_uid TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  asset_uid TEXT NOT NULL DEFAULT '',
  name TEXT NOT NULL DEFAULT '',
  ip TEXT NOT NULL DEFAULT '',
  mac TEXT NOT NULL DEFAULT '',
  speed TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p23_interfaces_created ON p23_interfaces(created_at);
CREATE TABLE IF NOT EXISTS p23_subnets (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  subnet_uid TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  cidr TEXT NOT NULL DEFAULT '',
  gateway TEXT NOT NULL DEFAULT '',
  vlan_uid TEXT NOT NULL DEFAULT '',
  location_uid TEXT NOT NULL DEFAULT '',
  criticality TEXT NOT NULL DEFAULT 'medium',
  details TEXT NOT NULL DEFAULT '{}',
  reason TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p23_subnets_created ON p23_subnets(created_at);
CREATE TABLE IF NOT EXISTS p23_vlans (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  vlan_uid TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  vlan_id TEXT NOT NULL DEFAULT '',
  name TEXT NOT NULL DEFAULT '',
  segment_type TEXT NOT NULL DEFAULT '',
  criticality TEXT NOT NULL DEFAULT 'medium',
  details TEXT NOT NULL DEFAULT '{}',
  reason TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p23_vlans_created ON p23_vlans(created_at);
CREATE TABLE IF NOT EXISTS p23_locations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  location_uid TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  site TEXT NOT NULL DEFAULT '',
  building TEXT NOT NULL DEFAULT '',
  room TEXT NOT NULL DEFAULT '',
  region TEXT NOT NULL DEFAULT '',
  criticality TEXT NOT NULL DEFAULT 'medium',
  details TEXT NOT NULL DEFAULT '{}',
  reason TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p23_locations_created ON p23_locations(created_at);
CREATE TABLE IF NOT EXISTS p23_topology_links (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  link_uid TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  src_asset_uid TEXT NOT NULL DEFAULT '',
  dst_asset_uid TEXT NOT NULL DEFAULT '',
  src_ip TEXT NOT NULL DEFAULT '',
  dst_ip TEXT NOT NULL DEFAULT '',
  link_type TEXT NOT NULL DEFAULT '',
  protocol TEXT NOT NULL DEFAULT '',
  port TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  reason TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p23_topology_links_created ON p23_topology_links(created_at);
CREATE TABLE IF NOT EXISTS p23_traffic_flows (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  flow_uid TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'observed',
  src_ip TEXT NOT NULL DEFAULT '',
  dst_ip TEXT NOT NULL DEFAULT '',
  src_port TEXT NOT NULL DEFAULT '',
  dst_port TEXT NOT NULL DEFAULT '',
  protocol TEXT NOT NULL DEFAULT '',
  bytes INTEGER NOT NULL DEFAULT 0,
  packets INTEGER NOT NULL DEFAULT 0,
  action TEXT NOT NULL DEFAULT '',
  observed_at TEXT NOT NULL DEFAULT '',
  sensor TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  reason TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p23_traffic_flows_created ON p23_traffic_flows(created_at);
CREATE INDEX IF NOT EXISTS idx_p23_traffic_flows_src ON p23_traffic_flows(src_ip);
CREATE TABLE IF NOT EXISTS p23_dns_observations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  dns_uid TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'observed',
  src_ip TEXT NOT NULL DEFAULT '',
  query TEXT NOT NULL DEFAULT '',
  query_type TEXT NOT NULL DEFAULT '',
  response_code TEXT NOT NULL DEFAULT '',
  entropy REAL,
  domain_age_days INTEGER,
  observed_at TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  reason TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p23_dns_observations_created ON p23_dns_observations(created_at);
CREATE TABLE IF NOT EXISTS p23_http_observations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  http_uid TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'observed',
  src_ip TEXT NOT NULL DEFAULT '',
  dst_ip TEXT NOT NULL DEFAULT '',
  host TEXT NOT NULL DEFAULT '',
  url TEXT NOT NULL DEFAULT '',
  method TEXT NOT NULL DEFAULT '',
  status_code TEXT NOT NULL DEFAULT '',
  user_agent TEXT NOT NULL DEFAULT '',
  bytes INTEGER NOT NULL DEFAULT 0,
  observed_at TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  reason TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p23_http_observations_created ON p23_http_observations(created_at);
CREATE TABLE IF NOT EXISTS p23_firewalls (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  firewall_uid TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  name TEXT NOT NULL DEFAULT '',
  vendor TEXT NOT NULL DEFAULT '',
  management_ip TEXT NOT NULL DEFAULT '',
  location_uid TEXT NOT NULL DEFAULT '',
  criticality TEXT NOT NULL DEFAULT 'high',
  details TEXT NOT NULL DEFAULT '{}',
  reason TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p23_firewalls_created ON p23_firewalls(created_at);
CREATE TABLE IF NOT EXISTS p23_firewall_rules (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  rule_uid TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  firewall_uid TEXT NOT NULL DEFAULT '',
  direction TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL DEFAULT '',
  src TEXT NOT NULL DEFAULT '',
  dst TEXT NOT NULL DEFAULT '',
  port TEXT NOT NULL DEFAULT '',
  protocol TEXT NOT NULL DEFAULT '',
  comment TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1,
  details TEXT NOT NULL DEFAULT '{}',
  reason TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p23_firewall_rules_created ON p23_firewall_rules(created_at);
CREATE TABLE IF NOT EXISTS p23_firewall_changes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  change_uid TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'recorded',
  firewall_uid TEXT NOT NULL DEFAULT '',
  rule_uid TEXT NOT NULL DEFAULT '',
  change_type TEXT NOT NULL DEFAULT '',
  old_values TEXT NOT NULL DEFAULT '{}',
  new_values TEXT NOT NULL DEFAULT '{}',
  approved_by TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  reason TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p23_firewall_changes_created ON p23_firewall_changes(created_at);
CREATE TABLE IF NOT EXISTS p23_firewall_conflicts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  conflict_uid TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'open',
  firewall_uid TEXT NOT NULL DEFAULT '',
  rule_a_uid TEXT NOT NULL DEFAULT '',
  rule_b_uid TEXT NOT NULL DEFAULT '',
  conflict_type TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT 'medium',
  details TEXT NOT NULL DEFAULT '{}',
  reason TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p23_firewall_conflicts_created ON p23_firewall_conflicts(created_at);
CREATE TABLE IF NOT EXISTS p23_detections (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  detection_uid TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'open',
  severity TEXT NOT NULL DEFAULT 'medium',
  detection_type TEXT NOT NULL DEFAULT '',
  fingerprint TEXT NOT NULL DEFAULT '',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  confidence TEXT NOT NULL DEFAULT 'medium',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'measured',
  data_available INTEGER NOT NULL DEFAULT 1,
  data_quality TEXT NOT NULL DEFAULT 'medium',
  evidence TEXT NOT NULL DEFAULT '{}',
  indicators TEXT NOT NULL DEFAULT '[]',
  affected_assets TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  reason TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p23_detections_created ON p23_detections(created_at);
CREATE INDEX IF NOT EXISTS idx_p23_detections_fp ON p23_detections(fingerprint);
CREATE TABLE IF NOT EXISTS p23_cases (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  case_uid TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'open',
  severity TEXT NOT NULL DEFAULT 'medium',
  owner TEXT NOT NULL DEFAULT '',
  detection_uids TEXT NOT NULL DEFAULT '[]',
  linked_alert_uid TEXT NOT NULL DEFAULT '',
  linked_incident_uid TEXT NOT NULL DEFAULT '',
  summary TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  reason TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p23_cases_created ON p23_cases(created_at);
CREATE TABLE IF NOT EXISTS p23_reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  report_uid TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'generated',
  report_type TEXT NOT NULL DEFAULT '',
  format TEXT NOT NULL DEFAULT 'json',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  data_stand TEXT NOT NULL DEFAULT '',
  rows INTEGER NOT NULL DEFAULT 0,
  bytes INTEGER NOT NULL DEFAULT 0,
  method TEXT NOT NULL DEFAULT '',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  reason TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p23_reports_created ON p23_reports(created_at);
CREATE TABLE IF NOT EXISTS p23_export_audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  export_uid TEXT NOT NULL UNIQUE,
  report_uid TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'documented',
  format TEXT NOT NULL DEFAULT '',
  rows INTEGER NOT NULL DEFAULT 0,
  bytes INTEGER NOT NULL DEFAULT 0,
  client_ip TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p23_export_audit_created ON p23_export_audit(created_at);
CREATE TABLE IF NOT EXISTS p23_connectors (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  connector_uid TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'prepared_unverified',
  kind TEXT NOT NULL DEFAULT '',
  provider TEXT NOT NULL DEFAULT '',
  account_ref TEXT NOT NULL DEFAULT '',
  auth_mode TEXT NOT NULL DEFAULT '',
  endpoint_hint TEXT NOT NULL DEFAULT '',
  verified INTEGER NOT NULL DEFAULT 0,
  enabled INTEGER NOT NULL DEFAULT 0,
  network_calls INTEGER NOT NULL DEFAULT 0,
  details TEXT NOT NULL DEFAULT '{}',
  reason TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p23_connectors_created ON p23_connectors(created_at);
CREATE TABLE IF NOT EXISTS p23_approvals (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  approval_uid TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending',
  action_uid TEXT NOT NULL DEFAULT '',
  requested_action TEXT NOT NULL DEFAULT '',
  target_ref TEXT NOT NULL DEFAULT '',
  approver TEXT NOT NULL DEFAULT '',
  approvals INTEGER NOT NULL DEFAULT 0,
  required INTEGER NOT NULL DEFAULT 2,
  details TEXT NOT NULL DEFAULT '{}',
  reason TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p23_approvals_created ON p23_approvals(created_at);
"""

SCHEMA29 = r"""
CREATE TABLE IF NOT EXISTS p31_settings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  setting_uid TEXT NOT NULL UNIQUE,
  key TEXT NOT NULL UNIQUE,
  value_text TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p31_settings_created ON p31_settings(created_at);
CREATE TABLE IF NOT EXISTS p31_audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  audit_uid TEXT NOT NULL UNIQUE,
  action TEXT NOT NULL DEFAULT '',
  entity TEXT NOT NULL DEFAULT '',
  entity_id TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p31_audit_created ON p31_audit(created_at);
CREATE TABLE IF NOT EXISTS p31_sources (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  source_uid TEXT NOT NULL UNIQUE,
  source_type TEXT NOT NULL DEFAULT 'local_json',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p31_sources_created ON p31_sources(created_at);
CREATE TABLE IF NOT EXISTS p31_connectors (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  connector_uid TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL DEFAULT '',
  provider TEXT NOT NULL DEFAULT '',
  endpoint TEXT NOT NULL DEFAULT '[REDACTED]',
  credential_ref TEXT NOT NULL DEFAULT '[REDACTED]',
  enabled INTEGER NOT NULL DEFAULT 0,
  verified INTEGER NOT NULL DEFAULT 0,
  health TEXT NOT NULL DEFAULT 'nicht abgefragt',
  permission_status TEXT NOT NULL DEFAULT 'unbekannt',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p31_connectors_created ON p31_connectors(created_at);
CREATE TABLE IF NOT EXISTS p31_connector_tests (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  test_uid TEXT NOT NULL UNIQUE,
  connector_uid TEXT NOT NULL DEFAULT '',
  result TEXT NOT NULL DEFAULT 'prepared_unverified',
  checked INTEGER NOT NULL DEFAULT 0,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p31_connector_tests_created ON p31_connector_tests(created_at);
CREATE TABLE IF NOT EXISTS p31_approvals (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  approval_uid TEXT NOT NULL UNIQUE,
  action_uid TEXT NOT NULL DEFAULT '',
  approver TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p31_approvals_created ON p31_approvals(created_at);
CREATE TABLE IF NOT EXISTS p31_indicators (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  indicator_uid TEXT NOT NULL UNIQUE,
  indicator_type TEXT NOT NULL DEFAULT '',
  indicator_value TEXT NOT NULL DEFAULT '',
  confidence TEXT NOT NULL DEFAULT 'unknown',
  p7_ioc_ref TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p31_indicators_created ON p31_indicators(created_at);
CREATE TABLE IF NOT EXISTS p31_indicator_sightings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sighting_uid TEXT NOT NULL UNIQUE,
  indicator_uid TEXT NOT NULL DEFAULT '',
  observed_at TEXT NOT NULL DEFAULT '',
  source_ref_kind TEXT NOT NULL DEFAULT 'local',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p31_indicator_sightings_created ON p31_indicator_sightings(created_at);
CREATE TABLE IF NOT EXISTS p31_feeds (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  feed_uid TEXT NOT NULL UNIQUE,
  feed_type TEXT NOT NULL DEFAULT 'local_reference',
  freshness_hours REAL,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p31_feeds_created ON p31_feeds(created_at);
CREATE TABLE IF NOT EXISTS p31_feed_items (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  item_uid TEXT NOT NULL UNIQUE,
  feed_uid TEXT NOT NULL DEFAULT '',
  item_ref TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p31_feed_items_created ON p31_feed_items(created_at);
CREATE TABLE IF NOT EXISTS p31_actors (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  actor_uid TEXT NOT NULL UNIQUE,
  actor_name TEXT NOT NULL DEFAULT '',
  p7_actor_ref TEXT NOT NULL DEFAULT '',
  attribution_status TEXT NOT NULL DEFAULT 'unverified',
  attribution_confidence TEXT NOT NULL DEFAULT 'unknown',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p31_actors_created ON p31_actors(created_at);
CREATE TABLE IF NOT EXISTS p31_actor_aliases (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  alias_uid TEXT NOT NULL UNIQUE,
  actor_uid TEXT NOT NULL DEFAULT '',
  alias_name TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p31_actor_aliases_created ON p31_actor_aliases(created_at);
CREATE TABLE IF NOT EXISTS p31_campaigns (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  campaign_uid TEXT NOT NULL UNIQUE,
  campaign_name TEXT NOT NULL DEFAULT '',
  attribution_status TEXT NOT NULL DEFAULT 'unverified',
  attribution_confidence TEXT NOT NULL DEFAULT 'unknown',
  first_seen_at TEXT NOT NULL DEFAULT '',
  last_seen_at TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p31_campaigns_created ON p31_campaigns(created_at);
CREATE TABLE IF NOT EXISTS p31_campaign_links (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  link_uid TEXT NOT NULL UNIQUE,
  campaign_uid TEXT NOT NULL DEFAULT '',
  linked_uid TEXT NOT NULL DEFAULT '',
  link_kind TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p31_campaign_links_created ON p31_campaign_links(created_at);
CREATE TABLE IF NOT EXISTS p31_observations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  observation_uid TEXT NOT NULL UNIQUE,
  observed_at TEXT NOT NULL DEFAULT '',
  observation_type TEXT NOT NULL DEFAULT '',
  subject_uid TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p31_observations_created ON p31_observations(created_at);
CREATE TABLE IF NOT EXISTS p31_signals (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  signal_uid TEXT NOT NULL UNIQUE,
  signal_type TEXT NOT NULL DEFAULT '',
  strength REAL,
  observed_at TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p31_signals_created ON p31_signals(created_at);
CREATE TABLE IF NOT EXISTS p31_signal_correlations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  correlation_uid TEXT NOT NULL UNIQUE,
  signal_uid TEXT NOT NULL DEFAULT '',
  target_uid TEXT NOT NULL DEFAULT '',
  score REAL,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p31_signal_correlations_created ON p31_signal_correlations(created_at);
CREATE TABLE IF NOT EXISTS p31_correlations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  correlation_uid TEXT NOT NULL UNIQUE,
  left_uid TEXT NOT NULL DEFAULT '',
  right_uid TEXT NOT NULL DEFAULT '',
  basis TEXT NOT NULL DEFAULT 'local_reference',
  score REAL,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p31_correlations_created ON p31_correlations(created_at);
CREATE TABLE IF NOT EXISTS p31_scores (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  score_uid TEXT NOT NULL UNIQUE,
  scope TEXT NOT NULL DEFAULT '',
  score REAL,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p31_scores_created ON p31_scores(created_at);
CREATE TABLE IF NOT EXISTS p31_score_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  history_uid TEXT NOT NULL UNIQUE,
  score_uid TEXT NOT NULL DEFAULT '',
  score REAL,
  observed_at TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p31_score_history_created ON p31_score_history(created_at);
CREATE TABLE IF NOT EXISTS p31_mitre_techniques (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  technique_uid TEXT NOT NULL UNIQUE,
  technique_id TEXT NOT NULL DEFAULT '',
  p7_technique_ref TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p31_mitre_techniques_created ON p31_mitre_techniques(created_at);
CREATE TABLE IF NOT EXISTS p31_mitre_mappings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  mapping_uid TEXT NOT NULL UNIQUE,
  technique_uid TEXT NOT NULL DEFAULT '',
  subject_uid TEXT NOT NULL DEFAULT '',
  coverage REAL,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p31_mitre_mappings_created ON p31_mitre_mappings(created_at);
CREATE TABLE IF NOT EXISTS p31_exposures (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  exposure_uid TEXT NOT NULL UNIQUE,
  exposure_score REAL,
  scope TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p31_exposures_created ON p31_exposures(created_at);
CREATE TABLE IF NOT EXISTS p31_exposure_factors (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  factor_uid TEXT NOT NULL UNIQUE,
  exposure_uid TEXT NOT NULL DEFAULT '',
  factor TEXT NOT NULL DEFAULT '',
  weight REAL,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p31_exposure_factors_created ON p31_exposure_factors(created_at);
CREATE TABLE IF NOT EXISTS p31_vulnerabilities (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  vulnerability_uid TEXT NOT NULL UNIQUE,
  cve TEXT NOT NULL DEFAULT '',
  p8_vuln_ref TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT 'unknown',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p31_vulnerabilities_created ON p31_vulnerabilities(created_at);
CREATE TABLE IF NOT EXISTS p31_assets (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  asset_uid TEXT NOT NULL UNIQUE,
  asset_name TEXT NOT NULL DEFAULT '',
  p8_asset_ref TEXT NOT NULL DEFAULT '',
  criticality TEXT NOT NULL DEFAULT 'unknown',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p31_assets_created ON p31_assets(created_at);
CREATE TABLE IF NOT EXISTS p31_asset_exposures (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  link_uid TEXT NOT NULL UNIQUE,
  asset_uid TEXT NOT NULL DEFAULT '',
  vulnerability_uid TEXT NOT NULL DEFAULT '',
  exposure_score REAL,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p31_asset_exposures_created ON p31_asset_exposures(created_at);
CREATE TABLE IF NOT EXISTS p31_remediation_actions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  action_uid TEXT NOT NULL UNIQUE,
  vulnerability_uid TEXT NOT NULL DEFAULT '',
  priority TEXT NOT NULL DEFAULT 'unknown',
  due_at TEXT NOT NULL DEFAULT '',
  owner TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p31_remediation_actions_created ON p31_remediation_actions(created_at);
CREATE TABLE IF NOT EXISTS p31_remediation_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  history_uid TEXT NOT NULL UNIQUE,
  action_uid TEXT NOT NULL DEFAULT '',
  status_from TEXT NOT NULL DEFAULT '',
  status_to TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p31_remediation_history_created ON p31_remediation_history(created_at);
CREATE TABLE IF NOT EXISTS p31_risks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  risk_uid TEXT NOT NULL UNIQUE,
  risk_level TEXT NOT NULL DEFAULT 'unavailable',
  likelihood REAL,
  impact REAL,
  scope TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p31_risks_created ON p31_risks(created_at);
CREATE TABLE IF NOT EXISTS p31_risk_scores (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  risk_score_uid TEXT NOT NULL UNIQUE,
  risk_uid TEXT NOT NULL DEFAULT '',
  score REAL,
  observed_at TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p31_risk_scores_created ON p31_risk_scores(created_at);
CREATE TABLE IF NOT EXISTS p31_geopolitical_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_uid TEXT NOT NULL UNIQUE,
  country TEXT NOT NULL DEFAULT '',
  region TEXT NOT NULL DEFAULT '',
  topic TEXT NOT NULL DEFAULT '',
  event_date TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p31_geopolitical_events_created ON p31_geopolitical_events(created_at);
CREATE TABLE IF NOT EXISTS p31_geopolitical_indicators (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  geo_indicator_uid TEXT NOT NULL UNIQUE,
  event_uid TEXT NOT NULL DEFAULT '',
  indicator TEXT NOT NULL DEFAULT '',
  weight REAL,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p31_geopolitical_indicators_created ON p31_geopolitical_indicators(created_at);
CREATE TABLE IF NOT EXISTS p31_watchlist (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  watch_uid TEXT NOT NULL UNIQUE,
  watch_name TEXT NOT NULL DEFAULT '',
  scope TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p31_watchlist_created ON p31_watchlist(created_at);
CREATE TABLE IF NOT EXISTS p31_watchlist_items (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  item_uid TEXT NOT NULL UNIQUE,
  watch_uid TEXT NOT NULL DEFAULT '',
  subject_uid TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p31_watchlist_items_created ON p31_watchlist_items(created_at);
CREATE TABLE IF NOT EXISTS p31_hunt_queue (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  hunt_uid TEXT NOT NULL UNIQUE,
  priority TEXT NOT NULL DEFAULT 'unknown',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p31_hunt_queue_created ON p31_hunt_queue(created_at);
CREATE TABLE IF NOT EXISTS p31_hunt_tasks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  task_uid TEXT NOT NULL UNIQUE,
  hunt_uid TEXT NOT NULL DEFAULT '',
  assignee TEXT NOT NULL DEFAULT '',
  due_at TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p31_hunt_tasks_created ON p31_hunt_tasks(created_at);
CREATE TABLE IF NOT EXISTS p31_metrics (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  metric_uid TEXT NOT NULL UNIQUE,
  unit TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p31_metrics_created ON p31_metrics(created_at);
CREATE TABLE IF NOT EXISTS p31_data_points (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  point_uid TEXT NOT NULL UNIQUE,
  observed_at TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p31_data_points_created ON p31_data_points(created_at);
CREATE TABLE IF NOT EXISTS p31_snapshots (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  snapshot_uid TEXT NOT NULL UNIQUE,
  scope TEXT NOT NULL DEFAULT '',
  data_stand TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p31_snapshots_created ON p31_snapshots(created_at);
CREATE TABLE IF NOT EXISTS p31_ai_analyses (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  analysis_uid TEXT NOT NULL UNIQUE,
  question TEXT NOT NULL DEFAULT '',
  answer TEXT NOT NULL DEFAULT '',
  injection_blocked INTEGER NOT NULL DEFAULT 0,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p31_ai_analyses_created ON p31_ai_analyses(created_at);
CREATE TABLE IF NOT EXISTS p31_reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  report_uid TEXT NOT NULL UNIQUE,
  report_type TEXT NOT NULL DEFAULT '',
  format TEXT NOT NULL DEFAULT 'json',
  data_stand TEXT NOT NULL DEFAULT '',
  rows INTEGER NOT NULL DEFAULT 0,
  bytes INTEGER NOT NULL DEFAULT 0,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p31_reports_created ON p31_reports(created_at);
CREATE TABLE IF NOT EXISTS p31_export_audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  export_uid TEXT NOT NULL UNIQUE,
  report_uid TEXT NOT NULL DEFAULT '',
  client_ip TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  category TEXT NOT NULL DEFAULT '',
  metric_uid TEXT NOT NULL DEFAULT '',
  period_from TEXT NOT NULL DEFAULT '',
  period_to TEXT NOT NULL DEFAULT '',
  value REAL,
  value_kind TEXT NOT NULL DEFAULT 'missing',
  data_available INTEGER NOT NULL DEFAULT 0,
  data_quality TEXT NOT NULL DEFAULT 'unknown',
  sources TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '[]',
  model_version TEXT NOT NULL DEFAULT '1.0',
  source_module TEXT NOT NULL DEFAULT '',
  source_ref TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_p31_export_audit_created ON p31_export_audit(created_at);
"""


# P28 – Security Architecture Center. Additiv und idempotent: ausschließlich
# neue p28_*-Tabellen. SCHEMA_VERSION bleibt 29; es gibt keine Migration oder
# Reset bestehender Daten. Das Namensschema SCHEMA28/SCHEMA29 gehört zu P30/P31.
_P28_COMMON_COLUMNS = (
    ("title", "TEXT NOT NULL DEFAULT ''"), ("status", "TEXT NOT NULL DEFAULT 'active'"),
    ("category", "TEXT NOT NULL DEFAULT ''"), ("metric_uid", "TEXT NOT NULL DEFAULT ''"),
    ("period_from", "TEXT NOT NULL DEFAULT ''"), ("period_to", "TEXT NOT NULL DEFAULT ''"),
    ("value", "REAL"), ("value_kind", "TEXT NOT NULL DEFAULT 'missing'"),
    ("data_available", "INTEGER NOT NULL DEFAULT 0"),
    ("data_quality", "TEXT NOT NULL DEFAULT 'unknown'"),
    ("sources", "TEXT NOT NULL DEFAULT '[]'"),
    ("limitations", "TEXT NOT NULL DEFAULT '[]'"),
    ("model_version", "TEXT NOT NULL DEFAULT '1.0'"),
    ("source_module", "TEXT NOT NULL DEFAULT ''"),
    ("source_ref", "TEXT NOT NULL DEFAULT ''"),
    ("source_type", "TEXT NOT NULL DEFAULT ''"),
    ("unit", "TEXT NOT NULL DEFAULT ''"),
    ("reason", "TEXT NOT NULL DEFAULT ''"),
    ("details", "TEXT NOT NULL DEFAULT '{}'"),
    ("created_by", "TEXT NOT NULL DEFAULT ''"),
    ("created_at", "TEXT NOT NULL DEFAULT ''"),
    ("updated_at", "TEXT NOT NULL DEFAULT ''"),
    ("subject_uid", "TEXT NOT NULL DEFAULT ''"), ("target_uid", "TEXT NOT NULL DEFAULT ''"),
    ("ref_uid", "TEXT NOT NULL DEFAULT ''"), ("module_ref", "TEXT NOT NULL DEFAULT ''"),
    ("kind", "TEXT NOT NULL DEFAULT ''"), ("scope", "TEXT NOT NULL DEFAULT ''"),
    ("severity", "TEXT NOT NULL DEFAULT 'unknown'"),
    ("risk_level", "TEXT NOT NULL DEFAULT 'unknown'"),
    ("likelihood", "TEXT NOT NULL DEFAULT 'unknown'"),
    ("impact", "TEXT NOT NULL DEFAULT 'unknown'"),
    ("decision_status", "TEXT NOT NULL DEFAULT 'proposed'"),
    ("review_status", "TEXT NOT NULL DEFAULT 'not_reviewed'"),
    ("due_at", "TEXT NOT NULL DEFAULT ''"), ("owner", "TEXT NOT NULL DEFAULT ''"),
    ("result", "TEXT NOT NULL DEFAULT ''"), ("checked", "INTEGER NOT NULL DEFAULT 0"),
    ("enabled", "INTEGER NOT NULL DEFAULT 0"), ("verified", "INTEGER NOT NULL DEFAULT 0"),
    ("network_calls", "INTEGER NOT NULL DEFAULT 0"),
    ("credential_ref", "TEXT NOT NULL DEFAULT ''"),
    ("health", "TEXT NOT NULL DEFAULT 'unknown'"),
    ("key", "TEXT NOT NULL DEFAULT ''"), ("value_text", "TEXT NOT NULL DEFAULT ''"),
    ("action", "TEXT NOT NULL DEFAULT ''"), ("entity", "TEXT NOT NULL DEFAULT ''"),
    ("entity_id", "TEXT NOT NULL DEFAULT ''"), ("actor", "TEXT NOT NULL DEFAULT ''"),
    ("old_values", "TEXT NOT NULL DEFAULT '{}'"), ("new_values", "TEXT NOT NULL DEFAULT '{}'"),
    ("report_type", "TEXT NOT NULL DEFAULT ''"), ("format", "TEXT NOT NULL DEFAULT ''"),
    ("rows", "INTEGER NOT NULL DEFAULT 0"), ("bytes", "INTEGER NOT NULL DEFAULT 0"),
    ("question", "TEXT NOT NULL DEFAULT ''"), ("answer", "TEXT NOT NULL DEFAULT ''"),
    ("snapshot_uid", "TEXT NOT NULL DEFAULT ''"), ("data_stand", "TEXT NOT NULL DEFAULT ''"),
    ("point_uid", "TEXT NOT NULL DEFAULT ''"), ("connector_uid", "TEXT NOT NULL DEFAULT ''"),
    ("flag_name", "TEXT NOT NULL DEFAULT ''"), ("locked", "INTEGER NOT NULL DEFAULT 1"),
    ("approver", "TEXT NOT NULL DEFAULT ''"), ("priority", "TEXT NOT NULL DEFAULT 'unknown'"),
    ("expires_at", "TEXT NOT NULL DEFAULT ''"),
    ("classification_uid", "TEXT NOT NULL DEFAULT ''"),
    ("asset_uid", "TEXT NOT NULL DEFAULT ''"), ("identity_uid", "TEXT NOT NULL DEFAULT ''"),
    ("cloud_uid", "TEXT NOT NULL DEFAULT ''"), ("control_uid", "TEXT NOT NULL DEFAULT ''"),
    ("risk_uid", "TEXT NOT NULL DEFAULT ''"), ("component_uid", "TEXT NOT NULL DEFAULT ''"),
    ("zone_uid", "TEXT NOT NULL DEFAULT ''"), ("boundary_uid", "TEXT NOT NULL DEFAULT ''"),
    ("flow_uid", "TEXT NOT NULL DEFAULT ''"), ("evidence_uid", "TEXT NOT NULL DEFAULT ''"),
    ("decision_uid", "TEXT NOT NULL DEFAULT ''"), ("review_uid", "TEXT NOT NULL DEFAULT ''"),
    ("exception_uid", "TEXT NOT NULL DEFAULT ''"), ("change_uid", "TEXT NOT NULL DEFAULT ''"),
)

_P28_TABLE_SPECS = (
    ("p28_settings", "setting_uid", None, None),
    ("p28_audit", "audit_uid", None, None),
    ("p28_sources", "source_uid", None, None),
    ("p28_connectors", "connector_uid", None, None),
    ("p28_connector_tests", "test_uid", "p28_connectors", "connector_uid"),
    ("p28_approvals", "approval_uid", None, None),
    ("p28_references", "reference_uid", None, None),
    ("p28_components", "component_uid", "p28_references", "reference_uid"),
    ("p28_component_links", "link_uid", "p28_components", "component_uid"),
    ("p28_trust_zones", "zone_uid", None, None),
    ("p28_zone_boundaries", "boundary_uid", "p28_trust_zones", "zone_uid"),
    ("p28_boundary_controls", "control_link_uid", "p28_zone_boundaries", "boundary_uid"),
    ("p28_data_flows", "flow_uid", None, None),
    ("p28_flow_steps", "step_uid", "p28_data_flows", "flow_uid"),
    ("p28_controls", "control_uid", None, None),
    ("p28_control_mappings", "mapping_uid", "p28_controls", "control_uid"),
    ("p28_decisions", "decision_uid", None, None),
    ("p28_decision_options", "option_uid", "p28_decisions", "decision_uid"),
    ("p28_reviews", "review_uid", None, None),
    ("p28_review_schedule", "schedule_uid", "p28_reviews", "review_uid"),
    ("p28_review_findings", "finding_uid", "p28_reviews", "review_uid"),
    ("p28_exceptions", "exception_uid", None, None),
    ("p28_exception_conditions", "condition_uid", "p28_exceptions", "exception_uid"),
    ("p28_architecture_risks", "risk_uid", None, None),
    ("p28_risk_treatments", "treatment_uid", "p28_architecture_risks", "risk_uid"),
    ("p28_posture_scores", "score_uid", None, None),
    ("p28_posture_history", "history_uid", "p28_posture_scores", "score_uid"),
    ("p28_evidence_refs", "evidence_uid", None, None),
    ("p28_evidence_links", "link_uid", "p28_evidence_refs", "evidence_uid"),
    ("p28_changes", "change_uid", None, None),
    ("p28_change_impacts", "impact_uid", "p28_changes", "change_uid"),
    ("p28_gaps", "gap_uid", None, None),
    ("p28_objectives", "objective_uid", None, None),
    ("p28_initiatives", "initiative_uid", "p28_objectives", "objective_uid"),
    ("p28_metrics", "metric_uid", None, None),
    ("p28_data_points", "point_uid", None, None),
    ("p28_snapshots", "snapshot_uid", None, None),
    ("p28_baselines", "baseline_uid", None, None),
    ("p28_analysis", "analysis_uid", None, None),
    ("p28_flag_state", "flag_uid", None, None),
    ("p28_notifications", "notification_uid", None, None),
    ("p28_reports", "report_uid", None, None),
    ("p28_export_audit", "export_uid", None, None),
)


def _build_archsec_schema() -> str:
    statements = []
    for table, uid, parent, parent_uid in _P28_TABLE_SPECS:
        columns = ["id INTEGER PRIMARY KEY AUTOINCREMENT", f'"{uid}" TEXT NOT NULL UNIQUE',
                   '"parent_uid" TEXT']
        columns.extend(f'"{name}" {definition}' for name, definition in _P28_COMMON_COLUMNS
                       if name != uid)
        if parent:
            columns.append(f'FOREIGN KEY("parent_uid") REFERENCES {parent}("{parent_uid}")')
        statements.append("CREATE TABLE IF NOT EXISTS " + table + " (\n  " +
                          ",\n  ".join(columns) + ");")
        statements.append(f"CREATE INDEX IF NOT EXISTS idx_{table}_uid ON {table}({uid});")
        statements.append(f"CREATE INDEX IF NOT EXISTS idx_{table}_parent ON {table}(parent_uid);")
    return "\n".join(statements)


SCHEMA_P28 = _build_archsec_schema()


# P29 – Supply Chain Risk Center. Ebenfalls additiv und idempotent: ausschließlich
# neue p29_*-Tabellen. SCHEMA_VERSION bleibt 29; bestehende Tabellen, insbesondere
# SCHEMA28 (P30) und SCHEMA29 (P31), bleiben unberührt.
_P29_EXTRA_COLUMNS = (
    ("key", "TEXT NOT NULL DEFAULT ''"), ("value_text", "TEXT NOT NULL DEFAULT ''"),
    ("action", "TEXT NOT NULL DEFAULT ''"), ("entity", "TEXT NOT NULL DEFAULT ''"),
    ("entity_id", "TEXT NOT NULL DEFAULT ''"), ("actor", "TEXT NOT NULL DEFAULT ''"),
    ("old_values", "TEXT NOT NULL DEFAULT '{}'"), ("new_values", "TEXT NOT NULL DEFAULT '{}'"),
    ("report_type", "TEXT NOT NULL DEFAULT ''"), ("format", "TEXT NOT NULL DEFAULT ''"),
    ("rows", "INTEGER NOT NULL DEFAULT 0"), ("bytes", "INTEGER NOT NULL DEFAULT 0"),
    ("client_ip", "TEXT NOT NULL DEFAULT ''"), ("data_stand", "TEXT NOT NULL DEFAULT ''"),
    ("question", "TEXT NOT NULL DEFAULT ''"), ("answer", "TEXT NOT NULL DEFAULT ''"),
    ("measurement_period", "TEXT NOT NULL DEFAULT 'current'"),
    ("mode", "TEXT NOT NULL DEFAULT ''"), ("provider_status", "TEXT NOT NULL DEFAULT ''"),
    ("citations", "TEXT NOT NULL DEFAULT '[]'"), ("uncertainties", "TEXT NOT NULL DEFAULT '[]'"),
    ("declaration_items", "TEXT NOT NULL DEFAULT '[]'"),
    ("flag_name", "TEXT NOT NULL DEFAULT ''"), ("method", "TEXT NOT NULL DEFAULT ''"),
    ("approver", "TEXT NOT NULL DEFAULT ''"), ("expires_at", "TEXT NOT NULL DEFAULT ''"),
    ("result", "TEXT NOT NULL DEFAULT ''"), ("provider", "TEXT NOT NULL DEFAULT ''"),
    ("health", "TEXT NOT NULL DEFAULT 'unknown'"), ("scope", "TEXT NOT NULL DEFAULT ''"),
    ("supplier_uid", "TEXT NOT NULL DEFAULT ''"), ("product_uid", "TEXT NOT NULL DEFAULT ''"),
    ("artifact_uid", "TEXT NOT NULL DEFAULT ''"), ("hash_uid", "TEXT NOT NULL DEFAULT ''"),
    ("declaration_uid", "TEXT NOT NULL DEFAULT ''"), ("access_uid", "TEXT NOT NULL DEFAULT ''"),
    ("assessment_uid", "TEXT NOT NULL DEFAULT ''"), ("treatment_uid", "TEXT NOT NULL DEFAULT ''"),
    ("condition_uid", "TEXT NOT NULL DEFAULT ''"), ("history_uid", "TEXT NOT NULL DEFAULT ''"),
    ("finding_uid", "TEXT NOT NULL DEFAULT ''"), ("initiative_uid", "TEXT NOT NULL DEFAULT ''"),
    ("analysis_uid", "TEXT NOT NULL DEFAULT ''"), ("export_uid", "TEXT NOT NULL DEFAULT ''"),
    ("objective_uid", "TEXT NOT NULL DEFAULT ''"), ("gap_uid", "TEXT NOT NULL DEFAULT ''"),
    ("batch_uid", "TEXT NOT NULL DEFAULT ''"), ("hash_value", "TEXT NOT NULL DEFAULT ''"),
    ("digest_algorithm", "TEXT NOT NULL DEFAULT ''"), ("artifact_type", "TEXT NOT NULL DEFAULT ''"),
    ("license", "TEXT NOT NULL DEFAULT ''"), ("version", "TEXT NOT NULL DEFAULT ''"),
    ("verification_status", "TEXT NOT NULL DEFAULT 'unverified'"),
    ("dependency_type", "TEXT NOT NULL DEFAULT ''"), ("change_type", "TEXT NOT NULL DEFAULT ''"),
    ("treatment_status", "TEXT NOT NULL DEFAULT 'open'"),
    ("business_service_ref", "TEXT NOT NULL DEFAULT ''"), ("detected_at", "TEXT NOT NULL DEFAULT ''"),
    ("closed_at", "TEXT NOT NULL DEFAULT ''"), ("review_date", "TEXT NOT NULL DEFAULT ''"),
    ("reviewer", "TEXT NOT NULL DEFAULT ''"), ("score", "REAL"),
    ("recommendation", "TEXT NOT NULL DEFAULT ''"), ("description", "TEXT NOT NULL DEFAULT ''"),
    ("target_value", "TEXT NOT NULL DEFAULT ''"), ("progress", "TEXT NOT NULL DEFAULT ''"),
    ("message", "TEXT NOT NULL DEFAULT ''"), ("recipient_ref", "TEXT NOT NULL DEFAULT ''"),
    ("country", "TEXT NOT NULL DEFAULT ''"), ("tier", "TEXT NOT NULL DEFAULT ''"),
    ("contact_ref", "TEXT NOT NULL DEFAULT ''"), ("criticality", "TEXT NOT NULL DEFAULT ''"),
    ("access_type", "TEXT NOT NULL DEFAULT ''"), ("component_count", "INTEGER NOT NULL DEFAULT 0"),
    ("missing_count", "INTEGER NOT NULL DEFAULT 0"),
)
_P29_COMMON_COLUMNS = tuple(dict(
    (name, definition) for name, definition in (_P28_COMMON_COLUMNS + _P29_EXTRA_COLUMNS)
).items())

_P29_TABLE_SPECS = (
    ("p29_settings", "setting_uid", None, None),
    ("p29_audit", "audit_uid", None, None),
    ("p29_sources", "source_uid", None, None),
    ("p29_connectors", "connector_uid", None, None),
    ("p29_connector_tests", "test_uid", "p29_connectors", "connector_uid"),
    ("p29_approvals", "approval_uid", None, None),
    ("p29_references", "reference_uid", None, None),
    ("p29_suppliers", "supplier_uid", None, None),
    ("p29_supplier_assessments", "assessment_uid", "p29_suppliers", "supplier_uid"),
    ("p29_products", "product_uid", None, None),
    ("p29_components", "component_uid", None, None),
    ("p29_dependencies", "dependency_uid", None, None),
    ("p29_artifacts", "artifact_uid", None, None),
    ("p29_artifact_hashes", "hash_uid", "p29_artifacts", "artifact_uid"),
    ("p29_declarations", "declaration_uid", None, None),
    ("p29_declaration_items", "item_uid", "p29_declarations", "declaration_uid"),
    ("p29_access_refs", "access_uid", None, None),
    ("p29_risks", "risk_uid", None, None),
    ("p29_risk_treatments", "treatment_uid", "p29_risks", "risk_uid"),
    ("p29_incidents", "incident_uid", None, None),
    ("p29_incident_impacts", "impact_uid", "p29_incidents", "incident_uid"),
    ("p29_reviews", "review_uid", None, None),
    ("p29_review_findings", "finding_uid", "p29_reviews", "review_uid"),
    ("p29_exceptions", "exception_uid", None, None),
    ("p29_exception_conditions", "condition_uid", "p29_exceptions", "exception_uid"),
    ("p29_posture_scores", "score_uid", None, None),
    ("p29_posture_history", "history_uid", "p29_posture_scores", "score_uid"),
    ("p29_evidence_refs", "evidence_uid", None, None),
    ("p29_evidence_links", "link_uid", "p29_evidence_refs", "evidence_uid"),
    ("p29_changes", "change_uid", None, None),
    ("p29_change_impacts", "impact_uid", "p29_changes", "change_uid"),
    ("p29_gaps", "gap_uid", None, None),
    ("p29_objectives", "objective_uid", None, None),
    ("p29_initiatives", "initiative_uid", "p29_objectives", "objective_uid"),
    ("p29_metrics", "metric_uid", None, None),
    ("p29_data_points", "point_uid", None, None),
    ("p29_snapshots", "snapshot_uid", None, None),
    ("p29_baselines", "baseline_uid", None, None),
    ("p29_analysis", "analysis_uid", None, None),
    ("p29_flag_state", "flag_uid", None, None),
    ("p29_notifications", "notification_uid", None, None),
    ("p29_reports", "report_uid", None, None),
    ("p29_export_audit", "export_uid", None, None),
)


def _build_supply_schema() -> str:
    statements = []
    for table, uid, parent, parent_uid in _P29_TABLE_SPECS:
        columns = ["id INTEGER PRIMARY KEY AUTOINCREMENT", f'"{uid}" TEXT NOT NULL UNIQUE',
                   '"parent_uid" TEXT']
        columns.extend(f'"{name}" {definition}' for name, definition in _P29_COMMON_COLUMNS
                       if name != uid)
        if parent:
            columns.append(f'FOREIGN KEY("parent_uid") REFERENCES {parent}("{parent_uid}")')
        statements.append("CREATE TABLE IF NOT EXISTS " + table + " (\n  " +
                          ",\n  ".join(columns) + ");")
        statements.append(f"CREATE INDEX IF NOT EXISTS idx_{table}_uid ON {table}({uid});")
        statements.append(f"CREATE INDEX IF NOT EXISTS idx_{table}_parent ON {table}(parent_uid);")
    return "\n".join(statements)


SCHEMA_P29 = _build_supply_schema()


def init_db():
    with session(write=True) as con:
        con.executescript(SCHEMA)
        con.executescript(SCHEMA6)
        con.executescript(SCHEMA11)
        con.executescript(SCHEMA12)
        con.executescript(SCHEMA13)
        con.executescript(SCHEMA14)
        con.executescript(SCHEMA15)
        con.executescript(SCHEMA16)
        con.executescript(SCHEMA17)
        con.executescript(SCHEMA18)
        con.executescript(SCHEMA19)
        con.executescript(SCHEMA20)
        con.executescript(SCHEMA21)
        con.executescript(SCHEMA22)
        con.executescript(SCHEMA23)
        con.executescript(SCHEMA24)
        con.executescript(SCHEMA25)
        con.executescript(SCHEMA26)
        con.executescript(SCHEMA27)
        con.executescript(SCHEMA28)
        con.executescript(SCHEMA29)
        con.executescript(SCHEMA_P28)
        con.executescript(SCHEMA_P23)
        con.executescript(SCHEMA_P29)
        _ensure_columns(con, "p21_endpoints", {"host": "TEXT NOT NULL DEFAULT ''"})
        _ensure_columns(con, "escalation_rules", {
            "next_rule_id": "INTEGER",
            "cooldown_minutes": "INTEGER NOT NULL DEFAULT 0",
            "max_level": "INTEGER NOT NULL DEFAULT 3",
            "updated_by": "TEXT NOT NULL DEFAULT 'system'",
        })
        _ensure_columns(con, "raw_events", {
            "source_type": "TEXT NOT NULL DEFAULT ''", "is_demo": "INTEGER NOT NULL DEFAULT 0",
            "attempts": "INTEGER NOT NULL DEFAULT 0", "next_attempt_at": "TEXT",
            "last_error_at": "TEXT", "processed_at": "TEXT",
            "dedup_key": "TEXT NOT NULL DEFAULT ''", "duplicate_count": "INTEGER NOT NULL DEFAULT 0",
            "ingest_endpoint_id": "TEXT NOT NULL DEFAULT ''", "source_ip": "TEXT NOT NULL DEFAULT ''",
            "priority": "INTEGER NOT NULL DEFAULT 0", "payload_size": "INTEGER NOT NULL DEFAULT 0",
            "collector_id": "TEXT NOT NULL DEFAULT ''"})
        _ensure_columns(con, "events", {
            "normalized_json": "TEXT NOT NULL DEFAULT ''", "user_name": "TEXT NOT NULL DEFAULT ''",
            "host_name": "TEXT NOT NULL DEFAULT ''", "source_id": "TEXT NOT NULL DEFAULT ''",
            "ingest_endpoint_id": "TEXT NOT NULL DEFAULT ''", "latency_ms": "REAL NOT NULL DEFAULT 0",
            "enrichment_status": "TEXT NOT NULL DEFAULT 'pending'",
            "collector_id": "TEXT NOT NULL DEFAULT ''"})
        _ensure_columns(con, "data_sources", {
            "vendor": "TEXT NOT NULL DEFAULT ''", "product": "TEXT NOT NULL DEFAULT ''",
            "connection_type": "TEXT NOT NULL DEFAULT ''", "host": "TEXT NOT NULL DEFAULT ''",
            "config_status": "TEXT NOT NULL DEFAULT 'incomplete'", "last_contact": "TEXT",
            "error_count": "INTEGER NOT NULL DEFAULT 0", "eps": "REAL NOT NULL DEFAULT 0",
            "latency_ms": "REAL NOT NULL DEFAULT 0", "created_at": "TEXT",
            "expected_interval_seconds": "INTEGER NOT NULL DEFAULT 900"})
        _ensure_columns(con, "integrations", {
            "last_sync": "TEXT", "version": "TEXT NOT NULL DEFAULT ''",
            "source_id": "TEXT NOT NULL DEFAULT ''", "cursor": "TEXT NOT NULL DEFAULT ''",
            "sync_count": "INTEGER NOT NULL DEFAULT 0"})
        con.execute("CREATE INDEX IF NOT EXISTS idx_raw_collector ON raw_events(collector_id)")
        con.execute("CREATE INDEX IF NOT EXISTS idx_events_collector ON events(collector_id)")
        con.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_health_open_fp "
                    "ON health_events(fingerprint) WHERE status='open'")
        _ensure_columns(con, "alerts", {
            "reason": "TEXT NOT NULL DEFAULT ''", "src_ip": "TEXT NOT NULL DEFAULT ''",
            "dst_ip": "TEXT NOT NULL DEFAULT ''", "systems": "TEXT NOT NULL DEFAULT ''",
            "event_ids": "TEXT NOT NULL DEFAULT '[]'", "dedup_key": "TEXT NOT NULL DEFAULT ''",
            "group_key": "TEXT NOT NULL DEFAULT ''", "false_positive": "INTEGER NOT NULL DEFAULT 0",
            "suppressed_until": "TEXT", "escalated_at": "TEXT",
            "occurrences": "INTEGER NOT NULL DEFAULT 1", "last_seen_at": "TEXT",
            "priority": "INTEGER NOT NULL DEFAULT 0", "correlation_id": "TEXT NOT NULL DEFAULT ''",
            "priority_code": "TEXT NOT NULL DEFAULT 'P3'", "priority_score": "REAL NOT NULL DEFAULT 0",
            "priority_reason": "TEXT NOT NULL DEFAULT '{}'",
            "priority_source": "TEXT NOT NULL DEFAULT 'auto'",
            "priority_set_by": "TEXT NOT NULL DEFAULT ''", "priority_set_at": "TEXT",
            "acknowledged_at": "TEXT", "assigned_at": "TEXT",
            "assigned_team": "TEXT NOT NULL DEFAULT ''",
            "incident_uid": "TEXT NOT NULL DEFAULT ''",
            "correlation_score": "REAL NOT NULL DEFAULT 0",
            "last_updated_at": "TEXT"})
        con.execute("CREATE INDEX IF NOT EXISTS idx_alerts_priority ON alerts(priority_code, status)")
        con.execute("CREATE INDEX IF NOT EXISTS idx_alerts_incident ON alerts(incident_uid)")
        _ensure_columns(con, "incidents", {
            "priority_code": "TEXT NOT NULL DEFAULT 'P3'", "priority_score": "REAL NOT NULL DEFAULT 0",
            "priority_reason": "TEXT NOT NULL DEFAULT '{}'", "priority_source": "TEXT NOT NULL DEFAULT 'auto'",
            "assigned_team": "TEXT NOT NULL DEFAULT ''", "assigned_user_id": "INTEGER",
            "affected_systems": "TEXT NOT NULL DEFAULT '[]'",
            "affected_users": "TEXT NOT NULL DEFAULT '[]'",
            "detection_source": "TEXT NOT NULL DEFAULT ''", "cause": "TEXT NOT NULL DEFAULT ''",
            "impact": "TEXT NOT NULL DEFAULT ''", "assessment": "TEXT NOT NULL DEFAULT ''",
            "attack_method": "TEXT NOT NULL DEFAULT ''", "parent_incident_id": "INTEGER",
            "merged_into_id": "INTEGER", "first_response_at": "TEXT", "last_activity_at": "TEXT",
            "triage_at": "TEXT", "contained_at": "TEXT", "resolved_at": "TEXT", "restored_at": "TEXT",
            "review_at": "TEXT", "sla_state": "TEXT NOT NULL DEFAULT 'none'",
            "escalation_level": "INTEGER NOT NULL DEFAULT 0", "is_auto_created": "INTEGER NOT NULL DEFAULT 0",
            "auto_rule_id": "TEXT NOT NULL DEFAULT ''", "correlation_score": "REAL NOT NULL DEFAULT 0",
            "resolution": "TEXT NOT NULL DEFAULT ''"})
        con.execute("CREATE INDEX IF NOT EXISTS idx_incidents_priority ON incidents(priority_code, status)")
        con.execute("CREATE INDEX IF NOT EXISTS idx_incidents_team ON incidents(assigned_team)")
        _ensure_columns(con, "incident_actions", {
            "action_type": "TEXT NOT NULL DEFAULT 'measure'", "status": "TEXT NOT NULL DEFAULT 'done'",
            "owner": "TEXT NOT NULL DEFAULT ''", "reason": "TEXT NOT NULL DEFAULT ''",
            "due_at": "TEXT", "incident_task_id": "INTEGER"})
        _ensure_columns(con, "detection_rules", {
            "priority_weight": "INTEGER NOT NULL DEFAULT 0"})
        _ensure_columns(con, "detection_rules", {
            "category": "TEXT NOT NULL DEFAULT 'general'", "version": "INTEGER NOT NULL DEFAULT 1",
            "threshold": "INTEGER NOT NULL DEFAULT 0", "window_seconds": "INTEGER NOT NULL DEFAULT 300",
            "group_by": "TEXT NOT NULL DEFAULT 'src_ip'", "exceptions": "TEXT NOT NULL DEFAULT '[]'",
            "status": "TEXT NOT NULL DEFAULT 'active'", "updated_at": "TEXT",
            "updated_by": "TEXT NOT NULL DEFAULT 'system'", "sigma": "TEXT NOT NULL DEFAULT ''",
            "eval_count": "INTEGER NOT NULL DEFAULT 0", "hit_count": "INTEGER NOT NULL DEFAULT 0"})
        _ensure_columns(con, "notifications", {"priority": "TEXT NOT NULL DEFAULT 'info'"})
        _ensure_columns(con, "users", {
            "salt": "TEXT NOT NULL DEFAULT ''", "role": "TEXT NOT NULL DEFAULT 'read_only'",
            "first_name": "TEXT NOT NULL DEFAULT ''", "last_name": "TEXT NOT NULL DEFAULT ''",
            "mfa_required": "INTEGER NOT NULL DEFAULT 0",
            "must_change_password": "INTEGER NOT NULL DEFAULT 0",
            "totp_last_counter": "INTEGER NOT NULL DEFAULT 0",
            "failed_mfa": "INTEGER NOT NULL DEFAULT 0", "mfa_locked_until": "TEXT",
            "emergency_code_hash": "TEXT", "emergency_code_salt": "TEXT",
            "emergency_code_used_at": "TEXT", "status": "TEXT NOT NULL DEFAULT 'active'",
            "iam_version": "INTEGER NOT NULL DEFAULT 1", "updated_at": "TEXT",
            "archived_at": "TEXT"})
        con.execute("CREATE INDEX IF NOT EXISTS idx_users_status ON users(status)")
        _ensure_columns(con, "sessions", {
            "user_agent": "TEXT NOT NULL DEFAULT ''", "last_seen_at": "TEXT",
            "absolute_expires_at": "TEXT", "csrf_hash": "TEXT NOT NULL DEFAULT ''",
            "version": "INTEGER NOT NULL DEFAULT 1", "scope": "TEXT NOT NULL DEFAULT 'full'",
            "revoked_at": "TEXT", "revoke_reason": "TEXT NOT NULL DEFAULT ''"})
        con.execute("UPDATE users SET status='disabled' WHERE active=0 AND status='active'")
        con.execute("INSERT OR REPLACE INTO schema_meta(key,value) VALUES('version',?)",
                    (str(SCHEMA_VERSION),))
        _seed_iam(con)
        _seed_static(con)
        _seed_admin(con)
        _seed_sources(con)
        _seed_phase6(con)
        _seed_phase11(con)
        _seed_phase12(con)
        _seed_phase13(con)
        _seed_quality(con)
        _seed_range(con)
        _seed_forensics(con)
        _seed_assets(con)
        _seed_identity(con)
        _seed_email(con)
        _seed_web(con)
        _seed_cloud(con)
        _seed_data_security(con)
        _seed_business_continuity(con)
        _seed_security_awareness(con)
        _seed_patch_operations(con)
        _seed_secmetrics(con)
        _seed_gtintel(con)
        _seed_archsec(con)
        _seed_netintel(con)
        _seed_supply(con)
        con.execute("PRAGMA optimize")

    # Der Checkpoint darf erst nach dem Commit der Seeds laufen; innerhalb der
    # offenen Schreibtransaktion würde SQLite "database table is locked" melden.
    con = connect()
    try:
        con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    finally:
        con.close()


def _seed_supply(con):
    """P29-Defaults: nur Settings, Quellstatus, Flags und missing-Metriken.

    Es werden keine Lieferanten, Produkte, Komponenten, Abhängigkeiten, Artefakte,
    Reviews, Evidenzen oder Risiken erfunden. Alle Einträge sind idempotent und
    verändern keine fremden Tabellen.
    """
    from . import config
    ts = now()
    settings = (
        ("supply.spec.max_bytes", str(config.SUPPLY_MAX_DOC_BYTES)),
        ("supply.max_items", str(config.SUPPLY_MAX_ITEMS)),
        ("supply.report.max_rows", str(config.SUPPLY_MAX_REPORT_ROWS)),
        ("supply.inline.max_chars", str(config.SUPPLY_MAX_INLINE_CHARS)),
        ("supply.trend.window_days", str(config.SUPPLY_TREND_WINDOW_DAYS)),
        ("supply.risk.threshold", "80"),
    )
    for key, value in settings:
        con.execute(
            "INSERT OR IGNORE INTO p29_settings(setting_uid,key,value_text,title,status,"
            "category,created_by,created_at,updated_at) VALUES(?,?,?,?,'active','settings',"
            "'system',?,?)",
            ("SUPPLY-SET-" + key.upper().replace(".", "-"), key, value, key, ts, ts))
    con.execute(
        "INSERT OR IGNORE INTO p29_sources(source_uid,title,status,source_module,source_type,"
        "source_ref,value,value_kind,data_available,data_quality,limitations,reason,"
        "created_by,created_at,updated_at) VALUES('SUPPLY-SRC-P29','P29 Supply Chain Risk',"
        "'available','P29','phase','p29_posture_scores',NULL,'missing',0,'unavailable',?,"
        "'Lokale Neuspezifikation auf eigenem Branch; keine externen Verifikationen.','system',?,?)",
        (json.dumps(["P29 ist lokal implementiert; ohne lokale Posture-Daten bleibt der Wert missing"],
                    ensure_ascii=False), ts, ts))
    flags = (
        ("SUPPLY_EXTERNAL_FEED_ENABLED", "Externe Feeds"),
        ("SUPPLY_SIGNATURE_VERIFICATION_ENABLED", "Signaturprüfung"),
        ("SUPPLY_PROVENANCE_VERIFICATION_ENABLED", "Provenance-Verifikation"),
        ("SUPPLY_AUTO_SANCTION_ENABLED", "Automatische Sanktionen"),
        ("SUPPLY_AUTO_PATCH_RECOMMENDATION_ENABLED", "Automatische Patch-Empfehlung"),
        ("SUPPLY_OUTBOUND_NETWORK_ENABLED", "Ausgehender Netzwerkzugriff"),
    )
    for flag, title in flags:
        con.execute(
            "INSERT OR IGNORE INTO p29_flag_state(flag_uid,title,status,flag_name,locked,"
            "value_text,value_kind,data_available,reason,created_by,created_at,updated_at) "
            "VALUES(?,?,'enforced',?,1,'False','missing',0,'Hart deaktiviert','system',?,?)",
            ("SUPPLY-FLAG-" + flag, title, flag, ts, ts))
    metrics = (
        ("supply_chain_context", "P29 ist lokal implementiert; ohne lokale Posture-Daten bleibt der Wert missing"),
        ("suppliers_documented", "Keine Lieferanten dokumentiert"),
        ("products_documented", "Keine Produkte dokumentiert"),
        ("components_documented", "Keine Komponenten dokumentiert"),
        ("dependencies_documented", "Keine Abhängigkeiten dokumentiert"),
        ("artifacts_documented", "Keine Artefakte dokumentiert"),
        ("declarations_documented", "Keine Komponentenlisten dokumentiert"),
        ("access_references", "Keine Zugriffsreferenzen dokumentiert"),
        ("supply_risks_open", "Keine Lieferkettenrisiken dokumentiert"),
        ("incidents_open", "Keine Incidents dokumentiert"),
        ("reviews_completed", "Keine Reviews dokumentiert"),
        ("exceptions_open", "Keine Ausnahmen dokumentiert"),
        ("posture_score", "Keine lokale Risikobewertung vorhanden"),
    )
    for metric_uid, limitation in metrics:
        con.execute(
            "INSERT OR IGNORE INTO p29_metrics(metric_uid,title,status,value,value_kind,"
            "data_available,data_quality,sources,limitations,measurement_period,"
            "source_module,source_ref,reason,created_by,created_at,updated_at) "
            "VALUES(?,?,'active',NULL,'missing',0,'missing','[]',?,'current','P29',"
            "'p29_local_documents','Keine erfundenen Werte','system',?,?)",
            (metric_uid, metric_uid, json.dumps([limitation], ensure_ascii=False), ts, ts))


def _seed_business_continuity(con):
    """P25-Defaults: lokale Krisenlogik, keine externen Provider, keine Produktiv-Restore."""
    from . import config, business_continuity
    ts = now()
    settings = (
        ("bc.spec.max_bytes", str(config.BC_MAX_DOC_BYTES)),
        ("bc.processes.max", str(config.BC_MAX_PROCESSES)),
        ("bc.dependencies.max", str(config.BC_MAX_DEPENDENCIES)),
        ("bc.tasks.max", str(config.BC_MAX_TASKS)),
        ("bc.report.max_rows", str(config.BC_MAX_REPORT_ROWS)),
        ("bc.inline.max_chars", str(config.BC_MAX_INLINE_CHARS)),
        ("bc.rto.warn_ratio", str(config.BC_RTO_WARN_RATIO)),
        ("bc.approvals.required", str(config.BC_REQUIRED_APPROVALS)),
        ("bc.discovery.fetch_enabled", "0"),
        ("bc.restore.production_enabled", "0"),
        ("bc.backup.mutation_enabled", "0"),
        ("bc.communication.external_enabled", "0"),
        ("bc.ai.external_enabled", "0"),
    )
    con.executemany("INSERT OR IGNORE INTO p25_settings(key,value,updated_at,updated_by) VALUES(?,?,?,?)",
                    [(k, v, ts, "system") for k, v in settings])
    for level, label, description, minutes, roles in business_continuity.CRISIS_LEVELS:
        con.execute(
            "INSERT OR IGNORE INTO p25_crisis_levels(level_uid,level,label,description,"
            "escalation_minutes,default_roles,active) VALUES(?,?,?,?,?,?,1)",
            ("PHASE25-LVL-" + str(level), level, label, description, minutes,
             json.dumps(list(roles), ensure_ascii=False, sort_keys=True)))
        con.execute(
            "INSERT OR IGNORE INTO p25_escalation_rules(rule_uid,level,trigger,target_level,roles,"
            "delay_minutes,active,created_by,created_at) VALUES(?,?,?,?,?,?,1,?,?)",
            ("PHASE25-ESC-" + str(level), level, "level_reached", min(5, level + 1),
             json.dumps(list(roles), ensure_ascii=False, sort_keys=True), minutes, "system", ts))
    for template in business_continuity.COMMUNICATION_TEMPLATES:
        con.execute(
            "INSERT OR IGNORE INTO p25_templates(template_uid,template_id,title,channel,subject,body,"
            "audience,external_allowed,active,created_by,created_at,updated_at) "
            "VALUES(?,?,?,?,?,?,?,?,1,?,?,?)",
            ("PHASE25-TPL-" + template["template_id"], template["template_id"], template["title"],
             template["channel"], template["subject"], template["body"], template["audience"],
             int(template["external_allowed"]), "system", ts, ts))
    con.execute(
        "INSERT OR IGNORE INTO detection_rules(id,name,description,enabled,conditions,severity,action,mitre,"
        "created_by,created_at,category,threshold,window_seconds,group_by,version,status) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        ("p25-crisis-high", "P25 Business Continuity Krise",
         "Regelbasierte Auswertung lokaler Krisen- und Wiederherstellungsereignisse aus P25",
         1, '{"event_type":["generic"],"severity":["high","critical"],"contains":{"source":"PHASE25"}}',
         "high", "alert", "T1486", "system", ts, "general", 0, 600, "src_ip", 1, "active"))


def _seed_security_awareness(con):
    """P26-Defaults: keine externen Provider, keine produktiven Aktionen."""
    from . import config
    ts = now()
    settings = (
        ("awareness.spec.max_bytes", str(config.AWARENESS_MAX_DOC_BYTES)),
        ("awareness.employees.max", str(config.AWARENESS_MAX_EMPLOYEES)),
        ("awareness.campaigns.max", str(config.AWARENESS_MAX_CAMPAIGNS)),
        ("awareness.report.max_rows", str(config.AWARENESS_MAX_REPORT_ROWS)),
        ("awareness.inline.max_chars", str(config.AWARENESS_MAX_INLINE_CHARS)),
        ("awareness.risk.warn_ratio", str(config.AWARENESS_RISK_WARN_RATIO)),
        ("awareness.approvals.required", str(config.AWARENESS_REQUIRED_APPROVALS)),
        ("awareness.external_comms_enabled", "0"),
        ("awareness.phishing_send_enabled", "0"),
        ("awareness.real_credential_collection_enabled", "0"),
        ("awareness.external_ai_enabled", "0"),
        ("awareness.hr_feed_enabled", "0"),
        ("awareness.auto_enroll_enabled", "0"),
    )
    con.executemany("INSERT OR IGNORE INTO p26_settings(key,value,updated_at,updated_by) VALUES(?,?,?,?)",
                    [(k, v, ts, "system") for k, v in settings])
    for idx, (title, description) in enumerate((
        ("Phishing-Anfälligkeit", "Lokale Risikokategorie für Phishing- und Meldereaktionen."),
        ("Passwort-/MFA-Hygiene", "Lokale Risikokategorie für sichere Authentifizierungsgewohnheiten."),
        ("Datenumgang", "Lokale Risikokategorie für Datenminimierung und sicheren Umgang."),
        ("Social-Engineering-Achtsamkeit", "Lokale Risikokategorie für manipulative Kontaktversuche."),
        ("Richtlinienbewusstsein", "Lokale Risikokategorie für Policy- und Governance-Verständnis."),
    ), start=1):
        uid = f"PHASE26-RCAT-{idx:02d}"
        con.execute(
            "INSERT OR IGNORE INTO p26_risk_factors(factor_uid,risk_uid,factor_type,weight,detail,evidence_ref,created_at) "
            "VALUES(?,?,?,?,?,?,?)",
            (uid, "PHASE26-RISK-CATEGORY", title, 0,
             json.dumps({"category": title, "description": description, "seed": True}, ensure_ascii=False, sort_keys=True),
             "seed", ts))
    for template_id, title, subject, body in (
        ("training_reminder", "Trainingserinnerung", "Awareness-Training steht an",
         "Bitte prüfen Sie Ihr offenes Awareness-Training im lokalen SOC."),
        ("phishing_result", "Phishing-Ergebnis", "Phishing-Dry-Run Ergebnis",
         "Ein lokaler Phishing-Dry-Run wurde ausgewertet. Es wurden keine echten Nachrichten versendet."),
        ("quiz_invite", "Quiz-Einladung", "Wissensprüfung verfügbar",
         "Eine lokale Wissensprüfung ist verfügbar. Bitte bearbeiten Sie sie im SOC."),
        ("certificate_issued", "Zertifikat ausgestellt", "Awareness-Zertifikat ausgestellt",
         "Ein lokales Awareness-Zertifikat wurde dokumentiert."),
        ("campaign_start", "Kampagnenstart", "Awareness-Kampagne geplant",
         "Eine Awareness-Kampagne wurde lokal geplant und wartet auf Freigaben."),
        ("campaign_end", "Kampagnenabschluss", "Awareness-Kampagne abgeschlossen",
         "Eine Awareness-Kampagne wurde lokal abgeschlossen."),
        ("policy_update", "Policy-Update", "Awareness-Richtlinie aktualisiert",
         "Eine lokale Awareness-Richtlinie wurde aktualisiert."),
        ("risk_intervention", "Risiko-Intervention", "Awareness-Maßnahme empfohlen",
         "Eine lokale, erklärbare Awareness-Maßnahme wurde dokumentiert. Keine automatische Bestrafung."),
    ):
        con.execute(
            "INSERT OR IGNORE INTO p26_notification_templates(template_uid,template_id,title,channel,subject,body,"
            "audience,external_allowed,active,created_by,created_at,updated_at) "
            "VALUES(?,?,?,?,?,?,?,?,1,?,?,?)",
            ("PHASE26-TPL-" + template_id.upper(), template_id, title, "internal", subject, body,
             "internal", 0, "system", ts, ts))
    con.execute(
        "INSERT OR IGNORE INTO detection_rules(id,name,description,enabled,conditions,severity,action,mitre,"
        "created_by,created_at,category,threshold,window_seconds,group_by,version,status) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        ("p26-human-risk-high", "P26 Human Risk hoch",
         "Regelbasierte Auswertung lokaler Human-Risk-Ereignisse aus P26; enthält PHASE26 Marker.",
         1, '{"event_type":["generic"],"severity":["high","critical"],"contains":{"source":"PHASE26"}}',
         "high", "alert", "T1566", "system", ts, "general", 0, 600, "src_ip", 1, "active"))


def _seed_patch_operations(con):
    """P27-Defaults: lokale Referenzen, Dry-Runs und dokumentierte Freigaben."""
    from . import config
    ts = now()
    settings = (
        ("patch.spec.max_bytes", str(config.PATCH_MAX_DOC_BYTES)),
        ("patch.findings.max", str(config.PATCH_MAX_FINDINGS)),
        ("patch.runs.max", str(config.PATCH_MAX_RUNS)),
        ("patch.report.max_rows", str(config.PATCH_MAX_REPORT_ROWS)),
        ("patch.inline.max_chars", str(config.PATCH_MAX_INLINE_CHARS)),
        ("patch.risk.warn_ratio", str(config.PATCH_RISK_WARN_RATIO)),
        ("patch.approvals.required", str(config.PATCH_REQUIRED_APPROVALS)),
        ("patch.external_ticket_enabled", "0"),
        ("patch.deployment_execution_enabled", "0"),
        ("patch.external_notifications_enabled", "0"),
        ("patch.external_ai_enabled", "0"),
        ("patch.auto_schedule_enabled", "0"),
        ("patch.asset_inventory_sync_enabled", "0"),
    )
    con.executemany("INSERT OR IGNORE INTO p27_settings(key,value,updated_at,updated_by) VALUES(?,?,?,?)",
                    [(k, v, ts, "system") for k, v in settings])
    for idx, (title, description) in enumerate((
        ("Kritische Schwachstellen", "Lokale Priorisierung kritischer P8-Referenzen."),
        ("Patch-Verfügbarkeit", "Dokumentierte Verfügbarkeit lokaler Patch-Katalogeinträge."),
        ("SLA-Risiko", "Erklärbare Abweichung von dokumentierten SLA-Zielen."),
        ("Risikoakzeptanz", "Nachvollziehbare Ausnahmen mit Vier-Augen-Freigabe."),
        ("Deployment-Readiness", "Lokale Bewertung der Vorbereitung für Dry-Runs."),
    ), start=1):
        uid = f"PHASE27-CAT-{idx:02d}"
        con.execute(
            "INSERT OR IGNORE INTO p27_baselines(baseline_uid,baseline_type,title,description,"
            "status,detail,created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)",
            (uid, "category", title, description, "documented",
             json.dumps({"category": title, "description": description, "seed": True},
                        ensure_ascii=False, sort_keys=True),
             "system", ts, ts))
    for template_id, title, subject, body in (
        ("remediation_task", "Remediation-Aufgabe", "Remediation-Aufgabe dokumentiert",
         "Eine lokale Remediation-Aufgabe wurde dokumentiert. Es wurde kein externes Ticket erstellt."),
        ("exception_approval", "Ausnahmefreigabe", "Ausnahme wartet auf Freigabe",
         "Eine lokale Risikoakzeptanz wartet auf zwei verschiedene Freigaben."),
        ("maintenance_window", "Wartungsfenster", "Wartungsfenster geplant",
         "Ein Wartungsfenster wurde lokal geplant und nicht automatisch gesetzt."),
        ("deployment_approval", "Deployment-Freigabe", "Deployment-Lauf wartet auf Freigabe",
         "Ein Deployment-Lauf wartet auf zwei Freigaben. Es wird nur ein lokaler Dry-Run vorbereitet."),
        ("dry_run_result", "Dry-Run-Ergebnis", "Lokaler Dry-Run abgeschlossen",
         "Ein dokumentierter Dry-Run wurde abgeschlossen. Es wurde nichts installiert oder deployt."),
        ("verification_result", "Verifikationsergebnis", "Verifikation dokumentiert",
         "Eine menschliche Verifikation wurde lokal dokumentiert."),
        ("patch_compliance", "Patch-Compliance", "Patch-Compliance aktualisiert",
         "Ein lokaler Soll-/Ist-Abgleich wurde dokumentiert."),
        ("policy_update", "Richtlinienupdate", "Patch-Richtlinie aktualisiert",
         "Eine lokale Patch-Richtlinie wurde aktualisiert."),
    ):
        con.execute(
            "INSERT OR IGNORE INTO p27_notification_templates(template_uid,template_id,title,channel,"
            "subject,body,audience,external_allowed,active,created_by,created_at,updated_at) "
            "VALUES(?,?,?,?,?,?,?,?,1,?,?,?)",
            ("PHASE27-TPL-" + template_id.upper(), template_id, title, "internal", subject, body,
             "internal", 0, "system", ts, ts))
    con.execute(
        "INSERT OR IGNORE INTO detection_rules(id,name,description,enabled,conditions,severity,action,mitre,"
        "created_by,created_at,category,threshold,window_seconds,group_by,version,status) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        ("p27-patch-risk-high", "P27 Patch Risk hoch",
         "Regelbasierte Auswertung lokaler, hochriskanter P27-Zustände; enthält PHASE27 Marker.",
         1, '{"event_type":["generic"],"severity":["high","critical"],"contains":{"source":"PHASE27"}}',
         "high", "alert", "T1542", "system", ts, "general", 0, 600, "src_ip", 1, "active"))


def _seed_data_security(con):
    """P24-Defaults: keine Live-Verbindung, keine produktive Response, keine KI-Externe."""
    from . import config, data_security
    ts = now()
    settings = (
        ("data.spec.max_bytes", str(config.DATA_MAX_DOC_BYTES)),
        ("data.assets.max", str(config.DATA_MAX_ASSETS)),
        ("data.access.max", str(config.DATA_MAX_ACCESS_EVENTS)),
        ("data.transfers.max", str(config.DATA_MAX_TRANSFER_EVENTS)),
        ("data.findings.max", str(config.DATA_MAX_FINDINGS)),
        ("data.risk.high", str(config.DATA_RISK_HIGH)),
        ("data.report.max_rows", str(config.DATA_MAX_REPORT_ROWS)),
        ("data.inline.max_chars", str(config.DATA_MAX_INLINE_CHARS)),
        ("data.discovery.fetch_enabled", "0"),
        ("data.discovery.scan_enabled", "0"),
        ("data.response.production_enabled", "0"),
        ("data.ai.external_enabled", "0"),
    )
    con.executemany("INSERT OR IGNORE INTO p24_settings(key,value,updated_at,updated_by) VALUES(?,?,?,?)",
                    [(k, v, ts, "system") for k, v in settings])
    for code, label, rank in data_security.CLASSIFICATIONS:
        con.execute(
            "INSERT OR IGNORE INTO p24_classifications(classification_uid,code,label,rank,custom,"
            "enabled,description,created_at) VALUES(?,?,?,?,?,?,?,?)",
            ("PHASE24-CLS-" + code.upper(), code, label, rank, 0, 1,
             "Standardklassifizierung des SOC", ts))
    for rule in data_security.CLASSIFICATION_RULES:
        con.execute(
            "INSERT OR IGNORE INTO p24_classification_rules(rule_uid,rule_id,version,title,category,"
            "method,pattern,classification,confidence,enabled,created_by,created_at,updated_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            ("PHASE24-CLSRULE-" + rule["rule_id"], rule["rule_id"], 1, rule["title"],
             rule["category"], rule["method"], rule["pattern"], rule["classification"],
             rule["confidence"], 1, "system", ts, ts))
    for policy in data_security.DLP_POLICIES:
        con.execute(
            "INSERT OR IGNORE INTO p24_dlp_policies(policy_uid,policy_id,version,title,description,"
            "classification,channels,destination_categories,condition,action,severity,priority,enabled,"
            "mode,owner,created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            ("PHASE24-POL-" + policy["policy_id"], policy["policy_id"], 1, policy["title"],
             policy["description"], policy["classification"],
             json.dumps(policy["channels"]), json.dumps(policy["destination_categories"]),
             json.dumps(policy["condition"], ensure_ascii=False, sort_keys=True),
             policy["action"], policy["severity"], policy["priority"], 1, "test", "system",
             "system", ts, ts))
        con.execute(
            "INSERT OR IGNORE INTO p24_policy_versions(policy_id,version,snapshot,changed_by,reason,"
            "created_at) VALUES(?,?,?,?,?,?)",
            (policy["policy_id"], 1, json.dumps(policy, ensure_ascii=False, sort_keys=True),
             "system", "Initiale, nicht produktive Policy", ts))
    con.execute(
        "INSERT OR IGNORE INTO detection_rules(id,name,description,enabled,conditions,severity,action,mitre,"
        "created_by,created_at,category,threshold,window_seconds,group_by,version,status) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        ("p24-data-high", "P24 Data Security Risiko",
         "Regelbasierte Auswertung lokaler Data-Security-Ereignisse aus P24",
         1, '{"event_type":["generic"],"severity":["high","critical"],"contains":{"source":"PHASE24"}}',
         "high", "alert", "T1041", "system", ts, "general", 0, 600, "src_ip", 1, "active"))


def _seed_web(con):
    """P21-Defaults: keine externen Abrufe, kein aktives Scannen, keine Produktiv-Response."""
    from . import config
    ts = now()
    settings = (
        ("web.spec.max_bytes", str(config.WEB_MAX_SPEC_BYTES)),
        ("web.spec.max_paths", str(config.WEB_MAX_PATHS)),
        ("web.endpoints.max", str(config.WEB_MAX_ENDPOINTS)),
        ("web.params.max", str(config.WEB_MAX_PARAMS)),
        ("web.secrets.max", str(config.WEB_MAX_SECRETS)),
        ("web.review.max_items", str(config.WEB_MAX_REVIEW_ITEMS)),
        ("web.risk.high", str(config.WEB_RISK_HIGH)),
        ("web.approvals.required", str(config.WEB_REQUIRED_APPROVALS)),
        ("web.url.fetch_enabled", "0"),
        ("web.active.scan_enabled", "0"),
        ("web.response.production_enabled", "0"),
    )
    con.executemany("INSERT OR IGNORE INTO p21_settings(key,value,updated_at,updated_by) VALUES(?,?,?,?)",
                    [(k, v, ts, "system") for k, v in settings])
    con.execute(
        "INSERT OR IGNORE INTO detection_rules(id,name,description,enabled,conditions,severity,action,mitre,"
        "created_by,created_at,category,threshold,window_seconds,group_by,version,status) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        ("p21-web-high", "P21 Web Application Risiko",
         "Regelbasierte Auswertung lokaler Web-Analyseereignisse aus P21",
         1, '{"event_type":["generic"],"severity":["high","critical"],"contains":{"source":"PHASE21"}}',
         "high", "alert", "T1595", "system", ts, "general", 0, 600, "src_ip", 1, "active"))


def _seed_cloud(con):
    """P22-Defaults: unverifizierte Connectoren, lokale Importe, keine Cloud-Änderungen."""
    from . import config
    ts = now()
    settings = (
        ("cloud.spec.max_bytes", str(config.CLOUD_MAX_DOC_BYTES)),
        ("cloud.resources.max", str(config.CLOUD_MAX_RESOURCES)),
        ("cloud.identities.max", str(config.CLOUD_MAX_IDENTITIES)),
        ("cloud.permissions.max", str(config.CLOUD_MAX_PERMISSIONS)),
        ("cloud.secrets.max", str(config.CLOUD_MAX_SECRETS)),
        ("cloud.review.max_items", str(config.CLOUD_MAX_REVIEW_ITEMS)),
        ("cloud.risk.high", str(config.CLOUD_RISK_HIGH)),
        ("cloud.approvals.required", str(config.CLOUD_REQUIRED_APPROVALS)),
        ("cloud.containers.max", str(config.CLOUD_MAX_CONTAINERS)),
        ("cloud.kubernetes.max", str(config.CLOUD_MAX_K8S_RESOURCES)),
        ("cloud.activity.max", str(config.CLOUD_MAX_ACTIVITY)),
        ("cloud.report.max_rows", str(config.CLOUD_MAX_REPORT_ROWS)),
        ("cloud.ti.max_indicators", str(config.CLOUD_MAX_TI_INDICATORS)),
        ("cloud.api.fetch_enabled", "0"),
        ("cloud.active.scan_enabled", "0"),
        ("cloud.response.production_enabled", "0"),
    )
    con.executemany("INSERT OR IGNORE INTO p22_settings(key,value,updated_at,updated_by) VALUES(?,?,?,?)",
                    [(k, v, ts, "system") for k, v in settings])
    from . import cloud_intel
    for provider, display, capabilities in cloud_intel.CLOUD_PROVIDER_CATALOG:
        con.execute(
            "INSERT OR IGNORE INTO p22_providers(provider_uid,provider,display_name,status,config_status,"
            "capabilities,verified,enabled,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
            ("PHASE22-PRV-" + provider.upper(), provider, display, "prepared_unverified",
             "prepared_unverified", json.dumps(capabilities), 0, 0, ts, ts))
    for rule in cloud_intel.CSPM_RULES:
        con.execute(
            "INSERT OR IGNORE INTO p22_cspm_rules(rule_uid,rule_id,version,title,description,severity,"
            "framework,control_id,enabled,conditions,remediation,mitre,created_at,updated_at,updated_by) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            ("PHASE22-RULE-" + rule["rule_id"], rule["rule_id"], 1, rule["title"],
             rule["description"], rule["severity"], rule["framework"], rule["control_id"], 1,
             json.dumps(rule["conditions"], ensure_ascii=False, sort_keys=True),
             rule["remediation"], rule["mitre"], ts, ts, "system"))
    con.execute(
        "INSERT OR IGNORE INTO detection_rules(id,name,description,enabled,conditions,severity,action,mitre,"
        "created_by,created_at,category,threshold,window_seconds,group_by,version,status) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        ("p22-cloud-high", "P22 Cloud Infrastructure Risiko",
         "Regelbasierte Auswertung lokaler Cloud-Analyseereignisse aus P22",
         1, '{"event_type":["generic"],"severity":["high","critical"],"contains":{"source":"PHASE22"}}',
         "high", "alert", "T1580", "system", ts, "general", 0, 600, "src_ip", 1, "active"))


def _seed_email(con):
    """P20-Defaults: lokale Analyse, keine externen Zugriffe und keine Ausführung."""
    from . import config
    ts = now()
    settings = (
        ("email.message.max_bytes", str(config.EMAIL_MAX_MESSAGE_BYTES)),
        ("email.body.max_chars", str(config.EMAIL_MAX_BODY_CHARS)),
        ("email.urls.max", str(config.EMAIL_MAX_URLS)),
        ("email.attachments.max", str(config.EMAIL_MAX_ATTACHMENTS)),
        ("email.review.max_items", str(config.EMAIL_MAX_REVIEW_ITEMS)),
        ("email.risk.high", str(config.EMAIL_RISK_HIGH)),
        ("email.url.fetch_enabled", "0"),
        ("email.external.ingest_enabled", "0"),
        ("email.attachment.execution_enabled", "0"),
    )
    con.executemany("INSERT OR IGNORE INTO p20_settings(key,value,updated_at,updated_by) VALUES(?,?,?,?)",
                    [(k, v, ts, "system") for k, v in settings])
    con.execute(
        "INSERT OR IGNORE INTO detection_rules(id,name,description,enabled,conditions,severity,action,mitre,"
        "created_by,created_at,category,threshold,window_seconds,group_by,version,status) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        ("p20-phishing-high", "P20 Phishing-Verdacht",
         "Regelbasierte Auswertung lokaler E-Mail-Analyseereignisse aus P20",
         1, '{"event_type":["generic"],"severity":["high","critical"],"contains":{"source":"PHASE20"}}',
         "high", "alert", "T1566", "system", ts, "general", 0, 600, "src_ip", 1, "active"))


def _seed_identity(con):
    ts = now()
    settings = (
        ("identity.dormant_days", "90"),
        ("identity.secret_stale_days", "180"),
        ("identity.review_days", "90"),
        ("identity.risk_high", "70"),
        ("identity.allow_account_changes", "0"),
    )
    con.executemany("INSERT OR IGNORE INTO p19_settings(key,value,updated_at,updated_by) VALUES(?,?,?,?)",
                    [(k, v, ts, "system") for k, v in settings])


def _seed_assets(con):
    ts = now()
    settings = (
        ("assets.max_ci", "10000"),
        ("assets.max_import_records", "500"),
        ("assets.retention_days", "365"),
        ("assets.allow_outbound", "0"),
    )
    con.executemany("INSERT OR IGNORE INTO p18_settings(key,value,updated_at,updated_by) VALUES(?,?,?,?)",
                    [(k, v, ts, "system") for k, v in settings])


def _seed_forensics(con):
    ts = now()
    settings = (
        ("forensics.max_upload_bytes", str(5 * 1024 * 1024)),
        ("forensics.max_evidence_per_case", "500"),
        ("forensics.hash_algorithm", "sha-256"),
        ("forensics.retention_days", "365"),
    )
    con.executemany("INSERT OR IGNORE INTO p17_settings(key,value,updated_at,updated_by) VALUES(?,?,?,?)",
                    [(k, v, ts, "system") for k, v in settings])


def _seed_range(con):
    ts = now()
    techniques = (
        ("T1046", "Network Service Discovery", "Discovery", "Synthetic service discovery simulation"),
        ("T1110", "Brute Force", "Credential Access", "Synthetic repeated authentication failures"),
        ("T1566", "Phishing", "Initial Access", "Synthetic phishing message and click events"),
        ("T1071", "Application Layer Protocol", "Command and Control", "Synthetic beaconing pattern"),
        ("T1098", "Account Manipulation", "Persistence", "Synthetic account manipulation pattern"),
        ("T1021", "Remote Services", "Lateral Movement", "Synthetic remote service access pattern"),
        ("T1059", "Command and Scripting Interpreter", "Execution", "Synthetic command execution pattern"),
        ("T1530", "Data from Cloud Storage", "Collection", "Synthetic storage enumeration pattern"),
    )
    con.executemany("INSERT OR IGNORE INTO p16_mitre_techniques(code,name,tactic,description) "
                    "VALUES(?,?,?,?)", techniques)
    scenarios = (
        ("P16-SC-RECON", "Synthetic Recon", "Discovery simulation with harmless TEST-NET addresses",
         "discovery", "basic", '["T1046"]'),
        ("P16-SC-AUTH", "Synthetic Credential Attack", "Deterministic brute-force pattern without real accounts",
         "credential", "basic", '["T1110"]'),
        ("P16-SC-PHISH", "Synthetic Phishing Click", "Message and click events using synthetic identifiers only",
         "phishing", "intermediate", '["T1566"]'),
        ("P16-SC-C2", "Synthetic Beaconing", "Periodic benign marker events representing C2-shaped traffic",
         "c2", "advanced", '["T1071"]'),
        ("P16-SC-PERSIST", "Synthetic Persistence", "Account manipulation markers against a simulated identity",
         "persistence", "advanced", '["T1098"]'),
        ("P16-SC-LATERAL", "Synthetic Lateral Movement", "Remote service markers between simulated hosts",
         "lateral", "advanced", '["T1021"]'),
        ("P16-SC-EXEC", "Synthetic Execution", "Command marker events with no executable payload",
         "execution", "intermediate", '["T1059"]'),
        ("P16-SC-STORAGE", "Synthetic Storage Collection", "Storage enumeration markers with no data access",
         "collection", "intermediate", '["T1530"]'),
    )
    con.executemany("INSERT OR IGNORE INTO p16_scenarios(scenario_uid,name,description,category,difficulty,mitre,created_at) "
                    "VALUES(?,?,?,?,?,?,?)",
                    [(a, b, c, d, e, f, ts) for a, b, c, d, e, f in scenarios])
    rules = (
        ("P16-R-RECON", "P16 Synthetic Recon Rule", '{"event_type":["sim_recon"],"severity":["medium"]}',
         "medium", "T1046"),
        ("P16-R-AUTH", "P16 Synthetic Brute Force Rule", '{"event_type":["sim_auth_failed"],"severity":["high"]}',
         "high", "T1110"),
        ("P16-R-PHISH", "P16 Synthetic Phishing Rule", '{"event_type":["sim_phishing_click"],"severity":["high"]}',
         "high", "T1566"),
        ("P16-R-C2", "P16 Synthetic Beacon Rule", '{"event_type":["sim_beacon"],"severity":["high"]}',
         "high", "T1071"),
        ("P16-R-PERSIST", "P16 Synthetic Persistence Rule", '{"event_type":["sim_account_change"],"severity":["high"]}',
         "high", "T1098"),
        ("P16-R-LATERAL", "P16 Synthetic Lateral Rule", '{"event_type":["sim_remote_service"],"severity":["high"]}',
         "high", "T1021"),
        ("P16-R-EXEC", "P16 Synthetic Execution Rule", '{"event_type":["sim_command"],"severity":["high"]}',
         "high", "T1059"),
        ("P16-R-STORAGE", "P16 Synthetic Storage Rule", '{"event_type":["sim_storage_enum"],"severity":["medium"]}',
         "medium", "T1530"),
    )
    con.executemany("INSERT OR IGNORE INTO p16_rules(rule_id,name,conditions,severity,mitre,category,created_at,updated_at) "
                    "VALUES(?,?,?,?,?,?,?,?)",
                    [(a, b, c, d, e, "simulation", ts, ts) for a, b, c, d, e in rules])
    settings = (
        ("range.egress_allowed", "0"), ("range.destructive_actions_allowed", "0"),
        ("range.simulated_only", "1"), ("range.max_events_per_run", "200"),
        ("range.max_parallel_runs", "2"), ("range.retention_days", "30"),
    )
    con.executemany("INSERT OR IGNORE INTO p16_settings(key,value,updated_at,updated_by) VALUES(?,?,?,?)",
                    [(k, v, ts, "system") for k, v in settings])


def _seed_quality(con):
    """P15-Defaults: keine erfundenen Messwerte, nur Auswertungsgrenzen."""
    from . import config
    ts = now()
    defaults = {
        "quality.dashboard.cache_seconds": str(config.QUALITY_SNAPSHOT_CACHE_SECONDS),
        "quality.analytics.max_days": str(config.QUALITY_ANALYTICS_MAX_DAYS),
        "quality.report.max_rows": str(config.QUALITY_REPORT_MAX_ROWS),
        "quality.test.timeout_seconds": str(config.QUALITY_TEST_TIMEOUT_SECONDS),
        "quality.test.max_output_bytes": str(config.QUALITY_TEST_MAX_OUTPUT_BYTES),
        "quality.ai.optional": "1",
        "quality.ai.auto_apply": "0",
    }
    for key, value in defaults.items():
        con.execute("INSERT OR IGNORE INTO quality_settings(key,value,updated_at,updated_by) VALUES(?,?,?,?)",
                    (key, value, ts, "system"))


def _seed_phase13(con):
    """Nicht vertrauliche Guardrail-Defaults; keine Provider und keine KI-Ergebnisse."""
    ts = now()
    from . import config
    defaults = {
        "ai.model.version": "1.0",
        "ai.guardrail.injection_action": "block",
        "ai.guardrail.max_context_chars": str(config.AI_MAX_CONTEXT_CHARS),
        "ai.guardrail.max_response_chars": str(config.AI_MAX_RESPONSE_CHARS),
        "ai.guardrail.approval_ttl_minutes": str(config.AI_APPROVAL_TTL_MINUTES),
        "ai.guardrail.available_without_provider": "1",
    }
    for key, value in defaults.items():
        con.execute("INSERT OR IGNORE INTO ai_settings(key,value,updated_at,updated_by) VALUES(?,?,?,?)",
                    (key, value, ts, "system"))


def _seed_phase12(con):
    """Idempotent seeds für real existierende Frameworks und SOC-Nachweise."""
    from .governance import FRAMEWORKS, CONTROLS, seed_catalog

    ts = now()
    for key, name, version, scope, description, source in FRAMEWORKS:
        con.execute(
            "INSERT OR IGNORE INTO compliance_frameworks(id,name,version,scope,description,source,active,"
            "created_at,updated_at) VALUES(?,?,?,?,?,?,1,?,?)",
            (key, name, version, scope, description, source, ts, ts))
    for row in CONTROLS:
        con.execute(
            "INSERT OR IGNORE INTO compliance_controls(id,framework_id,code,title,description,category,"
            "check_key,owner,frequency_days,active,system,created_at,updated_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,1,1,?,?)",
            (row["id"], row["framework_id"], row["code"], row["title"], row["description"],
             row["category"], row["check_key"], row["owner"], row["frequency_days"], ts, ts))
    seed_catalog(con)


def _seed_phase11(con):
    """Idempotente, dokumentierte Standardgewichte für Risiko- und Score-Modell."""
    ts = now()
    defaults = {
        "risk.weight.vulnerability": ("12", "GewichtCVSS-basierter Schwachstellenrisiken (0-20)"),
        "risk.weight.criticality": ("10", "Gewicht der Asset-Kritikalität (0-15)"),
        "risk.weight.threat": ("10", "Gewicht bestätigter IOC-Treffer (0-12)"),
        "risk.weight.alert": ("8", "Gewicht offener Alerts je nach Severity (0-12)"),
        "risk.weight.incident": ("10", "Gewicht offener Incidents (0-15)"),
        "risk.weight.exposure": ("6", "Gewicht externer Exposition (0-8)"),
        "risk.weight.endpoint": ("6", "Gewicht Endpoint-Sicherheitszustand (0-8)"),
        "risk.weight.network": ("5", "Gewicht Netzwerkauffälligkeiten (0-8)"),
        "risk.weight.data_quality": ("5", "Gewicht Datenqualität/ Aktualität (0-8)"),
        "risk.threshold.critical": ("70", "Risikowert ab Critical"),
        "risk.threshold.high": ("50", "Risikowert ab High"),
        "risk.threshold.medium": ("30", "Risikowert ab Medium"),
        "risk.stale_days": ("30", "Alter eines Datenpunkts in Tagen, ab dem er als veraltet gilt"),
        "risk.floor.critical_asset_confirmed": ("50", "Untergrenze für kritische Assets mit bestätigtem Treffer"),
        "score.penalty.critical_incident": ("12", "Score-Abzug je kritischem Incident (0-20)"),
        "score.penalty.critical_vuln": ("8", "Score-Abzug je kritischer Schwachstelle (0-15)"),
        "score.penalty.ioc_hit": ("5", "Score-Abzug je aktivem IOC-Treffer (0-10)"),
        "score.penalty.sla_breach": ("6", "Score-Abzug je SLA-Verletzung (0-10)"),
        "score.penalty.source_down": ("5", "Score-Abzug je ausgefallener Datenquelle (0-10)"),
        "score.model_version": ("1.0", "Version des dokumentierten Bewertungsmodells"),
    }
    for key, (value, description) in defaults.items():
        con.execute(
            "INSERT OR IGNORE INTO risk_config(key,value,description,updated_by,updated_at) "
            "VALUES(?,?,?,'system',?)", (key, value, description, ts))


def _seed_phase6(con):
    """Idempotente Standardwerte für Priorisierung, SLA, Korrelation und Benachrichtigungen."""
    ts = now()
    categories = [
        ("malware", "Malware", "Schadsoftware ohne Erpressungskomponente", '["impact"]', '["T1204"]'),
        ("ransomware", "Ransomware", "Dateiverschlüsselung oder Erpressung", '["impact"]', '["T1486"]'),
        ("phishing", "Phishing", "Täuschung zur Erlangung von Zugangsdaten", '["initial-access"]', '["T1566"]'),
        ("brute_force", "Brute Force", "Wiederholte Authentifizierungsversuche", '["credential-access"]', '["T1110"]'),
        ("account_compromise", "Account Compromise", "Verdacht auf kompromittiertes Benutzerkonto", '["credential-access"]', '["T1078"]'),
        ("privilege_escalation", "Privilege Escalation", "Unbefugte Ausweitung von Berechtigungen", '["privilege-escalation"]', '["T1068"]'),
        ("lateral_movement", "Lateral Movement", "Ausbreitung im Netzwerk", '["lateral-movement"]', '["T1021"]'),
        ("data_exfiltration", "Data Exfiltration", "Verdächtiger Abfluss von Daten", '["exfiltration"]', '["T1041"]'),
        ("suspicious_network_activity", "Suspicious Network Activity", "Auffällige Netzwerkkommunikation", '["command-and-control"]', '["T1071"]'),
        ("unauthorized_access", "Unauthorized Access", "Zugriff ohne berechtigte Freigabe", '["initial-access"]', '["T1190"]'),
        ("insider_threat", "Insider Threat", "Missbrauch durch interne Akteure", '["collection"]', '["T1213"]'),
        ("policy_violation", "Policy Violation", "Verstoß gegen Sicherheitsrichtlinien", '["defense-evasion"]', '[]'),
        ("system_compromise", "System Compromise", "Kompromittierung eines Systems", '["impact"]', '["T1219"]'),
        ("unknown", "Unknown", "Noch nicht eingeordneter Vorfall", '[]', '[]'),
    ]
    for key, label, description, tactics, techniques in categories:
        con.execute(
            "INSERT OR IGNORE INTO incident_categories(key,label,description,mitre_tactics,mitre_techniques,"
            "active,system,created_at,updated_at) VALUES(?,?,?,?,?,1,1,?,?)",
            (key, label, description, tactics, techniques, ts, ts))
    policies = [
        ("P1", 5, 240, 480), ("P2", 15, 480, 960),
        ("P3", 60, 1440, 2880), ("P4", 240, 4320, 8640),
    ]
    for code, response, work, resolution in policies:
        con.execute(
            "INSERT OR IGNORE INTO sla_policies(priority_code,first_response_minutes,work_target_minutes,"
            "resolution_minutes,business_hours_only,business_start,business_end,workdays,timezone,holidays,"
            "active,updated_at,updated_by) VALUES(?,?,?,?,0,'08:00','18:00','[1,2,3,4,5]','UTC','[]',1,?,'system')",
            (code, response, work, resolution, ts))
    rules = [
        ("auto-critical-alert", "critical_alert", '{"severity":"critical","min_score":80}', "system_compromise", "P1", 15),
        ("auto-correlated-alerts", "correlated_alerts", '{"min_alerts":2,"min_score":60}', "suspicious_network_activity", "P2", 30),
        ("auto-critical-asset", "critical_asset", '{"severity":"high","asset_criticality":"high"}', "system_compromise", "P1", 30),
        ("auto-attack-chain", "attack_chain", '{"min_score":75,"scenario":"attack_chain"}', "system_compromise", "P1", 30),
    ]
    for name, trigger, conditions, category, priority, cooldown in rules:
        con.execute(
            "INSERT OR IGNORE INTO incident_creation_rules(name,trigger_type,conditions,category,priority_code,"
            "cooldown_minutes,active,system,created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,1,1,'system',?,?)",
            (name, trigger, conditions, category, priority, cooldown, ts, ts))
    escalations = [
        ("p1-response-warning", "response_warning", "P1", 4, 1, "", "soc_manager", "[]"),
        ("p1-response-breach", "response_breach", "P1", 0, 2, "", "soc_admin", "[]"),
        ("p2-response-warning", "response_warning", "P2", 10, 1, "", "soc_manager", "[]"),
        ("p2-response-breach", "response_breach", "P2", 0, 2, "", "soc_admin", "[]"),
    ]
    for name, trigger, priority, threshold, level, team, role, users in escalations:
        con.execute(
            "INSERT OR IGNORE INTO escalation_rules(name,trigger_type,priority_code,threshold_minutes,level,"
            "target_team,target_role,target_users,active,created_by,created_at,updated_at) "
            "VALUES(?,?,?,?,?,?,?,?,1,'system',?,?)",
            (name, trigger, priority, threshold, level, team, role, users, ts, ts))
    notification_rules = [
        ("incident-critical", "incident_created", "P1", '["in_app","email"]', "[]"),
        ("incident-high", "incident_created", "P2", '["in_app"]', "[]"),
        ("assignment", "incident_assigned", "", '["in_app","email"]', "[]"),
        ("sla-warning", "sla_warning", "", '["in_app"]', "[]"),
        ("sla-breach", "sla_breach", "", '["in_app","email"]', "[]"),
        ("escalation", "incident_escalated", "", '["in_app","email"]', "[]"),
        ("status-change", "incident_status", "", '["in_app"]', "[]"),
        ("closure", "incident_closed", "", '["in_app"]', "[]"),
        ("mention", "comment_mention", "", '["in_app","email"]', "[]"),
    ]
    for name, event_type, priority, channels, recipients in notification_rules:
        con.execute(
            "INSERT OR IGNORE INTO notification_rules(name,event_type,priority_code,channels,recipients,"
            "active,system,created_by,created_at,updated_at) VALUES(?,?,?,?,?,1,1,'system',?,?)",
            (name, event_type, priority, channels, recipients, ts, ts))


def _seed_iam(con):
    from .iam import DEFAULT_POLICIES
    from .iam_catalog import ROLE_DESCRIPTIONS, ROLE_LABELS, ROLE_PERMISSIONS

    for key, label in ROLE_LABELS.items():
        con.execute(
            "INSERT INTO roles(role_key,label,description,system_role,active,created_at,updated_at) "
            "VALUES(?,?,?,1,1,?,?) ON CONFLICT(role_key) DO UPDATE SET "
            "label=excluded.label, description=excluded.description, system_role=1, updated_at=excluded.updated_at",
            (key, label, ROLE_DESCRIPTIONS.get(key, ""), now(), now()))
        for permission in ROLE_PERMISSIONS.get(key, set()):
            con.execute("INSERT OR IGNORE INTO role_permissions(role_key,permission) VALUES(?,?)",
                        (key, permission))
    for key, value in DEFAULT_POLICIES.items():
        con.execute("INSERT OR IGNORE INTO security_policies(key,value,updated_at,updated_by) "
                    "VALUES(?,?,?,NULL)", (key, json.dumps(value), now()))
    for row in con.execute("SELECT id,role FROM users").fetchall():
        con.execute("INSERT OR IGNORE INTO user_roles(user_id,role_key,assigned_by,assigned_at) "
                    "VALUES(?,?,NULL,?)", (row["id"], row["role"], now()))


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
            "INSERT OR IGNORE INTO detection_rules(id,name,description,enabled,conditions,severity,action,mitre,"
            "created_by,created_at,category,threshold,window_seconds,group_by,version,status) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (rid, name, "Regelbasierte Korrelation aus normalisierten Ereignissen", 1,
             json.dumps(cond), sev, action, mitre, "system", now(),
             "authentication" if "auth" in rid else "network" if "scan" in rid else "malware",
             int(cond.get("count", cond.get("min_count", 0)) or 0),
             int(cond.get("window_seconds", 300)),
             str(cond.get("group_by", "src_ip")), 1, "active"))
    con.execute(
        "INSERT OR IGNORE INTO detection_rule_history(rule_id,version,action,changed_by,changed_at,snapshot,detail) "
        "SELECT id,version,'created',created_by,created_at,conditions,'Systemregel bei Initialisierung' "
        "FROM detection_rules WHERE id LIKE 'auth-%' OR id IN ('port-scan','ioc-hit','malware','exploit')")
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
    import secrets
    from .security import hash_password

    username = os.getenv(config.ADMIN_USER_ENV, "admin")
    row = con.execute("SELECT id,emergency_code_hash FROM users WHERE username=?", (username,)).fetchone()
    if not row:
        password = os.getenv(config.ADMIN_PASSWORD_ENV)
        bootstrap = False
        if not password:
            password = secrets.token_urlsafe(24)
            bootstrap = True
        salt, digest = hash_password(password)
        con.execute(
            "INSERT INTO users(username,password_hash,salt,role,full_name,first_name,last_name,email,"
            "status,active,must_change_password,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (username, digest, salt, "admin", "SOC Administrator", "SOC", "Administrator",
             os.getenv(config.ADMIN_EMAIL_ENV, "admin@soc.local"), "active", 1,
             1 if bootstrap else 0, now(), now()))
        audit(con, "system", "bootstrap_admin", "users", username,
              "Administrator angelegt" + (" (Zufallspasswort)" if bootstrap else ""), severity="warning")
        if bootstrap:
            path = config.DATA_DIR / "admin-bootstrap.txt"
            path.write_text(f"Benutzer: {username}\nPasswort: {password}\n")
            try:
                path.chmod(0o600)
            except OSError:
                pass
        row = con.execute("SELECT id,emergency_code_hash FROM users WHERE username=?", (username,)).fetchone()
    if row and not row["emergency_code_hash"]:
        code = secrets.token_urlsafe(24)
        code_salt, code_hash = hash_password(code)
        con.execute("UPDATE users SET emergency_code_hash=?,emergency_code_salt=?,updated_at=? WHERE id=?",
                    (code_hash, code_salt, now(), row["id"]))
        path = config.DATA_DIR / "emergency-recovery.txt"
        path.write_text(
            f"Notfallzugang für {username}\nCode: {code}\n"
            "Einmalig. Nach Verwendung Passwort ändern und Datei löschen.\n")
        try:
            path.chmod(0o600)
        except OSError:
            pass
        audit(con, "system", "emergency_recovery_created", "users", username,
              "Einmaliger Notfallcode erzeugt (0600)", row["id"], severity="warning")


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
        "INSERT OR IGNORE INTO data_sources(id,name,type,status,config,last_success,event_count,enabled,description,"
        "vendor,product,connection_type,config_status,created_at) "
        "VALUES('soc-internal','SOC Internal','self','connected',?,?,0,1,?,'SecurityOps SOC','SOC','internal',"
        "'complete',?)",
        (json.dumps({"heartbeat_seconds": 60}), now(),
         "Eigene Heartbeat- und Systemereignisse der SOC-Plattform", now()))
    con.execute(
        "INSERT OR IGNORE INTO data_sources(id,name,type,status,config,enabled,description,vendor,product,"
        "connection_type,config_status,created_at) "
        "VALUES('ingest-api','HTTP Ingest API','api','not_configured','{}',1,?,'SecurityOps SOC','REST API',"
        "'https-rest','incomplete',?)",
        ("REST-Endpunkt; Status wird nach erfolgreich verarbeitetem Event auf verbunden gesetzt", now()))
    con.execute(
        "INSERT OR IGNORE INTO data_sources(id,name,type,status,config,enabled,description,vendor,product,"
        "connection_type,config_status,created_at) "
        "VALUES('syslog','Syslog Listener','syslog','not_configured','{}',0,?,'Generic','Syslog',"
        "'syslog-udp','incomplete',?)",
        ("RFC3164/RFC5424 Syslog; aktivierbar über SOC_SYSLOG_ENABLED", now()))
    con.execute(
        "INSERT OR IGNORE INTO data_sources(id,name,type,status,config,enabled,description,vendor,product,"
        "connection_type,config_status,created_at,expected_interval_seconds) "
        "VALUES('wazuh','Wazuh Manager','wazuh','not_configured','{}',1,?,'Wazuh','Wazuh Manager',"
        "'wazuh-api','incomplete',?,900)",
        ("Wazuh Manager API; Verbindung erst nach erfolgreichem Authentifizierungstest als verbunden markieren",
         now()))
    endpoints = [
        ("rest-api", "HTTPS REST Ingest", "rest", "api", "json"),
        ("syslog-udp", "Syslog UDP", "syslog-udp", "syslog", "syslog"),
        ("syslog-tcp", "Syslog TCP", "syslog-tcp", "syslog", "syslog"),
        ("syslog-tls", "Syslog TLS", "syslog-tls", "syslog", "syslog"),
        ("wazuh-manager", "Wazuh Manager API", "wazuh", "wazuh", "json"),
    ]
    for eid, name, etype, source_id, fmt in endpoints:
        con.execute(
            "INSERT OR IGNORE INTO ingest_endpoints(id,name,type,bind_host,bind_port,source_id,format,enabled,"
            "auth_mode,max_payload_bytes,rate_limit_per_minute,config,status,created_at,created_by) "
            "VALUES(?,?,?,'127.0.0.1',0,?,?,1,'token',?,?,?,?,?, 'system')",
            (eid, name, etype, source_id, fmt, 65536, 600, '{}',
             'not_configured' if etype != 'rest' else 'connected', now()))
    for iid, name, typ, desc in INTEGRATION_DEFS:
        con.execute(
            "INSERT OR IGNORE INTO integrations(id,name,type,status,config,description) VALUES(?,?,?,?,?,?)",
            (iid, name, typ, "not_configured", "{}", desc))


def _seed_secmetrics(con):
    """P30-Defaults: nur Definitionen und Quellstatus, keine erfundenen Messwerte."""
    ts = now()
    settings = (
        ("secmetrics.spec.max_bytes", "524288"),
        ("secmetrics.max_items", "500"),
        ("secmetrics.report.max_rows", "5000"),
        ("secmetrics.inline.max_chars", "2000"),
        ("secmetrics.trend.window_days", "30"),
        ("secmetrics.forecast.days", "30"),
        ("secmetrics.approval.required", "2"),
    )
    for key, value in settings:
        con.execute(
            "INSERT OR IGNORE INTO p30_settings(setting_uid,key,value_text,created_by,created_at,updated_at) "
            "VALUES(?,?,?,'system',?,?)",
            ("SECMETRICS-SET-" + key.upper().replace(".", "-"), key, value, ts, ts))

    sources = (
        ("p4-events", "P4", "events", "events,raw_events,rule_executions", "available"),
        ("p6-incidents", "P6", "incidents", "incidents,sla_tracking", "available"),
        ("p7-threat-intel", "P7", "iocs", "iocs,threat_feeds,threat_actors", "available"),
        ("p8-vulnerabilities", "P8", "vulnerabilities", "vulnerabilities", "available"),
        ("p10-soar", "P10", "soar_executions", "soar_rules,soar_executions", "available"),
        ("p11-risk", "P11", "risk_assessments", "risk_assessments,security_score_snapshots", "available"),
        ("p12-compliance", "P12", "control_assessments", "control_assessments,audit_findings", "available"),
        ("p15-quality", "P15", "quality_snapshots", "quality_snapshots,quality_test_runs", "available"),
        ("p18-assets", "P18", "p18_ci", "p18_ci,p18_exposures", "available"),
        ("p19-identity", "P19", "p19_identities", "p19_identities,p19_reviews", "available"),
        ("p27-remediation", "P27", "p27_findings", "p27_findings,p27_tasks", "available"),
        ("p23-network", "P23", "p23_detections", "p23_detections,p23_assets,p23_cases", "available"),
        ("p28-architecture", "P28", "p28_posture_scores", "p28_posture_scores,p28_components,p28_risks", "available"),
        ("p29-supply-chain", "P29", "p29_posture_scores", "p29_posture_scores,p29_suppliers,p29_risks", "available"),
        ("external-cost-feed", "external", "unavailable", "kein Kosten-Feed konfiguriert", "unavailable"),
        ("hr-feed", "external", "unavailable", "kein HR-Feed; personenbezogene Bewertung ausgeschlossen", "unavailable"),
    )
    for source_uid, module, table, fields, status in sources:
        con.execute(
            "INSERT OR IGNORE INTO p30_sources(source_uid,title,status,source_module,source_ref,details,"
            "data_available,data_quality,limitations,created_by,created_at,updated_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,'system',?,?)",
            (source_uid, f"{module} – {table}", status, module, table,
             json.dumps({"fields": fields}, ensure_ascii=False),
             1 if status == "available" else 0,
             "unknown" if status == "unavailable" else "medium",
             json.dumps(["Quelle nicht verfügbar"] if status == "unavailable" else [], ensure_ascii=False),
             ts, ts))

    catalog = (
        ("mtdd", "MTTD", "Incident Response", "min",
         "AVG(first_response_at - detected_at) über Incidents mit beiden Zeitstempeln",
         "P6: incidents.detected_at, incidents.first_response_at", "1h"),
        ("mtta", "MTTA", "Incident Response", "min",
         "AVG(acknowledged_at - ts) über quittierte Alerts",
         "P4: alerts.ts, alerts.acknowledged_at", "1h"),
        ("mttr", "MTTR", "Incident Response", "min",
         "AVG(resolved_at - detected_at) über abgeschlossene Incidents",
         "P6: incidents.detected_at, incidents.resolved_at", "1d"),
        ("mtr", "MTR", "Incident Response", "min",
         "AVG(restored_at - detected_at) über wiederhergestellte Incidents",
         "P6: incidents.restored_at", "1d"),
        ("events_per_hour", "Events pro Stunde", "Operational", "count/h",
         "COUNT(events)/Stunden im Fenster", "P4: events.ts", "1h"),
        ("latency_p95", "Ingestionslatenz p95", "Operational", "ms",
         "PERCENTILE(events.latency_ms, 0.95)", "P4: events.latency_ms", "1h"),
        ("queue_depth", "Queue-Tiefe", "Operational", "count",
         "COUNT(raw_events WHERE processed_at IS NULL)", "P4: raw_events.processed_at", "15m"),
        ("false_positive_rate", "False-Positive-Rate", "Alert Quality", "ratio",
         "COUNT(false_positive=1)/COUNT(alerts mit Bewertung)", "P4: alerts.false_positive", "1d"),
        ("detection_coverage", "Detection Coverage", "Detection", "ratio",
         "COUNT(aktive detection_coverage)/COUNT(mitre_techniques)",
         "P7/P4: mitre_techniques, detection_coverage", "7d"),
        ("sla_compliance", "SLA-Erfüllung", "SLA", "ratio",
         "COUNT(fristgerecht)/COUNT(SLA mit Both-Timestamps)", "P6: sla_tracking", "1d"),
        ("automation_rate", "Automatisierungsrate", "SOAR", "ratio",
         "COUNT(executed)/COUNT(soar_executions)", "P10: soar_executions", "1d"),
        ("open_vulns", "Offene Schwachstellen", "Vulnerability", "count",
         "COUNT(vulnerabilities WHERE closed_at IS NULL)", "P8: vulnerabilities", "1d"),
        ("patch_compliance", "Patch-Compliance", "Vulnerability", "ratio",
         "aus P27-Compliance-Status, keine Neudefinition", "P27: p27_patch_compliance", "1d"),
        ("security_score", "Security Score", "Risk", "score",
         "AVG(security_score_snapshots.score) im Zeitraum", "P11: security_score_snapshots", "1d"),
        ("control_assessment_rate", "Kontrollbewertungsrate", "Compliance", "ratio",
         "COUNT(control_assessments)/COUNT(aktive compliance_controls)",
         "P12: control_assessments", "30d"),
        ("quality_score", "Qualitätsscore", "Quality", "score",
         "AVG(quality_snapshots.score) im Zeitraum", "P15: quality_snapshots", "7d"),
        ("cost_per_alert", "Kosten pro Alert", "Cost", "EUR",
         "SUM(p30_cost_entries.amount)/COUNT(alerts); ohne Buchungen missing",
         "P30: p30_cost_entries + P4: alerts", "30d"),
        ("workload_index", "Workload-Index (aggregiert)", "Capacity", "ratio",
         "Tasks+Alerts pro verfügbarer Schichtstunde; kein Personen-Score",
         "P14: teams, shift_assignments, analyst_availability", "7d"),
        ("executive_risk_index", "Executive Risk Index", "Executive", "score",
         "gewichtete Aggregation aus Risk/Compliance/Vulnerability; Gewichte versioniert",
         "P11/P12/P8 (lesend)", "30d"),
        ("external_threat_context", "Externer Bedrohungskontext", "Executive", "status",
         "P31-Referenz oder missing; keine eigene Bedrohungserfindung",
         "P31 (falls implementiert)", "1d"),
    )
    for uid, name, category, unit, formula, source, period in catalog:
        con.execute(
            "INSERT OR IGNORE INTO p30_metric_catalog(metric_uid,title,status,category,definition,unit,"
            "created_by,created_at,updated_at) VALUES(?,?,'active',?,?,?, 'system',?,?)",
            (uid, name, category, formula, unit, ts, ts))
        con.execute(
            "INSERT OR IGNORE INTO p30_metric_definitions(definition_uid,title,status,category,metric_uid,"
            "formula,measurement_period,source_module,source_ref,model_version,owner,created_by,created_at,updated_at) "
            "VALUES(?,?,'active',?,?,?,?,?,?,'1.0','soc_admin','system',?,?)",
            ("SECMETRICS-DEF-" + uid.upper(), name, category, uid, formula, period, source.split(":")[0], source, ts, ts))

    for uid, name, *_ in catalog:
        con.execute(
            "INSERT OR IGNORE INTO p30_definition_versions(version_uid,title,definition_uid,metric_uid,"
            "version,details,created_by,created_at,updated_at) VALUES(?,?,?,?,'1.0','{}','system',?,?)",
            ("SECMETRICS-VER-" + uid.upper(), name, "SECMETRICS-DEF-" + uid.upper(), uid, ts, ts))


def _seed_gtintel(con):
    """P31-Defaults: Settings, Quellstatus und Katalog – keine erfundenen Threat-Daten."""
    ts = now()
    settings = (
        ("gtintel.spec.max_bytes", str(config.GTINTEL_MAX_DOC_BYTES)),
        ("gtintel.max_items", str(config.GTINTEL_MAX_ITEMS)),
        ("gtintel.report.max_rows", str(config.GTINTEL_MAX_REPORT_ROWS)),
        ("gtintel.inline.max_chars", str(config.GTINTEL_MAX_INLINE_CHARS)),
        ("gtintel.trend.window_days", str(config.GTINTEL_TREND_WINDOW_DAYS)),
        ("gtintel.approval.required", str(config.GTINTEL_REQUIRED_APPROVALS)),
    )
    for key, value in settings:
        con.execute(
            "INSERT OR IGNORE INTO p31_settings(setting_uid,key,value_text,created_by,created_at,updated_at) "
            "VALUES(?,?,?,'system',?,?)",
            ("GTINTEL-SET-" + key.upper().replace(".", "-"), key, value, ts, ts))

    # Nur Dokumentation vorhandener Owner. Externe Quellen bleiben unavailable.
    sources = (
        ("p7-iocs", "P7", "iocs", "iocs,threat_feeds,threat_actors", "available"),
        ("p7-actors", "P7", "threat_actors", "threat_actors", "available"),
        ("p7-campaigns", "P7", "campaigns", "campaigns", "available"),
        ("p7-mitre", "P7", "mitre_techniques", "mitre_techniques", "available"),
        ("p8-vulnerabilities", "P8", "vulnerabilities", "vulnerabilities", "available"),
        ("p8-assets", "P8", "assets", "assets", "available"),
        ("p30-metrics", "P30", "p30_data_points", "p30_data_points,p30_snapshots", "available"),
        ("external-feeds", "external", "unavailable", "kein externer Feed; hart deaktiviert", "unavailable"),
        ("external-ai", "external", "unavailable", "kein externer KI-Provider; hart deaktiviert", "unavailable"),
        ("live-collection", "external", "unavailable", "keine Live-Collection; hart deaktiviert", "unavailable"),
        ("geo-feed", "external", "unavailable", "kein externer Geopolitik-Feed", "unavailable"),
        ("hr-cost-feed", "external", "unavailable", "keine HR-/Kosten-Feeds", "unavailable"),
    )
    for source_uid, module, table, fields, status in sources:
        con.execute(
            "INSERT OR IGNORE INTO p31_sources(source_uid,title,status,source_type,source_module,"
            "source_ref,details,value,value_kind,data_available,data_quality,sources,limitations,"
            "created_by,created_at,updated_at) "
            "VALUES(?,?,?,?,?,?,?,NULL,'missing',0,'missing',?,?,'system',?,?)",
            (source_uid, module + " – " + table, status,
             "local_reference" if status == "available" else "unavailable",
             module, table,
             json.dumps({"fields": fields}, ensure_ascii=False, sort_keys=True),
             json.dumps([{"module": module, "table": table}], ensure_ascii=False),
             json.dumps(["Kein externer Abruf", "Nur lokale Referenz"], ensure_ascii=False),
             ts, ts))

    # Katalog ohne Messwerte: value_kind=missing, data_available=0.
    catalog = (
        ("active_indicators", "Aktive IOC-Referenzen", "Indicators", "count"),
        ("indicator_sightings", "Lokale Sichtungen", "Indicators", "count"),
        ("feed_freshness_hours", "Feed-Aktualität (P7-Referenz)", "Feeds", "h"),
        ("actor_count", "Dokumentierte Actor-Referenzen", "Actors", "count"),
        ("campaign_count", "Dokumentierte Campaign-Referenzen", "Campaigns", "count"),
        ("signal_strength", "Lokale Signalstärke", "Signals", "score"),
        ("correlation_count", "Lokale Korrelationen", "Correlations", "count"),
        ("exposure_score", "Expositionsscore (P8-Referenz)", "Exposure", "score"),
        ("mitre_coverage", "MITRE-Abdeckung (P7-Referenz)", "MITRE", "ratio"),
        ("risk_score", "Risikoscore", "Risk", "score"),
        ("geopolitical_risk_index", "Geopolitischer Risikoindex", "Geopolitics", "score"),
        ("remediation_priorities", "Remediation-Priorisierungen", "Remediation", "count"),
        ("external_threat_context", "Externer Bedrohungskontext", "External", "status"),
    )
    for metric_uid, title, category, unit in catalog:
        con.execute(
            "INSERT OR IGNORE INTO p31_metrics(metric_uid,title,status,category,unit,value,"
            "value_kind,data_available,data_quality,sources,limitations,details,source_module,"
            "source_ref,created_by,created_at,updated_at) "
            "VALUES(?,?,'active',?,?,NULL,'missing',0,'missing',?,?,?,'P31',?,'system',?,?)",
            (metric_uid, title, category, unit,
             json.dumps([{"module": "P31", "table": "p31_metrics", "fields": "definition"}],
                        ensure_ascii=False),
             json.dumps(["Keine lokalen Messwerte; keine externen Feeds"], ensure_ascii=False),
             json.dumps({"definition": title, "unit": unit}, ensure_ascii=False),
             metric_uid, ts, ts))


def _seed_archsec(con):
    """P28-Defaults: nur Settings, Quellstatus, Flags und missing-Metriken.

    Es werden keine Architekturen, Reviews, Evidenzen oder Bewertungen erfunden.
    Alle Einträge sind idempotent und verändern keine fremden Tabellen.
    """
    from . import config
    ts = now()
    settings = (
        ("archsec.spec.max_bytes", str(config.ARCHSEC_MAX_DOC_BYTES)),
        ("archsec.max_items", str(config.ARCHSEC_MAX_ITEMS)),
        ("archsec.report.max_rows", str(config.ARCHSEC_MAX_REPORT_ROWS)),
        ("archsec.inline.max_chars", str(config.ARCHSEC_MAX_INLINE_CHARS)),
        ("archsec.trend.window_days", str(config.ARCHSEC_TREND_WINDOW_DAYS)),
        ("archsec.posture.threshold", "80"),
    )
    for key, value in settings:
        con.execute(
            "INSERT OR IGNORE INTO p28_settings(setting_uid,key,value_text,title,status,"
            "category,created_by,created_at,updated_at) VALUES(?,?,?,?,'active','settings',"
            "'system',?,?)",
            ("ARCHSEC-SET-" + key.upper().replace(".", "-"), key, value, key, ts, ts))

    flags = (
        ("ARCHSEC_EXTERNAL_FEED_ENABLED", "Externe Architektur-Feeds"),
        ("ARCHSEC_CONNECTOR_VERIFICATION_ENABLED", "Connectoren-Verifikation"),
        ("ARCHSEC_EXTERNAL_AI_ENABLED", "Externe KI-Analyse"),
        ("ARCHSEC_LIVE_DISCOVERY_ENABLED", "Live-Discovery/Scanning"),
        ("ARCHSEC_AUTO_CHANGE_ENABLED", "Automatische Architekturänderung"),
        ("ARCHSEC_AUTO_SANCTION_ENABLED", "Automatische Sanktionen"),
    )
    for name, title in flags:
        con.execute(
            "INSERT OR IGNORE INTO p28_flag_state(flag_uid,title,status,flag_name,key,"
            "value_text,value_kind,data_available,locked,details,source_module,created_by,"
            "created_at,updated_at) VALUES(?,?,'enforced',?,?,'False','missing',0,1,?,"
            "'P28','system',?,?)",
            ("ARCHSEC-FLAG-" + name, title, name, name.lower(),
             json.dumps({"hard_disabled": True, "runtime_switch": False}, ensure_ascii=False),
             ts, ts))

    sources = (
        ("p18-assets", "P18", "p18_ci", "available"),
        ("p19-identities", "P19", "p19_identities", "available"),
        ("p22-cloud", "P22", "cloud_assets", "available"),
        ("p24-classification", "P24", "data_classifications", "available"),
        ("p11-risks", "P11", "risk_assessments", "available"),
        ("p12-controls", "P12", "control_assessments", "available"),
        ("p8-vulnerabilities", "P8", "vulnerabilities", "available"),
        ("p28-architecture", "P28", "p28_posture_scores", "available"),
        ("external-feeds", "external", "unavailable", "unavailable"),
        ("external-ai", "external", "unavailable", "unavailable"),
        ("live-discovery", "external", "unavailable", "unavailable"),
        ("auto-change", "external", "unavailable", "unavailable"),
    )
    for source_uid, module, table, status in sources:
        con.execute(
            "INSERT OR IGNORE INTO p28_sources(source_uid,title,status,source_type,"
            "source_module,source_ref,details,value,value_kind,data_available,data_quality,"
            "sources,limitations,created_by,created_at,updated_at) "
            "VALUES(?,?,?,?,?,?,?,NULL,'missing',0,'missing',?,?,'system',?,?)",
            (source_uid, module + " – " + table, status,
             "local_reference" if status == "available" else "unavailable",
             module, table,
             json.dumps({"fields": table}, ensure_ascii=False, sort_keys=True),
             json.dumps([{"module": module, "table": table}], ensure_ascii=False),
             json.dumps(["Keine externen Daten", "Nur lokale UID-Referenz"]
                        if status == "available" else ["Quelle hart deaktiviert"],
                        ensure_ascii=False),
             ts, ts))

    metrics = (
        ("components_documented", "Dokumentierte Komponenten", "Inventory"),
        ("zones_documented", "Dokumentierte Trust-Zonen", "Zones"),
        ("boundaries_documented", "Dokumentierte Trust-Grenzen", "Boundaries"),
        ("flows_documented", "Dokumentierte Datenflüsse", "DataFlows"),
        ("controls_mapped", "Zugeordnete Controls", "Controls"),
        ("decisions_recorded", "Dokumentierte Entscheidungen", "ADR"),
        ("reviews_completed", "Abgeschlossene Reviews", "Reviews"),
        ("exceptions_open", "Offene Ausnahmen", "Exceptions"),
        ("architecture_risks_open", "Offene Architekturrisiken", "Risks"),
        ("evidence_links", "Evidenzverknüpfungen", "Evidence"),
        ("posture_score", "Lokaler Posture-Score", "Posture"),
        ("architecture_context", "Architekturkontext", "Context"),
        ("external_architecture_context", "Externer Architekturkontext", "External"),
    )
    for metric_uid, title, category in metrics:
        con.execute(
            "INSERT OR IGNORE INTO p28_metrics(metric_uid,title,status,category,unit,value,"
            "value_kind,data_available,data_quality,sources,limitations,details,source_module,"
            "source_ref,created_by,created_at,updated_at) "
            "VALUES(?,?,'active',?,'score',NULL,'missing',0,'missing',?,?,?,'P28',?,'system',?,?)",
            (metric_uid, title, category,
             json.dumps([{"module": "P28", "table": "p28_metrics", "fields": "definition"}],
                        ensure_ascii=False),
             json.dumps(["Keine lokalen Messwerte; keine externen Quellen"], ensure_ascii=False),
             json.dumps({"definition": title, "unit": "score"}, ensure_ascii=False),
             metric_uid, ts, ts))
def _seed_netintel(con):
    """P23-Defaults: lokale Settings, Quellstatus, keine externen Feeds/Scans."""
    ts = now()
    settings = (
        ("netintel.spec.max_bytes", str(config.NETINTEL_MAX_DOC_BYTES)),
        ("netintel.max_items", str(config.NETINTEL_MAX_ITEMS)),
        ("netintel.report.max_rows", str(config.NETINTEL_MAX_REPORT_ROWS)),
        ("netintel.inline.max_chars", str(config.NETINTEL_MAX_INLINE_CHARS)),
        ("netintel.scan.window_minutes", str(config.NETINTEL_SCAN_WINDOW_MINUTES)),
        ("netintel.bruteforce.threshold", str(config.NETINTEL_BRUTEFORCE_THRESHOLD)),
        ("netintel.dns.tunnel.entropy", str(config.NETINTEL_DNS_TUNNEL_ENTROPY)),
        ("netintel.dataflow.bytes_threshold", str(config.NETINTEL_DATAFLOW_BYTES_THRESHOLD)),
        ("netintel.lateral.threshold", str(config.NETINTEL_LATERAL_THRESHOLD)),
        ("netintel.approval.required", str(config.NETINTEL_REQUIRED_APPROVALS)),
    )
    for key, value in settings:
        con.execute(
            "INSERT OR IGNORE INTO p23_settings(setting_uid,key,value_text,created_by,created_at,updated_at) "
            "VALUES(?,?,?,'system',?,?)",
            ("NETINTEL-SET-" + key.upper().replace('.', '-'), key, str(value), ts, ts)
        )
