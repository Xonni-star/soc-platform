"""P30 – SOC Metrics, Performance & Executive Intelligence.

P30 aggregiert ausschließlich lokal vorhandene SOC-Daten. Es ist kein zweites
SIEM, kein zweites Incident-, Threat-Intel-, Vulnerability- oder Risk-System.
Alle Fachdaten werden lesend referenziert; P30 besitzt nur ``p30_*``-Tabellen.

Kennzahlen werden mit Herkunft, Zeitraum, Datenqualität, Wertart und Version
gespeichert. Fehlende Quellen oder Zeitstempel erzeugen ``value_kind='missing'``
und ``value=None`` – niemals eine Nullmessung oder einen positiven Wert.
Schätzwerte und Prognosen sind explizit gekennzeichnet und nie als Messwert
ausgegeben. Externe Feeds,KI-Provider, Kosten-Feeds, HR-Feeds, automatische
Veröffentlichung und externer Versand sind hart deaktiviert.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import textwrap
import zipfile
from datetime import datetime, timedelta, timezone
from io import BytesIO, StringIO

from . import ai, config, db

CONTROL_PATTERN = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
SECRET_VALUE_PATTERN = re.compile(
    r"(?i)(?:bearer\s+[a-z0-9._~-]{8,}|sk-[a-z0-9]{8,}|akia[a-z0-9]{10,}|"
    r"eyj[a-z0-9._-]{12,}|gh[pousr]_[a-z0-9]{10,}|xox[baprs]-[a-z0-9-]{8,})")
SECRET_ASSIGN_PATTERN = re.compile(
    r"(?i)\b(password|passwd|secret|token|api[_-]?(?:key|token)|authorization|cookie|session|"
    r"credential|access[_-]?key|private[_-]?key|bearer|client[_-]?secret)\b\s*[:=]\s*[^\s,;}\]]+")
EMAIL_PATTERN = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PHONE_PATTERN = re.compile(
    r"(?:\+\d[\d ()./-]{7,}\d|\b\d{2,4}\s\d{3,4}[\s-]\d{4,6}\b|\b\d{1,3}(?:\.\d{1,3}){3}\b)")

ALLOWED_SETTINGS = {
    "secmetrics.spec.max_bytes", "secmetrics.max_items", "secmetrics.report.max_rows",
    "secmetrics.inline.max_chars", "secmetrics.trend.window_days",
    "secmetrics.forecast.days", "secmetrics.approval.required",
}
LOCKED_SETTINGS = {
    "secmetrics.external_feed_enabled", "secmetrics.external_ai_enabled",
    "secmetrics.external_cost_feed_enabled", "secmetrics.hr_feed_enabled",
    "secmetrics.auto_publish_enabled", "secmetrics.external_notifications_enabled",
}

REPORT_TYPES = {
    "daily_soc": "Tagesbericht aus lokalen SOC-Kennzahlen.",
    "weekly_soc": "Wochenbericht aus lokalen SOC-Kennzahlen.",
    "monthly_soc": "Monatsbericht aus lokalen SOC-Kennzahlen.",
    "quarterly_soc": "Quartalsbericht aus lokalen SOC-Kennzahlen.",
    "annual_soc": "Jahresbericht aus lokalen SOC-Kennzahlen.",
    "executive_security": "Executive Security Briefing mit Limitierungen.",
    "incident_performance": "MTTD/MTTA/MTTR und Fallzahlen aus P6/P4.",
    "sla_performance": "SLA-Erfüllung aus P6 und P27-Referenzen.",
    "detection_coverage": "MITRE-Abdeckung und Alertqualität aus P4/P7.",
    "analyst_workload": "AggregierteWorkload-Indikatoren ohne Personenbewertung.",
    "team_performance": "Team- und Schichtkennzahlen ohne Sanktionierung.",
    "vulnerability_remediation": "P8/P27-Referenzkennzahlen ohne Stammdatenkopie.",
    "compliance_performance": "Kontroll- und Finding-Kennzahlen aus P12.",
    "security_cost": "Nur manuell dokumentierte Kosten; ohne Buchungen missing.",
    "capacity_planning": "Kapazitätsindikatoren und documentierte Prognosen.",
    "strategic_security": "Zielerreichung und Strategiekennzahlen aus P30.",
}
REPORT_DESCRIPTIONS = REPORT_TYPES

VIEW_IDS = (
    "secmetrics-command-center", "secmetrics-kpi-management",
    "secmetrics-incident-performance", "secmetrics-alert-quality",
    "secmetrics-detection-coverage", "secmetrics-analyst-workload",
    "secmetrics-team-capacity", "secmetrics-sla-analytics",
    "secmetrics-operational-efficiency", "secmetrics-soar-performance",
    "secmetrics-threat-intel", "secmetrics-vulnerability-performance",
    "secmetrics-risk-trends", "secmetrics-compliance-performance",
    "secmetrics-quality-analytics", "secmetrics-cost-management",
    "secmetrics-capacity-planning", "secmetrics-executive-intelligence",
    "secmetrics-strategic-planning", "secmetrics-ai-analyst",
    "secmetrics-reporting", "secmetrics-kpi-alerts",
    "secmetrics-data-sources", "secmetrics-settings",
)

P30_TABLES = (
    "p30_sources", "p30_settings", "p30_audit_events", "p30_approvals",
    "p30_connectors", "p30_connector_tests", "p30_metric_catalog",
    "p30_metric_definitions", "p30_definition_versions", "p30_dimensions",
    "p30_data_points", "p30_aggregates", "p30_snapshots", "p30_snapshot_series",
    "p30_targets", "p30_slo_evaluations", "p30_metric_alerts", "p30_alert_history",
    "p30_alert_routes", "p30_event_links", "p30_incident_links",
    "p30_operational_metrics", "p30_incident_metrics", "p30_detection_metrics",
    "p30_analyst_metrics", "p30_team_metrics", "p30_sla_metrics",
    "p30_efficiency_metrics", "p30_soar_metrics", "p30_threat_intel_metrics",
    "p30_vulnerability_metrics", "p30_risk_metrics", "p30_compliance_metrics",
    "p30_quality_metrics", "p30_cost_entries", "p30_capacity_entries",
    "p30_strategy_objectives", "p30_strategy_initiatives",
    "p30_executive_briefings", "p30_reports", "p30_export_audit",
    "p30_notifications", "p30_ai_analyses",
)

CORE_TABLES = {
    "p30_sources", "p30_settings", "p30_audit_events", "p30_approvals",
    "p30_connectors", "p30_connector_tests", "p30_data_points", "p30_aggregates",
    "p30_snapshots", "p30_snapshot_series", "p30_reports", "p30_export_audit",
    "p30_notifications", "p30_ai_analyses",
}

CONNECTOR_KINDS = ("source", "cost", "hr", "ai", "notification", "executive")

ENTITY_SPECS = {
    "p30_metric_catalog": ("metric_uid", "SECMETRICS-MET-"),
    "p30_metric_definitions": ("definition_uid", "SECMETRICS-DEF-"),
    "p30_definition_versions": ("version_uid", "SECMETRICS-VER-"),
    "p30_dimensions": ("dimension_uid", "SECMETRICS-DIM-"),
    "p30_targets": ("target_uid", "SECMETRICS-TGT-"),
    "p30_slo_evaluations": ("evaluation_uid", "SECMETRICS-SLO-"),
    "p30_metric_alerts": ("alert_uid", "SECMETRICS-ALT-"),
    "p30_alert_routes": ("route_uid", "SECMETRICS-ART-"),
    "p30_cost_entries": ("cost_uid", "SECMETRICS-COST-"),
    "p30_capacity_entries": ("capacity_uid", "SECMETRICS-CAP-"),
    "p30_strategy_objectives": ("objective_uid", "SECMETRICS-OBJ-"),
    "p30_strategy_initiatives": ("initiative_uid", "SECMETRICS-INI-"),
    "p30_executive_briefings": ("briefing_uid", "SECMETRICS-BRF-"),
    "p30_approvals": ("approval_uid", "SECMETRICS-APR-"),
    "p30_notifications": ("notification_uid", "SECMETRICS-NOT-"),
    "p30_connectors": ("connector_uid", "SECMETRICS-CON-"),
    "p30_sources": ("source_uid", "SECMETRICS-SRC-"),
}

LISTABLE_TABLES = set(P30_TABLES)
JSON_TEXT_KEYS = ("sources", "limitations", "details", "dimensions", "citations",
                  "uncertainties", "flags", "old_values", "new_values", "snapshot",
                  "allowed_values")


def redact(value, limit: int = 500) -> str:
    text = CONTROL_PATTERN.sub(" ", str(value if value is not None else ""))[:limit]
    text = SECRET_VALUE_PATTERN.sub("[REDACTED]", text)
    text = SECRET_ASSIGN_PATTERN.sub(lambda m: m.group(1) + "=[REDACTED]", text)
    text = EMAIL_PATTERN.sub("[EMAIL_REDACTED]", text)
    text = PHONE_PATTERN.sub("[PHONE_REDACTED]", text)
    return text


def _clean(value, limit: int = 200) -> str:
    return redact(value, limit).strip()


def _identifier(value, limit: int = 300) -> str:
    return re.sub(r"[^A-Za-z0-9_.:/-]", "_", _clean(value, limit))


def _json(value, default):
    try:
        return json.loads(value) if isinstance(value, str) else value
    except (TypeError, ValueError):
        return default


def _fingerprint(*parts) -> str:
    return hashlib.sha256("|".join(str(p) for p in parts).encode("utf-8")).hexdigest()[:16]


def _columns(con, table: str) -> set[str]:
    if table not in P30_TABLES:
        return set()
    return {r["name"] for r in db.rows(con, f"PRAGMA table_info({table})")}


def _table_exists(con, table: str) -> bool:
    row = db.one(con, "SELECT name FROM sqlite_master WHERE type='table' AND name=?", (table,))
    return row is not None


def _settings(con) -> dict:
    values = {}
    for row in db.rows(con, "SELECT key,value_text FROM p30_settings"):
        try:
            values[row["key"]] = float(row["value_text"])
        except (TypeError, ValueError):
            values[row["key"]] = row["value_text"]
    return values


def _int_setting(con, key: str, fallback: int) -> int:
    try:
        return max(1, int(float(_settings(con).get(key, fallback))))
    except (TypeError, ValueError):
        return fallback


def _config_flag(name: str) -> bool:
    return bool(getattr(config, name, False))


def _insert_core(con, table: str, values: dict) -> str:
    columns = _columns(con, table)
    payload = {k: v for k, v in values.items() if k in columns}
    if not payload:
        raise ValueError("Ungültige Systementität")
    uid_field = ENTITY_SPECS.get(table, ("", ""))[0]
    uid = str(values.get(uid_field, ""))[:180]
    con.execute(f"INSERT INTO {table}({','.join(payload)}) VALUES({','.join('?' for _ in payload)})",
                tuple(payload[k] for k in payload))
    return uid


def _update_core(con, table: str, where_col: str, uid: str, values: dict) -> None:
    columns = _columns(con, table)
    payload = {k: v for k, v in values.items() if k in columns and k != where_col}
    if not payload or where_col not in columns:
        return
    con.execute(f"UPDATE {table} SET {','.join(n + '=?' for n in payload)} WHERE {where_col}=?",
                tuple(payload.values()) + (uid,))


def _limited(con, table: str, limit: int = 200) -> dict:
    if table not in LISTABLE_TABLES:
        raise ValueError("Ungültige Entität")
    lim = max(1, min(int(limit or 200), 500))
    rows = db.rows(con, f"SELECT * FROM {table} ORDER BY id DESC LIMIT ?", (lim,))
    items = []
    for row in rows:
        item = dict(row)
        for key in JSON_TEXT_KEYS:
            if key in item and isinstance(item[key], str):
                parsed = _json(item[key], None)
                if parsed is not None:
                    item[key] = parsed
        items.append(item)
    return {"items": items, "total": len(items)}


def audit_change(con, actor, client_ip, action: str, entity: str, entity_id, old: dict | None,
                 new: dict | None, reason: str, actor_id=None, object_uid: str = "") -> None:
    detail = json.dumps({"ts": db.now(), "old": old or {}, "new": new or {},
                         "reason": redact(reason, 500)}, ensure_ascii=False, sort_keys=True,
                        default=str)
    db.audit(con, actor, action, entity, entity_id, detail, actor_id=actor_id,
             ip=client_ip, severity="info")
    uid = "SECMETRICS-AUD-" + _fingerprint(action, entity_id, db.now(), secrets.token_hex(8)).upper()
    _insert_core(con, "p30_audit_events", {
        "audit_uid": uid, "title": str(action)[:80], "status": "recorded",
        "action": str(action)[:80], "entity": str(entity)[:120],
        "entity_id": str(entity_id)[:160], "actor": str(actor)[:120],
        "details": detail, "reason": redact(reason, 500),
        "source_ref": str(object_uid or entity_id)[:160], "created_at": db.now(),
        "updated_at": db.now(),
    })


def _require_reason(reason) -> str:
    text = str(reason or "").strip()
    if not text:
        raise ValueError("Begründung ist erforderlich")
    return text


def settings(con) -> dict:
    values = _settings(con)
    return {"items": [{"key": key, "value": value,
                       "locked": key.replace("secmetrics.", "secmetrics.") in LOCKED_SETTINGS or
                                 key in LOCKED_SETTINGS}
                      for key, value in sorted(values.items())],
            "hard_disabled_flags": {name: _config_flag(name) for name in sorted(
                name for name in dir(config) if name.startswith("SECMETRICS_") and
                name.endswith("_ENABLED"))}}


def update_settings(con, updates: dict, reason: str, actor, client_ip, actor_id=None) -> dict:
    _require_reason(reason)
    if not isinstance(updates, dict) or not updates:
        raise ValueError("Keine Einstellungen übermittelt")
    old = {}
    for key, value in updates.items():
        name = str(key)
        if name not in ALLOWED_SETTINGS or name in LOCKED_SETTINGS:
            raise ValueError("Einstellung nicht änderbar")
        row = db.one(con, "SELECT key,value_text FROM p30_settings WHERE key=?", (name,))
        old[name] = row["value_text"] if row else None
        con.execute("UPDATE p30_settings SET value_text=?,updated_at=? WHERE key=?",
                    (redact(value, 80), db.now(), name))
    audit_change(con, actor, client_ip, "secmetrics_settings_updated", "p30_settings", "settings",
                 old, updates, reason, actor_id=actor_id)
    return settings(con)


def audit_events(con, limit: int = 200) -> dict:
    return _limited(con, "p30_audit_events", limit)


def sources(con, limit: int = 200) -> dict:
    return _limited(con, "p30_sources", limit)


def connectors(con, limit: int = 200) -> dict:
    return _limited(con, "p30_connectors", limit)


def connector_tests(con, limit: int = 200) -> dict:
    return _limited(con, "p30_connector_tests", limit)


def prepare_connector(con, kind: str, provider: str, account_ref: str, auth_mode: str,
                      endpoint_hint: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    _require_reason(reason)
    if str(kind) not in CONNECTOR_KINDS:
        raise ValueError("Connector-Art nicht freigegeben")
    uid = "SECMETRICS-CON-" + _fingerprint(kind, provider, account_ref, db.now(),
                                           secrets.token_hex(4)).upper()
    payload = {
        "connector_uid": uid, "title": _clean(provider, 60), "status": "prepared_unverified",
        "category": str(kind)[:40], "kind": str(kind)[:40],
        "provider": _clean(provider, 60), "source_ref": _identifier(account_ref, 200),
        "details": json.dumps({"auth_mode": _clean(auth_mode, 80),
                               "endpoint_hint": _clean(endpoint_hint, 120)}, ensure_ascii=False),
        "endpoint": "[REDACTED]", "credential_ref": "[REDACTED]",
        "enabled": 0, "verified": 0, "health": "nicht abgefragt", "quota": "nicht abgefragt",
        "rate": "nicht abgefragt", "permission_status": "unbekannt",
        "reason": redact(reason, 500), "created_by": str(actor)[:120],
        "created_at": db.now(), "updated_at": db.now(),
    }
    _insert_core(con, "p30_connectors", payload)
    audit_change(con, actor, client_ip, "secmetrics_connector_prepared", "p30_connectors", uid,
                 {}, {"kind": kind, "status": "prepared_unverified"}, reason,
                 actor_id=actor_id, object_uid=uid)
    return {"connector_uid": uid, "status": "prepared_unverified", "enabled": 0,
            "verified": 0, "network_calls": 0}


def _connector_status(con, uid: str, action: str, reason: str, actor, client_ip,
                      actor_id=None) -> dict:
    _require_reason(reason)
    row = db.one(con, "SELECT connector_uid FROM p30_connectors WHERE connector_uid=?", (uid,))
    if not row:
        raise ValueError("Connector nicht gefunden")
    test_uid = "SECMETRICS-TEST-" + _fingerprint(uid, action, db.now(), secrets.token_hex(4)).upper()
    _insert_core(con, "p30_connector_tests", {
        "test_uid": test_uid, "title": "Statusdokumentation", "status": "prepared_unverified",
        "connector_uid": uid, "result": "prepared_unverified", "checked": 0,
        "reason": redact(reason, 500), "created_by": str(actor)[:120],
        "created_at": db.now(), "updated_at": db.now(),
    })
    _update_core(con, "p30_connectors", "connector_uid", uid, {
        "status": "prepared_unverified", "enabled": 0, "verified": 0,
        "health": "nicht abgefragt", "updated_at": db.now()})
    audit_change(con, actor, client_ip, action, "p30_connectors", uid, {},
                 {"result": "prepared_unverified", "checked": 0}, reason,
                 actor_id=actor_id, object_uid=uid)
    return {"connector_uid": uid, "test_uid": test_uid, "result": "prepared_unverified",
            "checked": False, "network_calls": 0}


def test_connector(con, connector_uid: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    return _connector_status(con, connector_uid, "secmetrics_connector_tested", reason,
                             actor, client_ip, actor_id)


def retry_connector(con, connector_uid: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    return _connector_status(con, connector_uid, "secmetrics_connector_retried", reason,
                             actor, client_ip, actor_id)


# ---------------------------------------------------------------------------
# Generische, sichere Entitäten
# ---------------------------------------------------------------------------
def _resolve(table: str, data: dict, allowed: set[str] | None = None) -> dict:
    if table not in ENTITY_SPECS:
        raise ValueError("Entität nicht beschreibbar")
    uid_field, prefix = ENTITY_SPECS[table]
    fields = allowed if allowed is not None else _columns_of_alias(table)
    values = {}
    for key, value in dict(data or {}).items():
        cleaned_key = _identifier(key, 120)
        if cleaned_key in fields and cleaned_key != uid_field:
            values[cleaned_key] = _clean(value, 2000) if isinstance(value, str) else value
    for key in ("details", "sources", "limitations", "dimensions", "citations",
                "uncertainties", "allowed_values"):
        if key in values and not isinstance(values[key], str):
            values[key] = json.dumps(values[key], ensure_ascii=False, sort_keys=True)
    values[uid_field] = prefix + _fingerprint(table, json.dumps(values, ensure_ascii=False,
                                                                 sort_keys=True, default=str),
                                              db.now(), secrets.token_hex(4)).upper()
    values.setdefault("title", _clean(str(values.get("title", table)), 200))
    values.setdefault("status", "active")
    values["created_at"] = db.now()
    values["updated_at"] = db.now()
    values["created_by"] = ""
    return values


def _columns_of_alias(table: str) -> set[str]:
    # Statischer Ersatz für PRAGMA außerhalb einer Session; die echte Spaltenprüfung
    # erfolgt in create_entity/update_entity mit der aktiven Verbindung.
    return set(ENTITY_SPECS.keys()) | {"title", "status", "category", "metric_uid",
        "period_from", "period_to", "value", "value_kind", "data_available", "data_quality",
        "sources", "limitations", "model_version", "source_module", "source_ref", "reason",
        "details", "created_by", "created_at", "updated_at", "formula", "measurement_period",
        "aggregation", "dimensions", "owner", "version", "definition_uid", "snapshot",
        "target_value", "threshold_warn", "threshold_critical", "slo_ref", "severity",
        "alert_uid", "event_uid", "incident_uid", "amount", "currency", "booked_at",
        "available_hours", "requested_hours", "queue_pressure", "objective_uid", "target",
        "report_type", "format", "data_stand", "rows", "bytes", "report_uid", "client_ip",
        "recipient", "delivery_status", "question", "answer", "injection_blocked",
        "approver", "action_uid", "action", "entity", "entity_id", "actor", "old_values",
        "new_values", "key", "value_text", "connector_uid", "result", "checked", "kind",
        "provider", "endpoint", "credential_ref", "enabled", "verified", "health", "quota",
        "rate", "permission_status", "source_type", "observed_at", "scope", "position",
        "events_ingested", "events_per_hour", "latency_p95", "queue_depth", "error_rate",
        "duplicate_ratio", "mttd_minutes", "mtta_minutes", "mttr_minutes", "mtr_minutes",
        "incidents_open", "incidents_critical", "alert_volume", "false_positive_rate",
        "ack_rate", "rule_hit_rate", "detection_coverage", "team", "shift", "workload_index",
        "tasks_completed", "capacity_hours", "backlog", "compliance_rate", "breaches",
        "pauses", "escalations", "automation_rate", "dedup_ratio", "queue_utilization",
        "rules_active", "executions", "pending_approvals", "active_iocs",
        "feed_freshness_hours", "correlation_hits", "open_vulns", "critical_vulns",
        "overdue_vulns", "mean_time_to_remediate", "security_score", "high_risks_open",
        "assessment_rate", "open_findings", "quality_score", "test_pass_rate", "open_issues"}


def create_entity(con, table: str, data: dict, reason: str, actor, client_ip,
                  actor_id=None) -> dict:
    _require_reason(reason)
    allowed = _columns(con, table)
    values = _resolve(table, data, allowed)
    values = {k: v for k, v in values.items() if k in allowed}
    uid_field = ENTITY_SPECS[table][0]
    if not values.get(uid_field):
        raise ValueError("Ungültige Entität")
    values["created_by"] = str(actor)[:120]
    _insert_core(con, table, values)
    audit_change(con, actor, client_ip, "secmetrics_entity_created", table, values[uid_field],
                 {}, {"uid": values[uid_field]}, reason, actor_id=actor_id,
                 object_uid=values[uid_field])
    return {"uid": values[uid_field], "table": table}


def update_entity(con, table: str, uid: str, updates: dict, reason: str, actor, client_ip,
                  actor_id=None) -> dict:
    _require_reason(reason)
    if table not in ENTITY_SPECS:
        raise ValueError("Entität nicht beschreibbar")
    uid_field = ENTITY_SPECS[table][0]
    row = db.one(con, f"SELECT * FROM {table} WHERE {uid_field}=?", (uid,))
    if not row:
        raise ValueError("Entität nicht gefunden")
    allowed = _columns(con, table)
    values = {}
    for key, value in dict(updates or {}).items():
        name = _identifier(key, 120)
        if name in allowed and name not in {uid_field, "created_at", "created_by"}:
            values[name] = _clean(value, 2000) if isinstance(value, str) else value
    for key in ("details", "sources", "limitations", "dimensions"):
        if key in values and not isinstance(values[key], str):
            values[key] = json.dumps(values[key], ensure_ascii=False, sort_keys=True)
    if not values:
        raise ValueError("Keine änderbaren Felder übermittelt")
    values["updated_at"] = db.now()
    old = {k: row[k] for k in values if k in row.keys()}
    _update_core(con, table, uid_field, uid, values)
    audit_change(con, actor, client_ip, "secmetrics_entity_updated", table, uid, old, values,
                 reason, actor_id=actor_id, object_uid=uid)
    return {"uid": uid, "updated": sorted(values)}


def entities(con, table: str, limit: int = 200) -> dict:
    return _limited(con, table, limit)


# ---------------------------------------------------------------------------
# Lokale, lesende Aggregation
# ---------------------------------------------------------------------------
def _safe_rows(con, sql: str, args=()) -> list[dict]:
    try:
        return [dict(r) for r in db.rows(con, sql, tuple(args))]
    except Exception:
        return []


def _scalar(con, sql: str, args=()):
    rows = _safe_rows(con, sql, args)
    if not rows:
        return None
    values = list(rows[0].values())
    return values[0] if values else None


def _exists_column(con, table: str, column: str) -> bool:
    return column in _table_columns(con, table)


def _table_columns(con, table: str) -> set[str]:
    if not _table_exists(con, table):
        return set()
    return {r["name"] for r in db.rows(con, f"PRAGMA table_info({table})")}


def _count(con, table: str, where: str = "", args=()):
    if not _table_exists(con, table):
        return None
    try:
        return int(_scalar(con, f"SELECT COUNT(*) AS n FROM {table}" +
                           (f" WHERE {where}" if where else ""), args) or 0)
    except Exception:
        return None


def _avg_minutes(con, table: str, end_col: str, start_col: str, where: str = "") -> float | None:
    if not all(_exists_column(con, table, col) for col in (end_col, start_col)):
        return None
    sql = (f"SELECT AVG((julianday({end_col}) - julianday({start_col})) * 1440.0) AS minutes "
           f"FROM {table} WHERE {end_col} IS NOT NULL AND {start_col} IS NOT NULL")
    if where:
        sql += " AND " + where
    value = _scalar(con, sql)
    return round(float(value), 2) if value is not None else None


def _ratio(numerator: float | None, denominator: float | None) -> float | None:
    if numerator is None or denominator is None or denominator <= 0:
        return None
    return round(float(numerator) / float(denominator), 4)


def _metric(uid: str, value, module: str, table: str, fields: str, period: str,
            kind: str = "measured", quality: str = "medium", limitations=None,
            extra: dict | None = None) -> dict:
    available = value is not None
    item = {
        "metric_uid": uid,
        "value": value,
        "value_kind": "measured" if available and kind == "measured" else (kind if available else "missing"),
        "data_available": 1 if available else 0,
        "data_quality": quality if available else "unknown",
        "sources": [{"module": module, "table": table, "fields": fields}],
        "limitations": list(limitations or ([] if available else ["Keine lokale Quelle oder fehlende Zeitstempel"])),
        "measurement_period": period,
        "model_version": "1.0",
        "generated_at": db.now(),
    }
    if extra:
        item.update(extra)
    return item


def _bundle(category: str, items: list[dict], note: str = "") -> dict:
    missing = [i["metric_uid"] for i in items if i.get("value_kind") == "missing"]
    return {"category": category, "generated_at": db.now(), "data_stand": db.now(),
            "items": items, "missing_metrics": missing,
            "note": note or "Nur lokale, lesende Aggregation; fehlende Daten sind missing."}


def overview(con) -> dict:
    tables = [r["name"] for r in db.rows(
        con, "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'p30_%'")]
    available = _count(con, "p30_sources", "status='available'") or 0
    unavailable = _count(con, "p30_sources", "status='unavailable'") or 0
    return {
        "generated_at": db.now(), "schema_version": db.SCHEMA_VERSION,
        "p30_tables": len(tables), "views": len(VIEW_IDS), "report_types": len(REPORT_TYPES),
        "sources_available": available, "sources_unavailable": unavailable,
        "events": _count(con, "events"), "alerts": _count(con, "alerts"),
        "incidents": _count(con, "incidents"), "open_incidents": _count(con, "incidents", "status NOT IN ('closed','resolved')"),
        "vulnerabilities_open": _count(con, "vulnerabilities", "closed_at IS NULL"),
        "iocs_active": _count(con, "iocs", "active=1 AND is_demo=0"),
        "soar_executions": _count(con, "soar_executions"),
        "data_points": _count(con, "p30_data_points"),
        "metric_alerts": _count(con, "p30_metric_alerts"),
        "cost_entries": _count(con, "p30_cost_entries"),
        "note": "P30 aggregiert nur lokal vorhandene Daten. P28/P29 sind nicht implementiert; P23 wird lesend referenziert, falls vorhanden.",
    }


def operational(con) -> dict:
    period = "1h"
    events = _count(con, "events", "ts >= datetime('now','-1 hour')")
    per_hour = round(float(events), 2) if events is not None else None
    latency = _scalar(con, "SELECT AVG(latency_ms) AS v FROM events WHERE ts >= datetime('now','-1 hour')")
    p95 = _scalar(con, "SELECT latency_ms AS v FROM events WHERE ts >= datetime('now','-1 hour') "
                       "AND latency_ms > 0 ORDER BY latency_ms DESC LIMIT 1 OFFSET "
                       "(SELECT MAX(0,COUNT(*)/20-1) FROM events WHERE ts >= datetime('now','-1 hour') AND latency_ms > 0)")
    queue = _count(con, "raw_events", "processed_at IS NULL")
    errors = _count(con, "raw_events", "error IS NOT NULL AND error != ''")
    total_raw = _count(con, "raw_events")
    duplicates = _scalar(con, "SELECT SUM(duplicate_count) AS v FROM raw_events")
    sources_ok = _count(con, "data_sources", "status IN ('connected','active')")
    sources_all = _count(con, "data_sources")
    collectors_ok = _count(con, "collectors", "last_contact >= datetime('now','-15 minutes')")
    collectors_all = _count(con, "collectors")
    pending = _count(con, "events", "enrichment_status='pending'")
    heartbeats = _scalar(con, "SELECT MAX(last_seen) AS v FROM worker_state")
    hb_seconds = None
    if heartbeats:
        try:
            then = datetime.fromisoformat(str(heartbeats).replace("Z", "+00:00"))
            if then.tzinfo is None:
                then = then.replace(tzinfo=timezone.utc)
            hb_seconds = round((datetime.now(timezone.utc) - then).total_seconds(), 1)
        except (ValueError, TypeError):
            hb_seconds = None
    items = [
        _metric("events_ingested", events, "P4", "events", "ts", period),
        _metric("events_per_hour", per_hour, "P4", "events", "ts", period),
        _metric("latency_p95", round(float(p95), 2) if p95 is not None else None, "P4",
                "events", "latency_ms", period),
        _metric("latency_avg_ms", round(float(latency), 2) if latency is not None else None,
                "P4", "events", "latency_ms", period),
        _metric("queue_depth", queue, "P4", "raw_events", "processed_at", "15m"),
        _metric("error_rate", _ratio(errors, total_raw), "P4", "raw_events", "error", "1h"),
        _metric("duplicate_ratio", _ratio(float(duplicates) if duplicates is not None else None,
                                          float(total_raw) if total_raw is not None else None),
                "P4", "raw_events", "duplicate_count", "1h"),
        _metric("source_availability", _ratio(sources_ok, sources_all), "P4", "data_sources",
                "status", "15m"),
        _metric("collector_availability", _ratio(collectors_ok, collectors_all), "P4",
                "collectors", "last_contact", "15m"),
        _metric("enrichment_pending", pending, "P4", "events", "enrichment_status", "1h"),
        _metric("worker_lag_seconds", hb_seconds, "P4", "worker_state", "last_seen", "15m"),
    ]
    return _bundle("Operational", items)


def incidents(con) -> dict:
    items = [
        _metric("mtdd", _avg_minutes(con, "incidents", "first_response_at", "detected_at"),
                "P6", "incidents", "detected_at,first_response_at", "1d"),
        _metric("mtta", _avg_minutes(con, "alerts", "acknowledged_at", "ts", "acknowledged_at IS NOT NULL"),
                "P4", "alerts", "ts,acknowledged_at", "1d"),
        _metric("mttr", _avg_minutes(con, "incidents", "resolved_at", "detected_at"),
                "P6", "incidents", "detected_at,resolved_at", "1d"),
        _metric("mtr", _avg_minutes(con, "incidents", "restored_at", "detected_at"),
                "P6", "incidents", "detected_at,restored_at", "1d"),
        _metric("incidents_open", _count(con, "incidents", "status NOT IN ('closed','resolved')"),
                "P6", "incidents", "status", "current"),
        _metric("incidents_critical", _count(con, "incidents", "severity IN ('critical','high')"),
                "P6", "incidents", "severity", "1d"),
        _metric("incidents_escalated", _count(con, "incidents", "escalation_level > 0"),
                "P6", "incidents", "escalation_level", "1d"),
        _metric("task_overdue_rate", _ratio(
            _count(con, "incident_tasks", "due_at < datetime('now') AND completed_at IS NULL"),
            _count(con, "incident_tasks", "due_at IS NOT NULL")),
            "P6", "incident_tasks", "due_at,completed_at", "1d"),
    ]
    return _bundle("Incident Response", items,
                   "MTTD/MTTA/MTTR/MTR verwenden nur vorhandene Zeitstempel; ohne Zeitstempel missing.")


def alert_metrics(con) -> dict:
    all_alerts = _count(con, "alerts", "is_demo=0")
    fp = _count(con, "alerts", "false_positive=1 AND is_demo=0")
    classified = _count(con, "alerts", "false_positive IN (0,1) AND is_demo=0")
    ack = _count(con, "alerts", "acknowledged_at IS NOT NULL AND is_demo=0")
    suppressed = _count(con, "alerts", "suppressed_until > datetime('now') AND is_demo=0")
    escalated = _count(con, "alerts", "escalated_at IS NOT NULL AND is_demo=0")
    dedup = _scalar(con, "SELECT SUM(MAX(occurrences-1,0)) AS v FROM alerts WHERE is_demo=0")
    items = [
        _metric("alert_volume", all_alerts, "P4", "alerts", "ts", "1d"),
        _metric("false_positive_rate", _ratio(fp, classified), "P4", "alerts",
                "false_positive", "1d"),
        _metric("unclassified_alerts", (_count(con, "alerts", "false_positive IS NULL AND is_demo=0") or 0)
                if all_alerts is not None else None, "P4", "alerts", "false_positive", "1d"),
        _metric("ack_rate", _ratio(ack, all_alerts), "P4", "alerts", "acknowledged_at", "1d"),
        _metric("suppression_rate", _ratio(suppressed, all_alerts), "P4", "alerts",
                "suppressed_until", "1d"),
        _metric("escalation_rate", _ratio(escalated, all_alerts), "P4", "alerts",
                "escalated_at", "1d"),
        _metric("dedup_savings", int(dedup) if dedup is not None else None, "P4", "alerts",
                "occurrences", "1d"),
    ]
    return _bundle("Alert Quality", items)


def detections(con) -> dict:
    active = _count(con, "detection_rules", "enabled=1")
    rules = _count(con, "detection_rules")
    hits = _scalar(con, "SELECT SUM(hit_count) AS v FROM detection_rules")
    evaluations = _scalar(con, "SELECT SUM(eval_count) AS v FROM detection_rules")
    covered = _scalar(con, "SELECT COUNT(DISTINCT technique_code) AS v FROM detection_coverage "
                           "WHERE status='active'")
    known = _count(con, "mitre_techniques")
    reviewed = _count(con, "quality_detection_reviews")
    items = [
        _metric("rules_active", active, "P4", "detection_rules", "enabled", "current"),
        _metric("rules_total", rules, "P4", "detection_rules", "id", "current"),
        _metric("rule_hit_rate", _ratio(float(hits) if hits is not None else None,
                                        float(evaluations) if evaluations is not None else None),
                "P4", "detection_rules", "hit_count,eval_count", "30d"),
        _metric("detection_coverage", _ratio(float(covered) if covered is not None else None,
                                             float(known) if known is not None else None),
                "P7", "mitre_techniques,detection_coverage", "technique_code,status", "7d"),
        _metric("unreviewed_detections", (_count(con, "alerts", "is_demo=0") or 0) - (reviewed or 0)
                if reviewed is not None and _count(con, "alerts", "is_demo=0") is not None else None,
                "P15", "quality_detection_reviews", "alert_id", "7d"),
        _metric("p23_correlation",
                _count(con, "p23_detections") if _table_exists(con, "p23_detections") else None,
                "P23", "p23_detections", "detection_uid", "current",
                limitations=[] if _table_exists(con, "p23_detections") else ["P23-Tabelle nicht verfügbar"]),
    ]
    return _bundle("Detection Coverage", items)


def analysts(con) -> dict:
    teams = _count(con, "teams")
    available = _count(con, "analyst_availability", "available=1")
    availability_rows = _count(con, "analyst_availability")
    tasks = _count(con, "incident_tasks", "completed_at >= datetime('now','-7 day')")
    alerts_ack = _count(con, "alerts", "acknowledged_at >= datetime('now','-7 day') AND is_demo=0")
    shifts = _count(con, "shifts")
    backlog = _count(con, "incident_tasks", "completed_at IS NULL")
    hours = _scalar(con, "SELECT SUM((julianday(ends_at)-julianday(starts_at))*24) AS v "
                         "FROM analyst_availability WHERE starts_at >= datetime('now','-7 day')")
    workload = _ratio(float((tasks or 0) + (alerts_ack or 0)) if tasks is not None else None,
                      float(hours) if hours else None)
    items = [
        _metric("workload_index", workload, "P14", "analyst_availability,incident_tasks,alerts",
                "starts_at,ends_at,completed_at", "7d",
                limitations=["Aggregierter Index; keine Bewertung einzelner Personen"]),
        _metric("availability_ratio", _ratio(available, availability_rows), "P14",
                "analyst_availability", "available", "7d"),
        _metric("tasks_completed", tasks, "P6", "incident_tasks", "completed_at", "7d"),
        _metric("alerts_acknowledged", alerts_ack, "P4", "alerts", "acknowledged_at", "7d"),
        _metric("backlog", backlog, "P6", "incident_tasks", "completed_at", "current"),
        _metric("teams", teams, "P14", "teams", "id", "current"),
        _metric("shifts", shifts, "P14", "shifts", "id", "current"),
    ]
    return _bundle("Analyst Workload", items,
                   "Aggregierte Werte; keine personenbezogenen Leistungsbewertungen und keine Sanktionen.")


def teams(con) -> dict:
    items = [
        _metric("teams_total", _count(con, "teams"), "P14", "teams", "id", "current"),
        _metric("team_members", _count(con, "team_members"), "P14", "team_members", "id", "current"),
        _metric("shift_assignments", _count(con, "shift_assignments"), "P14", "shift_assignments",
                "id", "7d"),
        _metric("handovers", _count(con, "shift_handovers"), "P14", "shift_handovers", "id", "7d"),
        _metric("capacity_hours", _scalar(con, "SELECT SUM((julianday(ends_at)-julianday(starts_at))*24) "
                                                "AS v FROM analyst_availability"), "P14",
                "analyst_availability", "starts_at,ends_at", "7d"),
    ]
    return _bundle("Team Performance", items)


def sla(con) -> dict:
    total = _count(con, "sla_tracking")
    breached = _count(con, "sla_tracking", "state IN ('breached','violated')")
    evaluable = _count(con, "sla_tracking",
                       "first_response_due IS NOT NULL AND (first_response_at IS NOT NULL OR resolved_at IS NOT NULL)")
    pauses = _count(con, "sla_pauses")
    escalations = _count(con, "sla_escalations")
    p27_total = _count(con, "p27_sla_tracking")
    p27_breached = _count(con, "p27_sla_tracking", "breached=1 OR status='breached'")
    items = [
        _metric("sla_compliance", _ratio((total or 0) - (breached or 0), evaluable)
                if total is not None and breached is not None else None,
                "P6", "sla_tracking", "state,first_response_due", "1d"),
        _metric("sla_breaches", breached, "P6", "sla_tracking", "state", "1d"),
        _metric("sla_pauses", pauses, "P6", "sla_pauses", "id", "1d"),
        _metric("sla_escalations", escalations, "P6", "sla_escalations", "id", "1d"),
        _metric("p27_patch_sla_compliance", _ratio((p27_total or 0) - (p27_breached or 0), p27_total),
                "P27", "p27_sla_tracking", "breached,status", "1d"),
        _metric("quality_slo_compliance", None, "P15", "unavailable",
                "SLO-Auswertungen werden referenziert, nicht neu definiert", "current",
                limitations=["P15 bleibt Owner der SLO-Definitionen"]),
    ]
    return _bundle("SLA & Escalation", items)


def efficiency(con) -> dict:
    items = [
        _metric("automation_rate", _ratio(
            _count(con, "soar_executions", "status='executed'"), _count(con, "soar_executions")),
            "P10", "soar_executions", "status", "1d"),
        _metric("dedup_ratio", _ratio(
            _scalar(con, "SELECT SUM(duplicate_count) AS v FROM raw_events"),
            _count(con, "raw_events")), "P4", "raw_events", "duplicate_count", "1h"),
        _metric("queue_utilization", _ratio(
            _count(con, "raw_events", "processed_at IS NULL"), _count(con, "raw_events")),
            "P4", "raw_events", "processed_at", "15m"),
        _metric("manual_actions", _count(con, "soar_executions", "status='skipped'"),
                "P10", "soar_executions", "status", "1d"),
        _metric("mean_action_latency_ms", _scalar(con, "SELECT AVG(latency_ms) AS v FROM events "
                                                        "WHERE latency_ms > 0"), "P4", "events",
                "latency_ms", "1h"),
    ]
    return _bundle("Operational Efficiency", items)


def soar(con) -> dict:
    total = _count(con, "soar_executions")
    executed = _count(con, "soar_executions", "status='executed'")
    pending = _count(con, "soar_executions", "status='pending_approval'")
    by_action = _safe_rows(con, "SELECT action,COUNT(*) AS n FROM soar_executions GROUP BY action ORDER BY n DESC")
    items = [
        _metric("rules_active", _count(con, "soar_rules", "enabled=1"), "P10", "soar_rules",
                "enabled", "current"),
        _metric("executions", total, "P10", "soar_executions", "id", "1d"),
        _metric("executed", executed, "P10", "soar_executions", "status", "1d"),
        _metric("pending_approvals", pending, "P10", "soar_executions", "status", "current"),
        _metric("automation_rate", _ratio(executed, total), "P10", "soar_executions", "status", "1d"),
        _metric("playbook_coverage", None, "P10", "unavailable",
                "Keine Playbook-Entitäten vorhanden", "current",
                limitations=["Playbooks sind in dieser Installation nicht implementiert"]),
    ]
    return _bundle("SOAR Performance", items,
                   "Aktionen: " + json.dumps(by_action[:10], ensure_ascii=False, sort_keys=True))


def threat_intel(con) -> dict:
    feeds = _count(con, "threat_feeds")
    fresh = _count(con, "threat_feeds", "last_sync >= datetime('now','-24 hour')")
    items = [
        _metric("active_iocs", _count(con, "iocs", "active=1 AND is_demo=0"), "P7", "iocs",
                "active,last_seen", "current"),
        _metric("feed_freshness_hours", None, "P7", "threat_feeds", "last_sync", "current",
                limitations=["Feed-Aktualität wird nur aus lokalem Status abgeleitet; kein externer Abruf"]),
        _metric("feeds_configured", feeds, "P7", "threat_feeds", "status", "current"),
        _metric("feeds_fresh", fresh, "P7", "threat_feeds", "last_sync", "1d"),
        _metric("correlation_hits", _count(con, "intelligence_correlations"), "P11",
                "intelligence_correlations", "confidence", "1d"),
        _metric("actor_references", _count(con, "threat_actors"), "P7", "threat_actors", "id", "current"),
        _metric("p23_correlation",
                _count(con, "p23_detections") if _table_exists(con, "p23_detections") else None,
                "P23", "p23_detections", "detection_uid", "current",
                limitations=[] if _table_exists(con, "p23_detections") else ["P23-Tabelle nicht verfügbar"]),
    ]
    return _bundle("Threat Intelligence Performance", items)


def vulnerabilities(con) -> dict:
    total = _count(con, "vulnerabilities", "is_demo=0")
    closed = _count(con, "vulnerabilities", "closed_at IS NOT NULL AND is_demo=0")
    critical = _count(con, "vulnerabilities", "severity='critical' AND closed_at IS NULL AND is_demo=0")
    overdue = _count(con, "vulnerabilities", "due_date < date('now') AND closed_at IS NULL AND is_demo=0")
    mttr = _scalar(con, "SELECT AVG((julianday(closed_at)-julianday(discovered_at))*1440.0) AS v "
                        "FROM vulnerabilities WHERE closed_at IS NOT NULL AND discovered_at IS NOT NULL AND is_demo=0")
    p27_total = _count(con, "p27_findings")
    p27_done = _count(con, "p27_tasks", "status IN ('done','verified')")
    items = [
        _metric("open_vulns", _count(con, "vulnerabilities", "closed_at IS NULL AND is_demo=0"),
                "P8", "vulnerabilities", "closed_at", "current"),
        _metric("critical_vulns", critical, "P8", "vulnerabilities", "severity,closed_at", "current"),
        _metric("overdue_vulns", overdue, "P8", "vulnerabilities", "due_date,closed_at", "current"),
        _metric("total_vulns", total, "P8", "vulnerabilities", "id", "current"),
        _metric("time_to_remediate_days", round(float(mttr) / 1440, 2) if mttr is not None else None,
                "P8", "vulnerabilities", "discovered_at,closed_at", "30d"),
        _metric("patch_compliance", _ratio(p27_done, p27_total), "P27", "p27_findings,p27_tasks",
                "status", "1d"),
    ]
    return _bundle("Vulnerability & Remediation", items,
                   "P8 bleibt Owner von CVEs/Schwachstellen; P27 liefert Workflow-Referenzen.")


def risks(con) -> dict:
    score = _scalar(con, "SELECT AVG(score) AS v FROM security_score_snapshots "
                         "WHERE ts >= datetime('now','-30 day')")
    high = _count(con, "risk_assessments", "level IN ('high','critical')")
    cases = _count(con, "risk_cases", "status NOT IN ('closed','resolved')")
    posture = _scalar(con, "SELECT AVG(score) AS v FROM posture_assessments")
    items = [
        _metric("security_score", round(float(score), 2) if score is not None else None,
                "P11", "security_score_snapshots", "score,ts", "30d"),
        _metric("high_risks_open", high, "P11", "risk_assessments", "level", "current"),
        _metric("risk_cases_open", cases, "P11", "risk_cases", "status", "current"),
        _metric("posture_score", round(float(posture), 2) if posture is not None else None,
                "P11", "posture_assessments", "score", "30d"),
        _metric("architecture_context", _count(con, "p28_posture_scores"), "P28",
                "p28_posture_scores", "score,created_at", "current",
                limitations=["Lokale P28-Architekturposture; keine externen Feeds oder Live-Discovery"]),
        _metric("supply_chain_context", _count(con, "p29_posture_scores"), "P29",
                "p29_posture_scores", "score,created_at", "current",
                limitations=["Lokale P29-Lieferkettenposture; keine externen Feeds oder Verifikation"]),
    ]
    return _bundle("Security Posture & Risk", items)


def compliance(con) -> dict:
    assessed = _count(con, "control_assessments")
    controls = _count(con, "compliance_controls", "active=1")
    passed = _count(con, "control_assessments", "status IN ('compliant','passed','effective')")
    findings = _count(con, "audit_findings", "status NOT IN ('closed','resolved')")
    overdue = _count(con, "remediation_tasks", "due_at < datetime('now') AND completed_at IS NULL")
    items = [
        _metric("control_assessment_rate", _ratio(assessed, controls), "P12",
                "control_assessments,compliance_controls", "status,active", "30d"),
        _metric("controls_passed", passed, "P12", "control_assessments", "status", "30d"),
        _metric("open_findings", findings, "P12", "audit_findings", "status", "current"),
        _metric("remediation_overdue", overdue, "P12", "remediation_tasks", "due_at", "current"),
    ]
    return _bundle("Compliance & Governance", items)


def quality(con) -> dict:
    score = _scalar(con, "SELECT AVG(score) AS v FROM quality_snapshots")
    runs = _count(con, "quality_test_runs")
    passed = _count(con, "quality_test_runs", "status='passed'")
    issues = _count(con, "quality_issues", "status NOT IN ('closed','resolved')")
    items = [
        _metric("quality_score", round(float(score), 2) if score is not None else None, "P15",
                "quality_snapshots", "score", "7d"),
        _metric("test_pass_rate", _ratio(passed, runs), "P15", "quality_test_runs", "status", "30d"),
        _metric("test_runs", runs, "P15", "quality_test_runs", "status", "30d"),
        _metric("open_issues", issues, "P15", "quality_issues", "status", "current"),
        _metric("simulation_results", None, "P16", "p16_validation_metrics",
                "Simulationsergebnisse sind keine Produktionsmesswerte", "current",
                limitations=["P16-Werte stammen aus Simulationen und werden nicht als Realbetrieb ausgegeben"]),
    ]
    return _bundle("Quality & Service", items)


def costs(con) -> dict:
    total = _scalar(con, "SELECT SUM(amount) AS v FROM p30_cost_entries")
    alerts = _count(con, "alerts", "is_demo=0")
    incidents = _count(con, "incidents")
    items = [
        _metric("cost_total", round(float(total), 2) if total is not None else None,
                "P30", "p30_cost_entries", "amount", "30d",
                limitations=["Nur manuell dokumentierte Buchungen; kein Kosten-Feed"]),
        _metric("cost_per_alert", _ratio(float(total) if total is not None else None,
                                         float(alerts) if alerts is not None else None),
                "P30", "p30_cost_entries,alerts", "amount", "30d"),
        _metric("cost_per_incident", _ratio(float(total) if total is not None else None,
                                            float(incidents) if incidents is not None else None),
                "P30", "p30_cost_entries,incidents", "amount", "30d"),
        _metric("external_cost_feed", None, "external", "unavailable", "nicht konfiguriert",
                "current", limitations=["SECMETRICS_EXTERNAL_COST_FEED_ENABLED ist hart deaktiviert"]),
    ]
    return _bundle("Security Operations Cost", items,
                   "Ohne Buchungen bleibt der Wert missing; niemals 0,00 EUR.")


def capacity(con) -> dict:
    hours = _scalar(con, "SELECT SUM(available_hours) AS v FROM p30_capacity_entries")
    requested = _scalar(con, "SELECT SUM(requested_hours) AS v FROM p30_capacity_entries")
    days = int(getattr(config, "SECMETRICS_FORECAST_DAYS", 30))
    ratio = _ratio(float(hours) if hours is not None else None,
                   float(requested) if requested is not None else None)
    forecast = None
    if ratio is not None:
        forecast = round(ratio * days / max(1, days), 4)
    items = [
        _metric("capacity_ratio", ratio, "P30", "p30_capacity_entries", "available_hours,requested_hours",
                "30d"),
        _metric("available_hours", float(hours) if hours is not None else None, "P30",
                "p30_capacity_entries", "available_hours", "30d"),
        _metric("requested_hours", float(requested) if requested is not None else None, "P30",
                "p30_capacity_entries", "requested_hours", "30d"),
        _metric("queue_pressure", _scalar(con, "SELECT AVG(queue_pressure) AS v FROM p30_capacity_entries"),
                "P30", "p30_capacity_entries", "queue_pressure", "30d"),
        _metric("forecast_headroom", forecast, "P30", "p30_capacity_entries",
                "available_hours,requested_hours", f"{days}d", kind="forecast",
                limitations=["Lineare Fortschreibung auf dokumentierter Basis; keine Garantie"]),
        _metric("estimated_utilization", ratio, "P30", "p30_capacity_entries",
                "available_hours,requested_hours", "30d", kind="estimated",
                limitations=["Schätzung aus dokumentierten Einträgen; keine gemessene Auslastung"]),
    ]
    return _bundle("Resource & Capacity Planning", items)


def strategy(con) -> dict:
    objectives = _count(con, "p30_strategy_objectives")
    initiatives = _count(con, "p30_strategy_initiatives")
    done = _count(con, "p30_strategy_initiatives", "status IN ('done','completed')")
    targets = _count(con, "p30_targets")
    items = [
        _metric("objectives", objectives, "P30", "p30_strategy_objectives", "id", "current"),
        _metric("initiatives", initiatives, "P30", "p30_strategy_initiatives", "id", "current"),
        _metric("initiative_completion", _ratio(done, initiatives), "P30",
                "p30_strategy_initiatives", "status", "current"),
        _metric("targets", targets, "P30", "p30_targets", "target_value", "current"),
    ]
    return _bundle("Strategic Security Planning", items)


def executive(con) -> dict:
    risk = risks(con)
    vuln = vulnerabilities(con)
    comp = compliance(con)
    inc = incidents(con)
    score = next((i["value"] for i in risk["items"] if i["metric_uid"] == "security_score"), None)
    open_vulns = next((i["value"] for i in vuln["items"] if i["metric_uid"] == "open_vulns"), None)
    assessment = next((i["value"] for i in comp["items"] if i["metric_uid"] == "control_assessment_rate"), None)
    mttr = next((i["value"] for i in inc["items"] if i["metric_uid"] == "mttr"), None)
    parts = [v for v in (score, None if open_vulns is None else max(0, 100 - min(100, open_vulns)),
                         None if assessment is None else assessment * 100,
                         None if mttr is None else max(0, 100 - min(100, mttr))) if v is not None]
    index = round(sum(parts) / len(parts), 2) if parts else None
    items = [
        _metric("executive_risk_index", index, "P30", "P11/P12/P8/P6 (lesend)", "risk,compliance,vuln,incident",
                "30d", quality="low" if index is not None else "unknown",
                limitations=["Gewichtung ist dokumentiert und versioniert; ersetzt keine Risikobewertung durch P11"]),
        _metric("external_threat_context", None, "P31", "unavailable", "P31-Referenz oder missing",
                "current", limitations=["P31 ist auf einem eigenen Branch zu implementieren; kein erfundener Kontext"]),
        _metric("board_critical_count", next((i["value"] for i in inc["items"]
                                              if i["metric_uid"] == "incidents_critical"), None),
                "P6", "incidents", "severity", "1d"),
    ]
    return _bundle("Executive Security Intelligence", items)


def baseline(con) -> dict:
    items = []
    for uid, fn in (("operational", operational), ("incidents", incidents),
                    ("detection", detections), ("sla", sla), ("vulnerability", vulnerabilities)):
        data = fn(con)
        for metric in data["items"]:
            items.append(dict(metric, category=uid))
    return {"generated_at": db.now(), "items": items,
            "note": "Baseline aus lokalem Datenstand; keine historischen Ziele erfunden."}


CATEGORY_FUNCTIONS = {
    "operational": operational, "incidents": incidents, "alerts": alert_metrics,
    "detections": detections, "analysts": analysts, "teams": teams, "sla": sla,
    "efficiency": efficiency, "soar": soar, "threat_intel": threat_intel,
    "vulnerabilities": vulnerabilities, "risks": risks, "compliance": compliance,
    "quality": quality, "costs": costs, "capacity": capacity, "strategy": strategy,
    "executive": executive, "baseline": baseline,
}


def category(con, name: str) -> dict:
    if name not in CATEGORY_FUNCTIONS:
        raise ValueError("Unbekannte Kategorie")
    return CATEGORY_FUNCTIONS[name](con)


def catalog(con, limit: int = 200) -> dict:
    return _limited(con, "p30_metric_catalog", limit)


def definitions(con, limit: int = 200) -> dict:
    return _limited(con, "p30_metric_definitions", limit)


def definition_versions(con, limit: int = 200) -> dict:
    return _limited(con, "p30_definition_versions", limit)


def dimensions(con, limit: int = 200) -> dict:
    return _limited(con, "p30_dimensions", limit)


def data_points(con, limit: int = 200) -> dict:
    return _limited(con, "p30_data_points", limit)


def aggregates(con, limit: int = 200) -> dict:
    return _limited(con, "p30_aggregates", limit)


def snapshots(con, limit: int = 200) -> dict:
    return _limited(con, "p30_snapshots", limit)


def snapshot_series(con, limit: int = 200) -> dict:
    return _limited(con, "p30_snapshot_series", limit)


def targets(con, limit: int = 200) -> dict:
    return _limited(con, "p30_targets", limit)


def slo_evaluations(con, limit: int = 200) -> dict:
    return _limited(con, "p30_slo_evaluations", limit)


def metric_alerts(con, limit: int = 200) -> dict:
    return _limited(con, "p30_metric_alerts", limit)


def alert_history(con, limit: int = 200) -> dict:
    return _limited(con, "p30_alert_history", limit)


def alert_routes(con, limit: int = 200) -> dict:
    return _limited(con, "p30_alert_routes", limit)


def export_audit(con, limit: int = 200) -> dict:
    return _limited(con, "p30_export_audit", limit)


def correlations(con, limit: int = 200) -> dict:
    """Rein lesende UID-Referenzen; keine Quelltabelle und keine p30-Tabelle wird verändert."""
    lim = max(1, min(int(limit or 200), 500))
    events = _safe_rows(con, "SELECT event_uid,title,severity FROM events WHERE is_demo=0 "
                             "ORDER BY id DESC LIMIT ?", (lim,))
    incidents = _safe_rows(con, "SELECT incident_uid,title FROM incidents WHERE is_demo=0 "
                                "ORDER BY id DESC LIMIT ?", (lim,))
    return {
        "events": [{"event_uid": str(row.get("event_uid", ""))[:160],
                    "title": _clean(row.get("title", ""), 120),
                    "severity": _clean(row.get("severity", ""), 40)} for row in events],
        "incidents": [{"incident_uid": str(row.get("incident_uid", ""))[:160],
                       "title": _clean(row.get("title", ""), 120)} for row in incidents],
        "documented_event_links": _count(con, "p30_event_links") or 0,
        "documented_incident_links": _count(con, "p30_incident_links") or 0,
        "note": "Nur lesende UID-Referenzen; keine Fachdaten kopiert und keine Tabelle verändert.",
    }


def recalculate(con, reason: str, actor, client_ip, actor_id=None) -> dict:
    _require_reason(reason)
    summaries = {}
    points = 0
    for name, fn in CATEGORY_FUNCTIONS.items():
        data = fn(con)
        summaries[name] = {"items": len(data.get("items", [])),
                           "missing": len(data.get("missing_metrics", []))}
        for item in data.get("items", []):
            uid = "SECMETRICS-DP-" + _fingerprint(name, item["metric_uid"], db.now(),
                                                  secrets.token_hex(4)).upper()
            _insert_core(con, "p30_data_points", {
                "point_uid": uid, "title": item["metric_uid"], "status": "recorded",
                "category": item.get("category", name), "metric_uid": item["metric_uid"],
                "period_from": item.get("measurement_period", ""),
                "value": item["value"], "value_kind": item["value_kind"],
                "data_available": item["data_available"], "data_quality": item["data_quality"],
                "sources": json.dumps(item["sources"], ensure_ascii=False, sort_keys=True),
                "limitations": json.dumps(item["limitations"], ensure_ascii=False),
                "model_version": item["model_version"], "observed_at": db.now(),
                "reason": redact(reason, 500), "created_by": str(actor)[:120],
                "created_at": db.now(), "updated_at": db.now(),
            })
            points += 1
    uid = "SECMETRICS-SNP-" + _fingerprint(db.now(), secrets.token_hex(4)).upper()
    _insert_core(con, "p30_snapshots", {
        "snapshot_uid": uid, "title": "P30 Momentaufnahme", "status": "recorded",
        "scope": "all_categories", "data_stand": db.now(),
        "details": json.dumps(summaries, ensure_ascii=False, sort_keys=True),
        "sources": json.dumps([{"module": "P30", "table": "p30_data_points",
                                "fields": "value,value_kind,data_quality"}]),
        "limitations": json.dumps(["Nur lokale Daten; P28/P29 nicht implementiert; P23 lesend referenziert"],
                                  ensure_ascii=False),
        "reason": redact(reason, 500), "created_by": str(actor)[:120],
        "created_at": db.now(), "updated_at": db.now(),
    })
    audit_change(con, actor, client_ip, "secmetrics_recalculated", "p30_snapshots", uid,
                 {}, summaries, reason, actor_id=actor_id, object_uid=uid)
    return {"snapshot_uid": uid, "data_points": points, "categories": summaries,
            "generated_at": db.now()}


def alert_status(con, alert_uid: str, status: str, note: str, reason: str, actor, client_ip,
                 actor_id=None) -> dict:
    _require_reason(reason)
    row = db.one(con, "SELECT * FROM p30_metric_alerts WHERE alert_uid=?", (alert_uid,))
    if not row:
        raise ValueError("KPI-Alarm nicht gefunden")
    _update_core(con, "p30_metric_alerts", "alert_uid", alert_uid,
                 {"status": _clean(status, 40), "updated_at": db.now()})
    hist_uid = "SECMETRICS-AH-" + _fingerprint(alert_uid, status, db.now(),
                                               secrets.token_hex(4)).upper()
    _insert_core(con, "p30_alert_history", {
        "history_uid": hist_uid, "title": "Statusänderung", "status": _clean(status, 40),
        "alert_uid": alert_uid, "details": json.dumps({"note": redact(note, 1000)},
                                                      ensure_ascii=False),
        "reason": redact(reason, 500), "created_by": str(actor)[:120],
        "created_at": db.now(), "updated_at": db.now(),
    })
    audit_change(con, actor, client_ip, "secmetrics_alert_status", "p30_metric_alerts", alert_uid,
                 {"status": row["status"]}, {"status": status, "note": redact(note, 500)},
                 reason, actor_id=actor_id, object_uid=alert_uid)
    return {"alert_uid": alert_uid, "status": _clean(status, 40), "history_uid": hist_uid}


def _approval_count(con, action_uid: str) -> int:
    return int(_scalar(con, "SELECT COUNT(*) AS v FROM p30_approvals WHERE action_uid=? AND status='approved'",
                       (action_uid,)) or 0)


def _approval_actors(con, action_uid: str) -> set[str]:
    return {str(r["approver"]) for r in _safe_rows(
        con, "SELECT approver FROM p30_approvals WHERE action_uid=? AND status='approved'",
        (action_uid,))}


def approve(con, approval_uid: str, reason: str, actor, actor_id, client_ip) -> dict:
    _require_reason(reason)
    row = db.one(con, "SELECT * FROM p30_approvals WHERE approval_uid=?", (approval_uid,))
    if not row:
        raise ValueError("Freigabe nicht gefunden")
    action_uid = str(row["action_uid"] or approval_uid)
    required = int(getattr(config, "SECMETRICS_REQUIRED_APPROVALS", 2))
    requester = str(row["created_by"] or "")
    if str(actor) == requester:
        raise ValueError("Antragsteller darf nicht selbst freigeben")
    if str(actor) in _approval_actors(con, action_uid):
        raise ValueError("Doppelte Freigabe durch denselben Benutzer nicht erlaubt")
    con.execute("UPDATE p30_approvals SET status='approved',approver=?,updated_at=? WHERE approval_uid=?",
                (str(actor)[:120], db.now(), approval_uid))
    count = _approval_count(con, action_uid) + 1
    audit_change(con, actor, client_ip, "secmetrics_approved", "p30_approvals", approval_uid,
                 {}, {"action_uid": action_uid, "count": count}, reason,
                 actor_id=actor_id, object_uid=approval_uid)
    return {"approval_uid": approval_uid, "approvals": count, "required": required,
            "published": count >= required}


def import_document(con, document, source: str, source_ref: str, reason: str, actor, client_ip,
                    actor_id=None) -> dict:
    """Nicht vertrauenswürdiges lokales JSON: nur Documentierte P30-Buchungen."""
    _require_reason(reason)
    if not isinstance(document, dict):
        raise ValueError("Dokument muss ein Objekt sein")
    size = len(json.dumps(document, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8"))
    if size > int(getattr(config, "SECMETRICS_MAX_DOC_BYTES", 524288)):
        raise ValueError("Dokument zu groß")
    max_items = int(getattr(config, "SECMETRICS_MAX_ITEMS", 500))
    created = {"cost_entries": 0, "capacity_entries": 0, "objectives": 0, "targets": 0}
    sections = (
        ("cost_entries", "p30_cost_entries", "cost_uid", "SECMETRICS-COST-"),
        ("capacity_entries", "p30_capacity_entries", "capacity_uid", "SECMETRICS-CAP-"),
        ("objectives", "p30_strategy_objectives", "objective_uid", "SECMETRICS-OBJ-"),
        ("targets", "p30_targets", "target_uid", "SECMETRICS-TGT-"),
    )
    for key, table, uid_field, prefix in sections:
        entries = document.get(key, [])
        if not isinstance(entries, list) or len(entries) > max_items:
            raise ValueError("Ungültige Einträge: " + key)
        for entry in entries:
            if not isinstance(entry, dict):
                raise ValueError("Ungültiger Eintrag: " + key)
            values = {k: (_clean(v, 500) if isinstance(v, str) else v)
                      for k, v in entry.items() if k in _columns(con, table)}
            values[uid_field] = prefix + _fingerprint(source, source_ref, json.dumps(values,
                ensure_ascii=False, sort_keys=True, default=str), secrets.token_hex(4)).upper()
            values.setdefault("title", _clean(key, 120))
            values.setdefault("status", "documented")
            values["source_module"] = _clean(source, 60)
            values["source_ref"] = _identifier(source_ref, 200)
            values["data_available"] = 1 if any(v is not None for k, v in values.items()
                                                if k in {"amount", "available_hours", "target_value"}) else 0
            values["value_kind"] = "measured" if values["data_available"] else "missing"
            values["data_quality"] = "low" if values["data_available"] else "unknown"
            values["limitations"] = json.dumps(
                ["Lokal importiert, nicht extern verifiziert"], ensure_ascii=False)
            values["sources"] = json.dumps([{"module": "local_import", "source": _clean(source, 60)}],
                                            ensure_ascii=False)
            values["reason"] = redact(reason, 500)
            values["created_at"] = db.now()
            values["updated_at"] = db.now()
            values["created_by"] = str(actor)[:120]
            _insert_core(con, table, values)
            created[key] += 1
    uid = "SECMETRICS-SRC-" + _fingerprint(source, source_ref, db.now(),
                                           secrets.token_hex(4)).upper()
    _insert_core(con, "p30_sources", {
        "source_uid": uid, "title": _clean(source, 60), "status": "local_untrusted",
        "source_type": "local_json", "source_module": _clean(source, 60),
        "source_ref": _identifier(source_ref, 200), "details": json.dumps(created),
        "data_available": 1, "data_quality": "low",
        "limitations": json.dumps(["Lokales Dokument; keine externe Verifikation"], ensure_ascii=False),
        "reason": redact(reason, 500), "created_at": db.now(), "updated_at": db.now(),
    })
    audit_change(con, actor, client_ip, "secmetrics_document_imported", "p30_sources", uid,
                 {}, created, reason, actor_id=actor_id, object_uid=uid)
    return {"source_uid": uid, "created": created, "bytes": size}


def ai_analysis(con, question: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    _require_reason(reason)
    text = redact(question, 2000)
    flags = ai.check_injection(text)
    if isinstance(flags, dict):
        flags = list(flags.get("flags", []))
    flags = [str(f)[:80] for f in (flags or [])]
    if flags:
        ai.record_injection(con, 'secmetrics_ai_analyst', flags, 'block',
                            detail=redact(text, 300), actor=str(actor)[:120])
        con.commit()
        raise ValueError("Prompt-Injection erkannt; Analyse abgelehnt und auditiert")
    data = overview(con)
    incidents_data = incidents(con)
    vuln_data = vulnerabilities(con)
    mttr = next((i["value"] for i in incidents_data["items"] if i["metric_uid"] == "mttr"), None)
    open_vulns = next((i["value"] for i in vuln_data["items"] if i["metric_uid"] == "open_vulns"), None)
    answer = (
        "Lokale, deterministische Kennzahlenanalyse ohne externe KI: "
        f"{data['events']} Events, {data['alerts']} Alerts, {data['incidents']} Incidents, "
        f"{data['vulnerabilities_open']} offene Schwachstellen. "
        f"MTTR: {mttr if mttr is not None else 'missing'} Minuten. "
        "Empfehlung: menschliche Prüfung vor Veröffentlichung; P8/P11/P12 bleiben Owner ihrer "
        "Fachbewertungen. P28 und P29 sind nicht implementiert; P23 wird lesend referenziert; Kosten sind nur dokumentiert, "
        "wenn lokale Buchungen vorliegen."
    )
    citations = [
        {"module": "P4", "table": "events", "detail": f"events={data['events']}"},
        {"module": "P4", "table": "alerts", "detail": f"alerts={data['alerts']}"},
        {"module": "P6", "table": "incidents", "detail": f"incidents={data['incidents']}"},
        {"module": "P8", "table": "vulnerabilities", "detail": f"open={data['vulnerabilities_open']}"},
    ]
    uncertainties = [
        "Lokale Daten können unvollständig sein; fehlende Werte werden als missing ausgewiesen.",
        "Aggregierte Workload-Werte sind keine Bewertung einzelner Personen.",
        "Prognosen sind lineare Fortschreibungen und keine Zusagen.",
        "Externe Bedrohungslage wird nicht erfunden; P31-Referenz fehlt derzeit.",
    ]
    uid = "SECMETRICS-AI-" + _fingerprint(text, db.now(), secrets.token_hex(4)).upper()
    _insert_core(con, "p30_ai_analyses", {
        "analysis_uid": uid, "title": "Lokale Kennzahlenanalyse", "status": "generated",
        "question": text, "answer": answer,
        "details": json.dumps({"citations": citations, "uncertainties": uncertainties},
                              ensure_ascii=False),
        "source_module": "P30", "sources": json.dumps(citations, ensure_ascii=False),
        "limitations": json.dumps(uncertainties, ensure_ascii=False),
        "injection_blocked": 0, "reason": redact(reason, 500),
        "created_by": str(actor)[:120], "created_at": db.now(), "updated_at": db.now(),
    })
    audit_change(con, actor, client_ip, "secmetrics_ai_analyzed", "p30_ai_analyses", uid, {},
                 {"question": text, "flags": flags}, reason, actor_id=actor_id, object_uid=uid)
    return {"analysis_uid": uid, "mode": "local_deterministic", "provider_status": "no_external_provider",
            "question": text, "answer": answer, "citations": citations,
            "uncertainties": uncertainties, "injection_flags": flags}


# ---------------------------------------------------------------------------
# Berichte und Exporte
# ---------------------------------------------------------------------------
def report_catalog() -> dict:
    return {"items": [{"type": key, "description": value} for key, value in REPORT_TYPES.items()]}


def reports(con, limit: int = 200) -> dict:
    return _limited(con, "p30_reports", limit)


_REPORT_CATEGORIES = {
    "daily_soc": ("operational", "incidents", "alerts"),
    "weekly_soc": ("operational", "incidents", "detections", "sla"),
    "monthly_soc": ("operational", "incidents", "vulnerabilities", "compliance", "costs"),
    "quarterly_soc": ("risks", "strategy", "executive", "capacity"),
    "annual_soc": ("operational", "incidents", "risks", "compliance", "executive"),
    "executive_security": ("executive", "risks", "vulnerabilities"),
    "incident_performance": ("incidents", "sla"),
    "sla_performance": ("sla",),
    "detection_coverage": ("detections", "alerts"),
    "analyst_workload": ("analysts",),
    "team_performance": ("teams", "analysts"),
    "vulnerability_remediation": ("vulnerabilities",),
    "compliance_performance": ("compliance",),
    "security_cost": ("costs",),
    "capacity_planning": ("capacity", "teams"),
    "strategic_security": ("strategy", "executive"),
}


def _report_rows(con, report_type: str) -> tuple[list[dict], str]:
    if report_type not in _REPORT_CATEGORIES:
        raise ValueError("Unbekannter Berichtstyp")
    rows = []
    for name in _REPORT_CATEGORIES[report_type]:
        for item in category(con, name).get("items", []):
            rows.append({"category": name, **{k: v for k, v in item.items()
                                              if k in {"metric_uid", "value", "value_kind",
                                                       "data_available", "data_quality",
                                                       "measurement_period", "limitations"}}})
    if not rows:
        rows = [{"category": "missing", "metric_uid": "keine_lokalen_daten",
                 "value": None, "value_kind": "missing", "data_available": 0,
                 "data_quality": "unknown", "measurement_period": "current",
                 "limitations": ["Keine lokalen Daten vorhanden"]}]
    return rows, "+".join(_REPORT_CATEGORIES[report_type])


def _csv(rows: list[dict]) -> bytes:
    keys = []
    for row in rows:
        for key in row:
            if key not in keys:
                keys.append(key)
    def esc(value):
        if isinstance(value, (dict, list)):
            text = json.dumps(value, ensure_ascii=False, sort_keys=True)
        else:
            text = redact(value, 500)
        if any(ch in text for ch in ',\n"'):
            text = '"' + text.replace('"', '""') + '"'
        return text
    buf = StringIO()
    buf.write(",".join(keys) + "\n")
    for row in rows:
        buf.write(",".join(esc(row.get(k, "")) for k in keys) + "\n")
    return buf.getvalue().encode("utf-8")


def _xlsx(rows: list[dict], title: str) -> bytes:
    """Minimaler, abhängigkeitsfreier XLSX-Writer mit Inline-Strings."""
    def cell_ref(col: int, row: int) -> str:
        letters = ""
        while col >= 0:
            letters = chr(65 + col % 26) + letters
            col = col // 26 - 1
        return f"{letters}{row}"

    def esc_xml(value) -> str:
        text = redact(value, 500)
        if isinstance(value, (dict, list)):
            text = json.dumps(value, ensure_ascii=False, sort_keys=True)
        return (text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                .replace('"', "&quot;"))

    keys = []
    for row in rows:
        for key in row:
            if key not in keys:
                keys.append(key)
    sheet_rows = ["<row r=\"1\">" + "".join(
        f'<c r="{cell_ref(i, 1)}" t="inlineStr"><is><t>{esc_xml(k)}</t></is></c>'
        for i, k in enumerate(keys)) + "</row>"]
    for r, row in enumerate(rows, start=2):
        cells = []
        for i, key in enumerate(keys):
            value = row.get(key, "")
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                cells.append(f'<c r="{cell_ref(i, r)}"><v>{value}</v></c>')
            else:
                cells.append(f'<c r="{cell_ref(i, r)}" t="inlineStr"><is><t>{esc_xml(value)}</t></is></c>')
        sheet_rows.append(f'<row r="{r}">' + "".join(cells) + "</row>")
    sheet = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
             '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
             '<sheetData>' + "".join(sheet_rows) + '</sheetData></worksheet>')
    content_types = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        '</Types>')
    rels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
        '</Relationships>')
    workbook = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        f'<sheets><sheet name="{esc_xml(title)[:30]}" sheetId="1" r:id="rId1"/></sheets></workbook>')
    wb_rels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
        '</Relationships>')
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", content_types)
        archive.writestr("_rels/.rels", rels)
        archive.writestr("xl/workbook.xml", workbook)
        archive.writestr("xl/_rels/workbook.xml.rels", wb_rels)
        archive.writestr("xl/worksheets/sheet1.xml", sheet)
    return buf.getvalue()


def _pdf(title: str, rows: list[dict], meta: dict) -> bytes:
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen import canvas
    buf = BytesIO()
    pdf = canvas.Canvas(buf, pagesize=A4)
    width, height = A4
    y = height - 40
    pdf.setFont("Helvetica-Bold", 14)
    pdf.drawString(40, y, title[:120])
    y -= 20
    pdf.setFont("Helvetica", 9)
    for key, value in meta.items():
        pdf.drawString(40, y, f"{key}: {redact(value, 180)}"[:120])
        y -= 12
    y -= 8
    pdf.setFont("Helvetica", 8)
    for row in rows[:200]:
        line = redact(json.dumps(row, ensure_ascii=False, sort_keys=True), 160)
        for chunk in textwrap.wrap(line, 110) or [""]:
            if y < 40:
                pdf.showPage()
                y = height - 40
                pdf.setFont("Helvetica", 8)
            pdf.drawString(40, y, chunk)
            y -= 10
        y -= 2
    pdf.save()
    return buf.getvalue()


def generate_report(con, report_type: str, format: str, period_from: str, period_to: str,
                    reason: str, actor, client_ip, actor_id=None) -> tuple[bytes, str, str]:
    _require_reason(reason)
    fmt = str(format or "json").lower()
    if fmt not in {"json", "csv", "xlsx", "pdf"}:
        raise ValueError("Ungültiges Format")
    rows, method = _report_rows(con, report_type)
    limit = _int_setting(con, "secmetrics.report.max_rows",
                         getattr(config, "SECMETRICS_MAX_REPORT_ROWS", 5000))
    rows = rows[:max(1, min(int(limit), 5000))]
    meta = {
        "report_type": report_type, "period_from": redact(period_from, 40),
        "period_to": redact(period_to, 40), "generated_at": db.now(), "data_stand": db.now(),
        "method": method, "sources": ["p30_local_db", "read_only_local_soc_tables"],
        "note": "Nur lokale Daten; fehlende Werte sind missing; P28/P29 nicht implementiert.",
    }
    if fmt == "json":
        content = json.dumps({"meta": meta, "rows": rows}, ensure_ascii=False, indent=2).encode("utf-8")
        media = "application/json"
    elif fmt == "csv":
        content = _csv(rows)
        media = "text/csv; charset=utf-8"
    elif fmt == "xlsx":
        content = _xlsx(rows, report_type)
        media = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    else:
        content = _pdf("P30 " + report_type, rows, meta)
        media = "application/pdf"
    uid = "SECMETRICS-RPT-" + _fingerprint(report_type, fmt, db.now(), secrets.token_hex(4)).upper()
    _insert_core(con, "p30_reports", {
        "report_uid": uid, "title": report_type, "status": "generated",
        "report_type": report_type, "format": fmt, "period_from": redact(period_from, 40),
        "period_to": redact(period_to, 40), "method": method,
        "sources": json.dumps(meta["sources"], ensure_ascii=False), "data_stand": meta["data_stand"],
        "rows": len(rows), "bytes": len(content), "reason": redact(reason, 500),
        "created_by": str(actor)[:120], "created_at": db.now(), "updated_at": db.now(),
    })
    _insert_core(con, "p30_export_audit", {
        "export_uid": uid, "title": "Exportprotokoll", "status": "documented",
        "report_uid": uid, "format": fmt, "rows": len(rows), "bytes": len(content),
        "client_ip": str(client_ip)[:80], "reason": redact(reason, 500),
        "created_by": str(actor)[:120], "created_at": db.now(), "updated_at": db.now(),
    })
    audit_change(con, actor, client_ip, "secmetrics_report_generated", "p30_reports", uid,
                 {}, {"report_type": report_type, "format": fmt, "rows": len(rows)}, reason,
                 actor_id=actor_id, object_uid=uid)
    return content, media, uid


# Kompatibilitätsnamen für Router-Varianten; die primären Namen bleiben verbindlich.
audit = audit_events
import_sources = import_document
ai_secmetrics_analysis = ai_analysis
status_alert = alert_status
recalculate_metrics = recalculate
