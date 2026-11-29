"""P23 – Network Intelligence & Network Security Operations.

Lokales, deterministisches Network-Intelligence-Modul. P23 referenziert
bestehende SOC-Daten lesend (Assets, Alerts, Incidents, Events), besitzt aber
nur ``p23_*``-Tabellen. Keine externen Netzwerke, keine Live-Scans, keine
automatischen Firewall-Änderungen, keine externen Integrationen. Externe
Connectoren bleiben ``prepared_unverified`` und werden nur dokumentiert.

Fehlende Daten werden als ``value=None``, ``value_kind='missing'``,
``data_available=0`` ausgewiesen – nie als 0 oder positiver Messwert.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import textwrap
import zipfile
from datetime import datetime, timezone
from io import BytesIO, StringIO

from . import config, db

CONTROL_PATTERN = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
SECRET_VALUE_PATTERN = re.compile(
    r"(?i)(?:bearer\s+[a-z0-9._~-]{8,}|sk-[a-z0-9]{8,}|akia[a-z0-9]{10,}|"
    r"eyj[a-z0-9._-]{12,}|gh[pousr]_[a-z0-9]{10,}|xox[baprs]-[a-z0-9-]{8,})")
SECRET_ASSIGN_PATTERN = re.compile(
    r"(?i)\b(password|passwd|secret|token|api[_-]?(?:key|token)|authorization|cookie|session|"
    r"credential|access[_-]?key|private[_-]?key|bearer|client[_-]?secret)\b\s*[:=]\s*[^\s,;}\]]+")

ALLOWED_SETTINGS = {
    "netintel.spec.max_bytes", "netintel.max_items", "netintel.report.max_rows",
    "netintel.inline.max_chars", "netintel.scan.window_minutes",
    "netintel.bruteforce.threshold", "netintel.dns.tunnel.entropy",
    "netintel.dataflow.bytes_threshold", "netintel.lateral.threshold",
}
LOCKED_SETTINGS = {
    "netintel.external_scan_enabled", "netintel.external_feed_enabled",
    "netintel.external_ai_enabled", "netintel.auto_firewall_apply_enabled",
    "netintel.external_notifications_enabled", "netintel.auto_response_enabled",
}

REPORT_TYPES = {
    "network_overview": "Netzwerkübersicht aus lokalen P23-Daten.",
    "device_inventory": "Gerätebestand mit IP/MAC/Subnetz/VLAN/Standort.",
    "connections": "Verbindungen und Traffic-Flows aus lokalen Beobachtungen.",
    "firewall_analysis": "Firewall-Inventar, Regeln, Änderungen und Konflikte.",
    "threats": "Erkannte Netzwerkbedrohungen und Detections.",
    "suspicious_communication": "Auffällige Kommunikation, DNS/HTTP und C2-Indikatoren.",
    "changes": "Änderungsprotokoll für Firewall- und Inventaränderungen.",
    "critical_segments": "Kritische Segmente, VLANs und Standorte.",
}

VIEW_IDS = (
    "netintel-command-center", "netintel-assets", "netintel-topology",
    "netintel-traffic", "netintel-dns-http", "netintel-firewalls",
    "netintel-firewall-rules", "netintel-firewall-changes",
    "netintel-detections", "netintel-cases", "netintel-reports",
    "netintel-settings",
)

P23_TABLES = (
    "p23_settings", "p23_audit", "p23_assets", "p23_interfaces", "p23_subnets",
    "p23_vlans", "p23_locations", "p23_topology_links", "p23_traffic_flows",
    "p23_dns_observations", "p23_http_observations", "p23_firewalls",
    "p23_firewall_rules", "p23_firewall_changes", "p23_firewall_conflicts",
    "p23_detections", "p23_cases", "p23_reports", "p23_export_audit",
    "p23_connectors", "p23_approvals",
)

ENTITY_SPECS = {
    "p23_assets": ("asset_uid", "NETINTEL-ASSET-"),
    "p23_interfaces": ("interface_uid", "NETINTEL-IF-"),
    "p23_subnets": ("subnet_uid", "NETINTEL-SUBNET-"),
    "p23_vlans": ("vlan_uid", "NETINTEL-VLAN-"),
    "p23_locations": ("location_uid", "NETINTEL-LOC-"),
    "p23_topology_links": ("link_uid", "NETINTEL-LINK-"),
    "p23_traffic_flows": ("flow_uid", "NETINTEL-FLOW-"),
    "p23_dns_observations": ("dns_uid", "NETINTEL-DNS-"),
    "p23_http_observations": ("http_uid", "NETINTEL-HTTP-"),
    "p23_firewalls": ("firewall_uid", "NETINTEL-FW-"),
    "p23_firewall_rules": ("rule_uid", "NETINTEL-RULE-"),
    "p23_firewall_changes": ("change_uid", "NETINTEL-CHG-"),
    "p23_firewall_conflicts": ("conflict_uid", "NETINTEL-CONF-"),
    "p23_detections": ("detection_uid", "NETINTEL-DET-"),
    "p23_cases": ("case_uid", "NETINTEL-CASE-"),
    "p23_connectors": ("connector_uid", "NETINTEL-CON-"),
    "p23_approvals": ("approval_uid", "NETINTEL-APR-"),
}

LISTABLE_TABLES = set(P23_TABLES)
JSON_TEXT_KEYS = ("details", "sources", "limitations", "evidence", "old_values",
                  "new_values", "tags", "indicators", "affected_assets", "meta")

DETECTION_TYPES = {
    "port_scan", "bruteforce", "arp_anomaly", "dns_tunneling",
    "suspicious_dns", "unusual_dataflow", "lateral_movement",
    "c2_indicator", "ioc_hit", "unusual_device_communication",
}

CONNECTOR_KINDS = ("nms", "firewall", "dns", "proxy", "netflow", "siem", "ticket")


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def redact(value, limit: int = 500) -> str:
    text = CONTROL_PATTERN.sub(" ", str(value if value is not None else ""))[:limit]
    text = SECRET_VALUE_PATTERN.sub("[REDACTED]", text)
    text = SECRET_ASSIGN_PATTERN.sub(lambda m: m.group(1) + "=[REDACTED]", text)
    return text


def _clean(value, limit: int = 200) -> str:
    return redact(value, limit).strip()


def _identifier(value, limit: int = 200) -> str:
    return re.sub(r"[^A-Za-z0-9_.:/-]", "_", _clean(value, limit))


def _json(value, default):
    if value is None:
        return default
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


def _fingerprint(*parts) -> str:
    return hashlib.sha256("|".join(str(p) for p in parts).encode("utf-8")).hexdigest()[:16]


def _columns(con, table: str) -> set[str]:
    if table not in P23_TABLES:
        return set()
    return {r["name"] for r in db.rows(con, f"PRAGMA table_info({table})")}


def _settings(con) -> dict:
    values = {}
    for row in db.rows(con, "SELECT key,value_text FROM p23_settings"):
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
    uid = str(values.get(uid_field, ""))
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


def _require_reason(reason) -> str:
    text = str(reason or "").strip()
    if not text:
        raise ValueError("Begründung ist erforderlich")
    if len(text) > 500:
        raise ValueError("Begründung zu lang")
    return text


def audit_change(con, actor, client_ip, action: str, entity: str, entity_id, old: dict | None,
                 new: dict | None, reason: str, actor_id=None, object_uid: str = "") -> None:
    detail = json.dumps({"ts": now(), "old": old or {}, "new": new or {},
                         "reason": redact(reason, 500)}, ensure_ascii=False, sort_keys=True,
                        default=str)
    db.audit(con, actor, action, entity, entity_id, detail, actor_id=actor_id,
             ip=client_ip, severity="info")
    uid = "NETINTEL-AUD-" + _fingerprint(action, entity_id, now(), secrets.token_hex(8)).upper()
    _insert_core(con, "p23_audit", {
        "audit_uid": uid, "title": str(action)[:120], "status": "recorded",
        "action": str(action)[:80], "entity": str(entity)[:120],
        "entity_id": str(entity_id)[:160], "actor": str(actor)[:120],
        "details": detail, "reason": redact(reason, 500),
        "source_ref": str(object_uid or entity_id)[:160], "created_at": now(),
        "updated_at": now(),
    })


def _safe_rows(con, sql: str, args=()) -> list[dict]:
    try:
        return [dict(r) for r in db.rows(con, sql, tuple(args))]
    except Exception:
        return []


def _table_exists(con, table: str) -> bool:
    row = db.one(con, "SELECT name FROM sqlite_master WHERE type='table' AND name=?", (table,))
    return row is not None


def _count(con, table: str, where: str = "", args=()):
    if not _table_exists(con, table):
        return None
    try:
        row = db.one(con, f"SELECT COUNT(*) AS n FROM {table}" + (f" WHERE {where}" if where else ""), tuple(args))
        return int(row["n"]) if row else 0
    except Exception:
        return None


def settings(con) -> dict:
    values = _settings(con)
    hard = {name: _config_flag(name) for name in sorted(
        n for n in dir(config) if n.startswith("NETINTEL_") and n.endswith("_ENABLED"))}
    return {"items": [{"key": k, "value": v, "locked": k in LOCKED_SETTINGS}
                      for k, v in sorted(values.items())],
            "hard_disabled_flags": hard}


def update_settings(con, updates: dict, reason: str, actor, client_ip, actor_id=None) -> dict:
    _require_reason(reason)
    if not isinstance(updates, dict) or not updates:
        raise ValueError("Keine Einstellungen übermittelt")
    old = {}
    for key, value in updates.items():
        name = str(key)
        if name not in ALLOWED_SETTINGS or name in LOCKED_SETTINGS:
            raise ValueError("Einstellung nicht änderbar")
        row = db.one(con, "SELECT key,value_text FROM p23_settings WHERE key=?", (name,))
        old[name] = row["value_text"] if row else None
        con.execute("UPDATE p23_settings SET value_text=?,updated_at=? WHERE key=?",
                    (redact(value, 80), now(), name))
    audit_change(con, actor, client_ip, "netintel_settings_updated", "p23_settings", "settings",
                 old, updates, reason, actor_id=actor_id)
    return settings(con)


def audit_events(con, limit: int = 200) -> dict:
    return _limited(con, "p23_audit", limit)


def entities(con, table: str, limit: int = 200) -> dict:
    return _limited(con, table, limit)


def _resolve_entity(table: str, data: dict, allowed: set[str]) -> dict:
    if table not in ENTITY_SPECS:
        raise ValueError("Entität nicht beschreibbar")
    uid_field, prefix = ENTITY_SPECS[table]
    values = {}
    for key, value in dict(data or {}).items():
        cleaned = _identifier(key, 120)
        if cleaned in allowed and cleaned != uid_field:
            if isinstance(value, (dict, list)):
                values[cleaned] = json.dumps(value, ensure_ascii=False, sort_keys=True)
            elif isinstance(value, str):
                values[cleaned] = _clean(value, 2000)
            else:
                values[cleaned] = value
    for key in JSON_TEXT_KEYS:
        if key in values and not isinstance(values[key], str):
            values[key] = json.dumps(values[key], ensure_ascii=False, sort_keys=True)
    values[uid_field] = prefix + _fingerprint(table, json.dumps(values, ensure_ascii=False,
                                                                sort_keys=True, default=str),
                                              now(), secrets.token_hex(4)).upper()
    values.setdefault("title", _clean(str(values.get("title", table)), 200))
    values.setdefault("status", "active")
    ts = now()
    values.setdefault("created_at", ts)
    values["updated_at"] = ts
    return values


def create_entity(con, table: str, data: dict, reason: str, actor, client_ip, actor_id=None) -> dict:
    _require_reason(reason)
    if table not in ENTITY_SPECS or table not in P23_TABLES:
        raise ValueError("Ungültige Entität")
    allowed = _columns(con, table)
    values = _resolve_entity(table, data, allowed)
    values = {k: v for k, v in values.items() if k in allowed}
    uid_field = ENTITY_SPECS[table][0]
    if not values.get(uid_field):
        raise ValueError("Ungültige Entität")
    values["created_by"] = str(actor)[:120]
    _insert_core(con, table, values)
    uid = values[uid_field]
    audit_change(con, actor, client_ip, "netintel_entity_created", table, uid, {},
                 {"uid": uid}, reason, actor_id=actor_id, object_uid=uid)
    return {"uid": uid, "table": table}


def update_entity(con, table: str, uid: str, updates: dict, reason: str, actor, client_ip,
                  actor_id=None) -> dict:
    _require_reason(reason)
    if table not in ENTITY_SPECS:
        raise ValueError("Entität nicht beschreibbar")
    uid_field = ENTITY_SPECS[table][0]
    row = db.one(con, f"SELECT * FROM {table} WHERE {uid_field}=?", (uid,))
    if not row:
        raise LookupError("Entität nicht gefunden")
    allowed = _columns(con, table)
    values = {}
    for key, value in dict(updates or {}).items():
        name = _identifier(key, 120)
        if name in allowed and name not in {uid_field, "created_at", "created_by"}:
            if isinstance(value, (dict, list)):
                values[name] = json.dumps(value, ensure_ascii=False, sort_keys=True)
            elif isinstance(value, str):
                values[name] = _clean(value, 2000)
            else:
                values[name] = value
    if not values:
        raise ValueError("Keine änderbaren Felder übermittelt")
    values["updated_at"] = now()
    old = {k: row[k] for k in values if k in row.keys()}
    _update_core(con, table, uid_field, uid, values)
    audit_change(con, actor, client_ip, "netintel_entity_updated", table, uid, old, values,
                 reason, actor_id=actor_id, object_uid=uid)
    return {"uid": uid, "updated": sorted(values)}


def get_entity(con, table: str, uid: str) -> dict:
    if table not in P23_TABLES:
        raise ValueError("Ungültige Entität")
    uid_field = ENTITY_SPECS.get(table, ("", ""))[0]
    if not uid_field:
        raise ValueError("Entität nicht lesbar")
    row = db.one(con, f"SELECT * FROM {table} WHERE {uid_field}=?", (uid,))
    if not row:
        raise LookupError("Entität nicht gefunden")
    item = dict(row)
    for key in JSON_TEXT_KEYS:
        if key in item and isinstance(item[key], str):
            parsed = _json(item[key], None)
            if parsed is not None:
                item[key] = parsed
    return item


# ---------------------------------------------------------------------------
# Overview / local reference aggregation
# ---------------------------------------------------------------------------

def _missing_metric(metric_uid: str, category: str, source_module: str, source_ref: str,
                    limitations: list[str]) -> dict:
    return {
        "metric_uid": metric_uid, "category": category, "value": None,
        "value_kind": "missing", "data_available": 0, "data_quality": "unknown",
        "sources": [{"module": source_module, "table": source_ref, "fields": "read_only"}],
        "limitations": limitations,
    }


def _read_only_inventory(con) -> dict:
    assets = _count(con, "assets") if _table_exists(con, "assets") else None
    connections = _count(con, "network_connections") if _table_exists(con, "network_connections") else None
    fw_rules = _count(con, "firewall_rules") if _table_exists(con, "firewall_rules") else None
    return {
        "legacy_assets": assets,
        "legacy_connections": connections,
        "legacy_firewall_rules": fw_rules,
    }


def overview(con) -> dict:
    inv = _read_only_inventory(con)
    p23_assets = _count(con, "p23_assets") or 0
    p23_flows = _count(con, "p23_traffic_flows") or 0
    p23_detections = _count(con, "p23_detections") or 0
    p23_cases = _count(con, "p23_cases") or 0
    p23_fw = _count(con, "p23_firewalls") or 0
    p23_rules = _count(con, "p23_firewall_rules") or 0
    open_detections = _count(con, "p23_detections", "status NOT IN ('closed','resolved')") or 0
    metrics = [
        {"metric_uid": "p23_assets_total", "category": "inventory", "value": p23_assets,
         "value_kind": "measured", "data_available": 1 if p23_assets else 0,
         "data_quality": "medium" if p23_assets else "unknown",
         "sources": [{"module": "P23", "table": "p23_assets", "fields": "asset_uid"}],
         "limitations": [] if p23_assets else ["Keine P23-Assets erfasst"]},
        {"metric_uid": "p23_traffic_flows", "category": "traffic", "value": p23_flows,
         "value_kind": "measured", "data_available": 1 if p23_flows else 0,
         "data_quality": "medium" if p23_flows else "unknown",
         "sources": [{"module": "P23", "table": "p23_traffic_flows", "fields": "flow_uid"}],
         "limitations": [] if p23_flows else ["Keine Traffic-Flows erfasst"]},
        {"metric_uid": "p23_open_detections", "category": "detections", "value": open_detections,
         "value_kind": "measured", "data_available": 1 if p23_detections else 0,
         "data_quality": "medium" if p23_detections else "unknown",
         "sources": [{"module": "P23", "table": "p23_detections", "fields": "status"}],
         "limitations": [] if p23_detections else ["Keine Detections erfasst"]},
    ]
    if inv["legacy_assets"] is None:
        metrics.append(_missing_metric("legacy_assets", "reference", "legacy", "assets",
                                       ["Legacy-Asset-Tabelle nicht verfügbar"]))
    else:
        metrics.append({"metric_uid": "legacy_assets", "category": "reference",
                        "value": inv["legacy_assets"], "value_kind": "reference",
                        "data_available": 1 if inv["legacy_assets"] else 0,
                        "data_quality": "low" if inv["legacy_assets"] else "unknown",
                        "sources": [{"module": "legacy", "table": "assets", "fields": "id,ip,name"}],
                        "limitations": ["Nur lesende Referenz, keine P23-Stammdatenkopie"]})
    if inv["legacy_connections"] is None:
        metrics.append(_missing_metric("legacy_connections", "reference", "legacy", "network_connections",
                                       ["Legacy-Verbindungstabelle nicht verfügbar"]))
    return {
        "schema_version": db.SCHEMA_VERSION,
        "p23_tables": len(P23_TABLES),
        "table_names": list(P23_TABLES),
        "views": len(VIEW_IDS),
        "view_ids": list(VIEW_IDS),
        "report_types": len(REPORT_TYPES),
        "permissions": 7,
        "counts": {
            "assets": p23_assets, "traffic_flows": p23_flows, "detections": p23_detections,
            "open_detections": open_detections, "cases": p23_cases,
            "firewalls": p23_fw, "firewall_rules": p23_rules,
        },
        "metrics": metrics,
        "hard_disabled_flags": {name: _config_flag(name) for name in sorted(
            n for n in dir(config) if n.startswith("NETINTEL_") and n.endswith("_ENABLED"))},
        "note": "P23 nutzt nur lokale Daten. Fehlende Werte sind missing. Externe Scans/Feeds und automatische Firewall-Änderungen sind deaktiviert.",
    }


# ---------------------------------------------------------------------------
# Connectors / approvals
# ---------------------------------------------------------------------------

def connectors(con, limit: int = 200) -> dict:
    return _limited(con, "p23_connectors", limit)


def connector_tests(con, limit: int = 200) -> dict:
    # P23 stores tests as audit-like rows in p23_audit with entity p23_connectors; also expose approvals? simpler: return audit filtered
    rows = _safe_rows(con, "SELECT * FROM p23_audit WHERE entity='p23_connectors' ORDER BY id DESC LIMIT ?",
                      (max(1, min(int(limit or 200), 500)),))
    items = []
    for row in rows:
        item = dict(row)
        item["details"] = _json(item.get("details"), {})
        items.append(item)
    return {"items": items, "total": len(items)}


def prepare_connector(con, kind: str, provider: str, account_ref: str, auth_mode: str,
                      endpoint_hint: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    _require_reason(reason)
    if str(kind) not in CONNECTOR_KINDS:
        raise ValueError("Connector-Art nicht freigegeben")
    uid = "NETINTEL-CON-" + _fingerprint(kind, provider, account_ref, now(), secrets.token_hex(4)).upper()
    payload = {
        "connector_uid": uid, "title": _clean(provider, 120) or "Connector",
        "status": "prepared_unverified", "kind": str(kind)[:40],
        "provider": _clean(provider, 80), "account_ref": _identifier(account_ref, 200),
        "auth_mode": _clean(auth_mode, 80), "endpoint_hint": _clean(endpoint_hint, 200),
        "verified": 0, "enabled": 0, "network_calls": 0,
        "details": json.dumps({"prepared_only": True, "external": False}, ensure_ascii=False),
        "reason": redact(reason, 500), "created_by": str(actor)[:120],
        "created_at": now(), "updated_at": now(),
    }
    _insert_core(con, "p23_connectors", payload)
    audit_change(con, actor, client_ip, "netintel_connector_prepared", "p23_connectors", uid,
                 {}, {"kind": kind, "status": "prepared_unverified"}, reason,
                 actor_id=actor_id, object_uid=uid)
    return {"connector_uid": uid, "status": "prepared_unverified", "enabled": 0,
            "verified": 0, "network_calls": 0}


def _connector_status(con, connector_uid: str, action: str, reason: str, actor, client_ip,
                      actor_id=None) -> dict:
    _require_reason(reason)
    row = db.one(con, "SELECT connector_uid,status FROM p23_connectors WHERE connector_uid=?", (connector_uid,))
    if not row:
        raise LookupError("Connector nicht gefunden")
    _update_core(con, "p23_connectors", "connector_uid", connector_uid,
                 {"status": "prepared_unverified", "verified": 0, "enabled": 0,
                  "updated_at": now()})
    audit_change(con, actor, client_ip, action, "p23_connectors", connector_uid,
                 {"status": row["status"]},
                 {"result": "prepared_unverified", "checked": False, "network_calls": 0},
                 reason, actor_id=actor_id, object_uid=connector_uid)
    return {"connector_uid": connector_uid, "result": "prepared_unverified",
            "checked": False, "network_calls": 0}


def test_connector(con, connector_uid: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    return _connector_status(con, connector_uid, "netintel_connector_tested", reason,
                             actor, client_ip, actor_id)


def retry_connector(con, connector_uid: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    return _connector_status(con, connector_uid, "netintel_connector_retried", reason,
                             actor, client_ip, actor_id)


def approvals(con, limit: int = 200) -> dict:
    return _limited(con, "p23_approvals", limit)


def create_approval(con, data: dict, reason: str, actor, client_ip, actor_id=None) -> dict:
    _require_reason(reason)
    payload = dict(data or {})
    action_uid = _identifier(payload.get("action_uid", "NETINTEL-ACT-" + secrets.token_hex(4).upper()), 200)
    uid = "NETINTEL-APR-" + _fingerprint(action_uid, now(), secrets.token_hex(4)).upper()
    required = int(getattr(config, "NETINTEL_REQUIRED_APPROVALS", 2))
    values = {
        "approval_uid": uid, "title": _clean(payload.get("title", "Freigabe"), 200),
        "status": "pending", "action_uid": action_uid,
        "requested_action": _clean(payload.get("requested_action", ""), 120),
        "target_ref": _identifier(payload.get("target_ref", ""), 200),
        "approver": "", "approvals": 0, "required": required,
        "details": json.dumps({"note": _clean(payload.get("note", ""), 500)}, ensure_ascii=False),
        "reason": redact(reason, 500), "created_by": str(actor)[:120],
        "created_at": now(), "updated_at": now(),
    }
    _insert_core(con, "p23_approvals", values)
    audit_change(con, actor, client_ip, "netintel_approval_created", "p23_approvals", uid, {},
                 {"action_uid": action_uid, "required": required}, reason,
                 actor_id=actor_id, object_uid=uid)
    return {"approval_uid": uid, "status": "pending", "required": required, "approvals": 0}


def _approval_actors(con, action_uid: str) -> set[str]:
    return {str(r["approver"]) for r in _safe_rows(
        con, "SELECT approver FROM p23_approvals WHERE action_uid=? AND status='approved' AND approver!=''",
        (action_uid,))}


def approve(con, approval_uid: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    _require_reason(reason)
    row = db.one(con, "SELECT * FROM p23_approvals WHERE approval_uid=?", (approval_uid,))
    if not row:
        raise LookupError("Freigabe nicht gefunden")
    action_uid = str(row["action_uid"] or approval_uid)
    requester = str(row["created_by"] or "")
    if str(actor) == requester:
        raise ValueError("Antragsteller darf nicht selbst freigeben")
    if str(actor) in _approval_actors(con, action_uid):
        raise ValueError("Doppelte Freigabe durch denselben Benutzer nicht erlaubt")
    required = int(row["required"] or getattr(config, "NETINTEL_REQUIRED_APPROVALS", 2))
    count = len(_approval_actors(con, action_uid)) + 1
    status = "approved" if count >= required else "pending"
    con.execute("UPDATE p23_approvals SET status=?,approver=?,approvals=?,updated_at=? WHERE approval_uid=?",
                (status, str(actor)[:120], count, now(), approval_uid))
    # record approval event
    evt_uid = "NETINTEL-APR-" + _fingerprint(approval_uid, actor, now(), secrets.token_hex(3)).upper()
    _insert_core(con, "p23_approvals", {
        "approval_uid": evt_uid, "title": "Freigabeentscheidung",
        "status": "approved", "action_uid": action_uid,
        "requested_action": str(row["requested_action"] or "")[:120],
        "target_ref": str(row["target_ref"] or "")[:200],
        "approver": str(actor)[:120], "approvals": count, "required": required,
        "details": json.dumps({"parent_approval": approval_uid}, ensure_ascii=False),
        "reason": redact(reason, 500), "created_by": str(actor)[:120],
        "created_at": now(), "updated_at": now(),
    })
    audit_change(con, actor, client_ip, "netintel_approved", "p23_approvals", approval_uid,
                 {"status": row["status"], "approvals": row["approvals"]},
                 {"status": status, "approvals": count, "required": required}, reason,
                 actor_id=actor_id, object_uid=approval_uid)
    return {"approval_uid": approval_uid, "action_uid": action_uid, "approvals": count,
            "required": required, "status": status, "applied": False,
            "note": "Freigabe nur protokolliert; keine externe Firewall-Änderung ausgeführt."}


# ---------------------------------------------------------------------------
# Detection logic (deterministic, local)
# ---------------------------------------------------------------------------

def _record_detection(con, detection_type: str, severity: str, title: str, evidence: dict,
                      source_module: str, source_ref: str, reason: str,
                      actor: str = "system", client_ip: str = "", actor_id=None) -> dict | None:
    if detection_type not in DETECTION_TYPES:
        raise ValueError("Ungültiger Detection-Typ")
    fp = _fingerprint(detection_type, source_module, source_ref,
                      json.dumps(evidence, ensure_ascii=False, sort_keys=True, default=str))
    existing = db.one(con, "SELECT detection_uid FROM p23_detections WHERE fingerprint=? AND status NOT IN ('closed','resolved')",
                      (fp,))
    if existing:
        return None
    uid = "NETINTEL-DET-" + fp.upper()[:24]
    payload = {
        "detection_uid": uid, "title": _clean(title, 200), "status": "open",
        "severity": _clean(severity, 20) or "medium",
        "detection_type": detection_type, "fingerprint": fp,
        "source_module": _clean(source_module, 60), "source_ref": _identifier(source_ref, 200),
        "confidence": "medium", "value": 1, "value_kind": "measured", "data_available": 1,
        "data_quality": "medium",
        "evidence": json.dumps(evidence, ensure_ascii=False, sort_keys=True, default=str),
        "indicators": json.dumps(evidence.get("indicators", []), ensure_ascii=False),
        "affected_assets": json.dumps(evidence.get("affected_assets", []), ensure_ascii=False),
        "limitations": json.dumps(["Deterministische lokale Heuristik; keine externe Bestätigung"], ensure_ascii=False),
        "reason": redact(reason, 500), "created_by": str(actor)[:120],
        "created_at": now(), "updated_at": now(),
    }
    _insert_core(con, "p23_detections", payload)
    # read-only SIEM/incident integration: create alert only if alerts table exists and not duplicate
    if _table_exists(con, "alerts"):
        alert_uid = "NETINTEL-AL-" + fp.upper()[:20]
        exists = db.one(con, "SELECT id FROM alerts WHERE dedup_key=?", ("p23:" + fp,))
        if not exists:
            con.execute(
                "INSERT INTO alerts(alert_uid,ts,event_id,rule_id,title,severity,status,assignee,description,mitre,is_demo,reason,src_ip,dst_ip,systems,event_ids,dedup_key,group_key,occurrences,last_seen_at,priority_code) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (alert_uid, now(), None, "P23-" + detection_type.upper(), _clean(title, 200),
                 _clean(severity, 20), "new", "", _clean(json.dumps(evidence, ensure_ascii=False)[:500], 500),
                 "", 0, "p23_detection", _clean(str(evidence.get("src_ip", "")), 60),
                 _clean(str(evidence.get("dst_ip", "")), 60), "[]", "[]", "p23:" + fp,
                 "p23:" + detection_type, 1, now(), "P3"))
    audit_change(con, actor, client_ip, "netintel_detection_created", "p23_detections", uid, {},
                 {"type": detection_type, "severity": severity}, reason,
                 actor_id=actor_id, object_uid=uid)
    return {"detection_uid": uid, "detection_type": detection_type, "severity": severity}


def _entropy(value: str) -> float:
    if not value:
        return 0.0
    from math import log2
    probs = [value.count(c) / len(value) for c in set(value)]
    return -sum(p * log2(p) for p in probs)


def run_detections(con, reason: str, actor, client_ip, actor_id=None) -> dict:
    _require_reason(reason)
    created = []
    # Port scan: many dst_port hits from same src
    flows = _safe_rows(con, "SELECT src_ip,dst_ip,dst_port,protocol,bytes,action FROM p23_traffic_flows ORDER BY id DESC LIMIT 2000")
    by_src_ports: dict[str, set[str]] = {}
    by_src_dst: dict[str, set[str]] = {}
    bytes_by_src: dict[str, int] = {}
    for f in flows:
        src = str(f.get("src_ip") or "")
        dst = str(f.get("dst_ip") or "")
        port = str(f.get("dst_port") or "")
        if src and port:
            by_src_ports.setdefault(src, set()).add(port)
        if src and dst:
            by_src_dst.setdefault(src, set()).add(dst)
        if src:
            bytes_by_src[src] = bytes_by_src.get(src, 0) + int(f.get("bytes") or 0)
    scan_threshold = max(10, _int_setting(con, "netintel.scan.window_minutes", 10))
    for src, ports in by_src_ports.items():
        if len(ports) >= scan_threshold:
            det = _record_detection(con, "port_scan", "high", f"Port-Scan-Indikator von {src}",
                                    {"src_ip": src, "unique_ports": len(ports),
                                     "indicators": [src], "affected_assets": [src]},
                                    "P23", "p23_traffic_flows", reason, actor, client_ip, actor_id)
            if det:
                created.append(det)
    # Brute force: many denied/auth-like flows to same dst+port from same src
    by_src_dst_port: dict[tuple[str, str, str], int] = {}
    for f in flows:
        action = str(f.get("action") or "").lower()
        if action in {"deny", "blocked", "reject", "failed"} or str(f.get("dst_port")) in {"22", "23", "3389", "445", "21"}:
            key = (str(f.get("src_ip") or ""), str(f.get("dst_ip") or ""), str(f.get("dst_port") or ""))
            by_src_dst_port[key] = by_src_dst_port.get(key, 0) + 1
    bf_threshold = max(5, _int_setting(con, "netintel.bruteforce.threshold", 5))
    for (src, dst, port), count in by_src_dst_port.items():
        if src and dst and count >= bf_threshold:
            det = _record_detection(con, "bruteforce", "high", f"Brute-Force-Indikator {src}->{dst}:{port}",
                                    {"src_ip": src, "dst_ip": dst, "dst_port": port, "count": count,
                                     "indicators": [src, dst], "affected_assets": [dst]},
                                    "P23", "p23_traffic_flows", reason, actor, client_ip, actor_id)
            if det:
                created.append(det)
    # Unusual dataflow / lateral movement
    byte_threshold = max(1000000, _int_setting(con, "netintel.dataflow.bytes_threshold", 1000000))
    for src, total in bytes_by_src.items():
        if total >= byte_threshold:
            det = _record_detection(con, "unusual_dataflow", "medium", f"Ungewöhnlicher Datenstrom von {src}",
                                    {"src_ip": src, "bytes": total, "indicators": [src], "affected_assets": [src]},
                                    "P23", "p23_traffic_flows", reason, actor, client_ip, actor_id)
            if det:
                created.append(det)
    lateral_threshold = max(8, _int_setting(con, "netintel.lateral.threshold", 8))
    for src, dsts in by_src_dst.items():
        if len(dsts) >= lateral_threshold:
            det = _record_detection(con, "lateral_movement", "high", f"Lateral-Movement-Indikator von {src}",
                                    {"src_ip": src, "unique_targets": len(dsts),
                                     "indicators": [src], "affected_assets": list(dsts)[:20]},
                                    "P23", "p23_traffic_flows", reason, actor, client_ip, actor_id)
            if det:
                created.append(det)
    # DNS detections
    dns_rows = _safe_rows(con, "SELECT src_ip,query,query_type,response_code,entropy,domain_age_days FROM p23_dns_observations ORDER BY id DESC LIMIT 2000")
    entropy_threshold = float(_settings(con).get("netintel.dns.tunnel.entropy", 3.5))
    for row in dns_rows:
        q = str(row.get("query") or "")
        ent = float(row.get("entropy") or _entropy(q.split(".")[0]))
        src = str(row.get("src_ip") or "")
        if len(q) > 60 or ent >= entropy_threshold:
            det = _record_detection(con, "dns_tunneling", "high", f"DNS-Tunneling-Indikator: {q[:80]}",
                                    {"src_ip": src, "query": q[:200], "entropy": round(ent, 3),
                                     "indicators": [q[:120], src], "affected_assets": [src]},
                                    "P23", "p23_dns_observations", reason, actor, client_ip, actor_id)
            if det:
                created.append(det)
        if any(x in q.lower() for x in ["xn--", ".onion.", "dyn", "tmp", "malware", "c2"]):
            det = _record_detection(con, "suspicious_dns", "medium", f"Verdächtige DNS-Anfrage: {q[:80]}",
                                    {"src_ip": src, "query": q[:200], "indicators": [q[:120], src], "affected_assets": [src]},
                                    "P23", "p23_dns_observations", reason, actor, client_ip, actor_id)
            if det:
                created.append(det)
    # HTTP/C2 indicators
    http_rows = _safe_rows(con, "SELECT src_ip,dst_ip,host,url,user_agent,method,status_code,bytes FROM p23_http_observations ORDER BY id DESC LIMIT 2000")
    for row in http_rows:
        ua = str(row.get("user_agent") or "").lower()
        host = str(row.get("host") or "").lower()
        url = str(row.get("url") or "").lower()
        src = str(row.get("src_ip") or "")
        dst = str(row.get("dst_ip") or "")
        if any(x in ua for x in ["curl/", "python-requests", "powershell", "wget/"]) or any(x in host for x in ["paste", "tmp", "c2"]) or "/beacon" in url:
            det = _record_detection(con, "c2_indicator", "high", f"C2-/Beacon-Indikator {src}->{host[:80]}",
                                    {"src_ip": src, "dst_ip": dst, "host": host[:200], "url": url[:200], "user_agent": ua[:200],
                                     "indicators": [host[:120], src], "affected_assets": [src]},
                                    "P23", "p23_http_observations", reason, actor, client_ip, actor_id)
            if det:
                created.append(det)
    # ARP anomalies from traffic meta (protocol arp or explicit table)
    arp_rows = [f for f in flows if str(f.get("protocol") or "").lower() == "arp"]
    seen: dict[str, set[str]] = {}
    for r in arp_rows:
        src = str(r.get("src_ip") or "")
        dst = str(r.get("dst_ip") or "")
        if src and dst:
            seen.setdefault(src, set()).add(dst)
    for src, dsts in seen.items():
        if len(dsts) >= 5:
            det = _record_detection(con, "arp_anomaly", "high", f"ARP-Anomalie-Indikator für {src}",
                                    {"src_ip": src, "targets": len(dsts), "indicators": [src], "affected_assets": [src]},
                                    "P23", "p23_traffic_flows", reason, actor, client_ip, actor_id)
            if det:
                created.append(det)
    # IoC hits via local P7 table read-only if present
    if _table_exists(con, "iocs"):
        iocs = _safe_rows(con, "SELECT value,type FROM iocs WHERE active=1 LIMIT 500")
        ioc_values = {str(i.get("value") or "").lower() for i in iocs if i.get("value")}
        for f in flows:
            src = str(f.get("src_ip") or "").lower()
            dst = str(f.get("dst_ip") or "").lower()
            if src in ioc_values or dst in ioc_values:
                hit = src if src in ioc_values else dst
                det = _record_detection(con, "ioc_hit", "critical", f"IoC-Treffer {hit}",
                                        {"ioc": hit, "src_ip": src, "dst_ip": dst, "indicators": [hit], "affected_assets": [hit]},
                                        "P7", "iocs", reason, actor, client_ip, actor_id)
                if det:
                    created.append(det)
    # Unusual device communication: devices talking to many new peers (simple heuristic)
    for src, dsts in by_src_dst.items():
        if 5 <= len(dsts) < lateral_threshold:
            det = _record_detection(con, "unusual_device_communication", "medium",
                                    f"Ungewöhnliche Gerätekommunikation von {src}",
                                    {"src_ip": src, "unique_targets": len(dsts), "indicators": [src], "affected_assets": [src]},
                                    "P23", "p23_traffic_flows", reason, actor, client_ip, actor_id)
            if det:
                created.append(det)
    audit_change(con, actor, client_ip, "netintel_detections_recalculated", "p23_detections", "all", {},
                 {"created": len(created)}, reason, actor_id=actor_id)
    return {"created": created, "count": len(created), "checked": {
        "flows": len(flows), "dns": len(dns_rows), "http": len(http_rows),
    }}


# ---------------------------------------------------------------------------
# Reports / exports
# ---------------------------------------------------------------------------

def report_catalog() -> dict:
    return {"items": [{"type": k, "description": v} for k, v in REPORT_TYPES.items()]}


def reports(con, limit: int = 200) -> dict:
    return _limited(con, "p23_reports", limit)


def export_audit(con, limit: int = 200) -> dict:
    return _limited(con, "p23_export_audit", limit)


_REPORT_TABLES = {
    "network_overview": ["p23_assets", "p23_subnets", "p23_vlans", "p23_locations", "p23_detections"],
    "device_inventory": ["p23_assets", "p23_interfaces", "p23_subnets", "p23_vlans", "p23_locations"],
    "connections": ["p23_traffic_flows", "p23_topology_links"],
    "firewall_analysis": ["p23_firewalls", "p23_firewall_rules", "p23_firewall_changes", "p23_firewall_conflicts"],
    "threats": ["p23_detections", "p23_cases"],
    "suspicious_communication": ["p23_dns_observations", "p23_http_observations", "p23_detections"],
    "changes": ["p23_firewall_changes", "p23_audit"],
    "critical_segments": ["p23_subnets", "p23_vlans", "p23_locations", "p23_assets"],
}


def _report_rows(con, report_type: str) -> tuple[list[dict], str]:
    if report_type not in _REPORT_TABLES:
        raise ValueError("Unbekannter Berichtstyp")
    rows = []
    for table in _REPORT_TABLES[report_type]:
        for item in _limited(con, table, 200)["items"]:
            rows.append({"table": table, **{k: v for k, v in item.items()
                                            if k not in {"id"}}})
    if not rows:
        rows = [{"table": "missing", "metric_uid": "keine_lokalen_daten",
                 "value": None, "value_kind": "missing", "data_available": 0,
                 "data_quality": "unknown", "limitations": ["Keine lokalen P23-Daten vorhanden"]}]
    return rows, "+".join(_REPORT_TABLES[report_type])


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
            text = redact(value, 1000)
        if any(ch in text for ch in ',\n"'):
            text = '"' + text.replace('"', '""') + '"'
        return text

    buf = StringIO()
    buf.write(",".join(keys) + "\n")
    for row in rows:
        buf.write(",".join(esc(row.get(k, "")) for k in keys) + "\n")
    return buf.getvalue().encode("utf-8")


def _xlsx(rows: list[dict], title: str) -> bytes:
    def cell_ref(col: int, row: int) -> str:
        letters = ""
        while col >= 0:
            letters = chr(65 + col % 26) + letters
            col = col // 26 - 1
        return f"{letters}{row}"

    def esc_xml(value) -> str:
        if isinstance(value, (dict, list)):
            text = json.dumps(value, ensure_ascii=False, sort_keys=True)
        else:
            text = redact(value, 1000)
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
    for row in rows[:250]:
        line = redact(json.dumps(row, ensure_ascii=False, sort_keys=True, default=str), 160)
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


def generate_report(con, report_type: str, fmt: str, period_from: str, period_to: str,
                    reason: str, actor, client_ip, actor_id=None) -> tuple[bytes, str, str]:
    _require_reason(reason)
    fmt = str(fmt or "json").lower()
    if fmt not in {"json", "csv", "xlsx", "pdf"}:
        raise ValueError("Ungültiges Format")
    rows, method = _report_rows(con, report_type)
    limit = _int_setting(con, "netintel.report.max_rows", getattr(config, "NETINTEL_MAX_REPORT_ROWS", 5000))
    rows = rows[:max(1, min(int(limit), 5000))]
    meta = {
        "report_type": report_type, "period_from": redact(period_from, 40),
        "period_to": redact(period_to, 40), "generated_at": now(), "data_stand": now(),
        "method": method, "sources": ["p23_local_db", "local_soc_read_only_refs"],
        "note": "Nur lokale Daten; fehlende Werte sind missing; keine automatische Firewall-Änderung.",
    }
    if fmt == "json":
        content = json.dumps({"meta": meta, "rows": rows}, ensure_ascii=False, indent=2, default=str).encode("utf-8")
        media = "application/json"
    elif fmt == "csv":
        content = _csv(rows)
        media = "text/csv; charset=utf-8"
    elif fmt == "xlsx":
        content = _xlsx(rows, report_type)
        media = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    else:
        content = _pdf("P23 " + report_type, rows, meta)
        media = "application/pdf"
    uid = "NETINTEL-RPT-" + _fingerprint(report_type, fmt, now(), secrets.token_hex(4)).upper()
    _insert_core(con, "p23_reports", {
        "report_uid": uid, "title": report_type, "status": "generated",
        "report_type": report_type, "format": fmt, "period_from": redact(period_from, 40),
        "period_to": redact(period_to, 40), "data_stand": meta["data_stand"],
        "rows": len(rows), "bytes": len(content), "method": method,
        "sources": json.dumps(meta["sources"], ensure_ascii=False),
        "limitations": json.dumps(["Nur lokale Daten; keine externen Feeds"], ensure_ascii=False),
        "reason": redact(reason, 500), "created_by": str(actor)[:120],
        "created_at": now(), "updated_at": now(),
    })
    _insert_core(con, "p23_export_audit", {
        "export_uid": "NETINTEL-EXP-" + _fingerprint(uid, now(), secrets.token_hex(3)).upper(),
        "report_uid": uid, "title": "Exportprotokoll", "status": "documented",
        "format": fmt, "rows": len(rows), "bytes": len(content),
        "client_ip": str(client_ip)[:80], "reason": redact(reason, 500),
        "created_by": str(actor)[:120], "created_at": now(), "updated_at": now(),
    })
    audit_change(con, actor, client_ip, "netintel_report_generated", "p23_reports", uid, {},
                 {"report_type": report_type, "format": fmt, "rows": len(rows)}, reason,
                 actor_id=actor_id, object_uid=uid)
    return content, media, uid
