"""P28 – Security Architecture Center (Neuspezifikation).

P28 ist ein rein lokales, auditierbares Dokumentationsmodul für Architektur,
Trust-Zonen, Datenflüsse, Controls, Designentscheidungen, Reviews, Ausnahmen,
Architekturrisiken, Posture und Evidenzreferenzen. Es übernimmt keine Ownership
für P18/P19/P22/P24/P11/P12/P8: fremde Module werden ausschließlich über UID-
Zeichenketten referenziert.

Historisch existierte keine P28-Implementierung und keine P28-Spezifikation;
dieses Modul ist eine bewusste Neuspezifikation im Stil von P30/P31. Es gibt
keinen Netzwerkzugriff, keine Live-Discovery, keine externen Provider, keine
externe KI, keine automatischen Architekturänderungen und keine automatischen
Sanktionen. Externe Dinge bleiben ``prepared_unverified``. Fehlende Daten
werden immer als ``value=None``, ``value_kind='missing'`` und
``data_available=0`` ausgewiesen.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import textwrap
import zipfile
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
    "archsec.spec.max_bytes", "archsec.max_items", "archsec.report.max_rows",
    "archsec.inline.max_chars", "archsec.trend.window_days",
    "archsec.posture.threshold",
}
LOCKED_SETTINGS = {
    "archsec.external_feed_enabled", "archsec.connector_verification_enabled",
    "archsec.external_ai_enabled", "archsec.live_discovery_enabled",
    "archsec.auto_change_enabled", "archsec.auto_sanction_enabled",
}
DISABLED_FLAGS = (
    "ARCHSEC_EXTERNAL_FEED_ENABLED", "ARCHSEC_CONNECTOR_VERIFICATION_ENABLED",
    "ARCHSEC_EXTERNAL_AI_ENABLED", "ARCHSEC_LIVE_DISCOVERY_ENABLED",
    "ARCHSEC_AUTO_CHANGE_ENABLED", "ARCHSEC_AUTO_SANCTION_ENABLED",
)

REPORT_TYPES = {
    "inventory_register": "Architektur-Inventar mit Komponenten und Beziehungen.",
    "trust_boundary_review": "Trust-Zonen, Grenzen und Grenzsteuerungen.",
    "data_flow_map": "Dokumentierte Datenflüsse und Einzelschritte.",
    "control_coverage": "Controls und P12-Referenzzuordnung.",
    "adr_register": "Designentscheidungen und betrachtete Optionen.",
    "review_findings": "Dokumentierte Reviewfeststellungen ohne Erfindung.",
    "exception_register": "Ausnahmen mit Bedingungen und Ablaufdatum.",
    "architecture_risk": "Architekturrisiken und dokumentierte Behandlungen.",
    "posture_summary": "Lokal deterministische Posture mit missing-Semantik.",
    "change_history": "Änderungshistorie und Auswirkungen.",
    "executive_architecture_brief": "Managementbriefing mit Limitierungen.",
}
REPORT_DESCRIPTIONS = REPORT_TYPES

VIEW_IDS = (
    "archsec-command-center", "archsec-sources", "archsec-connectors",
    "archsec-connector-tests", "archsec-inventory", "archsec-component-links",
    "archsec-zones", "archsec-boundaries", "archsec-boundary-controls",
    "archsec-data-flows", "archsec-flow-steps", "archsec-controls",
    "archsec-control-mappings", "archsec-decisions", "archsec-reviews",
    "archsec-exceptions", "archsec-risks", "archsec-posture",
    "archsec-evidence", "archsec-changes", "archsec-gaps",
    "archsec-references", "archsec-reports", "archsec-settings",
)

P28_TABLES = (
    "p28_settings", "p28_audit", "p28_sources", "p28_connectors",
    "p28_connector_tests", "p28_approvals", "p28_references",
    "p28_components", "p28_component_links", "p28_trust_zones",
    "p28_zone_boundaries", "p28_boundary_controls", "p28_data_flows",
    "p28_flow_steps", "p28_controls", "p28_control_mappings",
    "p28_decisions", "p28_decision_options", "p28_reviews",
    "p28_review_schedule", "p28_review_findings", "p28_exceptions",
    "p28_exception_conditions", "p28_architecture_risks", "p28_risk_treatments",
    "p28_posture_scores", "p28_posture_history", "p28_evidence_refs",
    "p28_evidence_links", "p28_changes", "p28_change_impacts", "p28_gaps",
    "p28_objectives", "p28_initiatives", "p28_metrics", "p28_data_points",
    "p28_snapshots", "p28_baselines", "p28_analysis", "p28_flag_state",
    "p28_notifications", "p28_reports", "p28_export_audit",
)

_UID_FIELDS = {
    "p28_settings": "setting_uid", "p28_audit": "audit_uid",
    "p28_sources": "source_uid", "p28_connectors": "connector_uid",
    "p28_connector_tests": "test_uid", "p28_approvals": "approval_uid",
    "p28_references": "reference_uid", "p28_components": "component_uid",
    "p28_component_links": "link_uid", "p28_trust_zones": "zone_uid",
    "p28_zone_boundaries": "boundary_uid", "p28_boundary_controls": "control_link_uid",
    "p28_data_flows": "flow_uid", "p28_flow_steps": "step_uid",
    "p28_controls": "control_uid", "p28_control_mappings": "mapping_uid",
    "p28_decisions": "decision_uid", "p28_decision_options": "option_uid",
    "p28_reviews": "review_uid", "p28_review_schedule": "schedule_uid",
    "p28_review_findings": "finding_uid", "p28_exceptions": "exception_uid",
    "p28_exception_conditions": "condition_uid",
    "p28_architecture_risks": "risk_uid", "p28_risk_treatments": "treatment_uid",
    "p28_posture_scores": "score_uid", "p28_posture_history": "history_uid",
    "p28_evidence_refs": "evidence_uid", "p28_evidence_links": "link_uid",
    "p28_changes": "change_uid", "p28_change_impacts": "impact_uid",
    "p28_gaps": "gap_uid", "p28_objectives": "objective_uid",
    "p28_initiatives": "initiative_uid", "p28_metrics": "metric_uid",
    "p28_data_points": "point_uid", "p28_snapshots": "snapshot_uid",
    "p28_baselines": "baseline_uid", "p28_analysis": "analysis_uid",
    "p28_flag_state": "flag_uid", "p28_notifications": "notification_uid",
    "p28_reports": "report_uid", "p28_export_audit": "export_uid",
}
ENTITY_SPECS = {
    table: (uid, "ARCHSEC-" + table[4:].replace("_", "-").upper() + "-")
    for table, uid in _UID_FIELDS.items()
}
LISTABLE_TABLES = set(P28_TABLES)
CONNECTOR_KINDS = tuple(config.ARCHSEC_CONNECTOR_KINDS)
JSON_TEXT_KEYS = ("sources", "limitations", "details", "dimensions", "citations",
                  "uncertainties", "flags", "old_values", "new_values", "snapshot",
                  "allowed_values")

CATEGORY_TABLES = {
    "sources": "p28_sources", "connectors": "p28_connectors",
    "connector_tests": "p28_connector_tests", "approvals": "p28_approvals",
    "references": "p28_references", "inventory": "p28_components",
    "component_links": "p28_component_links", "zones": "p28_trust_zones",
    "boundaries": "p28_zone_boundaries", "boundary_controls": "p28_boundary_controls",
    "data_flows": "p28_data_flows", "flow_steps": "p28_flow_steps",
    "controls": "p28_controls", "control_mappings": "p28_control_mappings",
    "decisions": "p28_decisions", "decision_options": "p28_decision_options",
    "reviews": "p28_reviews", "review_findings": "p28_review_findings",
    "exceptions": "p28_exceptions", "exception_conditions": "p28_exception_conditions",
    "risks": "p28_architecture_risks", "risk_treatments": "p28_risk_treatments",
    "posture_history": "p28_posture_history", "evidence": "p28_evidence_refs",
    "evidence_links": "p28_evidence_links", "changes": "p28_changes",
    "change_impacts": "p28_change_impacts", "gaps": "p28_gaps",
    "objectives": "p28_objectives", "initiatives": "p28_initiatives",
    "data_points": "p28_data_points", "snapshots": "p28_snapshots",
    "baselines": "p28_baselines", "analysis": "p28_analysis",
    "notifications": "p28_notifications", "reports": "p28_reports",
    "export_audit": "p28_export_audit", "audit": "p28_audit",
}

CATEGORY_METRIC = {
    "inventory": "components_documented", "zones": "zones_documented",
    "boundaries": "boundaries_documented", "data_flows": "flows_documented",
    "control_mappings": "controls_mapped", "decisions": "decisions_recorded",
    "reviews": "reviews_completed", "exceptions": "exceptions_open",
    "risks": "architecture_risks_open", "evidence_links": "evidence_links",
    "posture": "posture_score",
}


def redact(value, limit: int = 500) -> str:
    text = CONTROL_PATTERN.sub(" ", str(value if value is not None else ""))[:limit]
    text = SECRET_VALUE_PATTERN.sub("[REDACTED]", text)
    text = SECRET_ASSIGN_PATTERN.sub(lambda m: m.group(1) + "=[REDACTED]", text)
    text = EMAIL_PATTERN.sub("[EMAIL_REDACTED]", text)
    text = PHONE_PATTERN.sub("[PHONE_REDACTED]", text)
    return text


def _clean(value, limit: int = 200) -> str:
    return redact(value, limit).strip()


def _identifier(value, limit: int = 120) -> str:
    return re.sub(r"[^A-Za-z0-9_]", "_", _clean(value, limit))


def _json(value, default):
    try:
        return json.loads(value) if isinstance(value, str) else value
    except (TypeError, ValueError):
        return default


def _redact_document(value, depth: int = 0):
    if depth > 4:
        return "[DEPTH_LIMIT]"
    if isinstance(value, dict):
        return {_identifier(k, 80): _redact_document(v, depth + 1) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_document(v, depth + 1) for v in value[:200]]
    if isinstance(value, str):
        return _clean(value, 2000)
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return _clean(value, 500)


def _fingerprint(*parts) -> str:
    return hashlib.sha256("|".join(str(p) for p in parts).encode("utf-8")).hexdigest()[:16]


def _columns(con, table: str) -> set[str]:
    if table not in P28_TABLES:
        return set()
    return {r["name"] for r in db.rows(con, f"PRAGMA table_info({table})")}


def _table_exists(con, table: str) -> bool:
    return db.one(con, "SELECT name FROM sqlite_master WHERE type='table' AND name=?", (table,)) is not None


def _settings(con) -> dict:
    values = {}
    for row in db.rows(con, "SELECT key,value_text FROM p28_settings"):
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


def _flags() -> dict:
    return {name: _config_flag(name) for name in DISABLED_FLAGS}


def _require_reason(reason) -> str:
    text = str(reason or "").strip()
    if not text:
        raise ValueError("Begründung ist erforderlich")
    return text[:500]


def _check_injection(con, text, actor, source: str) -> list[str]:
    flags = ai.check_injection(text)
    if isinstance(flags, dict):
        flags = list(flags.get("flags", []))
    flags = [str(f)[:80] for f in (flags or [])]
    if flags:
        ai.record_injection(con, source[:80], flags, "block",
                            detail=redact(text, 300), actor=str(actor)[:120])
        con.commit()
        raise ValueError("Prompt-Injection erkannt; Verarbeitung abgelehnt und auditiert")
    return flags


def _insert_core(con, table: str, values: dict) -> str:
    columns = _columns(con, table)
    payload = {k: v for k, v in values.items() if k in columns}
    if not payload:
        raise ValueError("Ungültige Systementität")
    uid_field = ENTITY_SPECS.get(table, ("", ""))[0]
    uid = str(values.get(uid_field, ""))[:180]
    con.execute(
        f"INSERT INTO {table}({','.join(payload)}) VALUES({','.join('?' for _ in payload)})",
        tuple(payload[k] for k in payload))
    return uid


def _update_core(con, table: str, where_col: str, uid: str, values: dict) -> None:
    columns = _columns(con, table)
    payload = {k: v for k, v in values.items() if k in columns and k != where_col}
    if not payload or where_col not in columns:
        return
    con.execute(
        f"UPDATE {table} SET {','.join(n + '=?' for n in payload)} WHERE {where_col}=?",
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
    uid = "ARCHSEC-AUD-" + _fingerprint(action, entity_id, db.now(), secrets.token_hex(8)).upper()
    _insert_core(con, "p28_audit", {
        "audit_uid": uid, "title": str(action)[:80], "status": "recorded",
        "action": str(action)[:80], "entity": str(entity)[:120],
        "entity_id": str(entity_id)[:160], "actor": str(actor)[:120],
        "details": detail, "reason": redact(reason, 500),
        "source_ref": str(object_uid or entity_id)[:160], "created_at": db.now(),
        "updated_at": db.now(),
    })


# ---------------------------------------------------------------------------
# Einstellungen, harte Grenzen, Audit, Health
# ---------------------------------------------------------------------------
def settings(con) -> dict:
    return _limited(con, "p28_settings", 200)


def update_settings(con, updates: dict, reason: str, actor, client_ip, actor_id=None) -> dict:
    _require_reason(reason)
    changes = {}
    for key, value in dict(updates or {}).items():
        name = str(key).strip()
        if name in LOCKED_SETTINGS:
            raise ValueError("Hart deaktivierte Einstellung darf nicht geändert werden")
        if name not in ALLOWED_SETTINGS:
            raise ValueError("Unbekannte Einstellung")
        if not isinstance(value, (int, float)) or isinstance(value, bool):
            raise ValueError("Einstellungswert muss numerisch sein")
        changes[name] = float(value)
    if not changes:
        raise ValueError("Keine Einstellungen übermittelt")
    old = {k: _settings(con).get(k) for k in changes}
    for key, value in changes.items():
        con.execute("UPDATE p28_settings SET value_text=?,updated_at=? WHERE key=?",
                    (str(value), db.now(), key))
    audit_change(con, actor, client_ip, "archsec_settings_updated", "p28_settings",
                 ",".join(sorted(changes)), old, changes, reason, actor_id=actor_id)
    return {"updated": sorted(changes), "locked": sorted(LOCKED_SETTINGS)}


def hard_boundaries(con) -> dict:
    flags = _flags()
    return {
        "flags": flags,
        "all_disabled": all(value is False for value in flags.values()),
        "locked_settings": sorted(LOCKED_SETTINGS),
        "connector_default": "prepared_unverified",
        "network_access": False,
        "live_discovery": False,
        "external_provider": False,
        "external_ai": False,
        "auto_change": False,
        "auto_sanction": False,
        "note": ("P28 referenziert fremde Module nur über UIDs. Es gibt keine externen Feeds, "
                 "keine Live-Discovery, keine externe KI, keine automatischen Architekturänderungen "
                 "und keine automatischen Sanktionen. Fehlende Daten sind missing."),
    }


def audit_events(con, limit: int = 200) -> dict:
    return _limited(con, "p28_audit", limit)


def health(con) -> dict:
    boundary = hard_boundaries(con)
    return {
        "status": "ok", "schema_version": db.SCHEMA_VERSION, "tables": len(P28_TABLES),
        "network_access": False, "external_provider": False, "live_discovery": False,
        "flags": boundary["flags"], "data_stand": db.now(),
        "note": "Lokales Modul ohne externe Integrationen; keine Produktivwirkung.",
    }


# ---------------------------------------------------------------------------
# Quellen, Connectoren und lokale Importe
# ---------------------------------------------------------------------------
def sources(con, limit: int = 200) -> dict:
    return _limited(con, "p28_sources", limit)


def connectors(con, limit: int = 200) -> dict:
    return _limited(con, "p28_connectors", limit)


def connector_tests(con, limit: int = 200) -> dict:
    return _limited(con, "p28_connector_tests", limit)


def connector_test(con, test_uid: str, limit: int = 200) -> dict:
    row = db.one(con, "SELECT * FROM p28_connector_tests WHERE test_uid=?", (test_uid,))
    if not row:
        raise LookupError("Test nicht gefunden")
    return dict(row)


def prepare_connector(con, kind: str, provider: str, account_ref: str, auth_mode: str,
                      endpoint_hint: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    _require_reason(reason)
    if kind not in CONNECTOR_KINDS:
        raise ValueError("Unbekannter Connector-Typ")
    uid = "ARCHSEC-CON-" + _fingerprint(kind, provider, account_ref, db.now(),
                                        secrets.token_hex(4)).upper()
    _insert_core(con, "p28_connectors", {
        "connector_uid": uid, "title": _clean(f"{kind}: {provider}", 160),
        "status": "prepared_unverified", "kind": str(kind)[:40],
        "source_module": "P28", "source_ref": _clean(account_ref, 200),
        "scope": _clean(auth_mode, 80), "target_uid": _clean(endpoint_hint, 200),
        "credential_ref": "[REDACTED]", "enabled": 0, "verified": 0,
        "network_calls": 0, "health": "unverified", "provider": _clean(provider, 80),
        "reason": redact(reason, 500), "created_by": str(actor)[:120],
        "created_at": db.now(), "updated_at": db.now(),
    })
    audit_change(con, actor, client_ip, "archsec_connector_prepared", "p28_connectors", uid,
                 {}, {"status": "prepared_unverified", "kind": kind}, reason,
                 actor_id=actor_id, object_uid=uid)
    return {"connector_uid": uid, "status": "prepared_unverified", "enabled": 0,
            "verified": 0, "network_calls": 0, "credential_ref": "[REDACTED]"}


def _connector_status(con, uid: str, action: str, reason: str, actor, client_ip,
                      actor_id=None) -> dict:
    _require_reason(reason)
    row = db.one(con, "SELECT * FROM p28_connectors WHERE connector_uid=?", (uid,))
    if not row:
        raise LookupError("Connector nicht gefunden")
    test_uid = "ARCHSEC-TST-" + _fingerprint(uid, action, db.now(), secrets.token_hex(4)).upper()
    _insert_core(con, "p28_connector_tests", {
        "test_uid": test_uid, "connector_uid": uid, "parent_uid": uid,
        "title": "Lokale Statusdokumentation", "status": "documented",
        "result": "not_verified", "checked": 0, "network_calls": 0,
        "source_module": "P28", "source_ref": uid, "reason": redact(reason, 500),
        "created_by": str(actor)[:120], "created_at": db.now(), "updated_at": db.now(),
    })
    audit_change(con, actor, client_ip, action, "p28_connector_tests", test_uid, {},
                 {"connector_uid": uid, "checked": 0, "network_calls": 0}, reason,
                 actor_id=actor_id, object_uid=uid)
    return {"test_uid": test_uid, "connector_uid": uid, "checked": False,
            "verified": False, "network_calls": 0, "result": "not_verified"}


def test_connector(con, connector_uid: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    return _connector_status(con, connector_uid, "archsec_connector_checked", reason,
                             actor, client_ip, actor_id)


def retry_connector(con, connector_uid: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    return _connector_status(con, connector_uid, "archsec_connector_retried", reason,
                             actor, client_ip, actor_id)


def import_document(con, document, source: str, source_ref: str, reason: str,
                    actor, client_ip, actor_id=None) -> dict:
    _require_reason(reason)
    if not isinstance(document, dict):
        raise ValueError("Dokument muss ein Objekt sein")
    _check_injection(con, json.dumps(document, ensure_ascii=False, sort_keys=True,
                                     default=str), actor, "archsec_import")
    safe = _redact_document(document)
    uid = "ARCHSEC-SRC-" + _fingerprint(source, source_ref, json.dumps(safe, ensure_ascii=False,
                                                                       sort_keys=True, default=str),
                                        db.now(), secrets.token_hex(4)).upper()
    _insert_core(con, "p28_sources", {
        "source_uid": uid, "title": _clean(source, 160), "status": "documented",
        "source_type": "local_document", "source_module": "P28",
        "source_ref": _clean(source_ref, 200),
        "details": json.dumps(safe, ensure_ascii=False, sort_keys=True, default=str),
        "value": None, "value_kind": "missing", "data_available": 0,
        "data_quality": "unknown",
        "limitations": json.dumps(["Nur lokal dokumentiert", "Keine externe Verifikation"],
                                  ensure_ascii=False),
        "reason": redact(reason, 500), "created_by": str(actor)[:120],
        "created_at": db.now(), "updated_at": db.now(),
    })
    audit_change(con, actor, client_ip, "archsec_document_imported", "p28_sources", uid, {},
                 {"created": uid, "source": redact(source, 80)}, reason,
                 actor_id=actor_id, object_uid=uid)
    return {"created": {"source_uid": uid}, "status": "documented", "network_calls": 0}


# ---------------------------------------------------------------------------
# Generische, sichere Entitäten
# ---------------------------------------------------------------------------
def _resolve(table: str, data: dict, allowed: set[str]) -> dict:
    uid_field, prefix = ENTITY_SPECS[table]
    values = {}
    for key, value in dict(data or {}).items():
        name = _identifier(key, 120)
        if name in allowed and name not in {uid_field, "id"}:
            values[name] = (_clean(value, 2000) if isinstance(value, str)
                            else _redact_document(value, 1)
                            if isinstance(value, (dict, list)) else value)
    for key in JSON_TEXT_KEYS:
        if key in values and not isinstance(values[key], str):
            values[key] = json.dumps(values[key], ensure_ascii=False, sort_keys=True,
                                     default=str)
    values[uid_field] = prefix + _fingerprint(
        table, json.dumps(values, ensure_ascii=False, sort_keys=True, default=str),
        db.now(), secrets.token_hex(4)).upper()
    values.setdefault("title", _clean(table, 200))
    values.setdefault("status", "active")
    values.setdefault("value", None)
    values.setdefault("value_kind", "missing")
    values.setdefault("data_available", 0)
    values["created_at"] = db.now()
    values["updated_at"] = db.now()
    if table == "p28_connectors":
        values.update({"status": "prepared_unverified", "enabled": 0, "verified": 0,
                       "network_calls": 0, "credential_ref": "[REDACTED]"})
    if table == "p28_flag_state":
        values.update({"flag_name": _clean(values.get("flag_name", "unknown"), 80),
                       "status": "enforced", "locked": 1, "value_text": "False",
                       "value_kind": "missing", "data_available": 0})
    if table == "p28_reviews":
        values.setdefault("review_status", "documented")
    return values


def create_entity(con, table: str, data: dict, reason: str, actor, client_ip,
                  actor_id=None) -> dict:
    _require_reason(reason)
    if table not in ENTITY_SPECS or table not in P28_TABLES:
        raise ValueError("Entität nicht beschreibbar")
    _check_injection(con, json.dumps(_redact_document(data), ensure_ascii=False,
                                     sort_keys=True, default=str), actor, "archsec_entity_create")
    allowed = _columns(con, table)
    values = {k: v for k, v in _resolve(table, data, allowed).items() if k in allowed}
    uid_field = ENTITY_SPECS[table][0]
    parent_col = db.one(con, "SELECT name FROM pragma_table_info(?) WHERE name='parent_uid'",
                        (table,))
    if parent_col and values.get("parent_uid"):
        parent = str(values["parent_uid"])
        parent_table = next((pt for t, _, pt, _ in db._P28_TABLE_SPECS if t == table), None)
        if parent_table:
            uid_col = ENTITY_SPECS[parent_table][0]
            if not db.one(con, f"SELECT {uid_col} AS v FROM {parent_table} WHERE {uid_col}=?",
                          (parent,)):
                raise ValueError("Elternentität nicht gefunden")
    values["created_by"] = str(actor)[:120]
    _insert_core(con, table, values)
    audit_change(con, actor, client_ip, "archsec_entity_created", table, values[uid_field],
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
        raise LookupError("Entität nicht gefunden")
    allowed = _columns(con, table)
    values = {}
    for key, value in dict(updates or {}).items():
        name = _identifier(key, 120)
        if name in allowed and name not in {uid_field, "parent_uid", "created_at", "created_by",
                                             "id", "enabled", "verified", "locked",
                                             "network_calls", "credential_ref"}:
            values[name] = (_clean(value, 2000) if isinstance(value, str)
                            else _redact_document(value, 1)
                            if isinstance(value, (dict, list)) else value)
    for key in JSON_TEXT_KEYS:
        if key in values and not isinstance(values[key], str):
            values[key] = json.dumps(values[key], ensure_ascii=False, sort_keys=True,
                                     default=str)
    if not values:
        raise ValueError("Keine änderbaren Felder übermittelt")
    if table == "p28_flag_state":
        raise ValueError("Hart deaktivierte Flags sind nicht änderbar")
    values["updated_at"] = db.now()
    old = {k: row[k] for k in values if k in row.keys()}
    _update_core(con, table, uid_field, uid, values)
    audit_change(con, actor, client_ip, "archsec_entity_updated", table, uid, old, values,
                 reason, actor_id=actor_id, object_uid=uid)
    return {"uid": uid, "updated": sorted(values)}


def entities(con, table: str, limit: int = 200) -> dict:
    return _limited(con, table, limit)


# ---------------------------------------------------------------------------
# Lokale, deterministische Kategorien – missing statt erfundener Werte
# ---------------------------------------------------------------------------
def _count(con, table: str, where: str = "", args=()) -> int:
    if not _table_exists(con, table):
        return 0
    sql = f"SELECT COUNT(*) AS n FROM {table}" + (f" WHERE {where}" if where else "")
    return int(db.one(con, sql, args)["n"])


def _latest_value(con, table: str, uid_col: str, column: str = "value"):
    if not _table_exists(con, table):
        return None
    row = db.one(con, f"SELECT {column} AS v FROM {table} ORDER BY id DESC LIMIT 1")
    return row["v"] if row else None


def _metric(uid: str, value, table: str, fields: str, period: str = "current",
            limitations=()) -> dict:
    missing = value is None
    return {
        "metric_uid": uid, "value": None if missing else value,
        "value_kind": "missing" if missing else "measured",
        "data_available": 0 if missing else 1,
        "data_quality": "missing" if missing else "documented",
        "sources": [{"module": "P28", "table": table, "fields": fields}],
        "limitations": list(limitations) or (["Keine lokalen Daten vorhanden"] if missing else
                                             ["Nur lokal dokumentierte Daten"]),
        "measurement_period": period,
    }


def _bundle(category: str, items: list[dict], note: str = "") -> dict:
    return {"category": category, "items": items,
            "missing_metrics": [i["metric_uid"] for i in items if i["value_kind"] == "missing"],
            "note": note or "Nur lokal dokumentierte Architekturdaten; fehlende Werte sind missing."}


def _documented_metric(con, uid: str, table: str, where: str = "", args=()) -> dict:
    if _count(con, table) == 0:
        return _metric(uid, None, table, "COUNT(*)")
    value = _count(con, table, where, args)
    return _metric(uid, value, table, "COUNT(*)")


def posture_category(con) -> dict:
    value = _latest_value(con, "p28_posture_scores", "score_uid")
    item = _metric("posture_score", value, "p28_posture_scores", "value,value_kind,details")
    return _bundle("Posture", [item],
                   "Lokal deterministische Bewertung; ohne Dokumentation missing.")


def category(con, name: str) -> dict:
    if name == "posture":
        return posture_category(con)
    if name == "overview":
        return overview(con)
    if name == "metrics":
        return _bundle("Metrics", _limited(con, "p28_metrics", 200)["items"])
    if name == "baseline":
        return _bundle("Baseline", _limited(con, "p28_baselines", 200)["items"],
                       "Baselines sind Dokumentationen, keine Messwerte.")
    table = CATEGORY_TABLES.get(name)
    if not table:
        raise ValueError("Unbekannte Kategorie")
    uid = CATEGORY_METRIC.get(name)
    note = ("Nur lokale UID-Referenzen; P18/P19/P22/P24/P11/P12/P8 bleiben Owner."
            if name == "references" else "")
    if uid:
        item = _documented_metric(con, uid, table,
                                  "status='open'" if name in {"exceptions", "risks"} else "")
        return _bundle(name, [item], note)
    return {"category": name, "items": _limited(con, table, 200)["items"],
            "note": note or "Nur lokal dokumentierte Daten; keine externen Quellen."}


def overview(con) -> dict:
    return {
        "schema_version": db.SCHEMA_VERSION, "p28_tables": len(P28_TABLES),
        "views": len(VIEW_IDS), "report_types": len(REPORT_TYPES),
        "permissions": 21, "hard_disabled_flags": len(DISABLED_FLAGS),
        "components": _count(con, "p28_components"),
        "zones": _count(con, "p28_trust_zones"),
        "flows": _count(con, "p28_data_flows"),
        "reviews": _count(con, "p28_reviews"),
        "risks_open": _count(con, "p28_architecture_risks", "status='open'"),
        "posture": _latest_value(con, "p28_posture_scores", "score_uid"),
        "note": ("P28 ist eine Neuspezifikation ohne historische Planung. Alle Werte stammen "
                 "aus lokaler Dokumentation; fehlende Daten sind missing."),
    }


# ---------------------------------------------------------------------------
# Detailpfade und Mutationen
# ---------------------------------------------------------------------------
def decision_options(con, decision_uid: str, limit: int = 200) -> dict:
    if not db.one(con, "SELECT decision_uid FROM p28_decisions WHERE decision_uid=?",
                  (decision_uid,)):
        raise LookupError("Entscheidung nicht gefunden")
    return _limited(con, "p28_decision_options", limit)


def review_findings(con, review_uid: str, limit: int = 200) -> dict:
    if not db.one(con, "SELECT review_uid FROM p28_reviews WHERE review_uid=?", (review_uid,)):
        raise LookupError("Review nicht gefunden")
    return _limited(con, "p28_review_findings", limit)


def exception_conditions(con, exception_uid: str, limit: int = 200) -> dict:
    if not db.one(con, "SELECT exception_uid FROM p28_exceptions WHERE exception_uid=?",
                  (exception_uid,)):
        raise LookupError("Ausnahme nicht gefunden")
    return _limited(con, "p28_exception_conditions", limit)


def risk_treatments(con, risk_uid: str, limit: int = 200) -> dict:
    if not db.one(con, "SELECT risk_uid FROM p28_architecture_risks WHERE risk_uid=?", (risk_uid,)):
        raise LookupError("Risiko nicht gefunden")
    return _limited(con, "p28_risk_treatments", limit)


def change_impacts(con, change_uid: str, limit: int = 200) -> dict:
    if not db.one(con, "SELECT change_uid FROM p28_changes WHERE change_uid=?", (change_uid,)):
        raise LookupError("Änderung nicht gefunden")
    return _limited(con, "p28_change_impacts", limit)


def posture_inputs(con) -> dict:
    """Rein lokale, deterministische Eingangsgrößen der Posture-Bewertung."""
    return {
        "components": _count(con, "p28_components"),
        "boundaries": _count(con, "p28_zone_boundaries"),
        "flows": _count(con, "p28_data_flows"),
        "controls": _count(con, "p28_controls"),
        "reviews": _count(con, "p28_reviews"),
        "evidence_links": _count(con, "p28_evidence_links"),
        "open_exceptions": _count(con, "p28_exceptions", "status='open'"),
        "open_risks": _count(con, "p28_architecture_risks", "status='open'"),
        "treatments": _count(con, "p28_risk_treatments"),
    }


def _posture_score(inputs: dict) -> float | None:
    documented = sum(int(inputs.get(k, 0)) for k in
                     ("components", "boundaries", "flows", "controls", "reviews",
                      "evidence_links"))
    if documented == 0:
        return None
    score = 40
    score += min(20, 4 * int(inputs.get("boundaries", 0)))
    score += min(10, 2 * int(inputs.get("flows", 0)))
    score += min(10, 2 * int(inputs.get("controls", 0)))
    score += min(10, 2 * int(inputs.get("evidence_links", 0)))
    score -= min(15, 3 * int(inputs.get("open_exceptions", 0)))
    score -= min(15, 3 * int(inputs.get("open_risks", 0)))
    score += min(10, 2 * int(inputs.get("treatments", 0)))
    return float(max(0, min(100, score)))


def assess_posture(con, reason: str, actor, client_ip, actor_id=None) -> dict:
    _require_reason(reason)
    inputs = posture_inputs(con)
    score = _posture_score(inputs)
    uid = "ARCHSEC-PSC-" + _fingerprint(json.dumps(inputs, sort_keys=True), db.now(),
                                        secrets.token_hex(4)).upper()
    _insert_core(con, "p28_posture_scores", {
        "score_uid": uid, "title": "Lokale Architektur-Posture", "status": "assessed",
        "value": score, "value_kind": "missing" if score is None else "measured",
        "data_available": 0 if score is None else 1,
        "data_quality": "missing" if score is None else "documented",
        "details": json.dumps({"inputs": inputs, "method": "local_deterministic_v1"},
                              ensure_ascii=False, sort_keys=True),
        "source_module": "P28", "source_ref": "p28_local_documents",
        "limitations": json.dumps(["Keine externen Daten", "Keine automatische Änderung"],
                                  ensure_ascii=False),
        "reason": redact(reason, 500), "created_by": str(actor)[:120],
        "created_at": db.now(), "updated_at": db.now(),
    })
    history_uid = "ARCHSEC-PHS-" + _fingerprint(uid, db.now(), secrets.token_hex(4)).upper()
    _insert_core(con, "p28_posture_history", {
        "history_uid": history_uid, "parent_uid": uid, "score_uid": uid,
        "title": "Posture-Historie", "status": "recorded",
        "value": score, "value_kind": "missing" if score is None else "measured",
        "data_available": 0 if score is None else 1,
        "details": json.dumps({"inputs": inputs}, ensure_ascii=False, sort_keys=True),
        "reason": redact(reason, 500), "created_by": str(actor)[:120],
        "created_at": db.now(), "updated_at": db.now(),
    })
    audit_change(con, actor, client_ip, "archsec_posture_assessed", "p28_posture_scores", uid,
                 {}, {"value": score, "inputs": inputs}, reason, actor_id=actor_id,
                 object_uid=uid)
    return {"score_uid": uid, "value": score,
            "value_kind": "missing" if score is None else "measured",
            "data_available": 0 if score is None else 1, "method": "local_deterministic_v1",
            "inputs": inputs}


def decide_approval(con, approval_uid: str, decision: str, reason: str, actor,
                    actor_id, client_ip) -> dict:
    _require_reason(reason)
    if decision not in {"approved", "rejected"}:
        raise ValueError("Ungültige Freigabeentscheidung")
    row = db.one(con, "SELECT * FROM p28_approvals WHERE approval_uid=?", (approval_uid,))
    if not row:
        raise LookupError("Freigabe nicht gefunden")
    if row["status"] in {"approved", "rejected"}:
        raise ValueError("Freigabe wurde bereits entschieden")
    old = {"status": row["status"], "approver": row["approver"]}
    con.execute("UPDATE p28_approvals SET status=?,approver=?,updated_at=? WHERE approval_uid=?",
                (decision, str(actor)[:120], db.now(), approval_uid))
    audit_change(con, actor, client_ip, "archsec_approval_decided", "p28_approvals",
                 approval_uid, old, {"status": decision, "approver": str(actor)[:120]},
                 reason, actor_id=actor_id, object_uid=approval_uid)
    return {"approval_uid": approval_uid, "status": decision,
            "automatic_change": False, "note": "Freigabe dokumentiert; keine automatische Wirkung."}


def recalculate(con, reason: str, actor, client_ip, actor_id=None) -> dict:
    """Deterministische lokale Neuberechnung versionierter Datenpunkte und Snapshots."""
    _require_reason(reason)
    targets = (
        ("components_documented", "p28_components"),
        ("zones_documented", "p28_trust_zones"),
        ("boundaries_documented", "p28_zone_boundaries"),
        ("flows_documented", "p28_data_flows"),
        ("controls_mapped", "p28_control_mappings"),
        ("decisions_recorded", "p28_decisions"),
        ("reviews_completed", "p28_reviews"),
        ("exceptions_open", "p28_exceptions"),
        ("architecture_risks_open", "p28_architecture_risks"),
        ("evidence_links", "p28_evidence_links"),
    )
    points = []
    for metric_uid, table in targets:
        value = _count(con, table, "status='open'" if metric_uid in
                       {"exceptions_open", "architecture_risks_open"} else "")
        item = _metric(metric_uid, value if value else None, table, "COUNT(*)")
        point_uid = "ARCHSEC-DP-" + _fingerprint(metric_uid, item["value_kind"],
                                                 item["value"], db.now(),
                                                 secrets.token_hex(4)).upper()
        _insert_core(con, "p28_data_points", {
            "point_uid": point_uid, "title": metric_uid, "status": "recorded",
            "metric_uid": metric_uid, "value": item["value"],
            "value_kind": item["value_kind"], "data_available": item["data_available"],
            "data_quality": item["data_quality"],
            "sources": json.dumps(item["sources"], ensure_ascii=False),
            "limitations": json.dumps(item["limitations"], ensure_ascii=False),
            "period_from": "", "period_to": "", "reason": redact(reason, 500),
            "created_by": str(actor)[:120], "created_at": db.now(), "updated_at": db.now(),
        })
        points.append(point_uid)
    snapshot_uid = "ARCHSEC-SNP-" + _fingerprint("|".join(points), db.now(),
                                                secrets.token_hex(4)).upper()
    posture_value = _latest_value(con, "p28_posture_scores", "score_uid")
    _insert_core(con, "p28_snapshots", {
        "snapshot_uid": snapshot_uid, "title": "Lokale Architektur-Snapshot",
        "status": "recorded", "value": posture_value,
        "value_kind": "missing" if posture_value is None else "measured",
        "data_available": 0 if posture_value is None else 1,
        "details": json.dumps({"points": points, "method": "local_deterministic_v1"},
                              ensure_ascii=False, sort_keys=True),
        "reason": redact(reason, 500), "created_by": str(actor)[:120],
        "created_at": db.now(), "updated_at": db.now(),
    })
    audit_change(con, actor, client_ip, "archsec_recalculated", "p28_snapshots",
                 snapshot_uid, {}, {"data_points": len(points)}, reason, actor_id=actor_id,
                 object_uid=snapshot_uid)
    return {"snapshot_uid": snapshot_uid, "data_points": len(points), "method": "local_deterministic_v1"}


def analysis(con, question: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    """Lokal deterministische Auswertung dokumentierter Fakten, ohne externe KI."""
    _require_reason(reason)
    _check_injection(con, question, actor, "archsec_analysis")
    inputs = posture_inputs(con)
    lines = [f"{k}: {v}" for k, v in sorted(inputs.items())]
    answer = ("Lokale Architekturdokumentation: " + "; ".join(lines) +
              ". Bewertung ausschließlich aus dokumentierten Fakten.")
    uid = "ARCHSEC-ANL-" + _fingerprint(question, db.now(), secrets.token_hex(4)).upper()
    _insert_core(con, "p28_analysis", {
        "analysis_uid": uid, "title": "Lokale Architekturanalyse", "status": "completed",
        "question": _clean(question, 1000), "answer": _clean(answer, 2000),
        "mode": "local_deterministic", "provider_status": "no_external_provider",
        "citations": json.dumps([{"module": "P28", "table": "p28_local_documents"}],
                                ensure_ascii=False),
        "uncertainties": json.dumps(["Keine externen Quellen", "Nur dokumentierte Fakten"],
                                    ensure_ascii=False),
        "reason": redact(reason, 500), "created_by": str(actor)[:120],
        "created_at": db.now(), "updated_at": db.now(),
    })
    audit_change(con, actor, client_ip, "archsec_analysis_requested", "p28_analysis", uid,
                 {}, {"question": redact(question, 120)}, reason, actor_id=actor_id,
                 object_uid=uid)
    return {"analysis_uid": uid, "mode": "local_deterministic",
            "provider_status": "no_external_provider", "answer": answer,
            "citations": [{"module": "P28", "table": "p28_local_documents"}],
            "uncertainties": ["Keine externen Quellen", "Nur dokumentierte Fakten"]}


# ---------------------------------------------------------------------------
# Berichte und Exporte
# ---------------------------------------------------------------------------
def report_catalog() -> dict:
    return {"items": [{"type": key, "description": value} for key, value in REPORT_TYPES.items()]}


def reports(con, limit: int = 200) -> dict:
    return _limited(con, "p28_reports", limit)


def export_audit(con, limit: int = 200) -> dict:
    return _limited(con, "p28_export_audit", limit)


_REPORT_CATEGORIES = {
    "inventory_register": ("inventory", "component_links", "references"),
    "trust_boundary_review": ("zones", "boundaries", "boundary_controls"),
    "data_flow_map": ("data_flows", "flow_steps"),
    "control_coverage": ("controls", "control_mappings"),
    "adr_register": ("decisions", "decision_options"),
    "review_findings": ("reviews", "review_findings"),
    "exception_register": ("exceptions", "exception_conditions"),
    "architecture_risk": ("risks", "risk_treatments"),
    "posture_summary": ("posture", "posture_history"),
    "change_history": ("changes", "change_impacts"),
    "executive_architecture_brief": ("overview", "posture", "risks", "gaps"),
}


def _report_rows(con, report_type: str) -> tuple[list[dict], str]:
    if report_type not in _REPORT_CATEGORIES:
        raise ValueError("Unbekannter Berichtstyp")
    rows = []
    for name in _REPORT_CATEGORIES[report_type]:
        data = category(con, name)
        for item in data.get("items", []):
            rows.append({"category": name, **{k: v for k, v in item.items()
                                              if k in {"metric_uid", "value", "value_kind",
                                                       "data_available", "data_quality",
                                                       "measurement_period", "title", "status",
                                                       "limitations"}}})
    if not rows:
        rows = [{"category": "missing", "metric_uid": "keine_lokalen_daten",
                 "value": None, "value_kind": "missing", "data_available": 0,
                 "data_quality": "unknown", "measurement_period": "current",
                 "limitations": ["Keine lokalen Architekturdaten dokumentiert"]}]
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
    limit = _int_setting(con, "archsec.report.max_rows",
                         getattr(config, "ARCHSEC_MAX_REPORT_ROWS", 5000))
    rows = rows[:max(1, min(int(limit), 5000))]
    meta = {
        "report_type": report_type, "period_from": redact(period_from, 40),
        "period_to": redact(period_to, 40), "generated_at": db.now(),
        "data_stand": db.now(), "method": method,
        "sources": ["p28_local_db", "read_only_local_uid_references"],
        "note": ("Nur lokale Architekturdokumentation; fehlende Werte sind missing; "
                 "keine externen Provider und keine automatischen Änderungen."),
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
        content = _pdf("P28 " + report_type, rows, meta)
        media = "application/pdf"
    uid = "ARCHSEC-RPT-" + _fingerprint(report_type, fmt, db.now(), secrets.token_hex(4)).upper()
    _insert_core(con, "p28_reports", {
        "report_uid": uid, "title": report_type, "status": "generated",
        "report_type": report_type, "format": fmt, "period_from": redact(period_from, 40),
        "period_to": redact(period_to, 40), "method": method,
        "sources": json.dumps(meta["sources"], ensure_ascii=False),
        "data_stand": meta["data_stand"], "rows": len(rows), "bytes": len(content),
        "reason": redact(reason, 500), "created_by": str(actor)[:120],
        "created_at": db.now(), "updated_at": db.now(),
    })
    _insert_core(con, "p28_export_audit", {
        "export_uid": uid, "title": "Exportprotokoll", "status": "documented",
        "report_uid": uid, "format": fmt, "rows": len(rows), "bytes": len(content),
        "client_ip": str(client_ip)[:80], "reason": redact(reason, 500),
        "created_by": str(actor)[:120], "created_at": db.now(), "updated_at": db.now(),
    })
    audit_change(con, actor, client_ip, "archsec_report_generated", "p28_reports", uid,
                 {}, {"report_type": report_type, "format": fmt, "rows": len(rows)},
                 reason, actor_id=actor_id, object_uid=uid)
    return content, media, uid
