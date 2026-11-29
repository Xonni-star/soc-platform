"""P29 – Supply Chain Risk Center (ausdrückliche Neuspezifikation).

P29 ist ein rein lokales, auditierbares Dokumentationsmodul für Lieferanten,
Produkte, Komponenten, Abhängigkeiten, Artefakt-Hashes, lokal deklarierte
Komponentenlisten (nicht verifizierte SBOM-Äquivalente), Zugriffsreferenzen,
Risiken, Incidents, Reviews, Ausnahmen und Posture. Es übernimmt keine Ownership
für P18/P19/P25/P27/P17/P11/P12: fremde Module werden ausschließlich über
UID-Zeichenketten referenziert. P8-Schwachstellen und P17-Artefakte werden nicht
dupliziert.

Historisch existierte keine P29-Implementierung; dieses Modul ist eine bewusste
Neuspezifikation im Stil von P28/P30/P31. Es gibt keinen Netzwerkzugriff, keine
externen Feeds, keine Signaturprüfung, keine Provenance-Verifikation, keine
automatischen Sanktionen, keine automatische Patch-Empfehlung und keine externe
KI. Externe Dinge bleiben ``prepared_unverified``. Fehlende Daten werden immer
als ``value=None``, ``value_kind='missing'`` und ``data_available=0`` ausgewiesen.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import textwrap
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
    "supply.spec.max_bytes", "supply.max_items", "supply.report.max_rows",
    "supply.inline.max_chars", "supply.trend.window_days",
    "supply.risk.threshold",
}
LOCKED_SETTINGS = {
    "supply.external_feed_enabled", "supply.signature_verification_enabled",
    "supply.provenance_verification_enabled", "supply.auto_sanction_enabled",
    "supply.auto_patch_recommendation_enabled", "supply.outbound_network_enabled",
}
DISABLED_FLAGS = (
    "SUPPLY_EXTERNAL_FEED_ENABLED", "SUPPLY_SIGNATURE_VERIFICATION_ENABLED",
    "SUPPLY_PROVENANCE_VERIFICATION_ENABLED", "SUPPLY_AUTO_SANCTION_ENABLED",
    "SUPPLY_AUTO_PATCH_RECOMMENDATION_ENABLED", "SUPPLY_OUTBOUND_NETWORK_ENABLED",
)

REPORT_TYPES = {
    "supplier_register": "Lieferanteninventar mit lokalen Bewertungen und UID-Referenzen.",
    "product_component_inventory": "Produkte und dokumentierte Komponenten ohne Ownership-Übernahme.",
    "dependency_map": "Lokale Abhängigkeitsrelationen als auditierbare Tabelle.",
    "artifact_hash_register": "Artefakt-Hashreferenzen ohne Signatur- oder Provenance-Verifikation.",
    "declaration_register": "Lokal deklarierte Komponentenlisten (nicht verifizierte SBOM-Äquivalente).",
    "access_reference_review": "Third-Party-Zugriffsreferenzen auf P19 ohne Rechteänderung.",
    "supplier_risk_register": "Lokale deterministische Lieferkettenrisiken und Behandlungen.",
    "incident_register": "Dokumentierte Lieferanten-/Komponentenincidents.",
    "review_findings": "Reviewfeststellungen ausschließlich aus lokaler Dokumentation.",
    "exception_register": "Ausnahmen mit Bedingungen und Ablaufdatum.",
    "executive_supply_brief": "Managementbriefing mit Risikoposture und Limitierungen.",
}
REPORT_DESCRIPTIONS = REPORT_TYPES

VIEW_IDS = (
    "supply-command-center", "supply-sources", "supply-connectors",
    "supply-connector-tests", "supply-suppliers", "supply-products",
    "supply-components", "supply-dependencies", "supply-artifacts",
    "supply-declarations", "supply-access-references", "supply-risks",
    "supply-incidents", "supply-reviews", "supply-exceptions", "supply-posture",
    "supply-evidence", "supply-changes", "supply-references", "supply-search",
    "supply-reports", "supply-audit", "supply-settings", "supply-export",
)

P29_TABLES = (
    "p29_settings", "p29_audit", "p29_sources", "p29_connectors",
    "p29_connector_tests", "p29_approvals", "p29_references",
    "p29_suppliers", "p29_supplier_assessments", "p29_products",
    "p29_components", "p29_dependencies", "p29_artifacts", "p29_artifact_hashes",
    "p29_declarations", "p29_declaration_items", "p29_access_refs",
    "p29_risks", "p29_risk_treatments", "p29_incidents", "p29_incident_impacts",
    "p29_reviews", "p29_review_findings", "p29_exceptions",
    "p29_exception_conditions", "p29_posture_scores", "p29_posture_history",
    "p29_evidence_refs", "p29_evidence_links", "p29_changes", "p29_change_impacts",
    "p29_gaps", "p29_objectives", "p29_initiatives", "p29_metrics",
    "p29_data_points", "p29_snapshots", "p29_baselines", "p29_analysis",
    "p29_flag_state", "p29_notifications", "p29_reports", "p29_export_audit",
)

_UID_FIELDS = {
    "p29_settings": "setting_uid", "p29_audit": "audit_uid",
    "p29_sources": "source_uid", "p29_connectors": "connector_uid",
    "p29_connector_tests": "test_uid", "p29_approvals": "approval_uid",
    "p29_references": "reference_uid", "p29_suppliers": "supplier_uid",
    "p29_supplier_assessments": "assessment_uid", "p29_products": "product_uid",
    "p29_components": "component_uid", "p29_dependencies": "dependency_uid",
    "p29_artifacts": "artifact_uid", "p29_artifact_hashes": "hash_uid",
    "p29_declarations": "declaration_uid", "p29_declaration_items": "item_uid",
    "p29_access_refs": "access_uid", "p29_risks": "risk_uid",
    "p29_risk_treatments": "treatment_uid", "p29_incidents": "incident_uid",
    "p29_incident_impacts": "impact_uid", "p29_reviews": "review_uid",
    "p29_review_findings": "finding_uid", "p29_exceptions": "exception_uid",
    "p29_exception_conditions": "condition_uid", "p29_posture_scores": "score_uid",
    "p29_posture_history": "history_uid", "p29_evidence_refs": "evidence_uid",
    "p29_evidence_links": "link_uid", "p29_changes": "change_uid",
    "p29_change_impacts": "impact_uid", "p29_gaps": "gap_uid",
    "p29_objectives": "objective_uid", "p29_initiatives": "initiative_uid",
    "p29_metrics": "metric_uid", "p29_data_points": "point_uid",
    "p29_snapshots": "snapshot_uid", "p29_baselines": "baseline_uid",
    "p29_analysis": "analysis_uid", "p29_flag_state": "flag_uid",
    "p29_notifications": "notification_uid", "p29_reports": "report_uid",
    "p29_export_audit": "export_uid",
}
ENTITY_SPECS = {
    table: (uid, "SUPPLY-" + table[4:].replace("_", "-").upper() + "-")
    for table, uid in _UID_FIELDS.items()
}
LISTABLE_TABLES = set(P29_TABLES)
CONNECTOR_KINDS = tuple(config.SUPPLY_CONNECTOR_KINDS)
JSON_TEXT_KEYS = ("sources", "limitations", "details", "dimensions", "flags", "old_values",
                  "new_values", "snapshot", "allowed_values", "declaration_items")

CATEGORY_TABLES = {
    "sources": "p29_sources", "connectors": "p29_connectors",
    "connector_tests": "p29_connector_tests", "approvals": "p29_approvals",
    "references": "p29_references", "suppliers": "p29_suppliers",
    "supplier_assessments": "p29_supplier_assessments", "products": "p29_products",
    "components": "p29_components", "dependencies": "p29_dependencies",
    "artifacts": "p29_artifacts", "artifact_hashes": "p29_artifact_hashes",
    "declarations": "p29_declarations", "declaration_items": "p29_declaration_items",
    "access_refs": "p29_access_refs", "risks": "p29_risks",
    "risk_treatments": "p29_risk_treatments", "incidents": "p29_incidents",
    "incident_impacts": "p29_incident_impacts", "reviews": "p29_reviews",
    "review_findings": "p29_review_findings", "exceptions": "p29_exceptions",
    "exception_conditions": "p29_exception_conditions",
    "posture_history": "p29_posture_history", "evidence": "p29_evidence_refs",
    "evidence_links": "p29_evidence_links", "changes": "p29_changes",
    "change_impacts": "p29_change_impacts", "gaps": "p29_gaps",
    "objectives": "p29_objectives", "initiatives": "p29_initiatives",
    "metrics": "p29_metrics", "data_points": "p29_data_points",
    "snapshots": "p29_snapshots", "baselines": "p29_baselines",
    "analysis": "p29_analysis", "notifications": "p29_notifications",
    "reports": "p29_reports", "export_audit": "p29_export_audit", "audit": "p29_audit",
}

CATEGORY_METRIC = {
    "suppliers": "suppliers_documented", "products": "products_documented",
    "components": "components_documented", "dependencies": "dependencies_documented",
    "artifacts": "artifacts_documented", "declarations": "declarations_documented",
    "access_refs": "access_references", "risks": "supply_risks_open",
    "incidents": "incidents_open", "reviews": "reviews_completed",
    "exceptions": "exceptions_open", "evidence_links": "evidence_links",
    "posture": "posture_score",
}

SEARCH_TABLES = (
    "p29_suppliers", "p29_products", "p29_components", "p29_dependencies",
    "p29_artifacts", "p29_declarations", "p29_access_refs", "p29_risks",
    "p29_incidents", "p29_reviews", "p29_exceptions",
)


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
    if table not in P29_TABLES:
        return set()
    return {r["name"] for r in db.rows(con, f"PRAGMA table_info({table})")}


def _table_exists(con, table: str) -> bool:
    return db.one(con, "SELECT name FROM sqlite_master WHERE type='table' AND name=?", (table,)) is not None


def _settings(con) -> dict:
    values = {}
    for row in db.rows(con, "SELECT key,value_text FROM p29_settings"):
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


def _children(con, table: str, parent: str, uid: str, limit: int = 200) -> dict:
    if table not in LISTABLE_TABLES or parent not in _columns(con, table):
        raise ValueError("Ungültige Entität")
    lim = max(1, min(int(limit or 200), 500))
    rows = db.rows(con, f"SELECT * FROM {table} WHERE {parent}=? ORDER BY id DESC LIMIT ?",
                   (uid, lim))
    return {"items": [dict(row) for row in rows], "total": len(rows)}


def audit_change(con, actor, client_ip, action: str, entity: str, entity_id, old: dict | None,
                 new: dict | None, reason: str, actor_id=None, object_uid: str = "") -> None:
    detail = json.dumps({"ts": db.now(), "old": old or {}, "new": new or {},
                          "reason": redact(reason, 500)}, ensure_ascii=False, sort_keys=True,
                         default=str)
    db.audit(con, actor, action, entity, entity_id, detail, actor_id=actor_id,
             ip=client_ip, severity="info")
    uid = "SUPPLY-AUD-" + _fingerprint(action, entity_id, db.now(), secrets.token_hex(8)).upper()
    _insert_core(con, "p29_audit", {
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
    return _limited(con, "p29_settings", 200)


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
        con.execute("UPDATE p29_settings SET value_text=?,updated_at=? WHERE key=?",
                    (str(value), db.now(), key))
    audit_change(con, actor, client_ip, "supply_settings_updated", "p29_settings",
                 ",".join(sorted(changes)), old, changes, reason, actor_id=actor_id)
    return {"updated": sorted(changes), "locked": sorted(LOCKED_SETTINGS)}


def hard_boundaries(con) -> dict:
    flags = _flags()
    return {
        "flags": flags,
        "all_disabled": all(value is False for value in flags.values()),
        "locked_settings": sorted(LOCKED_SETTINGS),
        "connector_default": "prepared_unverified",
        "artifact_default": "prepared_unverified",
        "declaration_default": "declared_unverified",
        "network_access": False,
        "external_feed": False,
        "signature_verification": False,
        "provenance_verification": False,
        "auto_sanction": False,
        "auto_patch_recommendation": False,
        "external_ai": False,
        "note": ("P29 referenziert fremde Module nur über UIDs. Es gibt keine externen Feeds, "
                 "keine Signaturprüfung, keine Provenance-Verifikation, keine automatischen "
                 "Sanktionen, keine automatische Patch-Empfehlung und keinen ausgehenden "
                 "Netzwerkzugriff. Fehlende Daten sind missing."),
    }


def audit_events(con, limit: int = 200) -> dict:
    return _limited(con, "p29_audit", limit)


def health(con) -> dict:
    boundary = hard_boundaries(con)
    return {
        "status": "ok", "schema_version": db.SCHEMA_VERSION, "tables": len(P29_TABLES),
        "network_access": False, "external_feed": False, "signature_verification": False,
        "provenance_verification": False, "flags": boundary["flags"], "data_stand": db.now(),
        "note": "Lokales Modul ohne externe Integrationen; keine Produktivwirkung.",
    }


# ---------------------------------------------------------------------------
# Quellen, Connectoren und lokale Importe
# ---------------------------------------------------------------------------
def sources(con, limit: int = 200) -> dict:
    return _limited(con, "p29_sources", limit)


def connectors(con, limit: int = 200) -> dict:
    return _limited(con, "p29_connectors", limit)


def connector_tests(con, limit: int = 200) -> dict:
    return _limited(con, "p29_connector_tests", limit)


def connector_test(con, test_uid: str, limit: int = 200) -> dict:
    row = db.one(con, "SELECT * FROM p29_connector_tests WHERE test_uid=?", (test_uid,))
    if not row:
        raise LookupError("Test nicht gefunden")
    return dict(row)


def prepare_connector(con, kind: str, provider: str, account_ref: str, auth_mode: str,
                      endpoint_hint: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    _require_reason(reason)
    if kind not in CONNECTOR_KINDS:
        raise ValueError("Unbekannter Connector-Typ")
    uid = "SUPPLY-CON-" + _fingerprint(kind, provider, account_ref, db.now(),
                                       secrets.token_hex(4)).upper()
    _insert_core(con, "p29_connectors", {
        "connector_uid": uid, "title": _clean(f"{kind}: {provider}", 160),
        "status": "prepared_unverified", "kind": str(kind)[:40],
        "source_module": "P29", "source_ref": _clean(account_ref, 200),
        "scope": _clean(auth_mode, 80), "target_uid": _clean(endpoint_hint, 200),
        "credential_ref": "[REDACTED]", "enabled": 0, "verified": 0,
        "network_calls": 0, "health": "unverified", "provider": _clean(provider, 80),
        "value": None, "value_kind": "missing", "data_available": 0,
        "reason": redact(reason, 500), "created_by": str(actor)[:120],
        "created_at": db.now(), "updated_at": db.now(),
    })
    audit_change(con, actor, client_ip, "supply_connector_prepared", "p29_connectors", uid,
                 {}, {"status": "prepared_unverified", "kind": kind}, reason,
                 actor_id=actor_id, object_uid=uid)
    return {"connector_uid": uid, "status": "prepared_unverified", "enabled": 0,
            "verified": 0, "network_calls": 0, "credential_ref": "[REDACTED]"}


def _connector_status(con, uid: str, action: str, reason: str, actor, client_ip,
                      actor_id=None) -> dict:
    _require_reason(reason)
    row = db.one(con, "SELECT * FROM p29_connectors WHERE connector_uid=?", (uid,))
    if not row:
        raise LookupError("Connector nicht gefunden")
    test_uid = "SUPPLY-TST-" + _fingerprint(uid, action, db.now(), secrets.token_hex(4)).upper()
    _insert_core(con, "p29_connector_tests", {
        "test_uid": test_uid, "connector_uid": uid, "parent_uid": uid,
        "title": "Lokale Statusdokumentation", "status": "documented",
        "result": "not_verified", "checked": 0, "network_calls": 0,
        "source_module": "P29", "source_ref": uid,
        "value": None, "value_kind": "missing", "data_available": 0,
        "reason": redact(reason, 500), "created_by": str(actor)[:120],
        "created_at": db.now(), "updated_at": db.now(),
    })
    audit_change(con, actor, client_ip, action, "p29_connector_tests", test_uid, {},
                 {"connector_uid": uid, "checked": 0, "network_calls": 0}, reason,
                 actor_id=actor_id, object_uid=uid)
    return {"test_uid": test_uid, "connector_uid": uid, "checked": False,
            "verified": False, "network_calls": 0, "result": "not_verified"}


def test_connector(con, connector_uid: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    return _connector_status(con, connector_uid, "supply_connector_checked", reason,
                             actor, client_ip, actor_id)


def retry_connector(con, connector_uid: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    return _connector_status(con, connector_uid, "supply_connector_retried", reason,
                             actor, client_ip, actor_id)


def import_document(con, document, source: str, source_ref: str, reason: str,
                    actor, client_ip, actor_id=None) -> dict:
    _require_reason(reason)
    if not isinstance(document, dict):
        raise ValueError("Dokument muss ein Objekt sein")
    _check_injection(con, json.dumps(document, ensure_ascii=False, sort_keys=True,
                                     default=str), actor, "supply_import")
    safe = _redact_document(document)
    uid = "SUPPLY-SRC-" + _fingerprint(source, source_ref, json.dumps(safe, ensure_ascii=False,
                                                                    sort_keys=True, default=str),
                                       db.now(), secrets.token_hex(4)).upper()
    _insert_core(con, "p29_sources", {
        "source_uid": uid, "title": _clean(source, 160), "status": "documented",
        "source_type": "local_document", "source_module": "P29",
        "source_ref": _clean(source_ref, 200),
        "details": json.dumps(safe, ensure_ascii=False, sort_keys=True, default=str),
        "value": None, "value_kind": "missing", "data_available": 0,
        "data_quality": "unknown",
        "limitations": json.dumps(["Nur lokal dokumentiert", "Keine externe Verifikation"],
                                  ensure_ascii=False),
        "reason": redact(reason, 500), "created_by": str(actor)[:120],
        "created_at": db.now(), "updated_at": db.now(),
    })
    audit_change(con, actor, client_ip, "supply_document_imported", "p29_sources", uid, {},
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
    if table in {"p29_connectors", "p29_artifacts"}:
        values.update({"status": "prepared_unverified", "enabled": 0, "verified": 0,
                       "network_calls": 0, "credential_ref": "[REDACTED]"})
    if table == "p29_declarations":
        values.update({"status": "declared_unverified", "verification_status": "unverified",
                       "verified": 0, "network_calls": 0})
    if table == "p29_flag_state":
        values.update({"flag_name": _clean(values.get("flag_name", "unknown"), 80),
                       "status": "enforced", "locked": 1, "value_text": "False",
                       "value_kind": "missing", "data_available": 0})
    if table == "p29_reviews":
        values.setdefault("review_status", "documented")
    return values


def create_entity(con, table: str, data: dict, reason: str, actor, client_ip,
                  actor_id=None) -> dict:
    _require_reason(reason)
    if table not in ENTITY_SPECS or table not in P29_TABLES:
        raise ValueError("Entität nicht beschreibbar")
    _check_injection(con, json.dumps(_redact_document(data), ensure_ascii=False,
                                     sort_keys=True, default=str), actor, "supply_entity_create")
    allowed = _columns(con, table)
    values = {k: v for k, v in _resolve(table, data, allowed).items() if k in allowed}
    uid_field = ENTITY_SPECS[table][0]
    parent_col = db.one(con, "SELECT name FROM pragma_table_info(?) WHERE name='parent_uid'",
                        (table,))
    if parent_col and values.get("parent_uid"):
        parent = str(values["parent_uid"])
        parent_table = next((pt for t, _, pt, _ in db._P29_TABLE_SPECS if t == table), None)
        if parent_table:
            uid_col = ENTITY_SPECS[parent_table][0]
            if not db.one(con, f"SELECT {uid_col} AS v FROM {parent_table} WHERE {uid_col}=?",
                          (parent,)):
                raise ValueError("Elternentität nicht gefunden")
    values["created_by"] = str(actor)[:120]
    _insert_core(con, table, values)
    audit_change(con, actor, client_ip, "supply_entity_created", table, values[uid_field],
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
    if table == "p29_flag_state":
        raise ValueError("Hart deaktivierte Flags sind nicht änderbar")
    if table in {"p29_artifacts", "p29_declarations"} and (
            str(values.get("status", "")).lower() in {"verified", "connected"} or
            str(values.get("verification_status", "")).lower() == "verified"):
        raise ValueError("Externe Evidenz ohne Nachweis darf nicht als verifiziert markiert werden")
    values["updated_at"] = db.now()
    old = {k: row[k] for k in values if k in row.keys()}
    _update_core(con, table, uid_field, uid, values)
    audit_change(con, actor, client_ip, "supply_entity_updated", table, uid, old, values,
                 reason, actor_id=actor_id, object_uid=uid)
    return {"uid": uid, "updated": sorted(values)}


def entities(con, table: str, limit: int = 200) -> dict:
    return _limited(con, table, limit)


def search(con, query: str, limit: int = 200) -> dict:
    """Lokale Volltextsuche über eigene P29-Entitäten, ohne Netzwerkzugriff."""
    text = _clean(query, 200).strip()
    if len(text) < 2:
        raise ValueError("Suchbegriff muss mindestens zwei Zeichen haben")
    lim = max(1, min(int(limit or 200), 500))
    pattern = "%" + text.replace("%", "").replace("_", "") + "%"
    results = []
    for table in SEARCH_TABLES:
        uid_field = ENTITY_SPECS[table][0]
        columns = _columns(con, table)
        searchable = [c for c in ("title", "status", "source_ref", "subject_uid", "target_uid",
                                  "risk_level", "ref_uid") if c in columns]
        if not searchable:
            continue
        where = " OR ".join(f"CAST({c} AS TEXT) LIKE ?" for c in searchable)
        rows = db.rows(con, f"SELECT * FROM {table} WHERE {where} ORDER BY id DESC LIMIT ?",
                       tuple([pattern] * len(searchable)) + (lim,))
        for row in rows:
            item = dict(row)
            item["_table"] = table
            item["_uid"] = item.get(uid_field)
            results.append(item)
    results = results[:lim]
    return {"query": text, "items": results, "total": len(results),
            "note": "Nur lokal dokumentierte P29-Daten; keine externen Quellen."}


# ---------------------------------------------------------------------------
# Lokale, deterministische Kategorien – missing statt erfundener Werte
# ---------------------------------------------------------------------------
def _count(con, table: str, where: str = "", args=()) -> int:
    if not _table_exists(con, table):
        return 0
    sql = f"SELECT COUNT(*) AS n FROM {table}" + (f" WHERE {where}" if where else "")
    return int(db.one(con, sql, args)["n"])


def _latest_value(con, table: str, column: str = "value"):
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
        "sources": [{"module": "P29", "table": table, "fields": fields}],
        "limitations": list(limitations) or (["Keine lokalen Daten vorhanden"] if missing else
                                             ["Nur lokal dokumentierte Daten"]),
        "measurement_period": period,
    }


def _bundle(category: str, items: list[dict], note: str = "") -> dict:
    return {"category": category, "items": items,
             "missing_metrics": [i["metric_uid"] for i in items if i["value_kind"] == "missing"],
             "note": note or "Nur lokal dokumentierte Lieferkettendaten; fehlende Werte sind missing."}


def _documented_metric(con, uid: str, table: str, where: str = "", args=()) -> dict:
    if _count(con, table) == 0:
        return _metric(uid, None, table, "COUNT(*)")
    value = _count(con, table, where, args)
    return _metric(uid, value, table, "COUNT(*)")


def posture_category(con) -> dict:
    value = _latest_value(con, "p29_posture_scores", "value")
    item = _metric("posture_score", value, "p29_posture_scores", "value,value_kind,details")
    return _bundle("Posture", [item],
                   "Lokal deterministische Lieferkettenrisikobewertung; ohne Dokumentation missing.")


def category(con, name: str) -> dict:
    if name == "posture":
        return posture_category(con)
    if name == "overview":
        return overview(con)
    if name == "metrics":
        return _bundle("Metrics", _limited(con, "p29_metrics", 200)["items"])
    if name == "baseline":
        return _bundle("Baseline", _limited(con, "p29_baselines", 200)["items"],
                       "Baselines sind Dokumentationen, keine Messwerte.")
    table = CATEGORY_TABLES.get(name)
    if not table:
        raise ValueError("Unbekannte Kategorie")
    uid = CATEGORY_METRIC.get(name)
    note = ("Nur lokale UID-Referenzen; P18/P19/P25/P27/P17/P11/P12 bleiben Owner."
            if name == "references" else "")
    if uid:
        item = _documented_metric(con, uid, table,
                                  "status='open'" if name in {"exceptions", "risks", "incidents"}
                                  else "")
        return _bundle(name, [item], note)
    return {"category": name, "items": _limited(con, table, 200)["items"],
            "note": note or "Nur lokal dokumentierte Daten; keine externen Quellen."}


def overview(con) -> dict:
    return {
        "schema_version": db.SCHEMA_VERSION, "p29_tables": len(P29_TABLES),
        "views": len(VIEW_IDS), "report_types": len(REPORT_TYPES),
        "permissions": 21, "hard_disabled_flags": len(DISABLED_FLAGS),
        "suppliers": _count(con, "p29_suppliers"),
        "products": _count(con, "p29_products"),
        "components": _count(con, "p29_components"),
        "dependencies": _count(con, "p29_dependencies"),
        "risks_open": _count(con, "p29_risks", "status='open'"),
        "posture": _latest_value(con, "p29_posture_scores", "value"),
        "note": ("P29 ist eine Neuspezifikation ohne historische Planung. Alle Werte stammen "
                 "aus lokaler Dokumentation; fehlende Daten sind missing."),
    }


# ---------------------------------------------------------------------------
# Detailpfade und Mutationen
# ---------------------------------------------------------------------------
def _detail(con, parent_table: str, parent_uid_field: str, parent_uid: str,
            child_table: str, child_parent_field: str, limit: int = 200) -> dict:
    if not db.one(con, f"SELECT {parent_uid_field} AS v FROM {parent_table} "
                       f"WHERE {parent_uid_field}=?", (parent_uid,)):
        raise LookupError("Elternentität nicht gefunden")
    return _children(con, child_table, child_parent_field, parent_uid, limit)


def supplier_assessments(con, supplier_uid: str, limit: int = 200) -> dict:
    return _detail(con, "p29_suppliers", "supplier_uid", supplier_uid,
                   "p29_supplier_assessments", "supplier_uid", limit)


def artifact_hashes(con, artifact_uid: str, limit: int = 200) -> dict:
    return _detail(con, "p29_artifacts", "artifact_uid", artifact_uid,
                   "p29_artifact_hashes", "artifact_uid", limit)


def declaration_items(con, declaration_uid: str, limit: int = 200) -> dict:
    return _detail(con, "p29_declarations", "declaration_uid", declaration_uid,
                   "p29_declaration_items", "declaration_uid", limit)


def incident_impacts(con, incident_uid: str, limit: int = 200) -> dict:
    return _detail(con, "p29_incidents", "incident_uid", incident_uid,
                   "p29_incident_impacts", "incident_uid", limit)


def review_findings(con, review_uid: str, limit: int = 200) -> dict:
    return _detail(con, "p29_reviews", "review_uid", review_uid,
                   "p29_review_findings", "review_uid", limit)


def risk_treatments(con, risk_uid: str, limit: int = 200) -> dict:
    return _detail(con, "p29_risks", "risk_uid", risk_uid,
                   "p29_risk_treatments", "risk_uid", limit)


def exception_conditions(con, exception_uid: str, limit: int = 200) -> dict:
    return _detail(con, "p29_exceptions", "exception_uid", exception_uid,
                   "p29_exception_conditions", "exception_uid", limit)


def change_impacts(con, change_uid: str, limit: int = 200) -> dict:
    return _detail(con, "p29_changes", "change_uid", change_uid,
                   "p29_change_impacts", "change_uid", limit)


def posture_inputs(con) -> dict:
    """Rein lokale, deterministische Eingangsgrößen der Risikobewertung."""
    return {
        "suppliers": _count(con, "p29_suppliers"),
        "assessments": _count(con, "p29_supplier_assessments"),
        "products": _count(con, "p29_products"),
        "components": _count(con, "p29_components"),
        "dependencies": _count(con, "p29_dependencies"),
        "artifacts": _count(con, "p29_artifacts"),
        "declarations": _count(con, "p29_declarations"),
        "access_refs": _count(con, "p29_access_refs"),
        "evidence_links": _count(con, "p29_evidence_links"),
        "reviews": _count(con, "p29_reviews"),
        "open_exceptions": _count(con, "p29_exceptions", "status='open'"),
        "open_risks": _count(con, "p29_risks", "status='open'"),
        "open_incidents": _count(con, "p29_incidents", "status='open'"),
        "treatments": _count(con, "p29_risk_treatments"),
    }


def _risk_score(inputs: dict) -> float | None:
    documented = sum(int(inputs.get(k, 0)) for k in
                     ("suppliers", "assessments", "products", "components", "dependencies",
                      "artifacts", "declarations", "access_refs", "evidence_links", "reviews"))
    if documented == 0:
        return None
    score = 40
    score += min(15, 3 * int(inputs.get("assessments", 0)))
    score += min(10, 2 * int(inputs.get("evidence_links", 0)))
    score += min(10, 2 * int(inputs.get("reviews", 0)))
    score += min(10, 2 * int(inputs.get("declarations", 0)))
    score -= min(20, 4 * int(inputs.get("open_risks", 0)))
    score -= min(15, 3 * int(inputs.get("open_incidents", 0)))
    score -= min(15, 3 * int(inputs.get("open_exceptions", 0)))
    score += min(10, 2 * int(inputs.get("treatments", 0)))
    return float(max(0, min(100, score)))


def assess_posture(con, reason: str, actor, client_ip, actor_id=None) -> dict:
    """Deterministische lokale Lieferketten-Risikobewertung ohne externe KI."""
    _require_reason(reason)
    inputs = posture_inputs(con)
    score = _risk_score(inputs)
    uid = "SUPPLY-PSC-" + _fingerprint(json.dumps(inputs, sort_keys=True), db.now(),
                                       secrets.token_hex(4)).upper()
    _insert_core(con, "p29_posture_scores", {
        "score_uid": uid, "title": "Lokale Lieferketten-Posture", "status": "assessed",
        "value": score, "value_kind": "missing" if score is None else "measured",
        "data_available": 0 if score is None else 1,
        "data_quality": "missing" if score is None else "documented",
        "details": json.dumps({"inputs": inputs, "method": "local_deterministic_v1"},
                              ensure_ascii=False, sort_keys=True),
        "source_module": "P29", "source_ref": "p29_local_documents",
        "limitations": json.dumps(["Keine externen Daten", "Keine automatische Änderung"],
                                  ensure_ascii=False),
        "reason": redact(reason, 500), "created_by": str(actor)[:120],
        "created_at": db.now(), "updated_at": db.now(),
    })
    history_uid = "SUPPLY-PHS-" + _fingerprint(uid, db.now(), secrets.token_hex(4)).upper()
    _insert_core(con, "p29_posture_history", {
        "history_uid": history_uid, "parent_uid": uid, "score_uid": uid,
        "title": "Posture-Historie", "status": "recorded",
        "value": score, "value_kind": "missing" if score is None else "measured",
        "data_available": 0 if score is None else 1,
        "details": json.dumps({"inputs": inputs}, ensure_ascii=False, sort_keys=True),
        "reason": redact(reason, 500), "created_by": str(actor)[:120],
        "created_at": db.now(), "updated_at": db.now(),
    })
    audit_change(con, actor, client_ip, "supply_posture_assessed", "p29_posture_scores", uid,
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
    row = db.one(con, "SELECT * FROM p29_approvals WHERE approval_uid=?", (approval_uid,))
    if not row:
        raise LookupError("Freigabe nicht gefunden")
    if row["status"] in {"approved", "rejected"}:
        raise ValueError("Freigabe wurde bereits entschieden")
    old = {"status": row["status"], "approver": row["approver"]}
    con.execute("UPDATE p29_approvals SET status=?,approver=?,updated_at=? WHERE approval_uid=?",
                (decision, str(actor)[:120], db.now(), approval_uid))
    audit_change(con, actor, client_ip, "supply_approval_decided", "p29_approvals",
                 approval_uid, old, {"status": decision, "approver": str(actor)[:120]},
                 reason, actor_id=actor_id, object_uid=approval_uid)
    return {"approval_uid": approval_uid, "status": decision,
            "automatic_change": False, "automatic_sanction": False,
            "note": "Freigabe dokumentiert; keine automatische Wirkung."}


def recalculate(con, reason: str, actor, client_ip, actor_id=None) -> dict:
    """Deterministische lokale Neuberechnung versionierter Datenpunkte und Snapshots."""
    _require_reason(reason)
    targets = (
        ("suppliers_documented", "p29_suppliers"),
        ("products_documented", "p29_products"),
        ("components_documented", "p29_components"),
        ("dependencies_documented", "p29_dependencies"),
        ("artifacts_documented", "p29_artifacts"),
        ("declarations_documented", "p29_declarations"),
        ("access_references", "p29_access_refs"),
        ("reviews_completed", "p29_reviews"),
        ("exceptions_open", "p29_exceptions"),
        ("supply_risks_open", "p29_risks"),
    )
    points = []
    for metric_uid, table in targets:
        value = _count(con, table, "status='open'" if metric_uid in
                       {"exceptions_open", "supply_risks_open"} else "")
        item = _metric(metric_uid, value if value else None, table, "COUNT(*)")
        point_uid = "SUPPLY-DP-" + _fingerprint(metric_uid, item["value_kind"],
                                                item["value"], db.now(),
                                                secrets.token_hex(4)).upper()
        _insert_core(con, "p29_data_points", {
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
    snapshot_uid = "SUPPLY-SNP-" + _fingerprint("|".join(points), db.now(),
                                               secrets.token_hex(4)).upper()
    posture_value = _latest_value(con, "p29_posture_scores", "value")
    _insert_core(con, "p29_snapshots", {
        "snapshot_uid": snapshot_uid, "title": "Lokale Lieferketten-Snapshot",
        "status": "recorded", "value": posture_value,
        "value_kind": "missing" if posture_value is None else "measured",
        "data_available": 0 if posture_value is None else 1,
        "details": json.dumps({"points": points, "method": "local_deterministic_v1"},
                              ensure_ascii=False, sort_keys=True),
        "reason": redact(reason, 500), "created_by": str(actor)[:120],
        "created_at": db.now(), "updated_at": db.now(),
    })
    audit_change(con, actor, client_ip, "supply_recalculated", "p29_snapshots",
                 snapshot_uid, {}, {"data_points": len(points)}, reason, actor_id=actor_id,
                 object_uid=snapshot_uid)
    return {"snapshot_uid": snapshot_uid, "data_points": len(points),
            "method": "local_deterministic_v1"}


def analysis(con, question: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    """Lokal deterministische Auswertung dokumentierter Fakten, ohne externe KI."""
    _require_reason(reason)
    _check_injection(con, question, actor, "supply_analysis")
    inputs = posture_inputs(con)
    lines = [f"{k}: {v}" for k, v in sorted(inputs.items())]
    answer = ("Lokale Lieferkettendokumentation: " + "; ".join(lines) +
              ". Bewertung ausschließlich aus dokumentierten Fakten.")
    uid = "SUPPLY-ANL-" + _fingerprint(question, db.now(), secrets.token_hex(4)).upper()
    _insert_core(con, "p29_analysis", {
        "analysis_uid": uid, "title": "Lokale Lieferkettenanalyse", "status": "completed",
        "question": _clean(question, 1000), "answer": _clean(answer, 2000),
        "mode": "local_deterministic", "provider_status": "no_external_provider",
        "citations": json.dumps([{"module": "P29", "table": "p29_local_documents"}],
                                ensure_ascii=False),
        "uncertainties": json.dumps(["Keine externen Quellen", "Nur dokumentierte Fakten"],
                                    ensure_ascii=False),
        "reason": redact(reason, 500), "created_by": str(actor)[:120],
        "created_at": db.now(), "updated_at": db.now(),
    })
    audit_change(con, actor, client_ip, "supply_analysis_requested", "p29_analysis", uid,
                 {}, {"question": redact(question, 120)}, reason, actor_id=actor_id,
                 object_uid=uid)
    return {"analysis_uid": uid, "mode": "local_deterministic",
            "provider_status": "no_external_provider", "answer": answer,
            "citations": [{"module": "P29", "table": "p29_local_documents"}],
            "uncertainties": ["Keine externen Quellen", "Nur dokumentierte Fakten"]}


# ---------------------------------------------------------------------------
# Berichte und Exporte
# ---------------------------------------------------------------------------
def report_catalog() -> dict:
    return {"items": [{"type": key, "description": value} for key, value in REPORT_TYPES.items()]}


def reports(con, limit: int = 200) -> dict:
    return _limited(con, "p29_reports", limit)


def export_audit(con, limit: int = 200) -> dict:
    return _limited(con, "p29_export_audit", limit)


_REPORT_CATEGORIES = {
    "supplier_register": ("suppliers", "supplier_assessments", "references"),
    "product_component_inventory": ("products", "components", "references"),
    "dependency_map": ("dependencies", "components"),
    "artifact_hash_register": ("artifacts", "artifact_hashes"),
    "declaration_register": ("declarations", "declaration_items"),
    "access_reference_review": ("access_refs", "references"),
    "supplier_risk_register": ("risks", "risk_treatments", "posture"),
    "incident_register": ("incidents", "incident_impacts"),
    "review_findings": ("reviews", "review_findings"),
    "exception_register": ("exceptions", "exception_conditions"),
    "executive_supply_brief": ("overview", "posture", "risks", "incidents", "gaps"),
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
                 "limitations": ["Keine lokalen Lieferkettendaten dokumentiert"]}]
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
    if fmt not in {"json", "csv", "pdf"}:
        raise ValueError("Ungültiges Format")
    rows, method = _report_rows(con, report_type)
    limit = _int_setting(con, "supply.report.max_rows",
                         getattr(config, "SUPPLY_MAX_REPORT_ROWS", 5000))
    rows = rows[:max(1, min(int(limit), 5000))]
    meta = {
        "report_type": report_type, "period_from": redact(period_from, 40),
        "period_to": redact(period_to, 40), "generated_at": db.now(),
        "data_stand": db.now(), "method": method,
        "sources": ["p29_local_db", "read_only_local_uid_references"],
        "note": ("Nur lokale Lieferkettendokumentation; fehlende Werte sind missing; "
                 "keine externen Provider und keine automatischen Aktionen."),
    }
    if fmt == "json":
        content = json.dumps({"meta": meta, "rows": rows}, ensure_ascii=False, indent=2).encode("utf-8")
        media = "application/json"
    elif fmt == "csv":
        content = _csv(rows)
        media = "text/csv; charset=utf-8"
    else:
        content = _pdf("P29 " + report_type, rows, meta)
        media = "application/pdf"
    uid = "SUPPLY-RPT-" + _fingerprint(report_type, fmt, db.now(), secrets.token_hex(4)).upper()
    _insert_core(con, "p29_reports", {
        "report_uid": uid, "title": report_type, "status": "generated",
        "report_type": report_type, "format": fmt, "period_from": redact(period_from, 40),
        "period_to": redact(period_to, 40), "method": method,
        "sources": json.dumps(meta["sources"], ensure_ascii=False),
        "data_stand": meta["data_stand"], "rows": len(rows), "bytes": len(content),
        "reason": redact(reason, 500), "created_by": str(actor)[:120],
        "created_at": db.now(), "updated_at": db.now(),
    })
    _insert_core(con, "p29_export_audit", {
        "export_uid": uid, "title": "Exportprotokoll", "status": "documented",
        "report_uid": uid, "format": fmt, "rows": len(rows), "bytes": len(content),
        "client_ip": str(client_ip)[:80], "reason": redact(reason, 500),
        "created_by": str(actor)[:120], "created_at": db.now(), "updated_at": db.now(),
    })
    audit_change(con, actor, client_ip, "supply_report_generated", "p29_reports", uid,
                 {}, {"report_type": report_type, "format": fmt, "rows": len(rows)},
                 reason, actor_id=actor_id, object_uid=uid)
    return content, media, uid
