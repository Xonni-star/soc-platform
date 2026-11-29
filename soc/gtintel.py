"""P31 – Global Threat Intelligence & Geopolitical Risk.

P31 ist kein zweites P7 und kein zweites P8. P7 bleibt System of Record für
IOCs, Feeds, Actors, Campaigns und MITRE-Techniken; P8 bleibt Owner für
Vulnerabilities und Assets. P31 speichert ausschließlich in ``p31_*``-Tabellen
und referenziert andere Phasen lesend über UID-Zeichenketten.

Alle Eingaben sind nicht vertrauenswürdige lokale Dokumente. Es gibt keinen
Netzwerkzugriff, keine Live-Collection, keine externen Feeds, keine externe KI,
keine HR-/Kosten-Feeds, keine Benachrichtigungen und keine automatische
Attribution. Fehlende Daten werden immer als ``value=None``,
``value_kind='missing'`` und ``data_available=0`` ausgewiesen – niemals als
Nullmessung oder positiver Wert.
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
SECRET_KEY_PATTERN = re.compile(
    r"(?i)(password|passwd|secret|token|api[_-]?key|credential|authorization|cookie|private[_-]?key)")

VALUE_KINDS = frozenset({"measured", "estimated", "forecast", "missing"})

ALLOWED_SETTINGS = {
    "gtintel.spec.max_bytes", "gtintel.max_items", "gtintel.report.max_rows",
    "gtintel.inline.max_chars", "gtintel.trend.window_days",
    "gtintel.approval.required",
}
LOCKED_SETTINGS = {
    "gtintel.external_feed_enabled", "gtintel.connector_verification_enabled",
    "gtintel.external_ai_enabled", "gtintel.external_notifications_enabled",
    "gtintel.live_collection_enabled", "gtintel.auto_attribution_enabled",
}
DISABLED_FLAGS = (
    "GTINTEL_EXTERNAL_FEED_ENABLED", "GTINTEL_CONNECTOR_VERIFICATION_ENABLED",
    "GTINTEL_EXTERNAL_AI_ENABLED", "GTINTEL_EXTERNAL_NOTIFICATIONS_ENABLED",
    "GTINTEL_LIVE_COLLECTION_ENABLED", "GTINTEL_AUTO_ATTRIBUTION_ENABLED",
)

REPORT_TYPES = {
    "daily_threat_brief": "Tagesbriefing aus lokal dokumentierten Bedrohungsinformationen.",
    "weekly_threat_brief": "Wochenbriefing mit lokalen Signalen und Sichtungen.",
    "monthly_threat_brief": "Monatsbriefing mit Scores, Korrelationen und Limitierungen.",
    "geopolitical_risk": "Geopolitische Risikolage aus lokalen Dokumentationen.",
    "actor_profile": "Profil einer referenzierten Actor-UID ohne Attribution.",
    "campaign_tracking": "Verlauf einer referenzierten Campaign-UID.",
    "indicator_trends": "Lokale IOC-Referenzen und Sichtungen ohne Live-Feed.",
    "exposure_assessment": "Exposition aus P8-Referenzen, ohne eigene Asset-Stammdaten.",
    "mitre_coverage": "MITRE-Abdeckung aus P7-Referenzen.",
    "remediation_priorities": "Priorisierungen mit Begründung aus P31-Dokumentation.",
    "executive_threat_brief": "Management-Briefing mit missing-Werten ohne Daten.",
}
REPORT_DESCRIPTIONS = REPORT_TYPES

VIEW_IDS = (
    "gtintel-command-center", "gtintel-sources", "gtintel-connectors",
    "gtintel-connector-tests", "gtintel-indicators", "gtintel-feeds",
    "gtintel-actors", "gtintel-campaigns", "gtintel-observations",
    "gtintel-signals", "gtintel-correlations", "gtintel-scoring",
    "gtintel-mitre", "gtintel-exposure", "gtintel-vulnerabilities",
    "gtintel-assets", "gtintel-remediation", "gtintel-risk",
    "gtintel-watchlist", "gtintel-hunt-queue", "gtintel-metrics",
    "gtintel-ai-analyst", "gtintel-reports", "gtintel-settings",
)

P31_TABLES = (
    "p31_settings", "p31_audit", "p31_sources", "p31_connectors",
    "p31_connector_tests", "p31_approvals", "p31_indicators",
    "p31_indicator_sightings", "p31_feeds", "p31_feed_items", "p31_actors",
    "p31_actor_aliases", "p31_campaigns", "p31_campaign_links",
    "p31_observations", "p31_signals", "p31_signal_correlations",
    "p31_correlations", "p31_scores", "p31_score_history",
    "p31_mitre_techniques", "p31_mitre_mappings", "p31_exposures",
    "p31_exposure_factors", "p31_vulnerabilities", "p31_assets",
    "p31_asset_exposures", "p31_remediation_actions",
    "p31_remediation_history", "p31_risks", "p31_risk_scores",
    "p31_geopolitical_events", "p31_geopolitical_indicators",
    "p31_watchlist", "p31_watchlist_items", "p31_hunt_queue",
    "p31_hunt_tasks", "p31_metrics", "p31_data_points", "p31_snapshots",
    "p31_ai_analyses", "p31_reports", "p31_export_audit",
)

_UID_FIELDS = {
    "p31_settings": "setting_uid", "p31_audit": "audit_uid",
    "p31_sources": "source_uid", "p31_connectors": "connector_uid",
    "p31_connector_tests": "test_uid", "p31_approvals": "approval_uid",
    "p31_indicators": "indicator_uid", "p31_indicator_sightings": "sighting_uid",
    "p31_feeds": "feed_uid", "p31_feed_items": "item_uid",
    "p31_actors": "actor_uid", "p31_actor_aliases": "alias_uid",
    "p31_campaigns": "campaign_uid", "p31_campaign_links": "link_uid",
    "p31_observations": "observation_uid", "p31_signals": "signal_uid",
    "p31_signal_correlations": "correlation_uid", "p31_correlations": "correlation_uid",
    "p31_scores": "score_uid", "p31_score_history": "history_uid",
    "p31_mitre_techniques": "technique_uid", "p31_mitre_mappings": "mapping_uid",
    "p31_exposures": "exposure_uid", "p31_exposure_factors": "factor_uid",
    "p31_vulnerabilities": "vulnerability_uid", "p31_assets": "asset_uid",
    "p31_asset_exposures": "link_uid", "p31_remediation_actions": "action_uid",
    "p31_remediation_history": "history_uid", "p31_risks": "risk_uid",
    "p31_risk_scores": "risk_score_uid", "p31_geopolitical_events": "event_uid",
    "p31_geopolitical_indicators": "geo_indicator_uid", "p31_watchlist": "watch_uid",
    "p31_watchlist_items": "item_uid", "p31_hunt_queue": "hunt_uid",
    "p31_hunt_tasks": "task_uid", "p31_metrics": "metric_uid",
    "p31_data_points": "point_uid", "p31_snapshots": "snapshot_uid",
    "p31_ai_analyses": "analysis_uid", "p31_reports": "report_uid",
    "p31_export_audit": "export_uid",
}
ENTITY_SPECS = {
    table: (uid, "GTINTEL-" + table[4:].replace("_", "-").upper() + "-")
    for table, uid in _UID_FIELDS.items()
}
LISTABLE_TABLES = set(P31_TABLES)
CONNECTOR_KINDS = tuple(config.GTINTEL_CONNECTOR_KINDS)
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


def _redact_document(value, depth: int = 0):
    """Rekursive Redaktion eines nicht vertrauenswürdigen lokalen Dokuments."""
    if depth > 12:
        return "[REDACTED]"
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            name = str(key)[:120]
            result[name] = ("[REDACTED]" if SECRET_KEY_PATTERN.search(name)
                            else _redact_document(item, depth + 1))
        return result
    if isinstance(value, (list, tuple)):
        return [_redact_document(item, depth + 1) for item in value[:200]]
    if isinstance(value, str):
        return redact(value, 2000)
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return redact(value, 500)


def _fingerprint(*parts) -> str:
    return hashlib.sha256("|".join(str(p) for p in parts).encode("utf-8")).hexdigest()[:16]


def _columns(con, table: str) -> set[str]:
    if table not in P31_TABLES:
        return set()
    return {r["name"] for r in db.rows(con, f"PRAGMA table_info({table})")}


def _table_exists(con, table: str) -> bool:
    return db.one(con, "SELECT name FROM sqlite_master WHERE type='table' AND name=?", (table,)) is not None


def _settings(con) -> dict:
    values = {}
    for row in db.rows(con, "SELECT key,value_text FROM p31_settings"):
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
    uid = "GTINTEL-AUD-" + _fingerprint(action, entity_id, db.now(), secrets.token_hex(8)).upper()
    _insert_core(con, "p31_audit", {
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


def _check_injection(con, text, actor, source: str) -> list[str]:
    flags = ai.check_injection(text)
    if isinstance(flags, dict):
        flags = list(flags.get("flags", []))
    flags = [str(f)[:80] for f in (flags or [])]
    if flags:
        ai.record_injection(con, source[:80], flags, "block",
                            detail=redact(text, 300), actor=str(actor)[:120])
        # Der Audit-Eintrag muss auch bei der anschließenden Exception erhalten bleiben.
        con.commit()
        raise ValueError("Prompt-Injection erkannt; Verarbeitung abgelehnt und auditiert")
    return flags


# ---------------------------------------------------------------------------
# Einstellungen, Hard Boundaries und Audit
# ---------------------------------------------------------------------------
def settings(con) -> dict:
    values = _settings(con)
    return {
        "items": [{"key": key, "value": value, "locked": key in LOCKED_SETTINGS}
                  for key, value in sorted(values.items())],
        "hard_disabled_flags": _flags(),
    }


def update_settings(con, updates: dict, reason: str, actor, client_ip, actor_id=None) -> dict:
    _require_reason(reason)
    if not isinstance(updates, dict) or not updates:
        raise ValueError("Keine Einstellungen übermittelt")
    old = {}
    for key, value in updates.items():
        name = str(key)
        if name not in ALLOWED_SETTINGS or name in LOCKED_SETTINGS:
            raise ValueError("Einstellung nicht änderbar")
        row = db.one(con, "SELECT value_text FROM p31_settings WHERE key=?", (name,))
        old[name] = row["value_text"] if row else None
        con.execute("UPDATE p31_settings SET value_text=?,updated_at=? WHERE key=?",
                    (redact(value, 80), db.now(), name))
    audit_change(con, actor, client_ip, "gtintel_settings_updated", "p31_settings", "settings",
                 old, updates, reason, actor_id=actor_id)
    return settings(con)


def hard_boundaries(con) -> dict:
    flags = _flags()
    return {
        "flags": flags, "all_disabled": all(value is False for value in flags.values()),
        "external_network_calls": 0, "live_collection": False, "auto_attribution": False,
        "external_notifications": False, "owner_boundaries": {
            "P7": "System of Record für IOCs, Feeds, Actors, Campaigns und MITRE-Techniken",
            "P8": "Owner für Vulnerabilities und Assets",
            "P30": "Owner für SoC-Kennzahlen und Strategieziele",
        },
        "limitations": [
            "Keine externen Feeds, keine Live-Collection und keine Netzwerkzugriffe.",
            "Keine externe KI; Analysen sind lokal und deterministisch.",
            "Keine automatische Attribution; Actors/Campaigns bleiben unverifiziert.",
            "Keine HR-, Kosten- oder Benachrichtigungs-Feeds.",
        ],
    }


def audit_events(con, limit: int = 200) -> dict:
    return _limited(con, "p31_audit", limit)


def health(con) -> dict:
    return {
        "status": "ok", "schema_version": db.SCHEMA_VERSION,
        "p31_tables": len(P31_TABLES), "views": len(VIEW_IDS),
        "hard_boundaries": hard_boundaries(con), "network_calls": 0,
        "data_stand": db.now(),
        "limitations": ["Nur lokale Referenzdaten; fehlende Werte sind missing."],
    }


# ---------------------------------------------------------------------------
# Quellen und Connectoren
# ---------------------------------------------------------------------------
def sources(con, limit: int = 200) -> dict:
    return _limited(con, "p31_sources", limit)


def connectors(con, limit: int = 200) -> dict:
    return _limited(con, "p31_connectors", limit)


def connector_tests(con, limit: int = 200) -> dict:
    return _limited(con, "p31_connector_tests", limit)


def connector_test(con, test_uid: str, limit: int = 200) -> dict:
    row = db.one(con, "SELECT * FROM p31_connector_tests WHERE test_uid=?", (test_uid,))
    if not row:
        raise LookupError("Connector-Test nicht gefunden")
    return {"item": dict(row), "items": [dict(row)], "total": 1, "network_calls": 0}


def prepare_connector(con, kind: str, provider: str, account_ref: str, auth_mode: str,
                      endpoint_hint: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    _require_reason(reason)
    if str(kind) not in CONNECTOR_KINDS:
        raise ValueError("Connector-Art nicht freigegeben")
    uid = "GTINTEL-CON-" + _fingerprint(kind, provider, account_ref, db.now(),
                                        secrets.token_hex(4)).upper()
    payload = {
        "connector_uid": uid, "title": _clean(provider, 60), "status": "prepared_unverified",
        "category": str(kind)[:40], "kind": str(kind)[:40],
        "provider": _clean(provider, 60), "source_ref": _identifier(account_ref, 200),
        "details": json.dumps({"auth_mode": _clean(auth_mode, 80),
                               "endpoint_hint": _clean(endpoint_hint, 120)}, ensure_ascii=False),
        "endpoint": "[REDACTED]", "credential_ref": "[REDACTED]",
        "enabled": 0, "verified": 0, "health": "nicht abgefragt",
        "permission_status": "unbekannt", "reason": redact(reason, 500),
        "created_by": str(actor)[:120], "created_at": db.now(), "updated_at": db.now(),
    }
    _insert_core(con, "p31_connectors", payload)
    audit_change(con, actor, client_ip, "gtintel_connector_prepared", "p31_connectors", uid,
                 {}, {"kind": kind, "status": "prepared_unverified"}, reason,
                 actor_id=actor_id, object_uid=uid)
    return {"connector_uid": uid, "status": "prepared_unverified", "enabled": 0,
            "verified": 0, "network_calls": 0, "credential_ref": "[REDACTED]"}


def _connector_status(con, uid: str, action: str, reason: str, actor, client_ip,
                      actor_id=None) -> dict:
    _require_reason(reason)
    row = db.one(con, "SELECT connector_uid FROM p31_connectors WHERE connector_uid=?", (uid,))
    if not row:
        raise LookupError("Connector nicht gefunden")
    test_uid = "GTINTEL-TEST-" + _fingerprint(uid, action, db.now(), secrets.token_hex(4)).upper()
    _insert_core(con, "p31_connector_tests", {
        "test_uid": test_uid, "title": "Lokale Statusdokumentation",
        "status": "prepared_unverified", "connector_uid": uid,
        "result": "prepared_unverified", "checked": 0,
        "reason": redact(reason, 500), "created_by": str(actor)[:120],
        "created_at": db.now(), "updated_at": db.now(),
    })
    _update_core(con, "p31_connectors", "connector_uid", uid, {
        "status": "prepared_unverified", "enabled": 0, "verified": 0,
        "health": "nicht abgefragt", "updated_at": db.now()})
    audit_change(con, actor, client_ip, action, "p31_connectors", uid, {},
                 {"result": "prepared_unverified", "checked": 0}, reason,
                 actor_id=actor_id, object_uid=uid)
    return {"connector_uid": uid, "test_uid": test_uid, "result": "prepared_unverified",
            "checked": False, "network_calls": 0, "verified": 0, "enabled": 0}


def test_connector(con, connector_uid: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    return _connector_status(con, connector_uid, "gtintel_connector_tested", reason,
                             actor, client_ip, actor_id)


def retry_connector(con, connector_uid: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    return _connector_status(con, connector_uid, "gtintel_connector_retried", reason,
                             actor, client_ip, actor_id)


def import_document(con, document, source: str, source_ref: str, reason: str, actor, client_ip,
                    actor_id=None) -> dict:
    """Nicht vertrauenswürdiges lokales JSON – keine externen Feeds."""
    _require_reason(reason)
    if not isinstance(document, dict):
        raise ValueError("Dokument muss ein Objekt sein")
    size = len(json.dumps(document, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8"))
    if size > int(getattr(config, "GTINTEL_MAX_DOC_BYTES", 524288)):
        raise ValueError("Dokument zu groß")
    _check_injection(con, json.dumps(document, ensure_ascii=False, sort_keys=True, default=str),
                     actor, "gtintel_local_import")
    max_items = int(getattr(config, "GTINTEL_MAX_ITEMS", 500))
    sections = (
        ("indicators", "p31_indicators", "indicator_uid", "GTINTEL-INDICATORS-"),
        ("observations", "p31_observations", "observation_uid", "GTINTEL-OBSERVATIONS-"),
        ("signals", "p31_signals", "signal_uid", "GTINTEL-SIGNALS-"),
        ("risks", "p31_risks", "risk_uid", "GTINTEL-RISKS-"),
        ("assets", "p31_assets", "asset_uid", "GTINTEL-ASSETS-"),
        ("vulnerabilities", "p31_vulnerabilities", "vulnerability_uid", "GTINTEL-VULNERABILITIES-"),
        ("geopolitical_events", "p31_geopolitical_events", "event_uid", "GTINTEL-GEOPOLITICS-"),
    )
    created = {key: 0 for key, _, _, _ in sections}
    for key, table, uid_field, prefix in sections:
        entries = document.get(key, [])
        if not isinstance(entries, list) or len(entries) > max_items:
            raise ValueError("Ungültige Einträge: " + key)
        for entry in entries:
            if not isinstance(entry, dict):
                raise ValueError("Ungültiger Eintrag: " + key)
            safe = _redact_document(entry)
            values = {k: (v if isinstance(v, (int, float)) else _clean(v, 2000))
                      for k, v in safe.items() if k in _columns(con, table) and k != uid_field}
            values[uid_field] = prefix + _fingerprint(
                source, source_ref, json.dumps(values, ensure_ascii=False, sort_keys=True,
                                               default=str), secrets.token_hex(4)).upper()
            values.setdefault("title", _clean(key, 120))
            values.setdefault("status", "documented")
            values["source_module"] = _clean(source, 60)
            values["source_ref"] = _identifier(source_ref, 200)
            values["value_kind"] = "measured" if values.get("value") is not None else "missing"
            values["data_available"] = 1 if values["value_kind"] == "measured" else 0
            values["data_quality"] = "low" if values["data_available"] else "missing"
            values["value"] = values.get("value") if values["data_available"] else None
            values["limitations"] = json.dumps(
                ["Lokal importiert, nicht extern verifiziert"], ensure_ascii=False)
            values["sources"] = json.dumps(
                [{"module": "local_import", "source": _clean(source, 60)}], ensure_ascii=False)
            values["reason"] = redact(reason, 500)
            values["created_at"] = db.now()
            values["updated_at"] = db.now()
            values["created_by"] = str(actor)[:120]
            if table in {"p31_vulnerabilities", "p31_assets"}:
                values.setdefault("severity" if table.endswith("vulnerabilities") else "criticality",
                                  "unknown")
            if table == "p31_risks":
                values.setdefault("risk_level", "unavailable")
            _insert_core(con, table, values)
            created[key] += 1
    uid = "GTINTEL-SRC-" + _fingerprint(source, source_ref, db.now(), secrets.token_hex(4)).upper()
    _insert_core(con, "p31_sources", {
        "source_uid": uid, "title": _clean(source, 60), "status": "local_untrusted",
        "source_type": "local_json", "source_module": _clean(source, 60),
        "source_ref": _identifier(source_ref, 200),
        "details": json.dumps({"created": created, "document": _redact_document(document)},
                              ensure_ascii=False, sort_keys=True),
        "value": None, "value_kind": "missing", "data_available": 0,
        "data_quality": "missing",
        "limitations": json.dumps(["Lokales Dokument; keine externe Verifikation"],
                                  ensure_ascii=False),
        "reason": redact(reason, 500), "created_at": db.now(), "updated_at": db.now(),
        "created_by": str(actor)[:120],
    })
    audit_change(con, actor, client_ip, "gtintel_document_imported", "p31_sources", uid,
                 {}, created, reason, actor_id=actor_id, object_uid=uid)
    return {"source_uid": uid, "created": created, "bytes": size, "network_calls": 0}


def ingest_feed(con, document, source_ref: str, reason: str, actor, client_ip,
                actor_id=None) -> dict:
    """Lokale Feed-Referenzen, ausschließlich aus P7 – kein Abruf und kein Live-Feed."""
    _require_reason(reason)
    if not isinstance(document, dict):
        raise ValueError("Dokument muss ein Objekt sein")
    entries = document.get("items", [])
    if not isinstance(entries, list) or len(entries) > int(getattr(config, "GTINTEL_MAX_ITEMS", 500)):
        raise ValueError("Ungültige Feed-Referenzen")
    uid = "GTINTEL-FEED-" + _fingerprint(source_ref, db.now(), secrets.token_hex(4)).upper()
    _insert_core(con, "p31_feeds", {
        "feed_uid": uid, "title": _clean(document.get("title", source_ref), 120),
        "status": "local_reference", "feed_type": "local_reference",
        "source_module": "P7", "source_ref": _identifier(source_ref, 200),
        "freshness_hours": None, "value": None, "value_kind": "missing",
        "data_available": 0, "data_quality": "missing",
        "sources": json.dumps([{"module": "P7", "table": "threat_feeds"}], ensure_ascii=False),
        "limitations": json.dumps(["Kein Live-Feed, kein Netzwerkzugriff"], ensure_ascii=False),
        "reason": redact(reason, 500), "created_by": str(actor)[:120],
        "created_at": db.now(), "updated_at": db.now(),
    })
    count = 0
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("Ungültige Feed-Referenz")
        item_uid = "GTINTEL-FITEM-" + _fingerprint(uid, json.dumps(entry, ensure_ascii=False,
                     sort_keys=True, default=str), secrets.token_hex(4)).upper()
        _insert_core(con, "p31_feed_items", {
            "item_uid": item_uid, "title": "P7-Referenz", "status": "local_reference",
            "feed_uid": uid, "item_ref": _identifier(entry.get("p7_ref", entry.get("item_ref", "")), 200),
            "value": None, "value_kind": "missing", "data_available": 0,
            "data_quality": "missing", "source_module": "P7",
            "reason": redact(reason, 500), "created_by": str(actor)[:120],
            "created_at": db.now(), "updated_at": db.now(),
        })
        count += 1
    audit_change(con, actor, client_ip, "gtintel_feed_ingested", "p31_feeds", uid, {},
                 {"items": count}, reason, actor_id=actor_id, object_uid=uid)
    return {"feed_uid": uid, "items": count, "network_calls": 0, "live_collection": False}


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
            values[cleaned_key] = (_clean(value, 2000) if isinstance(value, str)
                                   else _redact_document(value, 1)
                                   if isinstance(value, (dict, list)) else value)
    for key in ("details", "sources", "limitations", "dimensions", "citations",
                "uncertainties", "allowed_values"):
        if key in values and not isinstance(values[key], str):
            values[key] = json.dumps(values[key], ensure_ascii=False, sort_keys=True,
                                     default=str)
    values[uid_field] = prefix + _fingerprint(
        table, json.dumps(values, ensure_ascii=False, sort_keys=True, default=str),
        db.now(), secrets.token_hex(4)).upper()
    values.setdefault("title", _clean(str(values.get("title", table)), 200))
    values.setdefault("status", "active")
    values["created_at"] = db.now()
    values["updated_at"] = db.now()
    values["created_by"] = ""
    # Keine automatische Attribution und keine erfundenen Threat-Daten.
    if table in {"p31_actors", "p31_campaigns"}:
        values["attribution_status"] = "unverified"
        values["attribution_confidence"] = "unknown"
    if table == "p31_feeds":
        values["feed_type"] = "local_reference"
        values.setdefault("source_module", "P7")
        values["freshness_hours"] = None
    if table == "p31_indicators":
        values.setdefault("confidence", "unknown")
    return values


def _columns_of_alias(table: str) -> set[str]:
    """Statischer Ersatz für PRAGMA außerhalb einer Session."""
    return set(ENTITY_SPECS.keys()) | {
        "title", "status", "category", "metric_uid", "period_from", "period_to",
        "value", "value_kind", "data_available", "data_quality", "sources", "limitations",
        "model_version", "source_module", "source_ref", "reason", "details", "created_by",
        "created_at", "updated_at", "unit", "definition", "observed_at", "scope",
        "indicator_type", "indicator_value", "confidence", "p7_ioc_ref", "actor_name",
        "p7_actor_ref", "attribution_status", "attribution_confidence", "campaign_name",
        "first_seen_at", "last_seen_at", "observation_type", "subject_uid", "signal_type",
        "strength", "target_uid", "score", "left_uid", "right_uid", "basis", "history_uid",
        "technique_id", "p7_technique_ref", "coverage", "exposure_score", "factor", "weight",
        "cve", "p8_vuln_ref", "severity", "asset_name", "p8_asset_ref", "criticality",
        "vulnerability_uid", "due_at", "owner", "risk_level", "likelihood", "impact",
        "risk_score_uid", "country", "region", "topic", "event_date", "indicator",
        "watch_uid", "watch_name", "linked_uid", "link_kind", "priority", "assignee",
        "hunt_uid", "task_uid", "point_uid", "snapshot_uid", "data_stand", "rows", "bytes",
        "report_type", "format", "question", "answer", "injection_blocked", "client_ip",
        "action_uid", "approver", "action", "entity", "entity_id", "actor", "old_values",
        "new_values", "key", "value_text", "connector_uid", "kind", "provider", "endpoint",
        "credential_ref", "enabled", "verified", "health", "permission_status", "result",
        "checked", "source_type", "freshness_hours", "item_ref", "feed_uid", "item_uid",
    }


def create_entity(con, table: str, data: dict, reason: str, actor, client_ip,
                  actor_id=None) -> dict:
    _require_reason(reason)
    if table not in ENTITY_SPECS or table not in P31_TABLES:
        raise ValueError("Entität nicht beschreibbar")
    _check_injection(con, json.dumps(_redact_document(data), ensure_ascii=False,
                                     sort_keys=True, default=str), actor, "gtintel_entity_create")
    allowed = _columns(con, table)
    values = {k: v for k, v in _resolve(table, data, allowed).items() if k in allowed}
    uid_field = ENTITY_SPECS[table][0]
    if not values.get(uid_field):
        raise ValueError("Ungültige Entität")
    values["created_by"] = str(actor)[:120]
    _insert_core(con, table, values)
    audit_change(con, actor, client_ip, "gtintel_entity_created", table, values[uid_field],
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
        if name in allowed and name not in {uid_field, "created_at", "created_by"}:
            values[name] = (_clean(value, 2000) if isinstance(value, str)
                            else _redact_document(value, 1)
                            if isinstance(value, (dict, list)) else value)
    for key in ("details", "sources", "limitations", "dimensions"):
        if key in values and not isinstance(values[key], str):
            values[key] = json.dumps(values[key], ensure_ascii=False, sort_keys=True,
                                     default=str)
    if not values:
        raise ValueError("Keine änderbaren Felder übermittelt")
    if table in {"p31_actors", "p31_campaigns"}:
        values["attribution_status"] = "unverified"
        values["attribution_confidence"] = "unknown"
    values["updated_at"] = db.now()
    old = {k: row[k] for k in values if k in row.keys()}
    _update_core(con, table, uid_field, uid, values)
    audit_change(con, actor, client_ip, "gtintel_entity_updated", table, uid, old, values,
                 reason, actor_id=actor_id, object_uid=uid)
    return {"uid": uid, "updated": sorted(values)}


def entities(con, table: str, limit: int = 200) -> dict:
    return _limited(con, table, limit)


# ---------------------------------------------------------------------------
# Lokale, lesende Aggregation – missing statt erfundener Werte
# ---------------------------------------------------------------------------
def _count(con, table: str, where: str = "", args=()):
    if not _table_exists(con, table):
        return None
    try:
        row = db.one(con, f"SELECT COUNT(*) AS n FROM {table}" +
                     (f" WHERE {where}" if where else ""), tuple(args))
        return int(row["n"]) if row else None
    except Exception:
        return None


def _scalar(con, sql: str, args=()):
    try:
        row = db.one(con, sql, tuple(args))
    except Exception:
        return None
    if not row:
        return None
    values = list(row.values())
    return values[0] if values else None


def _value(con, table: str, column: str, order: str = "created_at"):
    if column not in _columns(con, table):
        return None
    try:
        return _scalar(con, f"SELECT {column} AS v FROM {table} WHERE {column} IS NOT NULL "
                            f"ORDER BY {order} DESC LIMIT 1")
    except Exception:
        return None


def _metric(uid: str, value, module: str, table: str, fields: str, period: str,
            kind: str = "measured", quality: str = "low", limitations=None,
            category: str = "") -> dict:
    available = value is not None
    kind = kind if kind in VALUE_KINDS else "missing"
    if not available:
        kind = "missing"
        quality = "missing"
    return {
        "metric_uid": uid, "value": value if available else None,
        "value_kind": kind, "data_available": 1 if available else 0,
        "data_quality": quality if available else "missing",
        "sources": [{"module": module, "table": table, "fields": fields}],
        "limitations": list(limitations or (
            ["Nur lokale Daten; fehlende Werte sind missing"] if available else
            ["Keine lokalen Daten vorhanden; kein externer Feed"])),
        "measurement_period": period, "model_version": "1.0", "category": category,
    }


def _bundle(category: str, items: list[dict], note: str = "") -> dict:
    return {
        "category": category, "items": items,
        "missing_metrics": [item["metric_uid"] for item in items
                            if item.get("value_kind") == "missing"],
        "data_stand": db.now(), "note": note,
    }


def _count_metric(con, uid, table, module, fields="COUNT(*)", period="current",
                  category=""):
    count = _count(con, table)
    return _metric(uid, count if count else None, module, table, fields, period,
                   category=category)


def sources_category(con) -> dict:
    items = [
        _count_metric(con, "documented_sources", "p31_sources", "P31",
                      "source_uid,status", category="sources"),
        _metric("external_source_status", None, "external", "p31_sources", "status",
                "current", category="sources",
                limitations=["Externe Feeds hart deaktiviert"]),
    ]
    return _bundle("sources", items)


def indicators(con) -> dict:
    return _bundle("indicators", [
        _count_metric(con, "active_indicators", "p31_indicators", "P7",
                      "p7_ioc_ref", category="indicators"),
        _count_metric(con, "indicator_sightings", "p31_indicator_sightings", "P31",
                      "observed_at", category="indicators"),
    ])


def feeds_category(con) -> dict:
    return _bundle("feeds", [
        _count_metric(con, "feed_references", "p31_feeds", "P7",
                      "feed_uid,feed_type", category="feeds"),
        _metric("feed_freshness_hours", _value(con, "p31_feeds", "freshness_hours"),
                "P7", "p31_feeds", "freshness_hours", "current", category="feeds",
                limitations=["Kein Live-Feed; P7 bleibt System of Record"]),
    ])


def actors_category(con) -> dict:
    return _bundle("actors", [
        _count_metric(con, "actor_count", "p31_actors", "P7",
                      "p7_actor_ref", category="actors"),
        _metric("attribution_confidence", None, "P31", "p31_actors",
                "attribution_confidence", "current", category="actors",
                limitations=["Keine automatische Attribution; P7 bleibt Owner"]),
    ])


def campaigns_category(con) -> dict:
    return _bundle("campaigns", [
        _count_metric(con, "campaign_count", "p31_campaigns", "P7",
                      "campaign_uid", category="campaigns"),
        _count_metric(con, "campaign_links", "p31_campaign_links", "P31",
                      "linked_uid", category="campaigns"),
    ])


def observations_category(con) -> dict:
    return _bundle("observations", [
        _count_metric(con, "observation_count", "p31_observations", "P31",
                      "observed_at", category="observations"),
        _count_metric(con, "watchlist_items", "p31_watchlist_items", "P31",
                      "subject_uid", category="observations"),
    ])


def signals_category(con) -> dict:
    strength = _value(con, "p31_signals", "strength")
    return _bundle("signals", [
        _count_metric(con, "signal_count", "p31_signals", "P31",
                      "signal_uid", category="signals"),
        _metric("signal_strength", strength, "P31", "p31_signals", "strength", "current",
                kind="estimated", category="signals",
                limitations=["Lokal dokumentierte Signalstärke, keine externe Messung"]),
        _count_metric(con, "signal_correlations", "p31_signal_correlations", "P31",
                      "target_uid", category="signals"),
    ])


def correlations(con) -> dict:
    return _bundle("correlations", [
        _count_metric(con, "correlation_count", "p31_correlations", "P31",
                      "left_uid,right_uid,basis", category="correlations"),
        _count_metric(con, "signal_correlations", "p31_signal_correlations", "P31",
                      "signal_uid,target_uid", category="correlations"),
    ], note="Lesend; diese Abfrage erzeugt keine Korrelationen.")


def scoring(con) -> dict:
    score = _value(con, "p31_scores", "score")
    return _bundle("scoring", [
        _metric("current_score", score, "P31", "p31_scores", "score", "current",
                category="scoring"),
        _metric("forecast_score", _value(con, "p31_score_history", "score"), "P31",
                "p31_score_history", "score", "current", kind="forecast",
                category="scoring",
                limitations=["Prognose ist keine Zusage und keine externe Bewertung"]),
    ])


def mitre_category(con) -> dict:
    coverage = _value(con, "p31_mitre_mappings", "coverage")
    return _bundle("mitre", [
        _count_metric(con, "mitre_techniques", "p31_mitre_techniques", "P7",
                      "p7_technique_ref", category="mitre"),
        _metric("mitre_coverage", coverage, "P7", "p31_mitre_mappings", "coverage",
                "current", category="mitre",
                limitations=["P7 bleibt Owner der MITRE-Techniken"]),
    ])


def exposure_category(con) -> dict:
    return _bundle("exposure", [
        _metric("exposure_score", _value(con, "p31_exposures", "exposure_score"), "P8",
                "p31_exposures", "exposure_score", "current", category="exposure",
                limitations=["Nur P8-Referenzen; ohne lokale Bewertung missing"]),
        _count_metric(con, "exposure_factors", "p31_exposure_factors", "P31",
                      "factor,weight", category="exposure"),
    ])


def vulnerabilities_category(con) -> dict:
    return _bundle("vulnerabilities", [
        _count_metric(con, "vulnerability_references", "p31_vulnerabilities", "P8",
                      "p8_vuln_ref", category="vulnerabilities"),
        _count_metric(con, "asset_exposures", "p31_asset_exposures", "P8",
                      "asset_uid,vulnerability_uid", category="vulnerabilities"),
    ])


def assets_category(con) -> dict:
    return _bundle("assets", [
        _count_metric(con, "asset_references", "p31_assets", "P8",
                      "p8_asset_ref", category="assets"),
        _count_metric(con, "exposure_links", "p31_asset_exposures", "P8",
                      "link_uid", category="assets"),
    ])


def remediation_category(con) -> dict:
    return _bundle("remediation", [
        _count_metric(con, "remediation_actions", "p31_remediation_actions", "P31",
                      "priority,due_at", category="remediation"),
        _count_metric(con, "remediation_history", "p31_remediation_history", "P31",
                      "status_from,status_to", category="remediation"),
    ])


def risk_category(con) -> dict:
    return _bundle("risk", [
        _metric("risk_score", _value(con, "p31_risk_scores", "score"), "P31",
                "p31_risk_scores", "score", "current", category="risk",
                limitations=["Ohne lokale Bewertung missing; keine automatische Risikoerfindung"]),
        _count_metric(con, "open_risks", "p31_risks", "P31", "risk_uid,risk_level",
                      category="risk"),
    ])


def geopolitics(con) -> dict:
    events = _count(con, "p31_geopolitical_events")
    weight = _value(con, "p31_geopolitical_indicators", "weight")
    value = round(float(weight), 4) if weight is not None and events else None
    return _bundle("geopolitics", [
        _count_metric(con, "geopolitical_events", "p31_geopolitical_events", "P31",
                      "country,region,event_date", category="geopolitics"),
        _metric("geopolitical_risk_index", value, "P31", "p31_geopolitical_indicators",
                "weight,event_uid", "current", kind="estimated", category="geopolitics",
                limitations=["Kein externer Geopolitik-Feed; nur lokale Dokumentation"]),
    ])


def watchlist_category(con) -> dict:
    return _bundle("watchlist", [
        _count_metric(con, "watchlists", "p31_watchlist", "P31", "watch_uid",
                      category="watchlist"),
        _count_metric(con, "watchlist_entries", "p31_watchlist_items", "P31",
                      "subject_uid", category="watchlist"),
    ])


def hunt_category(con) -> dict:
    return _bundle("hunt", [
        _count_metric(con, "hunt_queue_size", "p31_hunt_queue", "P31", "hunt_uid,status",
                      category="hunt"),
        _count_metric(con, "hunt_tasks_open", "p31_hunt_tasks", "P31", "task_uid,assignee",
                      category="hunt"),
    ])


def ai_category(con) -> dict:
    blocks = _scalar(con, "SELECT COALESCE(SUM(injection_blocked),0) AS v FROM p31_ai_analyses")
    return _bundle("ai", [
        _count_metric(con, "local_analyses", "p31_ai_analyses", "P31", "analysis_uid",
                      category="ai"),
        _metric("injection_blocks", int(blocks) if blocks else None, "ai_guardrail",
                "p31_ai_analyses", "injection_blocked", "current", category="ai",
                limitations=["Externe KI hart deaktiviert"]),
    ])


def baseline_category(con) -> dict:
    return _bundle("baseline", [
        _count_metric(con, "documented_data_points", "p31_data_points", "P31",
                      "point_uid,observed_at", category="baseline"),
        _count_metric(con, "snapshots", "p31_snapshots", "P31", "snapshot_uid,data_stand",
                      category="baseline"),
        _metric("external_threat_context", None, "P31", "p31_sources", "status",
                "current", category="baseline",
                limitations=["Externe Bedrohungslage wird nicht erfunden"]),
    ])


CATEGORY_FUNCTIONS = {
    "sources": sources_category,
    "indicators": indicators,
    "feeds": feeds_category,
    "actors": actors_category,
    "campaigns": campaigns_category,
    "observations": observations_category,
    "signals": signals_category,
    "correlations": correlations,
    "scoring": scoring,
    "mitre": mitre_category,
    "exposure": exposure_category,
    "vulnerabilities": vulnerabilities_category,
    "assets": assets_category,
    "remediation": remediation_category,
    "risk": risk_category,
    "geopolitics": geopolitics,
    "watchlist": watchlist_category,
    "hunt": hunt_category,
    "ai": ai_category,
    "baseline": baseline_category,
}


def overview(con) -> dict:
    return {
        "schema_version": db.SCHEMA_VERSION, "p31_tables": len(P31_TABLES),
        "table_names": list(P31_TABLES), "views": len(VIEW_IDS),
        "view_ids": list(VIEW_IDS), "report_types": len(REPORT_TYPES),
        "permissions": 21, "hard_disabled_flags": _flags(),
        "network_calls": 0, "external_feeds": False, "live_collection": False,
        "auto_attribution": False,
        "p7_owner": "IOCs, Feeds, Actors, Campaigns, MITRE-Techniken",
        "p8_owner": "Vulnerabilities und Assets",
        "limitations": [
            "Keine erfundenen Actors, Campaigns oder Attributionen.",
            "Fehlende Daten sind value=None / value_kind=missing / data_available=0.",
        ],
        "data_stand": db.now(),
    }


def category(con, name: str) -> dict:
    fn = CATEGORY_FUNCTIONS.get(name)
    if fn is None:
        raise ValueError("Unbekannte Kategorie")
    return fn(con)


def catalog(con, limit: int = 200) -> dict:
    data = _limited(con, "p31_metrics", limit)
    data["report_types"] = [{"type": key, "description": value}
                            for key, value in REPORT_TYPES.items()]
    return data


def indicator_sightings(con, indicator_uid: str, limit: int = 200) -> dict:
    lim = max(1, min(int(limit or 200), 500))
    rows = db.rows(con, "SELECT * FROM p31_indicator_sightings WHERE indicator_uid=? "
                        "ORDER BY id DESC LIMIT ?", (indicator_uid, lim))
    return {"items": [dict(r) for r in rows], "total": len(rows),
            "indicator_uid": str(indicator_uid)[:180]}


def actor_profile(con, actor_uid: str) -> dict:
    row = db.one(con, "SELECT * FROM p31_actors WHERE actor_uid=?", (actor_uid,))
    if not row:
        raise LookupError("Actor-Referenz nicht gefunden")
    aliases = db.rows(con, "SELECT * FROM p31_actor_aliases WHERE actor_uid=? ORDER BY id DESC LIMIT 100",
                      (actor_uid,))
    return {"item": dict(row), "aliases": [dict(r) for r in aliases],
            "attribution_status": "unverified", "attribution_confidence": "unknown",
            "owner": "P7", "network_calls": 0}


def campaign_timeline(con, campaign_uid: str) -> dict:
    row = db.one(con, "SELECT * FROM p31_campaigns WHERE campaign_uid=?", (campaign_uid,))
    if not row:
        raise LookupError("Campaign-Referenz nicht gefunden")
    links = db.rows(con, "SELECT * FROM p31_campaign_links WHERE campaign_uid=? "
                         "ORDER BY id DESC LIMIT 100", (campaign_uid,))
    return {"item": dict(row), "timeline": [dict(r) for r in links],
            "attribution_status": "unverified", "owner": "P7", "network_calls": 0}


def correlate_signal(con, signal_uid: str, target_uid: str, score, reason: str,
                     actor, client_ip, actor_id=None) -> dict:
    _require_reason(reason)
    row = db.one(con, "SELECT signal_uid FROM p31_signals WHERE signal_uid=?", (signal_uid,))
    if not row:
        raise LookupError("Signal nicht gefunden")
    uid = "GTINTEL-COR-" + _fingerprint(signal_uid, target_uid, db.now(),
                                        secrets.token_hex(4)).upper()
    _insert_core(con, "p31_signal_correlations", {
        "correlation_uid": uid, "title": "Lokale Signal korrelation", "status": "documented",
        "signal_uid": signal_uid, "target_uid": str(target_uid)[:180],
        "score": float(score) if score is not None else None,
        "value_kind": "measured" if score is not None else "missing",
        "data_available": 1 if score is not None else 0,
        "data_quality": "low" if score is not None else "missing",
        "basis": "local_reference", "reason": redact(reason, 500),
        "created_by": str(actor)[:120], "created_at": db.now(), "updated_at": db.now(),
    })
    audit_change(con, actor, client_ip, "gtintel_signal_correlated", "p31_signal_correlations",
                 uid, {}, {"signal_uid": signal_uid, "target_uid": target_uid}, reason,
                 actor_id=actor_id, object_uid=uid)
    return {"correlation_uid": uid, "signal_uid": signal_uid, "target_uid": target_uid,
            "network_calls": 0, "automatic_attribution": False}


def assess_exposure(con, data: dict, reason: str, actor, client_ip, actor_id=None) -> dict:
    _require_reason(reason)
    if not isinstance(data, dict):
        raise ValueError("Daten müssen ein Objekt sein")
    values = {k: (v if isinstance(v, (int, float)) else _clean(v, 1000))
              for k, v in data.items()
              if k in _columns(con, "p31_exposures") and k not in {"exposure_uid", "created_at"}}
    uid = "GTINTEL-EXP-" + _fingerprint(json.dumps(values, ensure_ascii=False, sort_keys=True,
                                                   default=str), db.now(),
                                        secrets.token_hex(4)).upper()
    values.update({
        "exposure_uid": uid, "title": _clean(values.get("title", "Expositionsbewertung"), 120),
        "status": "documented", "scope": _clean(values.get("scope", "local"), 80),
        "data_available": 1 if values.get("exposure_score") is not None else 0,
        "value": values.get("exposure_score"),
        "value_kind": "measured" if values.get("exposure_score") is not None else "missing",
        "data_quality": "low" if values.get("exposure_score") is not None else "missing",
        "source_module": "P8", "reason": redact(reason, 500),
        "created_by": str(actor)[:120], "created_at": db.now(), "updated_at": db.now(),
    })
    if not values["data_available"]:
        values["exposure_score"] = None
        values["value"] = None
    _insert_core(con, "p31_exposures", values)
    audit_change(con, actor, client_ip, "gtintel_exposure_assessed", "p31_exposures", uid,
                 {}, {"scope": values["scope"]}, reason, actor_id=actor_id, object_uid=uid)
    return {"exposure_uid": uid, "exposure_score": values.get("exposure_score"),
            "value_kind": values["value_kind"], "data_available": values["data_available"],
            "owner": "P8", "network_calls": 0}


def score_risk(con, data: dict, reason: str, actor, client_ip, actor_id=None) -> dict:
    _require_reason(reason)
    if not isinstance(data, dict):
        raise ValueError("Daten müssen ein Objekt sein")
    likelihood = data.get("likelihood")
    impact = data.get("impact")
    score = data.get("score")
    if score is None and isinstance(likelihood, (int, float)) and isinstance(impact, (int, float)):
        score = round(float(likelihood) * float(impact) * 100.0, 2)
    risk_uid = "GTINTEL-RISK-" + _fingerprint(json.dumps(data, ensure_ascii=False,
                            sort_keys=True, default=str), db.now(), secrets.token_hex(4)).upper()
    _insert_core(con, "p31_risks", {
        "risk_uid": risk_uid, "title": _clean(data.get("title", "Lokale Risikobewertung"), 120),
        "status": "documented", "scope": _clean(data.get("scope", "local"), 80),
        "risk_level": _clean(data.get("risk_level", "unavailable"), 40),
        "likelihood": likelihood if isinstance(likelihood, (int, float)) else None,
        "impact": impact if isinstance(impact, (int, float)) else None,
        "value": score, "value_kind": "measured" if score is not None else "missing",
        "data_available": 1 if score is not None else 0,
        "data_quality": "low" if score is not None else "missing",
        "reason": redact(reason, 500), "created_by": str(actor)[:120],
        "created_at": db.now(), "updated_at": db.now(),
    })
    score_uid = "GTINTEL-RS-" + _fingerprint(risk_uid, score, db.now(),
                                             secrets.token_hex(4)).upper()
    _insert_core(con, "p31_risk_scores", {
        "risk_score_uid": score_uid, "title": "Lokaler Risikoscore", "status": "documented",
        "risk_uid": risk_uid, "score": score, "observed_at": db.now(),
        "value": score, "value_kind": "measured" if score is not None else "missing",
        "data_available": 1 if score is not None else 0,
        "data_quality": "low" if score is not None else "missing",
        "reason": redact(reason, 500), "created_by": str(actor)[:120],
        "created_at": db.now(), "updated_at": db.now(),
    })
    audit_change(con, actor, client_ip, "gtintel_risk_scored", "p31_risk_scores", score_uid,
                 {}, {"risk_uid": risk_uid, "score": score}, reason, actor_id=actor_id,
                 object_uid=score_uid)
    return {"risk_uid": risk_uid, "risk_score_uid": score_uid, "score": score,
            "value_kind": "measured" if score is not None else "missing",
            "automatic_attribution": False, "network_calls": 0}


def _owned_category(name: str) -> dict:
    owners = {
        "objectives": "P30", "initiatives": "P30", "notifications": "P31",
    }
    return {
        "items": [], "total": 0, "owner": owners.get(name, "P31"),
        "limitations": ["Keine eigenen Stammdaten; andere Phasen bleiben Owner."],
        "external_notifications": False,
    }


def objectives(con, limit: int = 200) -> dict:
    return _owned_category("objectives")


def initiatives(con, limit: int = 200) -> dict:
    return _owned_category("initiatives")


def notifications(con, limit: int = 200) -> dict:
    return _owned_category("notifications")


def metric_data(con, limit: int = 200) -> dict:
    data = _limited(con, "p31_metrics", limit)
    data["categories"] = sorted(CATEGORY_FUNCTIONS)
    return data


def snapshots(con, limit: int = 200) -> dict:
    return _limited(con, "p31_snapshots", limit)


def snapshot_series(con, limit: int = 200) -> dict:
    return _limited(con, "p31_data_points", limit)


def approvals(con, limit: int = 200) -> dict:
    return _limited(con, "p31_approvals", limit)


def _approval_count(con, action_uid: str) -> int:
    row = db.one(con, "SELECT COUNT(*) AS n FROM p31_approvals WHERE action_uid=? "
                      "AND status='approved'", (action_uid,))
    return int(row["n"]) if row else 0


def approve(con, approval_uid: str, reason: str, actor, actor_id, client_ip) -> dict:
    _require_reason(reason)
    row = db.one(con, "SELECT * FROM p31_approvals WHERE approval_uid=?", (approval_uid,))
    if not row:
        raise LookupError("Freigabe nicht gefunden")
    action_uid = str(row["action_uid"] or approval_uid)
    required = int(getattr(config, "GTINTEL_REQUIRED_APPROVALS", 2))
    if str(actor) == str(row["created_by"] or ""):
        raise ValueError("Antragsteller darf nicht selbst freigeben")
    duplicate = db.one(con, "SELECT approval_uid FROM p31_approvals WHERE action_uid=? "
                            "AND approver=? AND status='approved'", (action_uid, str(actor)))
    if duplicate:
        raise ValueError("Doppelte Freigabe nicht erlaubt")
    con.execute("UPDATE p31_approvals SET status='approved',approver=?,updated_at=? "
                "WHERE approval_uid=?", (str(actor)[:120], db.now(), approval_uid))
    count = _approval_count(con, action_uid) + 1
    audit_change(con, actor, client_ip, "gtintel_approved", "p31_approvals", approval_uid,
                 {}, {"action_uid": action_uid, "count": count}, reason, actor_id=actor_id,
                 object_uid=approval_uid)
    return {"approval_uid": approval_uid, "approvals": count, "required": required,
            "published": count >= required}


def recalculate(con, reason: str, actor, client_ip, actor_id=None) -> dict:
    """Lokale Neuberechnung: missing-Werte werden als fehlende Daten gespeichert."""
    _require_reason(reason)
    summaries = {}
    points = 0
    for name, fn in CATEGORY_FUNCTIONS.items():
        data = fn(con)
        summaries[name] = {"items": len(data.get("items", [])),
                           "missing": len(data.get("missing_metrics", []))}
        for item in data.get("items", []):
            uid = "GTINTEL-DP-" + _fingerprint(name, item["metric_uid"], db.now(),
                                               secrets.token_hex(4)).upper()
            _insert_core(con, "p31_data_points", {
                "point_uid": uid, "title": item["metric_uid"], "status": "recorded",
                "category": item.get("category", name), "metric_uid": item["metric_uid"],
                "period_from": item.get("measurement_period", ""),
                "value": item["value"], "value_kind": item["value_kind"],
                "data_available": item["data_available"],
                "data_quality": item["data_quality"],
                "sources": json.dumps(item["sources"], ensure_ascii=False, sort_keys=True),
                "limitations": json.dumps(item["limitations"], ensure_ascii=False),
                "observed_at": db.now(), "reason": redact(reason, 500),
                "created_by": str(actor)[:120], "created_at": db.now(),
                "updated_at": db.now(),
            })
            points += 1
    uid = "GTINTEL-SNP-" + _fingerprint(db.now(), secrets.token_hex(4)).upper()
    _insert_core(con, "p31_snapshots", {
        "snapshot_uid": uid, "title": "P31 Momentaufnahme", "status": "recorded",
        "scope": "all_categories", "data_stand": db.now(),
        "details": json.dumps(summaries, ensure_ascii=False, sort_keys=True),
        "sources": json.dumps([{"module": "P31", "table": "p31_data_points",
                                "fields": "value,value_kind,data_quality"}]),
        "limitations": json.dumps(["Nur lokale Referenzen; keine externen Feeds"],
                                  ensure_ascii=False),
        "reason": redact(reason, 500), "created_by": str(actor)[:120],
        "created_at": db.now(), "updated_at": db.now(),
    })
    audit_change(con, actor, client_ip, "gtintel_recalculated", "p31_snapshots", uid,
                 {}, summaries, reason, actor_id=actor_id, object_uid=uid)
    return {"snapshot_uid": uid, "data_points": points, "categories": summaries,
            "generated_at": db.now(), "network_calls": 0}


def ai_analysis(con, question: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    _require_reason(reason)
    text = redact(question, 2000)
    _check_injection(con, text, actor, "gtintel_ai_analyst")
    data = overview(con)
    exposure = exposure_category(con)["items"][0]
    risk = risk_category(con)["items"][0]
    answer = (
        "Lokale, deterministische Bedrohungsanalyse ohne externe KI: "
        f"{data['p31_tables']} P31-Tabellen, {data['views']} Views, "
        f"{data['report_types']} Berichtstypen. "
        f"Expositionsscore: {exposure['value'] if exposure['value'] is not None else 'missing'}; "
        f"Risikoscore: {risk['value'] if risk['value'] is not None else 'missing'}. "
        "P7 bleibt System of Record für IOCs, Actors, Campaigns, Feeds und MITRE; "
        "P8 bleibt Owner für Vulnerabilities und Assets. Es gibt keine automatische "
        "Attribution, keine externen Feeds und keine Netzwerkzugriffe."
    )
    citations = [
        {"module": "P31", "table": "p31_indicators", "detail": "lokale IOC-Referenzen"},
        {"module": "P7", "table": "iocs", "detail": "System of Record"},
        {"module": "P8", "table": "vulnerabilities", "detail": "Owner für Schwachstellen"},
        {"module": "P31", "table": "p31_metrics", "detail": "missing-Semantik"},
    ]
    uncertainties = [
        "Fehlende lokale Daten werden als missing ausgewiesen, nie als Nullmessung.",
        "Keine automatische Attribution; Actors und Campaigns bleiben unverifiziert.",
        "Kein externer Geopolitik-Feed; Aussagen stammen nur aus lokaler Dokumentation.",
        "Prognosen und Schätzwerte sind explizit gekennzeichnet und keine Zusage.",
    ]
    uid = "GTINTEL-AI-" + _fingerprint(text, db.now(), secrets.token_hex(4)).upper()
    _insert_core(con, "p31_ai_analyses", {
        "analysis_uid": uid, "title": "Lokale Bedrohungsanalyse", "status": "generated",
        "question": text, "answer": answer,
        "details": json.dumps({"citations": citations, "uncertainties": uncertainties},
                              ensure_ascii=False),
        "sources": json.dumps(citations, ensure_ascii=False),
        "limitations": json.dumps(uncertainties, ensure_ascii=False),
        "source_module": "P31", "injection_blocked": 0, "reason": redact(reason, 500),
        "created_by": str(actor)[:120], "created_at": db.now(), "updated_at": db.now(),
    })
    audit_change(con, actor, client_ip, "gtintel_ai_analyzed", "p31_ai_analyses", uid, {},
                 {"question": text, "flags": []}, reason, actor_id=actor_id, object_uid=uid)
    return {"analysis_uid": uid, "mode": "local_deterministic",
            "provider_status": "no_external_provider", "question": text, "answer": answer,
            "citations": citations, "uncertainties": uncertainties, "injection_flags": []}


# ---------------------------------------------------------------------------
# Berichte und Exporte
# ---------------------------------------------------------------------------
def report_catalog() -> dict:
    return {"items": [{"type": key, "description": value}
                      for key, value in REPORT_TYPES.items()]}


def reports(con, limit: int = 200) -> dict:
    return _limited(con, "p31_reports", limit)


def export_audit(con, limit: int = 200) -> dict:
    return _limited(con, "p31_export_audit", limit)


_REPORT_CATEGORIES = {
    "daily_threat_brief": ("indicators", "feeds", "signals"),
    "weekly_threat_brief": ("indicators", "observations", "signals", "correlations"),
    "monthly_threat_brief": ("scoring", "correlations", "risk", "geopolitics"),
    "geopolitical_risk": ("geopolitics", "risk"),
    "actor_profile": ("actors", "campaigns"),
    "campaign_tracking": ("campaigns", "observations"),
    "indicator_trends": ("indicators", "feeds"),
    "exposure_assessment": ("exposure", "vulnerabilities", "assets"),
    "mitre_coverage": ("mitre", "indicators"),
    "remediation_priorities": ("remediation", "vulnerabilities"),
    "executive_threat_brief": ("risk", "exposure", "geopolitics", "scoring"),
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
                 "data_quality": "missing", "measurement_period": "current",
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


def generate_report(con, report_type, fmt=None, period_from="", period_to="", reason="",
                    actor="system", ip="", *, client_ip=None, format=None, actor_id=None):
    """Erzeugt einen Bericht und liefert (content, media_type, report_uid)."""
    _require_reason(reason)
    fmt = fmt or format or "json"
    fmt = str(fmt).lower()
    if fmt not in {"json", "csv", "xlsx", "pdf"}:
        raise ValueError("Ungültiges Format")
    ip = client_ip if client_ip is not None else ip
    rows, method = _report_rows(con, str(report_type))
    limit = _int_setting(con, "gtintel.report.max_rows",
                         getattr(config, "GTINTEL_MAX_REPORT_ROWS", 5000))
    rows = rows[:max(1, min(int(limit), 5000))]
    meta = {
        "report_type": report_type, "period_from": redact(period_from, 40),
        "period_to": redact(period_to, 40), "generated_at": db.now(), "data_stand": db.now(),
        "method": method, "sources": ["p31_local_db", "p7_p8_read_only_references"],
        "note": "Nur lokale Daten; fehlende Werte sind missing; keine automatische Attribution.",
    }
    if fmt == "json":
        content = json.dumps({"meta": meta, "rows": rows}, ensure_ascii=False,
                             indent=2).encode("utf-8")
        media = "application/json"
    elif fmt == "csv":
        content = _csv(rows)
        media = "text/csv; charset=utf-8"
    elif fmt == "xlsx":
        content = _xlsx(rows, str(report_type))
        media = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    else:
        content = _pdf("P31 " + str(report_type), rows, meta)
        media = "application/pdf"
    uid = "GTINTEL-RPT-" + _fingerprint(report_type, fmt, db.now(), secrets.token_hex(4)).upper()
    _insert_core(con, "p31_reports", {
        "report_uid": uid, "title": str(report_type)[:120], "status": "generated",
        "report_type": str(report_type)[:80], "format": fmt,
        "period_from": redact(period_from, 40), "period_to": redact(period_to, 40),
        "method": method, "sources": json.dumps(meta["sources"], ensure_ascii=False),
        "data_stand": meta["data_stand"], "rows": len(rows), "bytes": len(content),
        "reason": redact(reason, 500), "created_by": str(actor)[:120],
        "created_at": db.now(), "updated_at": db.now(),
    })
    _insert_core(con, "p31_export_audit", {
        "export_uid": uid, "title": "Exportprotokoll", "status": "documented",
        "report_uid": uid, "format": fmt, "rows": len(rows), "bytes": len(content),
        "client_ip": str(ip)[:80], "reason": redact(reason, 500),
        "created_by": str(actor)[:120], "created_at": db.now(), "updated_at": db.now(),
    })
    audit_change(con, actor, ip, "gtintel_report_generated", "p31_reports", uid, {},
                 {"report_type": report_type, "format": fmt, "rows": len(rows)}, reason,
                 actor_id=actor_id, object_uid=uid)
    return content, media, uid


# Kompatibilitätsnamen für Router-Varianten; die primären Namen bleiben verbindlich.
audit = audit_events
import_sources = import_document
ai_gtintel_analysis = ai_analysis
recalculate_scores = recalculate
status_signal = correlate_signal
