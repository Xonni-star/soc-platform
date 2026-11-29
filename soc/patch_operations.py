"""P27 – Vulnerability Remediation & Patch Operations.

Alle Daten stammen aus der lokalen SOC-Datenbank oder aus explizit
übermittelten, nicht vertrauenswürdigen lokalen JSON-Dokumenten. Es gibt keine
Verbindung zu externen Projekten, keine externen Provider und keine produktiven
Aktionen. Deployment-Läufe sind ausschließlich dokumentierte Dry-Runs mit
Vier-Augen-Freigabe; es wird nichts installiert, deployt oder versendet.

P8 bleibt alleiniger Eigentümer von CVE-, Schwachstellen- und Assetdaten. P27
speichert nur pseudonyme Referenzen (``finding_ref``, ``vulnerability_ref``,
``asset_ref``, ``cve_ref``) und eigene Remediation-/Patch-Artefakte. Es werden
weder CVEs noch Schwachstellen noch Assets angelegt oder dupliziert.

Vorhandene lokale Engines werden reused: P3 RBAC/Audit, P4 Detection, P8
Schwachstellen, P10 SOAR, P13 lokale deterministische KI. P23 wird nur lesend referenziert
und wird nicht simuliert.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import textwrap
from io import BytesIO

from . import ai, config, db, detection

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

# Nur dokumentierte Betriebsparameter sind änderbar. Die sechs hart deaktivierten
# Sicherheitsflags sind Konstanten und können nicht über die API umgeschaltet werden.
ALLOWED_SETTINGS = {
    "patch.spec.max_bytes", "patch.findings.max", "patch.runs.max",
    "patch.report.max_rows", "patch.inline.max_chars", "patch.risk.warn_ratio",
    "patch.approvals.required",
}
LOCKED_SETTINGS = {
    "patch.external_ticket_enabled", "patch.deployment_execution_enabled",
    "patch.external_notifications_enabled", "patch.external_ai_enabled",
    "patch.auto_schedule_enabled", "patch.asset_inventory_sync_enabled",
}

REPORT_TYPES = {
    "remediation_status": "Lokaler Remediation-Status aus P27-Daten.",
    "patch_compliance": "Soll-/Ist-Abgleich lokaler Patch-Gruppen.",
    "sla_performance": "Dokumentierte SLA-Statuswerte ohne externe Daten.",
    "deployment_readiness": "Vorbereitete Läufe und Vier-Augen-Freigaben.",
    "deployment_results": "Ergebnisse lokaler Dry-Runs ohne echte Deploymentwirkung.",
    "exception_register": "Risikoakzeptanzen und Ausnahmen mit Freigabespur.",
    "risk_reduction": "Nachvollziehbare Priorisierungen auf P8-Referenzen.",
    "asset_group_coverage": "Abdeckung referenzierter P8-Assets in Patch-Gruppen.",
    "rollback_readiness": "Vorbereitete Rollback-Pläne und Aktionen.",
    "verification_evidence": "Lokale Verifikationen und Nachweise.",
    "lessons_learned": "Dokumentierte Erkenntnisse aus Remediation und Dry-Runs.",
}
REPORT_DESCRIPTIONS = REPORT_TYPES

VIEW_IDS = (
    "patch-command-center", "patch-vulnerability-backlog", "patch-prioritization",
    "patch-exceptions", "patch-remediation-tasks", "patch-asset-groups",
    "patch-policies", "patch-catalog", "patch-compliance", "patch-sla-tracking",
    "patch-maintenance-windows", "patch-change-management", "patch-deployment-plans",
    "patch-deployment-runs", "patch-rollback-plans", "patch-verification",
    "patch-evidence", "patch-analytics", "patch-ai-assistant", "patch-reports",
    "patch-settings",
)

P27_TABLES = (
    "p27_sources", "p27_settings", "p27_audit_events", "p27_approvals",
    "p27_connectors", "p27_connector_tests", "p27_findings", "p27_finding_links",
    "p27_prioritizations", "p27_exceptions", "p27_tasks", "p27_task_dependencies",
    "p27_asset_groups", "p27_asset_group_members", "p27_policies", "p27_patch_catalog",
    "p27_patch_packages", "p27_patch_compliance", "p27_sla_policies", "p27_sla_tracking",
    "p27_maintenance_windows", "p27_schedule_entries", "p27_change_records",
    "p27_deployment_plans", "p27_plan_steps", "p27_deployment_runs", "p27_run_targets",
    "p27_rollback_plans", "p27_rollback_actions", "p27_verifications", "p27_test_results",
    "p27_evidence", "p27_metrics", "p27_analytics_snapshots", "p27_lessons_learned",
    "p27_compliance_records", "p27_notifications", "p27_notification_templates",
    "p27_ai_analyses", "p27_reports", "p27_event_links", "p27_baselines",
    "p27_export_audit",
)

# Systemtabellen werden ausschließlich vom Service selbst beschrieben.
CORE_TABLES = {
    "p27_sources", "p27_settings", "p27_audit_events", "p27_approvals",
    "p27_connectors", "p27_connector_tests", "p27_ai_analyses", "p27_reports",
    "p27_event_links", "p27_export_audit",
}

CONNECTOR_KINDS = ("ticketing", "asset", "patch_source", "identity", "notification", "ai")

# Feste Tabellenfreigabe. Jede Tabelle besitzt einen eigenen UID-Präfix; Spalten,
# die im Schema nicht vorhanden sind, werden beim Schreiben verworfen.
ENTITY_SPECS = {
    "p27_findings": {"uid": "finding_uid", "prefix": "PHASE27-FIND-", "defaults": {}},
    "p27_finding_links": {"uid": "link_uid", "prefix": "PHASE27-FLNK-", "defaults": {}},
    "p27_prioritizations": {"uid": "prioritization_uid", "prefix": "PHASE27-PRIO-", "defaults": {}},
    "p27_exceptions": {"uid": "exception_uid", "prefix": "PHASE27-EXC-", "defaults": {}},
    "p27_tasks": {"uid": "task_uid", "prefix": "PHASE27-TASK-", "defaults": {}},
    "p27_task_dependencies": {"uid": "dependency_uid", "prefix": "PHASE27-DEP-", "defaults": {}},
    "p27_asset_groups": {"uid": "asset_group_uid", "prefix": "PHASE27-AGRP-", "defaults": {}},
    "p27_asset_group_members": {"uid": "member_uid", "prefix": "PHASE27-AGM-", "defaults": {}},
    "p27_policies": {"uid": "policy_uid", "prefix": "PHASE27-POL-", "defaults": {}},
    "p27_patch_catalog": {"uid": "patch_uid", "prefix": "PHASE27-PAT-", "defaults": {}},
    "p27_patch_packages": {"uid": "package_uid", "prefix": "PHASE27-PKG-", "defaults": {}},
    "p27_patch_compliance": {"uid": "compliance_uid", "prefix": "PHASE27-COM-", "defaults": {}},
    "p27_sla_policies": {"uid": "sla_policy_uid", "prefix": "PHASE27-SLA-", "defaults": {}},
    "p27_sla_tracking": {"uid": "tracking_uid", "prefix": "PHASE27-SLAT-", "defaults": {}},
    "p27_maintenance_windows": {"uid": "window_uid", "prefix": "PHASE27-MW-", "defaults": {}},
    "p27_schedule_entries": {"uid": "entry_uid", "prefix": "PHASE27-SE-", "defaults": {}},
    "p27_change_records": {"uid": "change_uid", "prefix": "PHASE27-CHG-", "defaults": {}},
    "p27_deployment_plans": {"uid": "plan_uid", "prefix": "PHASE27-PLAN-", "defaults": {}},
    "p27_plan_steps": {"uid": "step_uid", "prefix": "PHASE27-STEP-", "defaults": {}},
    "p27_deployment_runs": {"uid": "run_uid", "prefix": "PHASE27-RUN-", "defaults": {}},
    "p27_run_targets": {"uid": "target_uid", "prefix": "PHASE27-TGT-", "defaults": {}},
    "p27_rollback_plans": {"uid": "rollback_uid", "prefix": "PHASE27-RB-", "defaults": {}},
    "p27_rollback_actions": {"uid": "action_uid", "prefix": "PHASE27-RBA-", "defaults": {}},
    "p27_verifications": {"uid": "verification_uid", "prefix": "PHASE27-VER-", "defaults": {}},
    "p27_test_results": {"uid": "test_uid", "prefix": "PHASE27-TEST-", "defaults": {}},
    "p27_evidence": {"uid": "evidence_uid", "prefix": "PHASE27-EVD-", "defaults": {}},
    "p27_metrics": {"uid": "metric_uid", "prefix": "PHASE27-MET-", "defaults": {}},
    "p27_analytics_snapshots": {"uid": "snapshot_uid", "prefix": "PHASE27-ANS-", "defaults": {}},
    "p27_lessons_learned": {"uid": "lesson_uid", "prefix": "PHASE27-LESS-", "defaults": {}},
    "p27_compliance_records": {"uid": "record_uid", "prefix": "PHASE27-CREC-", "defaults": {}},
    "p27_notifications": {"uid": "notification_uid", "prefix": "PHASE27-NOT-", "defaults": {}},
    "p27_notification_templates": {"uid": "template_uid", "prefix": "PHASE27-NTPL-", "defaults": {}},
    "p27_baselines": {"uid": "baseline_uid", "prefix": "PHASE27-BASE-", "defaults": {}},
}

FIELD_ALIASES = {
    "p27_findings": {"finding": "finding_ref", "vulnerability": "vulnerability_ref",
                     "cve_id": "cve_ref", "risk_score": "score"},
    "p27_finding_links": {"event": "event_uid", "source": "source_ref"},
    "p27_prioritizations": {"finding": "finding_uid", "finding_ref": "finding_uid",
                            "explanation": "rationale"},
    "p27_exceptions": {"finding": "finding_uid", "finding_ref": "finding_uid",
                       "reason": "reason", "explanation": "rationale"},
    "p27_tasks": {"finding": "finding_uid", "finding_ref": "finding_uid",
                  "exception": "exception_uid", "reason": "rationale"},
    "p27_task_dependencies": {"depends_on": "depends_on_task_uid", "reason": "reason"},
    "p27_asset_groups": {"name": "title", "group": "title", "group_uid": "asset_group_uid"},
    "p27_asset_group_members": {"group": "asset_group_uid", "group_uid": "asset_group_uid",
                                "asset_group_ref": "asset_group_uid", "member": "asset_ref"},
    "p27_policies": {"name": "title", "rules": "rules", "reason": "reason"},
    "p27_patch_catalog": {"patch_id": "patch_ref", "cve_id": "cve_ref", "name": "title"},
    "p27_patch_packages": {"name": "version", "source": "source_ref"},
    "p27_patch_compliance": {"group": "asset_group_uid", "group_uid": "asset_group_uid",
                            "asset_group_ref": "asset_group_uid"},
    "p27_sla_policies": {"name": "severity", "ratio": "warn_ratio"},
    "p27_sla_tracking": {"sla_ref": "sla_policy_uid", "reason": "rationale"},
    "p27_schedule_entries": {"name": "title"},
    "p27_change_records": {"record_uid": "change_uid", "name": "title", "reason": "reason"},
    "p27_deployment_plans": {"name": "title", "change_ref": "change_uid", "reason": "rationale"},
    "p27_plan_steps": {"name": "action"},
    "p27_deployment_runs": {"plan_ref": "plan_uid", "plan": "plan_uid", "name": "status",
                           "reason": "reason", "explanation": "rationale"},
    "p27_run_targets": {"asset": "asset_ref"},
    "p27_rollback_plans": {"plan_ref": "plan_uid", "name": "title"},
    "p27_rollback_actions": {"ref": "ref_uid"},
    "p27_verifications": {"run_ref": "run_uid", "run": "run_uid", "outcome": "result",
                          "reason": "rationale"},
    "p27_test_results": {"name": "title"},
    "p27_evidence": {"artifact": "artifact_ref", "finding": "finding_uid",
                     "verification": "verification_uid"},
    "p27_metrics": {"reason": "detail"},
    "p27_analytics_snapshots": {"name": "snapshot_type", "sum": "summary"},
    "p27_lessons_learned": {"lesson": "recommendation", "reason": "recommendation"},
    "p27_compliance_records": {"exception": "exception_uid", "reason": "rationale"},
    "p27_notifications": {"title": "subject", "message": "body", "to": "recipients",
                          "email": "recipients"},
    "p27_notification_templates": {"name": "title"},
    "p27_baselines": {"name": "title", "type": "baseline_type"},
}

LISTABLE_TABLES = set(P27_TABLES)

# P8-Daten darf der Import niemals beschreiben; diese Namen werden strikt abgelehnt.
P8_OWNED_FIELDS = {
    "cve", "cves", "cve_data", "vulnerability", "vulnerabilities",
    "vulnerability_data", "asset", "assets", "asset_data", "inventory",
    "inventory_data", "inventar", "schwachstelle", "schwachstellen",
}

_JSON_TEXT_KEYS = {
    "summary", "detail", "old_values", "new_values", "rules", "tags", "recipients",
    "sources", "citations", "uncertainties", "injection_flags", "metrics", "redacted_detail",
}


# ---------------------------------------------------------------------------
# Redaction, Audit und generische Datenbankhilfen
# ---------------------------------------------------------------------------
def redact(value, limit: int = 500) -> str:
    """Maskiert sensible Werte und begrenzt die Länge für Audit/Storage."""
    text = CONTROL_PATTERN.sub(" ", str(value or ""))
    text = SECRET_VALUE_PATTERN.sub("[REDACTED]", text)
    text = SECRET_ASSIGN_PATTERN.sub(lambda m: f"{m.group(1)}=[REDACTED]", text)
    text = EMAIL_PATTERN.sub("[REDACTED_EMAIL]", text)
    text = PHONE_PATTERN.sub("[REDACTED_PHONE]", text)
    return " ".join(text.split())[:max(8, int(limit or 500))]


def _clean(value, limit: int = 200) -> str:
    return redact(value, limit)


def _identifier(value, limit: int = 300) -> str:
    """Behält UIDs und Referenzen unverändert; entfernt nur Steuerzeichen."""
    return CONTROL_PATTERN.sub(" ", str(value or "")).strip()[:max(8, int(limit or 300))]


def _safe_ref(value, limit: int = 200) -> str:
    """Referenz aus nicht vertrauenswürdigen Daten, ohne Secrets zu übernehmen."""
    raw = str(value or "").strip()
    if not raw:
        return ""
    if (SECRET_VALUE_PATTERN.search(raw) or SECRET_ASSIGN_PATTERN.search(raw)
            or EMAIL_PATTERN.search(raw) or PHONE_PATTERN.search(raw)):
        return ""
    return _identifier(raw, limit)


def _json(value, default):
    if value in (None, "", "null"):
        return default
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(value)
    except Exception:
        return default


def _fingerprint(*parts) -> str:
    raw = "|".join(str(p or "") for p in parts)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _canonical(value) -> str:
    return hashlib.sha256(
        json.dumps(value, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")).hexdigest()


def _columns(con, table: str) -> set[str]:
    if table not in P27_TABLES and table not in {"events", "audit_log"}:
        return set()
    try:
        return {str(r["name"]) for r in db.rows(con, f"PRAGMA table_info({table})")}
    except Exception:
        return set()


def _settings(con) -> dict:
    try:
        rows = db.rows(con, "SELECT key, value FROM p27_settings ORDER BY key")
        return {str(r["key"]): str(r["value"]) for r in rows}
    except Exception:
        return {}


def _int_setting(con, key: str, fallback: int) -> int:
    try:
        return int(float(_settings(con).get(key, fallback)))
    except Exception:
        return int(fallback)


def _config_flag(name: str) -> bool:
    """Hart deaktivierte Flags; fehlende Konfiguration gilt ebenfalls als aus."""
    return bool(getattr(config, name, False))


def _insert_core(con, table: str, values: dict) -> str:
    """Schreibt eine Systemtabelle schemaadaptiv (nur vorhandene Spalten)."""
    columns = _columns(con, table)
    payload = {k: v for k, v in values.items() if k in columns}
    uid = str(values.get(next(iter(ENTITY_SPECS.get(table, {}).get("uid", "")), ""), ""))
    if not payload:
        raise ValueError("Ungültige Systementität")
    names = list(payload)
    con.execute(f"INSERT INTO {table}({','.join(names)}) VALUES({','.join('?' for _ in names)})",
                tuple(payload[n] for n in names))
    return uid


def _update_core(con, table: str, where_col: str, uid: str, values: dict) -> None:
    columns = _columns(con, table)
    payload = {k: v for k, v in values.items() if k in columns and k != where_col}
    if not payload or where_col not in columns:
        return
    names = list(payload)
    con.execute(f"UPDATE {table} SET {','.join(n + '=?' for n in names)} WHERE {where_col}=?",
                tuple(payload[n] for n in names) + (uid,))


def _limited(con, table: str, limit: int = 200, where: str = "", args=()) -> dict:
    if table not in LISTABLE_TABLES:
        raise ValueError("Ungültige Entität")
    lim = max(1, min(int(limit or 200), 500))
    sql = f"SELECT * FROM {table}"
    if where:
        sql += f" WHERE {where}"
    sql += " ORDER BY id ASC LIMIT ?"
    try:
        rows = db.rows(con, sql, tuple(args) + (lim,))
    except Exception:
        rows = []
    items = []
    for row in rows:
        item = dict(row)
        for key in _JSON_TEXT_KEYS:
            if key in item and isinstance(item[key], str):
                parsed = _json(item[key], None)
                if parsed is not None:
                    item[key] = parsed
        items.append(item)
    return {"items": items, "total": len(items)}


def audit_change(con, actor, client_ip, action: str, entity: str, entity_id, old: dict | None,
                 new: dict | None, reason: str, actor_id=None, severity: str = "info",
                 object_uid: str = "") -> None:
    """Schreibt zentrales P3-Audit und P27-Auditereignis mit Redaction."""
    detail = json.dumps({"ts": db.now(), "old": old or {}, "new": new or {},
                         "reason": redact(reason, 500)}, ensure_ascii=False, sort_keys=True,
                        default=str)
    db.audit(con, actor, action, entity, entity_id, detail, actor_id=actor_id,
             ip=client_ip, severity=severity)
    uid = "PHASE27-AUD-" + _fingerprint(action, entity_id, db.now(), secrets.token_hex(8)).upper()
    _insert_core(con, "p27_audit_events", {
        "event_uid": uid, "actor": str(actor)[:120], "actor_id": actor_id,
        "action": str(action)[:80], "object_uid": str(object_uid or entity_id)[:160],
        "old_values": json.dumps(old or {}, ensure_ascii=False, sort_keys=True, default=str),
        "new_values": json.dumps(new or {}, ensure_ascii=False, sort_keys=True, default=str),
        "detail": detail, "reason": redact(reason, 500), "created_at": db.now(),
    })


def _require_reason(reason) -> str:
    text = str(reason or "").strip()
    if not text:
        raise ValueError("Begründung ist erforderlich")
    return text


def settings(con) -> dict:
    values = _settings(con)
    return {
        "items": [{"key": k, "value": v} for k, v in sorted(values.items())],
        "external_ticket_enabled": _config_flag("PATCH_EXTERNAL_TICKET_ENABLED"),
        "deployment_execution_enabled": _config_flag("PATCH_DEPLOYMENT_EXECUTION_ENABLED"),
        "external_notifications_enabled": _config_flag("PATCH_EXTERNAL_NOTIFICATIONS_ENABLED"),
        "external_ai_enabled": _config_flag("PATCH_EXTERNAL_AI_ENABLED"),
        "auto_schedule_enabled": _config_flag("PATCH_AUTO_SCHEDULE_ENABLED"),
        "asset_inventory_sync_enabled": _config_flag("PATCH_ASSET_INVENTORY_SYNC_ENABLED"),
        "required_approvals": max(2, _int_setting(con, "patch.approvals.required",
                                                  getattr(config, "PATCH_REQUIRED_APPROVALS", 2))),
        "connector_kinds": list(getattr(config, "PATCH_CONNECTOR_KINDS", CONNECTOR_KINDS)),
        "note": ("Nur lokale, nicht vertrauenswürdige Daten; P8 besitzt CVEs, Schwachstellen "
                 "und Assets; keine externe Kommunikation, kein echtes Deployment; "
                 "P23 nur lesend referenziert"),
    }


def update_settings(con, updates: dict, reason: str, actor, client_ip, actor_id=None) -> dict:
    _require_reason(reason)
    before = _settings(con)
    changes = []
    for key, value in (updates or {}).items():
        if key in LOCKED_SETTINGS or key not in ALLOWED_SETTINGS:
            raise ValueError(f"Einstellung {key} ist nicht änderbar")
        try:
            number = float(value)
        except (TypeError, ValueError):
            raise ValueError("Einstellung muss numerisch sein")
        minimum = 0.1 if key == "patch.risk.warn_ratio" else 1
        maximum = 10 if key == "patch.risk.warn_ratio" else 100000
        if number < minimum or number > maximum:
            raise ValueError(f"Wert muss zwischen {minimum} und {maximum} liegen")
        text = str(int(number)) if float(number).is_integer() else str(number)
        _update_core(con, "p27_settings", "key", str(key), {
            "value": text, "updated_at": db.now(), "updated_by": str(actor)[:120]})
        changes.append({"key": key, "old": before.get(key, ""), "new": text})
    audit_change(con, actor, client_ip, "patch_settings_updated", "p27_settings",
                 ",".join(c["key"] for c in changes) or "none", {"items": before},
                 {"items": changes}, reason, actor_id=actor_id, object_uid="settings")
    return settings(con)


def audit_events(con, limit: int = 200) -> dict:
    return _limited(con, "p27_audit_events", limit)


def sources(con, limit: int = 200) -> dict:
    return _limited(con, "p27_sources", limit)


def connectors(con, limit: int = 200) -> dict:
    return _limited(con, "p27_connectors", limit)


def connector_tests(con, limit: int = 200) -> dict:
    return _limited(con, "p27_connector_tests", limit)


# ---------------------------------------------------------------------------
# Entitäten: feste Whitelists, Redaction und fachliche Schutzregeln
# ---------------------------------------------------------------------------
def _value(value, limit: int = 1000):
    if isinstance(value, (dict, list, tuple)):
        return redact(json.dumps(value, ensure_ascii=False, sort_keys=True, default=str),
                      limit * 4)
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)) or value is None:
        return value
    return redact(value, limit)


def _field_value(key: str, value, limit: int = 1000):
    """UIDs/Refs bleiben erhalten; Klarnamen, Kontakte und Secrets werden maskiert."""
    lowered = str(key).lower()
    if any(term in lowered for term in ("contact", "credential", "secret", "password")):
        return "[REDACTED]"
    if key.endswith(("_uid", "_ref", "_id")) or key in {"uid", "ref", "hash", "checksum"}:
        return _identifier(value, 300)
    return _value(value, limit)


def _guard_p8_fields(values: dict) -> None:
    for key in (values or {}):
        if str(key).lower() in P8_OWNED_FIELDS:
            raise ValueError("P8 besitzt CVE-, Schwachstellen- und Assetdaten; nur Referenzen zulässig")


def _resolve(table: str, data: dict) -> dict:
    """Mappt Aliase, verwirft unbekannte Felder und schreibt nur echte Spalten."""
    spec = ENTITY_SPECS.get(table)
    if not spec:
        raise ValueError("Ungültige Entität")
    values = data or {}
    _guard_p8_fields(values)
    columns = _columns(con=None, table=table) if False else _SPEC_COLUMNS.get(table, set())
    aliases = FIELD_ALIASES.get(table, {})
    resolved = {}
    for key, value in values.items():
        target = aliases.get(key, key)
        if target not in columns or target == spec["uid"]:
            continue
        resolved[target] = _field_value(target, value)
    return resolved


def _payload(table: str, data: dict, fill: bool = False) -> dict:
    spec = ENTITY_SPECS[table]
    resolved = _resolve(table, data)
    if fill:
        return {**spec.get("defaults", {}), **resolved}
    return resolved


# Spalten-Spiegel der festen P27-Tabellen. Nur diese Felder dürfen beschrieben werden.
_SPEC_COLUMNS = {
    "p27_findings": {"finding_ref", "vulnerability_ref", "cve_ref", "asset_ref", "title",
                     "description", "severity", "score", "status", "source", "redacted_detail",
                     "rationale"},
    "p27_finding_links": {"finding_uid", "source_type", "source_ref", "event_uid", "detail"},
    "p27_prioritizations": {"finding_uid", "finding_ref", "score", "priority", "rationale",
                            "status", "actor", "reason"},
    "p27_exceptions": {"finding_uid", "asset_ref", "title", "rationale", "reason", "status",
                       "approval_status", "expires_at", "owner", "requester"},
    "p27_tasks": {"finding_uid", "exception_uid", "title", "description", "status", "priority",
                  "owner", "due_at", "completed_at", "rationale"},
    "p27_task_dependencies": {"task_uid", "depends_on_task_uid", "status", "reason"},
    "p27_asset_groups": {"title", "description", "owner", "status", "tags"},
    "p27_asset_group_members": {"asset_group_uid", "asset_ref", "status", "detail"},
    "p27_policies": {"title", "description", "policy_type", "status", "owner", "rules",
                     "approval_status", "reason"},
    "p27_patch_catalog": {"patch_ref", "title", "category", "severity", "cve_ref", "asset_ref",
                          "version", "source", "status", "description", "redacted_detail"},
    "p27_patch_packages": {"patch_uid", "version", "platform", "source_ref", "checksum", "status",
                           "detail"},
    "p27_patch_compliance": {"asset_group_uid", "patch_uid", "target_count", "compliant_count",
                             "status", "rationale"},
    "p27_sla_policies": {"severity", "target_hours", "warn_ratio", "status"},
    "p27_sla_tracking": {"finding_uid", "sla_policy_uid", "due_at", "status", "breached",
                         "rationale"},
    "p27_maintenance_windows": {"title", "description", "start_at", "end_at", "status",
                                "approval_status", "auto_scheduled", "owner", "rationale"},
    "p27_schedule_entries": {"window_uid", "title", "entry_type", "start_at", "end_at", "status",
                             "ref_uid", "owner"},
    "p27_change_records": {"window_uid", "title", "description", "status", "approval_status",
                           "owner", "evidence_ref", "reason"},
    "p27_deployment_plans": {"change_uid", "title", "description", "status", "approval_status",
                             "dry_run", "owner", "rationale"},
    "p27_plan_steps": {"plan_uid", "sequence", "action", "description", "status", "ref_uid"},
    "p27_deployment_runs": {"plan_uid", "status", "approval_status", "dry_run", "external",
                            "execution_enabled", "requester", "started_at", "finished_at",
                            "result", "rationale", "reason"},
    "p27_run_targets": {"run_uid", "asset_ref", "status", "result", "detail"},
    "p27_rollback_plans": {"run_uid", "plan_uid", "title", "description", "status",
                           "approval_status"},
    "p27_rollback_actions": {"rollback_uid", "sequence", "action", "status", "ref_uid", "result"},
    "p27_verifications": {"run_uid", "result", "rationale", "status", "verified_by", "verified_at"},
    "p27_test_results": {"verification_uid", "title", "status", "result", "detail"},
    "p27_evidence": {"verification_uid", "finding_uid", "title", "evidence_type", "artifact_ref",
                     "hash", "status", "detail"},
    "p27_metrics": {"metric_type", "name", "value", "unit", "status", "detail", "period_from",
                    "period_to"},
    "p27_analytics_snapshots": {"snapshot_type", "period_from", "period_to", "summary", "metrics",
                                "method", "sources", "status"},
    "p27_lessons_learned": {"title", "description", "recommendation", "finding_uid", "run_uid",
                            "status"},
    "p27_compliance_records": {"policy_uid", "exception_uid", "title", "status", "evidence_ref",
                               "rationale"},
    "p27_notifications": {"template_id", "channel", "subject", "body", "audience", "recipients",
                          "status", "delivery_status", "acknowledgement", "external"},
    "p27_notification_templates": {"template_id", "title", "channel", "subject", "body",
                                   "audience", "external_allowed", "active"},
    "p27_baselines": {"baseline_type", "title", "description", "status", "detail"},
}


def _validate_finding(values: dict) -> dict:
    for key in ("finding_ref", "vulnerability_ref", "cve_ref", "asset_ref", "source"):
        if key in values:
            values[key] = _safe_ref(values[key], 200)
    if "title" in values:
        values["title"] = redact(values["title"], 200)
    values.setdefault("redacted_detail", json.dumps(
        {"imported": True, "ownership": "p8_references_only"}, ensure_ascii=False, sort_keys=True))
    return values


def _validate_group_member(values: dict) -> dict:
    # P8-Assets bleiben Referenzen; Inventardaten werden nicht übernommen.
    for key in ("asset_group_uid", "asset_ref"):
        if key in values:
            values[key] = _safe_ref(values[key], 200)
    values["status"] = "referenced"
    values["detail"] = json.dumps({"references_only": True}, ensure_ascii=False, sort_keys=True)
    return values


def _validate_deployment_run(values: dict) -> dict:
    # Kein echtes Deployment: hart auf Dry-Run und vorbereiteten Status setzen.
    status = str(values.get("status") or "prepared").lower()
    values["status"] = status if status in {"prepared", "draft", "pending", "scheduled", "dry_run"} \
        else "prepared"
    values["dry_run"] = 1
    values["external"] = 0
    values["execution_enabled"] = 0
    values["approval_status"] = "pending"
    values["rationale"] = redact(values.get("rationale", ""), 500)
    return values


def _validate_notification(values: dict) -> dict:
    values["status"] = "prepared"
    values["delivery_status"] = "nicht versendet"
    values["external"] = 0
    values["acknowledgement"] = "nicht bestätigt"
    values["channel"] = "internal"
    values["audience"] = "internal"
    recipients = _json(values.get("recipients", []), [])
    if isinstance(recipients, (list, tuple)):
        values["recipients"] = json.dumps(["[REDACTED]" for _ in list(recipients)[:100]],
                                          ensure_ascii=False)
    else:
        values["recipients"] = "[]"
    return values


def _validate_notification_template(values: dict) -> dict:
    values["channel"] = "internal"
    values["audience"] = "internal"
    values["external_allowed"] = 0
    return values


def _validate_verification(values: dict) -> dict:
    values["status"] = "pending"
    values["verified_by"] = ""
    values["verified_at"] = ""
    return values


_VALIDATORS = {
    "p27_findings": _validate_finding,
    "p27_asset_group_members": _validate_group_member,
    "p27_deployment_runs": _validate_deployment_run,
    "p27_notifications": _validate_notification,
    "p27_notification_templates": _validate_notification_template,
    "p27_verifications": _validate_verification,
}


def _prepare_values(table: str, data: dict) -> dict:
    values = _payload(table, data)
    validator = _VALIDATORS.get(table)
    return validator(values) if validator else values


def _entity_row(con, table: str, uid: str) -> dict:
    uid_col = ENTITY_SPECS[table]["uid"]
    row = db.one(con, f"SELECT * FROM {table} WHERE {uid_col}=?", (uid,))
    return dict(row or {})


def _insert_entity(con, table: str, data: dict, reason: str, actor, client_ip,
                   actor_id=None, action: str | None = None) -> dict:
    spec = ENTITY_SPECS[table]
    values = _prepare_values(table, data)
    uid = spec["prefix"] + _fingerprint(
        json.dumps(values, sort_keys=True, default=str), db.now(), secrets.token_hex(4)).upper()
    columns = _columns(con, table)
    payload = dict(values)
    payload[spec["uid"]] = uid
    if table == "p27_notification_templates" and not _identifier(payload.get("template_id", "")):
        payload["template_id"] = "PHASE27-NTPL-" + uid[-12:]
    if "created_by" in columns:
        payload.setdefault("created_by", str(actor)[:120])
    if "created_at" in columns:
        payload.setdefault("created_at", db.now())
    if "updated_at" in columns:
        payload.setdefault("updated_at", db.now())
    payload = {k: v for k, v in payload.items() if k in columns}
    names = list(payload)
    if not names:
        raise ValueError("Ungültige Entität")
    con.execute(f"INSERT INTO {table}({','.join(names)}) VALUES({','.join('?' for _ in names)})",
                tuple(payload[n] for n in names))
    row = _entity_row(con, table, uid)
    audit_change(con, actor, client_ip, action or f"patch_{table[4:]}_created", table, uid,
                 {}, row, reason, actor_id=actor_id, object_uid=uid)
    return row


def _update_entity(con, table: str, uid: str, updates: dict, reason: str, actor, client_ip,
                   actor_id=None, action: str | None = None) -> dict:
    spec = ENTITY_SPECS[table]
    columns = _columns(con, table)
    uid_col = spec["uid"]
    old = _entity_row(con, table, uid)
    if not old:
        raise LookupError("Entität nicht gefunden")
    values = _prepare_values(table, updates)
    payload = {k: v for k, v in values.items()
               if k in columns and k != uid_col and k not in {"created_by", "created_at"}}
    if "updated_at" in columns:
        payload["updated_at"] = db.now()
    if payload:
        names = list(payload)
        con.execute(f"UPDATE {table} SET {','.join(n + '=?' for n in names)} WHERE {uid_col}=?",
                    tuple(payload[n] for n in names) + (uid,))
    new = _entity_row(con, table, uid) or old
    audit_change(con, actor, client_ip, action or f"patch_{table[4:]}_updated", table, uid,
                 old, new, reason, actor_id=actor_id, object_uid=uid)
    return new


def create_entity(con, table: str, data: dict, reason: str, actor, client_ip, actor_id=None) -> dict:
    """Legt eine Entität in der festen P27-Tabellenfreigabe an."""
    _require_reason(reason)
    if table not in ENTITY_SPECS:
        raise ValueError("Ungültige Entität")
    return _insert_entity(con, table, data or {}, reason, actor, client_ip, actor_id)


def update_entity(con, table: str, uid: str, updates: dict, reason: str, actor, client_ip,
                  actor_id=None) -> dict:
    """Ändert Felder einer freigegebenen P27-Entität mit Begründung und Audit."""
    _require_reason(reason)
    if table not in ENTITY_SPECS:
        raise ValueError("Ungültige Entität")
    return _update_entity(con, table, _identifier(uid, 200), updates or {}, reason,
                          actor, client_ip, actor_id)


def entities(con, table: str, limit: int = 200, scope_uid: str = "", q: str = "") -> dict:
    """Lesende Ansicht mit fester Tabellenfreigabe und optionalem Scope."""
    if table not in LISTABLE_TABLES:
        raise ValueError("Ungültige Entität")
    columns = _columns(con, table)
    where = []
    args: list = []
    if q:
        for col in ("name", "title", "finding_ref", "subject", "summary", "description"):
            if col in columns:
                where.append(f"LOWER({col}) LIKE ?")
                args.append("%" + str(q).lower()[:120] + "%")
                break
    if scope_uid:
        candidates = [c for c in ("finding_uid", "task_uid", "asset_group_uid", "plan_uid",
                                  "run_uid", "window_uid", "verification_uid", "patch_uid",
                                  "rollback_uid", "sla_policy_uid") if c in columns]
        if candidates:
            where.append("(" + " OR ".join(f"{c}=?" for c in candidates) + ")")
            args += [str(scope_uid)] * len(candidates)
    return _limited(con, table, limit, " AND ".join(where), tuple(args))


# ---------------------------------------------------------------------------
# Lokaler Import nicht vertrauenswürdiger Dokumente
# ---------------------------------------------------------------------------
def _pick(document: dict, *keys: str) -> list:
    for key in keys:
        value = document.get(key)
        if isinstance(value, list):
            return value
    return []


def _doc_ref(item: dict, keys: tuple[str, ...], default: str = "") -> str:
    for key in keys:
        value = item.get(key)
        if value not in (None, ""):
            return _safe_ref(value, 200)
    return default


def _doc_text(item: dict, key: str, inline: int) -> str:
    return redact(item.get(key, ""), inline)


def _parse_document(document: dict, source: str, source_ref: str, cfg: dict) -> dict:
    """Parst lokale P27-Dokumente deterministisch und defensiv."""
    max_findings = int(cfg.get("patch.findings.max", getattr(config, "PATCH_MAX_FINDINGS", 2000)))
    max_runs = int(cfg.get("patch.runs.max", getattr(config, "PATCH_MAX_RUNS", 500)))
    inline = int(cfg.get("patch.inline.max_chars", getattr(config, "PATCH_MAX_INLINE_CHARS", 512)))

    def items(keys, limit):
        return [i for i in _pick(document, *keys)[:max(0, limit)] if isinstance(i, dict)]

    findings = []
    for item in items(("findings",), max_findings):
        safe = {
            "finding_ref": _doc_ref(item, ("finding_ref", "ref", "id")),
            "vulnerability_ref": _doc_ref(item, ("vulnerability_ref", "vulnerability")),
            "cve_ref": _doc_ref(item, ("cve_ref", "cve_id")),
            "asset_ref": _doc_ref(item, ("asset_ref", "asset")),
            "title": _doc_text(item, "title", 200),
            "description": _doc_text(item, "description", inline),
            "severity": _doc_ref(item, ("severity",), "unknown").lower(),
            "status": _doc_ref(item, ("status",), "open").lower(),
            "source": _safe_ref(source, 80),
            "score": item.get("risk_score", item.get("score", 0)),
        }
        values = _prepare_values("p27_findings", safe)
        if any(values.get(k) for k in ("finding_ref", "vulnerability_ref", "asset_ref", "title")):
            findings.append(values)
    # findings dürfen niemals CVE-, Schwachstellen- oder Assetdatensätze erzeugen.

    tasks = [_prepare_values("p27_tasks", {
        "finding_uid": _doc_ref(i, ("finding_ref", "finding", "ref")),
        "title": _doc_text(i, "title", 200),
        "description": _doc_text(i, "description", inline),
        "status": _doc_ref(i, ("status",), "open").lower(),
        "owner": _doc_ref(i, ("owner",), ""),
        "priority": _doc_ref(i, ("priority",), "normal").lower(),
    }) for i in items(("tasks", "remediation_tasks"), max_findings)]

    catalog = [_prepare_values("p27_patch_catalog", {
        "patch_ref": _doc_ref(i, ("patch_ref", "patch_uid", "patch_id", "ref", "id")),
        "title": _doc_text(i, "title", 200),
        "severity": _doc_ref(i, ("severity",), "unknown").lower(),
        "status": _doc_ref(i, ("status",), "local").lower(),
        "cve_ref": _doc_ref(i, ("cve_ref", "cve_id")),
        "description": _doc_text(i, "description", inline),
    }) for i in items(("patch_catalog", "patches"), max_findings)]

    groups = [_prepare_values("p27_asset_groups", {
        "title": _doc_text(i, ("name" if "name" in i else "title"), 200) or "lokale Patch-Gruppe",
        "description": _doc_text(i, "description", inline),
        "owner": _doc_ref(i, ("owner",), ""),
        "status": _doc_ref(i, ("status",), "active").lower(),
    }) for i in items(("asset_groups", "groups"), max_findings)]

    members = [_prepare_values("p27_asset_group_members", {
        "asset_group_uid": _doc_ref(i, ("asset_group_uid", "asset_group_ref", "group")),
        "asset_ref": _doc_ref(i, ("asset_ref", "asset")),
    }) for i in items(("asset_group_members",), max_findings)]

    runs = [_prepare_values("p27_deployment_runs", {
        "plan_uid": _doc_ref(i, ("plan_uid", "plan_ref", "plan")),
        "status": "prepared",
        "requester": _doc_ref(i, ("owner", "requester"), ""),
        "rationale": _doc_text(i, ("rationale", "description"), inline),
    }) for i in items(("deployment_runs", "runs"), max_runs)]

    notifications = [_prepare_values("p27_notifications", {
        "template_id": _doc_ref(i, ("template_id",), ""),
        "subject": _doc_text(i, ("subject", "title"), 200),
        "body": _doc_text(i, "body", inline),
        "recipients": ["[REDACTED]" for _ in _json(i.get("recipients", []), [])[:100]],
    }) for i in items(("notifications",), max_runs)]

    prioritizations = [_prepare_values("p27_prioritizations", {
        "finding_uid": _doc_ref(i, ("finding_uid", "finding_ref", "finding")),
        "finding_ref": _doc_ref(i, ("finding_ref", "finding_uid", "finding")),
        "score": i.get("score", 0),
        "rationale": _doc_text(i, ("rationale", "reason"), inline),
        "status": "documented",
        "actor": str(source)[:120],
        "reason": redact(source_ref, 200),
    }) for i in items(("prioritizations",), max_findings)]

    exceptions = [_prepare_values("p27_exceptions", {
        "finding_uid": _doc_ref(i, ("finding_uid", "finding_ref", "finding")),
        "title": _doc_text(i, "title", 200),
        "rationale": _doc_text(i, ("rationale", "reason"), inline),
        "reason": _doc_text(i, "reason", 300),
        "status": "pending",
        "approval_status": "pending",
    }) for i in items(("exceptions",), max_findings)]

    summary = {"findings": len(findings), "tasks": len(tasks), "patch_catalog": len(catalog),
               "asset_groups": len(groups), "asset_group_members": len(members),
               "deployment_runs": len(runs), "notifications": len(notifications),
               "prioritizations": len(prioritizations), "exceptions": len(exceptions)}
    return {
        "source_uid": "PHASE27-SRC-" + _canonical(document)[:24].upper(),
        "source": redact(source or "manual", 60) or "manual",
        "source_ref": _identifier(source_ref, 200),
        "document_hash": _canonical(document),
        "findings": findings, "tasks": tasks, "patch_catalog": catalog,
        "asset_groups": groups, "asset_group_members": members, "deployment_runs": runs,
        "notifications": notifications, "prioritizations": prioritizations,
        "exceptions": exceptions, "summary": summary,
    }


def _emit_event(con, kind: str, title: str, description: str, severity: str,
                source_ref: str = "") -> str:
    """Emittiert ein lokales SOC-Ereignis und reused P4/P10 ohne externe Wirkung."""
    uid = "PHASE27-EVT-" + _fingerprint(kind, title, db.now(), secrets.token_hex(4)).upper()
    raw = json.dumps({"source": "PHASE27", "kind": kind, "title": title}, ensure_ascii=False,
                     sort_keys=True)
    con.execute(
        "INSERT INTO events(event_uid,ts,received_at,source,source_type,target,src_ip,dst_ip,"
        "dst_port,event_type,severity,title,description,raw,status,mitre,asset_id,is_demo,"
        "normalized_json,user_name,host_name,source_id,ingest_endpoint_id,collector_id,"
        "latency_ms,enrichment_status) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (uid, db.now(), db.now(), "PHASE27", "patch", _identifier(source_ref, 120), "", "", "",
         "generic", severity, title[:200], redact(description, 500), raw, "new", "T1206",
         "", 0, raw, "", _identifier(source_ref, 120), "PHASE27", "", "", 0.0, "done"))
    event_id = int(con.execute("SELECT last_insert_rowid() id").fetchone()["id"])
    row = dict(db.one(con, "SELECT * FROM events WHERE id=?", (event_id,)) or {})
    detection.evaluate_event(con, row)
    try:
        from . import soar
        soar.evaluate(con, row, [], None)
    except Exception as exc:
        db.audit(con, "system", "patch_soar_failed", "events", uid,
                 json.dumps({"error": redact(exc, 200)}, ensure_ascii=False), severity="warning")
    _insert_core(con, "p27_event_links", {
        "link_uid": "PHASE27-LINK-" + _fingerprint(uid, kind, source_ref).upper(),
        "source_type": kind, "source_ref": _identifier(source_ref, 200), "event_uid": uid,
        "detail": json.dumps({"source": "PHASE27", "kind": kind}, ensure_ascii=False),
        "created_at": db.now(),
    })
    return uid


def _maybe_emit_findings(con, findings: list[dict]) -> None:
    warn = 0.8
    try:
        warn = max(0.0, min(1.0, float(_settings(con).get("patch.risk.warn_ratio", warn))))
    except Exception:
        pass
    for finding in findings or []:
        severity = str(finding.get("severity", "")).lower()
        high = severity in {"high", "critical", "hoch"} or (severity == "medium" and warn <= 0.5)
        if not high:
            continue
        ref = finding.get("finding_ref") or finding.get("vulnerability_ref") or ""
        _emit_event(con, "patch_risk_high", "P27 Patch-Risiko hoch",
                    f"Lokale P27-Referenz {_identifier(ref, 120)} mit Severity {severity}",
                    "critical" if severity == "critical" else "high", ref)
        _insert_core(con, "p27_event_links", {
            "link_uid": "PHASE27-LNK-" + _fingerprint(ref or finding.get("title", ""), db.now()).upper(),
            "source_type": "finding", "source_ref": _identifier(ref, 200),
            "detail": json.dumps({"severity": severity, "ownership": "p8_references_only"},
                                 ensure_ascii=False),
            "created_at": db.now(),
        })


def import_document(con, document, reason, actor, client_ip, actor_id=None,
                    source=None, source_ref=None) -> dict:
    """Importiert ausschließlich ein lokales, nicht vertrauenswürdiges JSON-Dokument.

    Es findet kein Fetch statt. P8-Schwachstellen und Assets werden nur als
    Referenz übernommen; CVE-, Schwachstellen- und Inventartabellen werden nicht
    beschrieben.
    """
    _require_reason(reason)
    if isinstance(document, str):
        try:
            document = json.loads(document)
        except Exception:
            raise ValueError("Ungültiges lokales Dokument")
    if not isinstance(document, dict):
        raise ValueError("Ungültiges lokales Dokument")
    _guard_p8_fields(document)
    raw = json.dumps(document, ensure_ascii=False, default=str).encode("utf-8")
    max_bytes = _int_setting(con, "patch.spec.max_bytes",
                             getattr(config, "PATCH_MAX_DOC_BYTES", 524288))
    if len(raw) > max_bytes:
        raise ValueError("Dokument überschreitet die konfigurierte Größengrenze")
    doc_hash = _canonical(document)
    src = _clean(source if source is not None else document.get("source", "manual"), 60) or "manual"
    ref = _identifier(source_ref if source_ref is not None else document.get("source_ref", ""), 200)
    try:
        existing = db.one(con, "SELECT source_uid FROM p27_sources WHERE document_hash=?",
                          (doc_hash,))
    except Exception:
        existing = None
    if existing:
        raise ValueError("Dieses Dokument wurde bereits importiert")
    parsed = _parse_document(document, src, ref, _settings(con))
    _insert_core(con, "p27_sources", {
        "source_uid": parsed["source_uid"], "source": parsed["source"],
        "source_ref": parsed["source_ref"], "document_hash": parsed["document_hash"],
        "summary": json.dumps(parsed["summary"], ensure_ascii=False, sort_keys=True),
        "actor": str(actor)[:120], "reason": redact(reason, 500), "created_at": db.now(),
    })
    counts = {}
    for table, key in (("p27_findings", "findings"), ("p27_tasks", "tasks"),
                       ("p27_patch_catalog", "patch_catalog"),
                       ("p27_asset_groups", "asset_groups"),
                       ("p27_asset_group_members", "asset_group_members"),
                       ("p27_deployment_runs", "deployment_runs"),
                       ("p27_notifications", "notifications"),
                       ("p27_prioritizations", "prioritizations"),
                       ("p27_exceptions", "exceptions")):
        counts[key] = 0
        for item in parsed[key]:
            _insert_entity(con, table, item, reason, actor, client_ip, actor_id,
                           action="patch_document_imported")
            counts[key] += 1
    _maybe_emit_findings(con, parsed["findings"])
    audit_change(con, actor, client_ip, "patch_document_imported", "p27_sources",
                 parsed["source_uid"], {}, {"summary": parsed["summary"], "counts": counts},
                 reason, actor_id=actor_id, object_uid=parsed["source_uid"], severity="warning")
    return {"source_uid": parsed["source_uid"], "document_hash": parsed["document_hash"],
            **parsed["summary"], "counts": counts,
            "note": "Nur lokale, nicht vertrauenswürdige Referenzen; kein P8-Datensatz angelegt; "
                    "P23 nur lesend referenziert"}


# ---------------------------------------------------------------------------
# Korrelationen und Übersicht (P8 nur über Referenzen)
# ---------------------------------------------------------------------------
def _table_exists(con, table: str) -> bool:
    try:
        return bool(db.one(con, "SELECT 1 n FROM sqlite_master WHERE type='table' AND name=?",
                           (table,)))
    except Exception:
        return False


def _correlate(con, limit: int = 200) -> list[dict]:
    """Lokale Korrelationen; P8 wird ausschließlich über UIDs referenziert."""
    items: list[dict] = []
    cap = max(1, min(int(limit or 200), 500))
    if _table_exists(con, "p27_findings"):
        for raw in db.rows(con, "SELECT * FROM p27_findings ORDER BY id DESC LIMIT ?", (cap,)):
            finding = dict(raw)
            vref = _identifier(finding.get("vulnerability_ref", ""), 200)
            aref = _identifier(finding.get("asset_ref", ""), 200)
            if vref and _table_exists(con, "vulnerabilities"):
                try:
                    matched = db.one(con, "SELECT 1 n FROM vulnerabilities WHERE CAST(id AS TEXT)=?",
                                     (vref,))
                except Exception:
                    matched = None
                if matched:
                    items.append({"type": "p8_vulnerability_reference",
                                  "finding_uid": _identifier(finding.get("finding_uid", ""), 200),
                                  "vulnerability_ref": vref, "matched": True})
            if aref and _table_exists(con, "assets"):
                try:
                    matched = db.one(con, "SELECT 1 n FROM assets WHERE id=?", (aref,))
                except Exception:
                    matched = None
                if matched:
                    items.append({"type": "p8_asset_reference",
                                  "finding_uid": _identifier(finding.get("finding_uid", ""), 200),
                                  "asset_ref": aref, "matched": True})
    if _table_exists(con, "p27_asset_group_members"):
        for raw in db.rows(con, "SELECT * FROM p27_asset_group_members ORDER BY id DESC LIMIT ?",
                           (cap,)):
            member = dict(raw)
            aref = _identifier(member.get("asset_ref", ""), 200)
            if aref:
                items.append({"type": "p8_asset_group_member_reference",
                              "member_uid": _identifier(member.get("member_uid", ""), 200),
                              "asset_ref": aref})
    if _table_exists(con, "p27_event_links"):
        for raw in db.rows(con, "SELECT * FROM p27_event_links ORDER BY id DESC LIMIT ?", (cap,)):
            link = dict(raw)
            link["source_ref"] = _identifier(link.get("source_ref", ""), 200)
            items.append(link)
    # P23 nur lesend referenzieren; keine P23-Daten erfinden.
    return items[:cap]


def correlations(con, limit: int = 200) -> dict:
    return {"items": _correlate(con, limit),
            "note": "Lokale P27/P8-Referenzkorrelationen; P23 wird nur lesend referenziert, wenn Daten vorhanden sind"}


def overview(con) -> dict:
    def count(table: str, where: str = "") -> int:
        if not _table_exists(con, table):
            return 0
        try:
            sql = f"SELECT COUNT(*) n FROM {table}" + (f" WHERE {where}" if where else "")
            row = db.one(con, sql)
            return int(row["n"]) if row else 0
        except Exception:
            return 0
    return {
        "generated_at": db.now(),
        "findings": count("p27_findings"),
        "high_severity_findings": count("p27_findings", "severity IN ('high','critical')"),
        "prioritizations": count("p27_prioritizations"),
        "exceptions_pending": count("p27_exceptions", "approval_status='pending'"),
        "tasks_open": count("p27_tasks", "status IN ('open','in_progress')"),
        "asset_groups": count("p27_asset_groups"),
        "patch_catalog": count("p27_patch_catalog"),
        "deployment_runs": count("p27_deployment_runs"),
        "dry_runs": count("p27_deployment_runs", "dry_run=1"),
        "pending_approvals": (count("p27_deployment_runs", "approval_status='pending'")
                              + count("p27_exceptions", "approval_status='pending'")),
        "verifications": count("p27_verifications"),
        "notifications_prepared": count("p27_notifications", "status='prepared'"),
        "note": ("Nur lokale Daten; P8 besitzt CVEs/Schwachstellen/Assets; kein echtes "
                 "Deployment; P23 nur lesend referenziert"),
    }


# ---------------------------------------------------------------------------
# Vier-Augen-Freigaben und lokale Workflows
# ---------------------------------------------------------------------------
def _approval_count(con, action_uid: str) -> int:
    if not _table_exists(con, "p27_approvals"):
        return 0
    row = db.one(con, "SELECT COUNT(*) n FROM p27_approvals WHERE action_uid=?", (action_uid,))
    return int(row["n"]) if row else 0


def _approval_actors(con, action_uid: str) -> set[str]:
    actors = set()
    if not _table_exists(con, "p27_approvals"):
        return actors
    for raw in db.rows(con, "SELECT actor,actor_id FROM p27_approvals WHERE action_uid=?",
                       (action_uid,)):
        row = dict(raw)
        actors.add(str(row.get("actor", "")))
        if row.get("actor_id") is not None:
            actors.add("id:" + str(row.get("actor_id")))
    return actors


def _record_approval(con, action_uid: str, actor, actor_id, reason: str,
                     action_type: str) -> int:
    actors = _approval_actors(con, action_uid)
    if str(actor) in actors or (actor_id is not None and "id:" + str(actor_id) in actors):
        raise ValueError("Freigabe durch diesen Benutzer liegt bereits vor")
    _insert_core(con, "p27_approvals", {
        "approval_uid": "PHASE27-APP-" + _fingerprint(action_uid, actor, db.now(),
                                                      secrets.token_hex(4)).upper(),
        "action_uid": _identifier(action_uid, 200), "action_type": action_type,
        "actor": str(actor)[:120], "actor_id": actor_id, "decision": "approved",
        "reason": redact(reason, 500), "created_at": db.now(),
    })
    return _approval_count(con, action_uid)


def _required_approvals(con) -> int:
    return max(2, _int_setting(con, "patch.approvals.required",
                               getattr(config, "PATCH_REQUIRED_APPROVALS", 2)))


def _approve(con, table: str, uid: str, reason: str, actor, client_ip, actor_id,
             action: str, label: str, action_type: str) -> dict:
    _require_reason(reason)
    uid_col = ENTITY_SPECS[table]["uid"]
    row = db.one(con, f"SELECT * FROM {table} WHERE {uid_col}=?", (uid,))
    if not row:
        raise LookupError(f"{label} nicht gefunden")
    old = dict(row)
    if (str(old.get("created_by", "")) == str(actor)
            or str(old.get("requester", "")) == str(actor)
            or (old.get("created_by_id") is not None
                and str(old.get("created_by_id")) == str(actor_id))):
        raise ValueError("Antragsteller darf nicht selbst freigeben")
    count = _record_approval(con, uid, actor, actor_id, reason, action_type)
    required = _required_approvals(con)
    approved = count >= required and len(_approval_actors(con, uid)) >= required
    status = "approved" if approved else "pending"
    _update_core(con, table, uid_col, uid, {
        "approval_status": status, "status": "approved" if approved else old.get("status"),
        "updated_at": db.now(),
    })
    new = dict(db.one(con, f"SELECT * FROM {table} WHERE {uid_col}=?", (uid,)) or old)
    audit_change(con, actor, client_ip, action, table, uid, old,
                 {"row": new, "approvals": count, "required": required}, reason,
                 actor_id=actor_id, object_uid=uid, severity="warning")
    return {"row": new, "status": status, "approvals": count, "required": required,
            "approved": approved, uid_col: uid}


def approve_exception(con, exception_uid: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    return _approve(con, "p27_exceptions", _identifier(exception_uid, 200), reason, actor,
                    client_ip, actor_id, "patch_exception_approved", "Ausnahme", "exception")


def approve_deployment(con, run_uid: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    result = _approve(con, "p27_deployment_runs", _identifier(run_uid, 200), reason, actor,
                      client_ip, actor_id, "patch_deployment_approved", "Lauf", "deployment")
    result["note"] = "Freigabe dokumentiert; es wird kein echtes Deployment ausgelöst"
    return result


def prioritize_finding(con, finding_uid: str, score, rationale: str, reason: str, actor,
                       client_ip, actor_id=None) -> dict:
    _require_reason(reason)
    if not str(rationale or "").strip():
        raise ValueError("Rationale ist erforderlich")
    uid = _identifier(finding_uid, 200)
    finding = db.one(con, "SELECT finding_uid FROM p27_findings WHERE finding_uid=?", (uid,)) \
        if _table_exists(con, "p27_findings") else None
    try:
        number = float(score)
    except (TypeError, ValueError):
        raise ValueError("Score muss numerisch sein")
    if not 0 <= number <= 100:
        raise ValueError("Score muss zwischen 0 und 100 liegen")
    payload = {
        "finding_uid": uid, "finding_ref": uid,
        "score": number, "priority": "high" if number >= 70 else "medium",
        "rationale": redact(rationale, 1000), "status": "documented",
        "actor": str(actor)[:120], "reason": redact(reason, 500),
    }
    row = _insert_entity(con, "p27_prioritizations", payload, reason, actor, client_ip,
                         actor_id, action="patch_finding_prioritized")
    return {"prioritization": row, **row}


def start_dry_run(con, run_uid: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    """Startet ausschließlich einen lokalen Dry-Run nach zwei gültigen Freigaben."""
    _require_reason(reason)
    uid = _identifier(run_uid, 200)
    row = db.one(con, "SELECT * FROM p27_deployment_runs WHERE run_uid=?", (uid,))
    if not row:
        raise LookupError("Deployment-Lauf nicht gefunden")
    old = dict(row)
    approvals = _approval_count(con, uid)
    required = _required_approvals(con)
    if (approvals < required or len(_approval_actors(con, uid)) < required
            or str(old.get("approval_status", "")).lower() != "approved"):
        raise ValueError("Dry-Run erfordert zwei verschiedene gültige Freigaben")
    _update_core(con, "p27_deployment_runs", "run_uid", uid, {
        "status": "dry_run", "dry_run": 1, "external": 0, "execution_enabled": 0,
        "started_at": db.now(), "finished_at": "", "result": "", "updated_at": db.now(),
    })
    new = dict(db.one(con, "SELECT * FROM p27_deployment_runs WHERE run_uid=?", (uid,)) or old)
    audit_change(con, actor, client_ip, "patch_dry_run_started", "p27_deployment_runs", uid,
                 old, new, reason, actor_id=actor_id, object_uid=uid, severity="warning")
    _emit_event(con, "patch_dry_run", "P27 Patch-Dry-Run lokal gestartet",
                f"Dry-Run {uid} wurde ausschließlich lokal dokumentiert.", "info", uid)
    result = dict(new)
    result.update({"dry_run": True, "simulation_status": "completed", "deployed": False,
                   "approvals": approvals, "required": required,
                   "note": "Kein echtes Deployment, keine Paketinstallation, keine externe "
                           "Kommunikation; P23 nur lesend referenziert"})
    return result


def status_task(con, task_uid: str, status: str, rationale: str, reason: str, actor,
                client_ip, actor_id=None) -> dict:
    _require_reason(reason)
    uid = _identifier(task_uid, 200)
    row = db.one(con, "SELECT * FROM p27_tasks WHERE task_uid=?", (uid,))
    if not row:
        raise LookupError("Aufgabe nicht gefunden")
    value = str(status or "").lower().strip()
    allowed = {"open", "in_progress", "blocked", "done", "closed", "cancelled", "review",
               "offen", "in_bearbeitung", "abgeschlossen"}
    if value not in allowed:
        raise ValueError("Ungültiger Aufgabenstatus")
    _update_core(con, "p27_tasks", "task_uid", uid, {
        "status": value, "rationale": redact(rationale, 500),
        "completed_at": db.now() if value in {"done", "closed", "abgeschlossen"} else "",
        "updated_at": db.now(),
    })
    new = dict(db.one(con, "SELECT * FROM p27_tasks WHERE task_uid=?", (uid,)) or dict(row))
    audit_change(con, actor, client_ip, "patch_task_status_changed", "p27_tasks", uid,
                 dict(row), new, reason, actor_id=actor_id, object_uid=uid)
    return new


def verify_deployment(con, verification_uid: str, result, rationale: str, reason: str, actor,
                      client_ip, actor_id=None) -> dict:
    _require_reason(reason)
    if not str(rationale or "").strip():
        raise ValueError("Rationale ist erforderlich")
    uid = _identifier(verification_uid, 200)
    row = db.one(con, "SELECT * FROM p27_verifications WHERE verification_uid=?", (uid,))
    if not row:
        raise LookupError("Verifikation nicht gefunden")
    outcome = str(result or "").lower().strip()
    allowed = {"success", "failed", "partial", "pass", "passed", "fail", "verified",
               "erfolgreich", "fehlgeschlagen", "teilweise"}
    if outcome not in allowed:
        raise ValueError("Ungültiges Verifikationsergebnis")
    _update_core(con, "p27_verifications", "verification_uid", uid, {
        "result": outcome, "status": "verified", "rationale": redact(rationale, 1000),
        "verified_by": str(actor)[:120], "verified_at": db.now(), "updated_at": db.now(),
    })
    new = dict(db.one(con, "SELECT * FROM p27_verifications WHERE verification_uid=?", (uid,))
               or dict(row))
    audit_change(con, actor, client_ip, "patch_deployment_verified", "p27_verifications", uid,
                 dict(row), new, reason, actor_id=actor_id, object_uid=uid)
    return new


def acknowledge_notification(con, notification_uid: str, reason: str, actor, client_ip,
                             actor_id=None) -> dict:
    _require_reason(reason)
    uid = _identifier(notification_uid, 200)
    row = db.one(con, "SELECT * FROM p27_notifications WHERE notification_uid=?", (uid,))
    if not row:
        raise LookupError("Benachrichtigung nicht gefunden")
    _update_core(con, "p27_notifications", "notification_uid", uid, {
        "acknowledgement": "bestätigt", "status": "acknowledged",
        "delivery_status": "nicht versendet", "external": 0, "updated_at": db.now(),
    })
    new = dict(db.one(con, "SELECT * FROM p27_notifications WHERE notification_uid=?", (uid,))
               or dict(row))
    audit_change(con, actor, client_ip, "patch_notification_acknowledged", "p27_notifications",
                 uid, dict(row), new, reason, actor_id=actor_id, object_uid=uid)
    return new


# ---------------------------------------------------------------------------
# Connectoren: ausschließlich prepared_unverified, ohne Netzwerkaufrufe
# ---------------------------------------------------------------------------
def prepare_connector(con, kind: str, provider: str, account_ref: str, auth_mode: str,
                      credential_ref: str, endpoint_hint: str, reason: str, actor, client_ip,
                      actor_id=None) -> dict:
    _require_reason(reason)
    kind = str(kind or "").lower().strip()
    kinds = set(getattr(config, "PATCH_CONNECTOR_KINDS", CONNECTOR_KINDS))
    if kind not in kinds:
        raise ValueError("Unbekannte Connector-Art")
    account = _identifier(account_ref, 120)
    if db.one(con, "SELECT 1 FROM p27_connectors WHERE kind=? AND account_ref=?", (kind, account)):
        raise ValueError("Connector für diese Quelle bereits vorbereitet")
    uid = "PHASE27-CON-" + _fingerprint(kind, provider, account, db.now(),
                                        secrets.token_hex(4)).upper()
    raw_credential = str(credential_ref or "")
    row = {
        "connector_uid": uid, "kind": kind, "provider": redact(provider, 80),
        "account_ref": account, "auth_mode": redact(auth_mode, 80),
        "credential_ref": "[REDACTED]" if raw_credential else "",
        "credential_fingerprint": _fingerprint(raw_credential)[:24] if raw_credential else "",
        "endpoint": "[REDACTED]", "status": "prepared_unverified", "enabled": 0, "verified": 0,
        "health": "nicht abgefragt", "quota_status": "nicht abgefragt",
        "rate_limit_status": "nicht abgefragt", "permission_status": "unbekannt",
        "created_by": str(actor)[:120], "created_at": db.now(), "updated_at": db.now(),
    }
    _insert_core(con, "p27_connectors", row)
    audit_change(con, actor, client_ip, "patch_connector_prepared", "p27_connectors", uid, {},
                 row, reason, actor_id=actor_id, object_uid=uid, severity="warning")
    return row


def test_connector(con, connector_uid: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    _require_reason(reason)
    uid = _identifier(connector_uid, 200)
    row = db.one(con, "SELECT * FROM p27_connectors WHERE connector_uid=?", (uid,))
    if not row:
        raise LookupError("Connector nicht gefunden")
    detail = {"status": "prepared_unverified", "checked": False,
              "note": "Keine externe Verbindung; Connector bleibt unverifiziert"}
    _insert_core(con, "p27_connector_tests", {
        "test_uid": "PHASE27-CT-" + _fingerprint(uid, db.now(), secrets.token_hex(4)).upper(),
        "connector_uid": uid, "result": "prepared_unverified",
        "detail": json.dumps(detail, ensure_ascii=False, sort_keys=True),
        "actor": str(actor)[:120], "reason": redact(reason, 500), "created_at": db.now(),
    })
    _update_core(con, "p27_connectors", "connector_uid", uid, {
        "status": "prepared_unverified", "enabled": 0, "verified": 0,
        "health": "nicht abgefragt", "quota_status": "nicht abgefragt",
        "rate_limit_status": "nicht abgefragt", "permission_status": "unbekannt",
        "updated_at": db.now(),
    })
    new = dict(db.one(con, "SELECT * FROM p27_connectors WHERE connector_uid=?", (uid,)) or dict(row))
    audit_change(con, actor, client_ip, "patch_connector_tested", "p27_connectors", uid,
                 dict(row), {"row": new, "detail": detail}, reason, actor_id=actor_id,
                 object_uid=uid)
    return {"connector": new, "test": detail, "status": "prepared_unverified"}


def retry_connector(con, connector_uid: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    return test_connector(con, connector_uid, reason, actor, client_ip, actor_id=actor_id)


# ---------------------------------------------------------------------------
# Lokale deterministische KI-Analyse (P13)
# ---------------------------------------------------------------------------
def ai_patch_analysis(con, question: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    """Lokale, deterministische Patch-Einschätzung ohne externe KI."""
    _require_reason(reason)
    text = redact(question, 2000)
    flags = ai.check_injection(text)
    if isinstance(flags, dict):
        flags = list(flags.get("flags", []))
    flags = [str(flag)[:80] for flag in (flags or [])]
    if flags:
        ai.record_injection(con, 'patch_ai_assistant', flags, 'block',
                            detail=redact(text, 300), actor=str(actor)[:120])
        con.commit()
        raise ValueError("Prompt-Injection erkannt; Analyse abgelehnt und auditiert")
    data = overview(con)
    citations = [
        {"source_module": "p27_findings", "source_ref": "overview.findings",
         "detail": f"findings={data.get('findings', 0)}"},
        {"source_module": "p27_prioritizations", "source_ref": "overview.prioritizations",
         "detail": f"prioritizations={data.get('prioritizations', 0)}"},
        {"source_module": "p27_deployment_runs", "source_ref": "overview.dry_runs",
         "detail": f"dry_runs={data.get('dry_runs', 0)}"},
        {"source_module": "vulnerabilities", "source_ref": "p8.ownership",
         "detail": "P8 besitzt CVE- und Schwachstellendaten; P27 speichert nur Referenzen"},
    ]
    answer = (
        "Lokale, deterministische Einschätzung: "
        f"{data.get('findings', 0)} referenzierte Funde, "
        f"{data.get('prioritizations', 0)} Priorisierungen, "
        f"{data.get('dry_runs', 0)} dokumentierte Dry-Runs. "
        "Empfehlung: menschliche Prüfung der Priorisierung und Vier-Augen-Freigabe. "
        "P8 bleibt Eigentümer von CVEs, Schwachstellen und Assets; P27 erzeugt keine "
        "echten Assets, keine Schwachstellen und kein echtes Deployment. "
        "Keine externe KI und keine externe Kommunikation. P23 wird nur lesend referenziert."
    )
    uncertainties = [
        "Lokale Daten können unvollständig sein; P8-Referenzen werden nicht verifiziert.",
        "Priorisierungen sind Empfehlungen und ersetzen keine menschliche Entscheidung.",
        "Verifikationsergebnisse stammen aus lokaler Dokumentation.",
        "P23 wird nur lesend referenziert; es werden keine Netzwerk-Korrelationen erfunden.",
    ]
    result = {
        "mode": "local_deterministic", "provider_status": "no_external_provider",
        "question": text, "answer": answer, "citations": citations,
        "uncertainties": uncertainties, "injection_flags": flags,
    }
    uid = "PHASE27-AI-" + _fingerprint(text, db.now(), secrets.token_hex(4)).upper()
    _insert_core(con, "p27_ai_analyses", {
        "analysis_uid": uid, "question": text, "answer": answer,
        "citations": json.dumps(citations, ensure_ascii=False, sort_keys=True),
        "uncertainties": json.dumps(uncertainties, ensure_ascii=False),
        "mode": result["mode"], "provider_status": result["provider_status"],
        "injection_flags": json.dumps(flags, ensure_ascii=False),
        "actor": str(actor)[:120], "reason": redact(reason, 500), "created_at": db.now(),
    })
    audit_change(con, actor, client_ip, "patch_ai_analyzed", "p27_ai_analyses", uid, {},
                 {"question": text, "flags": flags}, reason, actor_id=actor_id, object_uid=uid)
    result["analysis_uid"] = uid
    return result


# ---------------------------------------------------------------------------
# Berichte und Exporte
# ---------------------------------------------------------------------------
def report_catalog() -> dict:
    return {"items": [{"type": key, "description": value,
                       "formats": ["json", "csv", "pdf"]}
                      for key, value in REPORT_TYPES.items()]}


def reports(con, limit: int = 200) -> dict:
    return _limited(con, "p27_reports", limit)


def _select_rows(con, table: str, columns: tuple[str, ...], limit: int = 5000) -> list[dict]:
    if not _table_exists(con, table):
        return []
    available = _columns(con, table)
    usable = [c for c in columns if c in available]
    if not usable:
        return []
    sql = "SELECT " + ",".join(usable) + " FROM " + table + " ORDER BY id DESC LIMIT ?"
    try:
        return [dict(r) for r in db.rows(con, sql, (max(1, min(int(limit), 5000)),))]
    except Exception:
        return []


def _redact_rows(rows: list[dict]) -> list[dict]:
    result = []
    for row in rows:
        result.append({k: (_field_value(k, v, 300) if isinstance(v, str) else v)
                       for k, v in row.items()})
    return result


def _report_rows(con, report_type: str) -> tuple[list[dict], str]:
    mapping = {
        "remediation_status": (None, "p27_local_overview"),
        "patch_compliance": ("p27_patch_compliance", ("compliance_uid", "asset_group_uid",
                                                      "patch_uid", "status", "rationale")),
        "sla_performance": ("p27_sla_tracking", ("tracking_uid", "finding_uid", "sla_policy_uid",
                                                 "status", "due_at", "breached")),
        "deployment_readiness": ("p27_deployment_runs", ("run_uid", "plan_uid", "status",
                                                         "approval_status", "dry_run", "requester")),
        "deployment_results": ("p27_deployment_runs", ("run_uid", "status", "started_at",
                                                       "finished_at", "result", "rationale")),
        "exception_register": ("p27_exceptions", ("exception_uid", "finding_uid", "title",
                                                  "status", "approval_status", "rationale")),
        "risk_reduction": ("p27_prioritizations", ("prioritization_uid", "finding_uid", "score",
                                                   "status", "rationale", "created_at")),
        "asset_group_coverage": ("p27_asset_group_members", ("member_uid", "asset_group_uid",
                                                             "asset_ref", "status")),
        "rollback_readiness": ("p27_rollback_plans", ("rollback_uid", "run_uid", "title",
                                                      "status", "approval_status")),
        "verification_evidence": ("p27_verifications", ("verification_uid", "run_uid", "result",
                                                        "status", "verified_by", "verified_at")),
        "lessons_learned": ("p27_lessons_learned", ("lesson_uid", "title", "finding_uid",
                                                   "run_uid", "status", "recommendation")),
    }
    if report_type not in mapping:
        raise ValueError("Unbekannter Berichtstyp")
    table, cols = mapping[report_type]
    if table is None:
        return [overview(con)], "p27_local_overview"
    return _redact_rows(_select_rows(con, table, cols)), table


def _csv(rows: list[dict]) -> bytes:
    if not rows:
        # Auch leere lokale Berichte liefern eine gültige, auswertbare CSV.
        return b"report_type\n\"keine lokalen Datensaetze\"\n"
    keys = []
    for row in rows:
        for key in row:
            if key not in keys:
                keys.append(key)

    def esc(value):
        if isinstance(value, str):
            text = redact(value, 500)
        elif isinstance(value, (dict, list)):
            text = json.dumps(value, ensure_ascii=False, sort_keys=True)
        else:
            text = str(value)
        if any(ch in text for ch in ',\n"'):
            text = '"' + text.replace('"', '""') + '"'
        return text

    lines = [",".join(keys)]
    for row in rows:
        lines.append(",".join(esc(row.get(k, "")) for k in keys))
    return ("\n".join(lines)).encode("utf-8")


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
    if report_type not in REPORT_TYPES:
        raise ValueError("Unbekannter Berichtstyp")
    fmt = str(format or "json").lower()
    if fmt not in {"json", "csv", "pdf"}:
        raise ValueError("Ungültiges Format")
    rows, method = _report_rows(con, report_type)
    limit = _int_setting(con, "patch.report.max_rows",
                         getattr(config, "PATCH_MAX_REPORT_ROWS", 5000))
    rows = rows[:max(1, min(int(limit), 5000))]
    meta = {
        "report_type": report_type, "period_from": redact(period_from, 40),
        "period_to": redact(period_to, 40), "generated_at": db.now(),
        "data_stand": db.now(), "method": method, "sources": ["p27_local_db", "p8_references"],
        "note": "Nur lokale Daten und P8-Referenzen; sensible Werte maskiert; "
                "P23 nur lesend referenziert",
    }
    if fmt == "json":
        content = json.dumps({"meta": meta, "rows": rows}, ensure_ascii=False, indent=2).encode("utf-8")
        media = "application/json"
    elif fmt == "csv":
        content = _csv(rows)
        media = "text/csv; charset=utf-8"
    else:
        content = _pdf(f"P27 {report_type}", rows, meta)
        media = "application/pdf"
    uid = "PHASE27-RPT-" + _fingerprint(report_type, fmt, db.now(), secrets.token_hex(4)).upper()
    _insert_core(con, "p27_reports", {
        "report_uid": uid, "report_type": report_type, "format": fmt,
        "period_from": redact(period_from, 40), "period_to": redact(period_to, 40),
        "method": method, "sources": json.dumps(meta["sources"], ensure_ascii=False),
        "data_stand": meta["data_stand"], "rows": len(rows), "bytes": len(content),
        "created_by": str(actor)[:120], "created_at": db.now(),
    })
    _insert_core(con, "p27_export_audit", {
        "export_uid": uid, "report_uid": uid, "format": fmt, "rows": len(rows),
        "bytes": len(content), "status": "documented", "actor": str(actor)[:120],
        "actor_id": actor_id, "client_ip": str(client_ip)[:80],
        "reason": redact(reason, 500), "created_at": db.now(),
    })
    audit_change(con, actor, client_ip, "patch_report_generated", "p27_reports", uid,
                 {}, {"report_type": report_type, "format": fmt, "rows": len(rows)}, reason,
                 actor_id=actor_id, object_uid=uid)
    return content, media, uid


# Kompatibilitätsnamen für Router-Varianten; die primären Namen bleiben verbindlich.
audit = audit_events
import_sources = import_document
update_task_status = status_task
ai_analysis = ai_patch_analysis
