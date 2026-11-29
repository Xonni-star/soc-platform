"""P23 nur lesend referenziert.
P25 – SOC Business Continuity, Disaster Recovery & Crisis Management Center.

Alle Daten stammen aus der lokalen SOC-Datenbank oder aus explizit autorisierten,
nicht vertrauenswürdigen lokalen JSON-Dokumenten. Es gibt keinen Netzwerkzugriff,
kein aktives Scannen, keine Backup-Mutation und keine produktive Wiederherstellung.
Krisen- und Human-Informationen sind technische Hinweise für Menschen, keine
automatischen Entscheidungen.

Vorhandene Engines werden reused: P3 RBAC, P4 Detection, P6 Incidents, P7 TI,
P10 SOAR, P11 Risk, P12 Governance, P13 lokale KI, P17 Forensics, P18 CMDB,
P22 Cloud, P23 Network Intelligence und P24 Data Security.
"""
from __future__ import annotations

import copy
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

ALLOWED_SETTINGS = {
    "bc.spec.max_bytes", "bc.processes.max", "bc.dependencies.max", "bc.tasks.max",
    "bc.report.max_rows", "bc.inline.max_chars", "bc.rto.warn_ratio",
    "bc.approvals.required",
}
LOCKED_SETTINGS = {
    "bc.discovery.fetch_enabled", "bc.restore.production_enabled",
    "bc.backup.mutation_enabled", "bc.communication.external_enabled",
    "bc.ai.external_enabled",
}

CRITICALITIES = ("critical", "high", "medium", "low")
TASK_STATUSES = ("open", "assigned", "in_progress", "pending_approval", "blocked", "done", "cancelled")
TASK_PRIORITIES = ("critical", "high", "medium", "low")
CRISIS_STATUSES = ("open", "active", "in_progress", "monitoring", "closed", "cancelled")
RESPONSE_KINDS = ("restore", "failover", "isolate_system", "reconnect", "backup_change",
                  "infrastructure_change", "recommission")

CRISIS_LEVELS = (
    (1, "Beobachtung", "Lage wird beobachtet; keine unmittelbare Beeinträchtigung.", 30,
     ("soc_admin", "soc_manager")),
    (2, "Erhöhte Alarmbereitschaft", "Erste Hinweise; Krisenstab wird vorbereitet.", 20,
     ("soc_manager", "analyst_l3")),
    (3, "Schwerwiegende Störung", "Geschäftsbetrieb ist deutlich beeinträchtigt.", 10,
     ("soc_admin", "soc_manager", "analyst_l3")),
    (4, "Kritische Krise", "Mehrere kritische Prozesse oder Systeme betroffen.", 5,
     ("soc_admin", "soc_manager")),
    (5, "Unternehmensweiter Notfall", "Unternehmensweite Notfallorganisation aktiv.", 5,
     ("admin", "soc_admin")),
)

COMMUNICATION_TEMPLATES = (
    {"template_id": "internal_security_alert", "title": "Interne Sicherheitswarnung",
     "channel": "internal", "subject": "Interne Sicherheitswarnung",
     "body": "Eine lokale Sicherheitslage wurde dokumentiert. Bitte prüfen Sie die Lage im SOC.",
     "audience": "internal", "external_allowed": 0},
    {"template_id": "crisis_team_activation", "title": "Aktivierung des Krisenstabs",
     "channel": "internal", "subject": "Aktivierung des Krisenstabs",
     "body": "Der Krisenstab wurde aktiviert. Zuständigkeiten und Aufgaben sind im P25 dokumentiert.",
     "audience": "internal", "external_allowed": 0},
    {"template_id": "system_outage", "title": "Systemausfall",
     "channel": "internal", "subject": "Systemausfall – Statusmeldung",
     "body": "Ein kritischer Systemausfall wurde erfasst. Die Wiederherstellung wird koordiniert.",
     "audience": "internal", "external_allowed": 0},
    {"template_id": "ransomware_crisis", "title": "Ransomware-Krise",
     "channel": "internal", "subject": "Ransomware-Krise – Lagebericht",
     "body": "Eine Ransomware-Krise wird geprüft. Isolierung und Backup-Integrität haben Vorrang.",
     "audience": "internal", "external_allowed": 0},
    {"template_id": "data_loss", "title": "Datenverlust",
     "channel": "internal", "subject": "Möglicher Datenverlust",
     "body": "Ein möglicher Datenverlust wurde dokumentiert. Wiederherstellungspunkte werden geprüft.",
     "audience": "internal", "external_allowed": 0},
    {"template_id": "recovery_status", "title": "Wiederherstellungsstatus",
     "channel": "internal", "subject": "Wiederherstellungsstatus",
     "body": "Der aktuelle Wiederherstellungsstatus ist im Business Continuity Center einsehbar.",
     "audience": "internal", "external_allowed": 0},
    {"template_id": "all_clear", "title": "Entwarnung",
     "channel": "internal", "subject": "Entwarnung",
     "body": "Die dokumentierte Krise wurde nach menschlicher Prüfung beendet.",
     "audience": "internal", "external_allowed": 0},
    {"template_id": "closure_message", "title": "Abschlussmeldung",
     "channel": "internal", "subject": "Abschlussmeldung zur Krise",
     "body": "Abschlussbericht und Lessons Learned liegen im P25-Berichtsbereich bereit.",
     "audience": "internal", "external_allowed": 0},
)

RANSOMWARE_STEPS = (
    "Sicherheitsvorfall übernehmen", "Betroffene Systeme identifizieren",
    "Ausbreitung eindämmen", "Betroffene Systeme kontrolliert isolieren",
    "Backup-Systeme auf Kompromittierung prüfen", "Wiederherstellungspunkte auf Integrität prüfen",
    "Saubere Wiederherstellungsumgebung vorbereiten", "Systeme priorisiert wiederherstellen",
    "Wiederhergestellte Systeme auf Kompromittierung prüfen", "Sicherheitskontrollen durchführen",
    "Freigabe durch autorisierte Verantwortliche", "Geschäftsprozesse wieder aufnehmen",
    "Maßnahmen dokumentieren",
)

RECOVERY_PHASES = (
    "Ausfall feststellen", "Lage bewerten", "Notfall aktivieren", "Verantwortliche alarmieren",
    "Ursache eingrenzen", "Wiederherstellungsumgebung vorbereiten",
    "Infrastruktur wiederherstellen", "Daten wiederherstellen", "Anwendungen wiederherstellen",
    "Identitäts- und Zugriffsservices prüfen", "Funktionstests durchführen",
    "Systeme kontrolliert freigeben", "Geschäftsprozesse wieder aufnehmen",
    "Wiederherstellung dokumentieren",
)

ENTITY_SPECS = {
    "p25_business_processes": {"uid": "process_uid", "prefix": "PHASE25-PROC-", "defaults": {
        "name": "", "description": "", "owner": "", "department": "", "criticality": "medium",
        "priority": 3, "purpose": "unbekannt", "status": "active", "tags": "[]"}},
    "p25_impact_assessments": {"uid": "assessment_uid", "prefix": "PHASE25-IMP-", "defaults": {
        "process_uid": "", "financial_impact": 0, "operational_impact": 0, "legal_impact": 0,
        "reputational_impact": 0, "impact_score": 0, "dependencies": "[]", "notes": "",
        "assessed_by": "system"}},
    "p25_dependencies": {"uid": "dependency_uid", "prefix": "PHASE25-DEP-", "defaults": {
        "process_uid": "", "dependency_type": "system", "name": "", "ref_uid": "",
        "criticality": "medium", "status": "active", "owner": ""}},
    "p25_recovery_objectives": {"uid": "objective_uid", "prefix": "PHASE25-OBJ-", "defaults": {
        "scope_type": "process", "scope_uid": "", "rto_minutes": 0, "rpo_minutes": 0,
        "actual_rto_minutes": -1, "actual_rpo_minutes": -1, "violation": 0,
        "last_measured_at": "", "status": "ok"}},
    "p25_recovery_metrics": {"uid": "metric_uid", "prefix": "PHASE25-MET-", "defaults": {
        "objective_uid": "", "rto_target": 0, "rto_actual": 0, "rpo_target": 0,
        "rpo_actual": 0, "delta_rto": 0, "delta_rpo": 0, "result": "ok",
        "measured_at": "", "source": "lokal", "reason": ""}},
    "p25_contacts": {"uid": "contact_uid", "prefix": "PHASE25-CON-", "defaults": {
        "name": "", "role": "", "email_ref": "[REDACTED]", "phone_ref": "[REDACTED]",
        "availability": "unbekannt", "owner": ""}},
    "p25_dr_plans": {"uid": "plan_uid", "prefix": "PHASE25-PLAN-", "defaults": {
        "plan_id": "", "title": "", "description": "", "scope": "", "owner": "", "priority": 3,
        "rto_minutes": 0, "rpo_minutes": 0, "resources": "[]", "contacts": "[]", "escalation": "[]",
        "status": "draft", "approval_status": "pending", "last_reviewed_at": "",
        "next_review_at": "", "version": 1}},
    "p25_plan_versions": {"uid": "version_uid", "prefix": "PHASE25-VER-", "defaults": {
        "plan_uid": "", "version": 1, "snapshot": "{}"}},
    "p25_recovery_steps": {"uid": "step_uid", "prefix": "PHASE25-STEP-", "defaults": {
        "plan_uid": "", "sequence": 0, "title": "", "description": "", "phase": "",
        "owner": "", "status": "open", "due_at": "", "completed_at": "",
        "evidence_ref": "", "reason": ""}},
    "p25_backup_systems": {"uid": "system_uid", "prefix": "PHASE25-BKS-", "defaults": {
        "name": "", "provider": "", "location": "", "encryption": "unbekannt", "immutable": 0,
        "offline": 0, "status": "unbekannt", "integrity": "unbekannt", "last_success_at": "",
        "last_failure_at": "", "failures": 0, "retention_days": 0, "owner": ""}},
    "p25_backup_jobs": {"uid": "job_uid", "prefix": "PHASE25-BKJ-", "defaults": {
        "system_uid": "", "name": "", "schedule": "", "status": "unbekannt", "last_run_at": "",
        "last_success_at": "", "last_failure_at": "", "failures": 0, "size_bytes": 0}},
    "p25_backup_snapshots": {"uid": "snapshot_uid", "prefix": "PHASE25-SNAP-", "defaults": {
        "system_uid": "", "job_uid": "", "captured_at": "", "size_bytes": 0,
        "integrity": "unbekannt", "encryption": "unbekannt", "immutable": 0,
        "status": "unbekannt", "hash": ""}},
    "p25_restore_points": {"uid": "point_uid", "prefix": "PHASE25-RP-", "defaults": {
        "system_uid": "", "snapshot_uid": "", "label": "", "captured_at": "",
        "integrity": "unbekannt", "status": "unbekannt", "verified_by": ""}},
    "p25_restore_tests": {"uid": "test_uid", "prefix": "PHASE25-RT-", "defaults": {
        "system_uid": "", "point_uid": "", "title": "", "planned_at": "", "performed_at": "",
        "status": "planned", "expected_rto": 0, "actual_rto": -1, "result": "", "issues": "",
        "approval_status": "pending"}},
    "p25_ransomware_cases": {"uid": "case_uid", "prefix": "PHASE25-RW-", "defaults": {
        "crisis_uid": "", "title": "", "status": "open", "encryption_activity": "unbekannt",
        "affected_systems": "[]", "affected_processes": "[]", "affected_data": "[]",
        "backup_impact": "unbekannt", "isolation_status": "unbekannt", "priority": 1,
        "owner": "", "approval_status": "pending"}},
    "p25_ransomware_steps": {"uid": "step_uid", "prefix": "PHASE25-RWS-", "defaults": {
        "case_uid": "", "sequence": 0, "title": "", "status": "open", "owner": "",
        "completed_at": "", "evidence_ref": "", "reason": ""}},
    "p25_recovery_operations": {"uid": "operation_uid", "prefix": "PHASE25-OPS-", "defaults": {
        "plan_uid": "", "crisis_uid": "", "kind": "restore", "scope": "", "dry_run": 1,
        "status": "pending_approval", "approval_status": "pending", "started_at": "",
        "completed_at": "", "result": ""}},
    "p25_crises": {"uid": "crisis_uid", "prefix": "PHASE25-CRISIS-", "defaults": {
        "crisis_id": "", "title": "", "description": "", "crisis_type": "cyber", "status": "open",
        "level": 1, "start_at": "", "locations": "[]", "business_units": "[]", "systems": "[]",
        "lead": "", "teams": "[]", "summary": "", "closure_report": "", "closed_at": ""}},
    "p25_escalation_rules": {"uid": "rule_uid", "prefix": "PHASE25-ESC-", "defaults": {
        "level": 1, "trigger": "manual", "target_level": 2, "roles": "[]",
        "delay_minutes": 0, "active": 1}},
    "p25_crisis_teams": {"uid": "team_uid", "prefix": "PHASE25-TEAM-", "defaults": {
        "name": "", "crisis_uid": "", "lead": "", "status": "prepared", "contact_ref": "[REDACTED]"}},
    "p25_team_members": {"uid": "member_uid", "prefix": "PHASE25-MEMBER-", "defaults": {
        "team_uid": "", "user_ref": "", "name": "", "role": "", "deputy_for": "",
        "availability": "unbekannt", "reachability": "[REDACTED]", "responsibility": ""}},
    "p25_tasks": {"uid": "task_uid", "prefix": "PHASE25-TASK-", "defaults": {
        "crisis_uid": "", "team_uid": "", "title": "", "description": "", "status": "open",
        "priority": "medium", "owner": "", "due_at": "", "dependencies": "[]", "checklist": "[]",
        "escalation_status": "none", "completed_at": ""}},
    "p25_task_dependencies": {"uid": "link_uid", "prefix": "PHASE25-TDEP-", "defaults": {
        "task_uid": "", "depends_on": "", "kind": "blocks"}},
    "p25_task_history": {"uid": "history_uid", "prefix": "PHASE25-THIST-", "defaults": {
        "task_uid": "", "old_status": "", "new_status": "", "detail": "{}"}},
    "p25_communications": {"uid": "communication_uid", "prefix": "PHASE25-COM-", "defaults": {
        "crisis_uid": "", "template_id": "", "channel": "internal", "subject": "", "body": "",
        "audience": "internal", "recipients": "[]", "status": "draft",
        "delivery_status": "nicht versendet", "acknowledgement": "nicht bestätigt", "external": 0}},
    "p25_notifications": {"uid": "notification_uid", "prefix": "PHASE25-NOT-", "defaults": {
        "communication_uid": "", "recipient": "[REDACTED]", "channel": "internal",
        "status": "prepared", "sent_at": "", "acknowledged_at": ""}},
    "p25_templates": {"uid": "template_uid", "prefix": "PHASE25-TPL-", "defaults": {
        "template_id": "", "title": "", "channel": "internal", "subject": "", "body": "",
        "audience": "internal", "external_allowed": 0, "active": 1}},
    "p25_distribution_groups": {"uid": "group_uid", "prefix": "PHASE25-GRP-", "defaults": {
        "name": "", "members": "[]", "channel": "internal", "owner": ""}},
    "p25_infrastructure": {"uid": "asset_uid", "prefix": "PHASE25-INFRA-", "defaults": {
        "name": "", "asset_type": "server", "criticality": "medium", "location": "", "owner": "",
        "status": "active", "recovery_status": "unknown", "rto_minutes": 0, "rpo_minutes": 0,
        "last_test_at": "", "risks": "[]", "source_system": "lokal"}},
    "p25_infra_dependencies": {"uid": "link_uid", "prefix": "PHASE25-IDEP-", "defaults": {
        "asset_uid": "", "depends_on": "", "dependency_type": "system",
        "criticality": "medium", "status": "active"}},
    "p25_exercises": {"uid": "exercise_uid", "prefix": "PHASE25-EX-", "defaults": {
        "title": "", "exercise_type": "tabletop", "scenario": "", "planned_at": "",
        "performed_at": "", "owner": "", "participants": "[]", "objectives": "[]", "steps": "[]",
        "status": "planned", "result": ""}},
    "p25_exercise_results": {"uid": "result_uid", "prefix": "PHASE25-EXR-", "defaults": {
        "exercise_uid": "", "expected": "", "actual": "", "rto_target": 0, "rto_actual": -1,
        "rpo_target": 0, "rpo_actual": -1, "issues": "[]", "improvements": "[]",
        "rating": "offen"}},
    "p25_suppliers": {"uid": "supplier_uid", "prefix": "PHASE25-SUP-", "defaults": {
        "name": "", "criticality": "medium", "services": "[]", "processes": "[]",
        "sla": "unbekannt", "emergency_contact": "[REDACTED]", "outage_history": "[]",
        "recovery_commitment": "unbekannt", "redundancy": "unbekannt",
        "single_point_of_failure": 0, "risk_score": 0, "status": "active", "owner": ""}},
    "p25_timeline_events": {"uid": "event_uid", "prefix": "PHASE25-TL-", "defaults": {
        "crisis_uid": "", "event_type": "", "title": "", "detail": "{}", "object_uid": ""}},
    "p25_decisions": {"uid": "decision_uid", "prefix": "PHASE25-DEC-", "defaults": {
        "crisis_uid": "", "decision": "", "rationale": "", "owner": "",
        "affected_systems": "[]", "impact": "", "approval_status": "pending", "documents": "[]"}},
    "p25_evidence": {"uid": "evidence_uid", "prefix": "PHASE25-EVD-", "defaults": {
        "crisis_uid": "", "source_type": "", "source_ref": "",
        "artifact_type": "record_snapshot", "hash_sha256": "", "integrity": "verified_local",
        "p17_case_uid": "", "p17_evidence_uid": ""}},
    "p25_ai_analyses": {"uid": "analysis_uid", "prefix": "PHASE25-AI-", "defaults": {
        "crisis_uid": "", "question": "", "answer": "", "citations": "[]", "uncertainties": "[]",
        "mode": "local_deterministic", "provider_status": "no_external_provider",
        "injection_flags": "[]"}},
}

FIELD_ALIASES = {
    "p25_dependencies": {"depends_on": "name", "target": "name", "target_uid": "ref_uid"},
    "p25_impact_assessments": {
        "financial": "financial_impact", "operational": "operational_impact",
        "legal": "legal_impact", "reputational": "reputational_impact"},
    "p25_recovery_objectives": {
        "scope": "scope_uid", "rto": "rto_minutes", "rpo": "rpo_minutes",
        "actual_rto": "actual_rto_minutes", "actual_rpo": "actual_rpo_minutes"},
    "p25_backup_snapshots": {"name": "captured_at", "label": "captured_at"},
    "p25_restore_points": {"name": "label"},
    "p25_communications": {"message": "body", "to": "recipients"},
    "p25_suppliers": {"contact": "emergency_contact"},
    "p25_infrastructure": {"asset": "name"},
    "p25_exercises": {"name": "title"},
}

LISTABLE_TABLES = set(ENTITY_SPECS) | {
    "p25_sources", "p25_settings", "p25_audit_events", "p25_connectors",
    "p25_connector_tests", "p25_crisis_levels", "p25_distribution_groups",
    "p25_approvals", "p25_reports", "p25_event_links", "p25_incident_links",
    "p25_risk_links", "p25_asset_links", "p25_cloud_links", "p25_data_links",
}


def _clean(value, limit: int = 300) -> str:
    text = CONTROL_PATTERN.sub(" ", str(value if value is not None else ""))
    return " ".join(text.split())[:limit]


def redact(value, limit: int = 300) -> str:
    text = _clean(value, limit)
    text = SECRET_VALUE_PATTERN.sub("[REDACTED]", text)
    return SECRET_ASSIGN_PATTERN.sub(r"\1=[REDACTED]", text)


def _fingerprint(value) -> str:
    return hashlib.sha256(str(value if value is not None else "").encode("utf-8")).hexdigest()[:16]


def _canonical(value) -> str:
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True,
                                     separators=(",", ":")).encode("utf-8")).hexdigest()


def _json(value, fallback):
    try:
        parsed = json.loads(value or "")
        return parsed if isinstance(parsed, type(fallback)) else fallback
    except (TypeError, ValueError):
        return fallback


def _settings(con) -> dict[str, str]:
    return {r["key"]: r["value"] for r in db.rows(con, "SELECT key,value FROM p25_settings")}


def _int_setting(con, key: str, default: int) -> int:
    try:
        return max(1, min(100000, int(_settings(con).get(key, default))))
    except (TypeError, ValueError):
        return default


def _columns(con, table: str) -> set[str]:
    return {r["name"] for r in db.rows(con, f"PRAGMA table_info({table})")}


def _limited(con, table: str, limit: int, where: str = "", args=()) -> dict:
    if table not in LISTABLE_TABLES:
        raise ValueError("Ungültige Tabelle")
    columns = _columns(con, table)
    order = "id" if "id" in columns else sorted(columns)[0]
    suffix = f" WHERE {where}" if where else ""
    rows = db.rows(con, f"SELECT * FROM {table}{suffix} ORDER BY {order} DESC LIMIT ?",
                   tuple(args) + (int(limit),))
    return {"items": [dict(row) for row in rows], "total": len(rows)}


def audit_change(con, actor, client_ip, action, entity, entity_id, old, new,
                 reason="", severity="info", actor_id=None, object_uid="") -> None:
    if not str(reason or "").strip():
        raise ValueError("Begründung ist erforderlich")
    detail = json.dumps({"ts": db.now(), "old": old or {}, "new": new or {},
                         "reason": redact(reason, 500)}, ensure_ascii=False, sort_keys=True, default=str)
    db.audit(con, actor, action, entity, entity_id, detail,
             actor_id=actor_id, ip=client_ip, severity=severity)
    con.execute("INSERT INTO p25_audit_events(event_uid,actor,actor_id,action,object_uid,detail,"
                "reason,created_at) VALUES(?,?,?,?,?,?,?,?)",
                ("PHASE25-AUD-" + _fingerprint(action + str(entity_id) + db.now() +
                                               secrets.token_hex(8)).upper(),
                 str(actor)[:120], actor_id, action[:80], str(object_uid or entity_id)[:120],
                 detail, redact(reason, 500), db.now()))


def settings(con) -> dict:
    return {
        "items": [{"key": k, "value": v} for k, v in sorted(_settings(con).items())],
        "fetch_enabled": bool(config.BC_DISCOVERY_FETCH_ENABLED),
        "productive_restore_enabled": bool(config.BC_RESTORE_PRODUCTION_ENABLED),
        "backup_mutation_enabled": bool(config.BC_BACKUP_MUTATION_ENABLED),
        "external_communication_enabled": bool(config.BC_COMMUNICATION_EXTERNAL_ENABLED),
        "external_ai_enabled": bool(config.BC_AI_EXTERNAL_ENABLED),
        "required_approvals": _int_setting(con, "bc.approvals.required", config.BC_REQUIRED_APPROVALS),
        "connector_kinds": list(config.BC_CONNECTOR_KINDS),
        "note": ("Nur lokale, nicht vertrauenswürdige Daten; kein Fetch, keine Backup-Mutation, "
                 "kein Produktiv-Restore, keine externe Kommunikation, keine externe KI"),
    }


def update_settings(con, updates: dict, reason: str, actor, client_ip, actor_id=None) -> dict:
    before = _settings(con)
    changes = []
    for key, value in (updates or {}).items():
        if key in LOCKED_SETTINGS or key not in ALLOWED_SETTINGS:
            raise ValueError(f"Einstellung {key} ist nicht änderbar")
        try:
            number = float(value)
        except (TypeError, ValueError):
            raise ValueError("Einstellung muss numerisch sein")
        minimum = 0.1 if key == "bc.rto.warn_ratio" else 1
        maximum = 10 if key == "bc.rto.warn_ratio" else 100000
        if number < minimum or number > maximum:
            raise ValueError(f"Wert muss zwischen {minimum} und {maximum} liegen")
        text = str(int(number)) if float(number).is_integer() else str(number)
        con.execute("UPDATE p25_settings SET value=?,updated_at=?,updated_by=? WHERE key=?",
                    (text, db.now(), str(actor)[:120], key))
        changes.append({"key": key, "old": before.get(key, ""), "new": text})
    audit_change(con, actor, client_ip, "bc_settings_updated", "p25_settings",
                 ",".join(c["key"] for c in changes), {"items": before}, {"items": changes},
                 reason, actor_id=actor_id, object_uid="settings")
    return settings(con)


def audit_events(con, limit: int = 200) -> dict:
    return _limited(con, "p25_audit_events", limit)


def _value(value, limit: int = 1000):
    if isinstance(value, (dict, list, tuple)):
        return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)[:limit * 4]
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)) or value is None:
        return value
    return redact(value, limit)


def _payload(table: str, data: dict) -> dict:
    spec = ENTITY_SPECS.get(table)
    if not spec:
        raise ValueError("Ungültige Entität")
    payload = dict(spec["defaults"])
    aliases = FIELD_ALIASES.get(table, {})
    values = data or {}
    canonical = {key for key in values if key in payload}
    for key in canonical:
        payload[key] = _value(values[key])
    for key, value in values.items():
        if key in canonical:
            continue
        target = aliases.get(key)
        if target and target in payload and target not in canonical:
            payload[target] = _value(value)
            continue
        raise ValueError(f"Unbekanntes Feld {key}")
    return payload


def _insert_entity(con, table: str, data: dict, reason: str, actor, client_ip,
                   actor_id=None, action: str | None = None) -> dict:
    spec = ENTITY_SPECS[table]
    payload = _payload(table, data)
    uid = spec["prefix"] + _fingerprint(json.dumps(payload, sort_keys=True, default=str) +
                                        db.now() + secrets.token_hex(4)).upper()
    payload[spec["uid"]] = uid
    columns = _columns(con, table)
    if "created_by" in columns:
        payload.setdefault("created_by", str(actor)[:120])
    if "created_at" in columns:
        payload.setdefault("created_at", db.now())
    if "updated_at" in columns:
        payload.setdefault("updated_at", db.now())
    payload = {k: v for k, v in payload.items() if k in columns}
    names = list(payload)
    con.execute(f"INSERT INTO {table}({','.join(names)}) VALUES({','.join('?' for _ in names)})",
                tuple(payload[name] for name in names))
    audit_change(con, actor, client_ip, action or "bc_entity_created", table, uid, {},
                 {k: v for k, v in payload.items() if k != spec["uid"]}, reason,
                 actor_id=actor_id, object_uid=uid)
    return dict(db.one(con, f"SELECT * FROM {table} WHERE {spec['uid']}=?", (uid,)))


def _bulk_insert(con, table: str, items: list[dict]) -> list[str]:
    spec = ENTITY_SPECS[table]
    columns = _columns(con, table)
    uids = []
    for data in items:
        payload = _payload(table, data)
        uid = spec["prefix"] + _fingerprint(json.dumps(payload, sort_keys=True, default=str) +
                                            db.now() + str(len(uids)) +
                                            secrets.token_hex(4)).upper()
        payload[spec["uid"]] = uid
        if "created_by" in columns:
            payload.setdefault("created_by", "system")
        if "created_at" in columns:
            payload.setdefault("created_at", db.now())
        if "updated_at" in columns:
            payload.setdefault("updated_at", db.now())
        payload = {k: v for k, v in payload.items() if k in columns}
        names = list(payload)
        con.execute(f"INSERT INTO {table}({','.join(names)}) VALUES({','.join('?' for _ in names)})",
                    tuple(payload[name] for name in names))
        uids.append(uid)
    return uids


def _update_entity(con, table: str, uid: str, updates: dict, reason: str, actor, client_ip,
                   actor_id=None, action: str | None = None) -> dict:
    spec = ENTITY_SPECS[table]
    row = db.one(con, f"SELECT * FROM {table} WHERE {spec['uid']}=?", (uid,))
    if not row:
        raise LookupError("Eintrag nicht gefunden")
    columns = _columns(con, table)
    defaults = ENTITY_SPECS[table]["defaults"]
    aliases = FIELD_ALIASES.get(table, {})
    values = updates or {}
    canonical = {key for key in values if key in defaults and key in columns}
    old = {}
    new = {}
    for key in canonical:
        old[key] = row[key]
        new[key] = _value(values[key])
    for key, value in values.items():
        if key in canonical:
            continue
        target = aliases.get(key)
        if target and target in defaults and target in columns and target not in canonical:
            old.setdefault(target, row[target])
            new[target] = _value(value)
            continue
        raise ValueError(f"Feld {key} ist nicht änderbar")
    if not new:
        raise ValueError("Keine änderbaren Felder angegeben")
    if "updated_at" in columns:
        new["updated_at"] = db.now()
    assignments = ",".join(f"{k}=?" for k in new)
    con.execute(f"UPDATE {table} SET {assignments} WHERE {spec['uid']}=?",
                tuple(new.values()) + (uid,))
    audit_change(con, actor, client_ip, action or "bc_entity_updated", table, uid, old,
                 {k: v for k, v in new.items() if k != "updated_at"}, reason,
                 actor_id=actor_id, object_uid=uid, severity="warning")
    return dict(db.one(con, f"SELECT * FROM {table} WHERE {spec['uid']}=?", (uid,)))


def _list(value, limit: int = 200) -> list:
    if isinstance(value, (list, tuple)):
        return list(value)[:limit]
    if value in (None, ""):
        return []
    return [value]


def _ref(item: dict, keys, default="unbekannt") -> str:
    for key in keys:
        if key in item and item[key] not in (None, ""):
            return _clean(item[key], 200)
    return default


def _integer(value, default=0, minimum=-100000, maximum=100000) -> int:
    try:
        return max(minimum, min(maximum, int(value)))
    except (TypeError, ValueError):
        return default


def _crisis_uid_for(con, ref: str) -> str:
    if not ref:
        return ""
    row = db.one(con, "SELECT crisis_uid FROM p25_crises WHERE crisis_uid=? OR crisis_id=? ORDER BY id DESC LIMIT 1",
                 (ref, ref))
    return row["crisis_uid"] if row else ""


def _resolve_uid(mapping: dict, ref: str) -> str:
    return mapping.get(str(ref), str(ref or ""))


def _timeline(con, crisis_uid: str, event_type: str, title: str, detail: dict, actor="system",
              object_uid="") -> None:
    uid = "PHASE25-TL-" + _fingerprint(crisis_uid + event_type + db.now() + secrets.token_hex(4)).upper()
    con.execute("INSERT INTO p25_timeline_events(event_uid,crisis_uid,event_type,title,detail,actor,"
                "object_uid,created_at) VALUES(?,?,?,?,?,?,?,?)",
                (uid, crisis_uid, event_type[:60], _clean(title, 200),
                 json.dumps(detail, ensure_ascii=False, sort_keys=True, default=str),
                 str(actor)[:120], object_uid, db.now()))


def _pick(document: dict, *keys) -> list:
    for key in keys:
        value = document.get(key)
        if isinstance(value, list):
            return value
    return []


def parse_inventory(document, source: str, source_ref: str, cfg: dict | None = None) -> dict:
    cfg = cfg or {}
    max_processes = _integer(cfg.get("bc.processes.max"), config.BC_MAX_PROCESSES, 1, 20000)
    max_deps = _integer(cfg.get("bc.dependencies.max"), config.BC_MAX_DEPENDENCIES, 1, 20000)
    max_tasks = _integer(cfg.get("bc.tasks.max"), config.BC_MAX_TASKS, 1, 20000)
    inline = _integer(cfg.get("bc.inline.max_chars"), config.BC_MAX_INLINE_CHARS, 32, 20000)
    if not isinstance(document, dict):
        raise ValueError("Inventar muss ein JSON-Objekt sein")
    raw_processes = _pick(document, "processes", "business_processes")[:max_processes]
    processes = []
    for item in raw_processes:
        if not isinstance(item, dict):
            continue
        processes.append({
            "name": _ref(item, ("name", "title", "process"), "unbekannt"),
            "description": _clean(item.get("description", ""), inline),
            "owner": _ref(item, ("owner", "responsible"), ""),
            "department": _ref(item, ("department", "business_unit"), ""),
            "criticality": _ref(item, ("criticality",), "medium").lower(),
            "priority": _integer(item.get("priority"), 3, 1, 5),
            "purpose": _ref(item, ("purpose", "zweck"), "unbekannt"),
            "status": _ref(item, ("status",), "active").lower(),
            "tags": [_clean(tag, 80) for tag in _list(item.get("tags"), 30)],
        })
    process_names = {p["name"]: p for p in processes}

    impacts = []
    for item in _pick(document, "impact_assessments", "impacts"):
        if not isinstance(item, dict):
            continue
        values = [max(0, _integer(item.get(key), 0, 0, 100))
                  for key in ("financial_impact", "operational_impact", "legal_impact",
                              "reputational_impact")]
        impacts.append({
            "process_uid": _ref(item, ("process_uid", "process", "process_name"), ""),
            "financial_impact": values[0], "operational_impact": values[1],
            "legal_impact": values[2], "reputational_impact": values[3],
            "impact_score": int(round(sum(values) / 4)),
            "dependencies": [_clean(x, 160) for x in _list(item.get("dependencies"), 40)],
            "notes": _clean(item.get("notes", ""), inline),
            "assessed_by": _ref(item, ("assessed_by",), source or "lokal"),
        })
    for proc in processes:
        keys = ("impact_score", "impact", "financial_impact", "operational_impact",
                "legal_impact", "reputational_impact")
        if any(key in proc for key in keys):
            continue
        raw = next((p for p in raw_processes if isinstance(p, dict) and
                    _ref(p, ("name", "title", "process"), "unbekannt") == proc["name"]), {})
        if any(key in raw for key in keys):
            values = [max(0, _integer(raw.get(key), 0, 0, 100)) for key in keys[:4]]
            impacts.append({"process_uid": proc["name"], "financial_impact": values[0],
                            "operational_impact": values[1], "legal_impact": values[2],
                            "reputational_impact": values[3],
                            "impact_score": int(round(sum(values) / 4)), "dependencies": [],
                            "notes": "", "assessed_by": source or "lokal"})

    dependencies = []
    for proc in processes:
        raw = next((p for p in raw_processes if isinstance(p, dict) and
                    _ref(p, ("name", "title", "process"), "unbekannt") == proc["name"]), {})
        for dep in _list(raw.get("dependencies"), max_deps):
            if isinstance(dep, dict):
                dependencies.append({
                    "process_uid": proc["name"],
                    "dependency_type": _ref(dep, ("type", "dependency_type"), "system").lower(),
                    "name": _ref(dep, ("name", "title"), "unbekannt"),
                    "ref_uid": _ref(dep, ("ref", "ref_uid", "asset"), ""),
                    "criticality": _ref(dep, ("criticality",), proc["criticality"]).lower(),
                    "status": _ref(dep, ("status",), "active").lower(),
                    "owner": _ref(dep, ("owner",), ""),
                })
            else:
                dependencies.append({"process_uid": proc["name"], "dependency_type": "system",
                                     "name": _clean(dep, 200), "ref_uid": "",
                                     "criticality": proc["criticality"], "status": "active",
                                     "owner": ""})
    for item in _pick(document, "dependencies")[:max_deps]:
        if isinstance(item, dict):
            dependencies.append({
                "process_uid": _ref(item, ("process_uid", "process", "process_name"), ""),
                "dependency_type": _ref(item, ("type", "dependency_type"), "system").lower(),
                "name": _ref(item, ("name", "title"), "unbekannt"),
                "ref_uid": _ref(item, ("ref", "ref_uid", "asset"), ""),
                "criticality": _ref(item, ("criticality",), "medium").lower(),
                "status": _ref(item, ("status",), "active").lower(),
                "owner": _ref(item, ("owner",), ""),
            })

    objectives = []
    for item in _pick(document, "objectives", "recovery_objectives"):
        if not isinstance(item, dict):
            continue
        objectives.append({
            "scope_type": _ref(item, ("scope_type", "type"), "process").lower(),
            "scope_uid": _ref(item, ("scope_uid", "scope", "process", "asset", "name"), ""),
            "rto_minutes": _integer(item.get("rto_minutes", item.get("rto")), 0, 0, 1000000),
            "rpo_minutes": _integer(item.get("rpo_minutes", item.get("rpo")), 0, 0, 1000000),
            "actual_rto_minutes": _integer(item.get("actual_rto_minutes"), -1, -1, 1000000),
            "actual_rpo_minutes": _integer(item.get("actual_rpo_minutes"), -1, -1, 1000000),
            "last_measured_at": _ref(item, ("last_measured_at", "measured_at"), ""),
            "status": _ref(item, ("status",), "ok").lower(),
        })
    for name, proc in process_names.items():
        raw = next((p for p in raw_processes if isinstance(p, dict) and
                    _ref(p, ("name", "title", "process"), "unbekannt") == name), {})
        if "rto" in raw or "rto_minutes" in raw or "rpo" in raw or "rpo_minutes" in raw:
            objectives.append({
                "scope_type": "process", "scope_uid": name,
                "rto_minutes": _integer(raw.get("rto_minutes", raw.get("rto")), 0, 0, 1000000),
                "rpo_minutes": _integer(raw.get("rpo_minutes", raw.get("rpo")), 0, 0, 1000000),
                "actual_rto_minutes": _integer(raw.get("actual_rto_minutes"), -1, -1, 1000000),
                "actual_rpo_minutes": _integer(raw.get("actual_rpo_minutes"), -1, -1, 1000000),
                "last_measured_at": _ref(raw, ("measured_at",), ""), "status": "ok"})

    plans = []
    for item in _pick(document, "plans", "dr_plans"):
        if not isinstance(item, dict):
            continue
        plans.append({
            "plan_id": _ref(item, ("plan_id", "id"), ""),
            "title": _ref(item, ("title", "name"), "unbekannt"),
            "description": _clean(item.get("description", ""), inline),
            "scope": _clean(item.get("scope", ""), 200),
            "owner": _ref(item, ("owner", "responsible"), ""),
            "priority": _integer(item.get("priority"), 3, 1, 5),
            "rto_minutes": _integer(item.get("rto_minutes", item.get("rto")), 0, 0, 1000000),
            "rpo_minutes": _integer(item.get("rpo_minutes", item.get("rpo")), 0, 0, 1000000),
            "resources": [_clean(x, 160) for x in _list(item.get("resources"), 50)],
            "contacts": [_clean(x, 160) for x in _list(item.get("contacts"), 50)],
            "escalation": [_clean(x, 160) for x in _list(item.get("escalation"), 50)],
            "status": _ref(item, ("status",), "draft").lower(),
            "approval_status": _ref(item, ("approval_status",), "pending").lower(),
            "last_reviewed_at": _ref(item, ("last_reviewed_at",), ""),
            "next_review_at": _ref(item, ("next_review_at",), ""),
            "version": _integer(item.get("version"), 1, 1, 10000),
            "_steps": [_clean(x, 200) for x in _list(item.get("steps"), 50)],
        })

    def simple_list(keys, table, mapper, limit=1000):
        result = []
        for item in _pick(document, *keys)[:limit]:
            if isinstance(item, dict):
                value = mapper(item)
                if value:
                    result.append(value)
        return result

    backups = simple_list(("backup_systems",), "p25_backup_systems", lambda i: {
        "name": _ref(i, ("name", "title"), "unbekannt"),
        "provider": _ref(i, ("provider", "vendor"), "lokal"),
        "location": _ref(i, ("location", "site"), ""),
        "encryption": _ref(i, ("encryption",), "unbekannt").lower(),
        "immutable": int(bool(i.get("immutable"))), "offline": int(bool(i.get("offline"))),
        "status": _ref(i, ("status",), "unbekannt").lower(),
        "integrity": _ref(i, ("integrity",), "unbekannt").lower(),
        "last_success_at": _ref(i, ("last_success_at",), ""),
        "last_failure_at": _ref(i, ("last_failure_at",), ""),
        "failures": _integer(i.get("failures"), 0, 0, 100000),
        "retention_days": _integer(i.get("retention_days"), 0, 0, 36500),
        "owner": _ref(i, ("owner",), ""),
    })
    jobs = simple_list(("backup_jobs",), "p25_backup_jobs", lambda i: {
        "system_uid": _ref(i, ("system", "system_uid", "backup_system"), ""),
        "name": _ref(i, ("name", "title"), "unbekannt"),
        "schedule": _ref(i, ("schedule",), ""),
        "status": _ref(i, ("status",), "unbekannt").lower(),
        "last_run_at": _ref(i, ("last_run_at",), ""),
        "last_success_at": _ref(i, ("last_success_at",), ""),
        "last_failure_at": _ref(i, ("last_failure_at",), ""),
        "failures": _integer(i.get("failures"), 0, 0, 100000),
        "size_bytes": _integer(i.get("size_bytes"), 0, 0, 10**15),
    })
    snapshots = simple_list(("snapshots", "backup_snapshots"), "p25_backup_snapshots", lambda i: {
        "system_uid": _ref(i, ("system", "system_uid"), ""),
        "job_uid": _ref(i, ("job", "job_uid"), ""),
        "captured_at": _ref(i, ("captured_at", "ts"), ""),
        "size_bytes": _integer(i.get("size_bytes"), 0, 0, 10**15),
        "integrity": _ref(i, ("integrity",), "unbekannt").lower(),
        "encryption": _ref(i, ("encryption",), "unbekannt").lower(),
        "immutable": int(bool(i.get("immutable"))),
        "status": _ref(i, ("status",), "unbekannt").lower(),
    })
    points = simple_list(("restore_points",), "p25_restore_points", lambda i: {
        "system_uid": _ref(i, ("system", "system_uid"), ""),
        "snapshot_uid": _ref(i, ("snapshot", "snapshot_uid"), ""),
        "label": _ref(i, ("label", "name"), "unbekannt"),
        "captured_at": _ref(i, ("captured_at", "ts"), ""),
        "integrity": _ref(i, ("integrity",), "unbekannt").lower(),
        "status": _ref(i, ("status",), "unbekannt").lower(),
    })
    infrastructure = simple_list(("infrastructure", "assets"), "p25_infrastructure", lambda i: {
        "name": _ref(i, ("name", "title"), "unbekannt"),
        "asset_type": _ref(i, ("type", "asset_type"), "server").lower(),
        "criticality": _ref(i, ("criticality",), "medium").lower(),
        "location": _ref(i, ("location", "site"), ""),
        "owner": _ref(i, ("owner",), ""),
        "status": _ref(i, ("status",), "active").lower(),
        "recovery_status": _ref(i, ("recovery_status",), "unknown").lower(),
        "rto_minutes": _integer(i.get("rto_minutes", i.get("rto")), 0, 0, 1000000),
        "rpo_minutes": _integer(i.get("rpo_minutes", i.get("rpo")), 0, 0, 1000000),
        "last_test_at": _ref(i, ("last_test_at",), ""),
        "risks": [_clean(x, 160) for x in _list(i.get("risks"), 40)],
        "source_system": _ref(i, ("source_system",), "lokal"),
    })
    infra_deps = simple_list(("infrastructure_dependencies",), "p25_infra_dependencies", lambda i: {
        "asset_uid": _ref(i, ("asset", "asset_uid"), ""),
        "depends_on": _ref(i, ("depends_on", "dependency"), ""),
        "dependency_type": _ref(i, ("type", "dependency_type"), "system").lower(),
        "criticality": _ref(i, ("criticality",), "medium").lower(),
        "status": _ref(i, ("status",), "active").lower(),
    })
    suppliers = simple_list(("suppliers", "third_parties"), "p25_suppliers", lambda i: {
        "name": _ref(i, ("name", "title"), "unbekannt"),
        "criticality": _ref(i, ("criticality",), "medium").lower(),
        "services": [_clean(x, 160) for x in _list(i.get("services"), 40)],
        "processes": [_clean(x, 160) for x in _list(i.get("processes"), 40)],
        "sla": _ref(i, ("sla",), "unbekannt"),
        "emergency_contact": redact(_ref(i, ("emergency_contact", "contact"), ""), 160),
        "outage_history": [_clean(x, 160) for x in _list(i.get("outage_history"), 40)],
        "recovery_commitment": _ref(i, ("recovery_commitment",), "unbekannt"),
        "redundancy": _ref(i, ("redundancy",), "unbekannt"),
        "single_point_of_failure": int(bool(i.get("single_point_of_failure", i.get("spof")))),
        "risk_score": _integer(i.get("risk_score"), 0, 0, 100),
        "status": _ref(i, ("status",), "active").lower(),
        "owner": _ref(i, ("owner",), ""),
    })
    crises = simple_list(("crises",), "p25_crises", lambda i: {
        "crisis_id": _ref(i, ("crisis_id", "id"), ""),
        "title": _ref(i, ("title", "name"), "unbekannt"),
        "description": _clean(i.get("description", ""), inline),
        "crisis_type": _ref(i, ("type", "crisis_type"), "cyber").lower(),
        "status": _ref(i, ("status",), "open").lower(),
        "level": _integer(i.get("level"), 1, 1, 5),
        "start_at": _ref(i, ("start_at", "beginn", "ts"), ""),
        "locations": [_clean(x, 160) for x in _list(i.get("locations"), 40)],
        "business_units": [_clean(x, 160) for x in _list(i.get("business_units"), 40)],
        "systems": [_clean(x, 160) for x in _list(i.get("systems"), 80)],
        "lead": _ref(i, ("lead", "crisis_lead"), ""),
        "teams": [_clean(x, 160) for x in _list(i.get("teams"), 40)],
        "summary": _clean(i.get("summary", ""), inline),
        "closure_report": _clean(i.get("closure_report", ""), inline),
        "closed_at": _ref(i, ("closed_at",), ""),
    })
    teams = simple_list(("teams", "crisis_teams"), "p25_crisis_teams", lambda i: {
        "name": _ref(i, ("name", "title"), "unbekannt"),
        "crisis_uid": _ref(i, ("crisis", "crisis_uid"), ""),
        "lead": _ref(i, ("lead",), ""),
        "status": _ref(i, ("status",), "prepared").lower(),
        "contact_ref": redact(_ref(i, ("contact", "contact_ref"), ""), 160),
    })
    members = simple_list(("members", "team_members"), "p25_team_members", lambda i: {
        "team_uid": _ref(i, ("team", "team_uid"), ""),
        "user_ref": _ref(i, ("user_ref", "user", "username"), ""),
        "name": _ref(i, ("name",), ""),
        "role": _ref(i, ("role",), ""),
        "deputy_for": _ref(i, ("deputy_for",), ""),
        "availability": _ref(i, ("availability",), "unbekannt"),
        "reachability": redact(_ref(i, ("reachability", "phone", "email"), ""), 160),
        "responsibility": _clean(i.get("responsibility", ""), 200),
    })
    tasks = []
    for item in _pick(document, "tasks", "emergency_tasks")[:max_tasks]:
        if isinstance(item, dict):
            tasks.append({
                "crisis_uid": _ref(item, ("crisis", "crisis_uid"), ""),
                "team_uid": _ref(item, ("team", "team_uid"), ""),
                "title": _ref(item, ("title", "name"), "unbekannt"),
                "description": _clean(item.get("description", ""), inline),
                "status": _ref(item, ("status",), "open").lower(),
                "priority": _ref(item, ("priority",), "medium").lower(),
                "owner": _ref(item, ("owner", "assignee"), ""),
                "due_at": _ref(item, ("due_at", "deadline"), ""),
                "dependencies": [_clean(x, 160) for x in _list(item.get("dependencies"), 40)],
                "checklist": [_clean(x, 160) for x in _list(item.get("checklist"), 60)],
                "escalation_status": _ref(item, ("escalation_status",), "none").lower(),
                "completed_at": _ref(item, ("completed_at",), ""),
            })
    communications = simple_list(("communications",), "p25_communications", lambda i: {
        "crisis_uid": _ref(i, ("crisis", "crisis_uid"), ""),
        "template_id": _ref(i, ("template_id", "template"), ""),
        "channel": _ref(i, ("channel",), "internal").lower(),
        "subject": _ref(i, ("subject", "title"), "unbekannt"),
        "body": _clean(i.get("body", ""), inline),
        "audience": _ref(i, ("audience",), "internal").lower(),
        "recipients": [redact(x, 160) for x in _list(i.get("recipients"), 60)],
        "status": _ref(i, ("status",), "draft").lower(),
        "external": int(bool(i.get("external"))),
    })
    exercises = simple_list(("exercises", "recovery_tests"), "p25_exercises", lambda i: {
        "title": _ref(i, ("title", "name"), "unbekannt"),
        "exercise_type": _ref(i, ("type", "exercise_type"), "tabletop").lower(),
        "scenario": _clean(i.get("scenario", ""), inline),
        "planned_at": _ref(i, ("planned_at",), ""),
        "performed_at": _ref(i, ("performed_at",), ""),
        "owner": _ref(i, ("owner",), ""),
        "participants": [_clean(x, 160) for x in _list(i.get("participants"), 60)],
        "objectives": [_clean(x, 200) for x in _list(i.get("objectives"), 60)],
        "steps": [_clean(x, 200) for x in _list(i.get("steps"), 60)],
        "status": _ref(i, ("status",), "planned").lower(),
        "result": _clean(i.get("result", ""), inline),
    })
    exercise_results = simple_list(("exercise_results",), "p25_exercise_results", lambda i: {
        "exercise_uid": _ref(i, ("exercise", "exercise_uid"), ""),
        "expected": _clean(i.get("expected", ""), 500),
        "actual": _clean(i.get("actual", ""), 500),
        "rto_target": _integer(i.get("rto_target"), 0, 0, 1000000),
        "rto_actual": _integer(i.get("rto_actual"), -1, -1, 1000000),
        "rpo_target": _integer(i.get("rpo_target"), 0, 0, 1000000),
        "rpo_actual": _integer(i.get("rpo_actual"), -1, -1, 1000000),
        "issues": [_clean(x, 200) for x in _list(i.get("issues"), 40)],
        "improvements": [_clean(x, 200) for x in _list(i.get("improvements"), 40)],
        "rating": _ref(i, ("rating",), "offen").lower(),
    })
    contacts = simple_list(("contacts",), "p25_contacts", lambda i: {
        "name": _ref(i, ("name",), "unbekannt"),
        "role": _ref(i, ("role",), ""),
        "email_ref": redact(_ref(i, ("email", "email_ref"), ""), 160),
        "phone_ref": redact(_ref(i, ("phone", "phone_ref"), ""), 160),
        "availability": _ref(i, ("availability",), "unbekannt"),
        "owner": _ref(i, ("owner",), ""),
    })
    timeline = simple_list(("timeline", "timeline_events"), "p25_timeline_events", lambda i: {
        "crisis_uid": _ref(i, ("crisis", "crisis_uid"), ""),
        "event_type": _ref(i, ("event_type", "type"), ""),
        "title": _ref(i, ("title",), "unbekannt"),
        "detail": dict(i.get("detail", {})) if isinstance(i.get("detail"), dict) else {},
        "object_uid": _ref(i, ("object_uid",), ""),
    })
    decisions = simple_list(("decisions", "decision_log"), "p25_decisions", lambda i: {
        "crisis_uid": _ref(i, ("crisis", "crisis_uid"), ""),
        "decision": _clean(i.get("decision", ""), inline),
        "rationale": _clean(i.get("rationale", "begruendung"), "", inline) if False else _clean(i.get("rationale", i.get("begruendung", "")), inline),
        "owner": _ref(i, ("owner", "responsible"), ""),
        "affected_systems": [_clean(x, 160) for x in _list(i.get("affected_systems"), 60)],
        "impact": _clean(i.get("impact", ""), 500),
        "approval_status": _ref(i, ("approval_status",), "pending").lower(),
        "documents": [_clean(x, 160) for x in _list(i.get("documents"), 40)],
    })
    return {
        "inventory_uid": "PHASE25-INV-" + _canonical(document).upper()[:24],
        "source": _clean(source or "manual", 60),
        "source_ref": _clean(source_ref, 200),
        "document_hash": _canonical(document),
        "processes": processes, "impacts": impacts, "dependencies": dependencies,
        "objectives": objectives, "plans": plans, "backups": backups, "jobs": jobs,
        "snapshots": snapshots, "points": points, "infrastructure": infrastructure,
        "infra_deps": infra_deps, "suppliers": suppliers, "crises": crises, "teams": teams,
        "members": members, "tasks": tasks, "communications": communications,
        "exercises": exercises, "exercise_results": exercise_results, "contacts": contacts,
        "timeline": timeline, "decisions": decisions,
        "summary": {"processes": len(processes), "impacts": len(impacts),
                    "dependencies": len(dependencies), "objectives": len(objectives),
                    "plans": len(plans), "backups": len(backups), "jobs": len(jobs),
                    "crises": len(crises), "tasks": len(tasks), "exercises": len(exercises),
                    "suppliers": len(suppliers)},
    }


def _emit_event(con, kind: str, title: str, description: str, severity: str,
                user_name: str = "", host_name: str = "") -> str:
    uid = "PHASE25-EVT-" + _fingerprint(kind + title + db.now() + secrets.token_hex(4)).upper()
    raw = json.dumps({"source": "PHASE25", "kind": kind, "title": title},
                     ensure_ascii=False, sort_keys=True)
    con.execute(
        "INSERT INTO events(event_uid,ts,received_at,source,source_type,target,src_ip,dst_ip,"
        "dst_port,event_type,severity,title,description,raw,status,mitre,asset_id,is_demo,"
        "normalized_json,user_name,host_name,source_id,ingest_endpoint_id,collector_id,"
        "latency_ms,enrichment_status) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (uid, db.now(), db.now(), "PHASE25", "business_continuity", "", "", "", "", "generic",
         severity, _clean(title, 200), _clean(description, 500), raw, "new", "T1486", "", 0,
         raw, _clean(user_name, 120), _clean(host_name, 200), "", "", "", 0, "enriched"))
    row = db.one(con, "SELECT * FROM events WHERE event_uid=?", (uid,))
    alert_ids, _incident_id = detection.evaluate_event(con, row)
    try:
        from . import soar
        soar.evaluate(con, row, [], None)
    except Exception as exc:
        db.audit(con, "system", "bc_soar_failed", "events", uid,
                 json.dumps({"error": redact(exc, 200)}, ensure_ascii=False), severity="warning")
    con.execute("INSERT INTO p25_event_links(link_uid,source_type,source_ref,event_uid,created_at) "
                "VALUES(?,?,?,?,?)",
                ("PHASE25-LINK-" + _fingerprint(uid + title).upper(), kind, title[:120], uid, db.now()))
    if severity == "critical" and not db.one(
            con, "SELECT id FROM p25_incident_links WHERE source_ref=?", (uid,)):
        incident_id = detection.create_incident(
            con, row, [], title="P25 " + _clean(title, 150), severity="critical", actor="system")
        con.execute("INSERT INTO p25_incident_links(link_uid,source_type,source_ref,incident_uid,"
                    "created_at) VALUES(?,?,?,?,?)",
                    ("PHASE25-INC-" + _fingerprint(uid + str(incident_id)).upper(), kind, uid,
                     str(incident_id), db.now()))
    db.audit(con, "system", "bc_event_created", "events", uid,
             json.dumps({"alerts": alert_ids, "kind": kind}, ensure_ascii=False),
             severity="warning")
    return uid

def _correlate(con, parsed: dict) -> dict:
    counts = {"ioc": 0, "risk": 0, "compliance": 0, "cmdb": 0, "cloud": 0, "data": 0}
    for item in parsed["infrastructure"]:
        name = item["name"]
        ioc = db.one(con, "SELECT id FROM iocs WHERE value=? ORDER BY id DESC LIMIT 1", (name,))
        if ioc:
            con.execute("INSERT INTO p25_event_links(link_uid,source_type,source_ref,event_uid,created_at) "
                        "VALUES(?,?,?,?,?)", ("PHASE25-IOC-" + _fingerprint(name).upper(), "ioc",
                        name, str(ioc["id"]), db.now()))
            counts["ioc"] += 1
        ci = db.one(con, "SELECT ci_uid FROM p18_ci WHERE name=? OR ip=? ORDER BY id DESC LIMIT 1",
                    (name, name))
        if ci:
            con.execute("INSERT INTO p25_asset_links(link_uid,source_type,source_ref,asset_uid,created_at) "
                        "VALUES(?,?,?,?,?)", ("PHASE25-CI-" + _fingerprint(name).upper(), "p18_ci",
                        name, ci["ci_uid"], db.now()))
            counts["cmdb"] += 1
        risk = db.one(con, "SELECT assessment_uid FROM risk_assessments WHERE asset_id=? "
                           "ORDER BY id DESC LIMIT 1", (name,))
        if risk:
            con.execute("INSERT INTO p25_risk_links(link_uid,source_type,source_ref,assessment_uid,"
                        "created_at) VALUES(?,?,?,?,?)",
                        ("PHASE25-RISK-" + _fingerprint(name).upper(), "p11_risk", name,
                         risk["assessment_uid"], db.now()))
            counts["risk"] += 1
        cloud = db.one(con, "SELECT resource_uid FROM p22_resources WHERE name=? OR resource_id=? "
                            "ORDER BY id DESC LIMIT 1", (name, name))
        if cloud:
            con.execute("INSERT INTO p25_cloud_links(link_uid,source_type,source_ref,resource_uid,"
                        "created_at) VALUES(?,?,?,?,?)",
                        ("PHASE25-CLOUD-" + _fingerprint(name).upper(), "p22_cloud", name,
                         cloud["resource_uid"], db.now()))
            counts["cloud"] += 1
        data = db.one(con, "SELECT asset_uid FROM p24_assets WHERE name=? OR system_ref=? "
                           "ORDER BY id DESC LIMIT 1", (name, name))
        if data:
            con.execute("INSERT INTO p25_data_links(link_uid,source_type,source_ref,asset_uid,"
                        "created_at) VALUES(?,?,?,?,?)",
                        ("PHASE25-DATA-" + _fingerprint(name).upper(), "p24_data", name,
                         data["asset_uid"], db.now()))
            counts["data"] += 1
    control = db.one(con, "SELECT id FROM compliance_controls ORDER BY id LIMIT 1")
    if control:
        con.execute("INSERT INTO p25_event_links(link_uid,source_type,source_ref,event_uid,created_at) "
                    "VALUES(?,?,?,?,?)",
                    ("PHASE25-CTL-" + _fingerprint(str(control["id"])).upper(), "p12_control",
                     "compliance", str(control["id"]), db.now()))
        counts["compliance"] = 1
    return counts


def _resolve_references(con, parsed: dict) -> None:
    process_map = {p["name"]: uid for p, uid in zip(parsed["processes"], parsed.get("_proc_uids", []))}
    crisis_map = {c["title"]: uid for c, uid in zip(parsed["crises"], parsed.get("_crisis_uids", []))}
    plan_map = {p["title"]: uid for p, uid in zip(parsed["plans"], parsed.get("_plan_uids", []))}
    system_map = {b["name"]: uid for b, uid in zip(parsed["backups"], parsed.get("_backup_uids", []))}
    team_map = {t["name"]: uid for t, uid in zip(parsed["teams"], parsed.get("_team_uids", []))}
    infra_map = {i["name"]: uid for i, uid in zip(parsed["infrastructure"], parsed.get("_infra_uids", []))}
    exercise_map = {e["title"]: uid for e, uid in zip(parsed["exercises"], parsed.get("_exercise_uids", []))}
    for key, mapping in (("impacts", process_map), ("dependencies", process_map),
                         ("objectives", process_map)):
        for item in parsed[key]:
            if "process_uid" in item:
                item["process_uid"] = _resolve_uid(process_map, item["process_uid"])
    for item in parsed["objectives"]:
        if item["scope_type"] in ("process", "business_process"):
            item["scope_uid"] = _resolve_uid(process_map, item["scope_uid"])
        elif item["scope_type"] in ("asset", "infrastructure", "system"):
            item["scope_uid"] = _resolve_uid(infra_map, item["scope_uid"])
    for item in parsed["jobs"] + parsed["snapshots"] + parsed["points"]:
        item["system_uid"] = _resolve_uid(system_map, item["system_uid"])
    for item in parsed["snapshots"]:
        item["job_uid"] = _resolve_uid({j["name"]: uid for j, uid in
                                       zip(parsed["jobs"], parsed.get("_job_uids", []))}, item["job_uid"])
    for item in parsed["points"]:
        item["snapshot_uid"] = _resolve_uid({s["name"]: uid for s, uid in
                                            zip(parsed["snapshots"], parsed.get("_snap_uids", []))},
                                            item["snapshot_uid"])
    for item in parsed["infra_deps"]:
        item["asset_uid"] = _resolve_uid(infra_map, item["asset_uid"])
        item["depends_on"] = _resolve_uid(infra_map, item["depends_on"])
    for item in parsed["crises"]:
        if item["crisis_id"]:
            crisis_map[item["crisis_id"]] = _crisis_uid_for(con, item["crisis_id"])
    for item in parsed["teams"] + parsed["members"] + parsed["tasks"] + parsed["communications"]:
        if "crisis_uid" in item:
            item["crisis_uid"] = _resolve_uid(crisis_map, item["crisis_uid"])
        if "team_uid" in item:
            item["team_uid"] = _resolve_uid(team_map, item["team_uid"])
    for item in parsed["exercise_results"]:
        item["exercise_uid"] = _resolve_uid(exercise_map, item["exercise_uid"])
    for item in parsed["timeline"] + parsed["decisions"]:
        item["crisis_uid"] = _resolve_uid(crisis_map, item["crisis_uid"])


def derive_objectives(con) -> dict:
    rows = db.rows(con, "SELECT * FROM p25_recovery_objectives")
    try:
        warn = float(_settings(con).get("bc.rto.warn_ratio", config.BC_RTO_WARN_RATIO))
    except (TypeError, ValueError):
        warn = config.BC_RTO_WARN_RATIO
    violations = 0
    rpo_violations = 0
    measured = 0
    for row in rows:
        rto_target = int(row["rto_minutes"])
        rpo_target = int(row["rpo_minutes"])
        rto_actual = int(row["actual_rto_minutes"])
        rpo_actual = int(row["actual_rpo_minutes"])
        if rto_actual < 0 and rpo_actual < 0:
            continue
        measured += 1
        rto_delta = rto_actual - rto_target if rto_actual >= 0 else 0
        rpo_delta = rpo_actual - rpo_target if rpo_actual >= 0 else 0
        rto_violation = rto_delta > 0
        rpo_violation = rpo_delta > 0
        violation = int(rto_violation or rpo_violation)
        violations += violation
        rpo_violations += int(rpo_violation)
        status = "violation" if violation else "ok"
        if not violation and ((rto_target and rto_actual >= rto_target * warn) or
                              (rpo_target and rpo_actual >= rpo_target * warn)):
            status = "warning"
        measured_at = row["last_measured_at"] or db.now()
        con.execute("UPDATE p25_recovery_objectives SET violation=?,status=?,updated_at=? "
                    "WHERE objective_uid=?", (violation, status, db.now(), row["objective_uid"]))
        existing = db.one(con, "SELECT id FROM p25_recovery_metrics WHERE objective_uid=? "
                               "AND measured_at=? ORDER BY id DESC LIMIT 1",
                           (row["objective_uid"], measured_at))
        if not existing:
            con.execute("INSERT INTO p25_recovery_metrics(metric_uid,objective_uid,rto_target,"
                        "rto_actual,rpo_target,rpo_actual,delta_rto,delta_rpo,result,measured_at,"
                        "source,reason) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                        ("PHASE25-MET-" + _fingerprint(row["objective_uid"] + measured_at).upper(),
                         row["objective_uid"], rto_target, rto_actual, rpo_target,
                         rpo_actual, rto_delta, rpo_delta, status, measured_at, "lokal",
                         "Soll-Ist-Vergleich aus lokalen Daten"))
    return {"objectives": len(rows), "measured": measured,
            "violations": violations, "rpo_violations": rpo_violations}

def backup_risks(con) -> dict:
    systems = db.rows(con, "SELECT * FROM p25_backup_systems")
    jobs = db.rows(con, "SELECT * FROM p25_backup_jobs")
    risks = []
    for row in systems:
        reasons = []
        if not row["last_success_at"]:
            reasons.append("fehlende Sicherung")
        if int(row["failures"]) >= 2:
            reasons.append("wiederholt fehlgeschlagene Backup-Jobs")
        if str(row["encryption"]).lower() in ("none", "unbekannt", "no", "0"):
            reasons.append("unverschlüsselte Sicherung")
        if not row["immutable"]:
            reasons.append("fehlende unveränderliche Sicherung")
        if str(row["integrity"]).lower() in ("compromised", "critical", "failed"):
            reasons.append("Integritätsverdacht")
        if reasons:
            risks.append({"system_uid": row["system_uid"], "name": row["name"],
                          "reasons": reasons, "severity": "high" if len(reasons) >= 3 else "medium"})
    for row in jobs:
        if int(row["failures"]) >= 2:
            risks.append({"system_uid": row["system_uid"], "job_uid": row["job_uid"],
                          "name": row["name"], "reasons": ["wiederholt fehlgeschlagener Job"],
                          "severity": "medium"})
    return {"items": risks, "total": len(risks),
            "note": "Nur Monitoring; keine Änderung oder Löschung von Backups"}


def import_inventory(con, source: str, source_ref: str, document: dict, reason: str,
                     actor, client_ip, actor_id=None) -> dict:
    cfg = _settings(con)
    max_bytes = _int_setting(con, "bc.spec.max_bytes", config.BC_MAX_DOC_BYTES)
    if len(json.dumps(document, ensure_ascii=False, default=str).encode("utf-8")) > max_bytes:
        raise ValueError("Inventar überschreitet die konfigurierte Größengrenze")
    existing = db.one(con, "SELECT source_uid FROM p25_sources WHERE source_ref=? AND document_hash=?",
                      (source_ref, _canonical(document)))
    if existing:
        raise ValueError("Dieses Inventar wurde bereits importiert")
    parsed = parse_inventory(document, source, source_ref, cfg)
    con.execute("INSERT INTO p25_sources(source_uid,source,source_ref,document_hash,summary,actor,"
                "reason,created_at) VALUES(?,?,?,?,?,?,?,?)",
                (parsed["inventory_uid"], parsed["source"], parsed["source_ref"],
                 parsed["document_hash"], json.dumps(parsed["summary"], ensure_ascii=False,
                 sort_keys=True), str(actor)[:120], redact(reason, 500), db.now()))
    parsed["_proc_uids"] = _bulk_insert(con, "p25_business_processes", parsed["processes"])
    parsed["_impact_uids"] = _bulk_insert(con, "p25_impact_assessments", parsed["impacts"])
    parsed["_dep_uids"] = _bulk_insert(con, "p25_dependencies", parsed["dependencies"])
    parsed["_obj_uids"] = _bulk_insert(con, "p25_recovery_objectives", parsed["objectives"])
    parsed["_contact_uids"] = _bulk_insert(con, "p25_contacts", parsed["contacts"])
    parsed["_plan_uids"] = _bulk_insert(con, "p25_dr_plans", parsed["plans"])
    for plan, uid in zip(parsed["plans"], parsed["_plan_uids"]):
        version_uid = "PHASE25-VER-" + _fingerprint(uid + "1").upper()
        con.execute("INSERT INTO p25_plan_versions(version_uid,plan_uid,version,snapshot,changed_by,"
                    "reason,created_at) VALUES(?,?,?,?,?,?,?)",
                    (version_uid, uid, 1, json.dumps(plan, ensure_ascii=False, sort_keys=True,
                     default=str), str(actor)[:120], "Initiale lokale Planfassung", db.now()))
        steps = plan.get("_steps") or list(RECOVERY_PHASES)
        con.executemany(
            "INSERT INTO p25_recovery_steps(step_uid,plan_uid,sequence,title,description,phase,owner,"
            "status,created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            [("PHASE25-STEP-" + _fingerprint(uid + str(index) + title).upper(), uid, index + 1,
              _clean(title, 200), "Lokale Wiederherstellungsphase", "recovery", "", "open",
              str(actor)[:120], db.now(), db.now()) for index, title in enumerate(steps[:50])])
    parsed["_backup_uids"] = _bulk_insert(con, "p25_backup_systems", parsed["backups"])
    parsed["_job_uids"] = _bulk_insert(con, "p25_backup_jobs", parsed["jobs"])
    parsed["_snap_uids"] = _bulk_insert(con, "p25_backup_snapshots", parsed["snapshots"])
    parsed["_point_uids"] = _bulk_insert(con, "p25_restore_points", parsed["points"])
    parsed["_infra_uids"] = _bulk_insert(con, "p25_infrastructure", parsed["infrastructure"])
    parsed["_idep_uids"] = _bulk_insert(con, "p25_infra_dependencies", parsed["infra_deps"])
    parsed["_supplier_uids"] = _bulk_insert(con, "p25_suppliers", parsed["suppliers"])
    parsed["_crisis_uids"] = _bulk_insert(con, "p25_crises", parsed["crises"])
    parsed["_team_uids"] = _bulk_insert(con, "p25_crisis_teams", parsed["teams"])
    parsed["_member_uids"] = _bulk_insert(con, "p25_team_members", parsed["members"])
    parsed["_task_uids"] = _bulk_insert(con, "p25_tasks", parsed["tasks"])
    parsed["_com_uids"] = _bulk_insert(con, "p25_communications", parsed["communications"])
    parsed["_ex_uids"] = _bulk_insert(con, "p25_exercises", parsed["exercises"])
    parsed["_exr_uids"] = _bulk_insert(con, "p25_exercise_results", parsed["exercise_results"])
    parsed["_timeline_uids"] = _bulk_insert(con, "p25_timeline_events", parsed["timeline"])
    parsed["_decision_uids"] = _bulk_insert(con, "p25_decisions", parsed["decisions"])
    _resolve_references(con, parsed)
    metrics = derive_objectives(con)
    risks = backup_risks(con)
    correlations = _correlate(con, parsed)
    events = 0
    for crisis in parsed["crises"]:
        if int(crisis["level"]) >= 3:
            _emit_event(con, "crisis", "P25 Krise Stufe " + str(crisis["level"]),
                        crisis["title"], "critical" if int(crisis["level"]) >= 4 else "high",
                        crisis.get("lead", ""), "")
            events += 1
    for risk in risks["items"]:
        if risk["severity"] == "high":
            _emit_event(con, "backup_risk", "P25 Backup-Risiko", risk["name"], "high")
            events += 1
    for objective in db.rows(con, "SELECT * FROM p25_recovery_objectives WHERE violation=1"):
        _emit_event(con, "rto_violation", "P25 RTO/RPO-Verletzung", objective["scope_uid"], "critical")
        events += 1
    for uid in parsed["_crisis_uids"]:
        _timeline(con, uid, "krise_erkannt", "Krise aus lokalem Inventar erfasst",
                  {"source": parsed["source"], "source_ref": parsed["source_ref"]}, actor)
    audit_change(con, actor, client_ip, "bc_inventory_imported", "p25_sources",
                 parsed["inventory_uid"], {}, parsed["summary"], reason,
                 actor_id=actor_id, object_uid=parsed["inventory_uid"], severity="warning")
    return {"source_uid": parsed["inventory_uid"], "inventory_uid": parsed["inventory_uid"],
            "document_hash": parsed["document_hash"], **parsed["summary"],
            "metrics": metrics, "backup_risks": risks["total"], "events": events,
            "correlations": correlations,
            "note": "Nur lokale, nicht vertrauenswürdige Metadaten; keine Live-Verbindung"}


def inventories(con, limit: int = 200) -> dict:
    return _limited(con, "p25_sources", limit)


def entities(con, table: str, limit: int = 200, q: str = "", scope_uid: str = "") -> dict:
    """Lesende, generische Ansicht für P25-Entitäten mit fester Tabellenfreigabe."""
    columns = _columns(con, table)
    where = []
    args: list = []
    if q and "name" in columns:
        where.append("LOWER(name) LIKE ?")
        args.append("%" + str(q).lower() + "%")
    elif q and "title" in columns:
        where.append("LOWER(title) LIKE ?")
        args.append("%" + str(q).lower() + "%")
    if scope_uid:
        candidates = [c for c in ("crisis_uid", "process_uid", "plan_uid", "team_uid",
                                  "case_uid", "exercise_uid", "objective_uid", "system_uid",
                                  "asset_uid", "action_uid", "communication_uid")
                      if c in columns]
        if candidates:
            where.append("(" + " OR ".join(f"{c}=?" for c in candidates) + ")")
            args += [scope_uid] * len(candidates)
    return _limited(con, table, limit, " AND ".join(where), tuple(args))


def overview(con) -> dict:
    def count(table: str, where: str = "", args=()) -> int:
        try:
            return int(db.one(con, f"SELECT COUNT(*) n FROM {table}{' WHERE ' + where if where else ''}",
                              tuple(args))["n"])
        except Exception:
            return 0
    crises = db.rows(con, "SELECT * FROM p25_crises WHERE status NOT IN ('closed','cancelled')")
    critical_crises = sum(1 for c in crises if int(c["level"]) >= 4)
    objective_violations = count("p25_recovery_objectives", "violation=1")
    derived = derive_objectives(con)
    backup = backup_risks(con)
    overdue_tasks = count("p25_tasks", "due_at<>'' AND due_at<? AND status NOT IN ('done','cancelled')",
                          (db.now(),))
    overdue_tests = count("p25_dr_plans", "next_review_at<>'' AND next_review_at<?", (db.now(),))
    return {
        "generated_at": db.now(),
        "critical_processes": count("p25_business_processes", "criticality='critical'"),
        "registered_plans": count("p25_dr_plans"),
        "active_crises": count("p25_crises", "status IN ('active','in_progress')"),
        "open_recovery_actions": count("p25_recovery_steps", "status NOT IN ('done','closed')"),
        "critical_systems": count("p25_infrastructure", "criticality='critical'"),
        "affected_processes": count("p25_dependencies", "status<>'active'"),
        "backup_status": "risiken" if backup["total"] else "unbekannt",
        "backup_risks": backup["total"],
        "recovery_readiness": "verbesserungsbedarf" if objective_violations or backup["total"] else "unbekannt",
        "rto_violations": objective_violations,
        "rpo_violations": derived["rpo_violations"],
        "overdue_tests": overdue_tests,
        "overdue_tasks": overdue_tasks,
        "open_tasks": count("p25_tasks", "status NOT IN ('done','cancelled')"),
        "current_crisis_level": max([int(c["level"]) for c in crises], default=0),
        "critical_crises": critical_crises,
        "note": ("Keine erfundenen Live-Daten; Werte aus lokalen P25-Tabellen. "
                 "Keine automatisierte Bestrafung oder Produktiv-Restore."),
    }


def business_processes(con, q: str = "", criticality: str = "", limit: int = 200) -> dict:
    where = []
    args = []
    if q:
        where.append("(LOWER(name) LIKE ? OR LOWER(description) LIKE ?)")
        args += ["%" + str(q).lower() + "%"] * 2
    if criticality:
        where.append("criticality=?")
        args.append(criticality)
    return _limited(con, "p25_business_processes", limit, " AND ".join(where), tuple(args))


def process_detail(con, process_uid: str) -> dict:
    process = db.one(con, "SELECT * FROM p25_business_processes WHERE process_uid=?", (process_uid,))
    if not process:
        raise LookupError("Geschäftsprozess nicht gefunden")
    impacts = _limited(con, "p25_impact_assessments", 200, "process_uid=?", (process_uid,))["items"]
    dependencies = _limited(con, "p25_dependencies", 500, "process_uid=?", (process_uid,))["items"]
    objectives = _limited(con, "p25_recovery_objectives", 200, "scope_uid=?", (process_uid,))["items"]
    return {"process": dict(process), "impacts": impacts, "dependencies": dependencies,
            "objectives": objectives,
            "dependency_chain": [d["name"] for d in dependencies[:20]]}


def create_process(con, data: dict, reason: str, actor, client_ip, actor_id=None) -> dict:
    if data.get("criticality", "medium") not in CRITICALITIES:
        raise ValueError("Ungültige Kritikalität")
    return _insert_entity(con, "p25_business_processes", data, reason, actor, client_ip, actor_id,
                          action="bc_process_created")


def update_process(con, process_uid: str, updates: dict, reason: str, actor, client_ip,
                   actor_id=None) -> dict:
    if "criticality" in updates and updates["criticality"] not in CRITICALITIES:
        raise ValueError("Ungültige Kritikalität")
    return _update_entity(con, "p25_business_processes", process_uid, updates, reason, actor,
                          client_ip, actor_id, action="bc_process_updated")


def create_impact(con, data: dict, reason: str, actor, client_ip, actor_id=None) -> dict:
    process_uid = data.get("process_uid", "")
    if process_uid and not db.one(con, "SELECT id FROM p25_business_processes WHERE process_uid=?",
                                  (process_uid,)):
        raise LookupError("Geschäftsprozess nicht gefunden")
    values = [max(0, _integer(data.get(key), 0, 0, 100)) for key in
              ("financial_impact", "operational_impact", "legal_impact", "reputational_impact")]
    payload = dict(data)
    payload["impact_score"] = int(round(sum(values) / 4))
    return _insert_entity(con, "p25_impact_assessments", payload, reason, actor, client_ip, actor_id,
                          action="bc_impact_created")


def risk(con, limit: int = 200) -> dict:
    processes = db.rows(con, "SELECT * FROM p25_business_processes ORDER BY id DESC LIMIT ?", (limit,))
    items = []
    for proc in processes:
        impact = db.one(con, "SELECT impact_score FROM p25_impact_assessments WHERE process_uid=? "
                             "ORDER BY id DESC LIMIT 1", (proc["process_uid"],))
        objectives = db.rows(con, "SELECT violation FROM p25_recovery_objectives WHERE scope_uid=?",
                             (proc["process_uid"],))
        violations = sum(int(o["violation"]) for o in objectives)
        criticality = {"critical": 80, "high": 60, "medium": 35, "low": 15}.get(
            proc["criticality"], 35)
        score = min(100, criticality + int((impact or {}).get("impact_score") or 0) // 4 +
                    violations * 10)
        level = "critical" if score >= 80 else "high" if score >= 60 else "medium" if score >= 35 else "low"
        items.append({"process_uid": proc["process_uid"], "name": proc["name"],
                      "criticality": proc["criticality"], "impact_score": (impact or {}).get("impact_score", 0),
                      "rto_violations": violations, "risk_score": score, "risk_level": level,
                      "basis": ["criticality", "impact_score", "rto_violations"]})
    return {"items": items, "total": len(items),
            "note": ("Aggregierte, erklärbare Werte aus Kritikalität, Impact Score und "
                     "RTO-Verletzungen; keine Mitarbeiterbewertung")}


def create_dependency(con, data: dict, reason: str, actor, client_ip, actor_id=None) -> dict:
    return _insert_entity(con, "p25_dependencies", data, reason, actor, client_ip, actor_id,
                          action="bc_dependency_created")


def dependencies(con, limit: int = 200) -> dict:
    return _limited(con, "p25_dependencies", limit)


def create_objective(con, data: dict, reason: str, actor, client_ip, actor_id=None) -> dict:
    for key in ("rto_minutes", "rpo_minutes"):
        if _integer(data.get(key), 0, 0, 1000000) < 0:
            raise ValueError(f"{key} darf nicht negativ sein")
    result = _insert_entity(con, "p25_recovery_objectives", data, reason, actor, client_ip, actor_id,
                            action="bc_objective_created")
    derive_objectives(con)
    return result


def update_objective(con, objective_uid: str, updates: dict, reason: str, actor, client_ip,
                     actor_id=None) -> dict:
    result = _update_entity(con, "p25_recovery_objectives", objective_uid, updates, reason, actor,
                            client_ip, actor_id, action="bc_objective_updated")
    derive_objectives(con)
    return result


def objectives(con, limit: int = 200) -> dict:
    return _limited(con, "p25_recovery_objectives", limit)


def objective_history(con, limit: int = 200) -> dict:
    return _limited(con, "p25_recovery_metrics", limit)


def correlations(con, limit: int = 200) -> dict:
    return {
        "iocs": _limited(con, "p25_event_links", limit, "source_type='ioc'")["items"],
        "risks": _limited(con, "p25_risk_links", limit)["items"],
        "controls": _limited(con, "p25_event_links", limit, "source_type='p12_control'")["items"],
        "cmdb": _limited(con, "p25_asset_links", limit)["items"],
        "cloud": _limited(con, "p25_cloud_links", limit)["items"],
        "data": _limited(con, "p25_data_links", limit)["items"],
        "note": "Optionale Korrelationen nur bei echten lokalen Treffern; P23 wird nur lesend referenziert, wenn Daten vorhanden sind",
    }


def incidents(con, limit: int = 200) -> dict:
    items = _limited(con, "p25_incident_links", limit)["items"]
    detail = []
    for item in items:
        row = db.one(con, "SELECT * FROM incidents WHERE id=?", (item["incident_uid"],))
        if row:
            detail.append(dict(row))
    return {"items": detail, "links": items, "total": len(detail),
            "note": "P6 Incidents aus echten P25-Ereignissen; keine zweite Incident-Engine"}


def create_plan(con, data: dict, reason: str, actor, client_ip, actor_id=None) -> dict:
    if not data.get("plan_id"):
        raise ValueError("plan_id ist erforderlich")
    uid = "PHASE25-PLAN-" + _fingerprint(str(data["plan_id"]) + db.now() + secrets.token_hex(4)).upper()
    if db.one(con, "SELECT id FROM p25_dr_plans WHERE plan_id=?", (data["plan_id"],)):
        raise ValueError("Dieser DR-Plan existiert bereits")
    payload = _payload("p25_dr_plans", data)
    payload["plan_uid"] = uid
    columns = _columns(con, "p25_dr_plans")
    payload.setdefault("created_by", str(actor)[:120])
    payload.setdefault("created_at", db.now())
    payload.setdefault("updated_at", db.now())
    payload = {k: v for k, v in payload.items() if k in columns}
    names = list(payload)
    con.execute(f"INSERT INTO p25_dr_plans({','.join(names)}) VALUES({','.join('?' for _ in names)})",
                tuple(payload[name] for name in names))
    con.execute("INSERT INTO p25_plan_versions(version_uid,plan_uid,version,snapshot,changed_by,"
                "reason,created_at) VALUES(?,?,?,?,?,?,?)",
                ("PHASE25-VER-" + _fingerprint(uid + "1").upper(), uid, 1,
                 json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str),
                 str(actor)[:120], "Initiale Planfassung", db.now()))
    audit_change(con, actor, client_ip, "bc_plan_created", "p25_dr_plans", uid, {}, payload,
                 reason, actor_id=actor_id, object_uid=uid, severity="warning")
    return dict(db.one(con, "SELECT * FROM p25_dr_plans WHERE plan_uid=?", (uid,)))


def update_plan(con, plan_uid: str, updates: dict, reason: str, actor, client_ip,
                actor_id=None) -> dict:
    row = db.one(con, "SELECT * FROM p25_dr_plans WHERE plan_uid=?", (plan_uid,))
    if not row:
        raise LookupError("DR-Plan nicht gefunden")
    result = _update_entity(con, "p25_dr_plans", plan_uid, updates, reason, actor, client_ip,
                            actor_id, action="bc_plan_updated")
    version = int(row["version"]) + 1
    con.execute("UPDATE p25_dr_plans SET version=?,updated_at=? WHERE plan_uid=?",
                (version, db.now(), plan_uid))
    con.execute("INSERT INTO p25_plan_versions(version_uid,plan_uid,version,snapshot,changed_by,"
                "reason,created_at) VALUES(?,?,?,?,?,?,?)",
                ("PHASE25-VER-" + _fingerprint(plan_uid + str(version)).upper(), plan_uid, version,
                 json.dumps(dict(result), ensure_ascii=False, sort_keys=True, default=str),
                 str(actor)[:120], redact(reason, 500), db.now()))
    return dict(db.one(con, "SELECT * FROM p25_dr_plans WHERE plan_uid=?", (plan_uid,)))


def plan_detail(con, plan_uid: str) -> dict:
    plan = db.one(con, "SELECT * FROM p25_dr_plans WHERE plan_uid=?", (plan_uid,))
    if not plan:
        raise LookupError("DR-Plan nicht gefunden")
    return {"plan": dict(plan),
            "steps": _limited(con, "p25_recovery_steps", 500, "plan_uid=?", (plan_uid,))["items"],
            "versions": _limited(con, "p25_plan_versions", 200, "plan_uid=?", (plan_uid,))["items"]}


def create_step(con, data: dict, reason: str, actor, client_ip, actor_id=None) -> dict:
    if not data.get("plan_uid") or not db.one(con, "SELECT id FROM p25_dr_plans WHERE plan_uid=?",
                                              (data["plan_uid"],)):
        raise LookupError("DR-Plan nicht gefunden")
    return _insert_entity(con, "p25_recovery_steps", data, reason, actor, client_ip, actor_id,
                          action="bc_recovery_step_created")


def update_step(con, step_uid: str, updates: dict, reason: str, actor, client_ip,
                actor_id=None) -> dict:
    return _update_entity(con, "p25_recovery_steps", step_uid, updates, reason, actor, client_ip,
                          actor_id, action="bc_recovery_step_updated")


def backup_systems(con, limit: int = 200) -> dict:
    return {"items": _limited(con, "p25_backup_systems", limit)["items"],
            "risks": backup_risks(con)["items"],
            "note": "Nur Monitoring; keine Backup-Mutation und keine automatische Löschung"}


def create_backup_system(con, data: dict, reason: str, actor, client_ip, actor_id=None) -> dict:
    return _insert_entity(con, "p25_backup_systems", data, reason, actor, client_ip, actor_id,
                          action="bc_backup_system_created")


def create_backup_job(con, data: dict, reason: str, actor, client_ip, actor_id=None) -> dict:
    return _insert_entity(con, "p25_backup_jobs", data, reason, actor, client_ip, actor_id,
                          action="bc_backup_job_created")


def create_snapshot(con, data: dict, reason: str, actor, client_ip, actor_id=None) -> dict:
    return _insert_entity(con, "p25_backup_snapshots", data, reason, actor, client_ip, actor_id,
                          action="bc_backup_snapshot_created")


def create_restore_point(con, data: dict, reason: str, actor, client_ip, actor_id=None) -> dict:
    return _insert_entity(con, "p25_restore_points", data, reason, actor, client_ip, actor_id,
                          action="bc_restore_point_created")


def create_restore_test(con, data: dict, reason: str, actor, client_ip, actor_id=None) -> dict:
    return _insert_entity(con, "p25_restore_tests", data, reason, actor, client_ip, actor_id,
                          action="bc_restore_test_created")


def complete_restore_test(con, test_uid: str, actual_rto: int, result: str, issues: list,
                          reason: str, actor, client_ip, actor_id=None) -> dict:
    row = db.one(con, "SELECT * FROM p25_restore_tests WHERE test_uid=?", (test_uid,))
    if not row:
        raise LookupError("Restore-Test nicht gefunden")
    if row["approval_status"] not in ("approved_manual", "approved"):
        raise ValueError("Restore-Test benötigt dokumentierte Freigabe")
    updates = {"status": "done", "actual_rto": _integer(actual_rto, -1, -1, 1000000),
               "result": result, "issues": issues, "performed_at": db.now()}
    return _update_entity(con, "p25_restore_tests", test_uid, updates, reason, actor, client_ip,
                          actor_id, action="bc_restore_test_completed")


def approve_restore_test(con, test_uid: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    row = db.one(con, "SELECT * FROM p25_restore_tests WHERE test_uid=?", (test_uid,))
    if not row:
        raise LookupError("Restore-Test nicht gefunden")
    if row["approval_status"] == "approved_manual":
        raise ValueError("Restore-Test ist bereits freigegeben")
    requester = str(row["created_by"] or "")
    if requester and requester == str(actor)[:120]:
        raise ValueError("Vier-Augen-Prinzip: Antragsteller darf nicht selbst freigeben")
    existing = _limited(con, "p25_approvals", 100, "action_uid=?", (test_uid,))["items"]
    if any(str(a["actor"]) == str(actor)[:120] for a in existing):
        raise ValueError("Freigabe durch diesen Benutzer liegt bereits vor")
    con.execute("INSERT INTO p25_approvals(approval_uid,action_uid,actor,actor_id,decision,reason,"
                "created_at) VALUES(?,?,?,?,?,?,?)",
                ("PHASE25-APP-" + _fingerprint(test_uid + str(actor)).upper(), test_uid,
                 str(actor)[:120], actor_id, "approved", redact(reason, 500), db.now()))
    count = len(existing) + 1
    required = max(2, _int_setting(con, "bc.approvals.required", config.BC_REQUIRED_APPROVALS))
    status = "approved_manual" if count >= required else "pending"
    con.execute("UPDATE p25_restore_tests SET approval_status=?,updated_at=? WHERE test_uid=?",
                (status, db.now(), test_uid))
    audit_change(con, actor, client_ip, "bc_restore_test_approved", "p25_restore_tests", test_uid,
                 {"approval_status": row["approval_status"], "approvals": len(existing)},
                 {"approval_status": status, "approvals": count, "actor": str(actor)[:120]},
                 reason, actor_id=actor_id, object_uid=test_uid, severity="warning")
    return {"test": dict(db.one(con, "SELECT * FROM p25_restore_tests WHERE test_uid=?", (test_uid,))),
            "approvals": count, "status": status,
            "note": "Freigabe dokumentiert; kein Produktiv-Restore durch P25"}


def create_ransomware_case(con, data: dict, reason: str, actor, client_ip, actor_id=None) -> dict:
    crisis_uid = _crisis_uid_for(con, data.get("crisis_uid", ""))
    payload = dict(data)
    payload["crisis_uid"] = crisis_uid
    if crisis_uid:
        _timeline(con, crisis_uid, "ransomware_case_created", "Ransomware-Recovery-Fall eröffnet",
                  {"title": data.get("title", "")}, actor)
    result = _insert_entity(con, "p25_ransomware_cases", payload, reason, actor, client_ip,
                            actor_id, action="bc_ransomware_case_created")
    case_uid = result["case_uid"]
    con.executemany(
        "INSERT INTO p25_ransomware_steps(step_uid,case_uid,sequence,title,status,created_at) "
        "VALUES(?,?,?,?,?,?)",
        [("PHASE25-RWS-" + _fingerprint(case_uid + str(index)).upper(), case_uid, index + 1,
          title, "open", db.now()) for index, title in enumerate(RANSOMWARE_STEPS)])
    result["steps"] = _limited(con, "p25_ransomware_steps", 100, "case_uid=?",
                               (case_uid,))["items"]
    return result


def update_ransomware_step(con, step_uid: str, status: str, reason: str, actor, client_ip,
                           actor_id=None) -> dict:
    return _update_entity(con, "p25_ransomware_steps", step_uid, {"status": status}, reason,
                          actor, client_ip, actor_id, action="bc_ransomware_step_updated")


def create_operation(con, plan_uid: str, crisis_uid: str, kind: str, scope: str, dry_run: bool,
                     reason: str, actor, client_ip, actor_id=None) -> dict:
    if not dry_run or config.BC_RESTORE_PRODUCTION_ENABLED:
        raise ValueError("Nur lokale Dry-Runs erlaubt; Produktiv-Restore ist deaktiviert")
    if kind not in RESPONSE_KINDS:
        raise ValueError("Unbekannte Wiederherstellungsaktion")
    if plan_uid and not db.one(con, "SELECT id FROM p25_dr_plans WHERE plan_uid=?", (plan_uid,)):
        raise LookupError("DR-Plan nicht gefunden")
    crisis_uid = _crisis_uid_for(con, crisis_uid)
    data = {"plan_uid": plan_uid, "crisis_uid": crisis_uid, "kind": kind,
            "scope": scope, "dry_run": 1, "status": "pending_approval",
            "approval_status": "pending"}
    result = _insert_entity(con, "p25_recovery_operations", data, reason, actor, client_ip,
                            actor_id, action="bc_operation_created")
    if crisis_uid:
        _timeline(con, crisis_uid, "recovery_dry_run", "Wiederherstellungs-Dry-Run vorbereitet",
                  {"kind": kind, "scope": scope}, actor, result["operation_uid"])
    return result


def approve_operation(con, operation_uid: str, reason: str, actor, client_ip,
                      actor_id=None) -> dict:
    row = db.one(con, "SELECT * FROM p25_recovery_operations WHERE operation_uid=?", (operation_uid,))
    if not row:
        raise LookupError("Wiederherstellungsaktion nicht gefunden")
    if row["status"] != "pending_approval":
        raise ValueError("Aktion ist nicht mehr freigabepflichtig")
    requester = db.one(con, "SELECT created_by FROM p25_recovery_operations WHERE operation_uid=?",
                       (operation_uid,))["created_by"]
    if str(actor)[:120] == str(requester)[:120]:
        raise ValueError("Vier-Augen-Prinzip: Antragsteller darf nicht selbst freigeben")
    existing = _limited(con, "p25_approvals", 100, "action_uid=?", (operation_uid,))["items"]
    if any(a["actor"] == str(actor)[:120] for a in existing):
        raise ValueError("Freigabe durch diesen Benutzer liegt bereits vor")
    con.execute("INSERT INTO p25_approvals(approval_uid,action_uid,actor,actor_id,decision,reason,"
                "created_at) VALUES(?,?,?,?,?,?,?)",
                ("PHASE25-APP-" + _fingerprint(operation_uid + str(actor)).upper(), operation_uid,
                 str(actor)[:120], actor_id, "approved", redact(reason, 500), db.now()))
    count = len(existing) + 1
    required = max(2, _int_setting(con, "bc.approvals.required", config.BC_REQUIRED_APPROVALS))
    status = "approved_manual" if count >= required else "pending_approval"
    con.execute("UPDATE p25_recovery_operations SET status=?,approval_status=?,updated_at=? "
                "WHERE operation_uid=?", (status, status, db.now(), operation_uid))
    audit_change(con, actor, client_ip, "bc_operation_approved", "p25_recovery_operations",
                 operation_uid, {"status": row["status"], "approvals": len(existing)},
                 {"status": status, "approvals": count, "actor": str(actor)[:120]}, reason,
                 actor_id=actor_id, object_uid=operation_uid, severity="warning")
    updated = dict(db.one(con, "SELECT * FROM p25_recovery_operations WHERE operation_uid=?",
                          (operation_uid,)))
    return {"operation": updated, "approvals": count, "status": status,
            "note": "Freigabe dokumentiert; keine produktive Umsetzung durch P25"}


def create_crisis(con, data: dict, reason: str, actor, client_ip, actor_id=None) -> dict:
    crisis_id = data.get("crisis_id") or "PHASE25-CRISIS-" + _fingerprint(
        str(data.get("title", "")) + db.now()).upper()
    payload = dict(data)
    payload["crisis_id"] = crisis_id
    if not payload.get("start_at"):
        payload["start_at"] = db.now()
    result = _insert_entity(con, "p25_crises", payload, reason, actor, client_ip, actor_id,
                            action="bc_crisis_created")
    _timeline(con, result["crisis_uid"], "krise_eroeffnet", "Krise eröffnet",
              {"crisis_id": crisis_id}, actor, result["crisis_uid"])
    return result


def activate_crisis(con, crisis_uid: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    row = db.one(con, "SELECT * FROM p25_crises WHERE crisis_uid=?", (crisis_uid,))
    if not row:
        raise LookupError("Krise nicht gefunden")
    result = _update_entity(con, "p25_crises", crisis_uid, {"status": "active"}, reason, actor,
                            client_ip, actor_id, action="bc_crisis_activated")
    _timeline(con, crisis_uid, "krisenstab_aktiviert", "Krisenstab aktiviert",
              {"level": row["level"]}, actor)
    _emit_event(con, "crisis_activation", "P25 Krisenaktivierung", row["title"],
                "high" if int(row["level"]) < 4 else "critical", row["lead"] or "")
    return result


def escalate_crisis(con, crisis_uid: str, target_level: int, reason: str, actor, client_ip,
                    actor_id=None) -> dict:
    row = db.one(con, "SELECT * FROM p25_crises WHERE crisis_uid=?", (crisis_uid,))
    if not row:
        raise LookupError("Krise nicht gefunden")
    level = _integer(target_level, int(row["level"]), 1, 5)
    rule = db.one(con, "SELECT * FROM p25_escalation_rules WHERE level=? AND active=1 "
                       "ORDER BY id DESC LIMIT 1", (row["level"],))
    if rule and level < int(rule["target_level"]):
        level = int(rule["target_level"])
    result = _update_entity(con, "p25_crises", crisis_uid, {"level": level}, reason, actor,
                            client_ip, actor_id, action="bc_crisis_escalated")
    _timeline(con, crisis_uid, "eskalation", "Krisenstufe geändert",
              {"old": row["level"], "new": level, "rule": (rule or {}).get("rule_uid", "")}, actor)
    if level >= 4:
        _emit_event(con, "crisis_escalation", "P25 Kriseneskalation", row["title"], "critical")
    return result


def close_crisis(con, crisis_uid: str, closure_report: str, reason: str, actor, client_ip,
                 actor_id=None) -> dict:
    row = db.one(con, "SELECT * FROM p25_crises WHERE crisis_uid=?", (crisis_uid,))
    if not row:
        raise LookupError("Krise nicht gefunden")
    result = _update_entity(con, "p25_crises", crisis_uid,
                            {"status": "closed", "closure_report": closure_report,
                             "closed_at": db.now()}, reason, actor, client_ip, actor_id,
                            action="bc_crisis_closed")
    _timeline(con, crisis_uid, "krise_beendet", "Krise abgeschlossen",
              {"closure_report": closure_report}, actor)
    return result


def crisis_detail(con, crisis_uid: str) -> dict:
    crisis = db.one(con, "SELECT * FROM p25_crises WHERE crisis_uid=?", (crisis_uid,))
    if not crisis:
        raise LookupError("Krise nicht gefunden")
    return {"crisis": dict(crisis),
            "timeline": _limited(con, "p25_timeline_events", 500, "crisis_uid=?", (crisis_uid,))["items"],
            "tasks": _limited(con, "p25_tasks", 500, "crisis_uid=?", (crisis_uid,))["items"],
            "decisions": _limited(con, "p25_decisions", 500, "crisis_uid=?", (crisis_uid,))["items"],
            "communications": _limited(con, "p25_communications", 500, "crisis_uid=?",
                                       (crisis_uid,))["items"]}


def create_task(con, data: dict, reason: str, actor, client_ip, actor_id=None) -> dict:
    if data.get("status", "open") not in TASK_STATUSES:
        raise ValueError("Ungültiger Aufgabenstatus")
    if data.get("priority", "medium") not in TASK_PRIORITIES:
        raise ValueError("Ungültige Priorität")
    crisis_uid = _crisis_uid_for(con, data.get("crisis_uid", ""))
    payload = dict(data)
    payload["crisis_uid"] = crisis_uid
    result = _insert_entity(con, "p25_tasks", payload, reason, actor, client_ip, actor_id,
                            action="bc_task_created")
    if crisis_uid:
        _timeline(con, crisis_uid, "maßnahme zugewiesen", "Notfallaufgabe erstellt",
                  {"title": payload.get("title", "")}, actor, result["task_uid"])
    return result


def update_task(con, task_uid: str, status: str, note: str, reason: str, actor, client_ip,
                actor_id=None) -> dict:
    if status not in TASK_STATUSES:
        raise ValueError("Ungültiger Aufgabenstatus")
    row = db.one(con, "SELECT * FROM p25_tasks WHERE task_uid=?", (task_uid,))
    if not row:
        raise LookupError("Aufgabe nicht gefunden")
    updates = {"status": status}
    if status == "done":
        updates["completed_at"] = db.now()
    result = _update_entity(con, "p25_tasks", task_uid, updates, reason, actor, client_ip,
                            actor_id, action="bc_task_updated")
    con.execute("INSERT INTO p25_task_history(history_uid,task_uid,old_status,new_status,detail,"
                "actor,created_at) VALUES(?,?,?,?,?,?,?)",
                ("PHASE25-THIST-" + _fingerprint(task_uid + status + db.now() + secrets.token_hex(4)).upper(), task_uid,
                 row["status"], status, json.dumps({"note": redact(note, 500)}, ensure_ascii=False),
                 str(actor)[:120], db.now()))
    if row["crisis_uid"]:
        _timeline(con, row["crisis_uid"], "task_status", "Notfallaufgabe aktualisiert",
                  {"old": row["status"], "new": status, "note": note}, actor, task_uid)
    return result


def create_communication(con, data: dict, reason: str, actor, client_ip, actor_id=None) -> dict:
    template_id = data.get("template_id", "")
    template = db.one(con, "SELECT * FROM p25_templates WHERE template_id=?", (template_id,)) \
        if template_id else None
    if template_id and not template:
        raise LookupError("Kommunikationsvorlage nicht gefunden")
    if template and not template["active"]:
        raise ValueError("Vorlage ist nicht aktiv")
    payload = dict(data)
    if template:
        payload.setdefault("subject", template["subject"])
        payload.setdefault("body", template["body"])
        payload.setdefault("channel", template["channel"])
        payload.setdefault("audience", template["audience"])
        payload["external"] = int(bool(template["external_allowed"]))
    if int(payload.get("external", 0)):
        raise ValueError("Externe Kommunikation ist in dieser Installation nicht erlaubt")
    payload["external"] = 0
    crisis_uid = _crisis_uid_for(con, payload.get("crisis_uid", ""))
    payload["crisis_uid"] = crisis_uid
    payload["status"] = "prepared"
    payload["delivery_status"] = "nicht versendet"
    result = _insert_entity(con, "p25_communications", payload, reason, actor, client_ip, actor_id,
                            action="bc_communication_prepared")
    for recipient in _list(payload.get("recipients"), 60):
        con.execute("INSERT INTO p25_notifications(notification_uid,communication_uid,recipient,"
                    "channel,status,created_at) VALUES(?,?,?,?,?,?)",
                    ("PHASE25-NOT-" + _fingerprint(result["communication_uid"] +
                     str(recipient) + db.now()).upper(), result["communication_uid"],
                     redact(recipient, 160), payload.get("channel", "internal"), "prepared", db.now()))
    if crisis_uid:
        _timeline(con, crisis_uid, "kommunikation_vorbereitet", "Krisenmeldung vorbereitet",
                  {"subject": payload.get("subject", "")}, actor, result["communication_uid"])
    return result


def acknowledge_communication(con, communication_uid: str, reason: str, actor, client_ip,
                              actor_id=None) -> dict:
    return _update_entity(con, "p25_communications", communication_uid,
                          {"acknowledgement": "bestätigt", "status": "acknowledged"}, reason,
                          actor, client_ip, actor_id, action="bc_communication_acknowledged")


def create_evidence(con, data: dict, reason: str, actor, client_ip, actor_id=None) -> dict:
    crisis_uid = _crisis_uid_for(con, data.get("crisis_uid", ""))
    source_ref = str(data.get("source_ref", ""))[:200]
    raw = json.dumps({"crisis_uid": crisis_uid, "source_type": data.get("source_type", ""),
                      "source_ref": source_ref}, ensure_ascii=False, sort_keys=True)
    payload = dict(data)
    payload["crisis_uid"] = crisis_uid
    payload["hash_sha256"] = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    result = _insert_entity(con, "p25_evidence", payload, reason, actor, client_ip, actor_id,
                            action="bc_evidence_acquired")
    p17_case_uid = str(data.get("p17_case_uid", ""))[:120]
    if p17_case_uid:
        case = db.one(con, "SELECT * FROM p17_cases WHERE case_uid=?", (p17_case_uid,))
        if not case:
            raise LookupError("P17-Fall nicht gefunden")
        p17_uid = "PHASE17-EVD-" + _fingerprint(result["evidence_uid"]).upper()
        con.execute("INSERT INTO p17_evidence(evidence_uid,case_id,source_type,source_ref,"
                    "artifact_type,title,description,acquired_at,acquired_by,acquisition_method,"
                    "hash_sha256,hash_algorithm,size_bytes,mime_type,storage_path,original_name,"
                    "hash_status,verified_at,payload) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (p17_uid, case["id"], "p25_evidence", source_ref, "record_snapshot",
                     _clean(data.get("title", "P25 Beweis"), 200)[:200],
                     "kanonischer SHA-256 über lokale P25-Metadaten", db.now(), str(actor)[:120],
                     "record_snapshot", result["hash_sha256"], "sha-256", 0, "application/json",
                     "", source_ref[:200], "verified", db.now(),
                     json.dumps({"crisis_uid": crisis_uid, "source_type": data.get("source_type", "")},
                                ensure_ascii=False, sort_keys=True)))
        con.execute("UPDATE p25_evidence SET p17_case_uid=?,p17_evidence_uid=? WHERE evidence_uid=?",
                    (p17_case_uid, p17_uid, result["evidence_uid"]))
        result = dict(db.one(con, "SELECT * FROM p25_evidence WHERE evidence_uid=?",
                             (result["evidence_uid"],)))
    if crisis_uid:
        _timeline(con, crisis_uid, "beweis_gesichert", "Beweis dokumentiert",
                  {"source_ref": source_ref}, actor, result["evidence_uid"])
    return result


def create_decision(con, data: dict, reason: str, actor, client_ip, actor_id=None) -> dict:
    crisis_uid = _crisis_uid_for(con, data.get("crisis_uid", ""))
    payload = dict(data)
    payload["crisis_uid"] = crisis_uid
    result = _insert_entity(con, "p25_decisions", payload, reason, actor, client_ip, actor_id,
                            action="bc_decision_created")
    if crisis_uid:
        _timeline(con, crisis_uid, "entscheidung", "Entscheidung dokumentiert",
                  {"decision": payload.get("decision", "")}, actor, result["decision_uid"])
    return result


def create_infrastructure(con, data: dict, reason: str, actor, client_ip, actor_id=None) -> dict:
    return _insert_entity(con, "p25_infrastructure", data, reason, actor, client_ip, actor_id,
                          action="bc_infrastructure_created")


def create_infra_dependency(con, data: dict, reason: str, actor, client_ip,
                            actor_id=None) -> dict:
    return _insert_entity(con, "p25_infra_dependencies", data, reason, actor, client_ip, actor_id,
                          action="bc_infra_dependency_created")


def create_exercise(con, data: dict, reason: str, actor, client_ip, actor_id=None) -> dict:
    return _insert_entity(con, "p25_exercises", data, reason, actor, client_ip, actor_id,
                          action="bc_exercise_created")


def create_exercise_result(con, data: dict, reason: str, actor, client_ip, actor_id=None) -> dict:
    return _insert_entity(con, "p25_exercise_results", data, reason, actor, client_ip, actor_id,
                          action="bc_exercise_result_created")


def create_supplier(con, data: dict, reason: str, actor, client_ip, actor_id=None) -> dict:
    return _insert_entity(con, "p25_suppliers", data, reason, actor, client_ip, actor_id,
                          action="bc_supplier_created")


def add_timeline_event(con, data: dict, reason: str, actor, client_ip, actor_id=None) -> dict:
    return _insert_entity(con, "p25_timeline_events", data, reason, actor, client_ip, actor_id,
                          action="bc_timeline_event_created")


def ai_crisis_analysis(con, crisis_uid: str, question: str, reason: str,
                       actor, client_ip, actor_id=None) -> dict:
    detail = crisis_detail(con, crisis_uid)
    text = _clean(question, 1000)
    if not text:
        raise ValueError("Frage ist erforderlich")
    flags = ai.check_injection(text)
    if flags:
        ai.record_injection(con, "p25_crisis_assistant", flags, "block", detail=text[:300],
                            actor=str(actor)[:120])
        con.commit()
        raise ValueError("Prompt-Injection erkannt; Analyse abgelehnt und auditiert")
    crisis = detail["crisis"]
    tasks = detail["tasks"]
    open_tasks = [t for t in tasks if t["status"] not in ("done", "cancelled")]
    violations = db.one(con, "SELECT COUNT(*) n FROM p25_recovery_objectives WHERE violation=1")
    backup = backup_risks(con)
    uncertain = []
    if not tasks:
        uncertain.append("Keine dokumentierten Aufgaben vorhanden")
    if not detail["decisions"]:
        uncertain.append("Keine Entscheidungen dokumentiert")
    citations = [{"source_module": "P25 Crisis", "source_ref": crisis_uid,
                  "snippet": redact(crisis["title"], 120)}]
    for item in open_tasks[:5]:
        citations.append({"source_module": "P25 Tasks", "source_ref": item["task_uid"],
                          "snippet": redact(item["title"], 120)})
    answer = (
        f"Lokale Empfehlung zur Krise {redact(crisis['title'], 120)}: Stufe {crisis['level']}, "
        f"Status {crisis['status']}, {len(open_tasks)} offene Aufgaben, "
        f"{violations['n']} RTO/RPO-Verletzungen, {backup['total']} Backup-Risiken. "
        "Priorisieren Sie kritische Prozesse, prüfen Sie Backup-Integrität manuell und "
        "dokumentieren Sie jede Entscheidung. Keine automatische Freigabe, keine "
        " produktive Wiederherstellung."
    )
    uid = "PHASE25-AI-" + _fingerprint(crisis_uid + text + db.now() + secrets.token_hex(4)).upper()
    con.execute("INSERT INTO p25_ai_analyses(analysis_uid,crisis_uid,question,answer,citations,"
                "uncertainties,mode,provider_status,injection_flags,actor,reason,created_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (uid, crisis_uid, redact(text, 1000), redact(answer, 1500),
                 json.dumps(citations, ensure_ascii=False), json.dumps(uncertain, ensure_ascii=False),
                 "local_deterministic", "no_external_provider", json.dumps(flags),
                 str(actor)[:120], redact(reason, 500), db.now()))
    audit_change(con, actor, client_ip, "bc_ai_analysis_created", "p25_ai_analyses", uid, {},
                 {"crisis_uid": crisis_uid, "mode": "local_deterministic"}, reason,
                 actor_id=actor_id, object_uid=uid, severity="warning")
    return {"analysis_uid": uid, "answer": answer, "citations": citations,
            "uncertainties": uncertain, "mode": "local_deterministic",
            "provider_status": "no_external_provider", "injection_flags": flags,
            "note": "Empfehlung, keine eigenständige kritische Aktion"}


def prepare_connector(con, kind: str, provider: str, account_ref: str, auth_mode: str,
                      credential_ref: str, endpoint_hint: str, reason: str,
                      actor, client_ip, actor_id=None) -> dict:
    kind = _clean(kind, 40).lower()
    provider = _clean(provider, 60).lower()
    account_ref = _clean(account_ref, 200)
    if kind not in config.BC_CONNECTOR_KINDS:
        raise ValueError("Unbekannte Connector-Art; nur vorbereitete Connectoren erlaubt")
    if not account_ref:
        raise ValueError("Referenz des Systemverantwortlichen ist erforderlich")
    uid = "PHASE25-CON-" + _fingerprint(kind + provider + account_ref).upper()
    if db.one(con, "SELECT id FROM p25_connectors WHERE connector_uid=?", (uid,)):
        raise ValueError("Dieser Connector wurde bereits vorbereitet")
    raw = str(credential_ref or "")
    con.execute("INSERT INTO p25_connectors(connector_uid,kind,provider,account_ref,auth_mode,"
                "credential_ref,credential_fingerprint,endpoint,status,enabled,verified,health,"
                "quota_status,rate_limit_status,permission_status,created_by,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (uid, kind, provider, account_ref, auth_mode, "[REDACTED]" if raw else "",
                 _fingerprint(raw) if raw else "", "[REDACTED]", "prepared_unverified", 0, 0,
                 "nicht abgefragt", "nicht abgefragt", "nicht abgefragt", "unbekannt",
                 str(actor)[:120], db.now(), db.now()))
    audit_change(con, actor, client_ip, "bc_connector_prepared", "p25_connectors", uid, {},
                 {"kind": kind, "provider": provider, "status": "prepared_unverified"},
                 reason, actor_id=actor_id, object_uid=uid, severity="warning")
    return dict(db.one(con, "SELECT * FROM p25_connectors WHERE connector_uid=?", (uid,)))


def connectors(con, limit: int = 200) -> dict:
    return {"items": _limited(con, "p25_connectors", limit)["items"],
            "note": ("Connectoren sind vorbereitet, nicht verbunden und nicht verifiziert; "
                     "keine externe Kommunikation und keine Backup-Mutation")}


def test_connector(con, connector_uid: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    row = db.one(con, "SELECT * FROM p25_connectors WHERE connector_uid=?", (connector_uid,))
    if not row:
        raise LookupError("Connector nicht gefunden")
    uid = "PHASE25-TEST-" + _fingerprint(connector_uid + db.now() + secrets.token_hex(4)).upper()
    con.execute("INSERT INTO p25_connector_tests(test_uid,connector_uid,result,detail,actor,reason,"
                "created_at) VALUES(?,?,?,?,?,?,?)",
                (uid, connector_uid, "prepared_unverified",
                 "Kein Verbindungsversuch; nur Vorbereitungsstatus dokumentiert",
                 str(actor)[:120], redact(reason, 500), db.now()))
    audit_change(con, actor, client_ip, "bc_connector_test_documented", "p25_connector_tests", uid,
                 {}, {"connector_uid": connector_uid, "result": "prepared_unverified"}, reason,
                 actor_id=actor_id, object_uid=connector_uid, severity="warning")
    return dict(db.one(con, "SELECT * FROM p25_connector_tests WHERE test_uid=?", (uid,)))


def retry_connector(con, connector_uid: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    row = db.one(con, "SELECT * FROM p25_connectors WHERE connector_uid=?", (connector_uid,))
    if not row:
        raise LookupError("Connector nicht gefunden")
    con.execute("UPDATE p25_connectors SET status='prepared_unverified',health='nicht abgefragt',"
                "updated_at=? WHERE connector_uid=?", (db.now(), connector_uid))
    audit_change(con, actor, client_ip, "bc_connector_retry_documented", "p25_connectors",
                 connector_uid, {"status": row["status"], "health": row["health"]},
                 {"status": "prepared_unverified", "health": "nicht abgefragt"}, reason,
                 actor_id=actor_id, object_uid=connector_uid, severity="warning")
    return dict(db.one(con, "SELECT * FROM p25_connectors WHERE connector_uid=?", (connector_uid,)))


REPORT_DESCRIPTIONS = {
    "business_continuity_status": "Konsolidierte Kennzahlen aus lokalen P25-Tabellen",
    "disaster_recovery_readiness": "DR-Pläne, Schritte, Versionen und Prüftermine",
    "backup_health": "Backup-Systeme, Jobs, Fehler und Risiken ohne Backup-Mutation",
    "rto_rpo_compliance": "Soll-Ist-Vergleich und historische Recovery-Messwerte",
    "ransomware_recovery": "Ransomware-Fälle, Schutzschritte und Freigabestatus",
    "crisis_management": "Krisen, Stufen, Stäbe, Aufgaben und Abschlussberichte",
    "business_impact_analysis": "Kritikalität, Impact Scores und dokumentierte Abhängigkeiten",
    "critical_infrastructure": "Kritische Infrastruktur, Abhängigkeiten und Risiken",
    "recovery_test": "Übungen, Ergebnisse und Verbesserungsmaßnahmen",
    "supplier_continuity": "Lieferantenkritikalität, SLA und Single Points of Failure",
    "lessons_learned": "Abgeschlossene Krisen mit Maßnahmen und Dokumentation",
}


def report_catalog() -> dict:
    return {"items": [{"type": name, "description": description,
                       "formats": ["json", "csv", "pdf"]}
                      for name, description in REPORT_DESCRIPTIONS.items()],
            "note": ("Berichte enthalten Quellen, Erstellungszeitpunkt, Zeitraum, Datenstand "
                     "und Methode; vertrauliche Werte sind maskiert")}


def reports(con, limit: int = 200) -> dict:
    items = _limited(con, "p25_reports", limit)["items"]
    for item in items:
        item["sources"] = _json(item["sources"], [])
    return {"items": items, "total": len(items)}


def _safe(value, limit: int = 500):
    if isinstance(value, dict):
        return {_clean(k, 80): _safe(v, limit) for k, v in list(value.items())[:30]}
    if isinstance(value, (list, tuple)):
        return [_safe(v, limit) for v in list(value)[:30]]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return redact(value, limit)


def _report_rows(con, report_type: str) -> tuple[list[dict], str]:
    max_rows = _int_setting(con, "bc.report.max_rows", config.BC_MAX_REPORT_ROWS)

    def grab(table: str, where: str = "", args=()) -> list[dict]:
        return _limited(con, table, min(max_rows, 5000), where, tuple(args))["items"]

    if report_type == "business_continuity_status":
        data = overview(con)
        return [{"kennzahl": k, "wert": v} for k, v in data.items()
                if k not in ("note", "generated_at")], "Zählung aus lokalen P25-Tabellen"
    if report_type == "disaster_recovery_readiness":
        return grab("p25_dr_plans") + grab("p25_recovery_steps"), "Lokale DR-Pläne und Phasen"
    if report_type == "backup_health":
        return grab("p25_backup_systems") + backup_risks(con)["items"], "Nur Monitoring, keine Mutation"
    if report_type == "rto_rpo_compliance":
        return grab("p25_recovery_objectives") + grab("p25_recovery_metrics"), "Soll-Ist-Vergleich"
    if report_type == "ransomware_recovery":
        return grab("p25_ransomware_cases") + grab("p25_ransomware_steps"), "Lokale Recovery-Checklisten"
    if report_type == "crisis_management":
        return grab("p25_crises") + grab("p25_tasks"), "Krisen und Aufgaben aus lokalen Daten"
    if report_type == "business_impact_analysis":
        return grab("p25_business_processes") + grab("p25_impact_assessments") + grab("p25_dependencies"), \
            "Regelbasiert dokumentierte Kritikalität und Abhängigkeiten"
    if report_type == "critical_infrastructure":
        return grab("p25_infrastructure") + grab("p25_infra_dependencies"), "Lokale Infrastrukturmetadaten"
    if report_type == "recovery_test":
        return grab("p25_exercises") + grab("p25_exercise_results"), "Dokumentierte Übungen ohne Produktiveingriff"
    if report_type == "supplier_continuity":
        return grab("p25_suppliers"), "Lieferantenbewertung aus lokalen Daten"
    if report_type == "lessons_learned":
        return grab("p25_crises", "status='closed'") + grab("p25_decisions"), "Abgeschlossene Krisen und Entscheidungen"
    raise LookupError("Unbekannter Berichtstyp")


def _pdf_report(title: str, meta: dict, rows: list[dict]) -> bytes:
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen import canvas
    buffer = BytesIO()
    pdf = canvas.Canvas(buffer, pagesize=A4)
    width, height = A4
    y = height - 48
    lines = [title] + [f"{k}: {v}" for k, v in meta.items()] + [""]
    for row in rows[:2000]:
        lines.append(" | ".join(f"{k}={v}" for k, v in list(row.items())[:8]))
    for line in lines:
        font = "Helvetica-Bold" if line == title else "Helvetica"
        for chunk in textwrap.wrap(str(line), 110) or [""]:
            if y < 48:
                pdf.showPage()
                y = height - 48
            pdf.setFont(font, 8)
            pdf.drawString(42, y, chunk[:150])
            y -= 11
    pdf.save()
    return buffer.getvalue()


def generate_report(con, report_type: str, format: str, period_from: str, period_to: str,
                    reason: str = "", actor=None, client_ip="", actor_id=None) -> tuple[bytes, str, str]:
    if report_type not in REPORT_DESCRIPTIONS:
        raise LookupError("Unbekannter Berichtstyp")
    fmt = str(format or "json").lower()
    if fmt not in ("json", "csv", "pdf"):
        raise ValueError("Nur json, csv und pdf werden unterstützt")
    if not str(reason or "").strip():
        raise ValueError("Begründung ist erforderlich")
    rows, method = _report_rows(con, report_type)
    rows = [_safe(row) for row in rows][:_int_setting(con, "bc.report.max_rows", config.BC_MAX_REPORT_ROWS)]
    sources = ["P25 lokale Inventare", "P3 RBAC", "P4 Detection", "P6 Incidents", "P7 TI",
               "P10 SOAR", "P11 Risk", "P12 Governance", "P13 lokale KI", "P17 Forensics",
               "P18 CMDB", "P22 Cloud", "P24 Data Security"]
    meta = {
        "berichtstyp": report_type,
        "erstellt_am": db.now(),
        "zeitraum": (_clean(period_from, 40) or "unbekannt") + " bis " +
                    (_clean(period_to, 40) or "unbekannt"),
        "datenstand": db.now(),
        "methode": method,
        "quellen": sources,
        "hinweis": "Keine Live-Verbindung; sensible Werte maskiert; keine Produktiv-Restore",
    }
    report_uid = "PHASE25-RPT-" + hashlib.sha256(
        (report_type + fmt + db.now()).encode()).hexdigest()[:16].upper()
    if fmt == "json":
        content = json.dumps({"meta": meta, "rows": rows}, ensure_ascii=False,
                             indent=2, default=str).encode("utf-8")
        media = "application/json"
    elif fmt == "csv":
        keys = list(dict.fromkeys(k for row in rows for k in row))[:20]
        lines = ["# " + f"{k}={_safe(v)}" for k, v in meta.items()]
        lines.append(";".join(keys))
        for row in rows:
            lines.append(";".join(redact(row.get(k, ""), 200).replace(";", ",").replace("\n", " ")
                                  for k in keys))
        content = ("\n".join(lines) + "\n").encode("utf-8")
        media = "text/csv; charset=utf-8"
    else:
        content = _pdf_report("PHASE25 " + report_type.replace("_", " ").title(), meta, rows)
        media = "application/pdf"
    con.execute("INSERT INTO p25_reports(report_uid,report_type,format,period_from,period_to,method,"
                "sources,data_stand,rows,bytes,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (report_uid, report_type, fmt, _clean(period_from, 40), _clean(period_to, 40),
                 method, json.dumps(sources, ensure_ascii=False), db.now(), len(rows), len(content),
                 str(actor or "system")[:120], db.now()))
    audit_change(con, actor or "system", client_ip, "bc_report_generated", "p25_reports",
                 report_uid, {}, {"report_type": report_type, "format": fmt, "rows": len(rows),
                 "bytes": len(content)}, reason, actor_id=actor_id, object_uid=report_uid)
    return content, media, report_uid
