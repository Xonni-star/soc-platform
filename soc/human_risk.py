"""P23 nur lesend referenziert.
P26 – Security Awareness & Human Risk.

Alle Daten stammen aus der lokalen SOC-Datenbank oder aus explizit
übermittelten, nicht vertrauenswürdigen lokalen JSON-Dokumenten. Es gibt keine
Verbindung zu externen Projekten, keine externen Provider und keine produktiven
Aktionen. Phishing-Simulationen sind vorbereitete Dry-Runs; es werden keine
echten Nachrichten versendet und keine Zugangsdaten erhoben.

Vorhandene Engines werden reused: P3 RBAC, P4 Detection, P6 Incidents, P7 TI,
P10 SOAR, P11 Risk, P12 Governance, P13 lokale KI, P17 Forensics, P18 CMDB,
P22 Cloud, P23 Network Intelligence, P24 Data Security und P25 Business Continuity.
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
PHONE_PATTERN = re.compile(r"\+?\d[\d ()./-]{7,}\d")

ALLOWED_SETTINGS = {
    "awareness.spec.max_bytes", "awareness.employees.max", "awareness.campaigns.max",
    "awareness.report.max_rows", "awareness.inline.max_chars", "awareness.risk.warn_ratio",
    "awareness.approvals.required",
}
LOCKED_SETTINGS = {
    "awareness.external_comms_enabled", "awareness.phishing_send_enabled",
    "awareness.real_credential_collection_enabled", "awareness.external_ai_enabled",
    "awareness.hr_feed_enabled", "awareness.auto_enroll_enabled",
}

REPORT_DESCRIPTIONS = {
    "awareness_status": "Gesamtstatus der Awareness-Maßnahmen aus lokalen P26-Daten.",
    "training_compliance": "Trainings- und Pflichtschulungsstatus nach lokalen Daten.",
    "phishing_simulation": "Vorbereitete Phishing-Dry-Runs und lokale Ereignisse.",
    "phishing_reporting": "Meldungen zu verdächtigen Nachrichten und Triage-Status.",
    "human_risk": "Erklärbare Human-Risk-Bewertungen ohne punitive Automatik.",
    "department_analytics": "Aggregierte Abteilungswerte mit Datenschutzgrenzen.",
    "learning_progress": "Lernfortschritt und Modulstatus aus lokalen Daten.",
    "certification_status": "Zertifikate und Qualifikationen aus lokalen Daten.",
    "campaign_effectiveness": "Kampagnenstatus und lokale Wirksamkeitsindikatoren.",
    "governance_compliance": "Governance-, Consent- und Richtlinienstatus.",
    "lessons_learned": "Abgeschlossene Maßnahmen, Reviews und Lessons Learned.",
}

NOTIFICATION_TEMPLATES = (
    {"template_id": "training_reminder", "title": "Trainingserinnerung",
     "subject": "Awareness-Training steht an",
     "body": "Bitte prüfen Sie Ihr offenes Awareness-Training im lokalen SOC.",
     "channel": "internal", "audience": "internal"},
    {"template_id": "phishing_result", "title": "Phishing-Ergebnis",
     "subject": "Phishing-Dry-Run Ergebnis",
     "body": "Ein lokaler Phishing-Dry-Run wurde ausgewertet. Es wurden keine echten Nachrichten versendet.",
     "channel": "internal", "audience": "internal"},
    {"template_id": "quiz_invite", "title": "Quiz-Einladung",
     "subject": "Wissensprüfung verfügbar",
     "body": "Eine lokale Wissensprüfung ist verfügbar. Bitte bearbeiten Sie sie im SOC.",
     "channel": "internal", "audience": "internal"},
    {"template_id": "certificate_issued", "title": "Zertifikat ausgestellt",
     "subject": "Awareness-Zertifikat ausgestellt",
     "body": "Ein lokales Awareness-Zertifikat wurde dokumentiert.",
     "channel": "internal", "audience": "internal"},
    {"template_id": "campaign_start", "title": "Kampagnenstart",
     "subject": "Awareness-Kampagne geplant",
     "body": "Eine Awareness-Kampagne wurde lokal geplant und wartet auf Freigaben.",
     "channel": "internal", "audience": "internal"},
    {"template_id": "campaign_end", "title": "Kampagnenabschluss",
     "subject": "Awareness-Kampagne abgeschlossen",
     "body": "Eine Awareness-Kampagne wurde lokal abgeschlossen.",
     "channel": "internal", "audience": "internal"},
    {"template_id": "policy_update", "title": "Policy-Update",
     "subject": "Awareness-Richtlinie aktualisiert",
     "body": "Eine lokale Awareness-Richtlinie wurde aktualisiert.",
     "channel": "internal", "audience": "internal"},
    {"template_id": "risk_intervention", "title": "Risiko-Intervention",
     "subject": "Awareness-Maßnahme empfohlen",
     "body": "Eine lokale, erklärbare Awareness-Maßnahme wurde dokumentiert. Keine automatische Bestrafung.",
     "channel": "internal", "audience": "internal"},
)

RISK_CATEGORIES = (
    ("Phishing-Anfälligkeit", "Lokale Risikokategorie für Phishing- und Meldereaktionen."),
    ("Passwort-/MFA-Hygiene", "Lokale Risikokategorie für sichere Authentifizierungsgewohnheiten."),
    ("Datenumgang", "Lokale Risikokategorie für Datenminimierung und sicheren Umgang."),
    ("Social-Engineering-Achtsamkeit", "Lokale Risikokategorie für manipulative Kontaktversuche."),
    ("Richtlinienbewusstsein", "Lokale Risikokategorie für Policy- und Governance-Verständnis."),
)

ENTITY_SPECS = {
    "p26_departments": {"uid": "department_uid", "prefix": "PHASE26-DEPT-", "defaults": {
        "name": "", "description": "", "owner": "", "status": "active",
        "risk_profile": "normal", "tags": "[]"}},
    "p26_employees": {"uid": "employee_uid", "prefix": "PHASE26-EMP-", "defaults": {
        "employee_ref": "", "department_uid": "", "role": "", "status": "active",
        "risk_profile": "normal", "contact_ref": "[REDACTED]", "manager_ref": "[REDACTED]",
        "tags": "[]"}},
    "p26_trainings": {"uid": "training_uid", "prefix": "PHASE26-TRN-", "defaults": {
        "title": "", "description": "", "category": "general", "audience": "alle",
        "status": "draft", "owner": "", "mandatory": 0, "due_days": 0, "tags": "[]"}},
    "p26_courses": {"uid": "course_uid", "prefix": "PHASE26-CRS-", "defaults": {
        "training_uid": "", "title": "", "description": "", "status": "draft",
        "owner": "", "estimated_minutes": 0, "tags": "[]"}},
    "p26_modules": {"uid": "module_uid", "prefix": "PHASE26-MOD-", "defaults": {
        "course_uid": "", "title": "", "content": "", "sequence": 0,
        "duration_minutes": 0, "status": "draft"}},
    "p26_learning_paths": {"uid": "path_uid", "prefix": "PHASE26-PATH-", "defaults": {
        "title": "", "description": "", "audience": "alle", "status": "draft",
        "owner": "", "tags": "[]"}},
    "p26_path_steps": {"uid": "step_uid", "prefix": "PHASE26-PSTEP-", "defaults": {
        "path_uid": "", "sequence": 0, "step_type": "course", "ref_uid": "",
        "title": "", "required": 1}},
    "p26_enrollments": {"uid": "enrollment_uid", "prefix": "PHASE26-ENR-", "defaults": {
        "employee_uid": "", "training_uid": "", "course_uid": "", "path_uid": "",
        "status": "enrolled", "enrolled_at": "", "due_at": "", "completed_at": "",
        "reason": ""}},
    "p26_progress": {"uid": "progress_uid", "prefix": "PHASE26-PRG-", "defaults": {
        "enrollment_uid": "", "employee_uid": "", "module_uid": "", "status": "not_started",
        "progress_percent": 0, "score": 0, "last_activity_at": ""}},
    "p26_quizzes": {"uid": "quiz_uid", "prefix": "PHASE26-QZ-", "defaults": {
        "course_uid": "", "title": "", "description": "", "passing_score": 70,
        "status": "draft"}},
    "p26_questions": {"uid": "question_uid", "prefix": "PHASE26-QST-", "defaults": {
        "quiz_uid": "", "question": "", "options": "[]", "correct_answer": "",
        "explanation": "", "points": 1}},
    "p26_quiz_attempts": {"uid": "attempt_uid", "prefix": "PHASE26-ATT-", "defaults": {
        "quiz_uid": "", "employee_uid": "", "status": "started", "score": 0,
        "passed": 0, "started_at": "", "completed_at": ""}},
    "p26_answers": {"uid": "answer_uid", "prefix": "PHASE26-ANS-", "defaults": {
        "attempt_uid": "", "question_uid": "", "answer": "", "correct": 0, "points": 0}},
    "p26_certificates": {"uid": "certificate_uid", "prefix": "PHASE26-CERT-", "defaults": {
        "employee_uid": "", "training_uid": "", "course_uid": "", "title": "",
        "issued_at": "", "expires_at": "", "status": "issued", "evidence_ref": ""}},
    "p26_qualifications": {"uid": "qualification_uid", "prefix": "PHASE26-QUAL-", "defaults": {
        "employee_uid": "", "title": "", "level": "basic", "status": "active",
        "valid_until": ""}},
    "p26_content_items": {"uid": "content_uid", "prefix": "PHASE26-CNT-", "defaults": {
        "title": "", "content_type": "article", "body": "", "status": "draft",
        "owner": "", "tags": "[]"}},
    "p26_content_revisions": {"uid": "revision_uid", "prefix": "PHASE26-REV-", "defaults": {
        "content_uid": "", "version": 1, "body": "", "summary": ""}},
    "p26_campaigns": {"uid": "campaign_uid", "prefix": "PHASE26-CAMP-", "defaults": {
        "title": "", "description": "", "campaign_type": "awareness", "status": "draft",
        "owner": "", "start_at": "", "end_at": "", "approval_status": "pending",
        "tags": "[]"}},
    "p26_campaign_audiences": {"uid": "audience_uid", "prefix": "PHASE26-AUD-", "defaults": {
        "campaign_uid": "", "department_uid": "", "employee_uid": "", "employee_ref": "",
        "status": "selected"}},
    "p26_phishing_templates": {"uid": "template_uid", "prefix": "PHASE26-PHT-", "defaults": {
        "title": "", "category": "phishing", "difficulty": "medium", "subject": "",
        "body": "", "indicators": "[]", "status": "draft"}},
    "p26_phishing_simulations": {"uid": "simulation_uid", "prefix": "PHASE26-SIM-", "defaults": {
        "campaign_uid": "", "template_uid": "", "title": "", "status": "prepared",
        "dry_run": 1, "external": 0, "approval_status": "pending",
        "scheduled_at": "", "owner": ""}},
    "p26_phishing_recipients": {"uid": "recipient_uid", "prefix": "PHASE26-RCP-", "defaults": {
        "simulation_uid": "", "employee_uid": "", "employee_ref": "",
        "contact_ref": "[REDACTED]", "status": "draft", "approved": 0}},
    "p26_phishing_events": {"uid": "event_uid", "prefix": "PHASE26-PHE-", "defaults": {
        "simulation_uid": "", "recipient_uid": "", "event_type": "", "detail": "{}",
        "occurred_at": ""}},
    "p26_phishing_reports": {"uid": "report_uid", "prefix": "PHASE26-PHR-", "defaults": {
        "simulation_uid": "", "employee_uid": "", "employee_ref": "",
        "report_type": "phishing", "status": "open", "summary": "", "rationale": ""}},
    "p26_social_engineering_scenarios": {"uid": "scenario_uid", "prefix": "PHASE26-SES-", "defaults": {
        "title": "", "scenario_type": "phishing", "description": "", "indicators": "[]",
        "mitigation": "", "status": "draft"}},
    "p26_human_risks": {"uid": "risk_uid", "prefix": "PHASE26-RISK-", "defaults": {
        "employee_uid": "", "employee_ref": "", "department_uid": "", "score": 0,
        "risk_level": "low", "factors": "[]", "explanation": "", "status": "open",
        "review_status": "pending", "reviewed_by": "", "review_rationale": ""}},
    "p26_risk_factors": {"uid": "factor_uid", "prefix": "PHASE26-FAC-", "defaults": {
        "risk_uid": "", "factor_type": "", "weight": 0, "detail": "{}",
        "evidence_ref": ""}},
    "p26_risk_interventions": {"uid": "intervention_uid", "prefix": "PHASE26-INT-", "defaults": {
        "risk_uid": "", "action": "", "status": "planned", "owner": "", "due_at": "",
        "completed_at": "", "rationale": ""}},
    "p26_calendar": {"uid": "calendar_uid", "prefix": "PHASE26-CAL-", "defaults": {
        "name": "", "description": "", "status": "active", "owner": ""}},
    "p26_calendar_entries": {"uid": "entry_uid", "prefix": "PHASE26-CENT-", "defaults": {
        "calendar_uid": "", "title": "", "entry_type": "training", "start_at": "",
        "end_at": "", "status": "planned", "ref_uid": "", "owner": ""}},
    "p26_notifications": {"uid": "notification_uid", "prefix": "PHASE26-NOT-", "defaults": {
        "template_id": "", "channel": "internal", "subject": "", "body": "",
        "audience": "internal", "recipients": "[]", "status": "prepared",
        "delivery_status": "nicht versendet", "acknowledgement": "nicht bestätigt",
        "external": 0}},
    "p26_notification_templates": {"uid": "template_uid", "prefix": "PHASE26-NTPL-", "defaults": {
        "template_id": "", "title": "", "channel": "internal", "subject": "",
        "body": "", "audience": "internal", "external_allowed": 0, "active": 1}},
    "p26_governance_records": {"uid": "record_uid", "prefix": "PHASE26-GOV-", "defaults": {
        "record_type": "policy", "title": "", "description": "", "status": "draft",
        "owner": "", "evidence_ref": ""}},
    "p26_consents": {"uid": "consent_uid", "prefix": "PHASE26-CNS-", "defaults": {
        "employee_uid": "", "employee_ref": "", "consent_type": "awareness",
        "status": "pending", "granted_at": "", "revoked_at": "", "rationale": ""}},
    "p26_event_links": {"uid": "link_uid", "prefix": "PHASE26-LNK-", "defaults": {
        "source_type": "", "source_ref": "", "event_uid": ""}},
}

FIELD_ALIASES = {
    "p26_employees": {"email": "contact_ref", "phone": "contact_ref", "manager": "manager_ref",
                      "department": "department_uid"},
    "p26_phishing_recipients": {"email": "contact_ref", "recipient": "employee_ref"},
    "p26_notifications": {"message": "body", "to": "recipients"},
    "p26_human_risks": {"risk": "explanation", "level": "risk_level"},
}

LISTABLE_TABLES = sorted(set(ENTITY_SPECS) | {
    "p26_sources", "p26_settings", "p26_audit_events", "p26_approvals", "p26_ai_analyses",
    "p26_reports", "p26_connectors", "p26_connector_tests",
})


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
    """Behält Referenzwerte (UIDs/Refs) unverändert; nur Steuerzeichen entfernen."""
    return CONTROL_PATTERN.sub(" ", str(value or "")).strip()[:max(8, int(limit or 300))]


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
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")).hexdigest()


def _columns(con, table: str) -> set[str]:
    return {str(r["name"]) for r in db.rows(con, f"PRAGMA table_info({table})")}


def _settings(con) -> dict:
    rows = db.rows(con, "SELECT key, value FROM p26_settings ORDER BY key")
    return {str(r["key"]): str(r["value"]) for r in rows}


def _int_setting(con, key: str, fallback: int) -> int:
    try:
        return int(float(_settings(con).get(key, fallback)))
    except Exception:
        return int(fallback)


def _limited(con, table: str, limit: int = 200, where: str = "", args=()) -> dict:
    if table not in LISTABLE_TABLES:
        raise ValueError("Ungültige Entität")
    lim = max(1, min(int(limit or 200), 5000))
    sql = f"SELECT * FROM {table}"
    if where:
        sql += f" WHERE {where}"
    sql += " ORDER BY id DESC LIMIT ?"
    rows = db.rows(con, sql, tuple(args) + (lim,))
    items = []
    for row in rows:
        item = dict(row)
        for key in ("summary", "detail", "old_values", "new_values", "factors", "indicators",
                    "tags", "recipients", "sources", "citations", "uncertainties", "injection_flags"):
            if key in item and isinstance(item[key], str):
                parsed = _json(item[key], None)
                if parsed is not None:
                    item[key] = parsed
        items.append(item)
    return {"items": items, "total": len(items)}


def audit_change(con, actor, client_ip, action: str, entity: str, entity_id, old: dict | None,
                 new: dict | None, reason: str, actor_id=None, severity: str = "info",
                 object_uid: str = "") -> None:
    """Schreibt P3-Audit und P26-Auditereignis mit Redaction."""
    detail = json.dumps({"ts": db.now(), "old": old or {}, "new": new or {},
                         "reason": redact(reason, 500)}, ensure_ascii=False, sort_keys=True, default=str)
    db.audit(con, actor, action, entity, entity_id, detail,
             actor_id=actor_id, ip=client_ip, severity=severity)
    con.execute(
        "INSERT INTO p26_audit_events(event_uid,actor,actor_id,action,object_uid,detail,reason,created_at) "
        "VALUES(?,?,?,?,?,?,?,?)",
        ("PHASE26-AUD-" + _fingerprint(action, entity_id, db.now(), secrets.token_hex(8)).upper(),
         str(actor)[:120], actor_id, str(action)[:80], str(object_uid or entity_id)[:120],
         detail, redact(reason, 500), db.now()))


def settings(con) -> dict:
    values = _settings(con)
    return {
        "items": [{"key": k, "value": v} for k, v in sorted(values.items())],
        "external_comms_enabled": bool(config.AWARENESS_EXTERNAL_COMMS_ENABLED),
        "phishing_send_enabled": bool(config.AWARENESS_PHISHING_SEND_ENABLED),
        "real_credential_collection_enabled": bool(config.AWARENESS_REAL_CREDENTIAL_COLLECTION_ENABLED),
        "external_ai_enabled": bool(config.AWARENESS_EXTERNAL_AI_ENABLED),
        "hr_feed_enabled": bool(config.AWARENESS_HR_FEED_ENABLED),
        "auto_enroll_enabled": bool(config.AWARENESS_AUTO_ENROLL_ENABLED),
        "required_approvals": max(2, _int_setting(con, "awareness.approvals.required", config.AWARENESS_REQUIRED_APPROVALS)),
        "connector_kinds": list(config.AWARENESS_CONNECTOR_KINDS),
        "note": ("Nur lokale, nicht vertrauenswürdige Daten; keine externe Kommunikation, "
                 "kein Versand, keine Credential-Sammlung, keine externe KI"),
    }


def update_settings(con, updates: dict, reason: str, actor, client_ip, actor_id=None) -> dict:
    if not str(reason or "").strip():
        raise ValueError("Begründung ist erforderlich")
    before = _settings(con)
    changes = []
    for key, value in (updates or {}).items():
        if key in LOCKED_SETTINGS or key not in ALLOWED_SETTINGS:
            raise ValueError(f"Einstellung {key} ist nicht änderbar")
        try:
            number = float(value)
        except (TypeError, ValueError):
            raise ValueError("Einstellung muss numerisch sein")
        minimum = 0.1 if key == "awareness.risk.warn_ratio" else 1
        maximum = 10 if key == "awareness.risk.warn_ratio" else 100000
        if number < minimum or number > maximum:
            raise ValueError(f"Wert muss zwischen {minimum} und {maximum} liegen")
        text = str(int(number)) if float(number).is_integer() else str(number)
        con.execute("UPDATE p26_settings SET value=?,updated_at=?,updated_by=? WHERE key=?",
                    (text, db.now(), str(actor)[:120], key))
        changes.append({"key": key, "old": before.get(key, ""), "new": text})
    audit_change(con, actor, client_ip, "awareness_settings_updated", "p26_settings",
                 ",".join(c["key"] for c in changes) or "none", {"items": before}, {"items": changes},
                 reason, actor_id=actor_id, object_uid="settings")
    return settings(con)


def audit_events(con, limit: int = 200) -> dict:
    return _limited(con, "p26_audit_events", limit)


def inventories(con, limit: int = 200) -> dict:
    return _limited(con, "p26_sources", limit)


def _value(value, limit: int = 1000):
    if isinstance(value, (dict, list, tuple)):
        return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)[:limit * 4]
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)) or value is None:
        return value
    return redact(value, limit)


def _field_value(key: str, value, limit: int = 1000):
    """UIDs und Referenzen dürfen nicht durch Redaction verändert werden."""
    if key.endswith(("_uid", "_ref", "_id")) or key in {"uid", "ref"}:
        return _identifier(value, 300)
    return _value(value, limit)


def _payload(table: str, data: dict) -> dict:
    spec = ENTITY_SPECS.get(table)
    if not spec:
        raise ValueError("Ungültige Entität")
    payload = dict(spec["defaults"])
    aliases = FIELD_ALIASES.get(table, {})
    values = data or {}
    canonical = {key for key in values if key in payload}
    for key in canonical:
        payload[key] = _field_value(key, values[key])
    for key, value in values.items():
        if key in canonical:
            continue
        target = aliases.get(key)
        if target and target in payload and target not in canonical:
            payload[target] = _field_value(target, value)
            continue
        raise ValueError(f"Unbekanntes Feld {key}")
    return payload


def _insert_entity(con, table: str, data: dict, reason: str, actor, client_ip,
                   actor_id=None, action: str | None = None) -> dict:
    spec = ENTITY_SPECS[table]
    payload = _payload(table, data)
    uid = spec["prefix"] + _fingerprint(json.dumps(payload, sort_keys=True, default=str), db.now(), secrets.token_hex(4)).upper()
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
                tuple(payload[n] for n in names))
    row = dict(db.one(con, f"SELECT * FROM {table} WHERE {spec['uid']}=?", (uid,)))
    audit_change(con, actor, client_ip, action or f"awareness_{table[4:]}_created", table, uid,
                 {}, row, reason, actor_id=actor_id, object_uid=uid)
    return row


def _update_entity(con, table: str, uid: str, updates: dict, reason: str, actor, client_ip,
                   actor_id=None, action: str | None = None) -> dict:
    spec = ENTITY_SPECS[table]
    row = db.one(con, f"SELECT * FROM {table} WHERE {spec['uid']}=?", (uid,))
    if not row:
        raise LookupError("Entität nicht gefunden")
    payload = _payload(table, updates)
    columns = _columns(con, table)
    payload = {k: v for k, v in payload.items() if k in columns and k != spec["uid"]}
    if not payload:
        return dict(row)
    payload["updated_at"] = db.now() if "updated_at" in columns else payload.get("updated_at")
    payload = {k: v for k, v in payload.items() if v is not None}
    names = list(payload)
    con.execute(f"UPDATE {table} SET {','.join(n + '=?' for n in names)} WHERE {spec['uid']}=?",
                tuple(payload[n] for n in names) + (uid,))
    new = dict(db.one(con, f"SELECT * FROM {table} WHERE {spec['uid']}=?", (uid,)))
    audit_change(con, actor, client_ip, action or f"awareness_{table[4:]}_updated", table, uid,
                 dict(row), new, reason, actor_id=actor_id, object_uid=uid)
    return new


def _validate_employee(payload: dict) -> dict:
    ref = _identifier(payload.get("employee_ref", ""), 120)
    if not ref:
        raise ValueError("employee_ref ist erforderlich und muss pseudonym sein")
    payload["employee_ref"] = ref
    payload["contact_ref"] = "[REDACTED]" if payload.get("contact_ref") else "[REDACTED]"
    payload["manager_ref"] = "[REDACTED]" if payload.get("manager_ref") else "[REDACTED]"
    return payload


def _validate_human_risk(payload: dict) -> dict:
    forbidden = {"punish", "punitive", "sanction", "terminate", "disciplinary", "bonus_cut"}
    joined = json.dumps(payload, ensure_ascii=False, sort_keys=True).lower()
    if any(word in joined for word in forbidden):
        raise ValueError("Human-Risk-Einträge dürfen keine punitive Automatik enthalten")
    factors = _json(payload.get("factors", []), [])
    if not isinstance(factors, list) or not factors:
        raise ValueError("Human-Risk erfordert erklärbare Faktoren")
    if not str(payload.get("explanation", "")).strip():
        raise ValueError("Human-Risk erfordert eine Erklärung")
    payload["factors"] = json.dumps(factors[:30], ensure_ascii=False, sort_keys=True)
    return payload


def _validate_phishing_simulation(payload: dict) -> dict:
    payload["dry_run"] = 1
    payload["external"] = 0
    payload.setdefault("status", "prepared")
    payload.setdefault("approval_status", "pending")
    return payload


def _validate_phishing_recipient(payload: dict) -> dict:
    payload["status"] = "approved"
    payload["approved"] = 1
    payload["contact_ref"] = "[REDACTED]"
    ref = _identifier(payload.get("employee_ref", ""), 120)
    if not ref:
        raise ValueError("employee_ref ist für genehmigte Empfänger erforderlich")
    payload["employee_ref"] = ref
    return payload


def _validate_notification(payload: dict) -> dict:
    payload["status"] = "prepared"
    payload["delivery_status"] = "nicht versendet"
    payload["external"] = 0
    payload["acknowledgement"] = payload.get("acknowledgement") or "nicht bestätigt"
    recipients = _json(payload.get("recipients", []), [])
    payload["recipients"] = json.dumps([redact(r, 120) for r in recipients[:100]], ensure_ascii=False)
    return payload


def create_entity(con, table: str, data: dict, reason: str, actor, client_ip, actor_id=None) -> dict:
    """Legt eine Entität in einer festen Tabellen-Allowlist an."""
    if not str(reason or "").strip():
        raise ValueError("Begründung ist erforderlich")
    spec = ENTITY_SPECS.get(table)
    if not spec:
        raise ValueError("Ungültige Entität")
    payload = dict(data or {})
    if table == "p26_employees":
        payload = _validate_employee(payload)
    if table == "p26_human_risks":
        payload = _validate_human_risk(payload)
    if table == "p26_phishing_simulations":
        payload = _validate_phishing_simulation(payload)
    if table == "p26_phishing_recipients":
        simulation_uid = _identifier(payload.get("simulation_uid", ""), 200)
        simulation = db.one(
            con, "SELECT approval_status FROM p26_phishing_simulations WHERE simulation_uid=?",
            (simulation_uid,))
        if not simulation:
            raise ValueError("Simulation für den Empfänger nicht gefunden")
        if str(simulation.get("approval_status", "")).lower() != "approved":
            raise ValueError("Empfänger erst nach Vier-Augen-Freigabe der Simulation zulässig")
        payload["simulation_uid"] = simulation_uid
        payload = _validate_phishing_recipient(payload)
    if table == "p26_notifications":
        payload = _validate_notification(payload)
    row = _insert_entity(con, table, payload, reason, actor, client_ip, actor_id)
    if table == "p26_human_risks":
        _maybe_emit_human_risk(con, row, actor)
    return row


def entities(con, table: str, limit: int = 200, q: str = "", scope_uid: str = "") -> dict:
    """Lesende, generische Ansicht für P26-Entitäten mit fester Tabellenfreigabe."""
    columns = _columns(con, table)
    where = []
    args: list = []
    if q:
        for col in ("name", "title", "employee_ref", "subject", "summary", "question"):
            if col in columns:
                where.append(f"LOWER({col}) LIKE ?")
                args.append("%" + str(q).lower()[:120] + "%")
                break
    if scope_uid:
        candidates = [c for c in ("department_uid", "employee_uid", "campaign_uid", "simulation_uid",
                                  "risk_uid", "course_uid", "training_uid", "quiz_uid", "path_uid",
                                  "calendar_uid", "content_uid") if c in columns]
        if candidates:
            where.append("(" + " OR ".join(f"{c}=?" for c in candidates) + ")")
            args += [scope_uid] * len(candidates)
    return _limited(con, table, limit, " AND ".join(where), tuple(args))


def _pick(document: dict, *keys: str):
    for key in keys:
        value = document.get(key)
        if isinstance(value, list):
            return value
    return []


def _ref(item: dict, keys: tuple[str, ...], default: str = "") -> str:
    for key in keys:
        value = item.get(key)
        if value not in (None, ""):
            if key.endswith(("_uid", "_ref", "_id")):
                return _identifier(value, 200)
            return _clean(value, 200)
    return default


def _list(value, limit: int = 40) -> list:
    if isinstance(value, list):
        return value[:limit]
    if value in (None, ""):
        return []
    return [value][:limit]


def parse_inventory(document: dict, source: str, source_ref: str, cfg: dict) -> dict:
    """Parst lokale Awareness-Dokumente deterministisch und defensiv."""
    max_emp = int(cfg.get("awareness.employees.max", config.AWARENESS_MAX_EMPLOYEES))
    max_campaigns = int(cfg.get("awareness.campaigns.max", config.AWARENESS_MAX_CAMPAIGNS))
    inline = int(cfg.get("awareness.inline.max_chars", config.AWARENESS_MAX_INLINE_CHARS))

    def simple_list(keys, table, mapper, limit=200):
        out = []
        for item in _pick(document, *keys)[:limit]:
            if isinstance(item, dict):
                out.append(mapper(item))
        return out

    departments = simple_list(("departments",), "p26_departments", lambda i: {
        "name": _ref(i, ("name", "title"), "unbekannt"),
        "description": _clean(i.get("description", ""), inline),
        "owner": _ref(i, ("owner",), ""),
        "status": _ref(i, ("status",), "active").lower(),
        "risk_profile": _ref(i, ("risk_profile",), "normal").lower(),
        "tags": [_clean(x, 80) for x in _list(i.get("tags"), 20)],
    }, 200)
    employees = simple_list(("employees", "people"), "p26_employees", lambda i: _validate_employee({
        "employee_ref": _ref(i, ("employee_ref", "ref", "id", "name"), ""),
        "department_uid": _ref(i, ("department_uid", "department"), ""),
        "role": _ref(i, ("role", "function"), ""),
        "status": _ref(i, ("status",), "active").lower(),
        "risk_profile": _ref(i, ("risk_profile",), "normal").lower(),
        "contact_ref": "[REDACTED]",
        "manager_ref": "[REDACTED]",
        "tags": [_clean(x, 80) for x in _list(i.get("tags"), 20)],
    }), max_emp)
    trainings = simple_list(("trainings",), "p26_trainings", lambda i: {
        "title": _ref(i, ("title", "name"), "unbekannt"),
        "description": _clean(i.get("description", ""), inline),
        "category": _ref(i, ("category",), "general"),
        "audience": _ref(i, ("audience",), "alle"),
        "status": _ref(i, ("status",), "draft").lower(),
        "owner": _ref(i, ("owner",), ""),
        "mandatory": int(bool(i.get("mandatory"))),
        "due_days": max(0, int(i.get("due_days", 0) or 0)),
        "tags": [_clean(x, 80) for x in _list(i.get("tags"), 20)],
    })
    campaigns = simple_list(("campaigns",), "p26_campaigns", lambda i: {
        "title": _ref(i, ("title", "name"), "unbekannt"),
        "description": _clean(i.get("description", ""), inline),
        "campaign_type": _ref(i, ("campaign_type", "type"), "awareness"),
        "status": _ref(i, ("status",), "draft").lower(),
        "owner": _ref(i, ("owner",), ""),
        "start_at": _ref(i, ("start_at",), ""),
        "end_at": _ref(i, ("end_at",), ""),
        "approval_status": "pending",
        "tags": [_clean(x, 80) for x in _list(i.get("tags"), 20)],
    }, max_campaigns)
    simulations = simple_list(("phishing_simulations", "simulations"), "p26_phishing_simulations", lambda i: _validate_phishing_simulation({
        "campaign_uid": _ref(i, ("campaign_uid", "campaign"), ""),
        "template_uid": _ref(i, ("template_uid", "template"), ""),
        "title": _ref(i, ("title", "name"), "unbekannt"),
        "status": "prepared",
        "dry_run": 1,
        "external": 0,
        "approval_status": "pending",
        "scheduled_at": _ref(i, ("scheduled_at",), ""),
        "owner": _ref(i, ("owner",), ""),
    }), max_campaigns)
    reports = simple_list(("phishing_reports", "reports"), "p26_phishing_reports", lambda i: {
        "simulation_uid": _ref(i, ("simulation_uid", "simulation"), ""),
        "employee_uid": _ref(i, ("employee_uid",), ""),
        "employee_ref": _identifier(_ref(i, ("employee_ref", "employee"), ""), 120),
        "report_type": _ref(i, ("report_type", "type"), "phishing"),
        "status": _ref(i, ("status",), "open").lower(),
        "summary": _clean(i.get("summary", ""), inline),
        "rationale": _clean(i.get("rationale", ""), inline),
    })
    risks = []
    for item in _pick(document, "human_risks", "risks")[:max_emp]:
        if not isinstance(item, dict):
            continue
        factors = item.get("factors") or [{"factor_type": "import", "weight": 10, "detail": {"source": "import"}}]
        risks.append(_validate_human_risk({
            "employee_uid": _ref(item, ("employee_uid",), ""),
            "employee_ref": _identifier(_ref(item, ("employee_ref", "employee"), ""), 120),
            "department_uid": _ref(item, ("department_uid", "department"), ""),
            "score": max(0, min(100, int(item.get("score", 0) or 0))),
            "risk_level": _ref(item, ("risk_level", "level"), "low").lower(),
            "factors": factors,
            "explanation": _clean(item.get("explanation", "Lokaler Import, erklärbar."), inline),
            "status": _ref(item, ("status",), "open").lower(),
            "review_status": "pending",
        }))
    return {
        "inventory_uid": "PHASE26-INV-" + _canonical(document)[:24].upper(),
        "source": _clean(source or "manual", 60),
        "source_ref": _clean(source_ref, 200),
        "document_hash": _canonical(document),
        "departments": departments, "employees": employees, "trainings": trainings,
        "campaigns": campaigns, "simulations": simulations, "reports": reports, "risks": risks,
        "summary": {"departments": len(departments), "employees": len(employees),
                    "trainings": len(trainings), "campaigns": len(campaigns),
                    "simulations": len(simulations), "reports": len(reports), "risks": len(risks)},
    }


def _emit_event(con, kind: str, title: str, description: str, severity: str,
                user_name: str = "", host_name: str = "") -> str:
    """Emittiert lokales P26-Ereignis und reused P4/P10."""
    uid = "PHASE26-EVT-" + _fingerprint(kind, title, db.now(), secrets.token_hex(4)).upper()
    raw = json.dumps({"source": "PHASE26", "kind": kind, "title": title},
                     ensure_ascii=False, sort_keys=True)
    con.execute(
        "INSERT INTO events(event_uid,ts,received_at,source,source_type,target,src_ip,dst_ip,"
        "dst_port,event_type,severity,title,description,raw,status,mitre,asset_id,is_demo,"
        "normalized_json,user_name,host_name,source_id,ingest_endpoint_id,collector_id,"
        "latency_ms,enrichment_status) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (uid, db.now(), db.now(), "PHASE26", "awareness", host_name[:120], "", "", "",
         "generic", severity, title[:200], redact(description, 500), raw, "new", "T1566",
         "", 0, raw, redact(user_name, 120), redact(host_name, 120), "PHASE26", "", "", 0.0, "done"))
    event_id = int(con.execute("SELECT last_insert_rowid() id").fetchone()["id"])
    row = dict(db.one(con, "SELECT * FROM events WHERE id=?", (event_id,)))
    detection.evaluate_event(con, row)
    try:
        from . import soar
        soar.evaluate(con, row, [], None)
    except Exception as exc:
        db.audit(con, "system", "awareness_soar_failed", "events", uid,
                 json.dumps({"error": redact(exc, 200)}, ensure_ascii=False), severity="warning")
    con.execute("INSERT INTO p26_event_links(link_uid,source_type,source_ref,event_uid,created_at) "
                "VALUES(?,?,?,?,?)",
                ("PHASE26-LINK-" + _fingerprint(uid + title).upper(), kind, title[:120], uid, db.now()))
    return uid


def _maybe_emit_human_risk(con, risk: dict, actor) -> None:
    level = str(risk.get("risk_level") or "low").lower()
    if level in {"high", "critical"} or int(risk.get("score", 0) or 0) >= 70:
        uid = _emit_event(con, "human_risk_high", "P26 Human Risk hoch",
                          f"Erklärbarer Human-Risk {risk.get('risk_uid')} mit Score {risk.get('score')}",
                          "high" if level != "critical" else "critical",
                          risk.get("employee_ref", ""), "")
        con.execute("INSERT INTO p26_event_links(link_uid,source_type,source_ref,event_uid,created_at) VALUES(?,?,?,?,?)",
                    ("PHASE26-LNK-" + _fingerprint(risk.get("risk_uid"), uid).upper(),
                     "human_risk", str(risk.get("risk_uid", ""))[:120], uid, db.now()))


def import_inventory(con, source: str, source_ref: str, document: dict, reason: str,
                     actor, client_ip, actor_id=None) -> dict:
    """Importiert lokales, nicht vertrauenswürdiges Awareness-Inventar."""
    if not str(reason or "").strip():
        raise ValueError("Begründung ist erforderlich")
    cfg = _settings(con)
    raw = json.dumps(document, ensure_ascii=False, default=str).encode("utf-8")
    max_bytes = _int_setting(con, "awareness.spec.max_bytes", config.AWARENESS_MAX_DOC_BYTES)
    if len(raw) > max_bytes:
        raise ValueError("Inventar überschreitet die konfigurierte Größengrenze")
    doc_hash = _canonical(document)
    existing = db.one(con, "SELECT source_uid FROM p26_sources WHERE source_ref=? AND document_hash=?",
                      (str(source_ref or "")[:200], doc_hash))
    if existing:
        raise ValueError("Dieses Inventar wurde bereits importiert")
    parsed = parse_inventory(document or {}, source, source_ref, cfg)
    con.execute("INSERT INTO p26_sources(source_uid,source,source_ref,document_hash,summary,actor,reason,created_at) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (parsed["inventory_uid"], parsed["source"], parsed["source_ref"], parsed["document_hash"],
                 json.dumps(parsed["summary"], ensure_ascii=False, sort_keys=True),
                 str(actor)[:120], redact(reason, 500), db.now()))
    counts = {}
    for table, key in (("p26_departments", "departments"), ("p26_employees", "employees"),
                       ("p26_trainings", "trainings"), ("p26_campaigns", "campaigns"),
                       ("p26_phishing_simulations", "simulations"), ("p26_phishing_reports", "reports"),
                       ("p26_human_risks", "risks")):
        counts[key] = 0
        for item in parsed[key]:
            _insert_entity(con, table, item, reason, actor, client_ip, actor_id,
                           action="awareness_inventory_imported")
            counts[key] += 1
    for risk in db.rows(con, "SELECT * FROM p26_human_risks ORDER BY id DESC LIMIT ?",
                        (counts.get("risks", 0) or 0,)):
        _maybe_emit_human_risk(con, dict(risk), actor)
    audit_change(con, actor, client_ip, "awareness_inventory_imported", "p26_sources",
                 parsed["inventory_uid"], {}, {"summary": parsed["summary"], "counts": counts},
                 reason, actor_id=actor_id, object_uid=parsed["inventory_uid"], severity="warning")
    return {"source_uid": parsed["inventory_uid"], "inventory_uid": parsed["inventory_uid"],
            "document_hash": parsed["document_hash"], **parsed["summary"], "counts": counts,
            "note": "Nur lokale, nicht vertrauenswürdige Metadaten; keine Live-Verbindung"}


def _correlate(con, limit: int = 200) -> list[dict]:
    """Einfache lokale Korrelationen, nur bei echten lokalen Treffern."""
    items = []
    for risk in db.rows(con, "SELECT * FROM p26_human_risks WHERE risk_level IN ('high','critical') ORDER BY id DESC LIMIT ?",
                        (max(1, min(limit, 100)),)):
        emp = dict(risk).get("employee_ref", "")
        dept = dict(risk).get("department_uid", "")
        if emp:
            reports = db.rows(con, "SELECT report_uid,status FROM p26_phishing_reports WHERE employee_ref=? ORDER BY id DESC LIMIT 5", (emp,))
            for rep in reports:
                items.append({"type": "human_risk_phishing_report", "risk_uid": risk["risk_uid"],
                              "employee_ref": emp, "report_uid": rep["report_uid"], "status": rep["status"]})
        if dept:
            items.append({"type": "human_risk_department", "risk_uid": risk["risk_uid"],
                          "department_uid": dept, "risk_level": risk["risk_level"]})
    for link in db.rows(con, "SELECT * FROM p26_event_links ORDER BY id DESC LIMIT ?", (max(1, min(limit, 200)),)):
        items.append(dict(link))
    # P23 nur lesend referenzieren; keine P23-Daten erfinden.
    return items[:max(1, min(limit, 500))]


def correlations(con, limit: int = 200) -> dict:
    return {"items": _correlate(con, limit), "total": min(limit, 500),
            "note": "Lokale P26-Korrelationen; P23 wird nur lesend referenziert, wenn Daten vorhanden sind"}


def overview(con) -> dict:
    def count(table: str, where: str = "", args=()) -> int:
        try:
            row = db.one(con, f"SELECT COUNT(*) n FROM {table}{' WHERE ' + where if where else ''}", tuple(args))
            return int(row["n"])
        except Exception:
            return 0
    high_risks = count("p26_human_risks", "risk_level IN ('high','critical')")
    return {
        "generated_at": db.now(),
        "employees": count("p26_employees"),
        "departments": count("p26_departments"),
        "trainings": count("p26_trainings"),
        "campaigns": count("p26_campaigns"),
        "phishing_simulations": count("p26_phishing_simulations"),
        "phishing_reports_open": count("p26_phishing_reports", "status='open'"),
        "human_risks": count("p26_human_risks"),
        "human_risks_high": high_risks,
        "notifications_prepared": count("p26_notifications", "status='prepared'"),
        "pending_approvals": count("p26_phishing_simulations", "approval_status='pending'") + count("p26_campaigns", "approval_status='pending'"),
        "note": "Nur lokale Daten; keine externe Kommunikation; keine automatische Bestrafung",
    }


def _approval_count(con, action_uid: str) -> int:
    row = db.one(con, "SELECT COUNT(*) n FROM p26_approvals WHERE action_uid=?", (action_uid,))
    return int(row["n"]) if row else 0


def _record_approval(con, action_uid: str, actor, actor_id, reason: str) -> int:
    try:
        con.execute("INSERT INTO p26_approvals(approval_uid,action_uid,actor,actor_id,decision,reason,created_at) "
                    "VALUES(?,?,?,?,?,?,?)",
                    ("PHASE26-APP-" + _fingerprint(action_uid, actor, db.now(), secrets.token_hex(4)).upper(),
                     action_uid, str(actor)[:120], actor_id, "approved", redact(reason, 500), db.now()))
    except Exception as exc:
        if "UNIQUE" in str(exc).upper():
            raise ValueError("Freigabe durch diesen Benutzer liegt bereits vor")
        raise
    return _approval_count(con, action_uid)


def _required_approvals(con) -> int:
    return max(2, _int_setting(con, "awareness.approvals.required", config.AWARENESS_REQUIRED_APPROVALS))


def approve_simulation(con, simulation_uid: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    if not str(reason or "").strip():
        raise ValueError("Begründung ist erforderlich")
    row = db.one(con, "SELECT * FROM p26_phishing_simulations WHERE simulation_uid=?", (simulation_uid,))
    if not row:
        raise LookupError("Simulation nicht gefunden")
    if str(row.get("created_by", "")) == str(actor):
        raise ValueError("Antragsteller darf nicht selbst freigeben")
    count = _record_approval(con, simulation_uid, actor, actor_id, reason)
    required = _required_approvals(con)
    status = "approved" if count >= required else "pending"
    con.execute("UPDATE p26_phishing_simulations SET approval_status=?,updated_at=? WHERE simulation_uid=?",
                (status, db.now(), simulation_uid))
    new = dict(db.one(con, "SELECT * FROM p26_phishing_simulations WHERE simulation_uid=?", (simulation_uid,)))
    audit_change(con, actor, client_ip, "awareness_simulation_approved", "p26_phishing_simulations",
                 simulation_uid, dict(row), {"row": new, "approvals": count, "required": required},
                 reason, actor_id=actor_id, object_uid=simulation_uid, severity="warning")
    return {"simulation": new, "status": status, "approvals": count,
            "required": required, "approved": count >= required}


def approve_campaign(con, campaign_uid: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    if not str(reason or "").strip():
        raise ValueError("Begründung ist erforderlich")
    row = db.one(con, "SELECT * FROM p26_campaigns WHERE campaign_uid=?", (campaign_uid,))
    if not row:
        raise LookupError("Kampagne nicht gefunden")
    if str(row.get("created_by", "")) == str(actor):
        raise ValueError("Antragsteller darf nicht selbst freigeben")
    count = _record_approval(con, campaign_uid, actor, actor_id, reason)
    required = _required_approvals(con)
    status = "approved" if count >= required else "pending"
    con.execute("UPDATE p26_campaigns SET approval_status=?,updated_at=? WHERE campaign_uid=?",
                (status, db.now(), campaign_uid))
    new = dict(db.one(con, "SELECT * FROM p26_campaigns WHERE campaign_uid=?", (campaign_uid,)))
    audit_change(con, actor, client_ip, "awareness_campaign_approved", "p26_campaigns",
                 campaign_uid, dict(row), {"row": new, "approvals": count, "required": required},
                 reason, actor_id=actor_id, object_uid=campaign_uid, severity="warning")
    return {"campaign": new, "status": status, "approvals": count,
            "required": required, "approved": count >= required}


def review_human_risk(con, risk_uid: str, decision: str, rationale: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    if not str(reason or "").strip():
        raise ValueError("Begründung ist erforderlich")
    if not str(rationale or "").strip():
        raise ValueError("Rationale ist erforderlich")
    row = db.one(con, "SELECT * FROM p26_human_risks WHERE risk_uid=?", (risk_uid,))
    if not row:
        raise LookupError("Human-Risk nicht gefunden")
    decision = str(decision or "").lower().strip()
    if decision not in {"accepted", "mitigated", "monitor", "rejected", "documented", "reviewed"}:
        raise ValueError("Ungültige Review-Entscheidung")
    con.execute("UPDATE p26_human_risks SET review_status=?,reviewed_by=?,review_rationale=?,updated_at=? WHERE risk_uid=?",
                (decision, str(actor)[:120], redact(rationale, 500), db.now(), risk_uid))
    new = dict(db.one(con, "SELECT * FROM p26_human_risks WHERE risk_uid=?", (risk_uid,)))
    audit_change(con, actor, client_ip, "awareness_human_risk_reviewed", "p26_human_risks", risk_uid,
                 dict(row), new, reason, actor_id=actor_id, object_uid=risk_uid)
    return new


def triage_phishing_report(con, report_uid: str, status: str, rationale: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    if not str(reason or "").strip():
        raise ValueError("Begründung ist erforderlich")
    row = db.one(con, "SELECT * FROM p26_phishing_reports WHERE report_uid=?", (report_uid,))
    if not row:
        raise LookupError("Phishing-Meldung nicht gefunden")
    status = str(status or "").lower().strip()
    if status not in {"open", "triaged", "reviewed", "in_progress", "closed", "false_positive"}:
        raise ValueError("Ungültiger Status")
    con.execute("UPDATE p26_phishing_reports SET status=?,rationale=?,updated_at=? WHERE report_uid=?",
                (status, redact(rationale, 500), db.now(), report_uid))
    new = dict(db.one(con, "SELECT * FROM p26_phishing_reports WHERE report_uid=?", (report_uid,)))
    audit_change(con, actor, client_ip, "awareness_phishing_report_triaged", "p26_phishing_reports",
                 report_uid, dict(row), new, reason, actor_id=actor_id, object_uid=report_uid)
    return new


def acknowledge_notification(con, notification_uid: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    if not str(reason or "").strip():
        raise ValueError("Begründung ist erforderlich")
    row = db.one(con, "SELECT * FROM p26_notifications WHERE notification_uid=?", (notification_uid,))
    if not row:
        raise LookupError("Benachrichtigung nicht gefunden")
    con.execute("UPDATE p26_notifications SET acknowledgement=?,updated_at=? WHERE notification_uid=?",
                ("bestätigt", db.now(), notification_uid))
    new = dict(db.one(con, "SELECT * FROM p26_notifications WHERE notification_uid=?", (notification_uid,)))
    audit_change(con, actor, client_ip, "awareness_notification_acknowledged", "p26_notifications",
                 notification_uid, dict(row), new, reason, actor_id=actor_id, object_uid=notification_uid)
    return new


def prepare_connector(con, kind: str, provider: str, account_ref: str, auth_mode: str,
                      credential_ref: str, endpoint_hint: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    if not str(reason or "").strip():
        raise ValueError("Begründung ist erforderlich")
    kind = str(kind or "").lower().strip()
    if kind not in set(config.AWARENESS_CONNECTOR_KINDS):
        raise ValueError("Unbekannte Connector-Art")
    account = _identifier(account_ref, 120)
    if db.one(con, "SELECT 1 FROM p26_connectors WHERE kind=? AND account_ref=?",
              (kind, account)):
        raise ValueError("Connector für diese Quelle bereits vorbereitet")
    uid = "PHASE26-CON-" + _fingerprint(kind, provider, account, db.now(), secrets.token_hex(4)).upper()
    raw_credential = str(credential_ref or "")
    credential_ref = "[REDACTED]" if raw_credential else ""
    endpoint = "[REDACTED]"
    row = {
        "connector_uid": uid, "kind": kind, "provider": redact(provider, 80),
        "account_ref": account, "auth_mode": redact(auth_mode, 80),
        "credential_ref": credential_ref, "credential_fingerprint": _fingerprint(raw_credential)[:24],
        "endpoint": endpoint, "status": "prepared_unverified", "enabled": 0, "verified": 0,
        "health": "nicht abgefragt", "quota_status": "nicht abgefragt",
        "rate_limit_status": "nicht abgefragt", "permission_status": "unbekannt",
        "created_by": str(actor)[:120], "created_at": db.now(), "updated_at": db.now(),
    }
    con.execute("INSERT INTO p26_connectors(connector_uid,kind,provider,account_ref,auth_mode,credential_ref,"
                "credential_fingerprint,endpoint,status,enabled,verified,health,quota_status,rate_limit_status,"
                "permission_status,created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                tuple(row[k] for k in ("connector_uid","kind","provider","account_ref","auth_mode","credential_ref",
                                       "credential_fingerprint","endpoint","status","enabled","verified","health",
                                       "quota_status","rate_limit_status","permission_status","created_by","created_at","updated_at")))
    audit_change(con, actor, client_ip, "awareness_connector_prepared", "p26_connectors", uid, {}, row,
                 reason, actor_id=actor_id, object_uid=uid, severity="warning")
    return row


def connectors(con, limit: int = 200) -> dict:
    return _limited(con, "p26_connectors", limit)


def test_connector(con, connector_uid: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    if not str(reason or "").strip():
        raise ValueError("Begründung ist erforderlich")
    row = db.one(con, "SELECT * FROM p26_connectors WHERE connector_uid=?", (connector_uid,))
    if not row:
        raise LookupError("Connector nicht gefunden")
    detail = {"status": "prepared_unverified", "checked": False, "note": "Keine externe Verbindung; Connector bleibt unverifiziert"}
    con.execute("INSERT INTO p26_connector_tests(test_uid,connector_uid,result,detail,actor,reason,created_at) VALUES(?,?,?,?,?,?,?)",
                ("PHASE26-CT-" + _fingerprint(connector_uid, db.now(), secrets.token_hex(4)).upper(),
                 connector_uid, "prepared_unverified", json.dumps(detail, ensure_ascii=False, sort_keys=True),
                 str(actor)[:120], redact(reason, 500), db.now()))
    con.execute("UPDATE p26_connectors SET status='prepared_unverified',verified=0,health='nicht abgefragt',updated_at=? WHERE connector_uid=?",
                (db.now(), connector_uid))
    new = dict(db.one(con, "SELECT * FROM p26_connectors WHERE connector_uid=?", (connector_uid,)))
    audit_change(con, actor, client_ip, "awareness_connector_tested", "p26_connectors", connector_uid,
                 dict(row), {"row": new, "detail": detail}, reason, actor_id=actor_id, object_uid=connector_uid)
    return {"connector": new, "test": detail}


def retry_connector(con, connector_uid: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    return test_connector(con, connector_uid, reason, actor, client_ip, actor_id=actor_id)


def ai_awareness_analysis(con, question: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    """Lokale, deterministische Awareness-Analyse ohne externe KI."""
    if not str(reason or "").strip():
        raise ValueError("Begründung ist erforderlich")
    text = redact(question, 2000)
    flags = ai.check_injection(text)
    if isinstance(flags, dict):
        flags = list(flags.get("flags", []))
    if flags:
        ai.record_injection(con, "awareness_ai_assistant", flags, "block",
                            detail=text[:300], actor=str(actor)[:120])
        con.commit()
        raise ValueError("Prompt-Injection erkannt; Analyse abgelehnt und auditiert")
    overview_data = overview(con)
    citations = [
        {"source_module": "p26_human_risks", "source_ref": "overview.high_risks",
         "detail": f"high_risks={overview_data.get('human_risks_high', 0)}"},
        {"source_module": "p26_phishing_reports", "source_ref": "overview.open_reports",
         "detail": f"open_reports={overview_data.get('phishing_reports_open', 0)}"},
        {"source_module": "p26_trainings", "source_ref": "overview.trainings",
         "detail": f"trainings={overview_data.get('trainings', 0)}"},
    ]
    answer = (
        "Lokale, deterministische Einschätzung: "
        f"{overview_data.get('human_risks_high', 0)} hohe Human-Risk-Einträge, "
        f"{overview_data.get('phishing_reports_open', 0)} offene Phishing-Meldungen. "
        "Empfehlung: priorisierte Trainings und Review durch Menschen. "
        "Keine automatische Bestrafung, keine externe Kommunikation, keine externe KI. "
        "P23 wird nur lesend referenziert, wenn lokale Daten vorhanden sind."
    )
    result = {
        "mode": "local_deterministic",
        "provider_status": "no_external_provider",
        "question": text,
        "answer": answer,
        "citations": citations,
        "uncertainties": [
            "Lokale Daten können unvollständig sein.",
            "Human-Risk-Scores sind erklärbar und benötigen menschliche Prüfung.",
        ],
        "injection_flags": flags,
    }
    uid = "PHASE26-AI-" + _fingerprint(text, db.now(), secrets.token_hex(4)).upper()
    con.execute("INSERT INTO p26_ai_analyses(analysis_uid,question,answer,citations,uncertainties,mode,provider_status,"
                "injection_flags,actor,reason,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (uid, text, answer, json.dumps(citations, ensure_ascii=False, sort_keys=True),
                 json.dumps(result["uncertainties"], ensure_ascii=False), result["mode"],
                 result["provider_status"], json.dumps(flags, ensure_ascii=False),
                 str(actor)[:120], redact(reason, 500), db.now()))
    audit_change(con, actor, client_ip, "awareness_ai_analyzed", "p26_ai_analyses", uid,
                 {}, {"question": text, "flags": flags}, reason, actor_id=actor_id, object_uid=uid)
    result["analysis_uid"] = uid
    return result


def report_catalog() -> dict:
    return {"items": [{"type": k, "description": v, "formats": ["json", "csv", "pdf"]}
                      for k, v in REPORT_DESCRIPTIONS.items()]}


def reports(con, limit: int = 200) -> dict:
    return _limited(con, "p26_reports", limit)


def _report_rows(con, report_type: str) -> tuple[list[dict], str]:
    if report_type == "awareness_status":
        return [overview(con)], "Lokale P26-Übersicht"
    if report_type == "training_compliance":
        rows = db.rows(con, "SELECT training_uid,title,status,mandatory,owner,created_at FROM p26_trainings ORDER BY id DESC LIMIT 5000")
        return [dict(r) for r in rows], "p26_trainings"
    if report_type == "phishing_simulation":
        rows = db.rows(con, "SELECT simulation_uid,title,status,dry_run,external,approval_status,scheduled_at FROM p26_phishing_simulations ORDER BY id DESC LIMIT 5000")
        return [dict(r) for r in rows], "p26_phishing_simulations"
    if report_type == "phishing_reporting":
        rows = db.rows(con, "SELECT report_uid,employee_ref,report_type,status,summary,created_at FROM p26_phishing_reports ORDER BY id DESC LIMIT 5000")
        return [dict(r) for r in rows], "p26_phishing_reports"
    if report_type == "human_risk":
        rows = db.rows(con, "SELECT risk_uid,employee_ref,department_uid,score,risk_level,review_status,explanation,created_at FROM p26_human_risks ORDER BY id DESC LIMIT 5000")
        return [dict(r) for r in rows], "p26_human_risks"
    if report_type == "department_analytics":
        rows = db.rows(con, "SELECT d.department_uid,d.name,COUNT(e.employee_uid) employees "
                       "FROM p26_departments d LEFT JOIN p26_employees e ON e.department_uid=d.department_uid "
                       "GROUP BY d.department_uid,d.name ORDER BY employees DESC LIMIT 5000")
        return [dict(r) for r in rows], "p26_departments,p26_employees"
    if report_type == "learning_progress":
        rows = db.rows(con, "SELECT progress_uid,employee_uid,module_uid,status,progress_percent,score,updated_at FROM p26_progress ORDER BY id DESC LIMIT 5000")
        return [dict(r) for r in rows], "p26_progress"
    if report_type == "certification_status":
        rows = db.rows(con, "SELECT certificate_uid,employee_uid,title,status,issued_at,expires_at FROM p26_certificates ORDER BY id DESC LIMIT 5000")
        return [dict(r) for r in rows], "p26_certificates"
    if report_type == "campaign_effectiveness":
        rows = db.rows(con, "SELECT campaign_uid,title,campaign_type,status,approval_status,start_at,end_at FROM p26_campaigns ORDER BY id DESC LIMIT 5000")
        return [dict(r) for r in rows], "p26_campaigns"
    if report_type == "governance_compliance":
        rows = db.rows(con, "SELECT record_uid,record_type,title,status,owner,updated_at FROM p26_governance_records ORDER BY id DESC LIMIT 5000")
        return [dict(r) for r in rows], "p26_governance_records"
    if report_type == "lessons_learned":
        rows = db.rows(con, "SELECT risk_uid,risk_level,review_status,review_rationale,updated_at FROM p26_human_risks WHERE review_status!='pending' ORDER BY id DESC LIMIT 5000")
        return [dict(r) for r in rows], "p26_human_risks"
    raise ValueError("Unbekannter Berichtstyp")


def _csv(rows: list[dict]) -> bytes:
    if not rows:
        return b""
    keys = []
    for row in rows:
        for k in row.keys():
            if k not in keys:
                keys.append(k)
    def esc(v):
        s = redact(v, 500) if isinstance(v, str) else json.dumps(v, ensure_ascii=False, sort_keys=True) if isinstance(v, (dict, list)) else str(v)
        if any(c in s for c in ',\n"'):
            s = '"' + s.replace('"', '""') + '"'
        return s
    lines = [",".join(keys)]
    for row in rows:
        lines.append(",".join(esc(row.get(k, "")) for k in keys))
    return ("\n".join(lines)).encode("utf-8")


def _pdf(title: str, rows: list[dict], meta: dict) -> bytes:
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen import canvas
    buf = BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    width, height = A4
    y = height - 40
    c.setFont("Helvetica-Bold", 14)
    c.drawString(40, y, title[:120])
    y -= 20
    c.setFont("Helvetica", 9)
    for k, v in meta.items():
        c.drawString(40, y, f"{k}: {redact(v, 180)}"[:120])
        y -= 12
    y -= 8
    c.setFont("Helvetica", 8)
    for row in rows[:200]:
        line = redact(json.dumps(row, ensure_ascii=False, sort_keys=True), 160)
        for chunk in textwrap.wrap(line, 110) or [""]:
            if y < 40:
                c.showPage()
                y = height - 40
                c.setFont("Helvetica", 8)
            c.drawString(40, y, chunk)
            y -= 10
        y -= 2
    c.save()
    return buf.getvalue()


def generate_report(con, report_type: str, format: str, period_from: str, period_to: str,
                    reason: str, actor, client_ip, actor_id=None) -> tuple[bytes, str, str]:
    if not str(reason or "").strip():
        raise ValueError("Begründung ist erforderlich")
    fmt = str(format or "json").lower()
    if fmt not in {"json", "csv", "pdf"}:
        raise ValueError("Ungültiges Format")
    rows, method = _report_rows(con, report_type)
    limit = _int_setting(con, "awareness.report.max_rows", config.AWARENESS_MAX_REPORT_ROWS)
    rows = rows[:max(1, min(limit, 5000))]
    meta = {
        "report_type": report_type, "period_from": redact(period_from, 40), "period_to": redact(period_to, 40),
        "generated_at": db.now(), "data_stand": db.now(), "method": method,
        "sources": ["p26_local_db"], "note": "Nur lokale Daten; sensible Werte maskiert",
    }
    if fmt == "json":
        content = json.dumps({"meta": meta, "rows": rows}, ensure_ascii=False, indent=2).encode("utf-8")
        media = "application/json"
    elif fmt == "csv":
        content = _csv(rows)
        media = "text/csv; charset=utf-8"
    else:
        content = _pdf(f"P26 {report_type}", rows, meta)
        media = "application/pdf"
    uid = "PHASE26-RPT-" + _fingerprint(report_type, fmt, db.now(), secrets.token_hex(4)).upper()
    con.execute("INSERT INTO p26_reports(report_uid,report_type,format,period_from,period_to,method,sources,data_stand,rows,bytes,created_by,created_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (uid, report_type, fmt, redact(period_from, 40), redact(period_to, 40), method,
                 json.dumps(meta["sources"], ensure_ascii=False), meta["data_stand"], len(rows), len(content),
                 str(actor)[:120], db.now()))
    audit_change(con, actor, client_ip, "awareness_report_generated", "p26_reports", uid,
                 {}, {"report_type": report_type, "format": fmt, "rows": len(rows)}, reason,
                 actor_id=actor_id, object_uid=uid)
    return content, media, uid
