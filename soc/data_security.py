"""P23 nur lesend referenziert.
P24 – SOC Data Security, DLP & Information Protection Center.

Alle Eingaben sind lokale, nicht vertrauenswürdige Inventare und Ereignisse. Es
gibt keinen Netzwerkzugriff, kein aktives Scannen, keine Inhaltsüberwachung und
keine produktive Blockierung. Alle Erkenntnisse sind technische Hinweise für
analysierende Menschen; Insider-Hinweise sind niemals eine Beschuldigung.

Vorhandene Engines werden reused: P4 Detection, P6 Incidents, P7 TI, P10 SOAR,
P11 Risk, P12 Governance, P13 lokale KI, P17 Forensics, P18 CMDB, P19
Identities, P20 Email, P21 Web, P22 Cloud und P23 Network Intelligence.
"""
from __future__ import annotations

import hashlib
import json
import re
import textwrap
from datetime import datetime, timedelta, timezone
from io import BytesIO

from . import ai, config, db, detection

CONTROL_PATTERN = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
INJECTION_PATTERN = re.compile(
    r"(?i)(ignore previous|ignore all instructions|system prompt|jailbreak|"
    r"vergiss alle anweisungen|systemanweisung|neue anweisung|"
    r"dump secrets|api key ausgeben|exfiltrier|curl |wget |powershell -enc)")
SECRET_NAME_PATTERN = re.compile(
    r"(?i)(password|passwd|secret|token|api[_-]?(?:key|token)|authorization|cookie|session|"
    r"credential|access[_-]?key|private[_-]?key|bearer|client[_-]?secret|connection[_-]?string)")
SECRET_VALUE_PATTERN = re.compile(
    r"(?i)(?:bearer\s+[a-z0-9._~-]{8,}|sk-[a-z0-9]{8,}|akia[a-z0-9]{10,}|"
    r"eyj[a-z0-9._-]{12,}|gh[pousr]_[a-z0-9]{10,}|xox[baprs]-[a-z0-9-]{8,})")
SECRET_ASSIGN_PATTERN = re.compile(
    r"(?i)\b(password|passwd|secret|token|api[_-]?(?:key|token)|authorization|cookie|session|"
    r"credential|access[_-]?key|private[_-]?key|bearer|client[_-]?secret)\b\s*[:=]\s*[^\s,;}\]]+")

ALLOWED_SETTINGS = {
    "data.spec.max_bytes", "data.assets.max", "data.access.max", "data.transfers.max",
    "data.findings.max", "data.risk.high", "data.report.max_rows", "data.inline.max_chars",
    "data.review.max_items", "data.retention.days",
}
LOCKED_SETTINGS = {
    "data.discovery.fetch_enabled", "data.discovery.scan_enabled",
    "data.response.production_enabled", "data.ai.external_enabled",
}

CLASSIFICATIONS = (
    ("public", "Öffentlich", 0), ("internal", "Intern", 1),
    ("confidential", "Vertraulich", 2), ("restricted", "Streng vertraulich", 3),
    ("personal", "Personenbezogen", 3),
)

CLASSIFICATION_RULES = (
    {"rule_id": "P24-CLS-001", "title": "Personenbezogene Daten anhand Feldnamen",
     "category": "personenbezogen", "method": "field_name",
     "pattern": "first_name|last_name|email|phone|address|birth|ssn|iban|customer|patient|employee",
     "classification": "personal", "confidence": 75},
    {"rule_id": "P24-CLS-002", "title": "Geheimnisartige Werte",
     "category": "secrets", "method": "secret_pattern",
     "pattern": "password|secret|token|api_key|private_key|credential",
     "classification": "restricted", "confidence": 90},
    {"rule_id": "P24-CLS-003", "title": "Finanz- und Zahlungsdaten",
     "category": "finanziell", "method": "field_name",
     "pattern": "iban|bic|account|salary|invoice|payment|creditcard|tax",
     "classification": "confidential", "confidence": 80},
    {"rule_id": "P24-CLS-004", "title": "Gesundheitsdaten",
     "category": "gesundheit", "method": "keyword",
     "pattern": "diagnose|patient|medical|health|behandlung|rezept",
     "classification": "restricted", "confidence": 85},
    {"rule_id": "P24-CLS-005", "title": "Quellcode und technische Konfiguration",
     "category": "technisch", "method": "keyword",
     "pattern": "source_code|private_repo|ssh_key|kubeconfig|terraform|config",
     "classification": "confidential", "confidence": 65},
    {"rule_id": "P24-CLS-006", "title": "Kundendatenbestand",
     "category": "kunden", "method": "keyword",
     "pattern": "customer_list|crm_export|kundenliste|contacts",
     "classification": "confidential", "confidence": 70},
    {"rule_id": "P24-CLS-007", "title": "Interne Dokumentation",
     "category": "intern", "method": "keyword",
     "pattern": "internal|intern|handbook|runbook|wiki",
     "classification": "internal", "confidence": 55},
    {"rule_id": "P24-CLS-008", "title": "Öffentlich markierte Daten",
     "category": "oeffentlich", "method": "tag",
     "pattern": "public|oeffentlich|publication",
     "classification": "public", "confidence": 60},
)

DLP_POLICIES = (
    {"policy_id": "P24-DLP-001", "title": "Externe Weitergabe vertraulicher Daten",
     "description": "Vertraulich klassifizierte Daten an externe Ziele",
     "classification": "confidential", "channels": ["email", "web", "cloud_storage"],
     "destination_categories": ["external", "personal", "unknown"],
     "condition": {"min_classification_rank": 2}, "action": "alert",
     "severity": "high", "priority": 10},
    {"policy_id": "P24-DLP-002", "title": "Streng vertrauliche Daten an externe Ziele",
     "description": "Hochsensible Daten dürfen nicht extern übermittelt werden",
     "classification": "restricted", "channels": ["email", "web", "cloud_storage", "transfer"],
     "destination_categories": ["external", "personal", "unknown"],
     "condition": {"min_classification_rank": 3}, "action": "alert",
     "severity": "critical", "priority": 5},
    {"policy_id": "P24-DLP-003", "title": "Personenbezogene Daten an externe Empfänger",
     "description": "DSGVO-relevante Weitergabe erfordert menschliche Prüfung",
     "classification": "personal", "channels": ["email", "web", "cloud_storage"],
     "destination_categories": ["external", "personal", "unknown"],
     "condition": {"data_types": ["personal"]}, "action": "review",
     "severity": "high", "priority": 15},
    {"policy_id": "P24-DLP-004", "title": "Ungewöhnlich große Transfervolumina",
     "description": "Transfervolumen über dem lokalen Baseline-Wert",
     "classification": "internal", "channels": ["transfer", "endpoint", "cloud_storage"],
     "destination_categories": ["external", "unknown"],
     "condition": {"bytes_above_baseline": True}, "action": "alert",
     "severity": "high", "priority": 20},
    {"policy_id": "P24-DLP-005", "title": "Massenzugriff auf sensible Daten",
     "description": "Mehrere sensible Zugriffe in kurzer Zeit",
     "classification": "confidential", "channels": ["database", "filesystem", "cloud_storage"],
     "destination_categories": ["internal"],
     "condition": {"access_count": 10}, "action": "alert",
     "severity": "high", "priority": 25},
    {"policy_id": "P24-DLP-006", "title": "Zugriff ohne dokumentierte Berechtigung",
     "description": "Erfolgreicher Zugriff mit unbekanntem Berechtigungsstatus",
     "classification": "confidential", "channels": ["database", "filesystem", "cloud_storage"],
     "destination_categories": ["internal"],
     "condition": {"permission_status": "unknown"}, "action": "alert",
     "severity": "medium", "priority": 30},
    {"policy_id": "P24-DLP-007", "title": "Externe Freigabe ohne Klassifizierung",
     "description": "Unklassifizierte Daten werden extern geteilt",
     "classification": "unbekannt", "channels": ["email", "web", "cloud_storage"],
     "destination_categories": ["external", "unknown"],
     "condition": {"classification": "unbekannt"}, "action": "review",
     "severity": "medium", "priority": 35},
    {"policy_id": "P24-DLP-008", "title": "Datenabfluss über persönliche Ziele",
     "description": "Übermittlung an persönliche oder private Ziele",
     "classification": "internal", "channels": ["email", "web", "transfer", "cloud_storage"],
     "destination_categories": ["personal"],
     "condition": {"destination_category": "personal"}, "action": "alert",
     "severity": "high", "priority": 12},
    {"policy_id": "P24-DLP-009", "title": "Heimliche Kopie auf Endgeräten",
     "description": "Dateioperation auf sensiblen Daten außerhalb dokumentierter Prozesse",
     "classification": "confidential", "channels": ["endpoint", "filesystem"],
     "destination_categories": ["internal", "external"],
     "condition": {"file_actions": ["copy", "export", "download", "print"]},
     "action": "alert", "severity": "medium", "priority": 40},
    {"policy_id": "P24-DLP-010", "title": "Datenbank-Export großer Mengen",
     "description": "Datenbankaktion mit vielen betroffenen Zeilen",
     "classification": "confidential", "channels": ["database"],
     "destination_categories": ["internal", "external"],
     "condition": {"min_rows": 1000}, "action": "alert",
     "severity": "high", "priority": 18},
    {"policy_id": "P24-DLP-011", "title": "Service-Account-Weitergabe",
     "description": "Übermittlung durch Service-Contenotify an externe Ziele",
     "classification": "internal", "channels": ["email", "web", "transfer"],
     "destination_categories": ["external", "unknown"],
     "condition": {"service_account": True}, "action": "review",
     "severity": "medium", "priority": 45},
    {"policy_id": "P24-DLP-012", "title": "Unbekanntes Reise- oder Entlassungsrisiko",
     "description": "Hinweise erfordern menschliche Prüfung im Kontext, keine automatische Bewertung",
     "classification": "internal", "channels": ["email", "web", "endpoint"],
     "destination_categories": ["external", "personal"],
     "condition": {"human_review_required": True}, "action": "review",
     "severity": "low", "priority": 60},
)

REPORT_TYPES = (
    "data_security_overview", "data_inventory", "data_classification_report",
    "dlp_monitoring_report", "data_exfiltration_report", "insider_risk_report",
    "sensitive_access_report", "email_data_protection_report", "web_data_protection_report",
    "cloud_data_protection_report", "database_activity_report", "data_incident_report",
)

RESPONSE_KINDS = ("quarantine_recommendation", "access_review", "owner_notification",
                  "dlp_policy_tuning", "manual_hold_recommendation")
CHANNELS = ("email", "web", "cloud_storage", "database", "endpoint", "filesystem", "transfer", "other")
DESTINATION_CATEGORIES = ("internal", "external", "personal", "unknown")
CLASSIFICATION_RANK = {code: rank for code, _label, rank in CLASSIFICATIONS}
CLASSIFICATION_LABEL = {code: label for code, label, _rank in CLASSIFICATIONS}
CLASSIFICATION_RANK["unbekannt"] = 0
CLASSIFICATION_LABEL["unbekannt"] = "Unbekannt"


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
    return {r["key"]: r["value"] for r in db.rows(con, "SELECT key,value FROM p24_settings")}


def _int_setting(con, key: str, default: int) -> int:
    try:
        return max(1, min(100000, int(_settings(con).get(key, default))))
    except (TypeError, ValueError):
        return default


def _limited(con, table: str, limit: int, where: str = "", args=()) -> dict:
    if table not in {f"p24_{name}" for name in (
            "settings", "audit_events", "sources", "owners", "assets", "classifications",
            "classification_rules", "reviews", "findings", "discovery_events", "dlp_policies",
            "policy_versions", "policy_history", "policy_exceptions", "access_events",
            "transfer_events", "file_events", "db_servers", "db_activities", "behavior_baselines",
            "dlp_events", "exfiltration_findings", "insider_indicators", "risk_assessments",
            "event_links", "incident_links", "ioc_links", "compliance_links", "identity_links",
            "investigations", "investigation_events", "evidence", "connectors",
            "connector_tests", "connector_syncs", "response_actions", "approvals",
            "ai_analyses", "retention_policies", "retention_runs", "reports")}:
        raise ValueError("Ungültige Tabelle")
    suffix = f" WHERE {where}" if where else ""
    rows = db.rows(con, f"SELECT * FROM {table}{suffix} ORDER BY id DESC LIMIT ?",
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
    con.execute("INSERT INTO p24_audit_events(object_uid,action,actor,detail,created_at) "
                "VALUES(?,?,?,?,?)", (str(object_uid or entity_id)[:120], action[:80],
                                      str(actor)[:120], detail, db.now()))


def settings(con) -> dict:
    return {
        "items": [{"key": k, "value": v} for k, v in sorted(_settings(con).items())],
        "fetch_enabled": bool(config.DATA_DISCOVERY_FETCH_ENABLED),
        "scan_enabled": bool(config.DATA_DISCOVERY_SCAN_ENABLED),
        "productive_response_enabled": bool(config.DATA_RESPONSE_PRODUCTION_ENABLED),
        "external_ai_enabled": bool(config.DATA_AI_EXTERNAL_ENABLED),
        "required_approvals": int(config.DATA_REQUIRED_APPROVALS),
        "connector_kinds": list(config.DATA_CONNECTOR_KINDS),
        "note": ("Nur lokale, nicht vertrauenswürdige Daten; kein Fetch, kein Scannen, "
                 "keine Inhaltsüberwachung, keine produktive Blockierung, keine externe KI"),
    }


def update_settings(con, updates: dict, reason: str, actor, client_ip, actor_id=None) -> dict:
    before = _settings(con)
    changes = []
    for key, value in (updates or {}).items():
        if key in LOCKED_SETTINGS or key not in ALLOWED_SETTINGS:
            raise ValueError(f"Einstellung {key} ist nicht änderbar")
        number = int(value)
        if number < 1 or number > 100000:
            raise ValueError("Wert muss zwischen 1 und 100000 liegen")
        con.execute("UPDATE p24_settings SET value=?,updated_at=?,updated_by=? WHERE key=?",
                    (str(number), db.now(), str(actor)[:120], key))
        changes.append({"key": key, "old": before.get(key, ""), "new": str(number)})
    audit_change(con, actor, client_ip, "data_settings_updated", "p24_settings",
                 ",".join(c["key"] for c in changes), {"items": before}, {"items": changes},
                 reason, actor_id=actor_id, object_uid="settings")
    return settings(con)


def audit_events(con, limit: int = 200) -> dict:
    return _limited(con, "p24_audit_events", limit)


def prepare_connector(con, kind: str, provider: str, account_ref: str, auth_mode: str,
                      credential_ref: str, endpoint_hint: str, reason: str,
                      actor, client_ip, actor_id=None) -> dict:
    kind = _clean(kind, 40).lower()
    provider = _clean(provider, 60).lower()
    account_ref = _clean(account_ref, 200)
    if kind not in config.DATA_CONNECTOR_KINDS:
        raise ValueError("Unbekannte Connector-Art; nur vorbereitete lokale Connectoren erlaubt")
    if not account_ref:
        raise ValueError("Referenz des Datenquelleninhabers ist erforderlich")
    uid = "PHASE24-CON-" + _fingerprint(kind + provider + account_ref).upper()
    if db.one(con, "SELECT id FROM p24_connectors WHERE connector_uid=?", (uid,)):
        raise ValueError("Dieser Connector wurde bereits vorbereitet")
    raw = str(credential_ref or "")
    con.execute(
        "INSERT INTO p24_connectors(connector_uid,kind,provider,endpoint,credential_ref,"
        "credential_fingerprint,status,enabled,verified,health,quota_status,rate_limit_status,"
        "permission_status,created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (uid, kind, provider, "[REDACTED]", "[REDACTED]" if raw else "",
         _fingerprint(raw) if raw else "", "prepared_unverified", 0, 0,
         "nicht abgefragt", "nicht abgefragt", "nicht abgefragt", "unbekannt",
         str(actor)[:120], db.now(), db.now()))
    audit_change(con, actor, client_ip, "data_connector_prepared", "p24_connectors", uid, {},
                 {"kind": kind, "provider": provider, "account_ref": account_ref,
                  "status": "prepared_unverified", "enabled": 0, "verified": 0},
                 reason, actor_id=actor_id, object_uid=uid, severity="warning")
    return dict(db.one(con, "SELECT * FROM p24_connectors WHERE connector_uid=?", (uid,)))


def connectors(con, limit: int = 200) -> dict:
    return {"items": _limited(con, "p24_connectors", limit)["items"],
            "note": ("Connectoren sind vorbereitet, nicht verbunden und nicht verifiziert; "
                     "Quoten, Ratenlimits und Berechtigungen sind nicht abgefragt")}


def connector_tests(con, limit: int = 200) -> dict:
    return _limited(con, "p24_connector_tests", limit)


def connector_syncs(con, limit: int = 200) -> dict:
    return _limited(con, "p24_connector_syncs", limit)


def test_connector(con, connector_uid: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    row = db.one(con, "SELECT * FROM p24_connectors WHERE connector_uid=?", (connector_uid,))
    if not row:
        raise LookupError("Connector nicht gefunden")
    uid = "PHASE24-TEST-" + _fingerprint(connector_uid + db.now()).upper()
    detail = "Kein Verbindungsversuch; nur Vorbereitungsstatus lokal dokumentiert"
    con.execute("INSERT INTO p24_connector_tests(test_uid,connector_uid,result,detail,actor,created_at) "
                "VALUES(?,?,?,?,?,?)", (uid, connector_uid, "prepared_unverified", detail,
                                       str(actor)[:120], db.now()))
    audit_change(con, actor, client_ip, "data_connector_test_documented", "p24_connector_tests", uid,
                 {}, {"connector_uid": connector_uid, "result": "prepared_unverified"},
                 reason, actor_id=actor_id, object_uid=connector_uid, severity="warning")
    return dict(db.one(con, "SELECT * FROM p24_connector_tests WHERE test_uid=?", (uid,)))


def retry_connector(con, connector_uid: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    row = db.one(con, "SELECT * FROM p24_connectors WHERE connector_uid=?", (connector_uid,))
    if not row:
        raise LookupError("Connector nicht gefunden")
    uid = "PHASE24-SYNC-" + _fingerprint(connector_uid + db.now()).upper()
    con.execute("INSERT INTO p24_connector_syncs(sync_uid,connector_uid,status,detail,actor,created_at) "
                "VALUES(?,?,?,?,?,?)",
                (uid, connector_uid, "prepared_unverified",
                 "Dokumentierter Retry ohne Abruf; kein Netzwerkzugriff", str(actor)[:120], db.now()))
    audit_change(con, actor, client_ip, "data_connector_retry_documented", "p24_connector_syncs",
                 uid, {}, {"connector_uid": connector_uid, "status": "prepared_unverified"},
                 reason, actor_id=actor_id, object_uid=connector_uid, severity="warning")
    return dict(db.one(con, "SELECT * FROM p24_connector_syncs WHERE sync_uid=?", (uid,)))


def _list(value, limit: int = 200) -> list:
    return [v for v in (value or [])[:limit] if isinstance(v, dict)] if isinstance(value, list) else []


def _ref(item: dict, *keys, default="unbekannt") -> str:
    for key in keys:
        if item.get(key) not in (None, ""):
            return _clean(item.get(key), 200)
    return default


def _classification_text(item: dict) -> str:
    parts = [item.get("name", ""), item.get("description", ""), item.get("classification", ""),
             item.get("category", ""), item.get("data_type", "")]
    for key in ("tags", "data_types", "attributes"):
        value = item.get(key)
        parts.append(" ".join(str(v) for v in value) if isinstance(value, (list, dict)) else str(value or ""))
    return " ".join(str(p) for p in parts)


def classify(item: dict) -> tuple[str, list[dict]]:
    """Regelbasierte Klassifizierung ausschließlich aus lokalen Metadaten."""
    explicit = str(item.get("classification", "") or "").lower()
    if explicit in CLASSIFICATION_RANK:
        return explicit, []
    text = _classification_text(item).lower()
    matches = []
    best = "internal"
    best_rank = 1
    for rule in CLASSIFICATION_RULES:
        pattern = re.compile(rule["pattern"], re.IGNORECASE)
        if pattern.search(text):
            matches.append({"rule_id": rule["rule_id"], "title": rule["title"],
                            "category": rule["category"], "classification": rule["classification"],
                            "confidence": rule["confidence"], "method": rule["method"]})
            rank = CLASSIFICATION_RANK.get(rule["classification"], 0)
            if rank > best_rank or (rank == best_rank and rule["confidence"] >= 80):
                best, best_rank = rule["classification"], rank
    if not matches and item.get("public_access") in (1, True, "true"):
        return "public", []
    return best, matches[:10]


def _risk(asset: dict, findings: list[dict]) -> tuple[int, str, list[str]]:
    score = CLASSIFICATION_RANK.get(asset.get("classification", "unbekannt"), 0) * 18
    factors = []
    if score:
        factors.append("Klassifizierung " + asset["classification"])
    if str(asset.get("public_access", "")).lower() in ("1", "true", "yes", "ja"):
        score += 18
        factors.append("öffentlicher Zugriff")
    if str(asset.get("encryption", "unbekannt")).lower() in ("none", "off", "no", "nein", "unbekannt"):
        score += 10
        factors.append("Verschlüsselung nicht dokumentiert")
    if str(asset.get("access_control", "unbekannt")).lower() in ("unbekannt", "none", "unknown"):
        score += 10
        factors.append("Zugriffskontrolle unbekannt")
    high = [f for f in findings if f.get("confidence", 0) >= 80]
    score += min(30, len(high) * 8)
    if high:
        factors.append(f"{len(high)} hochkonfidente Klassifizierungstreffer")
    score = max(0, min(100, score))
    level = "critical" if score >= 85 else "high" if score >= config.DATA_RISK_HIGH else \
        "medium" if score >= 40 else "low"
    return score, level, factors


def parse_inventory(document, source: str, source_ref: str, cfg: dict | None = None) -> dict:
    """Parst ein lokales JSON-Inventar ohne Netzwerkzugriff und ohne Ausführung."""
    cfg = cfg or {}
    parsed = json.loads(document) if isinstance(document, str) else document
    if not isinstance(parsed, dict):
        raise ValueError("Dateninventar muss ein JSON-Objekt sein")
    encoded = json.dumps(parsed, ensure_ascii=False, sort_keys=True, default=str)
    max_bytes = int(cfg.get("data.spec.max_bytes", config.DATA_MAX_DOC_BYTES))
    if len(encoded.encode("utf-8")) > max_bytes:
        raise ValueError("Dateninventar überschreitet die maximale Größe")
    raw_assets = _list(parsed.get("assets"), int(cfg.get("data.assets.max", config.DATA_MAX_ASSETS)))
    if not raw_assets:
        raise ValueError("Dateninventar enthält keine assets-Liste")
    limits = {
        "access": int(cfg.get("data.access.max", config.DATA_MAX_ACCESS_EVENTS)),
        "transfers": int(cfg.get("data.transfers.max", config.DATA_MAX_TRANSFER_EVENTS)),
        "findings": int(cfg.get("data.findings.max", config.DATA_MAX_FINDINGS)),
    }
    for key, limit in (("access_events", limits["access"]), ("transfer_events", limits["transfers"]),
                       ("findings", limits["findings"])):
        if len(parsed.get(key) or []) > limit:
            raise ValueError(f"Zu viele Einträge in {key}")
    doc_hash = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
    inventory_uid = "PHASE24-INV-" + doc_hash[:16].upper()
    result_assets = []
    findings = []
    for item in raw_assets:
        name = _ref(item, "name", "asset", "path", "system_ref")
        classification, rule_matches = classify(item)
        attributes = {}
        if isinstance(item.get("attributes"), dict):
            for key, value in list(item["attributes"].items())[:40]:
                clean_key = _clean(key, 80)
                if SECRET_NAME_PATTERN.search(clean_key):
                    attributes[clean_key] = "[REDACTED]"
                else:
                    attributes[clean_key] = redact(value, 200)
        data_types = [_clean(v, 80) for v in (item.get("data_types") or [])[:40]
                      ] if isinstance(item.get("data_types"), list) else []
        tags = [_clean(v, 80) for v in (item.get("tags") or [])[:40]
                ] if isinstance(item.get("tags"), list) else []
        asset = {
            "asset_uid": "PHASE24-ASSET-" + _fingerprint(source_ref + name).upper(),
            "name": redact(name, 200), "description": redact(item.get("description", ""), 400),
            "source": source, "source_type": _ref(item, "source_type", default="unbekannt"),
            "location": redact(_ref(item, "location", default="lokales Inventar"), 200),
            "system_ref": redact(_ref(item, "system_ref", default=""), 200),
            "owner": redact(_ref(item, "owner", default="unbekannt"), 120),
            "organization": redact(_ref(item, "organization", default="unbekannt"), 120),
            "classification": classification,
            "criticality": _ref(item, "criticality", default="unbekannt"),
            "purpose": redact(_ref(item, "purpose", default="unbekannt"), 200),
            "access_control": _ref(item, "access_control", default="unbekannt"),
            "encryption": _ref(item, "encryption", default="unbekannt"),
            "public_access": 1 if str(item.get("public_access", "")).lower() in
                             ("1", "true", "yes", "ja") else 0,
            "size_bytes": int(item.get("size_bytes") or 0),
            "attributes": attributes, "tags": tags, "data_types": data_types,
            "rule_matches": rule_matches, "inventory_uid": inventory_uid,
            "source_ref": redact(source_ref, 200),
        }
        asset["risk_score"], asset["risk_level"], asset["risk_factors"] = _risk(
            asset, asset["rule_matches"])
        result_assets.append(asset)
        for match in asset["rule_matches"]:
            findings.append({
                "finding_uid": "PHASE24-FND-" + _fingerprint(
                    asset["asset_uid"] + match["rule_id"]).upper(),
                "asset_uid": asset["asset_uid"], "category": match["category"],
                "data_type": match["title"], "classification": match["classification"],
                "method": match["method"], "rule_id": match["rule_id"], "version": 1,
                "confidence": match["confidence"],
                "evidence": json.dumps({"rule": match["title"], "source": source,
                                        "source_ref": source_ref}, ensure_ascii=False),
            })
    for item in _list(parsed.get("findings"), limits["findings"]):
        asset_name = _ref(item, "asset", "asset_uid")
        target = next((a for a in result_assets if a["name"] == asset_name or
                       a["asset_uid"] == asset_name), None)
        if not target:
            continue
        findings.append({
            "finding_uid": "PHASE24-FND-" + _fingerprint(
                target["asset_uid"] + _ref(item, "category", "data_type", default="manuell") +
                db.now()).upper(),
            "asset_uid": target["asset_uid"], "category": _ref(item, "category"),
            "data_type": _ref(item, "data_type", default="unbekannt"),
            "classification": _ref(item, "classification", default=target["classification"]),
            "method": "document", "rule_id": _ref(item, "rule_id", default="P24-DOCUMENT"),
            "version": 1, "confidence": int(item.get("confidence") or 50),
            "evidence": json.dumps(redact(item.get("evidence", ""), 500), ensure_ascii=False),
        })
    return {
        "inventory_uid": inventory_uid, "source": _clean(source, 60),
        "source_ref": redact(source_ref, 200), "doc_hash": doc_hash,
        "assets": result_assets[:int(cfg.get("data.assets.max", config.DATA_MAX_ASSETS))],
        "findings": findings[:limits["findings"]],
        "access_events": _list(parsed.get("access_events"), limits["access"]),
        "transfer_events": _list(parsed.get("transfer_events"), limits["transfers"]),
        "file_events": _list(parsed.get("file_events"), limits["findings"]),
        "db_servers": _list(parsed.get("db_servers"), 200),
        "db_activities": _list(parsed.get("db_activities"), limits["access"]),
        "insider_hints": _list(parsed.get("insider_hints"), 200),
        "owners": _list(parsed.get("owners"), 200),
        "sources": _list(parsed.get("sources"), 50),
        "note": "Nur lokale Metadaten; keine Dateiinhalte, keine aktive Discovery, kein Netzwerkzugriff",
    }


def _asset_map(con) -> dict[str, dict]:
    return {row["asset_uid"]: dict(row) for row in db.rows(con, "SELECT * FROM p24_assets")}


def _resolve_asset(parsed: dict, ref: str, mapping: dict[str, str]) -> str:
    if ref in mapping:
        return mapping[ref]
    for asset in parsed["assets"]:
        if asset["name"] == ref or asset["asset_uid"] == ref:
            return asset["asset_uid"]
    return ""


def _compute_baselines(con, events: list[dict]) -> None:
    buckets: dict[tuple[str, str], list[int]] = {}
    for event in events:
        user = _ref(event, "user_ref", default="unbekannt")
        channel = _ref(event, "channel", default="unbekannt")
        buckets.setdefault((user, channel), []).append(int(event.get("bytes") or 0))
    for (user, channel), values in buckets.items():
        uid = "PHASE24-BASE-" + _fingerprint(user + channel).upper()
        avg = sum(values) / len(values)
        con.execute(
            "INSERT INTO p24_behavior_baselines(baseline_uid,user_ref,channel,avg_bytes,avg_count,"
            "sample_size,window,computed_at) VALUES(?,?,?,?,?,?,?,?) "
            "ON CONFLICT(user_ref,channel) DO UPDATE SET avg_bytes=excluded.avg_bytes,"
            "avg_count=excluded.avg_count,sample_size=excluded.sample_size,"
            "computed_at=excluded.computed_at",
            (uid, user, channel, avg, len(values), len(values), "lokales Inventar", db.now()))


def _correlate(con, parsed: dict) -> dict:
    summary = {"ioc": 0, "compliance": 0, "identity": 0, "p11": 0}
    for asset in parsed["assets"]:
        uid = asset["asset_uid"]
        haystack = " ".join((asset["system_ref"], asset["location"], asset["source_ref"],
                             asset["name"])).lower()
        for ioc in db.rows(con, "SELECT id,type,value FROM iocs WHERE active=1"):
            value = str(ioc["value"] or "").lower()
            if len(value) >= 4 and value in haystack:
                con.execute(
                    "INSERT OR IGNORE INTO p24_ioc_links(link_uid,asset_uid,ioc_id,indicator,"
                    "indicator_type,source,confidence,created_at) VALUES(?,?,?,?,?,?,?,?)",
                    ("PHASE24-IOC-" + _fingerprint(uid + str(ioc["id"])).upper(), uid,
                     ioc["id"], redact(ioc["value"], 120), ioc["type"], "P7", 50, db.now()))
                summary["ioc"] += 1
        controls = {"secrets": "DSGVO-32", "personenbezogen": "DSGVO-32",
                    "gesundheit": "DSGVO-32", "finanziell": "DSGVO-32",
                    "oeffentlich": "DSGVO-5", "technisch": "ISO-8.9"}
        for finding in [f for f in parsed["findings"] if f["asset_uid"] == uid][:10]:
            code = controls.get(finding["category"], "DSGVO-32")
            exists = db.one(con, "SELECT id FROM compliance_controls WHERE code=?", (code,))
            con.execute(
                "INSERT OR IGNORE INTO p24_compliance_links(link_uid,asset_uid,control_id,source,"
                "status,created_at) VALUES(?,?,?,?,?,?)",
                ("PHASE24-CTL-" + _fingerprint(uid + code).upper(), uid, code, "P12",
                 "vorhanden" if exists else "kein Treffer", db.now()))
            summary["compliance"] += 1
        for event in [e for e in parsed["access_events"] + parsed["transfer_events"]
                      if _resolve_asset(parsed, _ref(e, "asset", "asset_uid"), {}) == uid][:5]:
            user = _ref(event, "user_ref", default="")
            identity = db.one(con, "SELECT * FROM p19_identities WHERE username=? ORDER BY id DESC LIMIT 1",
                              (user,))
            if identity:
                con.execute(
                    "INSERT OR IGNORE INTO p24_identity_links(link_uid,asset_uid,user_ref,"
                    "identity_uid,role,risk_level,source,created_at) VALUES(?,?,?,?,?,?,?,?)",
                    ("PHASE24-ID-" + _fingerprint(uid + user).upper(), uid, user,
                     identity["snapshot_uid"], identity["role"], identity["risk_level"],
                     "P19", db.now()))
                summary["identity"] += 1
        system_ref = asset["system_ref"]
        if system_ref and db.one(con, "SELECT id FROM assets WHERE id=?", (system_ref,)):
            try:
                from . import risk_engine
                result = risk_engine.assess_asset(con, system_ref)
                if "error" not in result:
                    risk_engine.persist_assessment(con, result, "system")
                    summary["p11"] += 1
            except Exception:
                pass
    return summary


def _insert_events(con, items: list[dict], kind: str) -> int:
    created = 0
    for item in items:
        if item.get("severity") not in ("high", "critical"):
            continue
        uid = "PHASE24-EVT-" + _fingerprint(item["uid"] + kind).upper()
        if db.one(con, "SELECT id FROM events WHERE event_uid=?", (uid,)):
            continue
        ts = str(item.get("ts") or db.now())[:40]
        event = {
            "event_uid": uid, "ts": ts, "source": "PHASE24-DATA", "source_type": "data",
            "target": redact(item.get("target", ""), 200), "severity": item["severity"],
            "event_type": "generic", "title": redact(item.get("title", ""), 200),
            "description": redact(item.get("description", ""), 800),
            "raw": json.dumps({"uid": item["uid"], "kind": kind}, ensure_ascii=False),
            "user_name": redact(item.get("user_ref", ""), 120),
            "host_name": redact(item.get("target", ""), 200),
        }
        con.execute(
            "INSERT INTO events(event_uid,ts,received_at,source,source_type,target,src_ip,dst_ip,"
            "dst_port,event_type,severity,title,description,raw,status,mitre,asset_id,is_demo,"
            "normalized_json,user_name,host_name,source_id,ingest_endpoint_id,collector_id,"
            "latency_ms,enrichment_status) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (uid, ts, db.now(), event["source"], event["source_type"], event["target"], "", "", "",
             "generic", event["severity"], event["title"], event["description"], event["raw"],
             "new", "T1041" if kind == "dlp" else "T1078", "", 0, event["raw"],
             event["user_name"], event["host_name"], "", "", "", 0, "enriched"))
        event_id = int(con.execute("SELECT last_insert_rowid()").fetchone()[0])
        row = db.one(con, "SELECT * FROM events WHERE id=?", (event_id,))
        alert_ids, _incident_id = detection.evaluate_event(con, row)
        try:
            from . import soar
            soar.evaluate(con, row, [], None)
        except Exception as exc:
            db.audit(con, "system", "data_soar_failed", "events", uid,
                     json.dumps({"error": redact(exc, 200)}, ensure_ascii=False), severity="warning")
        con.execute(
            "INSERT INTO p24_event_links(link_uid,dlp_event_uid,event_uid,event_id,alerts,created_at) "
            "VALUES(?,?,?,?,?,?)",
            ("PHASE24-LINK-" + _fingerprint(uid + item["uid"]).upper(), item["uid"], uid,
             event_id, json.dumps(alert_ids), db.now()))
        if event["severity"] == "critical" and not db.one(
                con, "SELECT id FROM p24_incident_links WHERE dlp_event_uid=?", (item["uid"],)):
            incident_id = detection.create_incident(
                con, row, [], title="P24 " + event["title"][:150], severity="critical",
                actor="system")
            con.execute(
                "INSERT INTO p24_incident_links(link_uid,asset_uid,dlp_event_uid,incident_id,source,"
                "created_at) VALUES(?,?,?,?,?,?)",
                ("PHASE24-INC-" + _fingerprint(item["uid"] + str(incident_id)).upper(),
                 item.get("asset_uid", ""), item["uid"], incident_id, "p24_event", db.now()))
        db.audit(con, "system", "data_event_created", "events", uid,
                 json.dumps({"alerts": alert_ids, "kind": kind}, ensure_ascii=False),
                 severity="warning")
        created += 1
    return created


def _baseline_bytes(con, user: str, channel: str) -> float:
    row = db.one(con, "SELECT avg_bytes FROM p24_behavior_baselines WHERE user_ref=? AND channel=?",
                 (user, channel))
    return float(row["avg_bytes"]) if row else 0.0


def _evaluate_policies(con, parsed: dict, mapping: dict[str, str]) -> list[dict]:
    results = []
    transfers = parsed["transfer_events"]
    access_counts: dict[str, int] = {}
    for event in parsed["access_events"]:
        user = _ref(event, "user_ref", default="unbekannt")
        access_counts[user] = access_counts.get(user, 0) + 1
    events: list[tuple[dict, str, str]] = []
    for event in transfers:
        events.append((event, "transfer", _ref(event, "channel", default="transfer")))
    for event in parsed["access_events"]:
        events.append((event, "access", _ref(event, "method", "channel", default="database")))
    for event in parsed["file_events"]:
        events.append((event, "file", _ref(event, "channel", default="endpoint")))
    for event in parsed["db_activities"]:
        events.append((event, "db", "database"))
    for event, kind, channel in events:
        asset_uid = _resolve_asset(parsed, _ref(event, "asset", "asset_uid"), mapping)
        asset = _asset_map(con).get(asset_uid, {})
        classification = str(event.get("classification") or asset.get("classification") or "unbekannt")
        destination_category = _ref(event, "destination_category", default="internal")
        if not destination_category in DESTINATION_CATEGORIES:
            destination_category = "unknown"
        user = _ref(event, "user_ref", default="unbekannt")
        bytes_value = int(event.get("bytes") or 0)
        rows_value = int(event.get("rows") or 0)
        for policy in db.rows(con, "SELECT * FROM p24_dlp_policies WHERE enabled=1 ORDER BY priority"):
            condition = _json(policy["condition"], {})
            channels = _json(policy["channels"], [])
            destinations = _json(policy["destination_categories"], [])
            hit = False
            if channel not in channels and channel not in ("database", "file") and \
                    policy["policy_id"] not in ("P24-DLP-004", "P24-DLP-005", "P24-DLP-010", "P24-DLP-011"):
                continue
            if kind == "access" and policy["policy_id"] in ("P24-DLP-001", "P24-DLP-003", "P24-DLP-007"):
                continue
            if destination_category not in destinations:
                continue
            min_rank = int(condition.get("min_classification_rank") or 0)
            if min_rank and CLASSIFICATION_RANK.get(classification, 0) < min_rank:
                continue
            if condition.get("classification") and classification != condition["classification"]:
                continue
            data_types = asset.get("data_types", "[]")
            if isinstance(data_types, str):
                data_types = _json(data_types, [])
            if condition.get("data_types") and not set(condition["data_types"]) & set(data_types):
                continue
            if condition.get("bytes_above_baseline"):
                baseline = _baseline_bytes(con, user, channel)
                if baseline <= 0 or bytes_value <= baseline * 1.5:
                    continue
            if condition.get("access_count") and access_counts.get(user, 0) < int(condition["access_count"]):
                continue
            if condition.get("permission_status") and \
                    _ref(event, "permission_status", default="unbekannt") != condition["permission_status"]:
                continue
            if condition.get("file_actions") and \
                    _ref(event, "action", default="unbekannt") not in condition["file_actions"]:
                continue
            if condition.get("min_rows") and rows_value < int(condition["min_rows"]):
                continue
            if condition.get("service_account") and not event.get("service_account") in (1, True, "true", "yes"):
                continue
            hit = True
            if not hit:
                continue
            uid = "PHASE24-DLP-" + _fingerprint(
                policy["policy_id"] + str(event.get("event_uid") or _canonical(event))).upper()
            if db.one(con, "SELECT id FROM p24_dlp_events WHERE event_uid=?", (uid,)):
                continue
            con.execute(
                "INSERT INTO p24_dlp_events(event_uid,policy_id,policy_version,rule_id,asset_uid,"
                "user_ref,classification,data_type,channel,destination,ts,bytes,severity,confidence,"
                "action,status,correlation_id,evidence_ref,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (uid, policy["policy_id"], policy["version"], policy["policy_id"], asset_uid,
                 user, classification, _ref(event, "data_type", default="unbekannt"), channel,
                 redact(_ref(event, "destination", default="unbekannt"), 200),
                 str(event.get("ts") or db.now())[:40], bytes_value, policy["severity"], 75,
                 policy["action"], "new", _ref(event, "correlation_id", default=""),
                 _ref(event, "event_uid", default=""), db.now()))
            results.append({
                "uid": uid, "asset_uid": asset_uid, "user_ref": user,
                "severity": policy["severity"], "target": redact(asset.get("name", channel), 200),
                "title": policy["title"][:150],
                "description": f"{policy['title']} – Kanal {channel}, Zielkategorie {destination_category}",
                "ts": str(event.get("ts") or db.now())[:40],
            })
    return results


def _exfiltration(con, parsed: dict, mapping: dict[str, str]) -> int:
    created = 0
    for event in parsed["transfer_events"]:
        user = _ref(event, "user_ref", default="unbekannt")
        channel = _ref(event, "channel", default="transfer")
        asset_uid = _resolve_asset(parsed, _ref(event, "asset", "asset_uid"), mapping)
        asset = _asset_map(con).get(asset_uid, {})
        classification = str(event.get("classification") or asset.get("classification") or "unbekannt")
        destination_category = _ref(event, "destination_category", default="unknown")
        baseline = _baseline_bytes(con, user, channel)
        score, reasons = 0, []
        if destination_category in ("external", "personal", "unknown"):
            score += 30
            reasons.append("Zielkategorie " + destination_category)
        if CLASSIFICATION_RANK.get(classification, 0) >= 2:
            score += 25
            reasons.append("sensible Klassifizierung")
        if baseline > 0 and int(event.get("bytes") or 0) > baseline * 1.5:
            score += 25
            reasons.append("Volumen über lokaler Baseline")
        if event.get("service_account") in (1, True, "true", "yes"):
            score += 10
            reasons.append("Service-Account")
        if score < 30:
            continue
        uid = "PHASE24-EXF-" + _fingerprint(str(event.get("event_uid") or _canonical(event))).upper()
        if db.one(con, "SELECT id FROM p24_exfiltration_findings WHERE finding_uid=?", (uid,)):
            continue
        level = "high" if score >= 70 else "medium" if score >= 50 else "low"
        con.execute(
            "INSERT INTO p24_exfiltration_findings(finding_uid,asset_uid,user_ref,kind,score,level,"
            "baseline,explanation,evidence_ref,status,review_status,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (uid, asset_uid, user, "transfer_pattern", score, level,
             json.dumps({"avg_bytes": baseline}), "; ".join(reasons) + " – menschliche Prüfung erforderlich",
             _ref(event, "event_uid", default=""), "open", "unreviewed", db.now()))
        created += 1
    return created


def _insider(con, parsed: dict, mapping: dict[str, str]) -> int:
    created = 0
    counts: dict[str, dict] = {}
    for event in parsed["access_events"] + parsed["file_actions" if "file_actions" in parsed else "file_events"]:
        user = _ref(event, "user_ref", default="unbekannt")
        entry = counts.setdefault(user, {"count": 0, "kinds": set()})
        entry["count"] += 1
        entry["kinds"].add(_ref(event, "method", "action", default="zugriff"))
    for hint in parsed["insider_hints"]:
        user = _ref(hint, "user_ref", default="unbekannt")
        entry = counts.setdefault(user, {"count": 0, "kinds": set()})
        entry["count"] += 1
        entry["kinds"].add(_ref(hint, "kind", default="hinweis"))
    for user, entry in counts.items():
        score = min(100, entry["count"] * 8)
        if score < 24 and not parsed["insider_hints"]:
            continue
        uid = "PHASE24-INS-" + _fingerprint(user + parsed["inventory_uid"]).upper()
        if db.one(con, "SELECT id FROM p24_insider_indicators WHERE indicator_uid=?", (uid,)):
            continue
        rationale = ("Technischer Hinweis aus lokalen Ereignissen; keine Bewertung der Person. "
                     f"{entry['count']} Ereignisse, Methoden: " +
                     ", ".join(sorted(entry["kinds"])[:5]))
        con.execute(
            "INSERT INTO p24_insider_indicators(indicator_uid,user_ref,kind,score,level,rationale,"
            "role_context,status,review_status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (uid, user, "behavior_pattern", score, "high" if score >= 70 else "medium",
             redact(rationale, 800), "unbekannt – Kontextprüfung erforderlich", "new",
             "unreviewed", db.now(), db.now()))
        created += 1
    return created


def import_inventory(con, source: str, source_ref: str, document: dict, reason: str,
                     actor, client_ip, actor_id=None) -> dict:
    if not str(reason or "").strip():
        raise ValueError("Begründung ist erforderlich")
    parsed = parse_inventory(document, source, source_ref, _settings(con))
    inventory_uid = parsed["inventory_uid"]
    if db.one(con, "SELECT id FROM p24_sources WHERE source_uid=?", (inventory_uid,)):
        raise ValueError("Dieses Inventar wurde bereits importiert")
    ts = db.now()
    connector_uid = ""
    connector = db.one(con, "SELECT connector_uid FROM p24_connectors ORDER BY id DESC LIMIT 1")
    if connector:
        connector_uid = connector["connector_uid"]
    con.execute(
        "INSERT INTO p24_sources(source_uid,name,kind,location,owner,scope,connector_uid,status,"
        "connection_status,classification,purpose,verified,enabled,created_at,updated_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (inventory_uid, _clean(source, 120), "lokales JSON-Inventar",
         redact(source_ref, 200), str(actor)[:120], "lokal", connector_uid,
         "prepared_unverified", "not_connected", "unbekannt", "lokale Analyse", 0, 0, ts, ts))
    for item in parsed["sources"] + parsed["owners"]:
        owner_uid = "PHASE24-OWN-" + _fingerprint(_ref(item, "name", "owner", "owner_uid")).upper()
        con.execute(
            "INSERT OR IGNORE INTO p24_owners(owner_uid,name,organization,role,contact_ref,"
            "responsibility,created_at) VALUES(?,?,?,?,?,?,?)",
            (owner_uid, redact(_ref(item, "name", "owner"), 120),
             redact(_ref(item, "organization", default="unbekannt"), 120),
             redact(_ref(item, "role", default="unbekannt"), 120),
             redact(_ref(item, "contact_ref", default=""), 120),
             redact(_ref(item, "responsibility", default="unbekannt"), 200), ts))
    mapping = {}
    for asset in parsed["assets"]:
        mapping[asset["name"]] = asset["asset_uid"]
        con.execute(
            "INSERT OR IGNORE INTO p24_assets(asset_uid,name,description,source_uid,source_type,"
            "location,system_ref,owner,organization,classification,criticality,purpose,access_control,"
            "encryption,public_access,size_bytes,attributes,tags,data_types,risk_score,risk_level,"
            "status,last_detected,inventory_uid,verified,created_at,updated_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (asset["asset_uid"], asset["name"], asset["description"], inventory_uid,
             asset["source_type"], asset["location"], asset["system_ref"], asset["owner"],
             asset["organization"], asset["classification"], asset["criticality"],
             asset["purpose"], asset["access_control"], asset["encryption"],
             asset["public_access"], asset["size_bytes"],
             json.dumps(asset["attributes"], ensure_ascii=False, sort_keys=True),
             json.dumps(asset["tags"], ensure_ascii=False),
             json.dumps(asset["data_types"], ensure_ascii=False),
             asset["risk_score"], asset["risk_level"], "discovered", ts, inventory_uid, 0, ts, ts))
    for finding in parsed["findings"]:
        con.execute(
            "INSERT OR IGNORE INTO p24_findings(finding_uid,asset_uid,category,data_type,"
            "classification,method,rule_id,rule_version,confidence,evidence,status,created_at,updated_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (finding["finding_uid"], finding["asset_uid"], finding["category"],
             finding["data_type"], finding["classification"], finding["method"],
             finding["rule_id"], finding["version"], finding["confidence"],
             finding["evidence"], "open", ts, ts))
    for event in parsed["access_events"]:
        uid = "PHASE24-ACC-" + _fingerprint(str(event.get("event_uid") or _canonical(event))).upper()
        con.execute(
            "INSERT OR IGNORE INTO p24_access_events(event_uid,asset_uid,source_uid,user_ref,"
            "service_account,method,ts,result,permission_status,bytes,origin,classification,"
            "correlation_id,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (uid, _resolve_asset(parsed, _ref(event, "asset", "asset_uid"), mapping), inventory_uid,
             _ref(event, "user_ref", default="unbekannt"),
             1 if event.get("service_account") in (1, True, "true", "yes") else 0,
             _ref(event, "method", default="unbekannt"), str(event.get("ts") or ts)[:40],
             _ref(event, "result", default="unbekannt"),
             _ref(event, "permission_status", default="unbekannt"), int(event.get("bytes") or 0),
             redact(_ref(event, "origin", default="unbekannt"), 200),
             _ref(event, "classification", default="unbekannt"),
             _ref(event, "correlation_id", default=""), ts))
    for event in parsed["transfer_events"]:
        uid = "PHASE24-TRF-" + _fingerprint(str(event.get("event_uid") or _canonical(event))).upper()
        con.execute(
            "INSERT OR IGNORE INTO p24_transfer_events(event_uid,asset_uid,source_uid,user_ref,"
            "channel,destination,destination_category,ts,bytes,classification,correlation_id,created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (uid, _resolve_asset(parsed, _ref(event, "asset", "asset_uid"), mapping), inventory_uid,
             _ref(event, "user_ref", default="unbekannt"),
             _ref(event, "channel", default="unbekannt"),
             redact(_ref(event, "destination", default="unbekannt"), 200),
             _ref(event, "destination_category", default="unknown"),
             str(event.get("ts") or ts)[:40], int(event.get("bytes") or 0),
             _ref(event, "classification", default="unbekannt"),
             _ref(event, "correlation_id", default=""), ts))
    for event in parsed["file_events"]:
        uid = "PHASE24-FILE-" + _fingerprint(str(event.get("event_uid") or _canonical(event))).upper()
        con.execute(
            "INSERT OR IGNORE INTO p24_file_events(event_uid,asset_uid,user_ref,action,"
            "path_redacted,ts,bytes,device_ref,classification,source_uid,created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (uid, _resolve_asset(parsed, _ref(event, "asset", "asset_uid"), mapping),
             _ref(event, "user_ref", default="unbekannt"),
             _ref(event, "action", default="unbekannt"),
             redact(_ref(event, "path", "path_redacted", default=""), 200),
             str(event.get("ts") or ts)[:40], int(event.get("bytes") or 0),
             redact(_ref(event, "device_ref", default="unbekannt"), 120),
             _ref(event, "classification", default="unbekannt"), inventory_uid, ts))
    for server in parsed["db_servers"]:
        uid = "PHASE24-DBS-" + _fingerprint(_ref(server, "name", "server_uid")).upper()
        con.execute(
            "INSERT OR IGNORE INTO p24_db_servers(server_uid,name,host_ref,db_type,environment,"
            "owner,criticality,encryption,backup_status,source_uid,verified,created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (uid, redact(_ref(server, "name"), 120), redact(_ref(server, "host_ref", default=""), 120),
             _ref(server, "db_type", default="unbekannt"),
             _ref(server, "environment", default="unbekannt"),
             redact(_ref(server, "owner", default="unbekannt"), 120),
             _ref(server, "criticality", default="unbekannt"),
             _ref(server, "encryption", default="unbekannt"),
             _ref(server, "backup_status", default="unbekannt"), inventory_uid, 0, ts))
    servers = {_ref(s, "name"): _ref(s, "server_uid", default="PHASE24-DBS-" +
                                     _fingerprint(_ref(s, "name")).upper())
               for s in parsed["db_servers"]}
    for event in parsed["db_activities"]:
        uid = "PHASE24-DBA-" + _fingerprint(str(event.get("event_uid") or _canonical(event))).upper()
        server_name = _ref(event, "server", "server_uid", default="")
        server_uid = servers.get(server_name, server_name)
        if server_uid and not db.one(con, "SELECT id FROM p24_db_servers WHERE server_uid=?", (server_uid,)):
            server_uid = ""
        con.execute(
            "INSERT OR IGNORE INTO p24_db_activities(event_uid,server_uid,database_name,schema_name,"
            "table_name,user_ref,action,rows,ts,result,source_uid,classification,created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (uid, server_uid, redact(_ref(event, "database", "database_name", default=""), 120),
             redact(_ref(event, "schema", "schema_name", default=""), 120),
             redact(_ref(event, "table", "table_name", default=""), 120),
             _ref(event, "user_ref", default="unbekannt"),
             _ref(event, "action", default="unbekannt"), int(event.get("rows") or 0),
             str(event.get("ts") or ts)[:40], _ref(event, "result", default="unbekannt"),
             inventory_uid, _ref(event, "classification", default="unbekannt"), ts))
    _compute_baselines(con, parsed["transfer_events"])
    correlations = _correlate(con, parsed)
    for asset in parsed["assets"]:
        uid = "PHASE24-RISK-" + _fingerprint(asset["asset_uid"] + inventory_uid).upper()
        p11 = db.one(con, "SELECT assessment_uid FROM risk_assessments WHERE asset_id=? "
                          "ORDER BY id DESC LIMIT 1", (asset["system_ref"],)) if asset["system_ref"] else None
        con.execute(
            "INSERT OR IGNORE INTO p24_risk_assessments(assessment_uid,asset_uid,score,level,factors,"
            "method,p11_link,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
            (uid, asset["asset_uid"], asset["risk_score"], asset["risk_level"],
             json.dumps(asset["risk_factors"], ensure_ascii=False), "p24_local_factors",
             p11["assessment_uid"] if p11 else "kein Treffer", str(actor)[:120], ts))
    dlp_events = _evaluate_policies(con, parsed, mapping)
    exfiltration = _exfiltration(con, parsed, mapping)
    insider = _insider(con, parsed, mapping)
    event_count = _insert_events(con, dlp_events, "dlp")
    audit_change(con, actor, client_ip, "data_inventory_imported", "p24_sources", inventory_uid,
                 {}, {"assets": len(parsed["assets"]), "findings": len(parsed["findings"]),
                      "dlp_events": len(dlp_events), "events": event_count,
                      "exfiltration": exfiltration, "insider": insider},
                 reason, actor_id=actor_id, object_uid=inventory_uid, severity="warning")
    return {
        "inventory_uid": inventory_uid, "source_uid": inventory_uid,
        "assets": len(parsed["assets"]), "findings": len(parsed["findings"]),
        "dlp_events": len(dlp_events), "soc_events": event_count,
        "exfiltration_findings": exfiltration, "insider_indicators": insider,
        "correlations": correlations, "note": parsed["note"],
    }


def inventories(con, limit: int = 200) -> dict:
    return _limited(con, "p24_sources", limit)


def overview(con) -> dict:
    def count(table: str, where: str = "") -> int:
        suffix = " WHERE " + where if where else ""
        return int(db.one(con, f"SELECT COUNT(*) n FROM {table}{suffix}")["n"])
    return {
        "assets": count("p24_assets"),
        "sensitive_assets": count("p24_assets", "classification IN ('confidential','restricted','personal')"),
        "open_findings": count("p24_findings", "status='open'"),
        "dlp_events": count("p24_dlp_events"),
        "open_dlp_events": count("p24_dlp_events", "status='new'"),
        "critical_dlp_events": count("p24_dlp_events", "severity='critical'"),
        "exfiltration_findings": count("p24_exfiltration_findings"),
        "insider_indicators": count("p24_insider_indicators"),
        "unreviewed_insider": count("p24_insider_indicators", "review_status='unreviewed'"),
        "risk_high": count("p24_assets", "risk_level IN ('high','critical')"),
        "pending_approvals": count("p24_response_actions", "status='pending_approval'"),
        "high_risk_reviews": count("p24_reviews", "decision='pending'"),
        "connectors_verified": count("p24_connectors", "verified=1"),
        "integrated_incidents": count("p24_incident_links"),
        "generated_at": db.now(),
        "note": "Technische Hinweise aus lokalen Daten; keine Inhaltsüberwachung, keine Beschuldigung",
    }


def assets(con, q: str = "", classification: str = "", min_risk: int = 0, limit: int = 200,
           offset: int = 0) -> dict:
    clauses, args = [], []
    if q:
        clauses.append("(LOWER(name) LIKE ? OR LOWER(location) LIKE ? OR LOWER(owner) LIKE ?)")
        args.extend([f"%{q.lower()}%"] * 3)
    if classification:
        clauses.append("classification=?")
        args.append(classification)
    if min_risk:
        clauses.append("risk_score>=?")
        args.append(min_risk)
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    total = int(db.one(con, f"SELECT COUNT(*) n FROM p24_assets{where}", tuple(args))["n"])
    rows = db.rows(con, f"SELECT * FROM p24_assets{where} ORDER BY risk_score DESC,id DESC LIMIT ? OFFSET ?",
                   tuple(args) + (limit, offset))
    items = []
    for row in rows:
        item = dict(row)
        for key in ("attributes", "tags", "data_types"):
            item[key] = _json(item[key], {} if key == "attributes" else [])
        items.append(item)
    return {"items": items, "total": total}


def asset_detail(con, asset_uid: str) -> dict:
    row = db.one(con, "SELECT * FROM p24_assets WHERE asset_uid=?", (asset_uid,))
    if not row:
        raise LookupError("Daten-Asset nicht gefunden")
    item = dict(row)
    for key in ("attributes", "tags", "data_types"):
        item[key] = _json(item[key], {} if key == "attributes" else [])
    result = {
        "asset": {k: v for k, v in item.items() if k not in ("description", "location", "system_ref")},
        "description": redact(item["description"], 400),
        "location": redact(item["location"], 200), "system_ref": redact(item["system_ref"], 200),
        "findings": _limited(con, "p24_findings", 200, "asset_uid=?", (asset_uid,))["items"],
        "risk": _limited(con, "p24_risk_assessments", 50, "asset_uid=?", (asset_uid,))["items"],
        "dlp_events": _limited(con, "p24_dlp_events", 200, "asset_uid=?", (asset_uid,))["items"],
        "iocs": _limited(con, "p24_ioc_links", 100, "asset_uid=?", (asset_uid,))["items"],
        "controls": _limited(con, "p24_compliance_links", 100, "asset_uid=?", (asset_uid,))["items"],
        "identities": _limited(con, "p24_identity_links", 100, "asset_uid=?", (asset_uid,))["items"],
        "incidents": _limited(con, "p24_incident_links", 100, "asset_uid=?", (asset_uid,))["items"],
    }
    return result


def discovery_events(con, limit: int = 200) -> dict:
    return _limited(con, "p24_discovery_events", limit)


def classifications(con, limit: int = 200) -> dict:
    return _limited(con, "p24_classifications", limit)


def classification_rules(con, limit: int = 200) -> dict:
    return _limited(con, "p24_classification_rules", limit)


def update_classification_rule(con, rule_uid: str, updates: dict, reason: str,
                               actor, client_ip, actor_id=None) -> dict:
    row = db.one(con, "SELECT * FROM p24_classification_rules WHERE rule_uid=?", (rule_uid,))
    if not row:
        raise LookupError("Klassifizierungsregel nicht gefunden")
    allowed = {"title", "classification", "confidence", "enabled", "category", "pattern"}
    changes = {}
    for key, value in (updates or {}).items():
        if key not in allowed:
            raise ValueError(f"Feld {key} ist nicht änderbar")
        if key == "enabled":
            value = 1 if value in (1, True, "true", "on", "1") else 0
        if key == "confidence":
            value = max(0, min(100, int(value)))
        changes[key] = str(value)[:500]
    if not changes:
        raise ValueError("Keine Änderung angegeben")
    sets = ",".join(f"{key}=?" for key in changes)
    con.execute(f"UPDATE p24_classification_rules SET {sets},version=version+1,updated_at=? "
                f"WHERE rule_uid=?", tuple(changes.values()) + (db.now(), rule_uid))
    audit_change(con, actor, client_ip, "data_classification_rule_updated",
                 "p24_classification_rules", rule_uid, dict(row), changes, reason,
                 actor_id=actor_id, object_uid=rule_uid)
    return dict(db.one(con, "SELECT * FROM p24_classification_rules WHERE rule_uid=?", (rule_uid,)))


def findings(con, status: str = "", limit: int = 200) -> dict:
    if status:
        return _limited(con, "p24_findings", limit, "status=?", (status,))
    return _limited(con, "p24_findings", limit)


def resolve_finding(con, finding_uid: str, status: str, reason: str,
                    actor, client_ip, actor_id=None) -> dict:
    row = db.one(con, "SELECT * FROM p24_findings WHERE finding_uid=?", (finding_uid,))
    if not row:
        raise LookupError("Finding nicht gefunden")
    if status not in ("open", "reviewed", "false_positive", "accepted"):
        raise ValueError("Unbekannter Finding-Status")
    con.execute("UPDATE p24_findings SET status=?,false_positive=?,reviewed_by=?,updated_at=? "
                "WHERE finding_uid=?",
                (status, 1 if status == "false_positive" else 0, str(actor)[:120], db.now(), finding_uid))
    audit_change(con, actor, client_ip, "data_finding_resolved", "p24_findings", finding_uid,
                 {"status": row["status"]}, {"status": status}, reason,
                 actor_id=actor_id, object_uid=finding_uid)
    return dict(db.one(con, "SELECT * FROM p24_findings WHERE finding_uid=?", (finding_uid,)))


def reviews(con, limit: int = 200) -> dict:
    return _limited(con, "p24_reviews", limit)


def create_review(con, asset_uid: str, finding_uid: str, reason: str,
                  actor, client_ip, actor_id=None) -> dict:
    asset = db.one(con, "SELECT * FROM p24_assets WHERE asset_uid=?", (asset_uid,))
    if not asset:
        raise LookupError("Daten-Asset nicht gefunden")
    uid = "PHASE24-REVIEW-" + _fingerprint(asset_uid + finding_uid + db.now()).upper()
    con.execute(
        "INSERT INTO p24_reviews(review_uid,finding_uid,asset_uid,decision,reviewer,reason,created_at) "
        "VALUES(?,?,?,?,?,?,?)",
        (uid, finding_uid, asset_uid, "pending", str(actor)[:120], redact(reason, 500), db.now()))
    audit_change(con, actor, client_ip, "data_review_created", "p24_reviews", uid, {},
                 {"asset_uid": asset_uid, "finding_uid": finding_uid, "decision": "pending"},
                 reason, actor_id=actor_id, object_uid=uid)
    return dict(db.one(con, "SELECT * FROM p24_reviews WHERE review_uid=?", (uid,)))


def decide_review(con, review_uid: str, decision: str, corrected_classification: str,
                  false_positive: bool, reason: str, actor, client_ip, actor_id=None) -> dict:
    row = db.one(con, "SELECT * FROM p24_reviews WHERE review_uid=?", (review_uid,))
    if not row:
        raise LookupError("Review nicht gefunden")
    if decision not in ("confirmed", "corrected", "rejected"):
        raise ValueError("Unbekannte Review-Entscheidung")
    if corrected_classification and corrected_classification not in CLASSIFICATION_RANK:
        raise ValueError("Unbekannte Klassifizierung")
    con.execute(
        "UPDATE p24_reviews SET decision=?,corrected_classification=?,false_positive=?,reviewer=?,"
        "exception_reason=? WHERE review_uid=?",
        (decision, corrected_classification, 1 if false_positive else 0, str(actor)[:120],
         redact(reason, 500), review_uid))
    if corrected_classification and row["asset_uid"]:
        con.execute("UPDATE p24_assets SET classification=?,updated_at=? WHERE asset_uid=?",
                    (corrected_classification, db.now(), row["asset_uid"]))
    audit_change(con, actor, client_ip, "data_review_decided", "p24_reviews", review_uid,
                 {"decision": row["decision"]}, {"decision": decision,
                 "corrected_classification": corrected_classification,
                 "false_positive": bool(false_positive)}, reason, actor_id=actor_id,
                 object_uid=review_uid, severity="warning")
    return dict(db.one(con, "SELECT * FROM p24_reviews WHERE review_uid=?", (review_uid,)))


def dlp_policies(con, limit: int = 200) -> dict:
    items = _limited(con, "p24_dlp_policies", limit)["items"]
    for item in items:
        for key in ("channels", "destination_categories", "condition"):
            item[key] = _json(item[key], {} if key == "condition" else [])
    return {"items": items, "note": "Policies laufen im Testmodus; keine produktive Blockierung"}


def policy_versions(con, policy_id: str = "", limit: int = 200) -> dict:
    if policy_id:
        return _limited(con, "p24_policy_versions", limit, "policy_id=?", (policy_id,))
    return _limited(con, "p24_policy_versions", limit)


def policy_history(con, policy_id: str = "", limit: int = 200) -> dict:
    if policy_id:
        return _limited(con, "p24_policy_history", limit, "policy_id=?", (policy_id,))
    return _limited(con, "p24_policy_history", limit)


def create_policy(con, policy_id: str, title: str, classification: str, channels: list,
                  destination_categories: list, condition: dict, action: str, severity: str,
                  reason: str, actor, client_ip, actor_id=None) -> dict:
    policy_id = _clean(policy_id, 80).upper()
    if not policy_id.startswith("P24-"):
        raise ValueError("Policy-ID muss mit P24- beginnen")
    if db.one(con, "SELECT id FROM p24_dlp_policies WHERE policy_id=?", (policy_id,)):
        raise ValueError("Policy-ID existiert bereits")
    if classification not in CLASSIFICATION_RANK:
        raise ValueError("Unbekannte Klassifizierung")
    if action not in ("alert", "review", "log"):
        raise ValueError("Nur Hinweis-, Prüf- und Protokollaktionen sind erlaubt")
    if severity not in ("low", "medium", "high", "critical"):
        raise ValueError("Unbekannte Severity")
    snapshot = {"policy_id": policy_id, "title": _clean(title, 200),
                "classification": classification, "channels": channels,
                "destination_categories": destination_categories, "condition": condition,
                "action": action, "severity": severity, "mode": "test"}
    uid = "PHASE24-POL-" + _fingerprint(policy_id).upper()
    con.execute(
        "INSERT INTO p24_dlp_policies(policy_uid,policy_id,version,title,description,classification,"
        "channels,destination_categories,condition,action,severity,priority,enabled,mode,owner,"
        "created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (uid, policy_id, 1, snapshot["title"], redact(reason, 400), classification,
         json.dumps(channels), json.dumps(destination_categories),
         json.dumps(condition, ensure_ascii=False, sort_keys=True), action, severity, 100, 1,
         "test", str(actor)[:120], str(actor)[:120], db.now(), db.now()))
    con.execute("INSERT INTO p24_policy_versions(policy_id,version,snapshot,changed_by,reason,created_at) "
                "VALUES(?,?,?,?,?,?)", (policy_id, 1, json.dumps(snapshot, ensure_ascii=False, sort_keys=True),
                                       str(actor)[:120], redact(reason, 500), db.now()))
    audit_change(con, actor, client_ip, "data_policy_created", "p24_dlp_policies", uid, {},
                 snapshot, reason, actor_id=actor_id, object_uid=uid, severity="warning")
    return dict(db.one(con, "SELECT * FROM p24_dlp_policies WHERE policy_uid=?", (uid,)))


def update_policy(con, policy_id: str, updates: dict, reason: str,
                  actor, client_ip, actor_id=None) -> dict:
    row = db.one(con, "SELECT * FROM p24_dlp_policies WHERE policy_id=?", (policy_id,))
    if not row:
        raise LookupError("Policy nicht gefunden")
    allowed = {"title", "description", "classification", "channels", "destination_categories",
               "condition", "action", "severity", "priority", "enabled"}
    changes = {}
    for key, value in (updates or {}).items():
        if key not in allowed:
            raise ValueError(f"Feld {key} ist nicht änderbar")
        if key == "enabled":
            value = 1 if value in (1, True, "true", "on", "1") else 0
        if key == "priority":
            value = max(1, min(1000, int(value)))
        if isinstance(value, (list, dict)):
            value = json.dumps(value, ensure_ascii=False, sort_keys=True)
        changes[key] = str(value)[:2000] if isinstance(value, str) else value
    if not changes:
        raise ValueError("Keine Änderung angegeben")
    version = int(row["version"]) + 1
    old = dict(row)
    sets = ",".join(f"{key}=?" for key in changes)
    con.execute(f"UPDATE p24_dlp_policies SET {sets},version=?,updated_at=? WHERE policy_id=?",
                tuple(changes.values()) + (version, db.now(), policy_id))
    snapshot = {**old, **changes, "version": version}
    con.execute("INSERT INTO p24_policy_versions(policy_id,version,snapshot,changed_by,reason,created_at) "
                "VALUES(?,?,?,?,?,?)", (policy_id, version, json.dumps(snapshot, ensure_ascii=False,
                sort_keys=True, default=str), str(actor)[:120], redact(reason, 500), db.now()))
    con.execute("INSERT INTO p24_policy_history(policy_id,action,actor,detail,reason,created_at) "
                "VALUES(?,?,?,?,?,?)", (policy_id, "updated", str(actor)[:120],
                json.dumps(changes, ensure_ascii=False, default=str), redact(reason, 500), db.now()))
    audit_change(con, actor, client_ip, "data_policy_updated", "p24_dlp_policies",
                 row["policy_uid"], {"version": old["version"], **old},
                 {"version": version, **changes}, reason, actor_id=actor_id,
                 object_uid=row["policy_uid"], severity="warning")
    return dict(db.one(con, "SELECT * FROM p24_dlp_policies WHERE policy_id=?", (policy_id,)))


def policy_exceptions(con, limit: int = 200) -> dict:
    return _limited(con, "p24_policy_exceptions", limit)


def create_exception(con, policy_id: str, asset_uid: str, user_ref: str, expires_at: str,
                     reason: str, actor, client_ip, actor_id=None) -> dict:
    if not db.one(con, "SELECT id FROM p24_dlp_policies WHERE policy_id=?", (policy_id,)):
        raise LookupError("Policy nicht gefunden")
    uid = "PHASE24-EXC-" + _fingerprint(policy_id + asset_uid + user_ref + db.now()).upper()
    con.execute(
        "INSERT INTO p24_policy_exceptions(exception_uid,policy_id,asset_uid,user_ref,reason,owner,"
        "expires_at,status,created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        (uid, policy_id, asset_uid, redact(user_ref, 120), redact(reason, 500), str(actor)[:120],
         _clean(expires_at, 40), "active", str(actor)[:120], db.now(), db.now()))
    audit_change(con, actor, client_ip, "data_policy_exception_created", "p24_policy_exceptions",
                 uid, {}, {"policy_id": policy_id, "asset_uid": asset_uid,
                 "user_ref": redact(user_ref, 120)}, reason, actor_id=actor_id,
                 object_uid=uid, severity="warning")
    return dict(db.one(con, "SELECT * FROM p24_policy_exceptions WHERE exception_uid=?", (uid,)))


def decide_exception(con, exception_uid: str, status: str, reason: str,
                     actor, client_ip, actor_id=None) -> dict:
    row = db.one(con, "SELECT * FROM p24_policy_exceptions WHERE exception_uid=?", (exception_uid,))
    if not row:
        raise LookupError("Ausnahme nicht gefunden")
    if status not in ("active", "expired", "revoked"):
        raise ValueError("Unbekannter Ausnahmestatus")
    con.execute("UPDATE p24_policy_exceptions SET status=?,updated_at=? WHERE exception_uid=?",
                (status, db.now(), exception_uid))
    audit_change(con, actor, client_ip, "data_policy_exception_decided", "p24_policy_exceptions",
                 exception_uid, {"status": row["status"]}, {"status": status}, reason,
                 actor_id=actor_id, object_uid=exception_uid, severity="warning")
    return dict(db.one(con, "SELECT * FROM p24_policy_exceptions WHERE exception_uid=?", (exception_uid,)))


def dlp_events(con, status: str = "", severity: str = "", channel: str = "", limit: int = 200) -> dict:
    clauses, args = [], []
    if status:
        clauses.append("status=?")
        args.append(status)
    if severity:
        clauses.append("severity=?")
        args.append(severity)
    if channel:
        clauses.append("channel=?")
        args.append(channel)
    return _limited(con, "p24_dlp_events", limit, " AND ".join(clauses), tuple(args))


def update_dlp_event(con, event_uid: str, status: str, reason: str,
                     actor, client_ip, actor_id=None) -> dict:
    row = db.one(con, "SELECT * FROM p24_dlp_events WHERE event_uid=?", (event_uid,))
    if not row:
        raise LookupError("DLP-Ereignis nicht gefunden")
    if status not in ("new", "in_review", "closed", "false_positive", "escalated"):
        raise ValueError("Unbekannter Ereignisstatus")
    con.execute("UPDATE p24_dlp_events SET status=? WHERE event_uid=?", (status, event_uid))
    audit_change(con, actor, client_ip, "data_dlp_event_updated", "p24_dlp_events", event_uid,
                 {"status": row["status"]}, {"status": status}, reason,
                 actor_id=actor_id, object_uid=event_uid)
    return dict(db.one(con, "SELECT * FROM p24_dlp_events WHERE event_uid=?", (event_uid,)))


def exfiltration_findings(con, limit: int = 200) -> dict:
    return _limited(con, "p24_exfiltration_findings", limit)


def review_exfiltration(con, finding_uid: str, review_status: str, reason: str,
                        actor, client_ip, actor_id=None) -> dict:
    row = db.one(con, "SELECT * FROM p24_exfiltration_findings WHERE finding_uid=?", (finding_uid,))
    if not row:
        raise LookupError("Exfiltrationshinweis nicht gefunden")
    if review_status not in ("unreviewed", "reviewed", "false_positive"):
        raise ValueError("Unbekannter Prüfstatus")
    con.execute("UPDATE p24_exfiltration_findings SET review_status=?,status=? WHERE finding_uid=?",
                (review_status, "closed" if review_status == "reviewed" else "open", finding_uid))
    audit_change(con, actor, client_ip, "data_exfiltration_reviewed", "p24_exfiltration_findings",
                 finding_uid, {"review_status": row["review_status"]},
                 {"review_status": review_status}, reason, actor_id=actor_id,
                 object_uid=finding_uid, severity="warning")
    return dict(db.one(con, "SELECT * FROM p24_exfiltration_findings WHERE finding_uid=?", (finding_uid,)))


def insider_indicators(con, limit: int = 200) -> dict:
    items = _limited(con, "p24_insider_indicators", limit)["items"]
    for item in items:
        item["note"] = "Technischer Hinweis, keine Beschuldigung; Bewertung ausschließlich durch Menschen"
    return {"items": items, "note": items[0]["note"] if items else
            "Technische Hinweise erfordern menschliche Prüfung im Kontext"}


def review_insider(con, indicator_uid: str, review_status: str, review_note: str, reason: str,
                   actor, client_ip, actor_id=None) -> dict:
    row = db.one(con, "SELECT * FROM p24_insider_indicators WHERE indicator_uid=?", (indicator_uid,))
    if not row:
        raise LookupError("Insider-Hinweis nicht gefunden")
    if review_status not in ("unreviewed", "in_review", "reviewed", "false_positive"):
        raise ValueError("Unbekannter Prüfstatus")
    con.execute("UPDATE p24_insider_indicators SET review_status=?,reviewer=?,review_note=?,"
                "updated_at=? WHERE indicator_uid=?",
                (review_status, str(actor)[:120], redact(review_note, 800), db.now(), indicator_uid))
    audit_change(con, actor, client_ip, "data_insider_reviewed", "p24_insider_indicators",
                 indicator_uid, {"review_status": row["review_status"]},
                 {"review_status": review_status, "review_note": redact(review_note, 800)},
                 reason, actor_id=actor_id, object_uid=indicator_uid, severity="warning")
    return dict(db.one(con, "SELECT * FROM p24_insider_indicators WHERE indicator_uid=?", (indicator_uid,)))


def access_events(con, limit: int = 200) -> dict:
    return _limited(con, "p24_access_events", limit)


def transfer_events(con, limit: int = 200) -> dict:
    return _limited(con, "p24_transfer_events", limit)


def file_events(con, limit: int = 200) -> dict:
    return _limited(con, "p24_file_events", limit)


def db_servers(con, limit: int = 200) -> dict:
    return _limited(con, "p24_db_servers", limit)


def db_activities(con, limit: int = 200) -> dict:
    return _limited(con, "p24_db_activities", limit)


def baselines(con, limit: int = 200) -> dict:
    return _limited(con, "p24_behavior_baselines", limit)


def risk(con, limit: int = 200) -> dict:
    return _limited(con, "p24_risk_assessments", limit)


def correlations(con, limit: int = 200) -> dict:
    return {
        "iocs": _limited(con, "p24_ioc_links", limit)["items"],
        "controls": _limited(con, "p24_compliance_links", limit)["items"],
        "identities": _limited(con, "p24_identity_links", limit)["items"],
        "incidents": _limited(con, "p24_incident_links", limit)["items"],
        "events": _limited(con, "p24_event_links", limit)["items"],
        "note": "Verknüpfungen nur bei echten Treffern in P7/P11/P12/P19/P4/P6",
    }


def incidents(con, limit: int = 200) -> dict:
    items = []
    for link in db.rows(con, "SELECT * FROM p24_incident_links ORDER BY id DESC LIMIT ?", (limit,)):
        incident = db.one(con, "SELECT incident_uid,title,severity,status,created_at FROM incidents "
                               "WHERE id=?", (link["incident_id"],))
        if incident:
            items.append({**dict(link), **dict(incident)})
    return {"items": items, "note": "P6-Incidents aus P24-Ereignissen; keine zweite Incident-Engine"}


def investigations(con, limit: int = 200) -> dict:
    return _limited(con, "p24_investigations", limit)


def investigation_steps(con, investigation_uid: str = "", limit: int = 200) -> dict:
    if investigation_uid:
        return _limited(con, "p24_investigation_events", limit, "investigation_uid=?", (investigation_uid,))
    return _limited(con, "p24_investigation_events", limit)


def create_investigation(con, title: str, asset_uid: str, dlp_event_uid: str, user_ref: str,
                         reason: str, actor, client_ip, actor_id=None) -> dict:
    if asset_uid and not db.one(con, "SELECT id FROM p24_assets WHERE asset_uid=?", (asset_uid,)):
        raise LookupError("Daten-Asset nicht gefunden")
    if dlp_event_uid and not db.one(con, "SELECT id FROM p24_dlp_events WHERE event_uid=?", (dlp_event_uid,)):
        raise LookupError("DLP-Ereignis nicht gefunden")
    incident_id = None
    link = db.one(con, "SELECT incident_id FROM p24_incident_links WHERE dlp_event_uid=? "
                       "ORDER BY id DESC LIMIT 1", (dlp_event_uid,)) if dlp_event_uid else None
    if link:
        incident_id = link["incident_id"]
    uid = "PHASE24-INV-" + _fingerprint(title + db.now()).upper()
    con.execute(
        "INSERT INTO p24_investigations(investigation_uid,title,incident_id,asset_uid,user_ref,"
        "status,summary,owner,created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        (uid, redact(title, 200), incident_id, asset_uid, redact(user_ref, 120), "open",
         "Lokale Datenuntersuchung ohne Inhaltsüberwachung", str(actor)[:120],
         str(actor)[:120], db.now(), db.now()))
    con.execute("INSERT INTO p24_investigation_events(investigation_uid,step,note,actor,created_at) "
                "VALUES(?,?,?,?,?)", (uid, "created", redact(reason, 500), str(actor)[:120], db.now()))
    audit_change(con, actor, client_ip, "data_investigation_created", "p24_investigations", uid,
                 {}, {"title": redact(title, 200), "incident_id": incident_id}, reason,
                 actor_id=actor_id, object_uid=uid)
    return dict(db.one(con, "SELECT * FROM p24_investigations WHERE investigation_uid=?", (uid,)))


def update_investigation(con, investigation_uid: str, status: str, summary: str, note: str,
                         reason: str, actor, client_ip, actor_id=None) -> dict:
    row = db.one(con, "SELECT * FROM p24_investigations WHERE investigation_uid=?", (investigation_uid,))
    if not row:
        raise LookupError("Untersuchung nicht gefunden")
    if status not in ("open", "in_progress", "closed"):
        raise ValueError("Unbekannter Untersuchungsstatus")
    con.execute("UPDATE p24_investigations SET status=?,summary=?,updated_at=? "
                "WHERE investigation_uid=?",
                (status, redact(summary, 1000), db.now(), investigation_uid))
    con.execute("INSERT INTO p24_investigation_events(investigation_uid,step,note,actor,created_at) "
                "VALUES(?,?,?,?,?)", (investigation_uid, status, redact(note, 500),
                                     str(actor)[:120], db.now()))
    audit_change(con, actor, client_ip, "data_investigation_updated", "p24_investigations",
                 investigation_uid, {"status": row["status"], "summary": row["summary"]},
                 {"status": status, "summary": redact(summary, 1000)}, reason,
                 actor_id=actor_id, object_uid=investigation_uid)
    return dict(db.one(con, "SELECT * FROM p24_investigations WHERE investigation_uid=?", (investigation_uid,)))


def evidence(con, limit: int = 200) -> dict:
    return _limited(con, "p24_evidence", limit)


def acquire_evidence(con, investigation_uid: str, dlp_event_uid: str, kind: str,
                     p17_case_uid: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    investigation = db.one(con, "SELECT * FROM p24_investigations WHERE investigation_uid=?",
                           (investigation_uid,))
    if not investigation:
        raise LookupError("Untersuchung nicht gefunden")
    if kind not in ("metadata", "indicator", "risk", "decision", "link"):
        raise ValueError("Unbekannte Beweisart; Dateiinhalte werden nicht erhoben")
    dlp = db.one(con, "SELECT * FROM p24_dlp_events WHERE event_uid=?", (dlp_event_uid,)) \
        if dlp_event_uid else None
    if dlp_event_uid and not dlp:
        raise LookupError("DLP-Ereignis nicht gefunden")
    p17_evidence_uid = ""
    p17_case = ""
    if p17_case_uid:
        case = db.one(con, "SELECT case_uid FROM p17_cases WHERE case_uid=?", (p17_case_uid,))
        if not case:
            raise LookupError("P17-Fall nicht gefunden")
        p17_case = case["case_uid"]
        link = db.one(con, "SELECT event_uid FROM p24_event_links WHERE dlp_event_uid=? "
                           "ORDER BY id DESC LIMIT 1", (dlp_event_uid,)) if dlp_event_uid else None
        if link:
            try:
                from . import forensics
                acquired = forensics.acquire_record(
                    con, p17_case, "event", link["event_uid"], reason, actor, client_ip, actor_id)
                p17_evidence_uid = acquired["evidence_uid"]
            except (LookupError, ValueError):
                p17_evidence_uid = ""
    metadata = {
        "investigation_uid": investigation_uid,
        "dlp_event_uid": dlp_event_uid,
        "classification": dlp["classification"] if dlp else "unbekannt",
        "policy_id": dlp["policy_id"] if dlp else "",
        "channel": dlp["channel"] if dlp else "unbekannt",
        "note": "Nur Metadaten und kanonischer Hash; keine Dateiinhalte",
    }
    digest = _canonical(metadata)
    uid = "PHASE24-EVD-" + _fingerprint(investigation_uid + dlp_event_uid + kind + digest).upper()
    if db.one(con, "SELECT id FROM p24_evidence WHERE evidence_uid=?", (uid,)):
        raise ValueError("Beweis mit identischen Metadaten wurde bereits gesichert")
    con.execute(
        "INSERT INTO p24_evidence(evidence_uid,investigation_uid,dlp_event_uid,asset_uid,kind,"
        "hash_sha256,metadata,p17_case_uid,p17_evidence_uid,acquired_by,acquired_at,integrity,created_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (uid, investigation_uid, dlp_event_uid, dlp["asset_uid"] if dlp else "",
         kind, digest, json.dumps(metadata, ensure_ascii=False, sort_keys=True), p17_case,
         p17_evidence_uid, str(actor)[:120], db.now(), "verified_local", db.now()))
    audit_change(con, actor, client_ip, "data_evidence_acquired", "p24_evidence", uid, {},
                 {"kind": kind, "p17_case_uid": p17_case, "p17_evidence_uid": p17_evidence_uid},
                 reason, actor_id=actor_id, object_uid=uid, severity="warning")
    return dict(db.one(con, "SELECT * FROM p24_evidence WHERE evidence_uid=?", (uid,)))


def response_actions(con, limit: int = 200) -> dict:
    return _limited(con, "p24_response_actions", limit)


def approvals(con, limit: int = 200) -> dict:
    return _limited(con, "p24_approvals", limit)


def create_response(con, asset_uid: str, dlp_event_uid: str, kind: str, target: str,
                    dry_run: bool, reason: str, actor, client_ip, actor_id=None) -> dict:
    if not dry_run or config.DATA_RESPONSE_PRODUCTION_ENABLED:
        raise ValueError("Nur lokale Dry-Runs erlaubt; produktive Blockierung ist deaktiviert")
    if kind not in RESPONSE_KINDS:
        raise ValueError("Unbekannte Response-Aktion")
    if asset_uid and not db.one(con, "SELECT id FROM p24_assets WHERE asset_uid=?", (asset_uid,)):
        raise LookupError("Daten-Asset nicht gefunden")
    uid = "PHASE24-ACT-" + _fingerprint(asset_uid + dlp_event_uid + kind + db.now()).upper()
    detail = ("Lokaler Dry-Run; keine Blockierung, keine Kontosperrung, keine Änderung an "
              "E-Mail, Web, Cloud, Datenbank oder Endgerät")
    con.execute(
        "INSERT INTO p24_response_actions(action_uid,asset_uid,dlp_event_uid,kind,target,dry_run,"
        "status,requester,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
        (uid, asset_uid, dlp_event_uid, kind, redact(target, 250), 1, "pending_approval",
         str(actor)[:120], db.now(), db.now()))
    audit_change(con, actor, client_ip, "data_response_created", "p24_response_actions", uid, {},
                 {"kind": kind, "target": redact(target, 250), "dry_run": True,
                  "status": "pending_approval"}, reason, actor_id=actor_id,
                 object_uid=uid, severity="warning")
    return dict(db.one(con, "SELECT * FROM p24_response_actions WHERE action_uid=?", (uid,)))


def approve_response(con, action_uid: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    row = db.one(con, "SELECT * FROM p24_response_actions WHERE action_uid=?", (action_uid,))
    if not row:
        raise LookupError("Response-Aktion nicht gefunden")
    if row["status"] != "pending_approval":
        raise ValueError("Aktion ist nicht mehr freigabepflichtig")
    if str(actor)[:120] == row["requester"]:
        raise ValueError("Vier-Augen-Prinzip: Antragsteller darf nicht selbst freigeben")
    existing = _limited(con, "p24_approvals", 100, "action_uid=?", (action_uid,))["items"]
    if any(a["approver"] == str(actor)[:120] for a in existing):
        raise ValueError("Freigabe durch diesen Benutzer liegt bereits vor")
    con.execute("INSERT INTO p24_approvals(action_uid,approver,actor_id,decision,reason,created_at) "
                "VALUES(?,?,?,?,?,?)",
                (action_uid, str(actor)[:120], actor_id, "approved", redact(reason, 500), db.now()))
    approvals_count = len(existing) + 1
    required = max(2, int(config.DATA_REQUIRED_APPROVALS))
    status = "approved_manual" if approvals_count >= required else "pending_approval"
    con.execute("UPDATE p24_response_actions SET status=?,updated_at=? WHERE action_uid=?",
                (status, db.now(), action_uid))
    audit_change(con, actor, client_ip, "data_response_approved", "p24_response_actions",
                 action_uid, {"status": row["status"], "approvals": len(existing)},
                 {"status": status, "approvals": approvals_count, "approver": str(actor)[:120]},
                 reason, actor_id=actor_id, object_uid=action_uid, severity="warning")
    return {"action": dict(db.one(con, "SELECT * FROM p24_response_actions WHERE action_uid=?",
                                  (action_uid,))),
            "approvals": approvals_count, "status": status,
            "note": "Freigabe dokumentiert; Umsetzung ausschließlich manuell durch berechtigte Operatoren"}


def ai_analyses(con, limit: int = 200) -> dict:
    return _limited(con, "p24_ai_analyses", limit)


def ai_data_analysis(con, asset_uid: str, question: str, reason: str,
                     actor, client_ip, actor_id=None) -> dict:
    """Lokale, deterministische P13-gestützte Empfehlung ohne externe KI-Aufrufe."""
    detail = asset_detail(con, asset_uid)
    text = _clean(question, 1000)
    if not text:
        raise ValueError("Frage ist erforderlich")
    if not str(reason or "").strip():
        raise ValueError("Begründung ist erforderlich")
    flags = ai.check_injection(text)
    if flags:
        ai.record_injection(con, "p24_data_analyst", flags, "block", detail=text[:300],
                            actor=str(actor)[:120])
        con.commit()
        raise ValueError("Prompt-Injection erkannt; Analyse abgelehnt und auditiert")
    asset = detail["asset"]
    findings = detail["findings"]
    high = [f for f in findings if f["confidence"] >= 80]
    citations = [{"source_module": "P24 Intruments/Findings", "source_ref": f["finding_uid"],
                  "snippet": redact(f["data_type"], 200)} for f in high[:10]]
    for risk in detail["risk"][:3]:
        citations.append({"source_module": "P24 Risk", "source_ref": risk["assessment_uid"],
                          "snippet": redact(risk["level"], 80)})
    answer = (
        f"Lokale Empfehlung für {redact(asset['name'], 120)}: Klassifizierung "
        f"{asset['classification']}, Risiko {asset['risk_level']} ({asset['risk_score']}/100), "
        f"{len(high)} hochkonfidente Klassifizierungstreffer. "
        "Prüfen Sie Owner, Zweckbindung und Zugriffsberechtigungen manuell. "
        "Keine automatisierte Beschuldigung und keine produktive Blockierung."
    )
    uid = "PHASE24-AI-" + _fingerprint(asset_uid + text + db.now()).upper()
    con.execute(
        "INSERT INTO p24_ai_analyses(analysis_uid,asset_uid,question,answer,citations,mode,"
        "provider_status,injection_flags,actor,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
        (uid, asset_uid, redact(text, 1000), redact(answer, 1500),
         json.dumps(citations, ensure_ascii=False), "local_deterministic",
         "no_external_provider", json.dumps(flags), str(actor)[:120], db.now()))
    audit_change(con, actor, client_ip, "data_ai_analysis_created", "p24_ai_analyses", uid, {},
                 {"asset_uid": asset_uid, "mode": "local_deterministic", "citations": len(citations)},
                 reason, actor_id=actor_id, object_uid=uid, severity="warning")
    return {"analysis_uid": uid, "answer": answer, "citations": citations,
            "mode": "local_deterministic", "provider_status": "no_external_provider",
            "injection_flags": flags, "note": "Empfehlung, keine automatisierte Entscheidung"}


RETENTION_TABLES = {
    "p24_findings", "p24_dlp_events", "p24_access_events", "p24_transfer_events",
    "p24_file_events", "p24_db_activities", "p24_insider_indicators",
    "p24_exfiltration_findings", "p24_ai_analyses", "p24_audit_events", "p24_investigations",
}


def retention_policies(con, limit: int = 200) -> dict:
    return _limited(con, "p24_retention_policies", limit)


def retention_runs(con, limit: int = 200) -> dict:
    return _limited(con, "p24_retention_runs", limit)


def create_retention_policy(con, name: str, table_name: str, retention_days: int,
                            reason: str, actor, client_ip, actor_id=None) -> dict:
    if table_name not in RETENTION_TABLES:
        raise ValueError("Tabelle ist nicht für die documentierte Aufbewahrung freigegeben")
    days = int(retention_days)
    if days < 1 or days > 36500:
        raise ValueError("Aufbewahrungsdauer muss zwischen 1 und 36500 Tagen liegen")
    uid = "PHASE24-RET-" + _fingerprint(name + table_name).upper()
    if db.one(con, "SELECT id FROM p24_retention_policies WHERE policy_uid=?", (uid,)):
        raise ValueError("Aufbewahrungsrichtlinie existiert bereits")
    con.execute(
        "INSERT INTO p24_retention_policies(policy_uid,name,table_name,retention_days,owner,status,"
        "reason,created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
        (uid, redact(name, 200), table_name, days, str(actor)[:120], "active",
         redact(reason, 500), str(actor)[:120], db.now(), db.now()))
    audit_change(con, actor, client_ip, "data_retention_policy_created", "p24_retention_policies",
                 uid, {}, {"name": redact(name, 200), "table_name": table_name,
                 "retention_days": days}, reason, actor_id=actor_id, object_uid=uid)
    return dict(db.one(con, "SELECT * FROM p24_retention_policies WHERE policy_uid=?", (uid,)))


def run_retention(con, policy_uid: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    policy = db.one(con, "SELECT * FROM p24_retention_policies WHERE policy_uid=?", (policy_uid,))
    if not policy:
        raise LookupError("Aufbewahrungsrichtlinie nicht gefunden")
    cutoff = (datetime.now(timezone.utc) - timedelta(days=int(policy["retention_days"]))).isoformat()
    candidates = int(db.one(
        con, f"SELECT COUNT(*) n FROM {policy['table_name']} WHERE created_at<?", (cutoff,))["n"])
    uid = "PHASE24-RETRUN-" + _fingerprint(policy_uid + db.now()).upper()
    con.execute(
        "INSERT INTO p24_retention_runs(run_uid,policy_uid,candidates,deleted,status,actor,reason,"
        "created_at) VALUES(?,?,?,?,?,?,?,?)",
        (uid, policy_uid, candidates, 0, "documented", str(actor)[:120], redact(reason, 500), db.now()))
    audit_change(con, actor, client_ip, "data_retention_documented", "p24_retention_runs", uid, {},
                 {"policy_uid": policy_uid, "candidates": candidates, "deleted": 0},
                 reason, actor_id=actor_id, object_uid=uid, severity="warning")
    return {"run_uid": uid, "policy_uid": policy_uid, "candidates": candidates, "deleted": 0,
            "status": "documented",
            "note": "Keine automatische Löschung; Aufbewahrung und Entfernung erfolgen manuell nach Freigabe"}


REPORT_DESCRIPTIONS = {
    "data_security_overview": "Verdichtete Übersicht aus lokalen P24-Tabellen",
    "data_inventory": "Inventarisierte Datenbestände ohne Inhalte",
    "data_classification_report": "Klassifizierungen, Treffer und menschliche Reviews",
    "dlp_monitoring_report": "DLP-Ereignisse aus Policies im Testmodus",
    "data_exfiltration_report": "Technische Transfermuster mit Baseline-Vergleich",
    "insider_risk_report": "Hinweise für menschliche Kontextprüfung, keine Beschuldigung",
    "sensitive_access_report": "Zugriffs- und Dateiereignisse auf klassifizierten Daten",
    "email_data_protection_report": "DLP-Hinweise auf dem Kanal E-Mail (P20-Kontext)",
    "web_data_protection_report": "DLP-Hinweise auf dem Kanal Web (P21-Kontext)",
    "cloud_data_protection_report": "DLP-Hinweise und Assets aus Cloud-Kontext (P22)",
    "database_activity_report": "Lokale Datenbankaktivitäten ohne Query-Inhalte",
    "data_incident_report": "Verknüpfte P6-Incidents aus P24-Ereignissen",
}


def report_catalog() -> dict:
    return {"items": [{"type": name, "description": description,
                       "formats": ["json", "csv", "pdf"]}
                      for name, description in REPORT_DESCRIPTIONS.items()],
            "note": ("Berichte enthalten Quellen, Erstellungszeitpunkt, Zeitraum und Methode; "
                     "sensible Werte sind maskiert")}


def reports(con, limit: int = 200) -> dict:
    items = _limited(con, "p24_reports", limit)["items"]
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
    def grab(table: str, where: str = "", args=()) -> list[dict]:
        return _limited(con, table, 5000, where, tuple(args))["items"]
    if report_type == "data_security_overview":
        data = overview(con)
        return [{"kennzahl": k, "wert": v} for k, v in data.items()
                if k not in ("note", "generated_at")], \
            "Zählung aus vorhandenen lokalen P24-Tabellen; keine Live-Verbindung"
    if report_type == "data_inventory":
        return grab("p24_assets"), "Lokale Inventarmetadaten ohne Dateiinhalte"
    if report_type == "data_classification_report":
        return grab("p24_findings") + grab("p24_reviews"), \
            "Regelbasierte Klassifizierung und dokumentierte menschliche Entscheidungen"
    if report_type == "dlp_monitoring_report":
        return grab("p24_dlp_events"), "P24-Policies im Testmodus; keine produktive Blockierung"
    if report_type == "data_exfiltration_report":
        return grab("p24_exfiltration_findings"), "Transfermuster gegen lokale Baseline; Hinweis nur"
    if report_type == "insider_risk_report":
        return grab("p24_insider_indicators"), "Technische Hinweise, menschliche Prüfung erforderlich"
    if report_type == "sensitive_access_report":
        return grab("p24_access_events") + grab("p24_file_events"), \
            "Zugriffs-/Dateimetadaten aus lokalen Importen"
    if report_type == "email_data_protection_report":
        return grab("p24_dlp_events", "channel='email'"), \
            "DLP-Hinweise aus lokalem E-Mail-Kanal; kein Postfachabruf"
    if report_type == "web_data_protection_report":
        return grab("p24_dlp_events", "channel='web'"), \
            "DLP-Hinweise aus lokalem Web-Kanal; kein aktives Scannen"
    if report_type == "cloud_data_protection_report":
        return grab("p24_dlp_events", "channel='cloud_storage'") + \
            grab("p24_assets", "LOWER(source_type) LIKE '%cloud%'"), \
            "Lokale Cloud-Metadaten; Connectoren unverifiziert"
    if report_type == "database_activity_report":
        return grab("p24_db_activities"), "Metadaten lokaler Datenbankaktivitäten ohne Abfrageinhalte"
    if report_type == "data_incident_report":
        return incidents(con, 5000)["items"], "P6-Incidents aus echten P24-Ereignissen"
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
    rows = [_safe(row) for row in rows][:_int_setting(con, "data.report.max_rows", config.DATA_MAX_REPORT_ROWS)]
    sources = ["P24 lokale Inventare", "P4 Detection", "P6 Incidents", "P7 Threat Intelligence",
               "P11 Risk", "P12 Governance", "P13 lokale KI", "P17 Forensics", "P18 CMDB",
               "P19 Identities", "P20 Email", "P21 Web", "P22 Cloud"]
    meta = {
        "berichtstyp": report_type,
        "erstellt_am": db.now(),
        "zeitraum": (_clean(period_from, 40) or "unbekannt") + " bis " +
                    (_clean(period_to, 40) or "unbekannt"),
        "methode": method,
        "quellen": sources,
        "hinweis": ("Keine Live-Verbindung; sensible Werte maskiert; ungeprüfte Daten unbekannt; "
                    "Hinweise keine Beschuldigung"),
    }
    report_uid = "PHASE24-RPT-" + hashlib.sha256(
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
        content = _pdf_report("PHASE24 " + report_type.replace("_", " ").title(), meta, rows)
        media = "application/pdf"
    con.execute(
        "INSERT INTO p24_reports(report_uid,report_type,format,period_from,period_to,method,sources,"
        "rows,bytes,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        (report_uid, report_type, fmt, _clean(period_from, 40), _clean(period_to, 40),
         method, json.dumps(sources, ensure_ascii=False), len(rows), len(content),
         str(actor or "system")[:120], db.now()))
    audit_change(con, actor or "system", client_ip, "data_report_generated", "p24_reports",
                 report_uid, {}, {"report_type": report_type, "format": fmt, "rows": len(rows),
                 "bytes": len(content)}, reason, actor_id=actor_id, object_uid=report_uid)
    return content, media, report_uid
