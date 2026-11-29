"""P22 – Cloud Security & Cloud Infrastructure Protection.

Cloud-Connectoren werden nur vorbereitet und bleiben ausdrücklich unverifiziert.
Inventare werden ausschließlich als lokale, nicht vertrauenswürdige JSON-Dokumente
importiert: kein API-Abruf, kein aktives Scannen, keine Ausführung und keine
produktive Cloud-Änderung. Geheimnisse werden vor der Speicherung redigiert.

Risiken erzeugen normale Ereignisse für die bestehende Detection-Engine (P4) und
SOAR (P10). Response-Aktionen sind Dry-Runs mit Vier-Augen-Prinzip.
"""
from __future__ import annotations

import hashlib
import json
import re
import uuid

from . import config, db, detection

ALLOWED_SETTINGS = {
    "cloud.spec.max_bytes", "cloud.resources.max", "cloud.identities.max",
    "cloud.permissions.max", "cloud.secrets.max", "cloud.review.max_items",
    "cloud.risk.high", "cloud.containers.max", "cloud.kubernetes.max",
    "cloud.activity.max", "cloud.report.max_rows", "cloud.ti.max_indicators",
}
LOCKED_SETTINGS = {
    "cloud.api.fetch_enabled", "cloud.active.scan_enabled",
    "cloud.response.production_enabled", "cloud.approvals.required",
}
CONTROL_PATTERN = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
SECRET_NAME_PATTERN = re.compile(
    r"(?i)(password|passwd|secret|token|api[_-]?key|authorization|cookie|session|credential|"
    r"access[_-]?key|private[_-]?key|bearer|client[_-]?secret|connection[_-]?string)")
SECRET_VALUE_PATTERN = re.compile(
    r"(?i)(?:bearer\s+[a-z0-9._~-]{8,}|sk-[a-z0-9]{8,}|akia[a-z0-9]{10,}|"
    r"eyj[a-z0-9._-]{12,}|gh[pousr]_[a-z0-9]{10,}|xox[baprs]-[a-z0-9-]{8,})")
SECRET_ASSIGN_PATTERN = re.compile(
    r"(?i)\b(password|passwd|secret|token|api[_-]?key|authorization|cookie|session|"
    r"credential|access[_-]?key|private[_-]?key|bearer|client[_-]?secret)\b\s*[:=]\s*[^\s,;}\]]+")
RESPONSE_KINDS = {
    "network_policy_request", "storage_acl_request", "credential_rotation_request",
    "permission_review_request", "incident_followup",
}
FINDING_STATUSES = {"open", "acknowledged", "in_progress", "closed", "false_positive"}
INVESTIGATION_STATUSES = {"open", "in_progress", "closed", "informational"}
REMEDIATION_STATUSES = {"open", "assigned", "in_progress", "awaiting_verification",
                        "verified", "closed", "reopened"}

CLOUD_PROVIDER_CATALOG = (
    ("aws", "Amazon Web Services", ["cloudtrail", "config", "guardduty", "security_hub",
                                     "inspector", "vpc_flow_logs", "iam", "s3", "eks",
                                     "organizations", "security_groups"]),
    ("azure", "Microsoft Azure", ["entra_id", "activity_logs", "monitor", "defender", "policy",
                                   "resource_graph", "nsg_flow_logs", "storage", "aks",
                                   "subscriptions"]),
    ("gcp", "Google Cloud Platform", ["audit_logs", "security_command_center", "asset_inventory",
                                       "logging", "monitoring", "iam", "vpc_flow_logs",
                                       "storage", "gke", "organization_policies"]),
)

# Deklarative CSPM-Regeln. ``conditions`` wird ausschließlich gegen lokale,
# nicht vertrauenswürdige Inventardaten ausgewertet; es gibt keine Cloud-API.
CSPM_RULES = (
    {"rule_id": "P22-CSPM-001", "title": "Öffentlich lesbarer Object Storage",
     "description": "Storage-Ressource mit öffentlichem Zugriff im lokalen Inventar",
     "severity": "high", "framework": "CIS", "control_id": "CIS-2.1.5",
     "conditions": {"source": "storages", "field": "public_access", "op": "eq", "value": 1},
     "remediation": "Öffentlichen Zugriff entfernen und Zugriffsrichtlinie prüfen (manuell).",
     "mitre": "T1530"},
    {"rule_id": "P22-CSPM-002", "title": "Fehlende Storage-Verschlüsselung",
     "description": "Storage ohne nachgewiesene Verschlüsselung",
     "severity": "high", "framework": "CIS", "control_id": "CIS-2.1.1",
     "conditions": {"source": "storages", "field": "encryption", "op": "in",
                    "value": ["none", "disabled", "false", "off", "unencrypted"]},
     "remediation": "Verschlüsselung aktivieren und Nachweis dokumentieren (manuell).",
     "mitre": "T1530"},
    {"rule_id": "P22-CSPM-003", "title": "Öffentlich erreichbare Ressource",
     "description": "Ressource ist im Inventar als öffentlich erreichbar markiert",
     "severity": "high", "framework": "CIS", "control_id": "CIS-4.1",
     "conditions": {"source": "resource", "field": "public", "op": "eq", "value": 1},
     "remediation": "Exposition reduzieren und Netzwerkfreigabe prüfen (manuell).",
     "mitre": "T1580"},
    {"rule_id": "P22-CSPM-004", "title": "Netzwerk für alle Quellen offen",
     "description": "Ingress-Regel mit 0.0.0.0/0 oder ::/0",
     "severity": "critical", "framework": "CIS", "control_id": "CIS-3.1",
     "conditions": {"source": "networks", "field": "cidr", "op": "in",
                    "value": ["0.0.0.0/0", "::/0"]},
     "remediation": "CIDR auf bekannte Quellen einschränken (manuell, freigabepflichtig).",
     "mitre": "T1562.007"},
    {"rule_id": "P22-CSPM-005", "title": "Verwaltungsport öffentlich exponiert",
     "description": "Offene Ports 22 oder 3389 in einer Netzwerkregel",
     "severity": "high", "framework": "CIS", "control_id": "CIS-3.2",
     "conditions": {"source": "networks", "field": "ports", "op": "contains_any",
                    "value": ["22", "3389"]},
     "remediation": "Verwaltungszugang auf Bastion/Private Link beschränken (manuell).",
     "mitre": "T1021"},
    {"rule_id": "P22-CSPM-006", "title": "Wildcard-Berechtigung",
     "description": "Principal mit * oder *:*-Berechtigung",
     "severity": "critical", "framework": "NIST 800-53", "control_id": "AC-6",
     "conditions": {"source": "permissions", "field": "permission", "op": "in",
                    "value": ["*", "*:*", "administratoraccess"]},
     "remediation": "Berechtigung nach Least Privilege reduzieren (manuell, freigabepflichtig).",
     "mitre": "T1098"},
    {"rule_id": "P22-CSPM-007", "title": "Privilegierter Cloud-Principal",
     "description": "Principal mit Administrator-/Owner-Zugriff",
     "severity": "high", "framework": "NIST 800-53", "control_id": "AC-6",
     "conditions": {"source": "identities", "field": "access_level", "op": "in",
                    "value": ["owner", "admin", "administrator", "root", "*"]},
     "remediation": "Privilegien bestätigen, MFA und getrennte Admin-Konten prüfen.",
     "mitre": "T1098"},
    {"rule_id": "P22-CSPM-008", "title": "Geheimnisartiger Konfigurationsschlüssel",
     "description": "Konfiguration enthält einen geheimnisartigen Schlüssel",
     "severity": "high", "framework": "ISO 27001", "control_id": "A.8.24",
     "conditions": {"source": "configs", "field": "key", "op": "regex",
                    "value": "(?i)(password|secret|token|api[_-]?key|authorization|credential)"},
     "remediation": "Wert bleibt redigiert; Secret in vorgesehener Secrets-Verwaltung ablegen.",
     "mitre": "T1552"},
    {"rule_id": "P22-CSPM-009", "title": "Logging deaktiviert",
     "description": "Konfiguration zeigt deaktiviertes Logging",
     "severity": "high", "framework": "NIST CSF", "control_id": "DE.AE-3",
     "conditions": {"all": [
         {"source": "configs", "field": "key", "op": "regex", "value": "(?i)(logging|audit)"},
         {"source": "configs", "field": "value_redacted", "op": "in",
          "value": ["false", "disabled", "off", "none"]}]},
     "remediation": "Cloud-Logging wieder aktivieren und Nachweis erfassen (manuell).",
     "mitre": "T1562.008"},
    {"rule_id": "P22-CSPM-010", "title": "Fehlende Backup-Konfiguration",
     "description": "Keine Backup-Konfiguration im Inventar dokumentiert",
     "severity": "medium", "framework": "ISO 27001", "control_id": "A.8.13",
     "conditions": {"all": [
         {"source": "configs", "field": "key", "op": "regex", "value": "(?i)backup"},
         {"source": "configs", "field": "value_redacted", "op": "in",
          "value": ["false", "disabled", "off", "none"]}]},
     "remediation": "Backup-Richtlinie dokumentieren und Wiederherstellung testen.",
     "mitre": "T1485"},
    {"rule_id": "P22-CSPM-011", "title": "Veraltete TLS-Konfiguration",
     "description": "TLS 1.0/1.1 oder SSLv3 im Inventar",
     "severity": "high", "framework": "PCI DSS", "control_id": "4.2.1",
     "conditions": {"source": "configs", "field": "value_redacted", "op": "in",
                    "value": ["sslv3", "tls1.0", "tls1.1", "tlsv1", "tlsv1.1"]},
     "remediation": "Auf TLS 1.2+ umstellen (manuell).", "mitre": "T1040"},
    {"rule_id": "P22-CSPM-012", "title": "Verschlüsselung der Ressource nicht aktiv",
     "description": "Ressource ohne aktive Verschlüsselung",
     "severity": "high", "framework": "CIS", "control_id": "CIS-1.1",
     "conditions": {"source": "resource", "field": "encryption", "op": "in",
                    "value": ["none", "disabled", "false", "off", "unencrypted"]},
     "remediation": "Verschlüsselung anhand der Provider-Dokumentation aktivieren (manuell).",
     "mitre": "T1530"},
    {"rule_id": "P22-CSPM-013", "title": "Privilegierter Container",
     "description": "Container läuft mit privileged=true",
     "severity": "critical", "framework": "CIS", "control_id": "CIS-5.3",
     "conditions": {"source": "containers", "field": "privileged", "op": "eq", "value": 1},
     "remediation": "Privilegierten Modus entfernen und Capabilities minimieren (manuell).",
     "mitre": "T1611"},
    {"rule_id": "P22-CSPM-014", "title": "Container läuft als root",
     "description": "Container-Prozess läuft als root",
     "severity": "high", "framework": "CIS", "control_id": "CIS-5.4",
     "conditions": {"source": "containers", "field": "root_user", "op": "eq", "value": 1},
     "remediation": "Nicht-root Image verwenden (manuell).", "mitre": "T1611"},
    {"rule_id": "P22-CSPM-015", "title": "Image ohne verlässliche Signatur",
     "description": "Image-Signatur unbekannt oder unverifiziert",
     "severity": "medium", "framework": "NIST CSF", "control_id": "SR.3-1",
     "conditions": {"source": "images", "field": "signature", "op": "in",
                    "value": ["unbekannt", "unsigned", "unverified", "none"]},
     "remediation": "Image-Signatur und Herkunft prüfen; nur vertrauenswürdige Registries nutzen.",
     "mitre": "T1612"},
    {"rule_id": "P22-CSPM-016", "title": "Container-Image mit bekannten CVEs",
     "description": "Im lokalen Inventar dokumentierte CVEs am Image",
     "severity": "high", "framework": "NIST 800-53", "control_id": "RA-5",
     "conditions": {"source": "images", "field": "cves", "op": "nonempty"},
     "remediation": "Basisimage aktualisieren und Retest dokumentieren.", "mitre": "T1611"},
    {"rule_id": "P22-CSPM-017", "title": "Kubernetes hostPath-Mount",
     "description": "Pod verwendet einen hostPath-Mount",
     "severity": "high", "framework": "CIS", "control_id": "CIS-5.7",
     "conditions": {"source": "k8s", "field": "host_path", "op": "eq", "value": 1},
     "remediation": "hostPath entfernen und persistente Volumes nutzen (manuell).",
     "mitre": "T1611"},
    {"rule_id": "P22-CSPM-018", "title": "Fehlende Kubernetes Network Policy",
     "description": "Namespace/Pod ohne Network Policy",
     "severity": "medium", "framework": "CIS", "control_id": "CIS-5.3",
     "conditions": {"source": "k8s", "field": "network_policy", "op": "eq", "value": 0},
     "remediation": "Default-Deny Network Policy ergänzen (manuell).", "mitre": "T1570"},
    {"rule_id": "P22-CSPM-019", "title": "Öffentlich erreichbarer Kubernetes API-Server",
     "description": "Cluster-API im Inventar als öffentlich markiert",
     "severity": "critical", "framework": "CIS", "control_id": "CIS-5.1",
     "conditions": {"source": "clusters", "field": "api_exposure", "op": "in",
                    "value": ["public", "internet", "0.0.0.0/0"]},
     "remediation": "API-Serverzugriff einschränken (manuell, freigabepflichtig).",
     "mitre": "T1613"},
    {"rule_id": "P22-CSPM-020", "title": "Anomale Workload-Aktivität",
     "description": "Workload mit Prozess- oder Netzwerkanomalie",
     "severity": "high", "framework": "NIST CSF", "control_id": "DE.AE-2",
     "conditions": {"any": [
         {"source": "workloads", "field": "process_anomaly", "op": "eq", "value": 1},
         {"source": "workloads", "field": "network_anomaly", "op": "eq", "value": 1}]},
     "remediation": "Workload isolieren lassen und Prozess/Netzwerkbelege prüfen.",
     "mitre": "T1610"},
    {"rule_id": "P22-CSPM-021", "title": "Ressource ohne Klassifizierung",
     "description": "Keine Tags oder Klassifizierung im Inventar",
     "severity": "low", "framework": "ISO 27001", "control_id": "A.8.9",
     "conditions": {"source": "resource", "field": "tags", "op": "empty"},
     "remediation": "Owner und Klassifizierung dokumentieren.", "mitre": "T1580"},
    {"rule_id": "P22-CSPM-022", "title": "Ressource ohne Verantwortlichen",
     "description": "Kein Owner in den Attributen dokumentiert",
     "severity": "low", "framework": "ISO 27001", "control_id": "A.5.3",
     "conditions": {"source": "resource", "field": "owner", "op": "missing"},
     "remediation": "Verantwortliches Team hinterlegen.", "mitre": "T1580"},
)

REPORT_TYPES = (
    "cloud_security_overview", "cloud_asset_inventory", "cloud_security_posture_assessment",
    "cspm_findings", "cloud_threat_detection", "iam_risk_assessment", "cloud_network_security",
    "storage_security", "container_security", "kubernetes_security", "cloud_vulnerability_report",
    "cloud_compliance_assessment", "cloud_risk_report", "cloud_incident_report",
    "executive_cloud_security_report",
)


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
    return {r["key"]: r["value"] for r in db.rows(con, "SELECT key,value FROM p22_settings")}


def _int_setting(con, key: str, default: int) -> int:
    try:
        return max(1, min(100000, int(_settings(con).get(key, default))))
    except (TypeError, ValueError):
        return default


def audit_change(con, actor, client_ip, action, entity, entity_id, old, new,
                 reason="", severity="info", actor_id=None, object_uid="") -> None:
    if not str(reason or "").strip():
        raise ValueError("Begründung ist erforderlich")
    detail = json.dumps({"ts": db.now(), "old": old or {}, "new": new or {},
                         "reason": redact(reason)}, ensure_ascii=False, sort_keys=True, default=str)
    db.audit(con, actor, action, entity, entity_id, detail,
             actor_id=actor_id, ip=client_ip, severity=severity)
    con.execute("INSERT INTO p22_audit_events(object_uid,action,actor,detail,created_at) "
                "VALUES(?,?,?,?,?)", (object_uid[:120], action[:80], str(actor)[:120], detail, db.now()))


def settings(con) -> dict:
    return {
        "items": [{"key": k, "value": v} for k, v in sorted(_settings(con).items())],
        "api_fetch_enabled": bool(config.CLOUD_API_FETCH_ENABLED),
        "active_scan_enabled": bool(config.CLOUD_ACTIVE_SCAN_ENABLED),
        "productive_response_enabled": bool(config.CLOUD_PRODUCTIVE_RESPONSE_ENABLED),
        "required_approvals": int(config.CLOUD_REQUIRED_APPROVALS),
        "providers": list(config.CLOUD_PROVIDERS),
        "note": ("AWS/Azure/GCP-Connectoren werden nur vorbereitet und bleiben unverifiziert; "
                 "kein Cloud-API-Abruf, kein aktives Scannen, keine produktive Response"),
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
        con.execute("UPDATE p22_settings SET value=?,updated_at=?,updated_by=? WHERE key=?",
                    (str(number), db.now(), str(actor)[:120], key))
        changes.append({"key": key, "old": before.get(key, ""), "new": str(number)})
    audit_change(con, actor, client_ip, "cloud_settings_updated", "p22_settings",
                 ",".join(c["key"] for c in changes), {"items": before}, {"items": changes},
                 reason, actor_id=actor_id, object_uid="settings")
    return settings(con)


def prepare_connector(con, provider: str, account_ref: str, auth_mode: str,
                      credential_ref: str, endpoint_hint: str, reason: str,
                      actor, client_ip, actor_id=None) -> dict:
    provider = _clean(provider, 40).lower()
    if provider not in config.CLOUD_PROVIDERS:
        raise ValueError("Nur AWS, Azure und GCP können vorbereitet werden")
    account_ref = _clean(account_ref, 200)
    if not account_ref:
        raise ValueError("Account-, Subscription- oder Projektreferenz ist erforderlich")
    auth_mode = _clean(auth_mode, 80) or "unbekannt"
    raw_credential = str(credential_ref or "")
    uid = "PHASE22-CON-" + _fingerprint(provider + account_ref + auth_mode).upper()
    if db.one(con, "SELECT id FROM p22_connectors WHERE connector_uid=?", (uid,)):
        raise ValueError("Dieser Connector wurde bereits vorbereitet")
    con.execute(
        "INSERT INTO p22_connectors(connector_uid,provider,account_ref,auth_mode,credential_ref,"
        "credential_fingerprint,endpoint_hint,config_status,status,enabled,verified,created_by,"
        "created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (uid, provider, account_ref, auth_mode, "[REDACTED]" if raw_credential else "",
         _fingerprint(raw_credential) if raw_credential else "", redact(endpoint_hint, 200),
         "incomplete", "prepared_unverified", 0, 0, str(actor)[:120], db.now(), db.now()))
    audit_change(con, actor, client_ip, "cloud_connector_prepared", "p22_connectors", uid, {},
                 {"provider": provider, "account_ref": account_ref, "status": "prepared_unverified",
                  "verified": 0, "enabled": 0}, reason, actor_id=actor_id, object_uid=uid,
                 severity="warning")
    return dict(db.one(con, "SELECT * FROM p22_connectors WHERE connector_uid=?", (uid,)))


def connectors(con, limit: int = 200) -> dict:
    return {"items": [dict(r) for r in db.rows(
        con, "SELECT * FROM p22_connectors ORDER BY id DESC LIMIT ?", (limit,))],
        "note": "Alle Connectoren sind vorbereitet, nicht verbunden und nicht verifiziert"}


def _candidate_secret(value, name: str = "") -> tuple[str, str] | None:
    text = str(value if value is not None else "")
    if not text:
        return None
    if SECRET_VALUE_PATTERN.search(text) or SECRET_NAME_PATTERN.search(name):
        kind = "name_pattern" if SECRET_NAME_PATTERN.search(name) else "value_pattern"
        return kind, _fingerprint(text)
    return None


def _scalar_map(value) -> dict:
    if not isinstance(value, dict):
        return {}
    result = {}
    for key, item in list(value.items())[:50]:
        if isinstance(item, (str, int, float, bool)) or item is None:
            name = _clean(key, 80)
            result[name] = "[REDACTED]" if SECRET_NAME_PATTERN.search(name) else redact(item, 200)
    return result


def parse_inventory(document, source: str, source_ref: str, cfg: dict | None = None) -> dict:
    """Parst ein lokales Cloud-Inventar ohne Netzwerkzugriff und ohne Ausführung."""
    cfg = cfg or {}
    parsed = json.loads(document) if isinstance(document, str) else document
    if not isinstance(parsed, dict):
        raise ValueError("Cloud-Inventar muss ein JSON-Objekt sein")
    encoded = json.dumps(parsed, ensure_ascii=False, sort_keys=True)
    max_bytes = int(cfg.get("cloud.spec.max_bytes", config.CLOUD_MAX_DOC_BYTES))
    if len(encoded.encode("utf-8")) > max_bytes:
        raise ValueError("Cloud-Inventar überschreitet die maximale Größe")
    raw_resources = parsed.get("resources")
    if not isinstance(raw_resources, list):
        raise ValueError("Cloud-Inventar enthält keine resources-Liste")
    max_resources = int(cfg.get("cloud.resources.max", config.CLOUD_MAX_RESOURCES))
    max_identities = int(cfg.get("cloud.identities.max", config.CLOUD_MAX_IDENTITIES))
    max_permissions = int(cfg.get("cloud.permissions.max", config.CLOUD_MAX_PERMISSIONS))
    max_secrets = int(cfg.get("cloud.secrets.max", config.CLOUD_MAX_SECRETS))
    max_containers = int(cfg.get("cloud.containers.max", config.CLOUD_MAX_CONTAINERS))
    max_k8s = int(cfg.get("cloud.kubernetes.max", config.CLOUD_MAX_K8S_RESOURCES))
    max_activity = int(cfg.get("cloud.activity.max", config.CLOUD_MAX_ACTIVITY))
    max_ti = int(cfg.get("cloud.ti.max_indicators", config.CLOUD_MAX_TI_INDICATORS))
    if len(raw_resources) > max_resources:
        raise ValueError("Zu viele Ressourcen im Cloud-Inventar")
    doc_hash = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
    inventory_uid = "PHASE22-INV-" + doc_hash[:16].upper()
    resources, flags_all, identities_all, permissions_all = [], [], [], []
    networks_all, storages_all, encryption_all = [], [], []
    secrets_all, configs_all, services_all, compliance_all = [], [], [], []
    accounts_all, organizations_all, subscriptions_all, projects_all, regions_all = [], [], [], [], []
    relationships_all, containers_all, images_all, container_events_all = [], [], [], []
    clusters_all, k8s_resources_all, k8s_events_all, workloads_all, activity_all, ti_all = [], [], [], [], [], []

    for raw in raw_resources:
        if not isinstance(raw, dict):
            continue
        provider = _clean(raw.get("provider", parsed.get("provider", "unbekannt")), 40).lower()
        resource_id = _clean(raw.get("id", raw.get("resource_id", raw.get("name", ""))), 200)
        name = _clean(raw.get("name", resource_id), 200)
        account_ref = _clean(raw.get("account_ref", parsed.get("account_ref", "")), 200)
        region = _clean(raw.get("region", "unbekannt"), 120) or "unbekannt"
        resource_type = _clean(raw.get("type", raw.get("resource_type", "unbekannt")), 120) or "unbekannt"
        if not resource_id or not name:
            continue
        resource_uid = "PHASE22-RES-" + hashlib.sha256(
            (inventory_uid + provider + resource_id).encode()).hexdigest()[:16].upper()
        attributes = _scalar_map(raw.get("attributes"))
        tags = [_clean(t, 80) for t in (raw.get("tags") or [])[:40]
                if isinstance(t, (str, int))]
        flags: list[dict] = []
        if provider not in config.CLOUD_PROVIDERS:
            flags.append({"category": "unknown_provider", "severity": "medium",
                          "title": "Unbekannter Cloud-Provider", "evidence": provider})
        public = bool(raw.get("public", False)) or str(raw.get("exposure", "")).lower() in (
            "public", "internet", "publicly_accessible")
        if public:
            flags.append({"category": "public_exposure", "severity": "high",
                          "title": "Öffentlich erreichbare Ressource", "evidence": name})
        encryption_status = _clean(raw.get("encryption", "unbekannt"), 80) or "unbekannt"
        if encryption_status.lower() in ("none", "disabled", "false", "off", "unencrypted"):
            flags.append({"category": "encryption_disabled", "severity": "high",
                          "title": "Verschlüsselung nicht aktiv", "evidence": name})
        elif encryption_status == "unbekannt":
            flags.append({"category": "encryption_unknown", "severity": "low",
                          "title": "Verschlüsselungsstatus unbekannt", "evidence": name})
        if any(SECRET_NAME_PATTERN.search(k) for k in attributes):
            flags.append({"category": "secret_in_attributes", "severity": "high",
                          "title": "Geheimnisartiges Attribut", "evidence": name + " = [REDACTED]"})
        for attr_key, attr_value in attributes.items():
            hit = _candidate_secret(attr_value, attr_key)
            if hit and len(secrets_all) < max_secrets:
                secrets_all.append({"resource_uid": resource_uid, "identity_uid": "",
                                    "location": "attributes", "kind": hit[0],
                                    "redacted_value": "[REDACTED]", "fingerprint": hit[1]})
        resources.append({
            "resource_uid": resource_uid, "inventory_uid": inventory_uid,
            "connector_uid": _clean(raw.get("connector_uid", ""), 120),
            "provider": provider, "account_ref": account_ref,
            "resource_type": resource_type,
            "name": name, "region": region,
            "resource_id": resource_id, "attributes": attributes, "tags": tags,
            "public": int(public), "encryption": encryption_status, "flags": flags,
        })
        flags_all.extend({"resource_uid": resource_uid, **f} for f in flags)

        for item in (raw.get("relationships") or [])[:100]:
            if not isinstance(item, dict) or not _clean(item.get("target_ref", ""), 200):
                continue
            relationships_all.append({
                "resource_uid": resource_uid,
                "target_type": _clean(item.get("target_type", "unbekannt"), 80) or "unbekannt",
                "target_ref": _clean(item.get("target_ref", ""), 200),
                "relation": _clean(item.get("relation", "associated_with"), 80) or "associated_with",
            })

        for item in (raw.get("containers") or [])[:max_containers]:
            if not isinstance(item, dict):
                continue
            name = _clean(item.get("name", item.get("container_id", "")), 200)
            if not name:
                continue
            container_uid = "PHASE22-CTR-" + hashlib.sha256(
                (resource_uid + name + _clean(item.get("container_id", ""), 120)).encode()).hexdigest()[:16].upper()
            privileged = int(bool(item.get("privileged", False)))
            root_user = int(bool(item.get("root", False)) or str(item.get("user", "")).lower() == "root")
            containers_all.append({
                "container_uid": container_uid, "resource_uid": resource_uid,
                "cluster_uid": _clean(item.get("cluster_uid", ""), 120),
                "name": name, "container_id": _clean(item.get("container_id", ""), 120),
                "image_ref": _clean(item.get("image", item.get("image_ref", "")), 200) or "unbekannt",
                "host": _clean(item.get("host", "unbekannt"), 200) or "unbekannt",
                "runtime": _clean(item.get("runtime", "unbekannt"), 80) or "unbekannt",
                "application": _clean(item.get("application", "unbekannt"), 200) or "unbekannt",
                "environment": _clean(item.get("environment", "unbekannt"), 80) or "unbekannt",
                "status": _clean(item.get("status", "unbekannt"), 80) or "unbekannt",
                "criticality": _clean(item.get("criticality", "unbekannt"), 80) or "unbekannt",
                "privileged": privileged, "root_user": root_user,
            })
            if privileged:
                flags_all.append({"resource_uid": resource_uid, "category": "privileged_container",
                                  "severity": "high", "title": "Privilegierter Container",
                                  "evidence": name})
            if root_user:
                flags_all.append({"resource_uid": resource_uid, "category": "root_container",
                                  "severity": "medium", "title": "Container läuft als root",
                                  "evidence": name})
            for event in (item.get("events") or [])[:50]:
                if not isinstance(event, dict):
                    continue
                container_events_all.append({
                    "resource_uid": resource_uid, "container_uid": container_uid,
                    "kind": _clean(event.get("kind", "unbekannt"), 80) or "unbekannt",
                    "detail": redact(event.get("detail", ""), 300),
                    "severity": _clean(event.get("severity", "unbekannt"), 40) or "unbekannt",
                })

        for item in (raw.get("images") or [])[:max_containers]:
            if not isinstance(item, dict):
                continue
            image_name = _clean(item.get("name", ""), 200)
            if not image_name:
                continue
            cves = [_clean(c, 40) for c in (item.get("cves") or [])[:100] if isinstance(c, str)]
            signature = _clean(item.get("signature", "unbekannt"), 80) or "unbekannt"
            images_all.append({
                "resource_uid": resource_uid,
                "container_uid": _clean(item.get("container_uid", ""), 120),
                "registry": _clean(item.get("registry", "unbekannt"), 200) or "unbekannt",
                "name": image_name, "tag": _clean(item.get("tag", "unbekannt"), 120) or "unbekannt",
                "digest": _clean(item.get("digest", ""), 200),
                "base_image": _clean(item.get("base_image", "unbekannt"), 200) or "unbekannt",
                "cves": cves, "signature": signature,
                "origin": _clean(item.get("origin", "unbekannt"), 120) or "unbekannt",
            })
            if cves:
                flags_all.append({"resource_uid": resource_uid, "category": "image_cves",
                                  "severity": "high", "title": "Container-Image mit CVEs",
                                  "evidence": ", ".join(cves[:5])})
            if signature.lower() in ("unbekannt", "unsigned", "unverified", "none"):
                flags_all.append({"resource_uid": resource_uid, "category": "unsigned_image",
                                  "severity": "medium", "title": "Image ohne verlässliche Signatur",
                                  "evidence": image_name})

        cluster_uid = ""
        for item in (raw.get("clusters") or [])[:max_k8s]:
            if not isinstance(item, dict):
                continue
            cluster_name = _clean(item.get("name", ""), 200)
            if not cluster_name:
                continue
            cluster_uid = "PHASE22-K8S-" + hashlib.sha256(
                (resource_uid + cluster_name).encode()).hexdigest()[:16].upper()
            api_exposure = _clean(item.get("api_exposure", "unbekannt"), 80) or "unbekannt"
            clusters_all.append({
                "cluster_uid": cluster_uid, "resource_uid": resource_uid,
                "provider": provider, "account_ref": account_ref,
                "name": cluster_name, "region": region,
                "version": _clean(item.get("version", "unbekannt"), 80) or "unbekannt",
                "status": _clean(item.get("status", "unbekannt"), 80) or "unbekannt",
                "api_exposure": api_exposure,
                "integration": _clean(item.get("integration", "unbekannt"), 120) or "unbekannt",
            })
            if api_exposure.lower() in ("public", "internet", "0.0.0.0/0"):
                flags_all.append({"resource_uid": resource_uid, "category": "k8s_api_exposed",
                                  "severity": "critical", "title": "Kubernetes API öffentlich erreichbar",
                                  "evidence": cluster_name})
            for event in (item.get("events") or [])[:50]:
                if not isinstance(event, dict):
                    continue
                k8s_events_all.append({
                    "cluster_uid": cluster_uid,
                    "kind": _clean(event.get("kind", "unbekannt"), 80) or "unbekannt",
                    "detail": redact(event.get("detail", ""), 300),
                    "severity": _clean(event.get("severity", "unbekannt"), 40) or "unbekannt",
                })

        for item in (raw.get("kubernetes") or [])[:max_k8s]:
            if not isinstance(item, dict):
                continue
            k8s_name = _clean(item.get("name", ""), 200)
            if not k8s_name:
                continue
            host_path = int(bool(item.get("host_path", False)))
            network_policy = int(bool(item.get("network_policy", False)))
            rbac_risk = int(bool(item.get("rbac_risk", False)))
            k8s_resources_all.append({
                "cluster_uid": _clean(item.get("cluster_uid", cluster_uid), 120),
                "kind": _clean(item.get("kind", "pod"), 80) or "pod",
                "namespace": _clean(item.get("namespace", "unbekannt"), 120) or "unbekannt",
                "name": k8s_name, "privileged": int(bool(item.get("privileged", False))),
                "host_network": int(bool(item.get("host_network", False))),
                "host_pid": int(bool(item.get("host_pid", False))),
                "host_path": host_path, "network_policy": network_policy,
                "rbac_risk": rbac_risk, "image_policy": int(bool(item.get("image_policy", False))),
                "limits": int(bool(item.get("limits", False))),
            })
            if host_path:
                flags_all.append({"resource_uid": resource_uid, "category": "k8s_host_path",
                                  "severity": "high", "title": "Kubernetes hostPath-Mount",
                                  "evidence": k8s_name})
            if not network_policy:
                flags_all.append({"resource_uid": resource_uid, "category": "k8s_no_network_policy",
                                  "severity": "medium", "title": "Fehlende Network Policy",
                                  "evidence": k8s_name})
            if rbac_risk:
                flags_all.append({"resource_uid": resource_uid, "category": "k8s_rbac_risk",
                                  "severity": "high", "title": "Riskante Kubernetes-RBAC",
                                  "evidence": k8s_name})

        for item in (raw.get("workloads") or [])[:max_k8s]:
            if not isinstance(item, dict):
                continue
            workload_name = _clean(item.get("name", ""), 200)
            if not workload_name:
                continue
            process_anomaly = int(bool(item.get("process_anomaly", False)))
            network_anomaly = int(bool(item.get("network_anomaly", False)))
            config_change = int(bool(item.get("config_change", False)))
            known_vuln = int(bool(item.get("known_vulnerability", False)))
            workloads_all.append({
                "resource_uid": resource_uid, "kind": _clean(item.get("kind", "vm"), 80) or "vm",
                "name": workload_name, "runtime": _clean(item.get("runtime", "unbekannt"), 80) or "unbekannt",
                "status": _clean(item.get("status", "unbekannt"), 80) or "unbekannt",
                "process_anomaly": process_anomaly, "network_anomaly": network_anomaly,
                "config_change": config_change, "known_vulnerability": known_vuln,
            })
            if process_anomaly or network_anomaly:
                flags_all.append({"resource_uid": resource_uid, "category": "workload_anomaly",
                                  "severity": "high", "title": "Anomale Workload-Aktivität",
                                  "evidence": workload_name})

        for item in (raw.get("activity") or [])[:max_activity]:
            if not isinstance(item, dict):
                continue
            activity_all.append({
                "ts": _clean(item.get("ts", db.now()), 40), "provider": provider,
                "account_ref": account_ref, "region": region,
                "resource_uid": resource_uid, "resource_type": resource_type,
                "principal": _clean(item.get("principal", "unbekannt"), 200) or "unbekannt",
                "action": _clean(item.get("action", "unbekannt"), 200) or "unbekannt",
                "src_ip": _clean(item.get("src_ip", ""), 100),
                "result": _clean(item.get("result", "unbekannt"), 80) or "unbekannt",
                "severity": _clean(item.get("severity", "unbekannt"), 40) or "unbekannt",
                "rule_id": _clean(item.get("rule", ""), 80),
                "alert_uid": _clean(item.get("alert_uid", ""), 120),
            })

        for item in (raw.get("ti") or parsed.get("ti") or [])[:max_ti]:
            if not isinstance(item, dict):
                continue
            indicator = _clean(item.get("indicator", ""), 300)
            if not indicator:
                continue
            ti_all.append({
                "resource_uid": resource_uid, "indicator": indicator,
                "indicator_type": _clean(item.get("type", "unbekannt"), 80) or "unbekannt",
                "source": _clean(item.get("source", "lokales Inventar"), 200) or "lokales Inventar",
                "confidence": max(0, min(100, int(item.get("confidence", 0) or 0))),
                "observed_at": _clean(item.get("observed_at", ""), 40),
                "mitre": _clean(item.get("mitre", ""), 40),
            })

        for item in (raw.get("services") or [])[:100]:
            entry = item if isinstance(item, dict) else {"name": str(item)}
            service_name = _clean(entry.get("name", entry.get("service", "unbekannt")), 120) or "unbekannt"
            exposure = _clean(entry.get("exposure", "unbekannt"), 80) or "unbekannt"
            services_all.append({"resource_uid": resource_uid, "service_name": service_name,
                                 "category": _clean(entry.get("category", "unbekannt"), 80) or "unbekannt",
                                 "exposure": exposure, "verified": 0})
            if exposure.lower() in ("public", "internet"):
                flags_all.append({"resource_uid": resource_uid, "category": "service_exposed",
                                  "severity": "high", "title": "Öffentlich exponierter Dienst",
                                  "evidence": service_name})

        for item in (raw.get("identities") or [])[:max_identities]:
            if not isinstance(item, dict):
                continue
            principal_ref = _clean(item.get("principal_ref", item.get("name", "")), 200)
            if not principal_ref:
                continue
            identity_uid = "PHASE22-IDN-" + hashlib.sha256(
                (provider + principal_ref).encode()).hexdigest()[:16].upper()
            access = _clean(item.get("access_level", "unbekannt"), 120) or "unbekannt"
            identities_all.append({
                "identity_uid": identity_uid, "resource_uid": resource_uid, "provider": provider,
                "principal_ref": principal_ref,
                "principal_type": _clean(item.get("type", "unbekannt"), 80) or "unbekannt",
                "display_name": _clean(item.get("name", principal_ref), 200),
                "access_level": access, "source_ref": _clean(source_ref, 200), "verified": 0,
            })
            if access.lower() in ("owner", "admin", "administrator", "root", "*"):
                flags_all.append({"resource_uid": resource_uid, "category": "privileged_principal",
                                  "severity": "high", "title": "Privilegierter Cloud-Principal",
                                  "evidence": principal_ref + " (" + access + ")"})
            for permission in (item.get("permissions") or [])[:max_permissions]:
                perm = permission if isinstance(permission, dict) else {"name": str(permission)}
                perm_name = _clean(perm.get("name", perm.get("permission", "")), 200)
                if not perm_name:
                    continue
                scope = _clean(perm.get("scope", "unbekannt"), 200) or "unbekannt"
                effect = _clean(perm.get("effect", "unbekannt"), 60) or "unbekannt"
                score = 30 if perm_name.lower() in ("*", "*:*", "administratoraccess") or \
                    "admin" in perm_name.lower() else (18 if effect.lower() == "allow" else 4)
                permissions_all.append({
                    "identity_uid": identity_uid, "permission": perm_name, "scope": scope,
                    "effect": effect, "risk_score": score,
                })
                if score >= 30:
                    flags_all.append({"resource_uid": resource_uid, "category": "wildcard_permission",
                                      "severity": "high", "title": "Sehr weitreichende Berechtigung",
                                      "evidence": perm_name + " auf " + scope})

        for item in (raw.get("networks") or [])[:100]:
            if not isinstance(item, dict):
                continue
            cidr = _clean(item.get("cidr", item.get("address", "")), 100)
            if not cidr:
                continue
            is_public = bool(item.get("public", False)) or cidr in ("0.0.0.0/0", "::/0")
            ports = _clean(item.get("ports", item.get("port", "unbekannt")), 120) or "unbekannt"
            score = 45 if cidr in ("0.0.0.0/0", "::/0") else (20 if is_public else 0)
            networks_all.append({"resource_uid": resource_uid, "cidr": cidr,
                                 "public_access": int(is_public), "ports": ports,
                                 "protocol": _clean(item.get("protocol", "unbekannt"), 60) or "unbekannt",
                                 "risk_score": score})
            if score >= 45:
                flags_all.append({"resource_uid": resource_uid, "category": "open_network",
                                  "severity": "high", "title": "Netzwerk für alle Quellen offen",
                                  "evidence": cidr + " / " + ports})

        for item in (raw.get("storage") or [])[:100]:
            if not isinstance(item, dict):
                continue
            bucket_ref = _clean(item.get("name", item.get("bucket", "")), 200)
            if not bucket_ref:
                continue
            public_bucket = bool(item.get("public", False))
            storage_enc = _clean(item.get("encryption", "unbekannt"), 80) or "unbekannt"
            score = (35 if public_bucket else 0) + \
                (25 if storage_enc.lower() in ("none", "disabled", "false", "off") else 0)
            storages_all.append({"resource_uid": resource_uid, "bucket_ref": bucket_ref,
                                 "encryption": storage_enc, "public_access": int(public_bucket),
                                 "versioning": int(bool(item.get("versioning", False))),
                                 "risk_score": score})
            if public_bucket:
                flags_all.append({"resource_uid": resource_uid, "category": "public_storage",
                                  "severity": "high", "title": "Öffentlich lesbarer Storage",
                                  "evidence": bucket_ref})
            encryption_all.append({"resource_uid": resource_uid, "kind": "storage",
                                   "status": storage_enc,
                                   "key_ref": _clean(item.get("key_ref", ""), 120),
                                   "risk_score": 25 if storage_enc.lower() in
                                   ("none", "disabled", "false", "off") else 0})

        for item in (raw.get("configs") or [])[:200]:
            if not isinstance(item, dict):
                continue
            key = _clean(item.get("key", ""), 120)
            if not key:
                continue
            redacted = "[REDACTED]" if SECRET_NAME_PATTERN.search(key) else redact(item.get("value", ""), 200)
            score = 35 if SECRET_NAME_PATTERN.search(key) else \
                (20 if str(item.get("value", "")).lower() in ("true", "enabled", "all") else 5)
            configs_all.append({"resource_uid": resource_uid, "key": key,
                                "value_redacted": redacted,
                                "category": _clean(item.get("category", "unbekannt"), 80) or "unbekannt",
                                "risk_score": score})
            hit = _candidate_secret(item.get("value", ""), key)
            if hit:
                if len(secrets_all) < max_secrets:
                    secrets_all.append({"resource_uid": resource_uid, "identity_uid": "",
                                        "location": "config", "kind": hit[0],
                                        "redacted_value": "[REDACTED]", "fingerprint": hit[1]})
                flags_all.append({"resource_uid": resource_uid, "category": "cloud_secret",
                                  "severity": "high", "title": "Geheimnis im Cloud-Inventar",
                                  "evidence": key + " = [REDACTED]"})

        for control in tags[:20]:
            if control.upper().startswith(("CIS-", "CTRL-", "AC-", "SC-")):
                compliance_all.append({"resource_uid": resource_uid, "control_id": control,
                                       "control_title": "unbekannt", "status": "unbekannt"})

    for item in (parsed.get("organizations") or [])[:200]:
        if not isinstance(item, dict) or not _clean(item.get("ref", ""), 200):
            continue
        organizations_all.append({
            "provider": _clean(item.get("provider", parsed.get("provider", "unbekannt")), 40).lower(),
            "org_ref": _clean(item.get("ref", item.get("org_ref", "")), 200),
            "parent_ref": _clean(item.get("parent_ref", ""), 200),
            "name": _clean(item.get("name", "unbekannt"), 200) or "unbekannt",
        })
    for item in (parsed.get("accounts") or [])[:500]:
        if not isinstance(item, dict) or not _clean(item.get("account_ref", ""), 200):
            continue
        accounts_all.append({
            "provider": _clean(item.get("provider", parsed.get("provider", "unbekannt")), 40).lower(),
            "account_ref": _clean(item.get("account_ref", ""), 200),
            "subscription_ref": _clean(item.get("subscription_ref", ""), 200),
            "project_ref": _clean(item.get("project_ref", ""), 200),
            "org_ref": _clean(item.get("org_ref", ""), 200),
            "tenant_ref": _clean(item.get("tenant_ref", ""), 200),
            "name": _clean(item.get("name", "unbekannt"), 200) or "unbekannt",
            "owner": _clean(item.get("owner", "unbekannt"), 200) or "unbekannt",
            "tech_contact": _clean(item.get("tech_contact", "unbekannt"), 200) or "unbekannt",
            "criticality": _clean(item.get("criticality", "unbekannt"), 80) or "unbekannt",
            "regions": [_clean(r, 120) for r in (item.get("regions") or [])[:100] if isinstance(r, str)],
            "permission_scope": _clean(item.get("permission_scope", "unbekannt"), 120) or "unbekannt",
        })
    for item in (parsed.get("subscriptions") or [])[:500]:
        if isinstance(item, dict) and _clean(item.get("ref", ""), 200):
            subscriptions_all.append({
                "provider": _clean(item.get("provider", parsed.get("provider", "unbekannt")), 40).lower(),
                "subscription_ref": _clean(item.get("ref", ""), 200),
                "account_ref": _clean(item.get("account_ref", ""), 200),
                "name": _clean(item.get("name", "unbekannt"), 200) or "unbekannt",
            })
    for item in (parsed.get("projects") or [])[:500]:
        if isinstance(item, dict) and _clean(item.get("ref", ""), 200):
            projects_all.append({
                "provider": _clean(item.get("provider", parsed.get("provider", "unbekannt")), 40).lower(),
                "project_ref": _clean(item.get("ref", ""), 200),
                "account_ref": _clean(item.get("account_ref", ""), 200),
                "name": _clean(item.get("name", "unbekannt"), 200) or "unbekannt",
            })
    for item in (parsed.get("regions") or [])[:500]:
        if isinstance(item, dict) and _clean(item.get("region", ""), 120):
            regions_all.append({
                "provider": _clean(item.get("provider", parsed.get("provider", "unbekannt")), 40).lower(),
                "account_ref": _clean(item.get("account_ref", ""), 200),
                "region": _clean(item.get("region", ""), 120),
            })
    for resource in resources:
        account_ref = resource["account_ref"]
        if account_ref and not any(a["account_ref"] == account_ref for a in accounts_all):
            accounts_all.append({
                "provider": resource["provider"], "account_ref": account_ref,
                "subscription_ref": "", "project_ref": "", "org_ref": "", "tenant_ref": "",
                "name": account_ref, "owner": "unbekannt", "tech_contact": "unbekannt",
                "criticality": "unbekannt", "regions": [resource["region"]],
                "permission_scope": "unbekannt",
            })
        if not any(r["region"] == resource["region"] and r["account_ref"] == account_ref
                   for r in regions_all):
            regions_all.append({"provider": resource["provider"], "account_ref": account_ref,
                                "region": resource["region"]})
    for item in (parsed.get("activity") or [])[:max_activity]:
        if not isinstance(item, dict) or not _clean(item.get("action", ""), 200):
            continue
        activity_all.append({
            "ts": _clean(item.get("ts", db.now()), 40),
            "provider": _clean(item.get("provider", parsed.get("provider", "unbekannt")), 40).lower(),
            "account_ref": _clean(item.get("account_ref", ""), 200),
            "region": _clean(item.get("region", "unbekannt"), 120) or "unbekannt",
            "resource_uid": _clean(item.get("resource_uid", ""), 120),
            "resource_type": _clean(item.get("resource_type", "unbekannt"), 120) or "unbekannt",
            "principal": _clean(item.get("principal", "unbekannt"), 200) or "unbekannt",
            "action": _clean(item.get("action", ""), 200),
            "src_ip": _clean(item.get("src_ip", ""), 100),
            "result": _clean(item.get("result", "unbekannt"), 80) or "unbekannt",
            "severity": _clean(item.get("severity", "unbekannt"), 40) or "unbekannt",
            "rule_id": _clean(item.get("rule", ""), 80),
            "alert_uid": _clean(item.get("alert_uid", ""), 120),
        })
    for item in (parsed.get("ti") or [])[:max_ti]:
        if isinstance(item, dict) and _clean(item.get("indicator", ""), 300):
            ti_all.append({
                "resource_uid": _clean(item.get("resource_uid", ""), 120),
                "indicator": _clean(item.get("indicator", ""), 300),
                "indicator_type": _clean(item.get("type", "unbekannt"), 80) or "unbekannt",
                "source": _clean(item.get("source", "lokales Inventar"), 200) or "lokales Inventar",
                "confidence": max(0, min(100, int(item.get("confidence", 0) or 0))),
                "observed_at": _clean(item.get("observed_at", ""), 40),
                "mitre": _clean(item.get("mitre", ""), 40),
            })

    by_uid = {r["resource_uid"]: r for r in resources}
    for flag in flags_all:
        target = by_uid.get(flag["resource_uid"])
        if target:
            target["flags"].append({k: v for k, v in flag.items() if k != "resource_uid"})

    return {
        "inventory_uid": inventory_uid, "source": _clean(source, 60) or "manual",
        "source_ref": _clean(source_ref, 200), "name": _clean(parsed.get("name", "unbekannt"), 200),
        "spec_hash": doc_hash, "doc_bytes": len(encoded.encode("utf-8")),
        "resources_count": len(resources), "resources": resources, "flags": flags_all,
        "services": services_all, "identities": identities_all, "permissions": permissions_all,
        "networks": networks_all, "storages": storages_all, "encryption": encryption_all,
        "secrets": secrets_all, "configs": configs_all, "compliance": compliance_all,
        "accounts": accounts_all, "organizations": organizations_all,
        "subscriptions": subscriptions_all, "projects": projects_all, "regions": regions_all,
        "relationships": relationships_all, "containers": containers_all, "images": images_all,
        "container_events": container_events_all, "clusters": clusters_all,
        "k8s_resources": k8s_resources_all, "k8s_events": k8s_events_all,
        "workloads": workloads_all, "activity": activity_all, "ti": ti_all,
        "note": "Nicht vertrauenswürdiger lokaler Import; kein API-Abruf und keine Ausführung",
    }


def _tokens(resource: dict) -> set[str]:
    tokens = set()
    for value in (resource.get("name"), resource.get("resource_id"), resource.get("account_ref"),
                  resource.get("region")):
        if value and len(str(value)) >= 4:
            tokens.add(str(value).lower())
    for key, value in (resource.get("attributes") or {}).items():
        for part in re.split(r"[^A-Za-z0-9._:/-]+", str(value)):
            if len(part) >= 5:
                tokens.add(part.lower())
    for tag in resource.get("tags") or []:
        tokens.add(str(tag).lower())
    return tokens


def _correlate(con, resource: dict, high: int) -> tuple[list[dict], dict]:
    tokens = _tokens(resource)
    text = " ".join(tokens)
    iocs, vulns, assets, risks, identities, compliance = [], [], [], [], [], []
    for row in db.rows(con, "SELECT * FROM iocs WHERE active=1 LIMIT 2000"):
        value = str(row["value"] or "").lower()
        if value and value in tokens:
            iocs.append({"ioc_id": row["id"], "ioc_type": row["type"], "value": row["value"],
                         "source": row["source"], "confidence": row["confidence"]})
    for row in db.rows(con, "SELECT * FROM vulnerabilities WHERE closed_at IS NULL LIMIT 2000"):
        asset = str(row["asset_id"] or "").lower()
        cve = str(row["cve"] or "").lower()
        matched = ""
        if asset and asset in tokens:
            matched = "asset_id"
        elif cve and cve in text:
            matched = "cve_attribute"
        if matched:
            vulns.append({"vuln_id": row["id"], "cve": row["cve"], "title": row["title"],
                          "severity": row["severity"], "match_source": matched})
    for row in db.rows(con, "SELECT ci_uid,name,ip,verified FROM p18_ci LIMIT 2000"):
        matched = ""
        if row["ip"] and str(row["ip"]).lower() in tokens:
            matched = "ip"
        elif row["name"] and str(row["name"]).lower() in tokens:
            matched = "name"
        if matched:
            assets.append({"ci_uid": row["ci_uid"], "ci_name": row["name"],
                           "match_source": matched, "verified": int(row["verified"] or 0)})
    for link in assets:
        for row in db.rows(con, "SELECT id,level,score FROM risk_assessments WHERE asset_id=? "
                                "ORDER BY id DESC LIMIT 1", (link["ci_uid"],)):
            risks.append({"assessment_id": row["id"], "asset_id": link["ci_uid"],
                          "level": row["level"], "score": row["score"]})
    for row in db.rows(con, "SELECT * FROM p19_links LIMIT 2000"):
        if str(row["system_ref"] or "").lower() not in tokens:
            continue
        user = db.one(con, "SELECT username FROM users WHERE id=?", (row["user_id"],))
        snapshot = db.one(con, "SELECT risk_level,risk_score FROM p19_identities WHERE user_id=? "
                               "ORDER BY id DESC LIMIT 1", (row["user_id"],))
        identities.append({"user_id": row["user_id"],
                           "username": user["username"] if user else "unbekannt",
                           "system_ref": row["system_ref"], "access_level": row["access_level"],
                           "verified": int(row["verified"] or 0),
                           "risk_level": snapshot["risk_level"] if snapshot else "unbekannt",
                           "risk_score": snapshot["risk_score"] if snapshot else None})
    tag_ids = {str(t).upper() for t in resource.get("tags") or []}
    if tag_ids:
        for row in db.rows(con, "SELECT * FROM compliance_controls LIMIT 2000"):
            if str(row["id"]).upper() in tag_ids or str(row["code"]).upper() in tag_ids:
                assessment = db.one(con, "SELECT status,score FROM control_assessments WHERE control_id=? "
                                         "ORDER BY id DESC LIMIT 1", (row["id"],))
                compliance.append({"control_id": row["id"], "code": row["code"],
                                   "title": row["title"],
                                   "status": assessment["status"] if assessment else "unbekannt",
                                   "score": assessment["score"] if assessment else None})
    return (iocs, vulns, assets, risks, identities, compliance), {
        "iocs": iocs, "vulns": vulns, "assets": assets, "risks": risks,
        "identities": identities, "compliance": compliance,
    }


def analyze(con, parsed: dict) -> dict:
    high = _int_setting(con, "cloud.risk.high", config.CLOUD_RISK_HIGH)
    results = []
    networks = parsed.get("networks", [])
    storages = parsed.get("storages", [])
    permissions = parsed.get("permissions", [])
    cloud_identities = parsed.get("identities", [])
    for resource in parsed["resources"]:
        uid = resource["resource_uid"]
        flags = list(resource.get("flags", []))
        score = sum({"high": 35, "medium": 18, "low": 6, "critical": 45}.get(f["severity"], 0)
                    for f in flags)
        score += min(25, sum(n["risk_score"] for n in networks
                             if n["resource_uid"] == uid) // 2)
        score += min(25, sum(s["risk_score"] for s in storages
                             if s["resource_uid"] == uid) // 2)
        score += min(20, sum(p["risk_score"] for p in permissions
                             if p["identity_uid"] in {i["identity_uid"] for i in cloud_identities
                                                      if i["resource_uid"] == uid}) // 4)
        correlated, links = _correlate(con, resource, high)
        iocs, vulns, assets, risks, p19_identities, compliance = correlated
        if iocs:
            score += 35
            flags.append({"resource_uid": uid, "category": "ioc_match", "severity": "high",
                          "title": "Übereinstimmung mit vorhandenem IOC",
                          "evidence": ", ".join(i["value"] for i in iocs[:5])})
        if vulns:
            score += 25
            flags.append({"resource_uid": uid, "category": "vulnerability_link", "severity": "high",
                          "title": "Ressource mit bekannter Schwachstelle korreliert",
                          "evidence": ", ".join(v["cve"] or v["title"] for v in vulns[:5])})
        score = min(100, score)
        level = "critical" if score >= max(90, high + 20) else \
            "high" if score >= high else "medium" if score >= 40 else "low" if score > 0 else "unbekannt"
        results.append({**resource, "risk_score": score, "risk_level": level, "flags": flags,
                        **links})
    return {"resources": results, "inventory": parsed}


def _insert_events(con, analysis: dict) -> int:
    created = 0
    for resource in analysis["resources"]:
        if resource["risk_level"] not in ("high", "critical"):
            continue
        uid = "PHASE22-EVT-" + hashlib.sha256(resource["resource_uid"].encode()).hexdigest()[:12].upper()
        if db.one(con, "SELECT id FROM events WHERE event_uid=?", (uid,)):
            continue
        ts = db.now()
        event = {
            "event_uid": uid, "ts": ts, "source": "PHASE22-CLOUD", "source_type": "cloud",
            "target": resource["name"], "severity": resource["risk_level"],
            "title": f"P22 Cloud-Risiko {resource['provider']} {resource['name'][:100]}",
            "description": redact("; ".join(f["title"] for f in resource["flags"][:5]), 800),
            "raw": json.dumps({"resource_uid": resource["resource_uid"],
                               "risk_score": resource["risk_score"]}, ensure_ascii=False),
            "host_name": resource["name"][:200],
        }
        con.execute(
            "INSERT INTO events(event_uid,ts,received_at,source,source_type,target,src_ip,dst_ip,"
            "dst_port,event_type,severity,title,description,raw,status,mitre,asset_id,is_demo,"
            "normalized_json,user_name,host_name,source_id,ingest_endpoint_id,collector_id,"
            "latency_ms,enrichment_status) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (uid, ts, ts, event["source"], event["source_type"], event["target"][:500], "", "", "",
             "generic", event["severity"], event["title"][:200], event["description"],
             event["raw"][:4000], "new", "T1580", "", 0, event["raw"][:4000], "",
             event["host_name"], resource["resource_uid"], "", "", 0, "enriched"))
        event_id = int(con.execute("SELECT last_insert_rowid()").fetchone()[0])
        row = db.one(con, "SELECT * FROM events WHERE id=?", (event_id,))
        alert_ids, incident_id = detection.evaluate_event(con, row)
        try:
            from . import soar
            soar.evaluate(con, row, [], incident_id)
        except Exception as exc:  # SOAR darf die Analyse nicht blockieren
            db.audit(con, "system", "cloud_soar_failed", "p22_resources",
                     resource["resource_uid"],
                     json.dumps({"error": redact(exc, 200)}, ensure_ascii=False), severity="warning")
        con.execute("INSERT OR IGNORE INTO p22_events(event_uid,resource_uid,event_id,severity,title,"
                    "created_at) VALUES(?,?,?,?,?,?)",
                    (uid, resource["resource_uid"], event_id, event["severity"],
                     event["title"][:200], ts))
        db.audit(con, "system", "cloud_event_created", "events", uid,
                 json.dumps({"alerts": alert_ids, "incident": incident_id,
                             "reason": "P22 Cloud-Risiko wurde an P4/SOAR übergeben"},
                            ensure_ascii=False), severity="warning")
        created += 1
    return created


def _finding(con, resource_uid: str, flag: dict, actor) -> bool:
    uid = "PHASE22-FND-" + hashlib.sha256(
        (resource_uid + flag["category"] + flag["title"]).encode()).hexdigest()[:16].upper()
    if db.one(con, "SELECT id FROM p22_findings WHERE finding_uid=?", (uid,)):
        return False
    con.execute(
        "INSERT INTO p22_findings(finding_uid,resource_uid,category,severity,title,evidence,status,"
        "owner,created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        (uid, resource_uid, flag["category"], flag["severity"], flag["title"][:200],
         redact(flag["evidence"], 500), "open", "unbekannt", str(actor)[:120], db.now(), db.now()))
    return True


def _value_equal(actual, expected) -> bool:
    if isinstance(expected, bool):
        return bool(actual) is expected
    if isinstance(expected, (int, float)) and not isinstance(actual, bool):
        try:
            return float(actual) == float(expected)
        except (TypeError, ValueError):
            return False
    return str(actual).strip().lower() == str(expected).strip().lower()


def _match_condition(condition: dict, facts: dict) -> tuple[bool, str]:
    if not isinstance(condition, dict):
        return False, ""
    if "all" in condition:
        matches, evidence = [], []
        for part in condition["all"]:
            hit, proof = _match_condition(part, facts)
            matches.append(hit)
            if proof:
                evidence.append(proof)
        return all(matches), "; ".join(evidence)[:400]
    if "any" in condition:
        matches, evidence = [], []
        for part in condition["any"]:
            hit, proof = _match_condition(part, facts)
            matches.append(hit)
            if proof:
                evidence.append(proof)
        return any(matches), "; ".join(evidence)[:400]
    source = str(condition.get("source", ""))
    rows = facts.get(source, [])
    if isinstance(rows, dict):
        rows = [rows]
    field = str(condition.get("field", ""))
    op = str(condition.get("op", "eq")).lower()
    expected = condition.get("value")
    hits = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        value = row.get(field)
        matched = False
        if op == "eq":
            matched = _value_equal(value, expected)
        elif op == "in":
            matched = any(_value_equal(value, item) for item in (expected or []))
        elif op == "contains":
            matched = str(expected).lower() in str(value or "").lower()
        elif op == "contains_any":
            matched = any(str(item).lower() in str(value or "").lower() for item in (expected or []))
        elif op == "regex":
            try:
                matched = bool(re.search(str(expected), str(value or "")))
            except re.error:
                matched = False
        elif op == "nonempty":
            matched = bool(value) and (not isinstance(value, (list, dict, str)) or len(value) > 0)
        elif op == "empty":
            matched = not bool(value)
        elif op == "missing":
            matched = value in (None, "", "unbekannt", [], {})
        elif op == "ne":
            matched = not _value_equal(value, expected)
        if matched:
            hits.append(row)
    if not hits:
        return False, ""
    proof = "; ".join(redact(json.dumps({k: h.get(k) for k in list(h)[:5] if k != "attributes"},
                                        ensure_ascii=False, sort_keys=True, default=str), 200)
                      for h in hits[:3])
    return True, proof[:400]


def _cspm_facts(parsed: dict, resource: dict) -> dict:
    uid = resource["resource_uid"]
    identities = [r for r in parsed.get("identities", []) if r["resource_uid"] == uid]
    identity_ids = {r["identity_uid"] for r in identities}
    clusters = [r for r in parsed.get("clusters", []) if r["resource_uid"] == uid]
    cluster_ids = {r["cluster_uid"] for r in clusters}
    res_fact = {**resource, "owner": resource.get("attributes", {}).get("owner", "unbekannt")}
    return {
        "resource": [res_fact],
        "networks": [r for r in parsed.get("networks", []) if r["resource_uid"] == uid],
        "storages": [r for r in parsed.get("storages", []) if r["resource_uid"] == uid],
        "configs": [r for r in parsed.get("configs", []) if r["resource_uid"] == uid],
        "permissions": [r for r in parsed.get("permissions", []) if r["identity_uid"] in identity_ids],
        "identities": identities,
        "containers": [r for r in parsed.get("containers", []) if r["resource_uid"] == uid],
        "images": [r for r in parsed.get("images", []) if r["resource_uid"] == uid],
        "workloads": [r for r in parsed.get("workloads", []) if r["resource_uid"] == uid],
        "clusters": clusters,
        "k8s": [r for r in parsed.get("k8s_resources", []) if r["cluster_uid"] in cluster_ids],
    }


def evaluate_cspm(con, parsed: dict, actor="system") -> dict:
    """Wertet aktivierte CSPM-Regeln gegen ein lokales Inventar aus."""
    rules = db.rows(con, "SELECT * FROM p22_cspm_rules WHERE enabled=1 ORDER BY rule_id")
    exceptions = {(r["rule_id"], r["resource_uid"]): dict(r) for r in db.rows(
        con, "SELECT * FROM p22_cspm_exceptions WHERE status='active'")}
    results = []
    for resource in parsed.get("resources", []):
        uid = resource["resource_uid"]
        facts = _cspm_facts(parsed, resource)
        for rule in rules:
            condition = _json(rule["conditions"], {})
            matched, evidence = _match_condition(condition, facts)
            exception = exceptions.get((rule["rule_id"], uid))
            status = "fail" if matched else "pass"
            if exception and matched:
                status = "exception"
                evidence = redact(exception["reason"], 300)
            result_uid = "PHASE22-CSPM-" + hashlib.sha256(
                (rule["rule_id"] + str(rule["version"]) + uid).encode()).hexdigest()[:16].upper()
            con.execute(
                "INSERT OR REPLACE INTO p22_cspm_results(result_uid,rule_id,rule_version,resource_uid,"
                "status,severity,evidence,exception_id,checked_at) VALUES(?,?,?,?,?,?,?,?,?)",
                (result_uid, rule["rule_id"], rule["version"], uid, status, rule["severity"],
                 evidence, exception["exception_uid"] if exception else "", db.now()))
            if status == "fail":
                _finding(con, uid, {"category": "cspm", "severity": rule["severity"],
                                    "title": rule["rule_id"] + ": " + rule["title"],
                                    "evidence": evidence}, actor)
            results.append({"rule_id": rule["rule_id"], "resource_uid": uid, "status": status,
                            "severity": rule["severity"], "evidence": evidence})
    return {"results": results,
            "failed": sum(1 for r in results if r["status"] == "fail"),
            "passed": sum(1 for r in results if r["status"] == "pass"),
            "exceptions": sum(1 for r in results if r["status"] == "exception")}


def _insert_extended(con, parsed: dict, actor: str, inventory_uid: str, reason: str = "") -> None:
    """Speichert erweiterte Inventarbestandteile ohne externe Abfragen."""
    def uid(prefix, *parts):
        return "PHASE22-" + prefix + "-" + hashlib.sha256(
            "".join(str(p) for p in parts).encode()).hexdigest()[:16].upper()

    for row in parsed.get("organizations", []):
        con.execute("INSERT OR IGNORE INTO p22_organizations(org_uid,provider,org_ref,parent_ref,name,"
                    "source,verified,created_at) VALUES(?,?,?,?,?,?,?,?)",
                    (uid("ORG", row["provider"], row["org_ref"]), row["provider"], row["org_ref"],
                     row["parent_ref"], row["name"], "lokales Inventar", 0, db.now()))
    account_uids = {}
    for row in parsed.get("accounts", []):
        account_uid = uid("ACC", row["provider"], row["account_ref"])
        account_uids[(row["provider"], row["account_ref"])] = account_uid
        con.execute("INSERT OR IGNORE INTO p22_accounts(account_uid,provider,account_ref,"
                    "subscription_ref,project_ref,org_ref,tenant_ref,name,owner,tech_contact,"
                    "criticality,regions,permission_scope,connection_status,last_sync,"
                    "last_security_check,source,verified,created_at,updated_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (account_uid, row["provider"], row["account_ref"], row["subscription_ref"],
                     row["project_ref"], row["org_ref"], row["tenant_ref"], row["name"],
                     row["owner"], row["tech_contact"], row["criticality"],
                     json.dumps(row["regions"]), row["permission_scope"], "prepared_unverified",
                     "", "", "lokales Inventar", 0, db.now(), db.now()))
    for row in parsed.get("subscriptions", []):
        con.execute("INSERT OR IGNORE INTO p22_subscriptions(subscription_uid,provider,"
                    "subscription_ref,account_uid,name,source,verified,created_at) VALUES(?,?,?,?,?,?,?,?)",
                    (uid("SUB", row["provider"], row["subscription_ref"]), row["provider"],
                     row["subscription_ref"], account_uids.get(
                         (row["provider"], row["account_ref"]), ""), row["name"],
                     "lokales Inventar", 0, db.now()))
    for row in parsed.get("projects", []):
        con.execute("INSERT OR IGNORE INTO p22_projects(project_uid,provider,project_ref,"
                    "account_uid,name,source,verified,created_at) VALUES(?,?,?,?,?,?,?,?)",
                    (uid("PRJ", row["provider"], row["project_ref"]), row["provider"],
                     row["project_ref"], account_uids.get((row["provider"], row["account_ref"]), ""),
                     row["name"], "lokales Inventar", 0, db.now()))
    for row in parsed.get("regions", []):
        con.execute("INSERT OR IGNORE INTO p22_regions(region_uid,provider,account_ref,region,"
                    "source,verified,created_at) VALUES(?,?,?,?,?,?,?)",
                    (uid("REG", row["provider"], row["account_ref"], row["region"]),
                     row["provider"], row["account_ref"], row["region"], "lokales Inventar", 0, db.now()))
    for row in parsed.get("relationships", []):
        con.execute("INSERT OR IGNORE INTO p22_resource_relationships(rel_uid,resource_uid,"
                    "target_type,target_ref,relation,source,created_at) VALUES(?,?,?,?,?,?,?)",
                    (uid("REL", row["resource_uid"], row["target_type"], row["target_ref"],
                         row["relation"]), row["resource_uid"], row["target_type"], row["target_ref"],
                     row["relation"], "lokales Inventar", db.now()))
    container_uids = {}
    for row in parsed.get("containers", []):
        container_uids[row["name"]] = row["container_uid"]
        con.execute("INSERT OR IGNORE INTO p22_containers(container_uid,resource_uid,cluster_uid,name,"
                    "container_id,image_ref,host,runtime,application,environment,status,criticality,"
                    "privileged,root_user,source,verified,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (row["container_uid"], row["resource_uid"], row["cluster_uid"], row["name"],
                     row["container_id"], row["image_ref"], row["host"], row["runtime"],
                     row["application"], row["environment"], row["status"], row["criticality"],
                     row["privileged"], row["root_user"], "lokales Inventar", 0, db.now()))
    for row in parsed.get("images", []):
        con.execute("INSERT OR IGNORE INTO p22_images(image_uid,resource_uid,container_uid,registry,"
                    "name,tag,digest,base_image,cves,signature,origin,source,verified,created_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (uid("IMG", row["resource_uid"], row["name"], row["tag"]),
                     row["resource_uid"], row["container_uid"], row["registry"], row["name"],
                     row["tag"], row["digest"], row["base_image"], json.dumps(row["cves"]),
                     row["signature"], row["origin"], "lokales Inventar", 0, db.now()))
    for row in parsed.get("container_events", []):
        con.execute("INSERT OR IGNORE INTO p22_container_events(event_uid,resource_uid,container_uid,"
                    "kind,detail,severity,source,created_at) VALUES(?,?,?,?,?,?,?,?)",
                    (uid("CEV", row["container_uid"], row["kind"], row["detail"], db.now()),
                     row["resource_uid"], row["container_uid"], row["kind"], row["detail"],
                     row["severity"], "lokales Inventar", db.now()))
    for row in parsed.get("clusters", []):
        con.execute("INSERT OR IGNORE INTO p22_k8s_clusters(cluster_uid,resource_uid,provider,"
                    "account_ref,name,region,version,status,api_exposure,integration,source,verified,"
                    "created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (row["cluster_uid"], row["resource_uid"], row["provider"], row["account_ref"],
                     row["name"], row["region"], row["version"], row["status"], row["api_exposure"],
                     row["integration"], "lokales Inventar", 0, db.now()))
    for row in parsed.get("k8s_resources", []):
        con.execute("INSERT OR IGNORE INTO p22_k8s_resources(k8s_uid,cluster_uid,kind,namespace,name,"
                    "privileged,host_network,host_pid,host_path,network_policy,rbac_risk,image_policy,"
                    "limits,source,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (uid("K8S", row["cluster_uid"], row["kind"], row["namespace"], row["name"]),
                     row["cluster_uid"], row["kind"], row["namespace"], row["name"],
                     row["privileged"], row["host_network"], row["host_pid"], row["host_path"],
                     row["network_policy"], row["rbac_risk"], row["image_policy"], row["limits"],
                     "lokales Inventar", db.now()))
    for row in parsed.get("k8s_events", []):
        con.execute("INSERT OR IGNORE INTO p22_k8s_events(event_uid,cluster_uid,kind,detail,severity,"
                    "source,created_at) VALUES(?,?,?,?,?,?,?)",
                    (uid("KEV", row["cluster_uid"], row["kind"], row["detail"], db.now()),
                     row["cluster_uid"], row["kind"], row["detail"], row["severity"],
                     "lokales Inventar", db.now()))
    for row in parsed.get("workloads", []):
        con.execute("INSERT OR IGNORE INTO p22_workloads(workload_uid,resource_uid,kind,name,runtime,"
                    "status,process_anomaly,network_anomaly,config_change,known_vulnerability,source,"
                    "created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                    (uid("WLD", row["resource_uid"], row["name"], row["kind"]),
                     row["resource_uid"], row["kind"], row["name"], row["runtime"], row["status"],
                     row["process_anomaly"], row["network_anomaly"], row["config_change"],
                     row["known_vulnerability"], "lokales Inventar", db.now()))
    for row in parsed.get("activity", []):
        con.execute("INSERT OR IGNORE INTO p22_activity(activity_uid,ts,provider,account_ref,region,"
                    "resource_uid,resource_type,principal,action,src_ip,result,severity,rule_id,"
                    "alert_uid,source,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (uid("ACT", row["ts"], row["provider"], row["principal"], row["action"],
                         row["src_ip"], db.now()),
                     row["ts"], row["provider"], row["account_ref"], row["region"],
                     row["resource_uid"], row["resource_type"], row["principal"], row["action"],
                     row["src_ip"], row["result"], row["severity"], row["rule_id"],
                     row["alert_uid"], "lokales Inventar", db.now()))
    for row in parsed.get("ti", []):
        con.execute("INSERT OR IGNORE INTO p22_ti_enrichments(enrichment_uid,resource_uid,indicator,"
                    "indicator_type,source,source_type,confidence,observed_at,mitre,created_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (uid("TIE", row["resource_uid"], row["indicator"], row["source"]),
                     row["resource_uid"], row["indicator"], row["indicator_type"], row["source"],
                     "local_stix", row["confidence"], row["observed_at"], row["mitre"], db.now()))
    for resource in parsed.get("resources", []):
        connector_uid = resource.get("connector_uid", "")
        if not connector_uid:
            continue
        provider = _clean(resource.get("provider", "unbekannt"), 40).lower()
        account_ref = _clean(resource.get("account_ref", parsed.get("account_ref", "")), 200)
        auth_mode = "local_inventory"
        connector = db.one(con, "SELECT connector_uid FROM p22_connectors WHERE connector_uid=?",
                           (connector_uid,))
        if not connector and provider in config.CLOUD_PROVIDERS and account_ref:
            con.execute(
                "INSERT OR IGNORE INTO p22_connectors(connector_uid,provider,account_ref,auth_mode,"
                "credential_ref,credential_fingerprint,endpoint_hint,config_status,status,enabled,"
                "verified,created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (connector_uid, provider, account_ref, auth_mode, "", "", "", "incomplete",
                 "prepared_unverified", 0, 0, str(actor)[:120], db.now(), db.now()))
            connector = db.one(con, "SELECT connector_uid FROM p22_connectors WHERE connector_uid=?",
                               (connector_uid,))
            if connector:
                audit_change(con, actor, "", "cloud_connector_prepared_from_inventory",
                             "p22_connectors", connector_uid, {},
                             {"provider": provider, "account_ref": account_ref,
                              "status": "prepared_unverified", "verified": 0, "enabled": 0},
                             reason or "Lokales Inventar", object_uid=connector_uid,
                             severity="warning")
        sync_connector_uid = connector["connector_uid"] if connector else connector_uid
        _connector_sync(con, sync_connector_uid, len(parsed.get("resources", [])), actor)
        _connector_health(con, sync_connector_uid, "local_import", "lokaler Import ausgewertet", actor)


def _connector_sync(con, connector_uid: str, items: int, actor: str, mode="local_import") -> dict:
    sync_uid = "PHASE22-SYN-" + uuid.uuid4().hex[:16].upper()
    con.execute(
        "INSERT INTO p22_connector_syncs(sync_uid,connector_uid,started_at,finished_at,status,mode,"
        "items,error_count,quota_remaining,rate_limit_status,retry_count,detail,source) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (sync_uid, connector_uid, db.now(), db.now(), "prepared_unverified", mode, items, 0,
         "nicht abgefragt", "nicht angefragt", 0,
         "Lokale Verarbeitung; kein Cloud-API-Aufruf und keine Authentifizierung", "lokales Inventar"))
    return dict(db.one(con, "SELECT * FROM p22_connector_syncs WHERE sync_uid=?", (sync_uid,)))


def _connector_health(con, connector_uid: str, status: str, detail: str, actor: str) -> None:
    con.execute(
        "INSERT INTO p22_connector_health(health_uid,connector_uid,ts,status,auth_status,last_success,"
        "failed_calls,permission_errors,quota_remaining,rate_limit_status,detail) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        ("PHASE22-HLT-" + uuid.uuid4().hex[:16].upper(),
         connector_uid, db.now(), status, "unbekannt", "", 0, 0, "nicht abgefragt",
         "nicht angefragt", redact(detail, 300)))


def import_inventory(con, source: str, source_ref: str, document, reason: str,
                     actor, client_ip, actor_id=None) -> dict:
    if not str(reason or "").strip():
        raise ValueError("Begründung ist erforderlich")
    parsed = parse_inventory(document, source, source_ref, _settings(con))
    if db.one(con, "SELECT inventory_uid FROM p22_inventories WHERE source=? AND spec_hash=?",
              (parsed["source"], parsed["spec_hash"])):
        raise ValueError("Dieses Cloud-Inventar wurde bereits importiert")
    analysis = analyze(con, parsed)
    con.execute(
        "INSERT INTO p22_inventories(inventory_uid,source,source_ref,name,spec_hash,doc_bytes,"
        "resources_count,status,imported_by,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
        (parsed["inventory_uid"], parsed["source"], parsed["source_ref"], parsed["name"],
         parsed["spec_hash"], parsed["doc_bytes"], parsed["resources_count"], "imported",
         str(actor)[:120], db.now()))
    for resource in analysis["resources"]:
        con.execute(
            "INSERT INTO p22_resources(resource_uid,inventory_uid,connector_uid,provider,account_ref,"
            "resource_type,name,region,resource_id,risk_score,risk_level,verified,attributes,created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (resource["resource_uid"], resource["inventory_uid"], resource["connector_uid"],
             resource["provider"], resource["account_ref"], resource["resource_type"],
             resource["name"], resource["region"], resource["resource_id"], resource["risk_score"],
             resource["risk_level"], 0,
             json.dumps({"attributes": resource["attributes"], "tags": resource["tags"]},
                        ensure_ascii=False), db.now()))
        for row in parsed["services"]:
            if row["resource_uid"] == resource["resource_uid"]:
                con.execute("INSERT OR IGNORE INTO p22_services(service_uid,resource_uid,service_name,"
                            "category,exposure,verified,created_at) VALUES(?,?,?,?,?,?,?)",
                            ("PHASE22-SVC-" + _fingerprint(
                                row["resource_uid"] + row["service_name"]).upper(),
                             row["resource_uid"], row["service_name"], row["category"],
                             row["exposure"], 0, db.now()))
        for row in parsed["identities"]:
            if row["resource_uid"] != resource["resource_uid"]:
                continue
            con.execute("INSERT OR IGNORE INTO p22_cloud_identities(identity_uid,resource_uid,provider,"
                        "principal_ref,principal_type,display_name,access_level,source_ref,verified,"
                        "created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                        (row["identity_uid"], row["resource_uid"], row["provider"],
                         row["principal_ref"], row["principal_type"], row["display_name"],
                         row["access_level"], row["source_ref"], 0, db.now()))
            for perm in parsed["permissions"]:
                if perm["identity_uid"] != row["identity_uid"]:
                    continue
                con.execute("INSERT OR IGNORE INTO p22_permissions(permission_uid,identity_uid,"
                            "permission,scope,effect,risk_score,created_at) VALUES(?,?,?,?,?,?,?)",
                            ("PHASE22-PRM-" + _fingerprint(
                                row["identity_uid"] + perm["permission"] + perm["scope"]).upper(),
                             row["identity_uid"], perm["permission"], perm["scope"], perm["effect"],
                             perm["risk_score"], db.now()))
        for row in parsed["networks"]:
            if row["resource_uid"] == resource["resource_uid"]:
                con.execute("INSERT OR IGNORE INTO p22_networks(network_uid,resource_uid,cidr,"
                            "public_access,ports,protocol,risk_score,created_at) VALUES(?,?,?,?,?,?,?,?)",
                            ("PHASE22-NET-" + _fingerprint(
                                row["resource_uid"] + row["cidr"]).upper(),
                             row["resource_uid"], row["cidr"], row["public_access"], row["ports"],
                             row["protocol"], row["risk_score"], db.now()))
        for row in parsed["storages"]:
            if row["resource_uid"] == resource["resource_uid"]:
                con.execute("INSERT OR IGNORE INTO p22_storages(storage_uid,resource_uid,bucket_ref,"
                            "encryption,public_access,versioning,risk_score,created_at) "
                            "VALUES(?,?,?,?,?,?,?,?)",
                            ("PHASE22-STG-" + _fingerprint(
                                row["resource_uid"] + row["bucket_ref"]).upper(),
                             row["resource_uid"], row["bucket_ref"], row["encryption"],
                             row["public_access"], row["versioning"], row["risk_score"], db.now()))
        for row in parsed["encryption"]:
            if row["resource_uid"] == resource["resource_uid"]:
                con.execute("INSERT OR IGNORE INTO p22_encryption(encryption_uid,resource_uid,kind,"
                            "status,key_ref,risk_score,created_at) VALUES(?,?,?,?,?,?,?)",
                            ("PHASE22-ENC-" + _fingerprint(
                                row["resource_uid"] + row["kind"]).upper(),
                             row["resource_uid"], row["kind"], row["status"], row["key_ref"],
                             row["risk_score"], db.now()))
        for row in parsed["secrets"]:
            if row["resource_uid"] == resource["resource_uid"]:
                con.execute("INSERT OR IGNORE INTO p22_secrets(secret_uid,resource_uid,identity_uid,"
                            "location,kind,redacted_value,fingerprint,created_at) VALUES(?,?,?,?,?,?,?,?)",
                            ("PHASE22-SEC-" + _fingerprint(
                                row["resource_uid"] + row["location"] + row["fingerprint"]).upper(),
                             row["resource_uid"], row["identity_uid"], row["location"], row["kind"],
                             "[REDACTED]", row["fingerprint"], db.now()))
        for row in parsed["configs"]:
            if row["resource_uid"] == resource["resource_uid"]:
                con.execute("INSERT OR IGNORE INTO p22_configs(config_uid,resource_uid,key,"
                            "value_redacted,category,risk_score,created_at) VALUES(?,?,?,?,?,?,?)",
                            ("PHASE22-CFG-" + _fingerprint(
                                row["resource_uid"] + row["key"]).upper(),
                             row["resource_uid"], row["key"], row["value_redacted"],
                             row["category"], row["risk_score"], db.now()))
        for row in parsed["compliance"]:
            if row["resource_uid"] == resource["resource_uid"]:
                con.execute("INSERT OR IGNORE INTO p22_compliance_links(link_uid,resource_uid,"
                            "control_id,control_title,status,created_at) VALUES(?,?,?,?,?,?)",
                            ("PHASE22-CMP-" + _fingerprint(
                                row["resource_uid"] + row["control_id"]).upper(),
                             row["resource_uid"], row["control_id"], row["control_title"],
                             row["status"], db.now()))
        for link in resource["iocs"]:
            con.execute("INSERT OR IGNORE INTO p22_ioc_links(link_uid,resource_uid,ioc_id,ioc_type,"
                        "value,source,confidence,created_at) VALUES(?,?,?,?,?,?,?,?)",
                        ("PHASE22-IOC-" + _fingerprint(
                            resource["resource_uid"] + str(link["ioc_id"])).upper(),
                         resource["resource_uid"], link["ioc_id"], link["ioc_type"], link["value"],
                         link["source"], link["confidence"], db.now()))
        for link in resource["vulns"]:
            con.execute("INSERT OR IGNORE INTO p22_vuln_links(link_uid,resource_uid,vuln_id,cve,title,"
                        "severity,match_source,created_at) VALUES(?,?,?,?,?,?,?,?)",
                        ("PHASE22-VUL-" + _fingerprint(
                            resource["resource_uid"] + str(link["vuln_id"]) + link["match_source"]).upper(),
                         resource["resource_uid"], link["vuln_id"], link["cve"], link["title"][:200],
                         link["severity"], link["match_source"], db.now()))
        for link in resource["assets"]:
            con.execute("INSERT OR IGNORE INTO p22_asset_links(link_uid,resource_uid,ci_uid,ci_name,"
                        "match_source,verified,created_at) VALUES(?,?,?,?,?,?,?)",
                        ("PHASE22-AST-" + _fingerprint(
                            resource["resource_uid"] + link["ci_uid"] + link["match_source"]).upper(),
                         resource["resource_uid"], link["ci_uid"], link["ci_name"],
                         link["match_source"], link["verified"], db.now()))
        for link in resource["risks"]:
            con.execute("INSERT OR IGNORE INTO p22_risk_links(link_uid,resource_uid,assessment_id,"
                        "level,score,created_at) VALUES(?,?,?,?,?,?)",
                        ("PHASE22-RSK-" + _fingerprint(
                            resource["resource_uid"] + str(link["assessment_id"])).upper(),
                         resource["resource_uid"], link["assessment_id"], link["level"],
                         link["score"], db.now()))
        for flag in resource["flags"]:
            _finding(con, resource["resource_uid"], flag, actor)
    _insert_extended(con, parsed, str(actor), parsed["inventory_uid"], reason)
    cspm = evaluate_cspm(con, parsed, str(actor))
    high = _int_setting(con, "cloud.risk.high", config.CLOUD_RISK_HIGH)
    weights = {"critical": 15, "high": 10, "medium": 5, "low": 2}
    analysis_by_uid = {r["resource_uid"]: r for r in analysis["resources"]}
    for result in cspm["results"]:
        if result["status"] != "fail":
            continue
        row = db.one(con, "SELECT risk_score FROM p22_resources WHERE resource_uid=?",
                     (result["resource_uid"],))
        if not row:
            continue
        score = min(100, float(row["risk_score"] or 0) + weights.get(result["severity"], 2))
        level = "critical" if score >= max(90, high + 20) else \
            "high" if score >= high else "medium" if score >= 40 else "low" if score > 0 else "unbekannt"
        con.execute("UPDATE p22_resources SET risk_score=?,risk_level=? WHERE resource_uid=?",
                    (score, level, result["resource_uid"]))
        item = analysis_by_uid.get(result["resource_uid"])
        if item:
            item["risk_score"], item["risk_level"] = score, level
    events = _insert_events(con, analysis)
    audit_change(con, actor, client_ip, "cloud_inventory_imported", "p22_inventories",
                 parsed["inventory_uid"], {}, {"resources": len(analysis["resources"]),
                 "high_risk": sum(1 for r in analysis["resources"]
                                  if r["risk_level"] in ("high", "critical")),
                 "cspm_failed": cspm["failed"], "events": events}, reason, actor_id=actor_id,
                 object_uid=parsed["inventory_uid"], severity="warning")
    return resource_detail(con, analysis["resources"][0]["resource_uid"]) if analysis["resources"] else \
        {"inventory": dict(db.one(con, "SELECT * FROM p22_inventories WHERE inventory_uid=?",
                                  (parsed["inventory_uid"],)))}


def refresh(con, reason: str, actor, client_ip, actor_id=None) -> dict:
    """Bestehende Ressourcen gegen aktuelle P7/P8/P11/P12/P18/P19-Daten neu korrelieren."""
    limit = _int_setting(con, "cloud.review.max_items", config.CLOUD_MAX_REVIEW_ITEMS)
    rows = db.rows(con, "SELECT * FROM p22_resources ORDER BY id DESC LIMIT ?", (limit,))
    updated = []
    for row in rows:
        attributes = _json(row["attributes"], {})
        resource = dict(row)
        resource["attributes"] = attributes.get("attributes") if isinstance(attributes, dict) else {}
        resource["tags"] = attributes.get("tags", []) if isinstance(attributes, dict) else []
        resource["flags"] = []
        result = analyze(con, {"resources": [resource]})["resources"][0]
        con.execute("UPDATE p22_resources SET risk_score=?,risk_level=? WHERE resource_uid=?",
                    (result["risk_score"], result["risk_level"], row["resource_uid"]))
        updated.append(result)
        for link in result["iocs"]:
            con.execute("INSERT OR IGNORE INTO p22_ioc_links(link_uid,resource_uid,ioc_id,ioc_type,"
                        "value,source,confidence,created_at) VALUES(?,?,?,?,?,?,?,?)",
                        ("PHASE22-IOC-" + _fingerprint(
                            row["resource_uid"] + str(link["ioc_id"])).upper(),
                         row["resource_uid"], link["ioc_id"], link["ioc_type"], link["value"],
                         link["source"], link["confidence"], db.now()))
        for link in result["vulns"]:
            con.execute("INSERT OR IGNORE INTO p22_vuln_links(link_uid,resource_uid,vuln_id,cve,title,"
                        "severity,match_source,created_at) VALUES(?,?,?,?,?,?,?,?)",
                        ("PHASE22-VUL-" + _fingerprint(
                            row["resource_uid"] + str(link["vuln_id"]) + link["match_source"]).upper(),
                         row["resource_uid"], link["vuln_id"], link["cve"], link["title"][:200],
                         link["severity"], link["match_source"], db.now()))
        for link in result["assets"]:
            con.execute("INSERT OR IGNORE INTO p22_asset_links(link_uid,resource_uid,ci_uid,ci_name,"
                        "match_source,verified,created_at) VALUES(?,?,?,?,?,?,?)",
                        ("PHASE22-AST-" + _fingerprint(
                            row["resource_uid"] + link["ci_uid"] + link["match_source"]).upper(),
                         row["resource_uid"], link["ci_uid"], link["ci_name"],
                         link["match_source"], link["verified"], db.now()))
        for link in result["risks"]:
            con.execute("INSERT OR IGNORE INTO p22_risk_links(link_uid,resource_uid,assessment_id,"
                        "level,score,created_at) VALUES(?,?,?,?,?,?)",
                        ("PHASE22-RSK-" + _fingerprint(
                            row["resource_uid"] + str(link["assessment_id"])).upper(),
                         row["resource_uid"], link["assessment_id"], link["level"],
                         link["score"], db.now()))
    events = _insert_events(con, {"resources": updated})
    audit_change(con, actor, client_ip, "cloud_analysis_refreshed", "p22_resources", "all", {},
                 {"resources": len(rows), "events": events}, reason, actor_id=actor_id,
                 object_uid="refresh")
    return {"resources": len(rows), "events": events}


def overview(con) -> dict:
    def count(sql, args=()):
        return db.one(con, sql, args)["n"]
    return {
        "connectors": count("SELECT COUNT(*) n FROM p22_connectors"),
        "unverified_connectors": count("SELECT COUNT(*) n FROM p22_connectors WHERE verified=0"),
        "inventories": count("SELECT COUNT(*) n FROM p22_inventories"),
        "resources": count("SELECT COUNT(*) n FROM p22_resources"),
        "high_risk": count("SELECT COUNT(*) n FROM p22_resources WHERE risk_level IN ('high','critical')"),
        "services": count("SELECT COUNT(*) n FROM p22_services"),
        "identities": count("SELECT COUNT(*) n FROM p22_cloud_identities"),
        "permissions": count("SELECT COUNT(*) n FROM p22_permissions"),
        "networks": count("SELECT COUNT(*) n FROM p22_networks"),
        "storages": count("SELECT COUNT(*) n FROM p22_storages"),
        "secrets": count("SELECT COUNT(*) n FROM p22_secrets"),
        "findings": count("SELECT COUNT(*) n FROM p22_findings WHERE status='open'"),
        "vuln_links": count("SELECT COUNT(*) n FROM p22_vuln_links"),
        "ioc_links": count("SELECT COUNT(*) n FROM p22_ioc_links"),
        "asset_links": count("SELECT COUNT(*) n FROM p22_asset_links"),
        "risk_links": count("SELECT COUNT(*) n FROM p22_risk_links"),
        "compliance_links": count("SELECT COUNT(*) n FROM p22_compliance_links"),
        "events": count("SELECT COUNT(*) n FROM p22_events"),
        "response_actions": count("SELECT COUNT(*) n FROM p22_response_actions"),
        "awaiting_approval": count("SELECT COUNT(*) n FROM p22_response_actions WHERE status='pending_approval'"),
        "note": "Kein Cloud-API-Abruf, kein aktives Scannen, keine produktive Response",
        "generated_at": db.now(),
    }


def inventories(con, limit: int = 200) -> dict:
    return {"items": [dict(r) for r in db.rows(
        con, "SELECT * FROM p22_inventories ORDER BY id DESC LIMIT ?", (limit,))]}


def resources(con, q: str = "", min_risk: int = 0, provider: str = "",
              limit: int = 200, offset: int = 0) -> dict:
    where, args = [], []
    if q:
        where.append("(name LIKE ? OR resource_id LIKE ? OR resource_type LIKE ?)")
        args.extend([f"%{q}%"] * 3)
    if min_risk:
        where.append("risk_score>=?")
        args.append(min_risk)
    if provider:
        where.append("provider=?")
        args.append(provider)
    clause = " WHERE " + " AND ".join(where) if where else ""
    total = db.one(con, "SELECT COUNT(*) n FROM p22_resources" + clause, tuple(args))["n"]
    rows = db.rows(con, "SELECT * FROM p22_resources" + clause +
                   " ORDER BY id DESC LIMIT ? OFFSET ?", tuple(args + [limit, offset]))
    return {"total": total, "items": [dict(r) | {"attributes": _json(r["attributes"], {})}
                                      for r in rows]}


def resource_detail(con, resource_uid: str) -> dict:
    row = db.one(con, "SELECT * FROM p22_resources WHERE resource_uid=?", (resource_uid,))
    if not row:
        raise LookupError("Ressource nicht gefunden")
    mappings = (
        ("services", "p22_services"), ("networks", "p22_networks"),
        ("storages", "p22_storages"), ("encryption", "p22_encryption"),
        ("secrets", "p22_secrets"), ("configs", "p22_configs"),
        ("vulnerabilities", "p22_vuln_links"), ("iocs", "p22_ioc_links"),
        ("assets", "p22_asset_links"), ("risks", "p22_risk_links"),
        ("compliance", "p22_compliance_links"), ("events", "p22_events"),
        ("findings", "p22_findings"), ("response_actions", "p22_response_actions"),
    )
    detail = {**dict(row), "attributes": _json(row["attributes"], {})}
    for key, table in mappings:
        detail[key] = [dict(r) for r in db.rows(
            con, f"SELECT * FROM {table} WHERE resource_uid=? ORDER BY id DESC", (resource_uid,))]
    detail["permissions"] = [dict(r) for r in db.rows(
        con, "SELECT p.* FROM p22_permissions p JOIN p22_cloud_identities i "
             "ON i.identity_uid=p.identity_uid WHERE i.resource_uid=? ORDER BY p.id DESC",
        (resource_uid,))]
    detail["cloud_identities"] = [dict(r) for r in db.rows(
        con, "SELECT * FROM p22_cloud_identities WHERE resource_uid=? ORDER BY id DESC", (resource_uid,))]
    attr = detail["attributes"] if isinstance(detail["attributes"], dict) else {}
    token_source = {**detail, "attributes": attr.get("attributes", {}), "tags": attr.get("tags", [])}
    tokens = _tokens(token_source)
    p19 = []
    for link in db.rows(con, "SELECT * FROM p19_links LIMIT 2000"):
        if str(link["system_ref"] or "").lower() not in tokens:
            continue
        user = db.one(con, "SELECT username FROM users WHERE id=?", (link["user_id"],))
        snapshot = db.one(con, "SELECT risk_level,risk_score FROM p19_identities WHERE user_id=? "
                               "ORDER BY id DESC LIMIT 1", (link["user_id"],))
        p19.append({"user_id": link["user_id"],
                    "username": user["username"] if user else "unbekannt",
                    "system_ref": link["system_ref"], "access_level": link["access_level"],
                    "verified": int(link["verified"] or 0),
                    "risk_level": snapshot["risk_level"] if snapshot else "unbekannt",
                    "risk_score": snapshot["risk_score"] if snapshot else None})
    detail["p19_identities"] = p19
    incident_rows = db.rows(
        con, "SELECT DISTINCT i.incident_uid,i.title,i.status,i.severity FROM events e "
             "JOIN incident_events ie ON ie.event_id=e.id JOIN incidents i ON i.id=ie.incident_id "
             "WHERE e.source_id=? ORDER BY i.id DESC LIMIT 100", (resource_uid,))
    detail["incidents"] = [dict(r) for r in incident_rows]
    return detail


def _simple_list(con, table: str, limit: int, where: str = "", args=()) -> dict:
    rows = db.rows(con, f"SELECT * FROM {table}" + (" WHERE " + where if where else "") +
                   " ORDER BY id DESC LIMIT ?", tuple(args) + (limit,))
    return {"items": [dict(r) for r in rows]}


def services(con, limit: int = 200) -> dict:
    return _simple_list(con, "p22_services", limit)


def cloud_identities(con, limit: int = 200) -> dict:
    items = _simple_list(con, "p22_cloud_identities", limit)["items"]
    all_links = db.rows(con, "SELECT u.username,u.id user_id,l.access_level,l.verified,l.system_ref "
                             "FROM p19_links l LEFT JOIN users u ON u.id=l.user_id LIMIT 2000")
    for item in items:
        refs = {str(item["principal_ref"] or "").lower()}
        if item["resource_uid"]:
            resource = db.one(con, "SELECT * FROM p22_resources WHERE resource_uid=?",
                              (item["resource_uid"],))
            if resource:
                attr = _json(resource["attributes"], {})
                token_source = {**dict(resource),
                                "attributes": attr.get("attributes", {}) if isinstance(attr, dict) else {},
                                "tags": attr.get("tags", []) if isinstance(attr, dict) else []}
                refs |= _tokens(token_source)
        refs.discard("")
        item["p19_links"] = [dict(r) for r in all_links
                             if str(r["system_ref"] or "").lower() in refs][:20]
    return {"items": items,
            "note": "Cloud-Principals sind nicht verifiziert; P19-Zuordnungen nur bei echtem Treffer"}


def permissions(con, limit: int = 200) -> dict:
    return _simple_list(con, "p22_permissions", limit)


def networks(con, limit: int = 200) -> dict:
    return _simple_list(con, "p22_networks", limit)


def storages(con, limit: int = 200) -> dict:
    return _simple_list(con, "p22_storages", limit)


def encryption(con, limit: int = 200) -> dict:
    return _simple_list(con, "p22_encryption", limit)


def secrets(con, limit: int = 200) -> dict:
    return _simple_list(con, "p22_secrets", limit)


def configs(con, limit: int = 200) -> dict:
    return _simple_list(con, "p22_configs", limit)


def compliance(con, limit: int = 200) -> dict:
    links = _simple_list(con, "p22_compliance_links", limit)["items"]
    for item in links:
        assessment = db.one(con, "SELECT status,score,ts FROM control_assessments WHERE control_id=? "
                                 "ORDER BY id DESC LIMIT 1", (item["control_id"],))
        item["assessment"] = dict(assessment) if assessment else None
    return {"items": links,
            "note": "P12-Controlverknüpfungen nur bei vorhandenem Tag/Code im lokalen Inventar"}


def vulnerabilities(con, limit: int = 200) -> dict:
    links = db.rows(con, "SELECT v.*,l.resource_uid,l.match_source FROM p22_vuln_links l "
                         "JOIN vulnerabilities v ON v.id=l.vuln_id ORDER BY l.id DESC LIMIT ?", (limit,))
    items = []
    for link in links:
        item = dict(link)
        assessment = db.one(con, "SELECT ra.level,ra.score FROM p22_asset_links al "
                                 "JOIN risk_assessments ra ON ra.asset_id=al.ci_uid "
                                 "WHERE al.resource_uid=? ORDER BY ra.id DESC LIMIT 1",
                            (link["resource_uid"],))
        if not assessment:
            assessment = db.one(con, "SELECT level,score FROM risk_assessments WHERE asset_id=? "
                                     "ORDER BY id DESC LIMIT 1", (str(link["asset_id"]),))
        item["risk_level"] = assessment["level"] if assessment else "unbekannt"
        item["risk_score"] = assessment["score"] if assessment else None
        items.append(item)
    return {"items": items,
            "note": "P11-Risikokontext nur bei vorhandener Zuordnung zu derselben CI/Asset-ID"}


def threat_intel(con, limit: int = 200) -> dict:
    return {
        "links": _simple_list(con, "p22_ioc_links", limit)["items"],
        "feeds": [dict(r) for r in db.rows(con, "SELECT id,name,type,status,last_sync FROM threat_feeds "
                                                "LIMIT 100")],
        "note": "P22 führt keine externen Threat-Intel-Abfragen aus; nur lokale Treffer",
    }


def assets(con, limit: int = 200) -> dict:
    return {"items": _simple_list(con, "p22_asset_links", limit)["items"],
            "note": "Nur Merkmale vorhandener P18-CIs; unverifizierte Treffer bleiben gekennzeichnet"}


def risk(con, limit: int = 200) -> dict:
    return {"items": _simple_list(con, "p22_risk_links", limit)["items"],
            "note": "P11-Bewertungen nur bei vorhandener Zuordnung zu derselben Asset-ID"}


def events(con, limit: int = 200) -> dict:
    rows = db.rows(con, "SELECT l.*,e.ts,e.status,e.user_name,e.host_name FROM p22_events l "
                        "JOIN events e ON e.id=l.event_id ORDER BY l.id DESC LIMIT ?", (limit,))
    incidents = db.rows(con, "SELECT i.incident_uid,i.title,i.severity,i.status,e.source_id "
                             "FROM incident_events ie JOIN incidents i ON i.id=ie.incident_id "
                             "JOIN events e ON e.id=ie.event_id WHERE e.source LIKE 'PHASE22%' "
                             "ORDER BY i.id DESC LIMIT ?", (limit,))
    return {"items": [dict(r) for r in rows], "incidents": [dict(r) for r in incidents],
            "note": "P4-Engine und P6-Incidents; keine zweite Detection-Engine"}


def detection_view(con, limit: int = 200) -> dict:
    rules = db.rows(con, "SELECT id,name,enabled,conditions,severity,action,mitre,hit_count "
                         "FROM detection_rules WHERE id LIKE 'p22-%' LIMIT 50")
    executions = db.rows(con, "SELECT r.ts,r.rule_id,r.matched,r.detail FROM rule_executions r "
                              "JOIN detection_rules d ON d.id=r.rule_id WHERE d.id LIKE 'p22-%' "
                              "ORDER BY r.id DESC LIMIT ?", (limit,))
    alerts = db.rows(con, "SELECT alert_uid,ts,severity,status,title FROM alerts "
                          "WHERE rule_id LIKE 'p22-%' ORDER BY id DESC LIMIT ?", (limit,))
    soar = db.rows(con, "SELECT s.id,s.action,s.target,s.status,s.detail,s.approved_by "
                        "FROM soar_executions s JOIN p22_events p ON p.event_id=s.event_id "
                        "ORDER BY s.id DESC LIMIT ?", (limit,))
    return {"rules": [dict(r) for r in rules], "executions": [dict(r) for r in executions],
            "alerts": [dict(r) for r in alerts], "soar": [dict(r) for r in soar],
            "note": "Bestehende P4-Engine und P10-SOAR; keine zweite Detection-Engine"}


def findings(con, status: str = "", severity: str = "", limit: int = 200) -> dict:
    where, args = [], []
    if status:
        where.append("status=?")
        args.append(status)
    if severity:
        where.append("severity=?")
        args.append(severity)
    return _simple_list(con, "p22_findings", limit, " AND ".join(where), tuple(args))


def resolve_finding(con, finding_uid: str, status: str, reason: str,
                    actor, client_ip, actor_id=None) -> dict:
    if status not in FINDING_STATUSES:
        raise ValueError("Ungültiger Finding-Status")
    row = db.one(con, "SELECT * FROM p22_findings WHERE finding_uid=?", (finding_uid,))
    if not row:
        raise LookupError("Finding nicht gefunden")
    old = {"status": row["status"], "owner": row["owner"]}
    con.execute("UPDATE p22_findings SET status=?,owner=?,updated_at=? WHERE finding_uid=?",
                (status, str(actor)[:120], db.now(), finding_uid))
    audit_change(con, actor, client_ip, "cloud_finding_updated", "p22_findings", finding_uid, old,
                 {"status": status, "owner": str(actor)[:120]}, reason, actor_id=actor_id,
                 object_uid=finding_uid)
    return dict(db.one(con, "SELECT * FROM p22_findings WHERE finding_uid=?", (finding_uid,)))


def create_response(con, resource_uid: str, kind: str, target: str, dry_run: bool,
                    reason: str, actor, client_ip, actor_id=None) -> dict:
    if not dry_run or config.CLOUD_PRODUCTIVE_RESPONSE_ENABLED:
        raise ValueError("Nur lokale Dry-Runs sind erlaubt; produktive Cloud-Änderungen sind deaktiviert")
    if kind not in RESPONSE_KINDS:
        raise ValueError("Unbekannte Response-Aktion")
    if not db.one(con, "SELECT id FROM p22_resources WHERE resource_uid=?", (resource_uid,)):
        raise LookupError("Ressource nicht gefunden")
    if not str(reason or "").strip():
        raise ValueError("Begründung ist erforderlich")
    uid = "PHASE22-ACT-" + hashlib.sha256(
        (resource_uid + kind + str(reason) + db.now()).encode()).hexdigest()[:16].upper()
    detail = "Lokaler Dry-Run; keine Änderung an Cloud-Infrastruktur, IAM, Netzwerk oder Storage"
    con.execute(
        "INSERT INTO p22_response_actions(action_uid,resource_uid,kind,target,dry_run,status,"
        "requested_by,requested_by_id,approvals,approved_by,reason,detail,created_at,updated_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (uid, resource_uid, kind, redact(target, 200), 1, "pending_approval", str(actor)[:120],
         actor_id, "[]", "", redact(reason, 500), detail, db.now(), db.now()))
    audit_change(con, actor, client_ip, "cloud_response_created", "p22_response_actions", uid, {},
                 {"kind": kind, "target": redact(target, 200), "dry_run": True,
                  "status": "pending_approval"}, reason, actor_id=actor_id, object_uid=uid,
                 severity="warning")
    return dict(db.one(con, "SELECT * FROM p22_response_actions WHERE action_uid=?", (uid,)))


def approve_response(con, action_uid: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    row = db.one(con, "SELECT * FROM p22_response_actions WHERE action_uid=?", (action_uid,))
    if not row:
        raise LookupError("Response-Aktion nicht gefunden")
    if row["status"] != "pending_approval":
        raise ValueError("Aktion ist nicht mehr freigabepflichtig")
    if actor_id is not None and actor_id == row["requested_by_id"]:
        raise ValueError("Vier-Augen-Prinzip: Antragsteller darf nicht selbst freigeben")
    existing = _json(row["approvals"], [])
    if any(a.get("approver_id") == actor_id for a in existing):
        raise ValueError("Freigabe durch diesen Benutzer liegt bereits vor")
    required = max(2, int(config.CLOUD_REQUIRED_APPROVALS))
    approval = {"approver": str(actor)[:120], "approver_id": actor_id,
                "decision": "approved", "reason": redact(reason, 500), "ts": db.now()}
    existing.append(approval)
    status = "approved_manual" if len(existing) >= required else "pending_approval"
    detail = "Zwei unabhängige Freigaben dokumentiert; Umsetzung manuell durch berechtigte Operatoren" \
        if status == "approved_manual" else "Freigabe dokumentiert; weitere Freigabe erforderlich"
    con.execute("INSERT INTO p22_approvals(approval_uid,action_uid,approver,approver_id,decision,"
                "reason,created_at) VALUES(?,?,?,?,?,?,?)",
                ("PHASE22-APR-" + hashlib.sha256(
                    (action_uid + str(actor_id) + db.now()).encode()).hexdigest()[:16].upper(),
                 action_uid, str(actor)[:120], actor_id or 0, "approved", redact(reason, 500), db.now()))
    con.execute("UPDATE p22_response_actions SET approvals=?,approved_by=?,status=?,detail=?,"
                "updated_at=? WHERE action_uid=?",
                (json.dumps(existing, ensure_ascii=False),
                 ", ".join(a["approver"] for a in existing), status, detail, db.now(), action_uid))
    audit_change(con, actor, client_ip, "cloud_response_approved", "p22_response_actions", action_uid,
                 {"status": row["status"], "approvals": _json(row["approvals"], [])},
                 {"status": status, "approvals": existing}, reason, actor_id=actor_id,
                 object_uid=action_uid, severity="warning")
    return dict(db.one(con, "SELECT * FROM p22_response_actions WHERE action_uid=?", (action_uid,)))


def response_actions(con, limit: int = 200) -> dict:
    rows = db.rows(con, "SELECT * FROM p22_response_actions ORDER BY id DESC LIMIT ?", (limit,))
    return {"items": [dict(r) | {"approvals": _json(r["approvals"], [])} for r in rows]}


def audit_events(con, limit: int = 200) -> dict:
    return _simple_list(con, "p22_audit_events", limit)


def report(con, resource_uid: str, format: str, reason: str = "", actor=None,
           client_ip="", actor_id=None) -> tuple[str, str]:
    detail = resource_detail(con, resource_uid)
    if not str(reason or "").strip():
        raise ValueError("Begründung ist erforderlich")
    fmt = str(format or "json").lower()
    if fmt not in ("json", "csv"):
        raise ValueError("Nur json und csv werden unterstützt")
    safe = {
        "resource_uid": detail["resource_uid"], "provider": detail["provider"],
        "name": detail["name"], "risk_score": detail["risk_score"],
        "risk_level": detail["risk_level"], "verified": detail["verified"],
        "configs": detail["configs"], "secrets": detail["secrets"],
        "findings": detail["findings"], "vulnerabilities": detail["vulnerabilities"],
        "iocs": detail["iocs"], "assets": detail["assets"], "risks": detail["risks"],
        "compliance": detail["compliance"], "events": detail["events"],
        "incidents": detail["incidents"], "response_actions": detail["response_actions"],
        "note": "Geheimniswerte sind redigiert; Connectoren und Ressourcen sind unverifiziert",
    }
    if fmt == "json":
        content = json.dumps(safe, ensure_ascii=False, indent=2, default=str)
        media = "application/json"
    else:
        lines = ["resource_uid;provider;name;category;severity;title;evidence;status"]
        for finding in detail["findings"]:
            values = (finding.get("finding_uid", ""), detail["provider"], detail["name"],
                      finding.get("category", ""), finding.get("severity", ""),
                      finding.get("title", ""), finding.get("evidence", ""),
                      finding.get("status", ""))
            lines.append(";".join(str(value).replace(";", ",").replace("\n", " ")
                                  for value in values))
        content = "\n".join(lines[:config.CLOUD_MAX_REPORT_ROWS]) + "\n"
        media = "text/csv"
    audit_change(con, actor or "system", client_ip, "cloud_report_created", "p22_resources",
                 resource_uid, {}, {"format": fmt, "bytes": len(content.encode("utf-8"))},
                 reason, actor_id=actor_id, object_uid=resource_uid)
    return content, media


# ---------------------------------------------------------------------------
# Erweiterte P22-Bereiche: Provider/Konten, CSPM-Lebenszyklus, Container,
# Kubernetes, Workloads, Investigations, Connector-Health, AI, TI und Berichte.
# ---------------------------------------------------------------------------

def integer_limit(value) -> int:
    try:
        return max(1, min(500, int(value)))
    except (TypeError, ValueError):
        return 200


def safe_data(value):
    """Redigiert Ausgaben zusätzlich zur Redaktion bei der Speicherung."""
    if isinstance(value, dict):
        return {k: safe_data(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [safe_data(v) for v in value]
    if isinstance(value, str):
        return redact(value, 4000)
    return value


def _limited(con, table: str, limit: int, where: str = "", args=(),
             order: str = "id DESC") -> dict:
    sql = f"SELECT * FROM {table}" + (" WHERE " + where if where else "") + \
        f" ORDER BY {order} LIMIT ?"
    rows = db.rows(con, sql, tuple(args) + (integer_limit(limit),))
    return {"items": [safe_data(dict(r)) for r in rows], "total": len(rows)}


def providers(con, limit: int = 200) -> dict:
    items = []
    for row in db.rows(con, "SELECT * FROM p22_providers ORDER BY provider LIMIT ?",
                       (integer_limit(limit),)):
        item = dict(row)
        item["capabilities"] = _json(item["capabilities"], [])
        item["connectors"] = db.one(
            con, "SELECT COUNT(*) n FROM p22_connectors WHERE provider=?", (item["provider"],))["n"]
        item["accounts"] = db.one(
            con, "SELECT COUNT(*) n FROM p22_accounts WHERE provider=?", (item["provider"],))["n"]
        items.append(safe_data(item))
    return {"items": items,
            "note": "AWS, Azure und GCP sind vorbereitet; keine Live-Verbindung und keine Verifikation"}


def accounts(con, provider: str = "", limit: int = 200, offset: int = 0) -> dict:
    where, args = [], []
    if provider:
        where.append("provider=?")
        args.append(provider[:40])
    clause = " WHERE " + " AND ".join(where) if where else ""
    total = db.one(con, "SELECT COUNT(*) n FROM p22_accounts" + clause, tuple(args))["n"]
    rows = db.rows(con, "SELECT * FROM p22_accounts" + clause +
                   " ORDER BY id DESC LIMIT ? OFFSET ?",
                   tuple(args) + (integer_limit(limit), max(0, min(100000, int(offset or 0)))))
    items = []
    for row in rows:
        item = dict(row)
        item["regions"] = _json(item["regions"], [])
        item["resources"] = db.one(
            con, "SELECT COUNT(*) n FROM p22_resources WHERE provider=? AND account_ref=?",
            (item["provider"], item["account_ref"]))["n"]
        item["findings"] = db.one(
            con, "SELECT COUNT(*) n FROM p22_findings f JOIN p22_resources r "
                 "ON r.resource_uid=f.resource_uid WHERE r.provider=? AND r.account_ref=? "
                 "AND f.status='open'", (item["provider"], item["account_ref"]))["n"]
        items.append(safe_data(item))
    return {"total": total, "items": items,
            "note": "Konten aus lokalen Inventaren; Verbindungsstatus bleibt prepared_unverified"}


def account_detail(con, account_uid: str) -> dict:
    row = db.one(con, "SELECT * FROM p22_accounts WHERE account_uid=?", (account_uid,))
    if not row:
        raise LookupError("Cloud-Konto nicht gefunden")
    detail = dict(row)
    detail["regions"] = _json(detail["regions"], [])
    detail["resources"] = [safe_data(dict(r)) for r in db.rows(
        con, "SELECT resource_uid,name,resource_type,region,risk_score,risk_level "
             "FROM p22_resources WHERE provider=? AND account_ref=? "
             "ORDER BY risk_score DESC LIMIT 500", (detail["provider"], detail["account_ref"]))]
    connectors = [dict(r) for r in db.rows(
        con, "SELECT * FROM p22_connectors WHERE provider=? AND account_ref=? "
             "ORDER BY id DESC LIMIT 100", (detail["provider"], detail["account_ref"]))]
    detail["connectors"] = safe_data(connectors)
    detail["syncs"] = safe_data([dict(r) for c in connectors for r in db.rows(
        con, "SELECT * FROM p22_connector_syncs WHERE connector_uid=? ORDER BY id DESC LIMIT 20",
        (c["connector_uid"],))])
    return detail


def account_structure(con, limit: int = 200) -> dict:
    count = integer_limit(limit)
    return safe_data({
        "organizations": _limited(con, "p22_organizations", count)["items"],
        "subscriptions": _limited(con, "p22_subscriptions", count)["items"],
        "projects": _limited(con, "p22_projects", count)["items"],
        "regions": _limited(con, "p22_regions", count)["items"],
        "accounts": accounts(con, limit=count)["items"],
        "note": "AWS Organizations, Azure Management Groups/Subscriptions und GCP "
                "Organizations/Projects aus lokalen Inventaren; keine Provider-API",
    })


def topology(con, limit: int = 200) -> dict:
    count = integer_limit(limit)
    resources = _limited(con, "p22_resources", count)["items"]
    nodes = [{"id": r["resource_uid"], "label": r["name"][:80], "type": r["resource_type"],
              "provider": r["provider"], "account": r["account_ref"], "risk": r["risk_level"]}
             for r in resources]
    edges = [{"from": r["resource_uid"], "to": str(x["target_ref"]), "relation": x["relation"],
              "target_type": x["target_type"]}
             for r in resources for x in db.rows(
                 con, "SELECT target_ref,target_type,relation FROM p22_resource_relationships "
                      "WHERE resource_uid=? LIMIT 50", (r["resource_uid"],))]
    for net in db.rows(con, "SELECT resource_uid,cidr FROM p22_networks LIMIT ?", (count,)):
        if net["resource_uid"]:
            edges.append({"from": net["resource_uid"], "to": str(net["cidr"]),
                          "relation": "network_access", "target_type": "network"})
    return safe_data({
        "nodes": nodes, "edges": edges,
        "note": "Beziehungen aus lokalen Inventaren und P18-Verknüpfungen; keine aktive Topologie-Erkennung",
    })


def activity(con, provider: str = "", account_ref: str = "", region: str = "",
             resource_type: str = "", principal: str = "", action: str = "",
             severity: str = "", hours: int = 0, limit: int = 200, offset: int = 0) -> dict:
    where, args = [], []
    for field, value in (("provider", provider), ("account_ref", account_ref), ("region", region),
                         ("resource_type", resource_type), ("severity", severity)):
        if value:
            where.append(field + "=?")
            args.append(str(value)[:200])
    for field, value in (("principal", principal), ("action", action)):
        if value:
            where.append(field + " LIKE ?")
            args.append("%" + str(value)[:200] + "%")
    if hours > 0:
        where.append("ts >= datetime('now', ?)")
        args.append(f"-{min(8760, int(hours))} hours")
    clause = " WHERE " + " AND ".join(where) if where else ""
    total = db.one(con, "SELECT COUNT(*) n FROM p22_activity" + clause, tuple(args))["n"]
    rows = db.rows(con, "SELECT * FROM p22_activity" + clause +
                   " ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?",
                   tuple(args) + (integer_limit(limit), max(0, min(100000, int(offset or 0)))))
    return {"total": total, "items": [safe_data(dict(r)) for r in rows],
            "note": "Aktivitäten aus lokalen Inventaren und echten P4-Ereignissen; keine Live-Telemetrie"}


def cspm_rules(con, limit: int = 200) -> dict:
    items = []
    for row in db.rows(con, "SELECT * FROM p22_cspm_rules ORDER BY rule_id LIMIT ?",
                       (integer_limit(limit),)):
        item = dict(row)
        item["conditions"] = _json(item["conditions"], {})
        item["results"] = {r["status"]: r["n"] for r in db.rows(
            con, "SELECT status,COUNT(*) n FROM p22_cspm_results WHERE rule_id=? GROUP BY status",
            (item["rule_id"],))}
        item["history"] = [safe_data(dict(r)) for r in db.rows(
            con, "SELECT version,action,old,new,reason,actor,created_at "
                 "FROM p22_cspm_rule_history WHERE rule_id=? ORDER BY id DESC LIMIT 20",
            (item["rule_id"],))]
        item["tests"] = [safe_data(dict(r)) for r in db.rows(
            con, "SELECT expected,actual,passed,actor,created_at FROM p22_cspm_rule_tests "
                 "WHERE rule_id=? ORDER BY id DESC LIMIT 20", (item["rule_id"],))]
        items.append(safe_data(item))
    return {"items": items,
            "note": "Regeln werden ausschließlich gegen lokale Inventardaten angewendet"}


def update_cspm_rule(con, rule_id: str, updates: dict, reason: str, actor, client_ip,
                     actor_id=None) -> dict:
    row = db.one(con, "SELECT * FROM p22_cspm_rules WHERE rule_id=?", (rule_id,))
    if not row:
        raise LookupError("CSPM-Regel nicht gefunden")
    if not str(reason or "").strip():
        raise ValueError("Begründung ist erforderlich")
    allowed = {"title", "description", "severity", "framework", "control_id", "enabled",
               "conditions", "remediation", "mitre"}
    changes = {k: v for k, v in (updates or {}).items() if k in allowed}
    if not changes:
        raise ValueError("Keine änderbaren Felder übergeben")
    if "severity" in changes and changes["severity"] not in ("critical", "high", "medium", "low", "info"):
        raise ValueError("Ungültiger Schweregrad")
    if "enabled" in changes:
        changes["enabled"] = int(bool(changes["enabled"]))
    if "conditions" in changes:
        if not isinstance(changes["conditions"], dict):
            raise ValueError("conditions muss ein Objekt sein")
        changes["conditions"] = json.dumps(changes["conditions"], ensure_ascii=False, sort_keys=True)
    for key in ("title", "description", "remediation", "mitre", "framework", "control_id"):
        if key in changes:
            changes[key] = redact(changes[key], 500)
    version = int(row["version"]) + 1
    old = {k: row[k] for k in changes}
    assignments = ",".join(k + "=? " for k in changes).rstrip()
    con.execute(f"UPDATE p22_cspm_rules SET {assignments},version=?,updated_at=?,updated_by=? "
                "WHERE rule_id=?", tuple(changes.values()) + (version, db.now(), str(actor)[:120], rule_id))
    con.execute("INSERT INTO p22_cspm_rule_history(history_uid,rule_id,version,action,old,new,reason,"
                "actor,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                ("PHASE22-RH-" + hashlib.sha256(
                    (rule_id + str(version) + db.now()).encode()).hexdigest()[:16].upper(),
                 rule_id, version, "activated" if changes == {"enabled": 1} else
                 "deactivated" if changes == {"enabled": 0} else "updated",
                 json.dumps(old, ensure_ascii=False, sort_keys=True, default=str)[:4000],
                 json.dumps(changes, ensure_ascii=False, sort_keys=True, default=str)[:4000],
                 redact(reason, 500), str(actor)[:120], db.now()))
    audit_change(con, actor, client_ip, "cloud_cspm_rule_updated", "p22_cspm_rules", rule_id,
                 old, {**changes, "version": version}, reason, actor_id=actor_id, object_uid=rule_id,
                 severity="warning")
    result = dict(db.one(con, "SELECT * FROM p22_cspm_rules WHERE rule_id=?", (rule_id,)))
    result["conditions"] = _json(result["conditions"], {})
    return safe_data(result)


def test_cspm_rule(con, rule_id: str, sample: dict, expected: str, reason: str,
                   actor, client_ip, actor_id=None) -> dict:
    row = db.one(con, "SELECT * FROM p22_cspm_rules WHERE rule_id=?", (rule_id,))
    if not row:
        raise LookupError("CSPM-Regel nicht gefunden")
    if expected not in ("pass", "fail"):
        raise ValueError("expected muss pass oder fail sein")
    if not isinstance(sample, dict):
        raise ValueError("sample muss ein Objekt sein")
    if not str(reason or "").strip():
        raise ValueError("Begründung ist erforderlich")
    facts = {}
    for key, value in sample.items():
        facts[str(key)[:80]] = value if isinstance(value, list) else [value]
    matched, evidence = _match_condition(_json(row["conditions"], {}), facts)
    actual = "fail" if matched else "pass"
    con.execute("INSERT INTO p22_cspm_rule_tests(test_uid,rule_id,sample,expected,actual,passed,"
                "actor,created_at) VALUES(?,?,?,?,?,?,?,?)",
                ("PHASE22-RT-" + hashlib.sha256(
                    (rule_id + db.now()).encode()).hexdigest()[:16].upper(), rule_id,
                 json.dumps(safe_data(sample), ensure_ascii=False, sort_keys=True,
                            default=str)[:4000], expected, actual, int(actual == expected),
                 str(actor)[:120], db.now()))
    audit_change(con, actor, client_ip, "cloud_cspm_rule_tested", "p22_cspm_rules", rule_id, {},
                 {"expected": expected, "actual": actual, "passed": int(actual == expected)},
                 reason, actor_id=actor_id, object_uid=rule_id)
    return safe_data({"rule_id": rule_id, "expected": expected, "actual": actual,
                      "passed": int(actual == expected), "evidence": evidence})


def cspm_results(con, status: str = "", rule_id: str = "", limit: int = 200) -> dict:
    where, args = [], []
    if status:
        where.append("status=?")
        args.append(status[:40])
    if rule_id:
        where.append("rule_id=?")
        args.append(rule_id[:80])
    return _limited(con, "p22_cspm_results", limit, " AND ".join(where), tuple(args))


def cspm_rule_history(con, limit: int = 200) -> dict:
    return _limited(con, "p22_cspm_rule_history", limit)


def cspm_exceptions(con, limit: int = 200) -> dict:
    return _limited(con, "p22_cspm_exceptions", limit)


def create_cspm_exception(con, rule_id: str, resource_uid: str, reason: str, expires_at: str,
                          owner: str, actor, client_ip, actor_id=None) -> dict:
    if not db.one(con, "SELECT id FROM p22_cspm_rules WHERE rule_id=?", (rule_id,)):
        raise LookupError("CSPM-Regel nicht gefunden")
    if not db.one(con, "SELECT id FROM p22_resources WHERE resource_uid=?", (resource_uid,)):
        raise LookupError("Ressource nicht gefunden")
    if not str(reason or "").strip():
        raise ValueError("Begründung ist erforderlich")
    uid = "PHASE22-EXC-" + hashlib.sha256((rule_id + resource_uid).encode()).hexdigest()[:16].upper()
    con.execute("INSERT OR REPLACE INTO p22_cspm_exceptions(exception_uid,rule_id,resource_uid,reason,"
                "owner,expires_at,status,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                (uid, rule_id, resource_uid, redact(reason, 500), _clean(owner, 120) or "unbekannt",
                 _clean(expires_at, 40), "active", str(actor)[:120], db.now()))
    audit_change(con, actor, client_ip, "cloud_cspm_exception_created", "p22_cspm_exceptions", uid, {},
                 {"rule_id": rule_id, "resource_uid": resource_uid, "expires_at": expires_at},
                 reason, actor_id=actor_id, object_uid=uid, severity="warning")
    return dict(db.one(con, "SELECT * FROM p22_cspm_exceptions WHERE exception_uid=?", (uid,)))


def resolve_cspm_exception(con, exception_uid: str, status: str, reason: str,
                           actor, client_ip, actor_id=None) -> dict:
    if status not in ("active", "expired", "revoked"):
        raise ValueError("Ungültiger Ausnahmestatus")
    row = db.one(con, "SELECT * FROM p22_cspm_exceptions WHERE exception_uid=?", (exception_uid,))
    if not row:
        raise LookupError("Ausnahme nicht gefunden")
    con.execute("UPDATE p22_cspm_exceptions SET status=? WHERE exception_uid=?",
                (status, exception_uid))
    audit_change(con, actor, client_ip, "cloud_cspm_exception_updated", "p22_cspm_exceptions",
                 exception_uid, {"status": row["status"]}, {"status": status}, reason,
                 actor_id=actor_id, object_uid=exception_uid)
    return dict(db.one(con, "SELECT * FROM p22_cspm_exceptions WHERE exception_uid=?", (exception_uid,)))


def remediations(con, limit: int = 200) -> dict:
    return _limited(con, "p22_remediations", limit)


def create_remediation(con, finding_uid: str, owner: str, due_at: str, reason: str,
                       actor, client_ip, actor_id=None) -> dict:
    if not db.one(con, "SELECT id FROM p22_findings WHERE finding_uid=?", (finding_uid,)):
        raise LookupError("Finding nicht gefunden")
    if not str(reason or "").strip():
        raise ValueError("Begründung ist erforderlich")
    uid = "PHASE22-REM-" + hashlib.sha256((finding_uid + db.now()).encode()).hexdigest()[:16].upper()
    con.execute("INSERT OR REPLACE INTO p22_remediations(remediation_uid,finding_uid,owner,due_at,"
                "status,evidence,retest_result,retested_at,created_by,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (uid, finding_uid, _clean(owner, 120) or "unbekannt", _clean(due_at, 40),
                 "assigned", "", "unbekannt", "", str(actor)[:120], db.now(), db.now()))
    audit_change(con, actor, client_ip, "cloud_remediation_created", "p22_remediations", uid, {},
                 {"finding_uid": finding_uid, "owner": owner, "due_at": due_at}, reason,
                 actor_id=actor_id, object_uid=uid, severity="warning")
    return dict(db.one(con, "SELECT * FROM p22_remediations WHERE remediation_uid=?", (uid,)))


def update_remediation(con, remediation_uid: str, status: str, evidence: str, retest_result: str,
                       reason: str, actor, client_ip, actor_id=None) -> dict:
    if status not in REMEDIATION_STATUSES:
        raise ValueError("Ungültiger Remediation-Status")
    row = db.one(con, "SELECT * FROM p22_remediations WHERE remediation_uid=?", (remediation_uid,))
    if not row:
        raise LookupError("Remediation nicht gefunden")
    con.execute("UPDATE p22_remediations SET status=?,evidence=?,retest_result=?,retested_at=?,"
                "updated_at=? WHERE remediation_uid=?",
                (status, redact(evidence, 500), _clean(retest_result, 80) or "unbekannt",
                 db.now() if status in ("verified", "closed") else "", db.now(), remediation_uid))
    audit_change(con, actor, client_ip, "cloud_remediation_updated", "p22_remediations",
                 remediation_uid, {"status": row["status"], "retest_result": row["retest_result"]},
                 {"status": status, "retest_result": retest_result, "evidence": redact(evidence, 200)},
                 reason, actor_id=actor_id, object_uid=remediation_uid)
    return dict(db.one(con, "SELECT * FROM p22_remediations WHERE remediation_uid=?", (remediation_uid,)))


def containers(con, limit: int = 200) -> dict:
    return _limited(con, "p22_containers", limit)


def images(con, limit: int = 200) -> dict:
    items = _limited(con, "p22_images", limit)["items"]
    for item in items:
        item["cves"] = _json(item["cves"], [])
    return {"items": items, "total": len(items)}


def container_events(con, limit: int = 200) -> dict:
    return _limited(con, "p22_container_events", limit)


def kubernetes_clusters(con, limit: int = 200) -> dict:
    return _limited(con, "p22_k8s_clusters", limit)


def kubernetes_resources(con, limit: int = 200) -> dict:
    return _limited(con, "p22_k8s_resources", limit)


def kubernetes_events(con, limit: int = 200) -> dict:
    return _limited(con, "p22_k8s_events", limit)


def workloads(con, limit: int = 200) -> dict:
    return _limited(con, "p22_workloads", limit)


def investigations(con, limit: int = 200) -> dict:
    items = _limited(con, "p22_investigations", limit)["items"]
    for item in items:
        item["evidence"] = _json(item["evidence"], [])
        item["events"] = [safe_data(dict(r)) for r in db.rows(
            con, "SELECT ts,kind,detail,actor FROM p22_investigation_events "
                 "WHERE investigation_uid=? ORDER BY id DESC LIMIT 30", (item["investigation_uid"],))]
    return {"items": items,
            "note": "Untersuchungen verweisen auf echte P6-Incidents; keine zweite Incident-Verwaltung"}


def create_investigation(con, title: str, incident_uid: str, resource_uid: str, finding_uid: str,
                         reason: str, actor, client_ip, actor_id=None) -> dict:
    title = _clean(title, 200)
    if not title:
        raise ValueError("Titel ist erforderlich")
    if not str(reason or "").strip():
        raise ValueError("Begründung ist erforderlich")
    incident_id = None
    if incident_uid:
        incident = db.one(con, "SELECT id,incident_uid FROM incidents WHERE incident_uid=?",
                          (incident_uid,))
        if not incident:
            raise LookupError("P6-Incident nicht gefunden")
        incident_id, incident_uid = incident["id"], incident["incident_uid"]
    if resource_uid and not db.one(con, "SELECT id FROM p22_resources WHERE resource_uid=?",
                                   (resource_uid,)):
        raise LookupError("Ressource nicht gefunden")
    uid = "PHASE22-INV-" + hashlib.sha256(
        (title + incident_uid + resource_uid + db.now()).encode()).hexdigest()[:16].upper()
    con.execute("INSERT INTO p22_investigations(investigation_uid,title,incident_uid,incident_id,"
                "resource_uid,finding_uid,status,owner,summary,evidence,created_by,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (uid, title, incident_uid, incident_id, resource_uid, finding_uid, "open",
                 str(actor)[:120], redact(reason, 500), "[]", str(actor)[:120], db.now(), db.now()))
    con.execute("INSERT INTO p22_investigation_events(event_uid,investigation_uid,ts,kind,detail,actor,"
                "created_at) VALUES(?,?,?,?,?,?,?)",
                ("PHASE22-IEV-" + hashlib.sha256((uid + db.now()).encode()).hexdigest()[:16].upper(),
                 uid, db.now(), "created", redact(reason, 500), str(actor)[:120], db.now()))
    audit_change(con, actor, client_ip, "cloud_investigation_created", "p22_investigations", uid, {},
                 {"title": title, "incident_uid": incident_uid, "resource_uid": resource_uid}, reason,
                 actor_id=actor_id, object_uid=uid, severity="warning")
    return dict(db.one(con, "SELECT * FROM p22_investigations WHERE investigation_uid=?", (uid,)))


def update_investigation(con, investigation_uid: str, status: str, summary: str, note: str,
                         reason: str, actor, client_ip, actor_id=None) -> dict:
    if status not in INVESTIGATION_STATUSES:
        raise ValueError("Ungültiger Investigationsstatus")
    row = db.one(con, "SELECT * FROM p22_investigations WHERE investigation_uid=?", (investigation_uid,))
    if not row:
        raise LookupError("Investigation nicht gefunden")
    evidence = _json(row["evidence"], [])
    evidence.append({"ts": db.now(), "note": redact(note, 500), "actor": str(actor)[:120]})
    con.execute("UPDATE p22_investigations SET status=?,summary=?,evidence=?,updated_at=? "
                "WHERE investigation_uid=?",
                (status, redact(summary, 1000), json.dumps(evidence[-50:], ensure_ascii=False),
                 db.now(), investigation_uid))
    con.execute("INSERT INTO p22_investigation_events(event_uid,investigation_uid,ts,kind,detail,actor,"
                "created_at) VALUES(?,?,?,?,?,?,?)",
                ("PHASE22-IEV-" + hashlib.sha256(
                    (investigation_uid + note + db.now()).encode()).hexdigest()[:16].upper(),
                 investigation_uid, db.now(), status, redact(note, 500), str(actor)[:120], db.now()))
    audit_change(con, actor, client_ip, "cloud_investigation_updated", "p22_investigations",
                 investigation_uid, {"status": row["status"]}, {"status": status}, reason,
                 actor_id=actor_id, object_uid=investigation_uid)
    return dict(db.one(con, "SELECT * FROM p22_investigations WHERE investigation_uid=?",
                       (investigation_uid,)))


def connector_health(con, limit: int = 200) -> dict:
    rows = db.rows(con, "SELECT h.*,c.provider,c.account_ref,c.status connector_status "
                        "FROM p22_connector_health h LEFT JOIN p22_connectors c "
                        "ON c.connector_uid=h.connector_uid ORDER BY h.id DESC LIMIT ?",
                   (integer_limit(limit),))
    return {"items": [safe_data(dict(r)) for r in rows], "total": len(rows),
            "note": "Health bezieht sich ausschließlich auf lokale Vorbereitung und Importe; "
                    "keine Cloud-API, kein Provider-Quota- und kein Rate-Limit-Status"}


def connector_syncs(con, limit: int = 200) -> dict:
    return _limited(con, "p22_connector_syncs", limit)


def connector_tests(con, limit: int = 200) -> dict:
    return _limited(con, "p22_connector_tests", limit)


def test_connector(con, connector_uid: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    """Lokaler Konfigurationscheck; es wird keine Verbindung zu einem Provider aufgebaut."""
    row = db.one(con, "SELECT * FROM p22_connectors WHERE connector_uid=?", (connector_uid,))
    if not row:
        raise LookupError("Connector nicht gefunden")
    if not str(reason or "").strip():
        raise ValueError("Begründung ist erforderlich")
    checks = {
        "provider_prepared": row["provider"] in config.CLOUD_PROVIDERS,
        "account_reference_present": bool(row["account_ref"]),
        "credential_reference_redacted": "[REDACTED]" in str(row["credential_ref"]) or
                                         not row["credential_ref"],
        "enabled": bool(row["enabled"]), "verified": bool(row["verified"]),
    }
    ready = all(checks[k] for k in ("provider_prepared", "account_reference_present",
                                    "credential_reference_redacted"))
    result = "prepared_unverified" if ready and not checks["enabled"] and not checks["verified"] \
        else "configuration_incomplete"
    detail = ("Lokale Konfigurationsprüfung; keine Authentifizierung, kein API-Aufruf, "
              "kein Datenabruf und keine Verifikation")
    con.execute("INSERT INTO p22_connector_tests(test_uid,connector_uid,ts,result,detail,actor) "
                "VALUES(?,?,?,?,?,?)",
                ("PHASE22-TST-" + uuid.uuid4().hex[:16].upper(),
                 connector_uid, db.now(), result, detail, str(actor)[:120]))
    _connector_health(con, connector_uid, result, detail, str(actor))
    audit_change(con, actor, client_ip, "cloud_connector_tested", "p22_connectors", connector_uid,
                 {"status": row["status"]}, {"test_result": result, "checks": checks}, reason,
                 actor_id=actor_id, object_uid=connector_uid, severity="warning")
    return {"connector_uid": connector_uid, "result": result, "checks": checks, "note": detail}


def retry_connector(con, connector_uid: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    if not db.one(con, "SELECT id FROM p22_connectors WHERE connector_uid=?", (connector_uid,)):
        raise LookupError("Connector nicht gefunden")
    if not str(reason or "").strip():
        raise ValueError("Begründung ist erforderlich")
    sync = _connector_sync(con, connector_uid, 0, str(actor), mode="retry_requested")
    audit_change(con, actor, client_ip, "cloud_connector_retry_requested", "p22_connectors",
                 connector_uid, {}, {"sync_uid": sync["sync_uid"], "mode": "retry_requested"},
                 reason, actor_id=actor_id, object_uid=connector_uid, severity="warning")
    return {**sync, "note": "Retry wurde nur dokumentiert; es fand kein Cloud-API-Aufruf statt"}


def ti_enrichments(con, limit: int = 200) -> dict:
    return _limited(con, "p22_ti_enrichments", limit)


def import_stix_bundle(con, bundle: dict, source: str, reason: str,
                       actor, client_ip, actor_id=None) -> dict:
    """Parst ein lokales STIX-2-Bundle; es findet kein TAXII-Abruf statt."""
    if not str(reason or "").strip():
        raise ValueError("Begründung ist erforderlich")
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle":
        raise ValueError("Erforderlich ist ein lokales STIX-2-Bundle vom Typ bundle")
    objects = bundle.get("objects")
    max_items = _int_setting(con, "cloud.ti.max_indicators", config.CLOUD_MAX_TI_INDICATORS)
    if not isinstance(objects, list) or not objects or len(objects) > max_items:
        raise ValueError("STIX-Bundle enthält keine oder zu viele Objekte")
    source_name = _clean(source, 200) or "lokales STIX-Bundle"
    findings = []
    for obj in objects:
        if not isinstance(obj, dict) or obj.get("type") != "indicator":
            continue
        pattern = _clean(obj.get("pattern", ""), 500)
        match = re.search(r"'\s*([^']{3,300})\s*'", pattern)
        indicator = match.group(1) if match else ""
        if not indicator:
            continue
        labels = [_clean(x, 60) for x in (obj.get("labels") or [])[:20] if isinstance(x, str)]
        confidence = max(0, min(100, int(obj.get("confidence", 0) or 0)))
        mitre = next((_clean(x.get("external_id", ""), 40)
                      for x in (obj.get("external_references") or [])
                      if isinstance(x, dict) and str(x.get("source_name", "")).startswith("mitre")), "")
        uid = "PHASE22-TIE-" + hashlib.sha256((source_name + indicator).encode()).hexdigest()[:16].upper()
        con.execute("INSERT OR REPLACE INTO p22_ti_enrichments(enrichment_uid,resource_uid,indicator,"
                    "indicator_type,source,source_type,confidence,observed_at,mitre,created_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (uid, "", SECRET_VALUE_PATTERN.sub("[REDACTED]", _clean(indicator, 300)),
                     labels[0] if labels else "unbekannt", source_name, "local_stix", confidence,
                     _clean(obj.get("valid_from", ""), 40), mitre, db.now()))
        findings.append({"indicator": "[REDACTED]" if SECRET_VALUE_PATTERN.search(indicator)
                         else indicator, "confidence": confidence,
                         "type": labels[0] if labels else "unbekannt"})
    audit_change(con, actor, client_ip, "cloud_stix_bundle_imported", "p22_ti_enrichments",
                 _clean(source_name, 120), {}, {"indicators": len(findings), "source": source_name},
                 reason, actor_id=actor_id, object_uid=_clean(source_name, 120), severity="warning")
    return {"indicators": len(findings), "items": safe_data(findings),
            "note": "Lokales STIX-2-Bundle; kein TAXII-Abruf und keine externe Anreicherung"}


def ai_analyses(con, limit: int = 200) -> dict:
    return _limited(con, "p22_ai_analyses", limit)


def ai_cloud_analysis(con, resource_uid: str, question: str, reason: str,
                      actor, client_ip, actor_id=None) -> dict:
    """Lokale, deterministische P13-gestützte Analyse ohne externe KI-Aufrufe."""
    from . import ai
    detail = resource_detail(con, resource_uid)
    if not str(reason or "").strip():
        raise ValueError("Begründung ist erforderlich")
    text = _clean(question, 1000)
    if not text:
        raise ValueError("Frage ist erforderlich")
    flags = ai.check_injection(text)
    if flags:
        ai.record_injection(con, "p22_cloud_analyst", flags, "block", detail=text[:300],
                            actor=str(actor)[:120])
        # Die Ablehnung wird als HTTP-Fehler zurückgegeben; das Guardrail-Ereignis
        # muss davon unabhängig persistiert bleiben.
        con.commit()
        raise ValueError("Prompt-Injection erkannt; Analyse abgelehnt und auditiert")
    enabled = [p for p in ai.list_providers(con) if p.get("effective")]
    provider_status = "verified_provider_available" if enabled else "no_verified_provider"
    high = [f for f in detail["findings"] if f["severity"] in ("high", "critical")]
    citations = []
    for finding in high[:10]:
        citations.append({"source_module": "P22 CSPM/Findings",
                          "source_ref": finding["finding_uid"],
                          "snippet": redact(finding["title"], 200)})
    for link in detail["iocs"][:5]:
        citations.append({"source_module": "P7 Threat Intelligence",
                          "source_ref": str(link["ioc_id"]), "snippet": redact(link["value"], 120)})
    for link in detail["vulnerabilities"][:5]:
        citations.append({"source_module": "P8 Vulnerabilities",
                          "source_ref": str(link["vuln_id"]),
                          "snippet": redact(link["cve"] or link["title"], 120)})
    answer = " ".join([
        "Lokale Empfehlung (kein externer KI-Provider aufgerufen):",
        f"Ressource {detail['name']} ({detail['provider']}, {detail['region']}) hat Risiko "
        f"{detail['risk_level']} / {detail['risk_score']}.",
        f"Offene relevante Findings: {len(high)}; dokumentierte IOC-Treffer: {len(detail['iocs'])}; "
        f"Schwachstellenverknüpfungen: {len(detail['vulnerabilities'])}.",
        "Empfehlung: Findings mit hohem Schweregrad priorisieren, Nachweise prüfen und Maßnahmen "
        "über den P22-Response-Dry-Run mit Vier-Augen-Freigabe vorbereiten.",
        "Daten sind nicht vertrauenswürdige lokale Importe; ungeprüfte Bereiche bleiben unbekannt.",
    ])
    uid = "PHASE22-AI-" + hashlib.sha256(
        (resource_uid + text + db.now()).encode()).hexdigest()[:16].upper()
    con.execute("INSERT INTO p22_ai_analyses(analysis_uid,resource_uid,question,answer,citations,mode,"
                "provider_status,injection_flags,actor,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (uid, resource_uid, redact(text, 500), answer,
                 json.dumps(safe_data(citations), ensure_ascii=False), "local_deterministic",
                 provider_status, json.dumps(flags), str(actor)[:120], db.now()))
    audit_change(con, actor, client_ip, "cloud_ai_analysis_created", "p22_ai_analyses", uid, {},
                 {"resource_uid": resource_uid, "mode": "local_deterministic",
                  "provider_status": provider_status}, reason, actor_id=actor_id, object_uid=uid)
    return {"analysis_uid": uid, "answer": answer, "citations": citations,
            "mode": "local_deterministic", "provider_status": provider_status,
            "note": "Empfehlung, keine produktive Änderung; keine externen KI-Daten gesendet"}


def cloud_incidents(con, limit: int = 200) -> dict:
    rows = db.rows(con, "SELECT DISTINCT i.incident_uid,i.title,i.status,i.severity,i.priority_code,"
                        "e.source_id,e.ts FROM incident_events ie JOIN incidents i ON i.id=ie.incident_id "
                        "JOIN events e ON e.id=ie.event_id WHERE e.source LIKE 'PHASE22%' "
                        "ORDER BY i.id DESC LIMIT ?", (integer_limit(limit),))
    return {"items": [safe_data(dict(r)) for r in rows],
            "note": "Echte P6-Incidents aus P22-Ereignissen; keine parallele Incident-Verwaltung"}


REPORT_DESCRIPTIONS = {
    "cloud_security_overview": "KPI- und Grenzübersicht des Cloud Security Centers",
    "cloud_asset_inventory": "Inventarisierte Cloud-Ressourcen inklusive Risiko",
    "cloud_security_posture_assessment": "Ergebnisse der CSPM-Regelauswertung",
    "cspm_findings": "Offene und bearbeitete CSPM-Findings",
    "cloud_threat_detection": "P4-Regeln, Alerts, Ereignisse und SOAR-Ausführungen",
    "iam_risk_assessment": "Cloud-Principals, Berechtigungen und P19-Zuordnungen",
    "cloud_network_security": "Netzwerkbereiche, Freigaben und Risikoscores",
    "storage_security": "Storage-Zugriff, Verschlüsselung und Versionierung",
    "container_security": "Container, Images und Runtime-Ereignisse",
    "kubernetes_security": "Cluster, Kubernetes-Ressourcen und Ereignisse",
    "cloud_vulnerability_report": "P8-Schwachstellen mit P11-Risikokontext",
    "cloud_compliance_assessment": "P12-Controlverknüpfungen und Bewertungen",
    "cloud_risk_report": "P11-Risikowerte und Ressourcenrisiken",
    "cloud_incident_report": "P6-Incidents aus P22-Ereignissen",
    "executive_cloud_security_report": "Verdichtete Managementübersicht mit offenen Punkten",
}


def report_catalog() -> dict:
    return {"items": [{"type": name, "description": description,
                       "formats": ["json", "csv", "pdf"]}
                      for name, description in REPORT_DESCRIPTIONS.items()],
            "note": "Alle Berichte enthalten Datenquellen, Zeitraum, Erstellungszeitpunkt und Methode"}


def reports(con, limit: int = 200) -> dict:
    items = _limited(con, "p22_reports", limit)["items"]
    for item in items:
        item["sources"] = _json(item["sources"], [])
    return {"items": items, "total": len(items)}


def _report_rows(con, report_type: str) -> tuple[list[dict], str]:
    def grab(table, limit=5000, where="", args=()):
        return _limited(con, table, limit, where, tuple(args))["items"]
    if report_type == "cloud_security_overview":
        rows = [{"kennzahl": k, "wert": v} for k, v in overview(con).items()
                if k not in ("note", "generated_at")]
        return rows, "Zählung aus vorhandenen P22-Tabellen; keine Live-Verbindung"
    if report_type == "cloud_asset_inventory":
        return grab("p22_resources"), "Lokale Inventarressourcen, unverifiziert"
    if report_type == "cloud_security_posture_assessment":
        return grab("p22_cspm_results"), "Deklarative CSPM-Regeln gegen lokale Daten"
    if report_type == "cspm_findings":
        return grab("p22_findings", where="category='cspm'"), "CSPM-Findings mit Status"
    if report_type == "cloud_threat_detection":
        return detection_view(con, 1000)["alerts"], "P4-Detection und P10-SOAR; keine zweite Engine"
    if report_type == "iam_risk_assessment":
        return cloud_identities(con, 5000)["items"], "Cloud-Principals mit P19-Treffern nur bei echtem Match"
    if report_type == "cloud_network_security":
        return grab("p22_networks"), "Netzwerkbereiche aus lokalen Inventaren"
    if report_type == "storage_security":
        return grab("p22_storages"), "Storage-Metadaten ohne Dateninhalte"
    if report_type == "container_security":
        return grab("p22_containers") + grab("p22_images") + grab("p22_container_events"), \
            "Container-, Image- und Runtime-Metadaten aus lokalen Inventaren"
    if report_type == "kubernetes_security":
        return grab("p22_k8s_clusters") + grab("p22_k8s_resources") + grab("p22_k8s_events"), \
            "Cluster- und Pod-Konfiguration aus lokalen Inventaren"
    if report_type == "cloud_vulnerability_report":
        return vulnerabilities(con, 5000)["items"], "P8-Schwachstellen mit P11-Risikokontext"
    if report_type == "cloud_compliance_assessment":
        return compliance(con, 5000)["items"], "P12-Controlverknüpfungen; ungeprüft bleibt unbekannt"
    if report_type == "cloud_risk_report":
        return risk(con, 5000)["items"], "P11-Bewertungen nur bei vorhandener Zuordnung"
    if report_type == "cloud_incident_report":
        return cloud_incidents(con, 5000)["items"], "P6-Incidents aus echten P22-Ereignissen"
    if report_type == "executive_cloud_security_report":
        summary = overview(con)
        rows = [{"bereich": k, "wert": v} for k, v in summary.items()
                if k not in ("note", "generated_at")]
        rows += [{"bereich": "cspm_failed", "wert": db.one(
            con, "SELECT COUNT(*) n FROM p22_cspm_results WHERE status='fail'")["n"]},
                 {"bereich": "offene_investigations", "wert": db.one(
                     con, "SELECT COUNT(*) n FROM p22_investigations "
                          "WHERE status IN ('open','in_progress')")["n"]}]
        return rows, "Managementübersicht aus vorhandenen SOC-Daten; keine erfundenen Kennzahlen"
    raise LookupError("Unbekannter Berichtstyp")


def _pdf_report(title: str, meta: dict, rows: list[dict]) -> bytes:
    import textwrap
    from io import BytesIO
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
    rows = safe_data(rows)[:_int_setting(con, "cloud.report.max_rows", config.CLOUD_MAX_REPORT_ROWS)]
    period_from, period_to = _clean(period_from, 40), _clean(period_to, 40)
    sources = ["P22 lokale Inventare", "P4 Detection", "P6 Incidents", "P7 Threat Intelligence",
               "P8 Vulnerabilities", "P11 Risk", "P12 Governance", "P18 CMDB", "P19 Identities"]
    meta = {
        "berichtstyp": report_type,
        "erstellt_am": db.now(),
        "zeitraum": (period_from or "unbekannt") + " bis " + (period_to or "unbekannt"),
        "methode": method,
        "quellen": sources,
        "hinweis": "Keine Live-Verbindung; Geheimnisse redigiert; ungeprüfte Daten unbekannt",
    }
    report_uid = "PHASE22-RPT-" + hashlib.sha256(
        (report_type + fmt + db.now()).encode()).hexdigest()[:16].upper()
    if fmt == "json":
        content = json.dumps({"meta": meta, "rows": rows}, ensure_ascii=False,
                             indent=2, default=str).encode("utf-8")
        media = "application/json"
    elif fmt == "csv":
        keys = list(dict.fromkeys(k for row in rows for k in row))[:20]
        lines = [";".join(keys)]
        for row in rows:
            lines.append(";".join(redact(row.get(k, ""), 200).replace(";", ",").replace("\n", " ")
                                  for k in keys))
        lines = [";".join(keys)] + ["# " + f"{k}={v}" for k, v in meta.items()] + lines[1:]
        content = ("\n".join(lines) + "\n").encode("utf-8")
        media = "text/csv; charset=utf-8"
    else:
        content = _pdf_report("PHASE22 " + report_type.replace("_", " ").title(), meta, rows)
        media = "application/pdf"
    con.execute("INSERT INTO p22_reports(report_uid,report_type,format,period_from,period_to,method,"
                "sources,rows,bytes,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (report_uid, report_type, fmt, period_from, period_to, method,
                 json.dumps(sources, ensure_ascii=False), len(rows), len(content),
                 str(actor or "system")[:120], db.now()))
    audit_change(con, actor or "system", client_ip, "cloud_report_generated", "p22_reports",
                 report_uid, {}, {"report_type": report_type, "format": fmt, "rows": len(rows),
                                  "bytes": len(content)}, reason, actor_id=actor_id,
                 object_uid=report_uid)
    return content, media, report_uid
