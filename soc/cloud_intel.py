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

from . import config, db, detection

ALLOWED_SETTINGS = {
    "cloud.spec.max_bytes", "cloud.resources.max", "cloud.identities.max",
    "cloud.permissions.max", "cloud.secrets.max", "cloud.review.max_items",
    "cloud.risk.high",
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
    if len(raw_resources) > max_resources:
        raise ValueError("Zu viele Ressourcen im Cloud-Inventar")
    doc_hash = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
    inventory_uid = "PHASE22-INV-" + doc_hash[:16].upper()
    resources, flags_all, identities_all, permissions_all = [], [], [], []
    networks_all, storages_all, encryption_all = [], [], []
    secrets_all, configs_all, services_all, compliance_all = [], [], [], []

    for raw in raw_resources:
        if not isinstance(raw, dict):
            continue
        provider = _clean(raw.get("provider", parsed.get("provider", "unbekannt")), 40).lower()
        resource_id = _clean(raw.get("id", raw.get("resource_id", raw.get("name", ""))), 200)
        name = _clean(raw.get("name", resource_id), 200)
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
            "provider": provider, "account_ref": _clean(raw.get("account_ref", parsed.get("account_ref", "")), 200),
            "resource_type": _clean(raw.get("type", raw.get("resource_type", "unbekannt")), 120) or "unbekannt",
            "name": name, "region": _clean(raw.get("region", "unbekannt"), 120) or "unbekannt",
            "resource_id": resource_id, "attributes": attributes, "tags": tags,
            "public": int(public), "encryption": encryption_status, "flags": flags,
        })
        flags_all.extend({"resource_uid": resource_uid, **f} for f in flags)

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
    identities = parsed.get("identities", [])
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
                             if p["identity_uid"] in {i["identity_uid"] for i in identities
                                                      if i["resource_uid"] == uid}) // 4)
        correlated, links = _correlate(con, resource, high)
        iocs, vulns, assets, risks, identities, compliance = correlated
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
    events = _insert_events(con, analysis)
    audit_change(con, actor, client_ip, "cloud_inventory_imported", "p22_inventories",
                 parsed["inventory_uid"], {}, {"resources": len(analysis["resources"]),
                 "high_risk": sum(1 for r in analysis["resources"]
                                  if r["risk_level"] in ("high", "critical")),
                 "events": events}, reason, actor_id=actor_id,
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
