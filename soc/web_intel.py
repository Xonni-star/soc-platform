"""P21 – Web Security & Application Protection.

OpenAPI-Dokumente werden ausschließlich als nicht vertrauenswürdige lokale
Eingaben behandelt: kein externer Spec-Abruf, keine $ref-Auflösung über das
Netz, keine Ausführung von Schemaausdrücken und kein aktives Scannen.
Tokens, Passwörter und Cookies werden vor jeder Speicherung redigiert.

Erkannte Web-Risiken erzeugen normale Ereignisse für die bestehende Detection-
Engine (P4) und SOAR (P10). Diese Phase ist keine zweite Erkennungs- oder
Response-Engine. Kritische Response-Aktionen bleiben Dry-Runs und benötigen
zwei unabhängige Freigaben (Vier-Augen-Prinzip).
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from urllib.parse import urlsplit

from . import config, db, detection

ALLOWED_SETTINGS = {
    "web.spec.max_bytes", "web.spec.max_paths", "web.endpoints.max", "web.params.max",
    "web.secrets.max", "web.review.max_items", "web.risk.high",
}
LOCKED_SETTINGS = {
    "web.url.fetch_enabled", "web.active.scan_enabled", "web.response.production_enabled",
    "web.approvals.required",
}
HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "trace"}
STATE_CHANGING = {"post", "put", "patch", "delete"}
SECRET_NAME_PATTERN = re.compile(
    r"(?i)(password|passwd|passphrase|secret|token|api[_-]?key|authorization|cookie|session|"
    r"credential|access[_-]?key|private[_-]?key|bearer|otp|pin)")
SECRET_ASSIGN_PATTERN = re.compile(
    r"(?i)\b(password|passwd|passphrase|secret|token|api[_-]?key|authorization|cookie|session|"
    r"credential|access[_-]?key|private[_-]?key|bearer|otp|pin)\b\s*[:=]\s*[^\s,;}\]]+")
SECRET_VALUE_PATTERN = re.compile(
    r"(?i)(?:bearer\s+[a-z0-9._~-]{8,}|sk-[a-z0-9]{8,}|akia[a-z0-9]{10,}|"
    r"eyj[a-z0-9._-]{12,}|gh[pousr]_[a-z0-9]{10,}|xox[baprs]-[a-z0-9-]{8,})")
CONTROL_PATTERN = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
SENSITIVE_PATH_PATTERN = re.compile(
    r"(?i)(admin|internal|debug|actuator|config|backup|\.env|swagger|graphql|upload|export|metrics)")
COOKIE_FLAGS = ("httponly", "secure", "samesite")
RESPONSE_KINDS = {
    "waf_rule_request", "rate_limit_request", "cookie_hardening_request",
    "credential_rotation_request", "awareness_followup",
}
FINDING_STATUSES = {"open", "acknowledged", "in_progress", "closed", "false_positive"}


def _clean(value, limit: int = 500) -> str:
    text = CONTROL_PATTERN.sub(" ", str(value if value is not None else ""))
    return " ".join(text.split())[:limit]


def redact(value, limit: int = 500) -> str:
    text = _clean(value, limit)
    text = SECRET_VALUE_PATTERN.sub("[REDACTED]", text)
    return SECRET_ASSIGN_PATTERN.sub(r"\1=[REDACTED]", text)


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
    return {r["key"]: r["value"] for r in db.rows(con, "SELECT key,value FROM p21_settings")}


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
    con.execute("INSERT INTO p21_audit_events(object_uid,action,actor,detail,created_at) "
                "VALUES(?,?,?,?,?)", (object_uid[:120], action[:80], str(actor)[:120], detail, db.now()))


def settings(con) -> dict:
    return {
        "items": [{"key": k, "value": v} for k, v in sorted(_settings(con).items())],
        "url_fetch_enabled": bool(config.WEB_URL_FETCH_ENABLED),
        "active_scan_enabled": bool(config.WEB_ACTIVE_SCANNING_ENABLED),
        "productive_response_enabled": bool(config.WEB_PRODUCTIVE_RESPONSE_ENABLED),
        "required_approvals": int(config.WEB_REQUIRED_APPROVALS),
        "note": ("P21 importiert ausschließlich lokale OpenAPI-Dokumente; kein externer Abruf, "
                 "kein aktives Scannen und keine produktive Response-Umsetzung"),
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
        con.execute("UPDATE p21_settings SET value=?,updated_at=?,updated_by=? WHERE key=?",
                    (str(number), db.now(), str(actor)[:120], key))
        changes.append({"key": key, "old": before.get(key, ""), "new": str(number)})
    audit_change(con, actor, client_ip, "web_settings_updated", "p21_settings",
                 ",".join(c["key"] for c in changes), {"items": before}, {"items": changes},
                 reason, actor_id=actor_id, object_uid="settings")
    return settings(con)


def _hosts(document: dict, limit: int = 20) -> list[str]:
    hosts = []
    for server in (document.get("servers") or [])[:limit]:
        if not isinstance(server, dict):
            continue
        host = _clean(urlsplit(str(server.get("url", ""))).hostname, 200)
        if host and host not in hosts:
            hosts.append(host)
    return hosts


def _external_refs(node, found: set, depth: int = 0) -> None:
    if depth > 12 or len(found) >= 20:
        return
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "$ref" and isinstance(value, str):
                if not value.startswith("#/"):
                    found.add(_clean(value, 200))
            else:
                _external_refs(value, found, depth + 1)
    elif isinstance(node, list):
        for item in node[:50]:
            _external_refs(item, found, depth + 1)


def _candidate_secret(value, name: str = "") -> tuple[str, str] | None:
    text = str(value if value is not None else "")
    if not text:
        return None
    if SECRET_VALUE_PATTERN.search(text) or SECRET_NAME_PATTERN.search(name):
        fingerprint = hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]
        kind = "name_pattern" if SECRET_NAME_PATTERN.search(name) else "value_pattern"
        return kind, fingerprint
    return None


def parse_spec(document, source: str, source_ref: str, cfg: dict | None = None) -> dict:
    """Parst ein OpenAPI-Dokument ohne Netzwerkzugriff und ohne Ausführung."""
    cfg = cfg or {}
    raw = document
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
        except (ValueError, TypeError) as exc:
            raise ValueError(f"Ungültiges JSON: {exc}") from exc
    else:
        parsed = raw
    if not isinstance(parsed, dict):
        raise ValueError("OpenAPI-Dokument muss ein JSON-Objekt sein")
    encoded = json.dumps(parsed, ensure_ascii=False, sort_keys=True)
    max_bytes = int(cfg.get("web.spec.max_bytes", config.WEB_MAX_SPEC_BYTES))
    if len(encoded.encode("utf-8")) > max_bytes:
        raise ValueError("OpenAPI-Dokument überschreitet die maximale Größe")
    paths = parsed.get("paths")
    if not isinstance(paths, dict):
        raise ValueError("OpenAPI-Dokument enthält keine paths-Map")
    max_paths = int(cfg.get("web.spec.max_paths", config.WEB_MAX_PATHS))
    max_endpoints = int(cfg.get("web.endpoints.max", config.WEB_MAX_ENDPOINTS))
    max_params = int(cfg.get("web.params.max", config.WEB_MAX_PARAMS))
    max_secrets = int(cfg.get("web.secrets.max", config.WEB_MAX_SECRETS))
    if len(paths) > max_paths:
        raise ValueError("Zu viele Pfade im OpenAPI-Dokument")

    spec_hash = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
    spec_uid = "PHASE21-SPEC-" + spec_hash[:16].upper()
    info = parsed.get("info") if isinstance(parsed.get("info"), dict) else {}
    basename = _clean(source_ref, 200)
    components = parsed.get("components") if isinstance(parsed.get("components"), dict) else {}
    raw_schemes = components.get("securitySchemes") if isinstance(components.get("securitySchemes"), dict) else {}
    global_security = parsed.get("security") if isinstance(parsed.get("security"), list) else []
    scheme_names = sorted(str(k) for k in raw_schemes)[:50]
    schemes = []
    for name in scheme_names:
        item = raw_schemes.get(name) if isinstance(raw_schemes.get(name), dict) else {}
        schemes.append({
            "name": _clean(name, 120),
            "scheme_type": _clean(item.get("type"), 80) or "unbekannt",
            "scheme_name": _clean(item.get("scheme"), 80) or "unbekannt",
            "location": _clean(item.get("in"), 80) or "unbekannt",
            "status": "unbekannt",
        })
    hosts = _hosts(parsed)
    refs: set[str] = set()
    _external_refs(parsed, refs)
    endpoints: list[dict] = []
    parameters: list[dict] = []
    secrets: list[dict] = []
    headers: list[dict] = []
    cookies: list[dict] = []
    cors_rows: list[dict] = []
    param_count = 0

    def add_secret(endpoint_uid: str, location: str, value, name: str):
        hit = _candidate_secret(value, name)
        if not hit or len(secrets) >= max_secrets:
            return
        kind, fingerprint = hit
        secrets.append({"endpoint_uid": endpoint_uid, "location": location, "kind": kind,
                        "redacted_value": "[REDACTED]", "fingerprint": fingerprint})

    for raw_path, raw_item in paths.items():
        path = _clean(raw_path, 500)
        if not path.startswith("/") or not isinstance(raw_item, dict):
            continue
        for method, raw_op in raw_item.items():
            method = str(method).lower()
            if method not in HTTP_METHODS:
                continue
            if len(endpoints) >= max_endpoints:
                raise ValueError("Zu viele Endpunkte im OpenAPI-Dokument")
            op = raw_op if isinstance(raw_op, dict) else {}
            endpoint_uid = "PHASE21-EPT-" + hashlib.sha256(
                (spec_uid + method + path).encode()).hexdigest()[:16].upper()
            security = op.get("security", global_security)
            auth_required = 1 if isinstance(security, list) and any(
                isinstance(entry, dict) and entry for entry in security) else 0
            flags: list[dict] = []
            if method in STATE_CHANGING and not auth_required:
                flags.append({"category": "missing_auth", "severity": "high",
                              "title": "Zustandsändernder Endpunkt ohne Security-Anforderung",
                              "evidence": f"{method.upper()} {path}"})
            if SENSITIVE_PATH_PATTERN.search(path):
                flags.append({"category": "sensitive_path", "severity": "low",
                              "title": "Sensibler Pfadbestandteil", "evidence": path})
            if op.get("deprecated"):
                flags.append({"category": "deprecated", "severity": "low",
                              "title": "Veralteter Endpunkt", "evidence": path})
            if refs:
                flags.append({"category": "external_ref", "severity": "medium",
                              "title": "Externe $ref wurden nicht aufgelöst",
                              "evidence": ", ".join(sorted(refs)[:5])})
            op_params = list(raw_item.get("parameters") or []) + list(op.get("parameters") or [])
            for raw_param in op_params:
                if not isinstance(raw_param, dict):
                    continue
                param_count += 1
                if param_count > max_params:
                    raise ValueError("Zu viele Parameter im OpenAPI-Dokument")
                name = _clean(raw_param.get("name"), 120)
                location = _clean(raw_param.get("in"), 60) or "unbekannt"
                schema = raw_param.get("schema") if isinstance(raw_param.get("schema"), dict) else {}
                example = raw_param.get("example", schema.get("example", raw_param.get("default", "")))
                secret_like = bool(SECRET_NAME_PATTERN.search(name) or _candidate_secret(example, name))
                risk = 18 if secret_like else 0
                if secret_like and location == "query":
                    risk += 14
                    flags.append({"category": "secret_in_query", "severity": "high",
                                  "title": "Geheimnisartiger Query-Parameter",
                                  "evidence": f"{location}:{name} = [REDACTED]"})
                elif secret_like:
                    flags.append({"category": "secret_exposure", "severity": "high",
                                  "title": "Geheimnisartiger Parameter in der Spezifikation",
                                  "evidence": f"{location}:{name} = [REDACTED]"})
                parameters.append({
                    "endpoint_uid": endpoint_uid, "spec_uid": spec_uid, "name": name,
                    "location": location, "required": 1 if raw_param.get("required") else 0,
                    "schema_type": _clean(schema.get("type"), 60),
                    "example_redacted": redact(example, 200) if not secret_like else "[REDACTED]",
                    "secret_like": 1 if secret_like else 0, "risk_score": risk,
                })
                add_secret(endpoint_uid, location, example, name)
                if location == "cookie":
                    description = redact(raw_param.get("description"), 300).lower()
                    schema_text = json.dumps(schema, ensure_ascii=False).lower()
                    text = description + " " + schema_text
                    present = [f for f in COOKIE_FLAGS if f in text]
                    missing = [f for f in COOKIE_FLAGS if f not in present]
                    cookies.append({"endpoint_uid": endpoint_uid, "name": name,
                                    "flags": present, "missing_flags": missing,
                                    "risk_score": 12 + 8 * len(missing)})
                    if missing:
                        flags.append({"category": "cookie_flags", "severity": "high" if
                                      len(missing) >= 3 else "medium",
                                      "title": "Cookie-Sicherheitsattribute fehlen",
                                      "evidence": f"{name}: {' '.join(missing)}"})
                if location == "header" and secret_like:
                    headers.append({"spec_uid": spec_uid, "endpoint_uid": endpoint_uid,
                                    "name": name, "value_redacted": "[REDACTED]",
                                    "category": "parameter", "status": "unbekannt"})
            responses = op.get("responses") if isinstance(op.get("responses"), dict) else {}
            for response in responses.values():
                if not isinstance(response, dict):
                    continue
                resp_headers = response.get("headers") if isinstance(response.get("headers"), dict) else {}
                for name, value in resp_headers.items():
                    name_clean = _clean(name, 120)
                    if not name_clean:
                        continue
                    item = value if isinstance(value, dict) else {}
                    description = redact(item.get("description"), 300)
                    if SECRET_NAME_PATTERN.search(name_clean) or SECRET_VALUE_PATTERN.search(description):
                        value_text = item.get("example", item.get("schema", {}).get("example", ""))
                        if _candidate_secret(value_text, name_clean):
                            add_secret(endpoint_uid, "response_header", value_text, name_clean)
                        headers.append({"spec_uid": spec_uid, "endpoint_uid": endpoint_uid,
                                        "name": name_clean, "value_redacted": "[REDACTED]",
                                        "category": "response", "status": "unbekannt"})
                        flags.append({"category": "header_secret", "severity": "high",
                                      "title": "Geheimnis im Response-Header dokumentiert",
                                      "evidence": f"{name_clean} = [REDACTED]"})
            cors = op.get("x-cors") if isinstance(op.get("x-cors"), dict) else None
            if cors:
                origin = _clean(cors.get("origin"), 200)
                credentials = 1 if cors.get("credentials") else 0
                methods = _clean(cors.get("methods"), 200)
                score = 30 if origin == "*" else 5
                if credentials:
                    score += 25
                if origin == "*" and credentials:
                    score += 20
                    flags.append({"category": "cors_wildcard_credentials", "severity": "high",
                                  "title": "CORS-Platzhalter mit Credentials", "evidence": origin})
                cors_rows.append({"spec_uid": spec_uid, "endpoint_uid": endpoint_uid,
                                  "origin": origin or "unbekannt", "credentials": credentials,
                                  "methods": methods, "risk_score": score})
            tags = raw_op.get("tags") if isinstance(raw_op.get("tags"), list) else []
            endpoints.append({
                "endpoint_uid": endpoint_uid, "spec_uid": spec_uid, "path": path,
                "host": hosts[0] if hosts else "",
                "method": method.upper(), "operation_id": _clean(op.get("operationId"), 200),
                "summary": redact(op.get("summary", op.get("description")), 500),
                "tags": [str(t)[:80] for t in tags[:20] if isinstance(t, (str, int))],
                "auth_required": auth_required, "deprecated": 1 if op.get("deprecated") else 0,
                "hosts": hosts, "flags": flags,
            })

    for scheme in schemes:
        scheme["status"] = "unbekannt"
    if not scheme_names:
        schemes.append({"name": "unbekannt", "scheme_type": "unbekannt", "scheme_name": "unbekannt",
                        "location": "unbekannt", "status": "unbekannt"})

    return {
        "spec_uid": spec_uid, "source": _clean(source, 60) or "manual",
        "source_ref": basename, "name": _clean(info.get("title"), 200) or "unbekannt",
        "version": _clean(info.get("version"), 80) or "unbekannt",
        "basename": basename, "spec_hash": spec_hash, "spec_bytes": len(encoded.encode("utf-8")),
        "paths_count": len(paths), "endpoint_count": len(endpoints),
        "endpoints": endpoints, "parameters": parameters, "secrets": secrets,
        "schemes": schemes, "headers": headers, "cookies": cookies, "cors": cors_rows,
        "external_refs": sorted(refs),
        "note": "Nicht vertrauenswürdige Eingabe; keine $ref-Auflösung, kein Abruf, keine Ausführung",
    }


def _risk(score: float, high: int) -> str:
    if score >= max(90, high + 20):
        return "critical"
    if score >= high:
        return "high"
    if score >= 40:
        return "medium"
    if score > 0:
        return "low"
    return "unbekannt"


def _host_tokens(endpoint: dict) -> set[str]:
    tokens = {h.lower() for h in endpoint.get("hosts", []) if h}
    for part in re.split(r"[^A-Za-z0-9._-]+", endpoint["path"]):
        if len(part) >= 6:
            tokens.add(part.lower())
    return tokens


def _correlate_vulns(con, endpoint: dict) -> list[dict]:
    tokens = _host_tokens(endpoint)
    links = []
    for row in db.rows(con, "SELECT * FROM vulnerabilities WHERE closed_at IS NULL LIMIT 2000"):
        asset = str(row["asset_id"] or "").lower()
        title = str(row["title"] or "").lower()
        matched = ""
        if asset and asset in tokens:
            matched = "asset_id"
        elif str(row["cve"] or "").lower() in title and str(row["cve"] or "").lower() in endpoint["path"].lower():
            matched = "cve_path"
        if not matched:
            continue
        links.append({"vuln_id": row["id"], "cve": row["cve"], "title": row["title"],
                      "severity": row["severity"], "match_source": matched})
    return links


def _correlate_iocs(con, endpoint: dict) -> list[dict]:
    tokens = _host_tokens(endpoint)
    links = []
    for row in db.rows(con, "SELECT * FROM iocs WHERE active=1 LIMIT 2000"):
        value = str(row["value"] or "").lower()
        if value and value in tokens:
            links.append({"ioc_id": row["id"], "ioc_type": row["type"], "value": row["value"],
                          "source": row["source"], "confidence": row["confidence"]})
    return links


def _correlate_assets(con, endpoint: dict) -> list[dict]:
    tokens = _host_tokens(endpoint)
    links = []
    for row in db.rows(con, "SELECT ci_uid,name,ip,verified FROM p18_ci LIMIT 2000"):
        match = ""
        if row["ip"] and row["ip"].lower() in tokens:
            match = "ip"
        elif row["name"] and row["name"].lower() in tokens:
            match = "name"
        if match:
            links.append({"ci_uid": row["ci_uid"], "ci_name": row["name"],
                          "match_source": match, "verified": int(row["verified"] or 0)})
    return links


def _correlate_identities(con, endpoint: dict) -> list[dict]:
    if not endpoint.get("auth_required"):
        return []
    tokens = _host_tokens(endpoint)
    result = []
    for row in db.rows(con, "SELECT * FROM p19_links LIMIT 2000"):
        if str(row["system_ref"] or "").lower() not in tokens:
            continue
        snapshot = db.one(con, "SELECT risk_level,risk_score FROM p19_identities WHERE user_id=? "
                               "ORDER BY id DESC LIMIT 1", (row["user_id"],))
        user = db.one(con, "SELECT username FROM users WHERE id=?", (row["user_id"],))
        result.append({"username": user["username"] if user else "unbekannt",
                       "user_id": row["user_id"], "system_ref": row["system_ref"],
                       "access_level": row["access_level"], "verified": int(row["verified"] or 0),
                       "risk_level": snapshot["risk_level"] if snapshot else "unbekannt",
                       "risk_score": snapshot["risk_score"] if snapshot else None})
    return result


def analyze(con, parsed: dict) -> dict:
    high = _int_setting(con, "web.risk.high", config.WEB_RISK_HIGH)
    results = []
    for endpoint in parsed["endpoints"]:
        flags = list(endpoint.get("flags", []))
        score = 0
        for flag in flags:
            score += {"high": 35, "medium": 18, "low": 6, "critical": 45}.get(flag["severity"], 0)
        score += min(20, 4 * sum(p["risk_score"] for p in parsed["parameters"]
                                if p["endpoint_uid"] == endpoint["endpoint_uid"]) // 10)
        for cookie in parsed["cookies"]:
            if cookie["endpoint_uid"] == endpoint["endpoint_uid"]:
                score += min(24, cookie["risk_score"])
        for cors in parsed["cors"]:
            if cors["endpoint_uid"] == endpoint["endpoint_uid"]:
                score += cors["risk_score"]
        vulns = _correlate_vulns(con, endpoint)
        iocs = _correlate_iocs(con, endpoint)
        assets = _correlate_assets(con, endpoint)
        identities = _correlate_identities(con, endpoint)
        if vulns:
            score += 25
            flags.append({"category": "vulnerability_link", "severity": "high",
                          "title": "Endpunkt mit bekannter Schwachstelle korreliert",
                          "evidence": ", ".join(v["cve"] or v["title"] for v in vulns[:5])})
        if iocs:
            score += 35
            flags.append({"category": "ioc_match", "severity": "high",
                          "title": "Übereinstimmung mit vorhandenem IOC",
                          "evidence": ", ".join(i["value"] for i in iocs[:5])})
        score = min(100, score)
        level = _risk(score, high)
        results.append({**endpoint, "risk_score": score, "risk_level": level, "flags": flags,
                        "vulns": vulns, "iocs": iocs, "assets": assets, "identities": identities})
    return {"endpoints": results, "spec": parsed, "total": len(results)}


def _insert_events(con, analysis: dict) -> int:
    created = 0
    for endpoint in analysis["endpoints"]:
        if endpoint["risk_level"] not in ("high", "critical"):
            continue
        uid = "PHASE21-EVT-" + hashlib.sha256(endpoint["endpoint_uid"].encode()).hexdigest()[:12].upper()
        if db.one(con, "SELECT id FROM events WHERE event_uid=?", (uid,)):
            continue
        event = {
            "event_uid": uid, "ts": db.now(), "source": "PHASE21-WEB", "source_type": "web_app",
            "target": endpoint["path"], "src_ip": "", "dst_ip": "", "event_type": "generic",
            "severity": "high" if endpoint["risk_level"] == "high" else "critical",
            "title": f"P21 Web-Risiko {endpoint['method']} {endpoint['path'][:120]}",
            "description": redact("; ".join(f["title"] for f in endpoint["flags"][:5]), 800),
            "raw": json.dumps({"endpoint_uid": endpoint["endpoint_uid"],
                               "risk_score": endpoint["risk_score"]}, ensure_ascii=False),
            "mitre": "T1595", "host_name": (endpoint.get("hosts") or [""])[0][:200],
            "source_id": endpoint["endpoint_uid"],
        }
        cur = con.execute(
            "INSERT INTO events(event_uid,ts,received_at,source,source_type,target,src_ip,dst_ip,"
            "dst_port,event_type,severity,title,description,raw,status,mitre,asset_id,is_demo,"
            "normalized_json,user_name,host_name,source_id,ingest_endpoint_id,collector_id,"
            "latency_ms,enrichment_status) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (event["event_uid"], event["ts"], db.now(), event["source"], event["source_type"],
             event["target"][:500], "", "", "", event["event_type"], event["severity"],
             event["title"][:200], event["description"], event["raw"][:4000], "new", event["mitre"],
             "", 0, event["raw"][:4000], "", event["host_name"], event["source_id"], "", "", 0,
             "enriched"))
        event_id = int(cur.lastrowid)
        row = db.one(con, "SELECT * FROM events WHERE id=?", (event_id,))
        alert_ids, incident_id = detection.evaluate_event(con, row)
        try:
            from . import soar
            soar.evaluate(con, row, [], incident_id)
        except Exception as exc:  # SOAR darf die Analyse nicht blockieren
            db.audit(con, "system", "web_soar_failed", "p21_specs", event["source_id"],
                     json.dumps({"error": redact(exc, 200)}, ensure_ascii=False), severity="warning")
        con.execute("INSERT OR IGNORE INTO p21_events(event_uid,endpoint_uid,spec_uid,event_id,"
                    "event_type,severity,title,created_at) VALUES(?,?,?,?,?,?,?,?)",
                    (uid, endpoint["endpoint_uid"], endpoint["spec_uid"], event_id,
                     event["event_type"], event["severity"], event["title"][:200], db.now()))
        db.audit(con, "system", "web_event_created", "events", uid,
                 json.dumps({"alerts": alert_ids, "incident": incident_id,
                             "reason": "P21 Web-Risiko wurde an P4/SOAR übergeben"},
                            ensure_ascii=False), severity="warning")
        created += 1
    return created


def _finding(con, endpoint: dict, flag: dict, reason: str, actor, client_ip, actor_id) -> bool:
    uid = "PHASE21-FND-" + hashlib.sha256(
        (endpoint["endpoint_uid"] + flag["category"] + flag["title"]).encode()).hexdigest()[:16].upper()
    if db.one(con, "SELECT id FROM p21_findings WHERE finding_uid=?", (uid,)):
        return False
    con.execute(
        "INSERT INTO p21_findings(finding_uid,spec_uid,endpoint_uid,category,severity,title,evidence,"
        "status,owner,created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
        (uid, endpoint["spec_uid"], endpoint["endpoint_uid"], flag["category"], flag["severity"],
         flag["title"][:200], redact(flag["evidence"], 500), "open", "unbekannt", str(actor)[:120],
         db.now(), db.now()))
    return True


def import_spec(con, source: str, source_ref: str, document, reason: str,
                actor, client_ip, actor_id=None) -> dict:
    if not str(reason or "").strip():
        raise ValueError("Begründung ist erforderlich")
    cfg = _settings(con)
    parsed = parse_spec(document, source, source_ref, cfg)
    if db.one(con, "SELECT spec_uid FROM p21_specs WHERE source=? AND spec_hash=?",
              (parsed["source"], parsed["spec_hash"])):
        raise ValueError("Diese Spezifikation wurde bereits importiert")
    analysis = analyze(con, parsed)
    con.execute(
        "INSERT INTO p21_specs(spec_uid,source,source_ref,name,version,basename,spec_hash,spec_bytes,"
        "paths_count,endpoint_count,status,imported_by,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (parsed["spec_uid"], parsed["source"], parsed["source_ref"], parsed["name"],
         parsed["version"], parsed["basename"], parsed["spec_hash"], parsed["spec_bytes"],
         parsed["paths_count"], parsed["endpoint_count"], "imported", str(actor)[:120], db.now()))
    for scheme in parsed["schemes"]:
        con.execute("INSERT OR IGNORE INTO p21_auth_schemes(scheme_uid,spec_uid,name,scheme_type,"
                    "scheme_name,location,status,created_at) VALUES(?,?,?,?,?,?,?,?)",
                    ("PHASE21-SCH-" + hashlib.sha256(
                        (parsed["spec_uid"] + scheme["name"]).encode()).hexdigest()[:16].upper(),
                     parsed["spec_uid"], scheme["name"], scheme["scheme_type"], scheme["scheme_name"],
                     scheme["location"], scheme["status"], db.now()))
    for endpoint in analysis["endpoints"]:
        con.execute(
            "INSERT INTO p21_endpoints(endpoint_uid,spec_uid,path,host,method,operation_id,summary,tags,"
            "auth_required,deprecated,risk_score,risk_level,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (endpoint["endpoint_uid"], endpoint["spec_uid"], endpoint["path"], endpoint.get("host", ""),
             endpoint["method"], endpoint["operation_id"], endpoint["summary"],
             json.dumps(endpoint["tags"], ensure_ascii=False), endpoint["auth_required"],
             endpoint["deprecated"], endpoint["risk_score"], endpoint["risk_level"], db.now()))
        for param in parsed["parameters"]:
            if param["endpoint_uid"] != endpoint["endpoint_uid"]:
                continue
            con.execute(
                "INSERT OR IGNORE INTO p21_parameters(param_uid,endpoint_uid,spec_uid,name,location,"
                "required,schema_type,example_redacted,secret_like,risk_score,created_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                ("PHASE21-PRM-" + hashlib.sha256(
                    (endpoint["endpoint_uid"] + param["location"] + param["name"]).encode()
                ).hexdigest()[:16].upper(), endpoint["endpoint_uid"], endpoint["spec_uid"],
                 param["name"], param["location"], param["required"], param["schema_type"],
                 param["example_redacted"], param["secret_like"], param["risk_score"], db.now()))
        for secret in parsed["secrets"]:
            if secret["endpoint_uid"] != endpoint["endpoint_uid"]:
                continue
            con.execute(
                "INSERT OR IGNORE INTO p21_secrets(secret_uid,endpoint_uid,spec_uid,location,kind,"
                "redacted_value,fingerprint,created_at) VALUES(?,?,?,?,?,?,?,?)",
                ("PHASE21-SEC-" + hashlib.sha256(
                    (endpoint["endpoint_uid"] + secret["location"] + secret["fingerprint"]).encode()
                ).hexdigest()[:16].upper(), endpoint["endpoint_uid"], endpoint["spec_uid"],
                 secret["location"], secret["kind"], secret["redacted_value"],
                 secret["fingerprint"], db.now()))
        for cookie in parsed["cookies"]:
            if cookie["endpoint_uid"] != endpoint["endpoint_uid"]:
                continue
            con.execute(
                "INSERT OR IGNORE INTO p21_cookies(cookie_uid,endpoint_uid,name,flags,missing_flags,"
                "risk_score,created_at) VALUES(?,?,?,?,?,?,?)",
                ("PHASE21-COK-" + hashlib.sha256(
                    (endpoint["endpoint_uid"] + cookie["name"]).encode()).hexdigest()[:16].upper(),
                 endpoint["endpoint_uid"], cookie["name"], json.dumps(cookie["flags"]),
                 json.dumps(cookie["missing_flags"]), cookie["risk_score"], db.now()))
        for link in endpoint["vulns"]:
            con.execute(
                "INSERT OR IGNORE INTO p21_vuln_links(link_uid,endpoint_uid,vuln_id,cve,title,severity,"
                "match_source,created_at) VALUES(?,?,?,?,?,?,?,?)",
                ("PHASE21-VUL-" + hashlib.sha256(
                    (endpoint["endpoint_uid"] + str(link["vuln_id"]) + link["match_source"]).encode()
                ).hexdigest()[:16].upper(), endpoint["endpoint_uid"], link["vuln_id"], link["cve"],
                 link["title"][:200], link["severity"], link["match_source"], db.now()))
        for link in endpoint["iocs"]:
            con.execute("INSERT OR IGNORE INTO p21_ioc_links(link_uid,endpoint_uid,ioc_id,ioc_type,"
                        "value,source,confidence,created_at) VALUES(?,?,?,?,?,?,?,?)",
                        ("PHASE21-IOC-" + hashlib.sha256(
                            (endpoint["endpoint_uid"] + str(link["ioc_id"])).encode()
                        ).hexdigest()[:16].upper(), endpoint["endpoint_uid"], link["ioc_id"],
                         link["ioc_type"], link["value"], link["source"], link["confidence"], db.now()))
        for link in endpoint["assets"]:
            con.execute("INSERT OR IGNORE INTO p21_asset_links(link_uid,endpoint_uid,ci_uid,ci_name,"
                        "match_source,verified,created_at) VALUES(?,?,?,?,?,?,?)",
                        ("PHASE21-AST-" + hashlib.sha256(
                            (endpoint["endpoint_uid"] + link["ci_uid"]).encode()
                        ).hexdigest()[:16].upper(), endpoint["endpoint_uid"], link["ci_uid"],
                         link["ci_name"], link["match_source"], link["verified"], db.now()))
        for flag in endpoint["flags"]:
            _finding(con, endpoint, flag, reason, actor, client_ip, actor_id)
    for row in parsed["headers"]:
        con.execute("INSERT OR IGNORE INTO p21_headers(header_uid,spec_uid,endpoint_uid,name,"
                    "value_redacted,category,status,created_at) VALUES(?,?,?,?,?,?,?,?)",
                    ("PHASE21-HDR-" + hashlib.sha256(
                        (row["spec_uid"] + row["endpoint_uid"] + row["name"] + row["category"]).encode()
                    ).hexdigest()[:16].upper(), row["spec_uid"], row["endpoint_uid"], row["name"],
                     row["value_redacted"], row["category"], row["status"], db.now()))
    for row in parsed["cors"]:
        con.execute("INSERT OR IGNORE INTO p21_cors(cors_uid,spec_uid,endpoint_uid,origin,credentials,"
                    "methods,risk_score,created_at) VALUES(?,?,?,?,?,?,?,?)",
                    ("PHASE21-CRS-" + hashlib.sha256(
                        (row["spec_uid"] + row["endpoint_uid"] + row["origin"]).encode()
                    ).hexdigest()[:16].upper(), row["spec_uid"], row["endpoint_uid"], row["origin"],
                     row["credentials"], row["methods"], row["risk_score"], db.now()))
    events = _insert_events(con, analysis)
    audit_change(con, actor, client_ip, "web_spec_imported", "p21_specs", parsed["spec_uid"],
                 {}, {"endpoints": len(analysis["endpoints"]),
                      "high_risk": sum(1 for e in analysis["endpoints"]
                                       if e["risk_level"] in ("high", "critical")),
                      "events": events, "external_refs": len(parsed["external_refs"])},
                 reason, actor_id=actor_id, object_uid=parsed["spec_uid"], severity="warning")
    return spec_detail(con, parsed["spec_uid"])


def refresh(con, reason: str, actor, client_ip, actor_id=None) -> dict:
    """Bestehende Endpunkte mit den aktuellen P7/P8/P18/P19-Daten neu korrelieren."""
    limit = _int_setting(con, "web.review.max_items", config.WEB_MAX_REVIEW_ITEMS)
    rows = db.rows(con, "SELECT * FROM p21_endpoints ORDER BY id DESC LIMIT ?", (limit,))
    findings = 0
    for row in rows:
        endpoint = dict(row)
        endpoint["hosts"] = [r["value"] for r in db.rows(
            con, "SELECT DISTINCT value FROM p21_ioc_links WHERE endpoint_uid=?", (row["endpoint_uid"],))]
        endpoint["flags"] = []
        analysis = analyze(con, {"endpoints": [endpoint]})
        updated = analysis["endpoints"][0]
        con.execute("UPDATE p21_endpoints SET risk_score=?,risk_level=? WHERE endpoint_uid=?",
                    (updated["risk_score"], updated["risk_level"], row["endpoint_uid"]))
        for link in updated["vulns"]:
            con.execute("INSERT OR IGNORE INTO p21_vuln_links(link_uid,endpoint_uid,vuln_id,cve,title,"
                        "severity,match_source,created_at) VALUES(?,?,?,?,?,?,?,?)",
                        ("PHASE21-VUL-" + hashlib.sha256(
                            (row["endpoint_uid"] + str(link["vuln_id"]) + link["match_source"]).encode()
                        ).hexdigest()[:16].upper(), row["endpoint_uid"], link["vuln_id"],
                         link["cve"], link["title"][:200], link["severity"], link["match_source"],
                         db.now()))
        for link in updated["iocs"]:
            con.execute("INSERT OR IGNORE INTO p21_ioc_links(link_uid,endpoint_uid,ioc_id,ioc_type,"
                        "value,source,confidence,created_at) VALUES(?,?,?,?,?,?,?,?)",
                        ("PHASE21-IOC-" + hashlib.sha256(
                            (row["endpoint_uid"] + str(link["ioc_id"])).encode()
                        ).hexdigest()[:16].upper(), row["endpoint_uid"], link["ioc_id"],
                         link["ioc_type"], link["value"], link["source"], link["confidence"], db.now()))
        for link in updated["assets"]:
            con.execute("INSERT OR IGNORE INTO p21_asset_links(link_uid,endpoint_uid,ci_uid,ci_name,"
                        "match_source,verified,created_at) VALUES(?,?,?,?,?,?,?)",
                        ("PHASE21-AST-" + hashlib.sha256(
                            (row["endpoint_uid"] + link["ci_uid"]).encode()
                        ).hexdigest()[:16].upper(), row["endpoint_uid"], link["ci_uid"],
                         link["ci_name"], link["match_source"], link["verified"], db.now()))
    events = _insert_events(con, {"endpoints": [dict(r) | {"risk_level": r["risk_level"],
                                                            "spec_uid": r["spec_uid"],
                                                            "flags": [], "hosts": []} for r in rows]})
    audit_change(con, actor, client_ip, "web_analysis_refreshed", "p21_endpoints", "all", {},
                 {"endpoints": len(rows), "events": events, "findings": findings}, reason,
                 actor_id=actor_id, object_uid="refresh")
    return {"endpoints": len(rows), "events": events, "findings": findings}


def overview(con) -> dict:
    def count(sql, args=()):
        return db.one(con, sql, args)["n"]
    return {
        "specs": count("SELECT COUNT(*) n FROM p21_specs"),
        "endpoints": count("SELECT COUNT(*) n FROM p21_endpoints"),
        "high_risk": count("SELECT COUNT(*) n FROM p21_endpoints WHERE risk_level IN ('high','critical')"),
        "parameters": count("SELECT COUNT(*) n FROM p21_parameters"),
        "secrets": count("SELECT COUNT(*) n FROM p21_secrets"),
        "auth_schemes": count("SELECT COUNT(*) n FROM p21_auth_schemes"),
        "headers": count("SELECT COUNT(*) n FROM p21_headers"),
        "cookies": count("SELECT COUNT(*) n FROM p21_cookies"),
        "cors": count("SELECT COUNT(*) n FROM p21_cors"),
        "findings": count("SELECT COUNT(*) n FROM p21_findings WHERE status='open'"),
        "vuln_links": count("SELECT COUNT(*) n FROM p21_vuln_links"),
        "ioc_links": count("SELECT COUNT(*) n FROM p21_ioc_links"),
        "asset_links": count("SELECT COUNT(*) n FROM p21_asset_links"),
        "events": count("SELECT COUNT(*) n FROM p21_events"),
        "response_actions": count("SELECT COUNT(*) n FROM p21_response_actions"),
        "awaiting_approval": count("SELECT COUNT(*) n FROM p21_response_actions WHERE status='pending_approval'"),
        "note": "Kein externer Spec-Abruf, kein aktives Scannen, keine produktive Response",
        "generated_at": db.now(),
    }


def specs(con, limit: int = 200) -> dict:
    return {"items": [dict(r) for r in db.rows(
        con, "SELECT * FROM p21_specs ORDER BY id DESC LIMIT ?", (limit,))]}


def spec_detail(con, spec_uid: str) -> dict:
    row = db.one(con, "SELECT * FROM p21_specs WHERE spec_uid=?", (spec_uid,))
    if not row:
        raise LookupError("Spezifikation nicht gefunden")
    endpoints = db.rows(con, "SELECT endpoint_uid,method,path,risk_level,risk_score,auth_required "
                             "FROM p21_endpoints WHERE spec_uid=? ORDER BY id", (spec_uid,))
    return {**dict(row), "endpoints": [dict(e) for e in endpoints],
            "note": "Originaldokument wird nicht gespeichert; nur normalisierte, redigierte Daten"}


def endpoints(con, q: str = "", min_risk: int = 0, limit: int = 200, offset: int = 0) -> dict:
    where, args = [], []
    if q:
        where.append("(path LIKE ? OR method LIKE ? OR operation_id LIKE ?)")
        args.extend([f"%{q}%"] * 3)
    if min_risk:
        where.append("risk_score>=?")
        args.append(min_risk)
    clause = " WHERE " + " AND ".join(where) if where else ""
    total = db.one(con, "SELECT COUNT(*) n FROM p21_endpoints" + clause, tuple(args))["n"]
    rows = db.rows(con, "SELECT * FROM p21_endpoints" + clause +
                   " ORDER BY id DESC LIMIT ? OFFSET ?", tuple(args + [limit, offset]))
    return {"total": total, "items": [dict(r) | {"tags": _json(r["tags"], [])} for r in rows]}


def endpoint_detail(con, endpoint_uid: str) -> dict:
    row = db.one(con, "SELECT * FROM p21_endpoints WHERE endpoint_uid=?", (endpoint_uid,))
    if not row:
        raise LookupError("Endpunkt nicht gefunden")
    params = db.rows(con, "SELECT * FROM p21_parameters WHERE endpoint_uid=? ORDER BY id", (endpoint_uid,))
    findings = db.rows(con, "SELECT finding_uid,category,severity,title,evidence,status "
                            "FROM p21_findings WHERE endpoint_uid=? ORDER BY id DESC", (endpoint_uid,))
    vulns = db.rows(con, "SELECT * FROM p21_vuln_links WHERE endpoint_uid=?", (endpoint_uid,))
    iocs = db.rows(con, "SELECT * FROM p21_ioc_links WHERE endpoint_uid=?", (endpoint_uid,))
    assets = db.rows(con, "SELECT * FROM p21_asset_links WHERE endpoint_uid=?", (endpoint_uid,))
    events = db.rows(con, "SELECT event_uid,severity,title FROM p21_events WHERE endpoint_uid=?",
                     (endpoint_uid,))
    responses = db.rows(con, "SELECT action_uid,kind,target,status,approvals,approved_by,reason "
                             "FROM p21_response_actions WHERE endpoint_uid=? ORDER BY id DESC",
                        (endpoint_uid,))
    identities = _correlate_identities(con, {
        "auth_required": row["auth_required"],
        "hosts": [row["host"]] if row["host"] else [],
        "path": row["path"],
    })
    return {**dict(row), "tags": _json(row["tags"], []), "parameters": [dict(p) for p in params],
            "findings": [dict(f) for f in findings], "vulnerabilities": [dict(v) for v in vulns],
            "iocs": [dict(i) for i in iocs], "assets": [dict(a) for a in assets],
            "identities": identities, "events": [dict(e) for e in events],
            "responses": [dict(r) for r in responses]}


def _simple_list(con, table: str, limit: int, where: str = "", args=(), json_cols=()) -> dict:
    rows = db.rows(con, f"SELECT * FROM {table}" + (" WHERE " + where if where else "") +
                   " ORDER BY id DESC LIMIT ?", tuple(args) + (limit,))
    items = []
    for row in rows:
        item = dict(row)
        for col in json_cols:
            item[col] = _json(row[col], [] if col in ("flags", "missing_flags", "tags") else {})
        items.append(item)
    return {"items": items}


def parameters(con, limit: int = 200) -> dict:
    return _simple_list(con, "p21_parameters", limit)


def secrets(con, limit: int = 200) -> dict:
    return _simple_list(con, "p21_secrets", limit)


def auth(con, limit: int = 200) -> dict:
    return _simple_list(con, "p21_auth_schemes", limit)


def headers(con, limit: int = 200) -> dict:
    return _simple_list(con, "p21_headers", limit)


def cookies(con, limit: int = 200) -> dict:
    return _simple_list(con, "p21_cookies", limit, json_cols=("flags", "missing_flags"))


def cors(con, limit: int = 200) -> dict:
    return _simple_list(con, "p21_cors", limit)


def vulnerabilities(con, limit: int = 200) -> dict:
    links = db.rows(con, "SELECT v.*,l.endpoint_uid,l.match_source FROM p21_vuln_links l "
                         "JOIN vulnerabilities v ON v.id=l.vuln_id ORDER BY l.id DESC LIMIT ?", (limit,))
    items = []
    for link in links:
        item = dict(link)
        item["risk_level"] = db.one(con, "SELECT level FROM risk_assessments WHERE asset_id=? "
                                         "ORDER BY id DESC LIMIT 1", (str(link["asset_id"]),))
        item["risk_level"] = item["risk_level"]["level"] if item["risk_level"] else "unbekannt"
        items.append(item)
    return {"items": items,
            "note": "P11-Risikokontext nur bei vorhandener Bewertung für dieselbe Asset-ID"}


def threat_intel(con, limit: int = 200) -> dict:
    return {
        "links": _simple_list(con, "p21_ioc_links", limit)["items"],
        "feeds": [dict(r) for r in db.rows(con, "SELECT id,name,type,status,last_sync FROM threat_feeds "
                                                "LIMIT 100")],
        "note": "P21 führt keine externen Threat-Intel-Abfragen aus; nur lokale Treffer",
    }


def assets(con, limit: int = 200) -> dict:
    return {"items": _simple_list(con, "p21_asset_links", limit)["items"],
            "note": "Nur Merkmale aus vorhandenen P18-CIs; unverifizierte Treffer bleiben gekennzeichnet"}


def events(con, limit: int = 200) -> dict:
    rows = db.rows(con, "SELECT l.*,e.ts,e.status,e.user_name,e.host_name FROM p21_events l "
                        "JOIN events e ON e.id=l.event_id ORDER BY l.id DESC LIMIT ?", (limit,))
    return {"items": [dict(r) for r in rows]}


def detection_view(con, limit: int = 200) -> dict:
    rules = db.rows(con, "SELECT id,name,enabled,conditions,severity,action,mitre,hit_count "
                         "FROM detection_rules WHERE id LIKE 'p21-%' LIMIT 50")
    executions = db.rows(con, "SELECT r.ts,r.rule_id,r.matched,r.detail FROM rule_executions r "
                              "JOIN detection_rules d ON d.id=r.rule_id WHERE d.id LIKE 'p21-%' "
                              "ORDER BY r.id DESC LIMIT ?", (limit,))
    alerts = db.rows(con, "SELECT alert_uid,ts,severity,status,title FROM alerts "
                          "WHERE rule_id LIKE 'p21-%' ORDER BY id DESC LIMIT ?", (limit,))
    soar = db.rows(con, "SELECT s.id,s.action,s.target,s.status,s.detail,s.approved_by "
                        "FROM soar_executions s JOIN p21_events p ON p.event_id=s.event_id "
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
    clause = " WHERE " + " AND ".join(where) if where else ""
    return _simple_list(con, "p21_findings", limit, clause[7:] if clause else "", tuple(args))


def resolve_finding(con, finding_uid: str, status: str, reason: str,
                    actor, client_ip, actor_id=None) -> dict:
    if status not in FINDING_STATUSES:
        raise ValueError("Ungültiger Finding-Status")
    row = db.one(con, "SELECT * FROM p21_findings WHERE finding_uid=?", (finding_uid,))
    if not row:
        raise LookupError("Finding nicht gefunden")
    old = {"status": row["status"], "owner": row["owner"]}
    con.execute("UPDATE p21_findings SET status=?,owner=?,updated_at=? WHERE finding_uid=?",
                (status, str(actor)[:120], db.now(), finding_uid))
    audit_change(con, actor, client_ip, "web_finding_updated", "p21_findings", finding_uid, old,
                 {"status": status, "owner": str(actor)[:120]}, reason, actor_id=actor_id,
                 object_uid=finding_uid)
    return dict(db.one(con, "SELECT * FROM p21_findings WHERE finding_uid=?", (finding_uid,)))


def create_response(con, endpoint_uid: str, kind: str, target: str, dry_run: bool,
                    reason: str, actor, client_ip, actor_id=None) -> dict:
    if not dry_run or config.WEB_PRODUCTIVE_RESPONSE_ENABLED:
        raise ValueError("Nur lokale Dry-Runs sind erlaubt; produktive Aktionen sind deaktiviert")
    if kind not in RESPONSE_KINDS:
        raise ValueError("Unbekannte Response-Aktion")
    if not db.one(con, "SELECT id FROM p21_endpoints WHERE endpoint_uid=?", (endpoint_uid,)):
        raise LookupError("Endpunkt nicht gefunden")
    if not str(reason or "").strip():
        raise ValueError("Begründung ist erforderlich")
    uid = "PHASE21-ACT-" + hashlib.sha256(
        (endpoint_uid + kind + str(reason) + db.now()).encode()).hexdigest()[:16].upper()
    detail = "Lokaler Dry-Run; keine Änderung an WAF, Firewall, DNS, Identität oder Anwendung"
    requested_by = str(actor)[:120]
    con.execute(
        "INSERT INTO p21_response_actions(action_uid,endpoint_uid,finding_uid,kind,target,dry_run,"
        "status,requested_by,requested_by_id,approvals,approved_by,reason,detail,soar_execution_id,"
        "created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (uid, endpoint_uid, "", kind, redact(target, 200), 1, "pending_approval", requested_by,
         actor_id, "[]", "", redact(reason, 500), detail, None, db.now(), db.now()))
    audit_change(con, actor, client_ip, "web_response_created", "p21_response_actions", uid, {},
                 {"kind": kind, "target": redact(target, 200), "dry_run": True,
                  "status": "pending_approval"}, reason, actor_id=actor_id, object_uid=uid,
                 severity="warning")
    return dict(db.one(con, "SELECT * FROM p21_response_actions WHERE action_uid=?", (uid,)))


def approve_response(con, action_uid: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    row = db.one(con, "SELECT * FROM p21_response_actions WHERE action_uid=?", (action_uid,))
    if not row:
        raise LookupError("Response-Aktion nicht gefunden")
    if row["status"] != "pending_approval":
        raise ValueError("Aktion ist nicht mehr freigabepflichtig")
    if actor_id is not None and actor_id == row["requested_by_id"]:
        raise ValueError("Vier-Augen-Prinzip: Antragsteller darf nicht selbst freigeben")
    existing = _json(row["approvals"], [])
    if any(a.get("approver_id") == actor_id for a in existing):
        raise ValueError("Freigabe durch diesen Benutzer liegt bereits vor")
    required = max(2, int(config.WEB_REQUIRED_APPROVALS))
    approval = {"approver": str(actor)[:120], "approver_id": actor_id,
                "decision": "approved", "reason": redact(reason, 500), "ts": db.now()}
    existing.append(approval)
    status = "approved_manual" if len(existing) >= required else "pending_approval"
    detail = "Zwei unabhängige Freigaben dokumentiert; Umsetzung manuell durch berechtigte Operatoren" \
        if status == "approved_manual" else "Freigabe dokumentiert; weitere Freigabe erforderlich"
    con.execute("INSERT INTO p21_approvals(approval_uid,action_uid,approver,approver_id,decision,"
                "reason,created_at) VALUES(?,?,?,?,?,?,?)",
                ("PHASE21-APR-" + hashlib.sha256(
                    (action_uid + str(actor_id) + db.now()).encode()).hexdigest()[:16].upper(),
                 action_uid, str(actor)[:120], actor_id or 0, "approved", redact(reason, 500), db.now()))
    con.execute("UPDATE p21_response_actions SET approvals=?,approved_by=?,approved_at=?,status=?,"
                "detail=?,updated_at=? WHERE action_uid=?",
                (json.dumps(existing, ensure_ascii=False),
                 ", ".join(a["approver"] for a in existing), db.now(), status, detail, db.now(),
                 action_uid))
    audit_change(con, actor, client_ip, "web_response_approved", "p21_response_actions", action_uid,
                 {"status": row["status"], "approvals": _json(row["approvals"], [])},
                 {"status": status, "approvals": existing}, reason, actor_id=actor_id,
                 object_uid=action_uid, severity="warning")
    return dict(db.one(con, "SELECT * FROM p21_response_actions WHERE action_uid=?", (action_uid,)))


def response_actions(con, limit: int = 200) -> dict:
    rows = db.rows(con, "SELECT * FROM p21_response_actions ORDER BY id DESC LIMIT ?", (limit,))
    return {"items": [dict(r) | {"approvals": _json(r["approvals"], [])} for r in rows]}


def audit_events(con, limit: int = 200) -> dict:
    return _simple_list(con, "p21_audit_events", limit)


def report(con, endpoint_uid: str, format: str, reason: str = "", actor=None,
           client_ip="", actor_id=None) -> tuple[str, str]:
    detail = endpoint_detail(con, endpoint_uid)
    if not str(reason or "").strip():
        raise ValueError("Begründung ist erforderlich")
    fmt = str(format or "json").lower()
    if fmt not in ("json", "csv"):
        raise ValueError("Nur json und csv werden unterstützt")
    safe = {
        "endpoint_uid": detail["endpoint_uid"], "method": detail["method"], "path": detail["path"],
        "risk_score": detail["risk_score"], "risk_level": detail["risk_level"],
        "parameters": detail["parameters"], "findings": detail["findings"],
        "vulnerabilities": detail["vulnerabilities"], "iocs": detail["iocs"],
        "assets": detail["assets"], "identities": detail["identities"],
        "events": detail["events"], "responses": detail["responses"],
        "note": "Geheimniswerte sind redigiert; keine aktiven Inhalte",
    }
    if fmt == "json":
        content = json.dumps(safe, ensure_ascii=False, indent=2, default=str)
        media = "application/json"
    else:
        lines = ["endpoint_uid;method;path;category;severity;title;evidence;status"]
        for finding in detail["findings"]:
            lines.append(";".join(str(finding.get(k, "")).replace(";", ",").replace("\n", " ")
                                  for k in ("finding_uid", "method", "path", "category",
                                            "severity", "title", "evidence", "status")))
        content = "\n".join(lines[:config.WEB_MAX_REPORT_ROWS]) + "\n"
        media = "text/csv"
    audit_change(con, actor or "system", client_ip, "web_report_created", "p21_endpoints",
                 endpoint_uid, {}, {"format": fmt, "bytes": len(content.encode("utf-8"))},
                 reason, actor_id=actor_id, object_uid=endpoint_uid)
    return content, media
