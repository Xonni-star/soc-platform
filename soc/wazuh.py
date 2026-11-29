"""Wazuh 4.x Connector – Manager API für Agenten, Indexer API für Alerts.

Es werden ausschließlich dokumentierte Endpunkte verwendet:
* ``POST /security/user/authenticate`` (Basic Auth) → ``data.token``
* ``GET /`` → ``data.api_version``
* ``GET /agents`` → ``data.affected_items`` (Agentenstatus, letzter Kontakt, OS)
* ``POST {indexer}/wazuh-alerts*/_search`` → echte Wazuh-Alerts aus dem Indexer

Der Wazuh Manager selbst bietet in den geprüften 4.x-API-Spezifikationen keinen
Alert-Abruf; Alerts liegen im Wazuh Indexer. Ohne konfigurierte Indexer-URL werden
daher keine Alerts behauptet, sondern nur die Agenten synchronisiert.
"""
from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime, timedelta, timezone
from urllib.parse import quote, urlparse

import requests

from . import config, db, integrations, normalization, worker

INTEGRATION_ID = "wazuh"
SOURCE_ID = "wazuh"
ENDPOINT_ID = "wazuh-manager"


class WazuhError(Exception):
    pass


def _validate_url(url: str, default_port: int) -> str:
    value = str(url or "").strip().rstrip("/")
    if not value:
        raise WazuhError("URL fehlt")
    parsed = urlparse(value)
    if parsed.scheme != "https" or not parsed.hostname:
        raise WazuhError("Nur HTTPS-URLs mit Hostname sind erlaubt")
    if parsed.username or parsed.password or parsed.fragment:
        raise WazuhError("Zugangsdaten oder Fragmente in der URL sind nicht erlaubt")
    candidate = value if parsed.port else f"{value}:{default_port}"
    return integrations._validate_remote_url(candidate)


def _tls_verify() -> object:
    if config.WAZUH_CA_BUNDLE:
        return config.WAZUH_CA_BUNDLE
    return config.WAZUH_VERIFY_TLS


def _request(method: str, url: str, *, headers: dict | None = None, auth=None,
             payload: dict | None = None) -> dict:
    try:
        response = requests.request(
            method, url, headers=headers or {}, auth=auth, json=payload,
            timeout=config.WAZUH_TIMEOUT_SECONDS, verify=_tls_verify(), allow_redirects=False)
    except requests.RequestException as exc:
        raise WazuhError(f"Verbindung fehlgeschlagen ({type(exc).__name__})") from exc
    if response.status_code >= 400:
        raise WazuhError(f"HTTP {response.status_code} beim Wazuh-Zugriff")
    if response.status_code in (301, 302, 303, 307, 308):
        raise WazuhError("Redirects sind für Wazuh nicht erlaubt")
    try:
        return response.json()
    except ValueError as exc:
        raise WazuhError("Ungültige JSON-Antwort von Wazuh") from exc


def get_config() -> dict:
    cfg = integrations.get_config(INTEGRATION_ID)
    return {
        "url": str(cfg.get("url", "")),
        "indexer_url": str(cfg.get("indexer_url", "")),
        "username": str(cfg.get("username", "")),
        "password": str(cfg.get("password", "")),
        "indexer_username": str(cfg.get("indexer_username", "")),
        "indexer_password": str(cfg.get("indexer_password", "")),
        "ca_bundle": str(cfg.get("ca_bundle", "")),
        "verify_tls": cfg.get("verify_tls", True) is not False,
        "lookback_minutes": max(1, min(1440, int(cfg.get("lookback_minutes", 60) or 60))),
        "max_events": max(1, min(1000, int(cfg.get("max_events", config.WAZUH_MAX_EVENTS) or 500))),
    }


def save_config(cfg: dict, actor: str) -> dict:
    old = integrations.get_config(INTEGRATION_ID)
    merged = dict(old)
    allowed = ("url", "indexer_url", "username", "password", "indexer_username",
               "indexer_password", "ca_bundle", "verify_tls", "lookback_minutes", "max_events")
    for key in allowed:
        if key in cfg and cfg[key] not in (None, ""):
            merged[key] = cfg[key]
    if "verify_tls" in cfg:
        merged["verify_tls"] = bool(cfg["verify_tls"])
    if not merged.get("url"):
        raise WazuhError("Manager-URL fehlt")
    validated = _validate_url(merged["url"], 55000)
    merged["url"] = validated
    if merged.get("indexer_url"):
        merged["indexer_url"] = _validate_url(merged["indexer_url"], 9200)
    if merged.get("ca_bundle") and not str(merged["ca_bundle"]).startswith("/"):
        raise WazuhError("CA-Bundle muss ein absoluter Pfad sein")
    if not merged.get("username") or not merged.get("password"):
        raise WazuhError("Benutzername und Passwort sind erforderlich")
    integrations.replace_config(INTEGRATION_ID, merged, "configured", actor)
    with db.session(write=True) as con:
        con.execute("UPDATE integrations SET source_id=?, version='', cursor='', last_sync=NULL "
                    "WHERE id=?", (SOURCE_ID, INTEGRATION_ID))
        con.execute("UPDATE data_sources SET config_status='complete', status='connecting', "
                    "vendor='Wazuh', product='Wazuh Manager', connection_type='wazuh-api', host=?, "
                    "config=?, last_error='' WHERE id=?",
                    (urlparse(validated).hostname or "", json.dumps({"url": validated}), SOURCE_ID))
        db.log_connection(con, "source", SOURCE_ID, "configured", "connecting",
                          "Wazuh-Konfiguration gespeichert; Verbindung noch nicht getestet", actor)
    return {"ok": True, "message": "Konfiguration gespeichert – Verbindung noch nicht getestet",
            "url": validated}


def _token(cfg: dict) -> str:
    credentials = f"{cfg['username']}:{cfg['password']}".encode("utf-8")
    basic = base64.b64encode(credentials).decode("ascii")
    data = _request("POST", cfg["url"].rstrip("/") + "/security/user/authenticate",
                    headers={"Authorization": "Basic " + basic, "Accept": "application/json",
                             "Content-Type": "application/json"})
    token = str((data.get("data") or {}).get("token", ""))
    if not token:
        raise WazuhError("Kein Zugriffstoken erhalten")
    return token


def _manager_get(cfg: dict, token: str, path: str, params: dict | None = None) -> dict:
    # Nur fest definierte Parameter werden kombiniert; keine freien Query-Strings.
    url = cfg["url"].rstrip("/") + path
    if params:
        query = "&".join(f"{key}={quote(str(value), safe=',.:-_')}"
                         for key, value in params.items())
        url += "?" + query
    return _request("GET", url,
                    headers={"Authorization": "Bearer " + token, "Accept": "application/json"})


def _manager_get_params(cfg: dict, token: str, path: str, params: dict) -> dict:
    return _manager_get(cfg, token, path, params)


def _api_version(cfg: dict, token: str) -> str:
    data = _request("GET", cfg["url"].rstrip("/") + "/",
                    headers={"Authorization": "Bearer " + token, "Accept": "application/json"})
    return str((data.get("data") or {}).get("api_version", "")).lstrip("v")


def test(actor: str = "system") -> dict:
    cfg = get_config()
    try:
        token = _token(cfg)
        version = _api_version(cfg, token)
        agents = _manager_get_params(cfg, token, "/agents", {"limit": 1, "offset": 0})
        if "error" in agents and int(agents.get("error", 0)) != 0:
            raise WazuhError("Agentenabfrage wurde von Wazuh abgelehnt")
        message = f"Wazuh {version or 'unbekannter Version'} authentifiziert; Agenten-API erreichbar"
        with db.session(write=True) as con:
            con.execute("UPDATE integrations SET status='connected', last_test=?, version=?, error='' "
                        "WHERE id=?", (db.now(), version[:40], INTEGRATION_ID))
            con.execute("UPDATE data_sources SET status='connected', last_contact=?, "
                        "last_error='' WHERE id=?", (db.now(), SOURCE_ID))
            db.log_connection(con, "source", SOURCE_ID, "test", "connected", message, actor)
            db.audit(con, actor, "wazuh_tested", "integrations", INTEGRATION_ID,
                     f"API-Version {version or 'unbekannt'}", severity="warning")
        return {"ok": True, "message": message, "version": version}
    except WazuhError as exc:
        message = str(exc)
        with db.session(write=True) as con:
            con.execute("UPDATE integrations SET status='error', error=?, last_test=? WHERE id=?",
                        (message[:500], db.now(), INTEGRATION_ID))
            con.execute("UPDATE data_sources SET status='error', last_error=? WHERE id=?",
                        (message[:500], SOURCE_ID))
            db.log_connection(con, "source", SOURCE_ID, "test", "error", message, actor)
            db.audit(con, actor, "wazuh_test_failed", "integrations", INTEGRATION_ID,
                     message, severity="warning")
        return {"ok": False, "message": message}


def _parse_ts(value) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).isoformat(timespec="seconds")
    except ValueError:
        return ""


def sync_agents(cfg: dict, token: str, actor: str) -> int:
    data = _manager_get_params(cfg, token, "/agents", {
        "limit": min(500, cfg["max_events"]), "offset": 0,
        "select": "id,name,status,lastKeepAlive,os,ip,version,group"})
    items = (data.get("data") or {}).get("affected_items") or []
    now = db.now()
    count = 0
    with db.session(write=True) as con:
        for item in items:
            if not isinstance(item, dict):
                continue
            agent_id = str(item.get("id", "")).strip()
            if not agent_id:
                continue
            os_info = item.get("os") or {}
            status = str(item.get("status", "unknown")).lower()[:40]
            con.execute(
                "INSERT INTO agents(id,source_id,collector_id,hostname,os,version,status,last_contact,"
                "groups,config,created_at,updated_at) VALUES(?,?,'',?,?,?,?,?,?,'{}',?,?) "
                "ON CONFLICT(id) DO UPDATE SET hostname=excluded.hostname, os=excluded.os, "
                "version=excluded.version, status=excluded.status, last_contact=excluded.last_contact, "
                "groups=excluded.groups, updated_at=excluded.updated_at",
                (agent_id[:120], SOURCE_ID, str(item.get("name", ""))[:200],
                 str(os_info.get("name", ""))[:200], str(item.get("version", ""))[:80],
                 status, _parse_ts(item.get("lastKeepAlive")) or None,
                 ",".join(item.get("group") or [])[:500], now, now))
            count += 1
        db.log_connection(con, "source", SOURCE_ID, "agent_sync", "connected",
                          f"{count} Agenten aus Wazuh synchronisiert", actor)
    return count


def _alert_payload(hit: dict, cfg: dict) -> dict | None:
    source = hit.get("_source") or {}
    if not isinstance(source, dict):
        return None
    rule = source.get("rule") or {}
    agent = source.get("agent") or {}
    data_fields = source.get("data") or {}
    groups = rule.get("groups") or []
    message = str(source.get("full_log") or rule.get("description") or data_fields.get("message", ""))
    lowered = (message + " " + " ".join(str(g) for g in groups)).lower()
    if "auth" in lowered and ("fail" in lowered or "invalid" in lowered):
        event_type = "auth_failed"
    elif "auth" in lowered and ("success" in lowered or "accepted" in lowered):
        event_type = "auth_success"
    elif "malware" in lowered or "virus" in lowered:
        event_type = "malware"
    elif "exploit" in lowered or "cve-" in lowered:
        event_type = "exploit_attempt"
    elif "scan" in lowered:
        event_type = "network_scan"
    elif "firewall" in lowered or "drop" in lowered or "block" in lowered:
        event_type = "firewall"
    else:
        event_type = "generic"
    payload = {
        "id": str(hit.get("_id", "")),
        "message": message[:1000] or "Wazuh Alert",
        "timestamp": _parse_ts(source.get("@timestamp")),
        "event_type": event_type,
        "severity": normalization.normalize_severity(rule.get("level", 0)),
        "host": str(agent.get("name", "") or source.get("manager", {}).get("name", "")),
        "src_ip": str((source.get("src") or {}).get("ip", "")),
        "dst_ip": str((source.get("destination") or {}).get("ip", "")),
        "user": str(data_fields.get("dstuser", "") or data_fields.get("srcuser", "")),
        "rule_id": str(rule.get("id", "")),
        "title": str(rule.get("description", "Wazuh Alert"))[:200],
        "wazuh": {"id": str(hit.get("_id", "")), "rule_level": rule.get("level"),
                  "groups": groups, "agent_id": str(agent.get("id", "")),
                  "location": str(source.get("location", ""))},
    }
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


def sync_alerts(cfg: dict, actor: str) -> tuple[int, str]:
    if not cfg.get("indexer_url"):
        return 0, "Kein Wazuh-Indexer konfiguriert – keine Alert-Abfrage behauptet"
    username = cfg.get("indexer_username")
    password = cfg.get("indexer_password")
    if not username or not password:
        return 0, "Indexer-Zugangsdaten fehlen – keine Alert-Abfrage behauptet"
    basic = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
    since = (datetime.now(timezone.utc) - timedelta(minutes=cfg["lookback_minutes"])).isoformat(
        timespec="seconds").replace("+00:00", "Z")
    body = {
        "size": cfg["max_events"],
        "sort": [{"@timestamp": {"order": "asc"}}, {"_id": {"order": "asc"}}],
        "query": {"bool": {"filter": [{"range": {"@timestamp": {"gte": since}}}]}},
    }
    with db.session() as con:
        row = db.one(con, "SELECT cursor FROM integrations WHERE id=?", (INTEGRATION_ID,))
    cursor = ""
    try:
        cursor = json.loads((row or {}).get("cursor") or "[]")
        if not isinstance(cursor, list):
            cursor = []
    except ValueError:
        cursor = []
    if cursor:
        body["search_after"] = cursor
    data = _request("POST", cfg["indexer_url"].rstrip("/") + "/wazuh-alerts*/_search",
                    headers={"Authorization": "Basic " + basic,
                             "Content-Type": "application/json", "Accept": "application/json"},
                    payload=body)
    hits = (((data.get("hits") or {}).get("hits")) or [])
    count = 0
    last_sort = cursor
    for hit in hits:
        payload = _alert_payload(hit, cfg)
        if payload:
            try:
                worker.enqueue(payload, SOURCE_ID, "json", "wazuh",
                               endpoint_id=ENDPOINT_ID, source_ip=str(
                                   (hit.get("_source") or {}).get("source", {}).get("ip", "")))
                count += 1
            except worker.IngestError:
                # Ein fehlerhaftes Alert darf die Synchronisation nicht stoppen.
                continue
        if hit.get("sort"):
            last_sort = hit["sort"]
    with db.session(write=True) as con:
        con.execute("UPDATE integrations SET cursor=? WHERE id=?",
                    (json.dumps(last_sort, separators=(",", ":")), INTEGRATION_ID))
        db.log_connection(con, "source", SOURCE_ID, "alert_sync", "connected",
                          f"{count} Wazuh-Alerts eingereiht", actor)
    return count, f"{count} Alerts aus dem Indexer eingereiht"


def sync(actor: str = "system") -> dict:
    cfg = get_config()
    try:
        token = _token(cfg)
        agents = sync_agents(cfg, token, actor)
        alerts, alert_note = sync_alerts(cfg, actor)
        message = f"{agents} Agenten synchronisiert; {alert_note}"
        with db.session(write=True) as con:
            con.execute("UPDATE integrations SET status='connected', last_sync=?, sync_count=sync_count+1,"
                        " error='' WHERE id=?", (db.now(), INTEGRATION_ID))
            if alerts:
                con.execute("UPDATE data_sources SET status='connected', last_contact=?, "
                            "last_success=?, error_count=0, last_error='' WHERE id=?",
                            (db.now(), db.now(), SOURCE_ID))
            else:
                # Kein Alert-Import: Kontakt ja, Empfang von events nein.
                con.execute("UPDATE data_sources SET status='connected', last_contact=?, "
                            "error_count=0, last_error='' WHERE id=?", (db.now(), SOURCE_ID))
            db.log_connection(con, "source", SOURCE_ID, "sync", "connected", message, actor)
            db.audit(con, actor, "wazuh_synced", "integrations", INTEGRATION_ID, message)
        return {"ok": True, "message": message, "agents": agents, "alerts": alerts}
    except Exception as exc:
        message = f"{type(exc).__name__}: {str(exc)[:200]}"
        with db.session(write=True) as con:
            con.execute("UPDATE integrations SET status='error', error=? WHERE id=?",
                        (message[:500], INTEGRATION_ID))
            con.execute("UPDATE data_sources SET status='error', last_error=? WHERE id=?",
                        (message[:500], SOURCE_ID))
            db.log_connection(con, "source", SOURCE_ID, "sync", "error", message, actor)
            db.audit(con, actor, "wazuh_sync_failed", "integrations", INTEGRATION_ID,
                     message, severity="warning")
        return {"ok": False, "message": message, "agents": 0, "alerts": 0}


def status() -> dict:
    with db.session() as con:
        row = db.one(con, "SELECT status,version,last_test,last_sync,sync_count,error,cursor,config "
                          "FROM integrations WHERE id=?", (INTEGRATION_ID,))
    if not row:
        return {"status": "not_configured", "message": "Wazuh-Integration nicht vorhanden"}
    cfg = integrations.get_config(INTEGRATION_ID)
    return {
        "status": row["status"], "version": row["version"], "last_test": row["last_test"],
        "last_sync": row["last_sync"], "sync_count": row["sync_count"], "error": row["error"],
        "manager_url": cfg.get("url", ""), "indexer_configured": bool(cfg.get("indexer_url")),
        "verify_tls": cfg.get("verify_tls", True) is not False,
        "enabled_by_env": config.WAZUH_ENABLED,
        "cursor_set": bool(row["cursor"]),
    }
