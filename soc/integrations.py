"""Konfigurierbare Threat-Intel-Integrationen – nur echte, getestete Verbindungen zählen als verbunden."""
from __future__ import annotations

import ipaddress
import json
import os
import socket
import time
from urllib.parse import urlparse

import requests

from . import db, security

SECRET_KEYS = ("key", "token", "secret", "password", "apikey", "authorization")


def _validate_remote_url(url: str) -> str:
    """Verhindert SSRF auf lokale/private Ziele, sofern nicht ausdrücklich erlaubt."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Nur HTTP(S)-URLs mit Hostname sind erlaubt")
    if parsed.username or parsed.password:
        raise ValueError("URLs mit eingebetteten Zugangsdaten sind nicht erlaubt")
    host = parsed.hostname.lower().strip("[]")
    if host in ("localhost", "metadata.google.internal"):
        raise ValueError("Lokale oder Metadata-Hosts sind nicht erlaubt")
    try:
        addresses = [ipaddress.ip_address(host)]
    except ValueError:
        try:
            addresses = [ipaddress.ip_address(ip) for ip in socket.gethostbyname_ex(host)[2]]
        except OSError as exc:
            raise ValueError(f"Hostname nicht auflösbar: {exc}") from exc
    for address in addresses:
        if address.is_unspecified or address.is_multicast or address.is_link_local:
            raise ValueError("Unzulässige Zieladresse")
        if address.is_private or address.is_loopback or address.is_reserved:
            private_allowed = (os.getenv("SOC_INTEGRATION_ALLOW_PRIVATE", "") == "1" or
                               os.getenv("SOC_WAZUH_ALLOW_PRIVATE", "") == "1")
            if not private_allowed:
                raise ValueError(
                    "Private Ziele erfordern SOC_INTEGRATION_ALLOW_PRIVATE=1 oder "
                    "SOC_WAZUH_ALLOW_PRIVATE=1")
    return url.rstrip("/")


def _decrypt_config(raw: str) -> dict:
    try:
        cfg = json.loads(raw or "{}")
    except ValueError:
        return {}
    for key, value in list(cfg.items()):
        if any(term in key.lower() for term in SECRET_KEYS) and value:
            try:
                cfg[key] = security.decrypt(str(value))
            except Exception:
                cfg[key] = ""
    return cfg


def _store_config(con, integration_id: str, cfg: dict):
    stored = {}
    for key, value in cfg.items():
        if any(term in key.lower() for term in SECRET_KEYS) and value:
            stored[key] = security.encrypt(str(value))
        else:
            stored[key] = value
    con.execute("UPDATE integrations SET config=?, status='configured', error='' WHERE id=?",
                (json.dumps(stored), integration_id))


def get_config(integration_id: str) -> dict:
    """Gibt die entschlüsselte Konfiguration für interne Kunden zurück."""
    with db.session() as con:
        row = db.one(con, "SELECT config FROM integrations WHERE id=?", (integration_id,))
    if not row:
        raise KeyError("Integration nicht vorhanden")
    return _decrypt_config(row["config"])


def replace_config(integration_id: str, config: dict, status: str, actor: str) -> None:
    """Speichert eine komplette Konfiguration, Secrets bleiben verschlüsselt."""
    with db.session(write=True) as con:
        stored = {}
        for key, value in config.items():
            if any(term in key.lower() for term in SECRET_KEYS) and value:
                stored[key] = security.encrypt(str(value))
            else:
                stored[key] = value
        con.execute("UPDATE integrations SET config=?, status=?, error='', last_test=? WHERE id=?",
                    (json.dumps(stored), status[:40], db.now(), integration_id))
        db.audit(con, actor, "integration_configured", "integrations", integration_id,
                 "Konfiguration gespeichert (Secrets verschlüsselt)", severity="warning")


def list_integrations() -> list[dict]:
    with db.session() as con:
        rows = db.rows(con, "SELECT id,name,type,status,config,last_test,error,description FROM integrations ORDER BY name")
    for row in rows:
        row["config"] = security.safe_config(row["config"])
    return rows


def configure(integration_id: str, cfg: dict, actor: str) -> tuple[bool, str]:
    with db.session(write=True) as con:
        row = db.one(con, "SELECT * FROM integrations WHERE id=?", (integration_id,))
        if not row:
            return False, "Integration nicht vorhanden"
        merged = _decrypt_config(row["config"])
        merged.update({k: v for k, v in cfg.items() if v not in (None, "")})
        _store_config(con, integration_id, merged)
        db.audit(con, actor, "integration_configured", "integrations", integration_id,
                 "Konfiguration gespeichert (Secrets verschlüsselt)", severity="warning")
    return True, "Konfiguration gespeichert – Verbindung noch nicht getestet"


def _headers(cfg: dict) -> dict:
    token = cfg.get("api_key") or cfg.get("token") or cfg.get("api_token") or ""
    if "abuseipdb" in cfg.get("_type", ""):
        return {"Key": token, "Accept": "application/json"}
    if "virustotal" in cfg.get("_type", ""):
        return {"x-apikey": token, "Accept": "application/json"}
    if "otx" in cfg.get("_type", ""):
        return {"X-OTX-API-KEY": token, "Accept": "application/json"}
    if "opencti" in cfg.get("_type", ""):
        return {"Authorization": f"Bearer {token}"}
    return {"Authorization": f"Bearer {token}", "Accept": "application/json"}


def test(integration_id: str, actor: str) -> tuple[bool, str]:
    with db.session() as con:
        row = db.one(con, "SELECT * FROM integrations WHERE id=?", (integration_id,))
    if not row:
        return False, "Integration nicht vorhanden"
    cfg = _decrypt_config(row["config"])
    cfg["_type"] = row["type"]
    url = str(cfg.get("url", "")).rstrip("/")
    try:
        if row["type"] == "abuseipdb":
            url = _validate_remote_url(url or "https://api.abuseipdb.com/api/v2")
            resp = requests.get(f"{url}/check", params={"ipAddress": "8.8.8.8", "maxAgeInDays": "1"},
                                headers=_headers(cfg), timeout=6)
        elif row["type"] == "virustotal":
            url = _validate_remote_url(url or "https://www.virustotal.com/api/v3")
            resp = requests.get(f"{url}/ip_address/8.8.8.8", headers=_headers(cfg), timeout=6)
        elif row["type"] == "otx":
            url = _validate_remote_url(url or "https://otx.alienvault.com/api/v1")
            resp = requests.get(f"{url}/indicators/IPv4/8.8.8.8/general", headers=_headers(cfg), timeout=6)
        elif row["type"] == "misp":
            if not url:
                return False, "URL fehlt"
            url = _validate_remote_url(url)
            resp = requests.get(f"{url}/servers/getVersion", headers=_headers(cfg), timeout=6)
        elif row["type"] == "opencti":
            if not url:
                return False, "URL fehlt"
            url = _validate_remote_url(url)
            resp = requests.post(f"{url}/graphql", json={"query": "{ __schema { queryType { name } } }"},
                                 headers=_headers(cfg), timeout=6)
        elif row["type"] == "wazuh":
            if not url:
                return False, "URL fehlt"
            url = _validate_remote_url(url)
            auth = None
            if cfg.get("username") and cfg.get("password"):
                auth = (cfg["username"], cfg["password"])
            resp = requests.get(url, headers={"Accept": "application/json"}, auth=auth, timeout=6)
        else:
            return False, "Unbekannter Integrationstyp"
        ok = 200 <= resp.status_code < 300
        message = ("Verbindung erfolgreich getestet" if ok
                   else f"HTTP {resp.status_code}: {resp.text[:180]}")
    except Exception as exc:
        ok, message = False, f"{type(exc).__name__}: {str(exc)[:180]}"
    with db.session(write=True) as con:
        con.execute("UPDATE integrations SET status=?, last_test=?, error=? WHERE id=?",
                    ("connected" if ok else "error", db.now(), "" if ok else message[:500], integration_id))
        db.audit(con, actor, "integration_test", "integrations", integration_id, message,
                 severity="info" if ok else "warning")
    return ok, message


def connected_types() -> set[str]:
    with db.session() as con:
        return {r["type"] for r in db.rows(con, "SELECT type FROM integrations WHERE status='connected'")}


def reputation(ip: str) -> dict:
    """Liefert nur echte Reputation, wenn eine Integration verbunden und konfiguriert ist."""
    with db.session() as con:
        rows = db.rows(con, "SELECT * FROM integrations WHERE status='connected'")
    for row in rows:
        cfg = _decrypt_config(row["config"])
        cfg["_type"] = row["type"]
        token = cfg.get("api_key") or cfg.get("token") or cfg.get("api_token") or ""
        if not token:
            continue
        try:
            if row["type"] == "abuseipdb":
                base = _validate_remote_url(str(cfg.get("url", "")) or "https://api.abuseipdb.com/api/v2")
                resp = requests.get(f"{base}/check", params={"ipAddress": ip, "maxAgeInDays": "90"},
                                    headers=_headers(cfg), timeout=6)
                if resp.ok:
                    data = resp.json().get("data", {})
                    return {"connected": True, "provider": "AbuseIPDB",
                            "score": data.get("abuseConfidenceScore"),
                            "reports": data.get("totalReports"),
                            "country": data.get("countryCode"), "raw": data}
            if row["type"] == "virustotal":
                base = _validate_remote_url(str(cfg.get("url", "")) or "https://www.virustotal.com/api/v3")
                resp = requests.get(f"{base}/ip_address/{ip}", headers=_headers(cfg), timeout=6)
                if resp.ok:
                    attrs = resp.json().get("data", {}).get("attributes", {})
                    stats = attrs.get("last_analysis_stats", {})
                    return {"connected": True, "provider": "VirusTotal",
                            "malicious": stats.get("malicious"), "suspicious": stats.get("suspicious"),
                            "raw": stats}
        except Exception as exc:
            return {"connected": False, "message": f"Abfrage fehlgeschlagen: {str(exc)[:160]}"}
    return {"connected": False,
            "message": "Keine verbundene Reputations-Integration konfiguriert (AbuseIPDB/VirusTotal)."}


def sync_feed(feed_id: str, actor: str, actor_id=None, ip: str = "") -> tuple[bool, str]:
    with db.session() as con:
        feed = db.one(con, "SELECT * FROM threat_feeds WHERE id=?", (feed_id,))
    if not feed:
        return False, "Feed nicht vorhanden"
    if feed["type"] in ("otx", "misp") and feed["type"] not in connected_types():
        return False, f"Integration {feed['type']} ist nicht verbunden"
    if not feed["url"]:
        return False, "Feed-URL fehlt"
    try:
        feed_url = _validate_remote_url(feed["url"])
        resp = requests.get(feed_url, timeout=10, headers={"Accept": "application/json"})
        resp.raise_for_status()
        data = resp.json()
        items = data if isinstance(data, list) else data.get("results", data.get("values", []))
        count = 0
        with db.session(write=True) as con:
            for item in items[:1000]:
                if isinstance(item, str):
                    value, typ = item, "ip"
                elif isinstance(item, dict):
                    value = item.get("indicator") or item.get("value") or item.get("ip") or ""
                    typ = item.get("type", "ip")
                else:
                    continue
                if not value:
                    continue
                con.execute("INSERT OR IGNORE INTO iocs(type,value,severity,source,confidence,"
                            "first_seen,last_seen,tags) VALUES(?,?,?,?,?,?,?,?)",
                            (typ[:20], str(value)[:300], "medium", feed["name"][:100], 60,
                             db.now(), db.now(), "feed"))
                count += 1
            con.execute("UPDATE threat_feeds SET status='connected', last_sync=?, count=?, error='' WHERE id=?",
                        (db.now(), count, feed_id))
            db.audit(con, actor, "feed_synced", "threat_feeds", feed_id, f"{count} Indikatoren",
                     actor_id, ip)
        return True, f"{count} Indikatoren importiert"
    except Exception as exc:
        message = f"{type(exc).__name__}: {str(exc)[:200]}"
        with db.session(write=True) as con:
            con.execute("UPDATE threat_feeds SET status='error', error=? WHERE id=?",
                        (message, feed_id))
        return False, message
