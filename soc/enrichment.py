"""Anreicherung von Events ohne Veränderung der Ursprungsdaten.

Standardmäßig ausschließlich lokale, nachvollziehbare Quellen (Assets, IoCs,
MITRE-Katalog, Datenquellen). Externe Abfragen sind standardmäßig deaktiviert,
müssen explizit konfiguriert und freigegeben sein, laufen mit Timeout, ohne
Redirects und dürfen nur skalare, explizit erlaubte Felder übernehmen.
"""
from __future__ import annotations

import json
import re
import urllib.parse
import urllib.request
from typing import Any

from . import config, db

MAX_VALUE_LENGTH = 256
IP_PLACEHOLDER = re.compile(r"\{ip\}", re.I)
DOMAIN_PLACEHOLDER = re.compile(r"\{domain\}", re.I)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _scalar(value: Any, limit: int = MAX_VALUE_LENGTH) -> str:
    if isinstance(value, (dict, list, tuple)) or value is None:
        return ""
    return str(value)[:limit]


def _item(enrichment_type: str, provider: str, value: dict, confidence: int = 0,
          trusted: int = 1) -> dict:
    return {"enrichment_type": enrichment_type, "provider": str(provider)[:80],
            "value": value, "confidence": int(confidence), "trusted": int(trusted)}


def local_enrichments(con, event: dict) -> list[dict]:
    """Nur lokale Daten: keine externen Abfragen, keine erfundenen Attribute."""
    items: list[dict] = []
    ip = event.get("src_ip", "") or event.get("dst_ip", "")
    host = event.get("host_name", "") or event.get("target", "")
    if ip or host:
        clauses, args = [], []
        if ip:
            clauses.append("ip=?"); args.append(ip)
        if host:
            clauses.append("name=?"); args.append(host)
        asset = db.one(con, "SELECT id,name,type,ip,location,owner,criticality,status FROM assets WHERE " +
                       " OR ".join(clauses) + " LIMIT 1", tuple(args))
        if asset:
            items.append(_item("asset", "local-inventory", {
                key: _scalar(asset.get(key)) for key in
                ("id", "name", "type", "ip", "location", "owner", "criticality", "status")
                if asset.get(key)}, confidence=90))

    addresses = [value for value in (event.get("src_ip"), event.get("dst_ip")) if value]
    if addresses:
        placeholders = ",".join("?" for _ in addresses)
        hits = db.rows(con, f"SELECT type,value,severity,confidence,tags FROM iocs "
                             f"WHERE active=1 AND type IN ('ip','cidr') AND value IN ({placeholders})",
                       tuple(addresses))
        if hits:
            items.append(_item("ioc", "local-indicators", {
                "matches": [{"type": h["type"], "value": h["value"], "severity": h["severity"],
                             "confidence": h["confidence"]} for h in hits]},
                confidence=max(int(h["confidence"] or 0) for h in hits)))

    codes = [code for code in str(event.get("mitre", "")).split(",") if code]
    if codes:
        placeholders = ",".join("?" for _ in codes)
        techniques = db.rows(con, f"SELECT code,name,tactic FROM mitre_techniques WHERE code IN ({placeholders})",
                             tuple(codes))
        if techniques:
            items.append(_item("mitre", "local-mitre-catalog", {
                "techniques": [{"id": t["code"], "name": t["name"], "tactic": t["tactic"]}
                               for t in techniques]}, confidence=100))

    source_id = event.get("source_id", "") or event.get("source", "")
    source = db.one(con, "SELECT id,name,type,status FROM data_sources WHERE id=?", (source_id,))
    if source:
        items.append(_item("source", "local-source-registry", {
            "id": source["id"], "name": source["name"], "type": source["type"],
            "status": source["status"]}, confidence=100))
    return items


def _external_enrichments(con, event: dict) -> list[dict]:
    """Optional externe Abfrage – strikt allowlisted, zeitbegrenzt, ohne Codeausführung."""
    if not config.ENRICHMENT_EXTERNAL_ENABLED:
        return []
    source_id = event.get("source_id", "") or event.get("source", "")
    row = db.one(con, "SELECT config FROM data_sources WHERE id=?", (source_id,))
    if not row:
        return []
    try:
        settings = json.loads(row["config"] or "{}")
    except ValueError:
        return []
    template = settings.get("enrichment_url", "")
    fields = settings.get("enrichment_fields", [])
    if not isinstance(template, str) or not isinstance(fields, list) or not fields:
        return []
    parsed = urllib.parse.urlparse(template)
    host = (parsed.hostname or "").lower()
    allowed = {h.rstrip(".") for h in config.ENRICHMENT_ALLOWED_HOSTS}
    if parsed.scheme != "https" or host not in allowed or parsed.username or parsed.password:
        return []
    ip = event.get("src_ip", "")
    domain = _scalar(event.get("host_name", ""))
    if not ip and not domain:
        return []
    url = IP_PLACEHOLDER.sub(urllib.parse.quote(ip, safe=""), template)
    url = DOMAIN_PLACEHOLDER.sub(urllib.parse.quote(domain, safe=""), url)
    final = urllib.parse.urlparse(url)
    if final.scheme != "https" or (final.hostname or "").lower() not in allowed:
        return []
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(), _NoRedirect())
    try:
        with opener.open(url, timeout=config.ENRICHMENT_TIMEOUT_SECONDS) as response:
            body = response.read(config.ENRICHMENT_MAX_BYTES + 1)
    except Exception:
        return []
    if len(body) > config.ENRICHMENT_MAX_BYTES:
        return []
    try:
        payload = json.loads(body.decode("utf-8", "strict"))
    except (ValueError, UnicodeDecodeError):
        return []
    if not isinstance(payload, dict):
        return []
    values = {}
    for key in fields[:20]:
        if not isinstance(key, str) or not re.fullmatch(r"[a-zA-Z0-9_.]{1,40}", key):
            continue
        node: Any = payload
        for part in key.split("."):
            node = node.get(part) if isinstance(node, dict) else None
        value = _scalar(node)
        if value:
            values[key] = value
    if not values:
        return []
    return [_item("external", host, values, confidence=0, trusted=0)]


def enrich(con, event: dict, external: bool = True) -> list[dict]:
    items = local_enrichments(con, event)
    if external:
        items.extend(_external_enrichments(con, event))
    return items


def store(con, event_id: int, items: list[dict]) -> int:
    """Anreicherungen sind ersetzbar, aber niemals Teil des Events selbst."""
    con.execute("DELETE FROM event_enrichments WHERE event_id=?", (event_id,))
    for item in items:
        con.execute(
            "INSERT INTO event_enrichments(event_id,enrichment_type,provider,value,confidence,trusted,created_at) "
            "VALUES(?,?,?,?,?,?,?)",
            (event_id, item["enrichment_type"], item["provider"],
             json.dumps(item.get("value", {}), ensure_ascii=False),
             item.get("confidence", 0), item.get("trusted", 1), db.now()))
    con.execute("UPDATE events SET enrichment_status=? WHERE id=?", ("enriched" if items else "empty", event_id))
    return len(items)


def for_event(con, event_id: int) -> list[dict]:
    rows = db.rows(con, "SELECT enrichment_type,provider,value,confidence,trusted,created_at "
                        "FROM event_enrichments WHERE event_id=? ORDER BY id", (event_id,))
    for row in rows:
        try:
            row["value"] = json.loads(row["value"] or "{}")
        except ValueError:
            row["value"] = {}
        row["trusted"] = bool(row["trusted"])
    return rows
