"""Normalisierung eingehender Logs: JSON, CEF, LEEF, Syslog, Klartext.

Ziel: ein einheitliches Ereignis-Schema, unabhängig von der Quelle.
"""
from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime, timezone

SEVERITY_WORDS = {
    "emergency": "critical", "alert": "critical", "critical": "critical", "crit": "critical",
    "fatal": "critical", "emerg": "critical",
    "error": "high", "err": "high", "high": "high", "major": "high",
    "warning": "medium", "warn": "medium", "medium": "medium", "moderate": "medium",
    "notice": "low", "info": "low", "informational": "low", "debug": "low", "low": "low",
}

MITRE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
SYSLOG_RE = re.compile(
    r"^(?:<(?P<pri>\d{1,3})>)?"
    r"(?:(?P<time>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})|(?P<iso>\d{4}-\d{2}-\d{2}T\S+))?\s*"
    r"(?P<host>[\w.\-]+)?\s+(?P<msg>.+)$", re.S)


def valid_ip(value) -> str:
    try:
        return str(ipaddress.ip_address(str(value or "").strip()))
    except (ValueError, TypeError):
        return ""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def normalize_severity(value) -> str:
    if isinstance(value, bool):
        return "high" if value else "low"
    if isinstance(value, (int, float)):
        number = int(value)
        if number >= 9:
            return "critical"
        if number >= 7:
            return "high"
        if number >= 4:
            return "medium"
        return "low" if number > 0 else "info"
    text = str(value or "").strip().lower()
    if text in SEVERITY_WORDS:
        return SEVERITY_WORDS[text]
    if text.isdigit():
        return normalize_severity(int(text))
    return "medium" if text else "info"


def _first(mapping: dict, *keys: str, default="") -> str:
    for key in keys:
        if key in mapping and mapping[key] not in (None, ""):
            return str(mapping[key])
    return default


def _extract_ips(text: str) -> tuple[str, str]:
    found = [ip for ip in IP_RE.findall(text or "") if valid_ip(ip)]
    return (found[0] if found else "", found[1] if len(found) > 1 else "")


def _timestamp(value) -> str:
    if not value:
        return utc_now()
    text = str(value).strip()
    try:
        if text.replace("Z", "+00:00").endswith("+00:00") or re.search(r"[+-]\d{2}:\d{2}$", text):
            return datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(timezone.utc).isoformat(timespec="seconds")
        if re.match(r"^\d{4}-\d{2}-\d{2}", text):
            return datetime.fromisoformat(text[:19]).replace(tzinfo=timezone.utc).isoformat(timespec="seconds")
        parsed = datetime.strptime(text, "%b %d %H:%M:%S")
        return parsed.replace(year=datetime.now().year, tzinfo=timezone.utc).isoformat(timespec="seconds")
    except (ValueError, TypeError):
        return utc_now()


def detect_format(payload: str) -> str:
    text = (payload or "").lstrip()
    if text.startswith("{"):
        try:
            json.loads(text)
            return "json"
        except ValueError:
            pass
    if text.startswith("CEF:"):
        return "cef"
    if text.startswith("LEEF:"):
        return "leef"
    if text.startswith("<") or SYSLOG_RE.match(text):
        return "syslog"
    return "text"


def _cef_fields(text: str) -> dict:
    parts = text.split("|")
    headers = ("version", "vendor", "product", "version2", "signature", "name", "severity")
    result = {}
    for i, key in enumerate(headers):
        if i < len(parts):
            result[key] = parts[i]
    ext = "|".join(parts[7:])
    for pair in re.findall(r"(\w+(?:\.\w+)*)=([^=]*?)(?=\s+\w+(?:\.\w+)*=|$)", ext):
        result[pair[0]] = pair[1].strip()
    return result


def _leef_fields(text: str) -> dict:
    parts = text.split("\t")
    result = {}
    for i, key in enumerate(("version", "vendor", "product", "version2", "eventid")):
        if i < len(parts):
            result[key] = parts[i]
    for pair in parts[5:]:
        if "=" in pair:
            key, value = pair.split("=", 1)
            result[key] = value
    return result


def normalize(payload: str, source: str, fmt: str | None = None, source_type: str = "") -> dict:
    text = (payload or "").strip()
    fmt = fmt or detect_format(text)
    raw = text[:20000]
    data: dict = {}

    if fmt == "json":
        try:
            parsed = json.loads(text)
            data = parsed if isinstance(parsed, dict) else {"message": str(parsed)}
        except ValueError:
            data = {"message": text}
    elif fmt == "cef":
        data = _cef_fields(text)
    elif fmt == "leef":
        data = _leef_fields(text)
    elif fmt == "syslog":
        match = SYSLOG_RE.match(text)
        if match:
            data = {
                "host": match.group("host") or "",
                "message": match.group("msg") or "",
                "timestamp": match.group("iso") or match.group("time") or "",
            }
            if match.group("pri"):
                pri = int(match.group("pri"))
                code = max(0, pri & 7)
                data["severity"] = ("critical" if code <= 2 else "high" if code == 4
                                    else "medium" if code == 5 else "low")
                data["facility"] = str(pri >> 3)
        else:
            data = {"message": text}

    message = _first(data, "message", "description", "msg", "event", "name", "signature",
                     "short_message", "log", default=text)
    src_ip = valid_ip(_first(data, "src_ip", "source_ip", "sourceAddress", "src", "csrc",
                             "source", "client_ip", "remote_addr", default=""))
    dst_ip = valid_ip(_first(data, "dst_ip", "destination_ip", "destinationAddress", "dst",
                             "cdst", "destination", "server_ip", "local_addr", default=""))
    if not src_ip or not dst_ip:
        found_src, found_dst = _extract_ips(message)
        src_ip = src_ip or found_src
        dst_ip = dst_ip or found_dst

    event_type = _first(data, "event_type", "type", "eventid", "eventName", "signature",
                        "action", "category", default="").lower()
    if not event_type:
        lowered = message.lower()
        if "failed" in lowered or "invalid" in lowered or "fehlgeschlagen" in lowered:
            event_type = "auth_failed"
        elif "success" in lowered or "accepted" in lowered:
            event_type = "auth_success"
        elif "scan" in lowered or "port" in lowered:
            event_type = "network_scan"
        elif "malware" in lowered or "virus" in lowered:
            event_type = "malware"
        elif "exploit" in lowered or "cve-" in lowered:
            event_type = "exploit_attempt"
        elif "firewall" in lowered or "blocked" in lowered:
            event_type = "firewall"
        else:
            event_type = "generic"

    mitre = sorted(set(MITRE_RE.findall(json.dumps(data, ensure_ascii=False) + " " + raw)))
    severity = normalize_severity(_first(data, "severity", "priority", "level", "sev", default=""))
    if severity == "info" and event_type in ("malware", "exploit_attempt"):
        severity = "high"

    return {
        "event_uid": _first(data, "id", "event_id", "uuid", "event_uid", default="")
                     or (__import__("uuid").uuid4().hex),
        "ts": _timestamp(_first(data, "timestamp", "@timestamp", "time", "datetime", "date", default="")),
        "source": str(source or _first(data, "host", "source_host", default="soc"))[:120],
        "source_type": str(source_type or fmt)[:40],
        "target": _first(data, "target", "hostname", "destination_host", "host", default="")[:120],
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "dst_port": str(_first(data, "dst_port", "destinationPort", "dpt", "port", default=""))[:10],
        "event_type": event_type[:80],
        "severity": severity,
        "title": _first(data, "title", "name", "signature", "eventName", default=event_type)[:200],
        "description": message[:1000],
        "raw": raw,
        "mitre": ",".join(mitre),
    }
