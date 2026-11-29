"""Normalisierung eingehender Security Events.

Unterstützte Formate: JSON (inkl. ECS/OCSF-Felder und Windows-Event-Log-JSON),
RFC 5424, RFC 3164, CEF, LEEF, Windows Event Log XML und Klartext.

Das Ergebnis enthält bewusst zwei Sichten:
* flache, kompatible Felder für die bestehende SQLite-Tabelle ``events``;
* ``ecs`` – ein verschachteltes, an ECS/OCSF orientiertes Schema.

Die Rohdaten werden unverändert in ``raw``/``ecs.event.original`` abgelegt.
Normalisierung interpretiert Logs, sie vertraut ihnen nicht: alle Textfelder
werden für die Datenbank von Steuerzeichen bereinigt, das Original bleibt erhalten.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

from . import config

SEVERITY_WORDS = {
    "emergency": "critical", "emerg": "critical", "alert": "critical", "critical": "critical",
    "crit": "critical", "fatal": "critical",
    "error": "high", "err": "high", "high": "high", "major": "high",
    "warning": "medium", "warn": "medium", "medium": "medium", "moderate": "medium",
    "notice": "low", "info": "low", "informational": "low", "debug": "info", "low": "low",
}
SEVERITY_NUMERIC = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
ECS_SEVERITY = {"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
MITRE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
RFC5424_RE = re.compile(
    r"^<(?P<pri>\d{1,3})>(?P<version>\d+)\s+(?P<ts>\S+)\s+(?P<host>\S+)\s+"
    r"(?P<app>\S+)\s+(?P<proc>\S+)\s+(?P<msgid>\S+)\s+(?P<sd>\[.*?\]|-)"
    r"(?:\s+(?P<msg>.*))?$", re.S)
RFC3164_RE = re.compile(
    r"^<(?P<pri>\d{1,3})>(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>[\w.\-]+)\s+(?P<tag>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:?\s*(?P<msg>.*)$", re.S)
CEF_EXT_RE = re.compile(r"(?:^|\s)([\w.]+)=((?:\\.|[^\\])*?)(?=\s+[\w.]+=|\s*$)", re.S)
SD_PAIR_RE = re.compile(r'([\w.\-]+)="((?:\\.|[^"\\])*)"')

CATEGORY_MAP = {
    "auth_failed": ("authentication", "start", "failure"),
    "auth_success": ("authentication", "end", "success"),
    "network_scan": ("network", "info", ""),
    "connection_attempt": ("network", "start", ""),
    "firewall": ("network", "denied", "failure"),
    "malware": ("malware", "info", ""),
    "malware_detected": ("malware", "info", ""),
    "exploit_attempt": ("vulnerability", "attempt", "failure"),
    "process": ("process", "start", ""),
    "heartbeat": ("system", "info", "success"),
}
PRIORITY_SEVERITY = {
    "0": "critical", "1": "critical", "2": "critical", "3": "high",
    "4": "medium", "5": "low", "6": "info", "7": "info",
}
WINDOWS_LEVEL = {"1": "critical", "2": "high", "3": "medium", "4": "info", "5": "info"}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def valid_ip(value) -> str:
    try:
        return str(ipaddress.ip_address(str(value or "").strip()))
    except (ValueError, TypeError):
        return ""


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


def validate_payload(payload: str, max_bytes: int | None = None) -> tuple[bool, str]:
    """Validierung vor dem Enqueue. Gibt (ok, Grund) zurück."""
    limit = max_bytes or config.MAX_PAYLOAD_BYTES
    if not isinstance(payload, str):
        return False, "Payload muss Text sein"
    size = len(payload.encode("utf-8", "replace"))
    if size == 0:
        return False, "Leere Nachricht"
    if size > limit:
        return False, f"Nachricht zu groß ({size} > {limit} Bytes)"
    if "\x00" in payload:
        return False, "NUL-Byte in Nachricht"
    return True, ""


def detect_format(payload: str) -> str:
    text = (payload or "").lstrip()
    if text.startswith("{"):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict) and isinstance(parsed.get("Event"), dict):
                return "windows-event"
            return "json"
        except ValueError:
            return "text"
    if text.lower().startswith("<event") or text.lower().startswith("<?xml"):
        return "windows-event"
    if text.startswith("CEF:"):
        return "cef"
    if text.startswith("LEEF:"):
        return "leef"
    if re.match(r"^<\d{1,3}>\d+\s", text):
        return "syslog5424"
    if re.match(r"^<\d{1,3}>[A-Z][a-z]{2}\s", text):
        return "syslog3164"
    if text.startswith("<"):
        return "syslog"
    return "text"


def _clean(value, limit: int = 2000) -> str:
    """Steuerzeichen entfernen (Log-Injection-Schutz); Original bleibt in raw."""
    text = str(value if value is not None else "")
    text = "".join(ch if (ch.isprintable() or ch in "\t") else " " for ch in text)
    return " ".join(text.split())[:limit]


def _timestamp(value) -> str:
    if not value:
        return utc_now()
    text = str(value).strip()
    try:
        if text.replace("Z", "+00:00").endswith("+00:00") or re.search(r"[+-]\d{2}:\d{2}$", text):
            return datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(
                timezone.utc).isoformat(timespec="seconds")
        if re.match(r"^\d{4}-\d{2}-\d{2}", text):
            return datetime.fromisoformat(text[:19]).replace(tzinfo=timezone.utc).isoformat(
                timespec="seconds")
        if re.match(r"^[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2}$", text):
            return datetime.strptime(text, "%b %d %H:%M:%S").replace(
                year=datetime.now(timezone.utc).year, tzinfo=timezone.utc).isoformat(
                timespec="seconds")
    except (ValueError, TypeError):
        pass
    return utc_now()


def _first(mapping: dict, *keys: str, default="") -> str:
    for key in keys:
        value = mapping.get(key)
        if value not in (None, "", [], {}) and not isinstance(value, (dict, list)):
            return str(value)
    return default


def _field(data: dict, flat: tuple[str, ...], *nested: str, default="") -> str:
    """Liest flache oder ECS-nestige Felder, ohne Daten zu erfinden."""
    value = _first(data, *flat)
    if value:
        return value
    for path in nested:
        node = data
        parts = path.split(".") if isinstance(path, str) else list(path)
        for part in parts:
            if not isinstance(node, dict):
                break
            node = node.get(part)
        else:
            if node not in (None, "", [], {}):
                value = str(node)
                if value not in ("{}", "[]"):
                    return value
    return default


def _extract_ips(text: str) -> list[str]:
    found = []
    for candidate in IP_RE.findall(text or ""):
        ip = valid_ip(candidate)
        if ip and ip not in found:
            found.append(ip)
    return found


def _find_mitre(data: dict, raw: str) -> list[str]:
    """MITRE-Techniken nur aus expliziten Feldern oder expliziten T####-Tokens."""
    tokens: set[str] = set()
    for key in ("mitre", "mitre_technique", "attack_id", "technique", "technique_id"):
        value = data.get(key)
        if isinstance(value, (list, tuple)):
            value = " ".join(str(v) for v in value)
        tokens.update(MITRE_RE.findall(str(value or "")))
    for key in ("event", "rule", "threat", "detection"):
        node = data.get(key)
        if isinstance(node, dict):
            for sub in ("mitre", "id", "technique", "technique_id"):
                tokens.update(MITRE_RE.findall(str(node.get(sub, ""))))
    tokens.update(MITRE_RE.findall(raw[:8000]))
    return sorted(tokens)


def _cef_fields(text: str) -> dict:
    parts = text.split("|", 7)
    headers = ("cef_version", "vendor", "product", "version", "signature", "name", "severity")
    result = {key: parts[i].strip() for i, key in enumerate(headers) if i < len(parts)}
    extension = parts[7] if len(parts) > 7 else ""
    for key, value in CEF_EXT_RE.findall(extension):
        result[key] = re.sub(r"\\([= \\])", r"\1", value).strip()
    return result


def _leef_fields(text: str) -> dict:
    header, _, attributes = text.partition("\t")
    fields = header.split("|")
    result = {key: fields[i].strip() for i, key in
              enumerate(("leef_version", "vendor", "product", "version", "eventid")) if i < len(fields)}
    for pair in attributes.split("\t"):
        if "=" in pair:
            key, value = pair.split("=", 1)
            result[key.strip()] = value.strip()
    return result


def _syslog_fields(text: str, fmt: str) -> dict:
    match = RFC5424_RE.match(text) if fmt == "syslog5424" else RFC3164_RE.match(text)
    if not match:
        return {"message": text}
    data = {key: (value or "") for key, value in match.groupdict().items()}
    pri = int(data.get("pri", 0)) & 7
    data["severity"] = PRIORITY_SEVERITY.get(str(pri), "info")
    data["facility"] = str(int(data.get("pri", 0)) >> 3)
    if fmt == "syslog5424":
        for block in re.findall(r"\[([^\]]*)\]", data.get("sd", "")):
            for key, value in SD_PAIR_RE.findall(block):
                data[f"sd.{key}"] = value
    return data


def _windows_fields(text: str, data: dict | None = None) -> dict:
    """Windows Event Log (JSON oder XML) – nur vorhandene Felder übernehmen."""
    try:
        root = data["Event"] if data else ET.fromstring(text)
    except (ET.ParseError, KeyError, TypeError):
        return {"message": text}

    def node_value(node, *names):
        if not isinstance(node, dict):
            return ""
        for name in names:
            value = node.get(name)
            if value not in (None, ""):
                if isinstance(value, dict):
                    return _first(value, "#text", "@SystemTime", "@Name", "@SystemUser", default="")
                return str(value)
        return ""

    if isinstance(root, dict):
        system = root.get("System", {})
        event_data = root.get("EventData", {})
        provider = node_value(system, "Provider")
        if isinstance(system.get("Provider"), dict):
            provider = _first(system["Provider"], "@Name", "@Guid", default=provider)
        event_id = node_value(system, "EventID")
        computer = node_value(system, "Computer")
        level = node_value(system, "Level")
        created = node_value(system, "TimeCreated")
        user = node_value(system.get("Security", {}), "@UserID", "UserId")
        entries = event_data.get("Data", []) if isinstance(event_data, dict) else []
        extra: dict = {}
        if isinstance(entries, dict):
            entries = [entries]
        for entry in entries if isinstance(entries, list) else []:
            if isinstance(entry, dict) and entry.get("@Name"):
                extra[str(entry["@Name"])] = _first(entry, "#text", "@Name", default="")
        message = node_value(root, "Message") or node_value(root.get("RenderingInfo", {}), "Message")
        result = {
            "message": message or _first(extra, "Message", "message", default="Windows Event"),
            "event_type": "windows_event", "eventid": str(event_id), "host": computer,
            "timestamp": created, "severity": WINDOWS_LEVEL.get(str(level), "info"),
            "user": user, "provider": provider, "channel": node_value(system, "Channel"),
        }
        result.update({key: value for key, value in extra.items() if value})
        return result

    # XML: Namespace-Präfixe entfernen, DOCTYPE/externe Entitäten nicht auflösen.
    if "<!DOCTYPE" in text.upper():
        return {"message": text}
    flat: dict = {}
    for element in root.iter():
        tag = element.tag.split("}")[-1]
        if tag in ("System", "EventData", "Event", "RenderingInfo"):
            continue
        value = (element.text or "").strip()
        if tag == "Data" and element.attrib.get("Name"):
            flat[element.attrib["Name"]] = value
        elif value and tag not in flat:
            flat[tag] = value
    event_id = flat.get("EventID", "")
    level = flat.get("Level", "")
    return {
        "message": flat.get("Message", "Windows Event"),
        "event_type": "windows_event", "eventid": str(event_id),
        "host": flat.get("Computer", ""), "timestamp": flat.get("SystemTime", ""),
        "severity": WINDOWS_LEVEL.get(str(level), "info"),
        "user": flat.get("UserID", "") or flat.get("TargetUserName", ""),
        "provider": flat.get("Name", ""), "channel": flat.get("Channel", ""),
        **{k: v for k, v in flat.items() if k not in
           ("EventID", "Level", "Computer", "SystemTime", "UserID", "TargetUserName", "Message")},
    }


def _json_fields(data: dict) -> dict:
    """Mappt gängige JSON- und ECS-Schlüssel auf die internen Felder."""
    return {
        "message": _field(data, ("message", "msg", "log", "description", "text", "short_message"),
                          ("event", "original")),
        "timestamp": _field(data, ("timestamp", "@timestamp", "time", "datetime", "date"),
                            ("event", "created")),
        "event_type": _field(data, ("event_type", "type", "action", "eventName", "eventid", "signature"),
                             ("event", "action"), ("event", "type")),
        "severity": _field(data, ("severity", "priority", "level", "sev"), ("event", "severity")),
        "host": _field(data, ("host", "hostname", "source_host"), ("host", "name")),
        "host_ip": _field(data, ("host_ip",), ("host", "ip")),
        "src_ip": _field(data, ("src_ip", "source_ip", "sourceAddress", "src", "client_ip", "remote_addr"),
                         ("source", "ip")),
        "dst_ip": _field(data, ("dst_ip", "destination_ip", "destinationAddress", "dst", "server_ip"),
                         ("destination", "ip")),
        "src_port": _field(data, ("src_port", "sourcePort", "spt"), ("source", "port")),
        "dst_port": _field(data, ("dst_port", "destinationPort", "dpt", "port"), ("destination", "port")),
        "user": _field(data, ("user", "user_name", "account", "username"), ("user", "name")),
        "process": _field(data, ("process", "process_name", "proc"), ("process", "name")),
        "pid": _field(data, ("pid", "process_pid"), ("process", "pid")),
        "protocol": _field(data, ("protocol", "network_protocol"), ("network", "protocol")),
        "rule_id": _field(data, ("rule_id",), ("rule", "id")),
        "title": _field(data, ("title", "name"), ("event", "action")),
    }


FIREWALL_SIGNATURES = (
    ("pfSense", "pfSense", r"(?i)pfSense|\bfilterlog(?:\[|:)"),
    ("OPNsense", "OPNsense", r"(?i)OPNsense"),
    ("Fortinet", "FortiGate", r"(?i)FortiGate|Fortinet"),
    ("Sophos", "Sophos Firewall", r"(?i)Sophos|SFW"),
    ("Cisco", "Cisco ASA/FTD", r"(?i)%ASA-|%FTD-|Cisco Adaptive Security"),
    ("Palo Alto", "Palo Alto Networks", r"(?i)PALO[-\s]?ALTO|PAN-OS|PA-VM"),
)


def _kv(text: str, *names: str) -> str:
    """Liest ein explizites Schlüssel/Wert-Paar aus Vendor-Syslog."""
    pattern = r"(?:^|[\s,;|])(?:" + "|".join(re.escape(n) for n in names) + \
              r")\s*[=:]\s*\"?([^\s,;\"\]\)]+)"
    match = re.search(pattern, text or "", re.IGNORECASE)
    return match.group(1).strip() if match else ""


def _vendor_fields(message: str, source: str, source_type: str) -> dict:
    """Erkennt Firewall-/Netzwerkgeräte-Syslog ohne Werte zu erfinden.

    Nur explizit vorhandene Signaturen, IP-Adressen, Ports und Aktionen werden
    übernommen. Unbekannte Geräte bleiben reguläre Syslog-/JSON-Ereignisse.
    """
    text = f"{message} {source} {source_type}"
    vendor = product = ""
    for name, product_name, pattern in FIREWALL_SIGNATURES:
        if re.search(pattern, text):
            vendor, product = name, product_name
            break
    if not vendor:
        return {}
    lowered = message.lower()
    action = _kv(message, "action", "act", "verdict", "disposition").lower()
    event_type = ""
    if any(word in lowered or word in action for word in ("deny", "drop", "block", "reject", "denied")):
        event_type = "firewall"
    elif any(word in lowered or word in action for word in ("allow", "permit", "accept", "allowed")):
        event_type = "connection_attempt"
    elif any(word in lowered for word in ("malware", "virus", "ransomware", "threat")):
        event_type = "malware_detected"
    elif any(word in lowered for word in ("vpn", "ipsec", "sslvpn")):
        event_type = "network"
    if not event_type and any(word in lowered for word in (
            "filterlog", "traffic", ",drop", ",deny", "firewall")):
        event_type = "firewall"
    src = valid_ip(_kv(message, "src", "srcip", "source", "source_ip", "saddr", "src_addr"))
    dst = valid_ip(_kv(message, "dst", "dstip", "destination", "destination_ip", "daddr", "dst_addr"))
    result: dict = {"vendor": vendor, "product": product, "observer_type": "firewall"}
    if event_type:
        result["event_type"] = event_type
    if src:
        result["src_ip"] = src
    if dst:
        result["dst_ip"] = dst
    for key, names in (("src_port", ("spt", "srcport", "source_port")),
                       ("dst_port", ("dpt", "dstport", "destination_port", "dest_port")),
                       ("protocol", ("proto", "protocol")),
                       ("rule_id", ("rule", "ruleid", "rule_id", "logid", "policyid")),
                       ("host", ("devname", "hostname", "device_name")),
                       ("user", ("user", "username", "srcuser")),
                       ("title", ("msg", "message", "signature", "description"))):
        value = _kv(message, *names)
        if value:
            result[key] = value[:200]
    explicit_severity = _kv(message, "severity", "priority")
    if explicit_severity:
        result["severity"] = explicit_severity
    return result


def _event_type_from_message(message: str) -> str:
    lowered = message.lower()
    if "failed" in lowered or "invalid user" in lowered or "fehlgeschlagen" in lowered:
        return "auth_failed"
    if "accepted" in lowered or "authentication success" in lowered or "login success" in lowered:
        return "auth_success"
    if "scan" in lowered or "port scan" in lowered:
        return "network_scan"
    if "malware" in lowered or "virus" in lowered or "ransomware" in lowered:
        return "malware"
    if "exploit" in lowered or "cve-" in lowered:
        return "exploit_attempt"
    if "firewall" in lowered or "blocked" in lowered or "dropped" in lowered:
        return "firewall"
    return "generic"


def normalize(payload: str, source: str, fmt: str | None = None, source_type: str = "") -> dict:
    """Normalisiert eine Nachricht. Wirft bei ungültigem Format keine Ausnahme."""
    text = (payload or "").strip()
    fmt = (fmt or detect_format(text)).lower()
    raw = payload[:config.MAX_PAYLOAD_BYTES]
    data: dict = {}
    parsed_json: dict | None = None

    if fmt in ("json", "windows-event"):
        try:
            value = json.loads(text)
            if isinstance(value, dict):
                parsed_json = value
            else:
                parsed_json = {"message": str(value)}
        except ValueError:
            parsed_json = None
        if parsed_json:
            if fmt == "windows-event" or "Event" in parsed_json and isinstance(parsed_json["Event"], dict):
                data = _windows_fields(text, parsed_json)
                fmt = "windows-event"
            else:
                data = _json_fields(parsed_json)
                for key, value in parsed_json.items():
                    data.setdefault(key, value)
        elif fmt == "windows-event":
            data = _windows_fields(text)
    elif fmt == "cef":
        data = _cef_fields(text)
    elif fmt == "leef":
        data = _leef_fields(text)
    elif fmt in ("syslog", "syslog5424", "syslog3164"):
        syslog_fmt = fmt
        if fmt == "syslog" and RFC5424_RE.match(text):
            syslog_fmt = "syslog5424"
        data = _syslog_fields(text, syslog_fmt)
    elif fmt == "windows-event":
        data = _windows_fields(text)
    else:
        data = {"message": text}

    message = _clean(_first(data, "message", "description", "msg", "event", "name", "signature",
                            default=text), 1000)
    vendor_data = _vendor_fields(message, source, source_type)
    for key, value in vendor_data.items():
        if value:
            if key == "event_type":
                data[key] = value
            else:
                data.setdefault(key, value)
    src_ip = valid_ip(_field(data, ("src_ip", "source_ip", "sourceAddress", "src", "csrc", "source",
                                    "client_ip", "remote_addr"), ("source", "ip")))
    dst_ip = valid_ip(_field(data, ("dst_ip", "destination_ip", "destinationAddress", "dst", "cdst",
                                    "destination", "server_ip"), ("destination", "ip")))
    extracted = _extract_ips(message) or _extract_ips(raw[:4000])
    if not src_ip:
        src_ip = extracted[0] if extracted else ""
    if not dst_ip:
        dst_ip = next((ip for ip in extracted[1:] if ip != src_ip), "")
    src_port = _field(data, ("src_port", "spt", "sourcePort"), ("source", "port"))[:10]
    dst_port = _field(data, ("dst_port", "dpt", "destinationPort", "port"), ("destination", "port"))[:10]

    candidate = _clean(_first(data, "event_type", "type", "eventid", "eventName", "action",
                              default=""), 80).lower()
    inferred = _event_type_from_message(message)
    windows_type = ""
    if fmt == "windows-event":
        event_id = str(data.get("eventid", ""))
        if event_id in ("4624", "4634", "4768", "4769"):
            windows_type = "auth_success"
        elif event_id in ("4625", "4648", "4771"):
            windows_type = "auth_failed"
        elif event_id in ("4688", "4689", "4104"):
            windows_type = "process"
        elif event_id in ("5140", "5156", "5157"):
            windows_type = "network"
    known = set(CATEGORY_MAP) | {"windows_event", "network", "generic"}
    if windows_type:
        event_type = windows_type
    elif candidate in known:
        event_type = candidate
    elif inferred != "generic":
        event_type = inferred
    else:
        event_type = candidate or _clean(_first(data, "signature", "category"), 80).lower() or "generic"

    severity = normalize_severity(_field(data, ("severity", "priority", "level", "sev"),
                                         ("event", "severity")))
    if severity == "info" and event_type in ("malware", "exploit_attempt"):
        severity = "high"

    event_uid = _clean(_first(data, "id", "event_id", "uuid", "event_uid", default=""), 120)
    if not event_uid:
        digest = hashlib.sha256(f"{source}|{payload}".encode("utf-8", "replace")).hexdigest()
        event_uid = "EV-" + digest[:20].upper()
    created = _timestamp(_field(data, ("timestamp", "@timestamp", "time", "datetime", "date"),
                                ("event", "created")))
    ingested = utc_now()
    host_name = _clean(_field(data, ("host", "hostname", "source_host", "target"), ("host", "name")), 120)
    user_name = _clean(_field(data, ("user", "user_name", "account", "username", "suser", "usrName",
                                     "TargetUserName"), ("user", "name")), 120)
    process_name = _clean(_field(data, ("process", "process_name", "proc", "fname"),
                                 ("process", "name")), 120)
    protocol = _clean(_field(data, ("protocol", "network_protocol"), ("network", "protocol")), 40)
    rule_id = _clean(_field(data, ("rule_id",), ("rule", "id")), 120)
    category, action, outcome = CATEGORY_MAP.get(event_type, ("generic", event_type, ""))
    mitre = _find_mitre(data, raw)
    related: list[str] = []
    for ip in (src_ip, dst_ip, *_extract_ips(raw[:8000])):
        if ip and ip not in related:
            related.append(ip)

    ecs = {
        "event": {
            "id": event_uid, "category": category, "type": event_type, "action": action,
            "outcome": outcome, "severity": ECS_SEVERITY.get(severity, 1),
            "created": created, "ingested": ingested, "original": raw,
        },
        "observer": {"name": _clean(source or "soc", 120)[:64],
                     "type": _clean(data.get("observer_type") or source_type or fmt, 40)[:40],
                     "vendor": _clean(data.get("vendor", ""), 80),
                     "product": _clean(data.get("product", ""), 80)},
        "host": {"name": host_name,
                 "ip": valid_ip(_field(data, ("host_ip",), ("host", "ip")))},
        "source": {"ip": src_ip, "port": src_port},
        "destination": {"ip": dst_ip, "port": dst_port},
        "user": {"name": user_name},
        "process": {"name": process_name, "pid": _clean(data.get("pid", ""), 20)},
        "network": {"protocol": protocol},
        "rule": {"id": rule_id},
        "related": {"ip": related},
        "mitre": {"technique": mitre},
    }

    return {
        "event_uid": event_uid,
        "ts": created,
        "received_at": ingested,
        "source": _clean(source or "soc", 120)[:120],
        "source_type": _clean(source_type or ("syslog" if fmt.startswith("syslog") else fmt), 40)[:40],
        "target": host_name,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "event_type": event_type,
        "severity": severity,
        "title": _clean(_first(data, "title", "name", "signature", "eventName", default=event_type), 200),
        "description": message,
        "raw": raw,
        "mitre": ",".join(mitre),
        "user_name": user_name,
        "host_name": host_name,
        "source_id": _clean(source or "soc", 120)[:120],
        "format": fmt,
        "ecs": ecs,
    }
