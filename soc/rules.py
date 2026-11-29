"""Validierte, nicht ausführbare Detection Rules inklusive SIGMA-Teilmenge.

Regeln sind Daten: es gibt kein eval/exec und keine dynamisch erzeugten
SQL-Bezeichner aus Benutzereingaben. Erlaubt sind nur gelistete Felder,
Skalare und feste Operatoren.
"""
from __future__ import annotations

import json
import re

import yaml

from . import db
from .detection import SEVERITY_ORDER

RULE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,63}$")
MITRE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
ALLOWED_CATEGORIES = {"authentication", "network", "malware", "vulnerability", "process",
                      "endpoint", "general", "reconnaissance", "lateral_movement"}
ALLOWED_ACTIONS = {"alert", "alert_incident"}
ALLOWED_STATUSES = {"active", "inactive"}
GROUP_FIELDS = {"src_ip", "dst_ip", "src_port", "dst_port", "event_type", "severity",
                "user_name", "host_name", "source", "source_id"}
EVENT_TYPES = {"auth_failed", "auth_success", "network_scan", "connection_attempt", "firewall",
               "malware", "malware_detected", "exploit_attempt", "process", "windows_event",
               "heartbeat", "generic", "network"}
CONDITION_KEYS = {"ioc_match", "event_type", "severity", "group_by", "count", "min_count",
                  "window_seconds", "previous_failed", "distinct_field", "src_ip", "dst_ip",
                  "user_name", "host_name", "contains", "absent"}
SIGMA_FIELD_MAP = {
    "event.category": "event_type", "event.type": "event_type", "event.action": "event_type",
    "event.outcome": "outcome", "source.ip": "src_ip", "destination.ip": "dst_ip",
    "source.port": "src_port", "destination.port": "dst_port", "user.name": "user_name",
    "host.name": "host_name", "network.protocol": "protocol", "rule.id": "rule_id",
}


def _clean_text(value, limit: int) -> str:
    return " ".join(str(value or "").split())[:limit]


def _list_of_strings(value, limit: int, item_limit: int = 120) -> list[str] | None:
    if not isinstance(value, list) or len(value) > limit:
        return None
    result = []
    for item in value:
        if not isinstance(item, (str, int)) or len(str(item)) > item_limit:
            return None
        result.append(_clean_text(item, item_limit))
    return result


def validate_conditions(conditions) -> tuple[dict, str]:
    """Prüft eine Bedingung gegen die erlaubte, begrenzte Syntax."""
    if not isinstance(conditions, dict) or not conditions:
        return {}, "conditions muss ein nicht leeres Objekt sein"
    unknown = set(conditions) - CONDITION_KEYS
    if unknown:
        return {}, "Unbekannte Bedingung: " + ", ".join(sorted(unknown)[:5])
    clean: dict = {}
    for key, value in conditions.items():
        if key in ("ioc_match",):
            if not isinstance(value, bool):
                return {}, "ioc_match muss ein Wahrheitswert sein"
            clean[key] = bool(value)
        elif key in ("event_type", "severity"):
            values = value if isinstance(value, list) else [value]
            parsed = _list_of_strings(values, 20, 40)
            if not parsed:
                return {}, f"{key} ungültig"
            if key == "severity" and any(v not in SEVERITY_ORDER for v in parsed):
                return {}, "Ungültiger Schweregrad"
            if key == "event_type" and any(v not in EVENT_TYPES for v in parsed):
                return {}, "Ungültiger Ereignistyp"
            clean[key] = parsed
        elif key in ("group_by", "distinct_field"):
            if value not in GROUP_FIELDS:
                return {}, f"{key} nicht erlaubt"
            clean[key] = value
        elif key in ("count", "min_count", "window_seconds", "previous_failed"):
            if isinstance(value, bool) or not isinstance(value, (int, str)):
                return {}, f"{key} muss eine Zahl sein"
            try:
                number = int(value)
            except ValueError:
                return {}, f"{key} muss eine Zahl sein"
            limits = {"count": (0, 100000), "min_count": (0, 100000),
                      "window_seconds": (30, 86400), "previous_failed": (0, 100000)}
            low, high = limits[key]
            if not low <= number <= high:
                return {}, f"{key} außerhalb des erlaubten Bereichs"
            clean[key] = number
        elif key in ("src_ip", "dst_ip", "user_name", "host_name", "absent"):
            parsed = _list_of_strings(value if isinstance(value, list) else [value], 20, 120)
            if not parsed:
                return {}, f"{key} ungültig"
            clean[key] = parsed
        elif key == "contains":
            if not isinstance(value, dict) or len(value) > 10:
                return {}, "contains muss ein kleines Objekt sein"
            parsed_contains = {}
            for field, term in value.items():
                if field not in GROUP_FIELDS or not isinstance(term, str) or len(term) > 120:
                    return {}, "contains enthält ein unzulässiges Feld"
                parsed_contains[field] = term[:120]
            clean[key] = parsed_contains
    return clean, ""


def validate_rule(payload: dict, existing: dict | None = None) -> tuple[dict, str]:
    if not isinstance(payload, dict):
        return {}, "Regel muss ein Objekt sein"
    merged = dict(existing or {})
    merged.update({k: v for k, v in payload.items() if v is not None})
    rid = _clean_text(merged.get("id", ""), 64)
    if not RULE_ID_RE.match(rid):
        return {}, "Ungültige Regel-ID"
    name = _clean_text(merged.get("name", ""), 120)
    if len(name) < 3:
        return {}, "Name zu kurz"
    severity = str(merged.get("severity", "medium")).lower()
    if severity not in SEVERITY_ORDER:
        return {}, "Ungültige Kritikalität"
    action = str(merged.get("action", "alert")).lower()
    if action not in ALLOWED_ACTIONS:
        return {}, "Ungültige Aktion"
    category = str(merged.get("category", "general")).lower()
    if category not in ALLOWED_CATEGORIES:
        return {}, "Ungültige Kategorie"
    status = str(merged.get("status", "active")).lower()
    if status not in ALLOWED_STATUSES:
        return {}, "Ungültiger Status"
    conditions, error = validate_conditions(
        merged.get("conditions", json.loads(existing.get("conditions", "{}")) if existing else {}))
    if error:
        return {}, error
    exceptions = merged.get("exceptions", [])
    if isinstance(exceptions, str):
        try:
            exceptions = json.loads(exceptions)
        except ValueError:
            return {}, "Ausnahmen ungültig"
    exceptions = _list_of_strings(exceptions or [], 50, 120)
    if exceptions is None:
        return {}, "Ausnahmen ungültig"
    mitre = merged.get("mitre", [])
    if isinstance(mitre, str):
        mitre = [part for part in re.split(r"[,;\s]+", mitre) if part]
    if not isinstance(mitre, list) or len(mitre) > 20:
        return {}, "MITRE-Mapping ungültig"
    for code in mitre:
        if not MITRE_RE.match(str(code)):
            return {}, "Ungültige MITRE-Technik"
    threshold = merged.get("threshold", conditions.get("count", conditions.get("min_count", 0)))
    window = merged.get("window_seconds", conditions.get("window_seconds", 300))
    if isinstance(threshold, bool) or not isinstance(threshold, (int, str)) or \
            isinstance(window, bool) or not isinstance(window, (int, str)):
        return {}, "Schwellenwert/Fenster ungültig"
    try:
        threshold, window = int(threshold), int(window)
    except ValueError:
        return {}, "Schwellenwert/Fenster ungültig"
    if not 0 <= threshold <= 100000 or not 30 <= window <= 86400:
        return {}, "Schwellenwert/Fenster außerhalb des Bereichs"
    group_by = str(merged.get("group_by") or conditions.get("group_by") or "src_ip")
    if group_by not in GROUP_FIELDS:
        return {}, "Gruppierung nicht erlaubt"
    version = merged.get("version", (existing or {}).get("version", 1))
    try:
        version = int(version)
    except (TypeError, ValueError):
        return {}, "Version ungültig"
    if not 1 <= version <= 10000:
        return {}, "Version ungültig"
    sigma = merged.get("sigma", existing.get("sigma", "") if existing else "")
    if not isinstance(sigma, str) or len(sigma) > 20000:
        return {}, "SIGMA-Text zu groß"
    return {
        "id": rid, "name": name, "description": _clean_text(merged.get("description", ""), 1000),
        "category": category, "severity": severity, "action": action,
        "conditions": json.dumps(conditions, ensure_ascii=False), "threshold": threshold,
        "window_seconds": window, "group_by": group_by,
        "exceptions": json.dumps(exceptions, ensure_ascii=False),
        "mitre": ",".join(str(c) for c in mitre), "status": status,
        "enabled": 1 if status == "active" else 0, "version": version, "sigma": sigma,
    }, ""


def row_to_rule(row: dict) -> dict:
    result = dict(row)
    for key in ("conditions", "exceptions"):
        try:
            result[key] = json.loads(result.get(key) or ("{}" if key == "conditions" else "[]"))
        except ValueError:
            result[key] = {} if key == "conditions" else []
    result["enabled"] = bool(result.get("enabled"))
    return result


def history(con, rule_id: str, version: int, action: str, who: str,
            snapshot: dict, detail: str = "") -> None:
    con.execute(
        "INSERT INTO detection_rule_history(rule_id,version,action,changed_by,changed_at,snapshot,detail) "
        "VALUES(?,?,?,?,?,?,?)",
        (rule_id, int(version), action, who[:120], db.now(),
         json.dumps(snapshot, ensure_ascii=False)[:20000], detail[:500]))


def log_execution(con, rule_id: str, event_id, matched: bool, detail: dict) -> None:
    con.execute("INSERT INTO rule_executions(ts,rule_id,event_id,matched,detail) VALUES(?,?,?,?,?)",
                (db.now(), rule_id[:64], event_id, int(bool(matched)),
                 json.dumps(detail, ensure_ascii=False)[:2000]))


def _sigma_selection(selection: dict) -> dict:
    conditions: dict = {}
    if not isinstance(selection, dict) or len(selection) > 20:
        raise ValueError("SIGMA-Selection ungültig")
    for raw_key, value in selection.items():
        field, _, modifier = str(raw_key).partition("|")
        target = SIGMA_FIELD_MAP.get(field.strip().lower())
        values = value if isinstance(value, list) else [value]
        parsed = _list_of_strings(values, 20, 120)
        if not parsed:
            raise ValueError("SIGMA-Wert ungültig")
        if target and not modifier:
            if target == "event_type":
                mapped: list[str] = []
                for item in parsed:
                    category_map = {
                        "authentication": ["auth_failed", "auth_success"],
                        "network": ["network_scan", "connection_attempt", "firewall", "network"],
                        "malware": ["malware", "malware_detected"],
                        "vulnerability": ["exploit_attempt"],
                        "process": ["process"],
                    }
                    mapped.extend(category_map.get(item.lower(), [item]))
                conditions[target] = list(dict.fromkeys(mapped))[:20]
            else:
                conditions[target] = parsed
        elif modifier in ("contains", "", "endswith", "startswith") or not target:
            conditions.setdefault("contains", {})[target or field.strip()] = parsed[0]
        else:
            raise ValueError("SIGMA-Modifier nicht unterstützt")
    return conditions


def sigma_to_rule(text: str) -> dict:
    """Übersetzt eine begrenzte SIGMA-Teilmenge in eine sichere Regel.

    Unterstützt: title, id, description, level, logsource, detection mit
    Selection/Filtern, condition aus 'selection [and not filter]' und timeframe.
    Alles andere wird abgelehnt – insbesondere Freitext-conditions.
    """
    if not isinstance(text, str) or len(text) > 20000:
        raise ValueError("SIGMA-Text ungültig")
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ValueError("SIGMA-YAML ungültig") from exc
    if not isinstance(doc, dict):
        raise ValueError("SIGMA-Dokument muss ein Objekt sein")
    unknown = set(doc) - {"title", "id", "description", "level", "status", "logsource",
                          "detection", "tags", "references", "author", "falsepositives"}
    if unknown:
        raise ValueError("Nicht unterstützte SIGMA-Felder: " + ", ".join(sorted(unknown)[:5]))
    detection = doc.get("detection")
    if not isinstance(detection, dict):
        raise ValueError("SIGMA detection fehlt")
    condition = str(detection.get("condition", "")).strip().lower()
    match = re.fullmatch(r"selection(?:\s+and\s+not\s+(filter\d*))?", condition)
    if not match:
        raise ValueError("SIGMA-condition wird nicht unterstützt")
    selection = detection.get("selection")
    conditions = _sigma_selection(selection)
    if match.group(1):
        filter_conditions = _sigma_selection(detection.get(match.group(1), {}))
        exceptions = []
        for value in filter_conditions.get("event_type", []):
            exceptions.append(value)
        for value in filter_conditions.get("contains", {}).values():
            exceptions.append(str(value))
        conditions["absent"] = exceptions[:20]
    timeframe = str(detection.get("timeframe", "5m"))
    units = {"s": 1, "m": 60, "h": 3600, "d": 86400}
    parsed = re.fullmatch(r"(\d+)([smhd])", timeframe)
    window = 300
    if parsed:
        window = max(30, min(86400, int(parsed.group(1)) * units[parsed.group(2)]))
    level = str(doc.get("level", "medium")).lower()
    if level not in SEVERITY_ORDER:
        level = "medium"
    tags = [str(tag) for tag in doc.get("tags", []) if isinstance(tag, str)]
    mitre = [code for tag in tags if MITRE_RE.match(code := tag.split(".")[-1].upper())]
    result = {
        "id": str(doc.get("id", "")).strip(),
        "name": str(doc.get("title", ""))[:120],
        "description": str(doc.get("description", ""))[:1000],
        "category": "general", "severity": level, "action": "alert",
        "conditions": conditions, "threshold": 1, "window_seconds": window,
        "exceptions": [], "mitre": mitre, "status": "active", "sigma": text,
    }
    return result


def rule_to_sigma(rule: dict) -> dict:
    """Export als SIGMA-ähnliches Dokument (mit explizitem Hinweis im Titel)."""
    conditions = rule.get("conditions", {})
    if isinstance(conditions, str):
        try:
            conditions = json.loads(conditions)
        except ValueError:
            conditions = {}
    selection = {}
    for key in ("event_type", "severity", "src_ip", "dst_ip", "user_name", "host_name"):
        if conditions.get(key):
            sigma_key = next((name for name, target in SIGMA_FIELD_MAP.items() if target == key), key)
            selection[sigma_key] = conditions[key]
    return {
        "title": rule.get("name", ""), "id": rule.get("id", ""),
        "description": rule.get("description", ""), "level": rule.get("severity", "medium"),
        "status": "enabled" if rule.get("enabled") else "disabled",
        "logsource": {"category": rule.get("category", "general")},
        "detection": {"selection": selection, "condition": "selection",
                      "timeframe": f"{int(rule.get('window_seconds', 300))}s"},
    }
