"""Nachvollziehbare, gewichtete Priorisierung von Sicherheitsalarmen.

Die Priorität entsteht aus mehreren unabhängigen Risikofaktoren. Ein einzelner
niedriger Schweregrad darf niemals die übrigen Faktoren überschreiben: Es gibt
keine direkte 1:1-Zuordnung ``severity -> P4``, sondern eine addierte Bewertung
mit dokumentierten Gewichten und Schwellen.
"""
from __future__ import annotations

import ipaddress
import json
from datetime import datetime, timedelta, timezone

from . import config, db

CODES = ("P1", "P2", "P3", "P4")
LABELS = {"P1": "P1 – Kritisch", "P2": "P2 – Hoch", "P3": "P3 – Mittel", "P4": "P4 – Niedrig"}
NOTIFICATION_PRIORITY = {"P1": "critical", "P2": "high", "P3": "medium", "P4": "low"}

SEVERITY_WEIGHTS = {"info": 3, "low": 8, "medium": 16, "high": 24, "critical": 30}
ASSET_WEIGHTS = {"critical": 15, "high": 11, "medium": 6, "low": 2}
USER_ROLE_WEIGHTS = {
    "admin": 12, "soc_admin": 12, "soc_manager": 10,
    "analyst_l3": 8, "analyst_l2": 6, "analyst_l1": 3,
    "auditor": 1, "read_only": 0,
}
IOC_WEIGHTS = {"critical": 8, "high": 6, "medium": 4, "low": 2, "info": 1}
IMPACT_WEIGHTS = {
    "ransomware": 10, "data_exfiltration": 10, "system_compromise": 9,
    "account_compromise": 8, "malware": 8, "privilege_escalation": 8,
    "lateral_movement": 7, "phishing": 6, "brute_force": 5,
    "unauthorized_access": 6, "insider_threat": 7, "suspicious_network_activity": 4,
    "policy_violation": 2, "unknown": 1,
}
CATEGORY_HINTS = {
    "ransomware": ("ransom", "encrypt"), "phishing": ("phish", "credential"),
    "brute_force": ("brute", "auth_failed", "login"), "malware": ("malware", "exploit"),
    "lateral_movement": ("lateral", "psexec", "smb"), "data_exfiltration": ("exfil", "upload"),
    "privilege_escalation": ("sudo", "privilege", "elevation"),
    "unauthorized_access": ("unauthorized", "forbidden"),
    "suspicious_network_activity": ("port_scan", "network", "connection"),
    "account_compromise": ("compromise", "impossible"),
}


def code_from_score(score: float) -> str:
    if score >= config.PRIORITY_P1_MIN:
        return "P1"
    if score >= config.PRIORITY_P2_MIN:
        return "P2"
    if score >= config.PRIORITY_P3_MIN:
        return "P3"
    return "P4"


def _factor(key: str, label: str, weight: float, maximum: float,
            evidence: str, detail: str) -> dict:
    return {"key": key, "label": label, "weight": round(float(weight), 2),
            "maximum": maximum, "evidence": str(evidence)[:300], "detail": str(detail)[:300]}


def _as_ip(value: str):
    try:
        return ipaddress.ip_address(value)
    except (ValueError, TypeError):
        return None


def _ioc_hits(con, values: list[str]) -> list[dict]:
    hits = []
    seen = set()
    for ioc in db.rows(con, "SELECT type,value,severity,confidence,source FROM iocs WHERE active=1 "
                            "AND is_demo=0"):
        candidate = str(ioc.get("value") or "").strip()
        if not candidate or candidate in seen:
            continue
        matched = False
        for value in values:
            if not value:
                continue
            if candidate.lower() == value.lower():
                matched = True
            elif "/" in candidate:
                try:
                    if _as_ip(value) in ipaddress.ip_network(candidate, strict=False):
                        matched = True
                except ValueError:
                    matched = False
            if matched:
                break
        if matched:
            seen.add(candidate)
            hits.append(ioc)
    return hits[:10]


def score_alert(con, alert_id: int) -> dict:
    """Berechnet Scores und Begründungen ausschließlich aus echten Daten."""
    alert = db.one(con, "SELECT * FROM alerts WHERE id=?", (alert_id,))
    if not alert:
        raise ValueError("Alarm nicht gefunden")
    event = db.one(con, "SELECT * FROM events WHERE id=?", (alert["event_id"],)) if alert["event_id"] else None
    event = event or {}
    host = str(event.get("host_name") or "").strip()
    user = str(event.get("user_name") or "").strip()
    src_ip = str(alert.get("src_ip") or event.get("src_ip") or "").strip()
    dst_ip = str(alert.get("dst_ip") or event.get("dst_ip") or "").strip()
    systems = [part.strip() for part in str(alert.get("systems") or "").split("/") if part.strip()]
    factors = []

    severity = str(alert.get("severity") or "info").lower()
    sev_weight = SEVERITY_WEIGHTS.get(severity, 3)
    factors.append(_factor("severity", "Technischer Schweregrad", sev_weight, 30,
                           severity, "Gewichtung des gemeldeten Schweregrads"))

    asset = None
    for value in (src_ip, dst_ip, host):
        if not value:
            continue
        asset = db.one(con, "SELECT id,name,criticality FROM assets WHERE ip=? OR name=? "
                            "ORDER BY CASE criticality WHEN 'critical' THEN 4 WHEN 'high' THEN 3 "
                            "WHEN 'medium' THEN 2 ELSE 1 END DESC LIMIT 1", (value, value))
        if asset:
            break
    asset_weight = ASSET_WEIGHTS.get(str((asset or {}).get("criticality") or "").lower(), 0)
    if asset_weight and asset:
        factors.append(_factor("asset", "Kritikalität des Systems", asset_weight, 15,
                               asset.get("id") or asset.get("name", ""),
                               f"Asset {asset.get('name', '')} mit criticality="
                               f"{asset.get('criticality', '')}"))
    else:
        factors.append(_factor("asset", "Kritikalität des Systems", 0, 15,
                               ", ".join(filter(None, (host, src_ip, dst_ip))) or "keine Angabe",
                               "Kein passendes Asset mit Kritikalität vorhanden"))

    user_row = db.one(con, "SELECT username,role FROM users WHERE username=? COLLATE NOCASE",
                      (user,)) if user else None
    owner_row = db.one(con, "SELECT owner FROM assets WHERE ip=? OR name=? LIMIT 1",
                       (src_ip, host)) if (src_ip or host) else None
    user_weight = USER_ROLE_WEIGHTS.get(str((user_row or {}).get("role") or "").lower(), 0)
    user_evidence = user_row.get("username") if user_row else (user or "kein Benutzer")
    if user_weight:
        factors.append(_factor("user", "Kritikalität des Benutzers", user_weight, 12,
                               user_evidence, f"Role {user_row.get('role', '')}"))
    else:
        factors.append(_factor("user", "Kritikalität des Benutzers", 0, 12,
                               user_evidence or (owner_row or {}).get("owner", "") or "keine Angabe",
                               "Keine erhöhte Benutzerkritikalität aus Benutzerrolle ableitbar"))

    iocs = _ioc_hits(con, [src_ip, dst_ip, user, host])
    ioc_weight = 0
    if iocs:
        ioc_weight = max(IOC_WEIGHTS.get(str(i.get("severity") or "").lower(), 2)
                         + min(4, int(i.get("confidence") or 0) // 25) for i in iocs)
        ioc_weight = min(15, ioc_weight)
    factors.append(_factor("threat_intel", "Bedrohungsinformationen", ioc_weight, 15,
                           ", ".join(str(i.get("value") or "") for i in iocs) or "kein Treffer",
                           f"{len(iocs)} aktive IoC-Treffer"))

    cutoff = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat(timespec="seconds")
    similar = 0
    if src_ip or user or host:
        clauses, args = ["ts>=?", "is_demo=0"], [cutoff]
        indicators = []
        if src_ip:
            indicators.append("src_ip=?"); args.append(src_ip)
        if user:
            indicators.append("user_name=?"); args.append(user)
        if host:
            indicators.append("host_name=?"); args.append(host)
        clauses.append("(" + " OR ".join(indicators) + ")")
        similar = int((db.one(con, "SELECT COUNT(*) AS n FROM events WHERE " +
                              " AND ".join(clauses), args) or {}).get("n") or 0)
    similar_weight = min(10, max(0, similar - 1))
    factors.append(_factor("similar", "Ähnliche Ereignisse (1 h)", similar_weight, 10,
                           f"{similar} Ereignisse", "Gleicher Host, Benutzer oder Quell-IP"))

    occurrences = int(alert.get("occurrences") or 1)
    repeat_weight = min(10, max(0, (occurrences - 1) * 2))
    factors.append(_factor("repetition", "Wiederholungshäufigkeit", repeat_weight, 10,
                           f"{occurrences} Vorkommen", "Dedup-Occurrences des Alarms"))

    rule = db.one(con, "SELECT id,category,severity,priority_weight FROM detection_rules WHERE id=?",
                  (alert.get("rule_id") or "",))
    rule_weight = min(10, max(0, int((rule or {}).get("priority_weight") or 0)))
    factors.append(_factor("rule", "Erkennungsregel", rule_weight, 10,
                           alert.get("rule_id") or "unbekannt",
                           f"Konfiguriertes Regelgewicht; Kategorie {(rule or {}).get('category', '')}"))

    system_count = len({s for s in systems if s} | ({host} if host else set()))
    system_weight = min(5, max(0, (system_count - 1) * 2))
    factors.append(_factor("systems", "Betroffene Systeme", system_weight, 5,
                           f"{system_count} Systeme", "Eindeutige Systeme aus Alarm und Event"))

    impact_key = str((rule or {}).get("category") or "").lower()
    if not impact_key or impact_key not in IMPACT_WEIGHTS:
        text = f"{alert.get('rule_id') or ''} {alert.get('title') or ''}".lower()
        impact_key = next((key for key, hints in CATEGORY_HINTS.items()
                           if any(hint in text for hint in hints)), "unknown")
    impact_weight = IMPACT_WEIGHTS.get(impact_key, 1)
    factors.append(_factor("impact", "Mögliche Auswirkungen", impact_weight, 10,
                           impact_key, "Kategoriebasierte Auswirkungsschätzung (keine Bestätigung)"))

    score = min(100.0, sum(float(f["weight"]) for f in factors))
    code = code_from_score(score)
    floor_applied = False
    if CODES.index(code) > CODES.index("P3") and score >= config.PRIORITY_CRITICAL_ASSET_FLOOR and \
            any(f["key"] == "asset" and f["weight"] >= ASSET_WEIGHTS["critical"] for f in factors):
        code = "P3"
        floor_applied = True
    explanation = {
        "score": round(score, 2),
        "code": code,
        "label": LABELS[code],
        "thresholds": {"P1": config.PRIORITY_P1_MIN, "P2": config.PRIORITY_P2_MIN,
                       "P3": config.PRIORITY_P3_MIN},
        "method": "Addierte gewichtete Risikofaktoren; kein direkter Severity-zu-Priorität-Mapping",
        "critical_asset_floor_applied": floor_applied,
        "factors": factors,
    }
    return {"code": code, "score": round(score, 2), "explanation": explanation}


def apply_priority(con, alert_id: int, actor: str = "system", source: str = "auto",
                   manual_code: str = "", reason: str = "") -> dict:
    """Speichert die Bewertung und protokolliert jede Änderung nachvollziehbar."""
    result = score_alert(con, alert_id)
    row = db.one(con, "SELECT priority_code,priority_score FROM alerts WHERE id=?", (alert_id,))
    if not row:
        raise ValueError("Alarm nicht gefunden")
    code = manual_code if manual_code in CODES else result["code"]
    if source == "manual" and manual_code not in CODES:
        raise ValueError("Ungültige Priorität")
    explanation = result["explanation"]
    explanation["manual_override"] = source == "manual"
    explanation["override_reason"] = str(reason)[:500]
    now = db.now()
    old_code, old_score = str(row.get("priority_code") or "P3"), float(row.get("priority_score") or 0)
    con.execute(
        "UPDATE alerts SET priority_code=?,priority_score=?,priority_reason=?,priority_source=?,"
        "priority_set_by=?,priority_set_at=?,last_updated_at=? WHERE id=?",
        (code, result["score"], json.dumps(explanation, ensure_ascii=False), source,
         str(actor)[:120], now, now, alert_id))
    if old_code != code or abs(old_score - result["score"]) > 0.01 or source == "manual":
        con.execute(
            "INSERT INTO alert_priority_history(alert_id,old_code,new_code,old_score,new_score,reason,"
            "actor,ts) VALUES(?,?,?,?,?,?,?,?)",
            (alert_id, old_code, code, old_score, result["score"], str(reason)[:500],
             str(actor)[:120], now))
    return {"code": code, "score": result["score"], "explanation": explanation,
            "changed": old_code != code}


def recalculate(alert_id: int) -> dict:
    """Auto-Bewertung, die eine manuelle Priorität bewusst nicht überschreibt."""
    with db.session(write=True) as con:
        row = db.one(con, "SELECT priority_source FROM alerts WHERE id=?", (alert_id,))
        if not row:
            raise ValueError("Alarm nicht gefunden")
        if row.get("priority_source") == "manual":
            return {"code": row.get("priority_code", "P3"), "score": 0, "skipped": True}
        return apply_priority(con, alert_id, actor="system", source="auto")
