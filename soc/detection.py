"""Regelbasierte Erkennung, Korrelation und Alert-Erzeugung.

Alle Erkennungen sind nachvollziehbar: jede Ausführung wird protokolliert,
jeder Alert trägt eine Begründung, die betroffenen Events und das Regel-/Szenario-
Mapping. Es wird kein Code aus Regeln oder Logs ausgeführt.
"""
from __future__ import annotations

import ipaddress
import json
import uuid
from collections import defaultdict
from datetime import datetime, timedelta, timezone

from . import db, notifications

INCIDENT_STATUSES = [
    "Neu", "Triage erforderlich", "In Analyse", "In Bearbeitung", "Eskaliert",
    "Eindämmung", "Behebung", "Wiederherstellung", "Zur Überprüfung", "Geschlossen",
]
# Nur diese Übergänge sind im strukturierten Workflow erlaubt. Die historischen
# Endpunkte bleiben kompatibel, der neue Workflow erzwingt die Zustandsmaschine.
INCIDENT_TRANSITIONS = {
    "Neu": ["Triage erforderlich", "In Analyse", "Geschlossen"],
    "Triage erforderlich": ["In Analyse", "Geschlossen"],
    "In Analyse": ["In Bearbeitung", "Eskaliert", "Geschlossen"],
    "In Bearbeitung": ["Eindämmung", "Eskaliert", "Zur Überprüfung", "Geschlossen"],
    "Eskaliert": ["In Bearbeitung", "Eindämmung", "Geschlossen"],
    "Eindämmung": ["Behebung", "Eskaliert"],
    "Behebung": ["Wiederherstellung", "Eskaliert"],
    "Wiederherstellung": ["Zur Überprüfung", "Eskaliert"],
    "Zur Überprüfung": ["Geschlossen", "In Analyse", "In Bearbeitung"],
    "Geschlossen": ["In Analyse"],
}
# Historische Statuswerte bleiben für bestehende Clients und Daten weiterhin gültig.
LEGACY_INCIDENT_STATUSES = ["Triage", "Eingedämmt", "Gelöst", "In Bearbeitung", "Neu", "Eskaliert"]
INCIDENT_STATUS_ALIASES = {
    "triage": "Triage erforderlich", "triage erforderlich": "Triage erforderlich",
    "contained": "Eindämmung", "eingedämmt": "Eindämmung", "eindämmung": "Eindämmung",
    "resolved": "Behebung", "gelöst": "Behebung", "behebung": "Behebung",
    "restored": "Wiederherstellung", "wiederherstellung": "Wiederherstellung",
    "review": "Zur Überprüfung", "zur überprüfung": "Zur Überprüfung",
    "closed": "Geschlossen", "geschlossen": "Geschlossen",
    "open": "Neu", "neu": "Neu", "in analyse": "In Analyse",
    "in bearbeitung": "In Bearbeitung", "eskaliert": "Eskaliert",
}
SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
ALERT_STATUSES = ["new", "acknowledged", "in_progress", "resolved"]


def normalize_incident_status(value: str) -> str:
    """Normalisiert Eigen- und Fremdbezeichnungen auf die kanonischen zehn Statuswerte."""
    text = str(value or "").strip()
    for status in INCIDENT_STATUSES:
        if text == status:
            return status
    return INCIDENT_STATUS_ALIASES.get(text.lower(), "")
ALLOWED_FIELDS = {"src_ip", "dst_ip", "src_port", "dst_port", "event_type", "severity",
                  "user_name", "host_name", "source", "source_id"}

CORRELATION_WINDOWS = {
    "brute_force": 600, "suspicious_login": 3600, "port_scan": 120,
    "lateral_movement": 900, "malware_activity": 600,
}
CORRELATION_THRESHOLDS = {
    "brute_force": 5, "suspicious_login": 1, "port_scan": 12,
    "lateral_movement": 3, "malware_activity": 2,
}
CORRELATION_EXCEPTIONS = {
    "brute_force": [], "suspicious_login": [], "port_scan": [],
    "lateral_movement": [], "malware_activity": [],
}
CORRELATION_MITRE = {
    "brute_force": "T1110", "suspicious_login": "T1078", "port_scan": "T1046",
    "lateral_movement": "T1021", "malware_activity": "T1204",
}
CORRELATION_SEVERITY = {
    "brute_force": "high", "suspicious_login": "medium", "port_scan": "medium",
    "lateral_movement": "high", "malware_activity": "critical",
}
CORRELATION_TITLES = {
    "brute_force": "Brute Force erkannt",
    "suspicious_login": "Verdächtige Anmeldung erkannt",
    "port_scan": "Port Scanning erkannt",
    "lateral_movement": "Mögliche laterale Bewegung erkannt",
    "malware_activity": "Malware-Aktivität erkannt",
}


def severity_rank(value: str) -> int:
    return SEVERITY_ORDER.get(str(value).lower(), 1)


def _parse_ts(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return datetime.now(timezone.utc)


def _cutoff(seconds: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(seconds=seconds)).isoformat(timespec="seconds")


def _is_internal(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def ioc_matches(con, event: dict) -> list[dict]:
    hits: list[dict] = []
    seen: set[int] = set()
    addresses = [value for value in (event.get("src_ip"), event.get("dst_ip")) if value]
    for row in db.rows(con, "SELECT * FROM iocs WHERE active=1 AND type IN ('ip','cidr')"):
        if row["id"] in seen:
            continue
        try:
            network = ipaddress.ip_network(str(row["value"]), strict=False)
            if any(ipaddress.ip_address(addr) in network for addr in addresses):
                hits.append(row)
                seen.add(row["id"])
        except ValueError:
            continue
    fields = json.dumps({k: event.get(k, "") for k in ("title", "description", "raw")},
                        ensure_ascii=False).lower()
    for row in db.rows(con, "SELECT * FROM iocs WHERE active=1 AND type IN ('domain','url','hash','email')"):
        if row["id"] not in seen and str(row["value"]).lower() in fields:
            hits.append(row)
            seen.add(row["id"])
    return hits


def _condition_matches(con, event: dict, conditions: dict) -> tuple[bool, str]:
    """Prüft eine validierte Bedingung. Liefert (treffer, Begründung)."""
    if not isinstance(conditions, dict):
        return False, "Bedingung ungültig"
    reasons: list[str] = []
    if conditions.get("ioc_match") and not ioc_matches(con, event):
        return False, "Kein IoC-Treffer"
    if conditions.get("ioc_match"):
        reasons.append("IoC-Treffer")
    for field in ("event_type", "severity"):
        values = conditions.get(field)
        if values and event.get(field) not in values:
            return False, f"{field} passt nicht"
        if values:
            reasons.append(f"{field} in {values}")
    for field in ("src_ip", "dst_ip", "user_name", "host_name"):
        values = conditions.get(field)
        if values and str(event.get(field, "")) not in [str(v) for v in values]:
            return False, f"{field} passt nicht"
        if values:
            reasons.append(f"{field} passt")
    for field, term in (conditions.get("contains") or {}).items():
        if field not in ALLOWED_FIELDS or term.lower() not in str(event.get(field, "")).lower():
            return False, f"{field} enthält nicht {term}"
        reasons.append(f"{field} enthält {term}")
    for term in conditions.get("absent", []) or []:
        haystack = json.dumps({k: event.get(k, "") for k in
                               ("src_ip", "dst_ip", "event_type", "title", "description", "raw")},
                              ensure_ascii=False).lower()
        if str(term).lower() in haystack:
            return False, f"Ausnahme {term} gefunden"
    if conditions.get("previous_failed"):
        count = int(conditions["previous_failed"])
        row = db.one(con, "SELECT COUNT(*) AS n FROM events WHERE event_type='auth_failed' "
                          "AND src_ip=? AND ts>=?", (event.get("src_ip", ""),
                                                     _cutoff(int(conditions.get("window_seconds", 600)))))
        if not row or row["n"] < count:
            return False, "Zu wenige vorherige Fehlversuche"
        reasons.append(f"{row['n']} vorherige Fehlversuche")
    group_field = conditions.get("group_by", "src_ip")
    if group_field not in ALLOWED_FIELDS:
        return False, "Gruppierungsfeld nicht erlaubt"
    group_value = event.get(group_field, "")
    window = int(conditions.get("window_seconds", 300))
    count = int(conditions.get("count", conditions.get("min_count", 0)) or 0)
    if count:
        sql = "SELECT COUNT(*) AS n FROM events WHERE ts>=?"
        args: list = [_cutoff(window)]
        types = conditions.get("event_type")
        if types:
            sql += " AND event_type IN (" + ",".join("?" for _ in types) + ")"
            args.extend(types)
        if group_value:
            sql += f" AND {group_field}=?"
            args.append(group_value)
        distinct_field = conditions.get("distinct_field")
        if distinct_field in ALLOWED_FIELDS:
            sql = sql.replace("COUNT(*)", f"COUNT(DISTINCT {distinct_field})")
        result = db.one(con, sql, tuple(args))
        if not result or result["n"] < count:
            return False, f"Schwellenwert {count} nicht erreicht"
        reasons.append(f"{result['n']} Ereignisse im Fenster")
    return True, "; ".join(reasons) or "Bedingungen erfüllt"


def _exceptions_hit(event: dict, exceptions: list[str]) -> str:
    haystack = " ".join(str(event.get(key, "")) for key in
                        ("src_ip", "dst_ip", "user_name", "host_name", "title", "description")).lower()
    for term in exceptions:
        if str(term).lower() in haystack:
            return str(term)
    return ""


def create_alert(con, event: dict, rule: dict, hits: list | None = None,
                 reason: str = "", correlation_id: str = "") -> int:
    """Erzeugt einen Alert oder aktualisiert einen bestehenden (Dedup)."""
    severity = str(rule.get("severity", "medium"))
    window = int(rule.get("window_seconds", 600) or 600)
    group_key = "|".join(str(event.get(field, "")) for field in
                         ("src_ip", "dst_ip", "event_type", "user_name", "host_name"))[:300]
    dedup_key = (f"{rule.get('id', 'rule')}|{group_key}")[:500]
    mitre = rule.get("mitre") or event.get("mitre", "")
    description = event.get("description", "")[:400]
    if hits:
        description = (description + " | IoC: " + ", ".join(str(h["value"]) for h in hits))[:400]
    now = db.now()
    existing = db.one(con, "SELECT * FROM alerts WHERE dedup_key=? AND (suppressed_until IS NULL "
                          "OR suppressed_until<=?) ORDER BY id DESC LIMIT 1", (dedup_key, now))
    if existing and _parse_ts(existing.get("last_seen_at") or existing["ts"]) + \
            timedelta(seconds=window) > datetime.now(timezone.utc):
        try:
            old_ids = json.loads(str(existing.get("event_ids") or "[]"))
            if not isinstance(old_ids, list):
                old_ids = []
        except ValueError:
            old_ids = []
        if event.get("id") and event["id"] not in old_ids:
            old_ids.append(event["id"])
        con.execute("UPDATE alerts SET occurrences=occurrences+1, last_seen_at=?, "
                    "reason=?, event_ids=?, last_updated_at=? WHERE id=?",
                    (now, (reason or "Erneutes Auftreten innerhalb des Dedup-Fensters")[:500],
                     json.dumps(old_ids[-200:], ensure_ascii=False)[:8000], now, existing["id"]))
        db.audit(con, "system", "alert_deduplicated", "alerts", existing["alert_uid"],
                 rule.get("name", "")[:200], severity=severity)
        return int(existing["id"])
    if existing and existing.get("suppressed_until") and \
            _parse_ts(existing["suppressed_until"]) > datetime.now(timezone.utc):
        return 0

    uid = "ALT-" + uuid.uuid4().hex[:12].upper()
    event_ids = json.dumps([event["id"]] if event.get("id") else [], ensure_ascii=False)
    systems = " / ".join(filter(None, [str(event.get("source", "")), str(event.get("target", "")),
                                       str(event.get("dst_ip", ""))]))[:300]
    priority = severity_rank(severity) * 10
    cur = con.execute(
        "INSERT INTO alerts(alert_uid,ts,event_id,rule_id,title,severity,status,description,mitre,is_demo,"
        "reason,src_ip,dst_ip,systems,event_ids,dedup_key,group_key,occurrences,last_seen_at,priority,"
        "correlation_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (uid, now, event.get("id"), rule.get("id", "manual"),
         f"{rule.get('name', 'Erkennung')}: {event.get('title', '')}"[:200], severity, "new",
         description, str(mitre)[:200], int(bool(event.get("is_demo"))),
         (reason or "Regelbedingung erfüllt")[:500], str(event.get("src_ip", ""))[:64],
         str(event.get("dst_ip", ""))[:64], systems, event_ids[:2000], dedup_key, group_key,
         1, now, priority, correlation_id[:64]))
    db.audit(con, "system", "alert_created", "alerts", uid,
             f"{rule.get('name', '')} – {reason}"[:500], severity=severity)
    if severity in ("critical", "high"):
        notifications.create(
            con, f"{severity.upper()} Alarm: {rule.get('name', 'Erkennung')}",
            (reason or description)[:400], priority=severity, ref_type="alert", ref_id=uid)
    alert_id = int(cur.lastrowid)
    try:
        from . import prioritization
        prioritization.apply_priority(con, alert_id, actor="system", source="auto")
    except Exception:
        # Priorisierung darf die Erkennungspipeline nicht blockieren; der Fehler
        # wird über die Audit-Spur des Alarms sichtbar.
        db.audit(con, "system", "priority_calculation_failed", "alerts", uid)
    return alert_id


def open_incident_for(con, event: dict) -> int | None:
    ip = event.get("src_ip", "")
    if not ip:
        return None
    for candidate in db.rows(con,
        "SELECT id, ips FROM incidents WHERE status NOT IN ('Gelöst','Geschlossen') "
        "AND detected_at>=? ORDER BY detected_at DESC LIMIT 30", (_cutoff(60 * 24 * 7),)):
        if ip in (candidate["ips"] or "").split():
            return candidate["id"]
    return None


def create_incident(con, event: dict, alerts: list[dict] | None = None,
                    title: str | None = None, severity: str | None = None,
                    actor: str = "system") -> int:
    uid = "INC-" + uuid.uuid4().hex[:10].upper()
    detected = event.get("ts") or db.now()
    delta = max(0.0, (datetime.now(timezone.utc) - _parse_ts(detected)).total_seconds() / 60)
    title = title or f"{event.get('severity', 'medium').upper()}: {event.get('title', 'Sicherheitsereignis')}"
    sev = severity or event.get("severity", "medium")
    systems = " / ".join(filter(None, [str(event.get("source", "")), str(event.get("target", "")),
                                       str(event.get("dst_ip", ""))]))[:300]
    ips = " ".join(filter(None, [event.get("src_ip", ""), event.get("dst_ip", "")]))[:200]
    cur = con.execute(
        "INSERT INTO incidents(incident_uid,title,description,severity,category,status,detected_at,"
        "created_at,updated_at,systems,ips,is_demo,detection_minutes) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (uid, title[:200], event.get("description", "")[:1000], sev,
         event.get("event_type", "generic"), "Neu", detected, db.now(), db.now(),
         systems, ips, int(bool(event.get("is_demo"))), round(delta, 2)))
    incident_id = int(cur.lastrowid)
    if event.get("id"):
        con.execute("INSERT OR IGNORE INTO incident_events(incident_id,event_id) VALUES(?,?)",
                    (incident_id, event["id"]))
    alert_rows = []
    for alert in alerts or []:
        if not alert or not alert.get("id"):
            continue
        con.execute("UPDATE alerts SET status=?,incident_uid=?,last_updated_at=? WHERE id=?",
                    ("acknowledged", uid, db.now(), alert["id"]))
        con.execute("INSERT OR IGNORE INTO incident_alerts(incident_id,alert_id,added_by,added_at,reason) "
                    "VALUES(?,?,?,?,?)", (incident_id, alert["id"], actor, db.now(),
                                         "Automatische Zuordnung"))
        alert_rows.append(db.one(con, "SELECT priority_code,priority_score,priority_reason FROM alerts "
                                      "WHERE id=?", (alert["id"],)))
    codes = [row["priority_code"] for row in alert_rows if row and row.get("priority_code")]
    priority_code = min(codes, key=lambda code: ("P1", "P2", "P3", "P4").index(code)) if codes else "P3"
    con.execute("INSERT INTO incident_status_history(incident_id,from_status,to_status,reason,actor,ts) "
                "VALUES(?,?,?,?,?,?)", (incident_id, "", "Neu", "Automatisch erstellt", actor, db.now()))
    db.audit(con, actor, "incident_created", "incidents", uid, title[:200], severity=sev)
    priority = sev if sev in notifications.PRIORITIES else "medium"
    notifications.create(con, f"Neuer Incident {uid}", title[:200], priority=priority,
                         ref_type="incident", ref_id=uid)
    con.execute("UPDATE incidents SET priority_code=?,priority_source='auto',last_activity_at=? WHERE id=?",
                (priority_code, db.now(), incident_id))
    try:
        from . import incident_notifications, sla
        con.execute("UPDATE incidents SET priority_code=? WHERE id=?", (priority_code, incident_id))
        sla.start(con, incident_id, priority_code, actor)
        incident_notifications.notify(
            con, "incident_created", f"Neuer Incident {uid}", title[:300],
            priority=priority, ref_type="incident", ref_id=uid, priority_code=priority_code,
            incident_id=incident_id, actor=actor)
    except Exception:
        db.audit(con, actor, "incident_automation_failed", "incidents", uid)
    return incident_id


def attach_event(con, incident_id: int, event: dict, actor: str = "system"):
    con.execute("INSERT OR IGNORE INTO incident_events(incident_id,event_id) VALUES(?,?)",
                (incident_id, event.get("id")))
    if con.execute("SELECT changes()").fetchone()[0]:
        con.execute("UPDATE incidents SET updated_at=? WHERE id=?", (db.now(), incident_id))
        con.execute("INSERT INTO incident_comments(incident_id,ts,author,text) VALUES(?,?,?,?)",
                    (incident_id, db.now(), actor,
                     f"Korreliertes Ereignis {event.get('event_uid', '')} ({event.get('event_type', '')})"))


def evaluate_event(con, event: dict) -> tuple[list[int], int | None]:
    """Wertet alle aktiven Erkennungsregeln aus. Liefert (Alert-IDs, Incident-ID)."""
    from . import rules as rules_core

    alert_ids: list[int] = []
    incident_id = None
    for rule_row in db.rows(con, "SELECT * FROM detection_rules WHERE enabled=1 AND status='active'"):
        rule = rules_core.row_to_rule(rule_row)
        con.execute("UPDATE detection_rules SET eval_count=eval_count+1 WHERE id=?", (rule["id"],))
        try:
            conditions, error = rules_core.validate_conditions(rule["conditions"])
            if error:
                continue
            exception = _exceptions_hit(event, rule.get("exceptions", []))
            if exception:
                rules_core.log_execution(con, rule["id"], event.get("id"), False,
                                         {"reason": "false_positive", "exception": exception})
                continue
            matched, detail = _condition_matches(con, event, conditions)
            rules_core.log_execution(con, rule["id"], event.get("id"), matched,
                                     {"reason": detail, "conditions": conditions})
            if not matched:
                continue
            hits = ioc_matches(con, event) if conditions.get("ioc_match") else []
            alert_id = create_alert(con, event, rule, hits, reason=detail)
            if alert_id:
                alert_ids.append(alert_id)
                con.execute("UPDATE detection_rules SET hit_count=hit_count+1 WHERE id=?", (rule["id"],))
            if rule.get("action") == "alert_incident":
                existing = open_incident_for(con, event)
                alert_row = {"id": alert_id, "severity": rule["severity"]} if alert_id else None
                if existing:
                    attach_event(con, existing, event)
                    incident_id = existing
                else:
                    incident_id = create_incident(con, event, [alert_row] if alert_row else [])
        except Exception as exc:
            rules_core.log_execution(con, rule_row["id"], event.get("id"), False,
                                     {"reason": "rule_error", "error": str(exc)[:200]})
    return alert_ids, incident_id


# --- Korrelations-Engine -------------------------------------------------

def _group_events(events: list[dict], key_func, window_seconds: int,
                  predicate=lambda event: True) -> list[tuple[str, list[dict]]]:
    buckets: dict[str, list[dict]] = defaultdict(list)
    for event in sorted(events, key=lambda item: _parse_ts(item.get("ts", ""))):
        if predicate(event):
            buckets[str(key_func(event))].append(event)
    results: list[tuple[str, list[dict]]] = []
    for key, items in buckets.items():
        current: list[dict] = []
        for event in items:
            moment = _parse_ts(event.get("ts", ""))
            current = [item for item in current
                       if (moment - _parse_ts(item.get("ts", ""))).total_seconds() <= window_seconds]
            current.append(event)
            if len(current) >= 2:
                results.append((key, list(current)))
    return results


def _detect_brute_force(events: list[dict]) -> list[dict]:
    results = []
    window = CORRELATION_WINDOWS["brute_force"]
    threshold = CORRELATION_THRESHOLDS["brute_force"]
    exceptions = set(CORRELATION_EXCEPTIONS["brute_force"])
    for key, items in _group_events(
            events, lambda e: (e.get("src_ip", ""), e.get("user_name", "")), window,
            lambda e: e.get("event_type") == "auth_failed" and e.get("src_ip") not in exceptions):
        failures = items[-40:]
        if len(failures) < threshold:
            continue
        src_ip = failures[-1].get("src_ip", "")
        last = _parse_ts(failures[-1].get("ts", ""))
        successes = [e for e in events if e.get("event_type") == "auth_success" and
                     e.get("src_ip") == src_ip and
                     0 <= (_parse_ts(e.get("ts", "")) - last).total_seconds() <= window]
        severity = "critical" if successes else CORRELATION_SEVERITY["brute_force"]
        results.append({
            "scenario": "brute_force", "severity": severity,
            "title": CORRELATION_TITLES["brute_force"],
            "description": (f"{len(failures)} fehlgeschlagene Anmeldungen von {src_ip} "
                            f"innerhalb von {window}s" +
                            (" – anschließend erfolgreiche Anmeldung" if successes else "")),
            "event_ids": [e.get("id") for e in failures if e.get("id")] +
                         [e.get("id") for e in successes[:3] if e.get("id")],
            "src_ip": src_ip, "dst_ip": failures[-1].get("dst_ip", ""),
            "mitre": CORRELATION_MITRE["brute_force"], "group": key,
        })
    return results


def _detect_suspicious_login(con, events: list[dict]) -> list[dict]:
    results = []
    exceptions = set(CORRELATION_EXCEPTIONS["suspicious_login"])
    for event in events:
        if event.get("event_type") != "auth_success" or event.get("src_ip") in exceptions:
            continue
        ip = event.get("src_ip", "")
        if not ip:
            continue
        hour = _parse_ts(event.get("ts", "")).hour
        first_seen = db.one(con, "SELECT MIN(ts) AS first_ts FROM events WHERE src_ip=? AND id<? "
                                 "AND event_type='auth_success'", (ip, event.get("id", 0)))
        new_source = bool(first_seen and first_seen.get("first_ts"))
        unusual_time = 0 <= hour < 5
        if not (new_source or unusual_time):
            continue
        reasons = []
        if new_source:
            reasons.append("neue Quell-IP ohne früheren erfolgreichen Login")
        if unusual_time:
            reasons.append(f"ungewöhnliche Uhrzeit ({hour:02d} Uhr UTC)")
        # Geodaten werden nur verwendet, wenn sie als verlässlich markiert sind.
        results.append({
            "scenario": "suspicious_login", "severity": CORRELATION_SEVERITY["suspicious_login"],
            "title": CORRELATION_TITLES["suspicious_login"],
            "description": "Anmeldung von " + ip + ": " + ", ".join(reasons),
            "event_ids": [event.get("id")] if event.get("id") else [],
            "src_ip": ip, "dst_ip": event.get("dst_ip", ""),
            "mitre": CORRELATION_MITRE["suspicious_login"],
            "group": f"{ip}|{event.get('user_name', '')}",
        })
    return results[:50]


def _detect_port_scan(events: list[dict]) -> list[dict]:
    results = []
    window = CORRELATION_WINDOWS["port_scan"]
    threshold = CORRELATION_THRESHOLDS["port_scan"]
    exceptions = set(CORRELATION_EXCEPTIONS["port_scan"])
    for key, items in _group_events(
            events, lambda e: e.get("src_ip", ""), window,
            lambda e: e.get("event_type") in ("network_scan", "connection_attempt", "firewall")
            and e.get("src_ip") not in exceptions):
        ports = {str(e.get("dst_port", "")) for e in items if e.get("dst_port")}
        if len(ports) < threshold:
            continue
        results.append({
            "scenario": "port_scan", "severity": CORRELATION_SEVERITY["port_scan"],
            "title": CORRELATION_TITLES["port_scan"],
            "description": (f"{len(ports)} verschiedene Zielports von {key} innerhalb von {window}s"),
            "event_ids": [e.get("id") for e in items if e.get("id")][:40],
            "src_ip": key, "dst_ip": items[-1].get("dst_ip", ""),
            "mitre": CORRELATION_MITRE["port_scan"], "group": key,
        })
    return results


def _detect_lateral_movement(events: list[dict]) -> list[dict]:
    results = []
    window = CORRELATION_WINDOWS["lateral_movement"]
    threshold = CORRELATION_THRESHOLDS["lateral_movement"]
    exceptions = set(CORRELATION_EXCEPTIONS["lateral_movement"])
    for key, items in _group_events(
            events, lambda e: e.get("src_ip", ""), window,
            lambda e: _is_internal(e.get("src_ip", "")) and _is_internal(e.get("dst_ip", ""))
            and e.get("src_ip") not in exceptions and
            e.get("event_type") in ("auth_success", "process", "network", "connection_attempt")):
        hosts = {e.get("dst_ip") for e in items if e.get("dst_ip")}
        users = {e.get("user_name") for e in items if e.get("user_name")}
        if len(hosts) < threshold and not (len(hosts) >= 2 and len(users) >= 2):
            continue
        results.append({
            "scenario": "lateral_movement", "severity": CORRELATION_SEVERITY["lateral_movement"],
            "title": CORRELATION_TITLES["lateral_movement"],
            "description": (f"Interne Verbindungen von {key} zu {len(hosts)} Systemen mit "
                            f"{len(users)} Benutzerkontexten innerhalb von {window}s"),
            "event_ids": [e.get("id") for e in items if e.get("id")][:40],
            "src_ip": key, "dst_ip": ",".join(sorted(hosts)[:5]),
            "mitre": CORRELATION_MITRE["lateral_movement"], "group": key,
        })
    return results


def _detect_malware_activity(con, events: list[dict]) -> list[dict]:
    results = []
    window = CORRELATION_WINDOWS["malware_activity"]
    exceptions = set(CORRELATION_EXCEPTIONS["malware_activity"])
    indicators = [e for e in events if e.get("event_type") in ("malware", "malware_detected",
                                                               "exploit_attempt") and
                  e.get("host_name") not in exceptions]
    for indicator in indicators[:40]:
        host = indicator.get("host_name", "")
        related = [e for e in events if e.get("id") != indicator.get("id") and
                   (e.get("host_name") and e.get("host_name") == host or
                    e.get("src_ip") and e.get("src_ip") == indicator.get("src_ip")) and
                   abs((_parse_ts(e.get("ts", "")) - _parse_ts(indicator.get("ts", ""))).total_seconds())
                   <= window]
        ioc_hits = ioc_matches(con, indicator) if indicator.get("id") else []
        if len(related) + len(ioc_hits) + 1 < CORRELATION_THRESHOLDS["malware_activity"]:
            continue
        reasons = [indicator.get("title", "Malware-Hinweis")]
        if ioc_hits:
            reasons.append("bekannter Indikator: " + ", ".join(str(h["value"]) for h in ioc_hits[:3]))
        if related:
            reasons.append(f"{len(related)} zusammenhängende Ereignisse")
        results.append({
            "scenario": "malware_activity", "severity": CORRELATION_SEVERITY["malware_activity"],
            "title": CORRELATION_TITLES["malware_activity"],
            "description": "; ".join(reasons)[:400],
            "event_ids": [indicator.get("id")] + [e.get("id") for e in related[:10]],
            "src_ip": indicator.get("src_ip", ""), "dst_ip": indicator.get("dst_ip", ""),
            "mitre": indicator.get("mitre") or CORRELATION_MITRE["malware_activity"],
            "group": host or indicator.get("src_ip", "") or str(indicator.get("id")),
        })
    return results


def correlate_events(con, events: list[dict], scenario: str | None = None,
                     persist: bool = True) -> list[dict]:
    """Führt die regelbasierten Korrelationsszenarien aus und speichert Treffer.

    Es werden höchstens 500 Events je Lauf verarbeitet; größere Abfragen müssen
    über Zeitfenster erfolgen. Wiederholte Treffer werden über dedup_key erkannt.
    """
    events = [e for e in events if isinstance(e, dict)][-500:]
    if not events:
        return []
    scenarios = [scenario] if scenario else list(CORRELATION_WINDOWS)
    found: list[dict] = []
    if "brute_force" in scenarios:
        found.extend(_detect_brute_force(events))
    if "suspicious_login" in scenarios:
        found.extend(_detect_suspicious_login(con, events))
    if "port_scan" in scenarios:
        found.extend(_detect_port_scan(events))
    if "lateral_movement" in scenarios:
        found.extend(_detect_lateral_movement(events))
    if "malware_activity" in scenarios:
        found.extend(_detect_malware_activity(con, events))

    results: list[dict] = []
    for item in found:
        event_ids = [int(i) for i in item["event_ids"] if str(i).isdigit()][:50]
        bucket = int(_parse_ts(events[-1].get("ts", "")).timestamp()) // max(60, CORRELATION_WINDOWS[
            item["scenario"]])
        dedup_key = f"{item['scenario']}|{item['group']}|{bucket}"
        existing = db.one(con, "SELECT * FROM correlation_results WHERE dedup_key=?", (dedup_key,))
        if existing:
            continue
        uid = "COR-" + uuid.uuid4().hex[:12].upper()
        demo = 1 if any(dict(e).get("is_demo") for e in events
                        if e.get("id") in event_ids) else 0
        con.execute(
            "INSERT INTO correlation_results(corr_uid,scenario,severity,title,description,rule_id,"
            "event_ids,event_count,src_ip,dst_ip,mitre,dedup_key,created_at,is_demo) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (uid, item["scenario"], item["severity"], item["title"], item["description"],
             f"corr-{item['scenario']}", json.dumps(event_ids), len(event_ids),
             item["src_ip"], item["dst_ip"], str(item["mitre"])[:200], dedup_key, db.now(), demo))
        source_event = next((e for e in events if e.get("id") in event_ids), events[-1])
        rule = {"id": f"corr-{item['scenario']}", "name": item["title"],
                "severity": item["severity"], "mitre": item["mitre"], "window_seconds": 600}
        alert_id = create_alert(con, source_event, rule, reason=item["description"],
                                correlation_id=uid)
        results.append({**item, "corr_uid": uid, "dedup_key": dedup_key,
                        "alert_id": alert_id, "event_ids": event_ids,
                        "created_at": db.now(), "is_demo": demo})
    return results


def run_correlation(con, limit: int = 500) -> list[dict]:
    events = db.rows(con, "SELECT * FROM events ORDER BY ts DESC, id DESC LIMIT ?", (min(limit, 500),))
    return correlate_events(con, list(reversed(events)))
