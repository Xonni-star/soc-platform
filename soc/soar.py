"""SOAR-Grundlage: regelbasierte Reaktionen mit Freigabepflicht für kritische Aktionen."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from . import db, notifications
from .detection import severity_rank

CRITICAL_ACTIONS = {"block_ip", "isolate_endpoint", "change_firewall"}


def _cutoff(seconds: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(seconds=seconds)).isoformat(timespec="seconds")


def _trigger_matches(con, event: dict, trigger: dict) -> bool:
    severities = trigger.get("severity")
    if severities and event.get("severity") not in severities:
        return False
    types = trigger.get("event_type")
    if types and event.get("event_type") not in types:
        return False
    count = int(trigger.get("min_count", trigger.get("count", 0)) or 0)
    if count > 1:
        sql = "SELECT COUNT(*) AS n FROM events WHERE ts>=? AND src_ip=?"
        args = [_cutoff(int(trigger.get("window_seconds", 300))), event.get("src_ip", "")]
        if types:
            sql += " AND event_type IN (" + ",".join("?" for _ in types) + ")"
            args.extend(types)
        row = db.one(con, sql, tuple(args))
        if not row or row["n"] < count:
            return False
    return True


def notify(con, recipient: str, title: str, body: str, ref_type="", ref_id="",
           priority: str = "info"):
    return notifications.create(con, title, body, recipient, priority, ref_type, ref_id)


def evaluate(con, event: dict, alerts: list[dict], incident_id: int | None):
    """Führt passende SOAR-Regeln aus. Kritische Aktionen werden nur vorgemerkt."""
    executed = []
    for rule in db.rows(con, "SELECT * FROM soar_rules WHERE enabled=1"):
        try:
            trigger = json.loads(rule["trigger"])
            actions = json.loads(rule["actions"])
        except ValueError:
            continue
        if not _trigger_matches(con, event, trigger):
            continue
        for action in actions:
            kind = action.get("type", "")
            target = str(action.get("target", event.get("src_ip", "")))
            detail = str(action.get("value", ""))[:500]
            if kind == "priority" and incident_id:
                con.execute("UPDATE incidents SET severity=?, updated_at=? WHERE id=?",
                            (detail or event.get("severity", "high"), db.now(), incident_id))
                status, note = "executed", "Priorität gesetzt"
            elif kind == "notify":
                notify(con, target, f"SOC-Alarm: {event.get('title', '')}",
                       f"{event.get('severity', '').upper()} von {event.get('src_ip', '')} — {detail}",
                       priority=event.get("severity", "high"))
                status, note = "executed", f"Benachrichtigung an {target}"
            elif kind == "comment" and incident_id:
                con.execute("INSERT INTO incident_comments(incident_id,ts,author,text) VALUES(?,?,?,?)",
                            (incident_id, db.now(), "soar", detail))
                status, note = "executed", "Kommentar hinzugefügt"
            elif kind == "enrich_ioc":
                status, note = "executed", "IoC-Anreicherung abgeschlossen"
            elif kind in CRITICAL_ACTIONS:
                status = "pending_approval"
                note = ("Kritische Aktion – explizite Freigabe erforderlich. "
                        "Es wurde keine Firewall- oder Systemänderung durchgeführt.")
            else:
                status, note = "skipped", f"Unbekannte Aktion: {kind}"
            con.execute(
                "INSERT INTO soar_executions(ts,rule_id,event_id,action,target,status,detail) "
                "VALUES(?,?,?,?,?,?,?)",
                (db.now(), rule["id"], event.get("id"), kind, target, status, note))
            db.audit(con, "soar", f"soar_{status}", "soar_executions", rule["id"],
                     f"{kind} / {target} / {note}", severity="warning" if status == "pending_approval" else "info")
            if status == "pending_approval":
                notify(con, "all", f"Freigabe erforderlich: {kind}",
                       f"Regel {rule['name']} möchte {kind} für {target}. {note}", "soar", rule["id"],
                       priority="critical")
            executed.append((kind, status))
    return executed


def approve(con, execution_id: int, actor: str, approve: bool = True):
    row = db.one(con, "SELECT * FROM soar_executions WHERE id=?", (execution_id,))
    if not row:
        return False, "Aktion nicht gefunden"
    if row["status"] != "pending_approval":
        return False, "Aktion benötigt keine Freigabe oder ist bereits entschieden"
    if row["action"] not in CRITICAL_ACTIONS:
        return False, "Aktion ist nicht freigabepflichtig"
    status = "approved_manual" if approve else "denied"
    detail = ("Freigegeben – Umsetzung erfolgt ausschließlich manuell durch einen autorisierten "
              "Operator; die Plattform führt keine destruktive Aktion aus." if approve
              else "Freigabe verweigert; keine Aktion ausgeführt")
    con.execute("UPDATE soar_executions SET status=?,approved_by=?,approval_ts=?,detail=? WHERE id=?",
                (status, actor, db.now(), detail, execution_id))
    db.audit(con, actor, "soar_approval" if approve else "soar_denial", "soar_executions",
             execution_id, detail, severity="warning")
    return True, detail
