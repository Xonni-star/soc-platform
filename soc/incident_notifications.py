"""Benachrichtigungen für Incident-Management, SLA und Eskalation.

Alle Benachrichtigungen entstehen in derselben Transaktion wie das auslösende
Ereignis. In-App-Zustellung ist sofort; E-Mail-Zustellung wird als
``notification_deliveries`` protokolliert und vom Worker zugestellt.
"""
from __future__ import annotations

import re
import smtplib
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage

from . import bridge, config, db, notifications

EVENT_TYPES = (
    "incident_created", "incident_assigned", "sla_warning", "sla_breach",
    "incident_escalated", "incident_status", "incident_closed",
    "comment_mention", "task_due", "report_exported",
)
MENTION = re.compile(r"(?<![\w@])@([A-Za-z0-9._-]{3,60})")


def _settings(con, user_id: int) -> dict:
    row = db.one(con, "SELECT * FROM notification_settings WHERE user_id=?", (user_id,))
    if row:
        return row
    return {"in_app": 1, "email": 0, "channels": '["in_app"]'}


def get_settings(con, user_id: int) -> dict:
    row = _settings(con, user_id)
    try:
        channels = __import__("json").loads(str(row.get("channels") or "[]"))
    except ValueError:
        channels = ["in_app"]
    return {"in_app": bool(row.get("in_app")), "email": bool(row.get("email")),
            "channels": channels if isinstance(channels, list) else ["in_app"]}


def set_settings(con, user_id: int, in_app: bool, email: bool, channels: list[str]) -> dict:
    import json
    allowed = {"in_app", "email"}
    clean = [c for c in channels if c in allowed] or ["in_app"]
    con.execute(
        "INSERT INTO notification_settings(user_id,in_app,email,channels,updated_at) VALUES(?,?,?,?,?) "
        "ON CONFLICT(user_id) DO UPDATE SET in_app=excluded.in_app,email=excluded.email,"
        "channels=excluded.channels,updated_at=excluded.updated_at",
        (int(user_id), int(bool(in_app)), int(bool(email)), json.dumps(clean), db.now()))
    return get_settings(con, user_id)


def _dedup_allows(con, key: str) -> bool:
    key = str(key)[:300]
    cutoff = (datetime.now(timezone.utc) -
              timedelta(seconds=config.NOTIFICATION_DEDUP_WINDOW_SECONDS)).isoformat(timespec="seconds")
    con.execute("DELETE FROM notification_dedup WHERE created_at<?", (cutoff,))
    if db.one(con, "SELECT 1 FROM notification_dedup WHERE key=?", (key,)):
        return False
    con.execute("INSERT INTO notification_dedup(key,created_at) VALUES(?,?)", (key, db.now()))
    return True


def _flood_allows(con, incident_id: int | None) -> bool:
    if not incident_id:
        return True
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat(timespec="seconds")
    row = db.one(con, "SELECT COUNT(*) AS n FROM notifications WHERE ts>=? AND ref_id=?",
                 (cutoff, str(incident_id)))
    return int((row or {}).get("n") or 0) < config.NOTIFICATION_MAX_PER_INCIDENT_PER_HOUR


def _user_id(con, username: str) -> int | None:
    row = db.one(con, "SELECT id FROM users WHERE username=? COLLATE NOCASE", (str(username),))
    return int(row["id"]) if row else None


def _rules_for(con, event_type: str, priority_code: str) -> list[dict]:
    rows = db.rows(con, "SELECT * FROM notification_rules WHERE active=1 AND event_type=?", (event_type,))
    return [row for row in rows if not row.get("priority_code") or row["priority_code"] == priority_code]


def notify(con, event_type: str, title: str, body: str = "", recipient: str = "all",
           priority: str = "info", ref_type: str = "", ref_id: str = "",
           priority_code: str = "", incident_id: int | None = None,
           channels: list[str] | None = None, actor: str = "system") -> dict:
    """Erzeugt eine deduplizierte Benachrichtigung inklusive Zustellprotokoll."""
    if event_type not in EVENT_TYPES:
        raise ValueError("Unbekannter Benachrichtigungstyp")
    key = f"{event_type}|{str(recipient)[:120]}|{str(ref_id)[:120]}|{priority_code or priority}"
    if not _dedup_allows(con, key) or not _flood_allows(con, incident_id):
        return {"created": False, "reason": "duplicate_or_flood", "key": key}

    uid = _user_id(con, recipient) if recipient and recipient != "all" else None
    settings = _settings(con, uid) if uid else {"in_app": 1, "email": 0, "channels": '["in_app"]'}
    rules = _rules_for(con, event_type, priority_code)
    selected = set(channels or [])
    if not selected:
        for rule in rules:
            try:
                import json
                rule_channels = json.loads(str(rule.get("channels") or "[]"))
            except ValueError:
                rule_channels = ["in_app"]
            if isinstance(rule_channels, list):
                selected.update(c for c in rule_channels if c in {"in_app", "email"})
    if not selected:
        selected = {"in_app"}
    if uid and not settings.get("in_app"):
        selected.discard("in_app")
    if uid and not settings.get("email"):
        selected.discard("email")
    if "in_app" not in selected and "email" not in selected:
        return {"created": False, "reason": "user_settings", "key": key}

    notification_id = notifications.create(
        con, title, body, recipient=recipient, priority=priority,
        ref_type=ref_type or event_type, ref_id=str(ref_id)[:80])
    now = db.now()
    for channel in sorted(selected):
        status = "delivered" if channel == "in_app" else "pending"
        con.execute(
            "INSERT INTO notification_deliveries(notification_id,channel,recipient,status,attempts,"
            "created_at,delivered_at) VALUES(?,?,?,?,?,?,?)",
            (notification_id, channel, str(recipient)[:120], status,
             1 if channel == "in_app" else 0, now, now if channel == "in_app" else None))
    bridge.publish_sync({"kind": "notification", "event_type": event_type,
                         "title": str(title)[:200], "priority": priority,
                         "ref_type": ref_type, "ref_id": str(ref_id)[:80],
                         "recipient": str(recipient)[:120], "ts": now})
    return {"created": True, "id": notification_id, "channels": sorted(selected), "key": key}


def mentions(con, text: str, incident_id: int, actor: str = "system") -> list[str]:
    """Benachrichtigt erwähnte, tatsächlich vorhandene Benutzer."""
    sent = []
    for name in dict.fromkeys(MENTION.findall(str(text or ""))):
        row = db.one(con, "SELECT username FROM users WHERE username=? COLLATE NOCASE", (name,))
        if not row or row["username"].lower() == str(actor).lower():
            continue
        result = notify(con, "comment_mention", f"Erwähnung in Incident {incident_id}",
                        str(text)[:800], recipient=row["username"], priority="medium",
                        ref_type="incident", ref_id=str(incident_id), incident_id=incident_id,
                        actor=actor)
        if result.get("created"):
            sent.append(row["username"])
    return sent


def deliver_pending() -> dict:
    """Zustellung ausstehender E-Mail-Benachrichtigungen (außerhalb der DB-Transaktion)."""
    result = {"sent": 0, "failed": 0}
    if not config.NOTIFICATION_EMAIL_ENABLED or not config.SMTP_HOST:
        return result
    with db.session(write=True) as con:
        pending = db.rows(con, "SELECT d.id,d.recipient,n.title,n.body FROM notification_deliveries d "
                               "JOIN notifications n ON n.id=d.notification_id "
                               "WHERE d.channel='email' AND d.status='pending' ORDER BY d.id LIMIT 50")
        for item in pending:
            error = ""
            try:
                message = EmailMessage()
                message["Subject"] = f"SOC: {item['title']}"
                message["From"] = config.SMTP_FROM
                message["To"] = item["recipient"] or config.SMTP_FROM
                message.set_content(item["body"] or item["title"])
                with smtplib.SMTP(config.SMTP_HOST, config.SMTP_PORT,
                                  timeout=config.SMTP_TIMEOUT_SECONDS) as smtp:
                    if config.SMTP_STARTTLS:
                        smtp.starttls()
                    if config.SMTP_USER:
                        smtp.login(config.SMTP_USER, config.SMTP_PASSWORD)
                    smtp.send_message(message)
                con.execute("UPDATE notification_deliveries SET status='delivered',attempts=attempts+1,"
                            "delivered_at=? WHERE id=?", (db.now(), item["id"]))
                result["sent"] += 1
            except Exception as exc:  # Zustellfehler werden protokolliert, nie verschwiegen.
                error = str(exc)[:500]
                con.execute("UPDATE notification_deliveries SET status='failed',attempts=attempts+1,"
                            "error=? WHERE id=?", (error, item["id"]))
                result["failed"] += 1
    return result
