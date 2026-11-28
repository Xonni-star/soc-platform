"""Zentrale Benachrichtigungen aus echten SOC-Ereignissen.

Alle Einträge entstehen in derselben Transaktion wie das auslösende Ereignis.
Der Lesestatus bleibt bewusst pro Benutzer in ``notification_reads``.
"""
from __future__ import annotations

from . import db

PRIORITIES = ("critical", "high", "medium", "low", "info")


def create(con, title: str, body: str = "", recipient: str = "all",
           priority: str = "info", ref_type: str = "", ref_id="") -> int:
    """Legt eine Benachrichtigung an und liefert ihre ID."""
    level = str(priority or "info").lower()
    if level not in PRIORITIES:
        level = "info"
    cur = con.execute(
        "INSERT INTO notifications(ts,recipient,title,body,priority,ref_type,ref_id) "
        "VALUES(?,?,?,?,?,?,?)",
        (db.now(), str(recipient or "all")[:120], str(title)[:200], str(body)[:1000],
         level, str(ref_type or "")[:40], str(ref_id or "")[:80]))
    return cur.lastrowid


def mark_read(con, notification_id: int, username: str) -> bool:
    """Markiert eine Benachrichtigung ausschließlich für den angegebenen Benutzer."""
    cur = con.execute(
        "INSERT OR REPLACE INTO notification_reads(notification_id,username,read_at) VALUES(?,?,?)",
        (notification_id, username, db.now()))
    return cur.rowcount > 0
