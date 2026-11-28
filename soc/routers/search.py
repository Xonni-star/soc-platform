"""Globale, berechtigungsbewusste Suche über vorhandene SOC-Daten.

Es wird keine zweite Datenhaltung aufgebaut: jede Gruppe kommt direkt aus
derselben SQLite-Datenbank und nur für Objekte, für die der Benutzer Rechte hat.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends

from .. import db, security
from ..api_helpers import integer

router = APIRouter(tags=["search"])


def _term(value: str) -> str:
    return "%" + value.strip()[:120] + "%"


def _item(row, title: str, meta: str, badge: str = "", ref: str = "", is_demo=None) -> dict:
    item = {"id": row.get("id", ""), "title": title, "meta": meta, "badge": badge, "ref": ref}
    if is_demo is not None:
        item["is_demo"] = bool(is_demo)
    return item


@router.get("/api/search")
def global_search(q: str = "", limit: int = 8, user: dict = Depends(security.current_user)):
    query = q.strip()
    role = user.get("role", "")
    cap = integer(limit, 8, 1, 25)
    if len(query) < 2:
        return {"query": query, "total": 0, "hint": "Mindestens zwei Zeichen eingeben.", "groups": []}

    like = _term(query)
    groups: list[dict] = []

    with db.session() as con:
        if security.has_permission(role, "events.read"):
            rows = db.rows(con,
                "SELECT id,event_uid,ts,severity,title,src_ip,dst_ip,event_type,is_demo FROM events "
                "WHERE title LIKE ? OR description LIKE ? OR src_ip LIKE ? OR dst_ip LIKE ? OR event_uid LIKE ? "
                "ORDER BY ts DESC, id DESC LIMIT ?", (like, like, like, like, like, cap))
            groups.append({"key": "events", "label": "Security Events", "view": "explorer",
                           "filter_key": "q",
                           "items": [_item(r, r["title"], f"{r['src_ip'] or '–'} → {r['dst_ip'] or '–'}",
                                           r["severity"], r["event_uid"], r["is_demo"]) for r in rows]})

        if security.has_permission(role, "alerts.read"):
            rows = db.rows(con,
                "SELECT id,alert_uid,severity,title,status,ts FROM alerts "
                "WHERE title LIKE ? OR description LIKE ? OR alert_uid LIKE ? "
                "ORDER BY ts DESC, id DESC LIMIT ?", (like, like, like, cap))
            groups.append({"key": "alerts", "label": "Alarme", "view": "alarms", "filter_key": "q",
                           "items": [_item(r, r["title"], r["status"], r["severity"], r["alert_uid"])
                                     for r in rows]})

        if security.has_permission(role, "incidents.read"):
            rows = db.rows(con,
                "SELECT id,incident_uid,title,severity,status,detected_at FROM incidents "
                "WHERE title LIKE ? OR description LIKE ? OR incident_uid LIKE ? OR systems LIKE ? OR ips LIKE ? "
                "ORDER BY detected_at DESC, id DESC LIMIT ?", (like, like, like, like, like, cap))
            groups.append({"key": "incidents", "label": "Incidents", "view": "incidents",
                           "filter_key": "inc_q",
                           "items": [_item(r, r["title"], r["status"], r["severity"], r["incident_uid"])
                                     for r in rows]})

        if security.has_permission(role, "intel.read"):
            rows = db.rows(con,
                "SELECT id,type,value,severity,source FROM iocs WHERE active=1 AND "
                "(value LIKE ? OR source LIKE ? OR tags LIKE ?) ORDER BY id DESC LIMIT ?",
                (like, like, like, cap))
            groups.append({"key": "iocs", "label": "Threat Intelligence", "view": "intel",
                           "filter_key": "",
                           "items": [_item(r, r["value"], r["type"] + " · " + (r["source"] or "ohne Quelle"),
                                           r["severity"], "") for r in rows]})
            rows = db.rows(con,
                "SELECT id,name,aliases,mitre FROM threat_actors "
                "WHERE name LIKE ? OR aliases LIKE ? OR mitre LIKE ? ORDER BY name LIMIT ?",
                (like, like, like, cap))
            if rows:
                groups.append({"key": "actors", "label": "Bedrohungsakteure", "view": "intel",
                               "filter_key": "",
                               "items": [_item(r, r["name"], r["aliases"] or r["mitre"] or "Akteur",
                                               "", r["mitre"]) for r in rows]})

        if security.has_permission(role, "endpoints.read"):
            rows = db.rows(con,
                "SELECT id,name,type,ip,status FROM assets "
                "WHERE name LIKE ? OR ip LIKE ? OR id LIKE ? ORDER BY name LIMIT ?",
                (like, like, like, cap))
            groups.append({"key": "assets", "label": "Endpoints & Systeme", "view": "endpoints",
                           "filter_key": "",
                           "items": [_item(r, r["name"], f"{r['type']} · {r['ip'] or '–'}",
                                           r["status"], r["id"]) for r in rows]})

        if security.has_permission(role, "analytics.read"):
            rows = db.rows(con,
                "SELECT id,name,type,status,last_success FROM data_sources "
                "WHERE name LIKE ? OR id LIKE ? OR type LIKE ? ORDER BY name LIMIT ?",
                (like, like, like, cap))
            groups.append({"key": "sources", "label": "Datenquellen", "view": "sources",
                           "filter_key": "",
                           "items": [_item(r, r["name"], r["type"], r["status"], r["id"])
                                     for r in rows]})

        if security.has_permission(role, "admin.users"):
            rows = db.rows(con,
                "SELECT id,username,full_name,role FROM users "
                "WHERE username LIKE ? OR full_name LIKE ? ORDER BY username LIMIT ?",
                (like, like, cap))
            groups.append({"key": "users", "label": "Benutzer", "view": "users", "filter_key": "",
                           "items": [_item(r, r["username"], r["full_name"] or r["role"], r["role"], "")
                                     for r in rows]})

    groups = [g for g in groups if g["items"]]
    return {"query": query, "total": sum(len(g["items"]) for g in groups), "groups": groups}
