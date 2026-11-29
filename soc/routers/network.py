"""Network Security: Geräte, Verbindungen, Topologie und Firewall-Regeln."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request, status as http_status
from pydantic import BaseModel

from .. import db, security
from ..api_helpers import actor, fail, integer

router = APIRouter(prefix="/api/network", tags=["network"])


class AssetData(BaseModel):
    id: str
    name: str
    type: str
    os: str = ""
    ip: str = ""
    location: str = ""
    owner: str = ""
    criticality: str = "medium"


class RuleData(BaseModel):
    direction: str = "in"
    action: str = "deny"
    src: str
    dst: str = ""
    port: str = ""
    comment: str = ""


@router.get("/devices")
def devices(user: dict = Depends(security.require("network.read"))):
    with db.session() as con:
        return {"items": db.rows(con, "SELECT * FROM assets WHERE type IN "
                                       "('router','switch','firewall','server') ORDER BY name")}


@router.post("/devices", status_code=http_status.HTTP_201_CREATED)
def add_device(data: AssetData, request: Request, user: dict = Depends(security.require("network.write"))):
    who, ip = actor(user, request)
    with db.session(write=True) as con:
        con.execute("INSERT INTO assets(id,name,type,os,ip,location,owner,criticality,status,is_demo) "
                    "VALUES(?,?,?,?,?,?,?,?,'unknown',0) "
                    "ON CONFLICT(id) DO UPDATE SET name=excluded.name,type=excluded.type,os=excluded.os,"
                    "ip=excluded.ip,location=excluded.location,owner=excluded.owner,"
                    "criticality=excluded.criticality",
                    (data.id.strip(), data.name[:120], data.type[:40], data.os[:80], data.ip[:60],
                     data.location[:120], data.owner[:120], data.criticality[:20]))
        db.audit(con, who, "network_device_added", "assets", data.id, data.name[:100], user["user_id"], ip)
    return {"ok": True}


@router.get("/connections")
def connections(limit: int = 200, user: dict = Depends(security.require("network.read"))):
    with db.session() as con:
        rows = db.rows(con, "SELECT * FROM network_connections ORDER BY id DESC LIMIT ?",
                       (integer(limit, 200, 1, 1000),))
    return {"items": rows}


@router.get("/topology")
def topology(user: dict = Depends(security.require("network.read"))):
    with db.session() as con:
        nodes = db.rows(con, "SELECT id,name,type,ip,status,criticality FROM assets ORDER BY name")
        links = db.rows(con, "SELECT src_ip,dst_ip,dst_port,protocol,SUM(bytes) AS bytes,MAX(suspicious) AS suspicious,"
                             "COUNT(*) AS n FROM network_connections GROUP BY src_ip,dst_ip,dst_port "
                             "ORDER BY n DESC LIMIT 40")
    addresses = {}
    for node in nodes:
        if node["ip"]:
            addresses[node["ip"]] = node["id"]
    for link in links:
        link["src_node"] = addresses.get(link["src_ip"], "")
        link["dst_node"] = addresses.get(link["dst_ip"], "")
    return {"nodes": nodes, "links": links,
            "note": "Topologie basiert ausschließlich auf registrierten Assets und erfassten Verbindungen."}


@router.get("/firewall/rules")
def firewall_rules(user: dict = Depends(security.require("network.read"))):
    with db.session() as con:
        return {"items": db.rows(con, "SELECT * FROM firewall_rules ORDER BY id DESC")}


@router.post("/firewall/rules", status_code=http_status.HTTP_201_CREATED)
def add_rule(data: RuleData, request: Request, user: dict = Depends(security.require("network.write"))):
    who, ip = actor(user, request)
    if data.action not in ("deny", "allow"):
        fail(http_status.HTTP_400_BAD_REQUEST, "Ungültige Aktion")
    if not data.src.strip():
        fail(http_status.HTTP_400_BAD_REQUEST, "Quelle erforderlich")
    with db.session(write=True) as con:
        con.execute("INSERT INTO firewall_rules(ts,direction,action,src,dst,port,comment,created_by,applied) "
                    "VALUES(?,?,?,?,?,?,?,?,0)",
                    (db.now(), data.direction[:10], data.action, data.src[:120], data.dst[:120],
                     data.port[:40], data.comment[:200], who))
        rid = con.execute("SELECT last_insert_rowid()").fetchone()[0]
        db.audit(con, who, "firewall_rule_proposed", "firewall_rules", rid,
                 "Regel vorgeschlagen – nicht angewendet", user["user_id"], ip, "warning")
    return {"ok": True, "id": rid, "applied": False,
            "message": "Regel vorgemerkt; explizite Freigabe erforderlich"}


@router.post("/firewall/rules/{rule_id}/apply")
def apply_rule(rule_id: int, request: Request, user: dict = Depends(security.require("admin.config"))):
    who, ip = actor(user, request)
    with db.session(write=True) as con:
        row = db.one(con, "SELECT * FROM firewall_rules WHERE id=?", (rule_id,))
        if not row:
            fail(http_status.HTTP_404_NOT_FOUND, "Regel nicht gefunden")
        con.execute("UPDATE firewall_rules SET applied=1, approved_by=? WHERE id=?", (who, rule_id))
        db.audit(con, who, "firewall_rule_approved", "firewall_rules", rule_id,
                 "Freigabe erteilt – Umsetzung erfolgt außerhalb der Plattform", user["user_id"], ip, "warning")
    return {"ok": True, "applied": True,
            "message": "Freigabe protokolliert; die SOC-Plattform verändert keine externe Firewall."}


@router.get("/p23/overview")
def p23_overview(user: dict = Depends(security.require("network.read"))):
    """Read-only P23 reference for the legacy network view; additive compatibility endpoint."""
    try:
        from .. import netintel
    except Exception:
        return {"available": False, "note": "P23-Modul nicht verfügbar"}
    with db.session() as con:
        try:
            overview = netintel.overview(con)
        except Exception as exc:
            return {"available": False, "note": f"P23-Überblick nicht verfügbar: {exc}"}
    return {"available": True, "overview": overview}
