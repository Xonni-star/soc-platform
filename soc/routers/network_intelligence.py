"""P23 – Network Intelligence & Network Security Operations API.

55 eindeutige Pfade unter ``/api/network-intelligence``. Alle Endpunkte
benötigen Authentifizierung; lesende Endpunkte benötigen ``netintel.view``.
Mutationen benötigen eine nicht leere Begründung, ein passendes ``netintel.*``
Recht und werden auditiert. Keine externen Scans, keine Live-Feeds, keine
automatischen Firewall-Änderungen.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field

from .. import db, security
from ..api_helpers import actor, fail, integer

router = APIRouter(prefix="/api/network-intelligence", tags=["network-intelligence"])


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ReasonModel(StrictModel):
    reason: str = Field(min_length=1, max_length=500)


class EntityModel(StrictModel):
    data: dict[str, Any]
    reason: str = Field(min_length=1, max_length=500)


class UpdateModel(StrictModel):
    updates: dict[str, Any]
    reason: str = Field(min_length=1, max_length=500)


class SettingsModel(StrictModel):
    updates: dict[str, float | int | str]
    reason: str = Field(min_length=1, max_length=500)


class ConnectorModel(StrictModel):
    kind: str = Field(min_length=1, max_length=40)
    provider: str = Field(default="unbekannt", min_length=1, max_length=80)
    account_ref: str = Field(min_length=1, max_length=200)
    auth_mode: str = Field(default="unbekannt", max_length=80)
    endpoint_hint: str = Field(default="", max_length=200)
    reason: str = Field(min_length=1, max_length=500)


class ApprovalCreateModel(StrictModel):
    data: dict[str, Any] = Field(default_factory=dict)
    reason: str = Field(min_length=1, max_length=500)


class ApprovalModel(StrictModel):
    approval_uid: str = Field(min_length=1, max_length=200)
    reason: str = Field(min_length=1, max_length=500)


class ReportGenerateModel(StrictModel):
    report_type: str = Field(min_length=1, max_length=80)
    format: str = Field(default="json", max_length=10)
    period_from: str = Field(default="", max_length=40)
    period_to: str = Field(default="", max_length=40)
    reason: str = Field(min_length=1, max_length=500)


def _limit(value) -> int:
    try:
        raw = int(value)
    except (TypeError, ValueError):
        fail(400, "Ungültiger Limit-Wert")
    if raw < 1 or raw > 500:
        fail(400, "limit muss zwischen 1 und 500 liegen")
    return integer(raw, "limit", 1, 500)


def _service():
    try:
        from .. import netintel as service
    except ImportError as exc:
        fail(500, f"P23-Service nicht verfügbar: {exc}")
    return service


def _svc(*names: str):
    service = _service()
    for name in names:
        fn = getattr(service, name, None)
        if callable(fn):
            return fn
    fail(500, "P23-Service nicht verfügbar")


def _run(fn, *args, user: dict, request: Request, con, **kwargs):
    who, ip = actor(user, request)
    try:
        return fn(con, *args, actor=who, client_ip=ip, actor_id=user.get("user_id"), **kwargs)
    except LookupError as exc:
        fail(404, str(exc))
    except ValueError as exc:
        fail(400, str(exc))


def _lookup(fn, *args, con, **kwargs):
    try:
        return fn(con, *args, **kwargs)
    except LookupError as exc:
        fail(404, str(exc))
    except ValueError as exc:
        fail(400, str(exc))


_TABLE_PERMISSIONS = {
    "p23_settings": "netintel.firewall.manage",
    "p23_audit": "netintel.view",
    "p23_assets": "netintel.asset.manage",
    "p23_interfaces": "netintel.asset.manage",
    "p23_subnets": "netintel.topology.manage",
    "p23_vlans": "netintel.topology.manage",
    "p23_locations": "netintel.topology.manage",
    "p23_topology_links": "netintel.topology.manage",
    "p23_traffic_flows": "netintel.traffic.manage",
    "p23_dns_observations": "netintel.traffic.manage",
    "p23_http_observations": "netintel.traffic.manage",
    "p23_firewalls": "netintel.firewall.manage",
    "p23_firewall_rules": "netintel.firewall.manage",
    "p23_firewall_changes": "netintel.firewall.manage",
    "p23_firewall_conflicts": "netintel.firewall.manage",
    "p23_detections": "netintel.detection.manage",
    "p23_cases": "netintel.detection.manage",
    "p23_reports": "netintel.report.manage",
    "p23_export_audit": "netintel.report.manage",
    "p23_connectors": "netintel.firewall.manage",
    "p23_approvals": "netintel.firewall.manage",
}


def view_permission(current: dict = Depends(security.require("netintel.view"))) -> dict:
    return current


def entity_permission(table: str, current: dict = Depends(security.current_user)) -> dict:
    permission = _TABLE_PERMISSIONS.get(table)
    if permission is None:
        fail(400, "Ungültige Entität")
    if permission != "netintel.view" and not security.has_permission(current, permission):
        fail(403, f"Berechtigung '{permission}' fehlt")
    if permission == "netintel.view" and not security.has_permission(current, "netintel.view"):
        fail(403, "Berechtigung 'netintel.view' fehlt")
    return current


def _entities(table: str, limit: int, con) -> dict:
    if table not in _service().P23_TABLES:
        fail(400, "Ungültige Entität")
    return _lookup(_svc("entities"), table, _limit(limit), con=con)


def _create_entity(table: str, data: dict, reason: str, *, user: dict, request: Request, con) -> dict:
    if table not in _service().ENTITY_SPECS or table not in _TABLE_PERMISSIONS:
        fail(400, "Ungültige Entität")
    return _run(_svc("create_entity"), table, data, reason, user=user, request=request, con=con)


# 1
@router.get("/overview")
def overview(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("overview"), con=con)


# 2
@router.get("/settings")
def get_settings(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("settings"), con=con)


# 3
@router.post("/settings")
def update_settings(data: SettingsModel, request: Request,
                    current: dict = Depends(security.require("netintel.firewall.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("update_settings"), data.updates, data.reason,
                    user=current, request=request, con=con)


# 4
@router.get("/audit")
def audit(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("audit_events"), _limit(limit), con=con)


# 5
@router.get("/health")
def health(current: dict = Depends(view_permission)):
    with db.session() as con:
        ov = _lookup(_svc("overview"), con=con)
        return {"status": "ok", "p23_tables": ov["p23_tables"], "counts": ov["counts"],
                "hard_disabled_flags": ov["hard_disabled_flags"]}


# 6
@router.get("/assets")
def assets(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p23_assets", limit, con=con)


# 7
@router.post("/assets")
def create_asset(data: EntityModel, request: Request,
                 current: dict = Depends(security.require("netintel.asset.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p23_assets", data.data, data.reason, user=current, request=request, con=con)


# 8
@router.get("/assets/{asset_uid}")
def get_asset(asset_uid: str, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("get_entity"), "p23_assets", asset_uid, con=con)


# 9
@router.patch("/assets/{asset_uid}")
def update_asset(asset_uid: str, data: UpdateModel, request: Request,
                 current: dict = Depends(security.require("netintel.asset.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("update_entity"), "p23_assets", asset_uid, data.updates, data.reason,
                    user=current, request=request, con=con)


# 10
@router.get("/interfaces")
def interfaces(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p23_interfaces", limit, con=con)


# 11
@router.post("/interfaces")
def create_interface(data: EntityModel, request: Request,
                     current: dict = Depends(security.require("netintel.asset.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p23_interfaces", data.data, data.reason, user=current, request=request, con=con)


# 12
@router.get("/subnets")
def subnets(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p23_subnets", limit, con=con)


# 13
@router.post("/subnets")
def create_subnet(data: EntityModel, request: Request,
                  current: dict = Depends(security.require("netintel.topology.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p23_subnets", data.data, data.reason, user=current, request=request, con=con)


# 14
@router.get("/vlans")
def vlans(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p23_vlans", limit, con=con)


# 15
@router.post("/vlans")
def create_vlan(data: EntityModel, request: Request,
                current: dict = Depends(security.require("netintel.topology.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p23_vlans", data.data, data.reason, user=current, request=request, con=con)


# 16
@router.get("/locations")
def locations(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p23_locations", limit, con=con)


# 17
@router.post("/locations")
def create_location(data: EntityModel, request: Request,
                    current: dict = Depends(security.require("netintel.topology.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p23_locations", data.data, data.reason, user=current, request=request, con=con)


# 18
@router.get("/topology")
def topology(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        assets = _entities("p23_assets", limit, con=con)
        links = _entities("p23_topology_links", limit, con=con)
        return {"assets": assets["items"], "links": links["items"],
                "note": "Topologie basiert ausschließlich auf lokalen P23-Daten."}


# 19
@router.get("/topology/links")
def topology_links(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p23_topology_links", limit, con=con)


# 20
@router.post("/topology/links")
def create_topology_link(data: EntityModel, request: Request,
                         current: dict = Depends(security.require("netintel.topology.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p23_topology_links", data.data, data.reason, user=current, request=request, con=con)


# 21
@router.get("/traffic/flows")
def traffic_flows(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p23_traffic_flows", limit, con=con)


# 22
@router.post("/traffic/flows")
def create_traffic_flow(data: EntityModel, request: Request,
                        current: dict = Depends(security.require("netintel.traffic.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p23_traffic_flows", data.data, data.reason, user=current, request=request, con=con)


# 23
@router.get("/traffic/summary")
def traffic_summary(current: dict = Depends(view_permission)):
    with db.session() as con:
        flows = _entities("p23_traffic_flows", 500, con=con)["items"]
        total_bytes = sum(int(f.get("bytes") or 0) for f in flows)
        return {"flows": len(flows), "bytes": total_bytes,
                "value": total_bytes if flows else None,
                "value_kind": "measured" if flows else "missing",
                "data_available": 1 if flows else 0,
                "limitations": [] if flows else ["Keine Traffic-Flows erfasst"]}


# 24
@router.get("/dns")
def dns_observations(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p23_dns_observations", limit, con=con)


# 25
@router.post("/dns")
def create_dns_observation(data: EntityModel, request: Request,
                           current: dict = Depends(security.require("netintel.traffic.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p23_dns_observations", data.data, data.reason, user=current, request=request, con=con)


# 26
@router.get("/http")
def http_observations(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p23_http_observations", limit, con=con)


# 27
@router.post("/http")
def create_http_observation(data: EntityModel, request: Request,
                            current: dict = Depends(security.require("netintel.traffic.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p23_http_observations", data.data, data.reason, user=current, request=request, con=con)


# 28
@router.get("/firewalls")
def firewalls(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p23_firewalls", limit, con=con)


# 29
@router.post("/firewalls")
def create_firewall(data: EntityModel, request: Request,
                    current: dict = Depends(security.require("netintel.firewall.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p23_firewalls", data.data, data.reason, user=current, request=request, con=con)


# 30
@router.get("/firewalls/{firewall_uid}")
def get_firewall(firewall_uid: str, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("get_entity"), "p23_firewalls", firewall_uid, con=con)


# 31
@router.get("/firewall-rules")
def firewall_rules(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p23_firewall_rules", limit, con=con)


# 32
@router.post("/firewall-rules")
def create_firewall_rule(data: EntityModel, request: Request,
                         current: dict = Depends(security.require("netintel.firewall.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p23_firewall_rules", data.data, data.reason, user=current, request=request, con=con)


# 33
@router.get("/firewall-rules/{rule_uid}")
def get_firewall_rule(rule_uid: str, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("get_entity"), "p23_firewall_rules", rule_uid, con=con)


# 34
@router.patch("/firewall-rules/{rule_uid}")
def update_firewall_rule(rule_uid: str, data: UpdateModel, request: Request,
                         current: dict = Depends(security.require("netintel.firewall.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("update_entity"), "p23_firewall_rules", rule_uid, data.updates, data.reason,
                    user=current, request=request, con=con)


# 35
@router.get("/firewall-changes")
def firewall_changes(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p23_firewall_changes", limit, con=con)


# 36
@router.post("/firewall-changes")
def create_firewall_change(data: EntityModel, request: Request,
                           current: dict = Depends(security.require("netintel.firewall.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p23_firewall_changes", data.data, data.reason, user=current, request=request, con=con)


# 37
@router.get("/firewall-conflicts")
def firewall_conflicts(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p23_firewall_conflicts", limit, con=con)


# 38
@router.post("/firewall-conflicts")
def create_firewall_conflict(data: EntityModel, request: Request,
                             current: dict = Depends(security.require("netintel.firewall.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p23_firewall_conflicts", data.data, data.reason, user=current, request=request, con=con)


# 39
@router.get("/detections")
def detections(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p23_detections", limit, con=con)


# 40
@router.post("/detections")
def create_detection(data: EntityModel, request: Request,
                     current: dict = Depends(security.require("netintel.detection.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p23_detections", data.data, data.reason, user=current, request=request, con=con)


# 41
@router.get("/detections/{detection_uid}")
def get_detection(detection_uid: str, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("get_entity"), "p23_detections", detection_uid, con=con)


# 42
@router.post("/detections/run")
def run_detections(data: ReasonModel, request: Request,
                   current: dict = Depends(security.require("netintel.detection.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("run_detections"), data.reason, user=current, request=request, con=con)


# 43
@router.get("/cases")
def cases(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p23_cases", limit, con=con)


# 44
@router.post("/cases")
def create_case(data: EntityModel, request: Request,
                current: dict = Depends(security.require("netintel.detection.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p23_cases", data.data, data.reason, user=current, request=request, con=con)


# 45
@router.get("/cases/{case_uid}")
def get_case(case_uid: str, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("get_entity"), "p23_cases", case_uid, con=con)


# 46
@router.patch("/cases/{case_uid}")
def update_case(case_uid: str, data: UpdateModel, request: Request,
                current: dict = Depends(security.require("netintel.detection.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("update_entity"), "p23_cases", case_uid, data.updates, data.reason,
                    user=current, request=request, con=con)


# 47
@router.get("/connectors")
def connectors(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("connectors"), _limit(limit), con=con)


# 48
@router.post("/connectors")
def create_connector(data: ConnectorModel, request: Request,
                     current: dict = Depends(security.require("netintel.firewall.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("prepare_connector"), data.kind, data.provider, data.account_ref,
                    data.auth_mode, data.endpoint_hint, data.reason,
                    user=current, request=request, con=con)


# 49
@router.post("/connectors/{connector_uid}/test")
def test_connector(connector_uid: str, data: ReasonModel, request: Request,
                   current: dict = Depends(security.require("netintel.firewall.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("test_connector"), connector_uid, data.reason,
                    user=current, request=request, con=con)


# 50
@router.get("/approvals")
def approvals(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("approvals"), _limit(limit), con=con)


# 51
@router.post("/approvals")
def create_approval(data: ApprovalCreateModel, request: Request,
                    current: dict = Depends(security.require("netintel.firewall.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("create_approval"), data.data, data.reason,
                    user=current, request=request, con=con)


# 52
@router.post("/approvals/{approval_uid}/approve")
def approve(approval_uid: str, data: ReasonModel, request: Request,
            current: dict = Depends(security.require("netintel.firewall.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("approve"), approval_uid, data.reason,
                    user=current, request=request, con=con)


# 53
@router.get("/reports/catalog")
def report_catalog(current: dict = Depends(view_permission)):
    return _svc("report_catalog")()


# 54
@router.get("/reports")
def reports(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("reports"), _limit(limit), con=con)


# 55
@router.post("/reports/generate")
def generate_report(data: ReportGenerateModel, request: Request,
                    current: dict = Depends(security.require("netintel.report.manage"))):
    with db.session(write=True) as con:
        content, media, report_uid = _run(
            _svc("generate_report"), data.report_type, data.format, data.period_from,
            data.period_to, data.reason, user=current, request=request, con=con)
    extension = str(data.format or "json").lower()
    uid = str(report_uid).replace('"', "").replace("\r", "").replace("\n", "")
    return Response(content=content, media_type=media or "application/json",
                    headers={
                        "Content-Disposition": f'attachment; filename="{uid}.{extension}"',
                        "X-Report-Uid": uid,
                    })

# 56
@router.get("/export-audit")
def export_audit(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("export_audit"), _limit(limit), con=con)
# 56b
@router.get("/correlations")
def correlations(current: dict = Depends(view_permission)):
    with db.session() as con:
        alerts = db.rows(con, "SELECT id,alert_uid,title,severity,status FROM alerts ORDER BY id DESC LIMIT 50") if db.one(con, "SELECT name FROM sqlite_master WHERE type='table' AND name='alerts'") else []
        incidents = db.rows(con, "SELECT id,incident_uid,title,severity,status FROM incidents ORDER BY id DESC LIMIT 50") if db.one(con, "SELECT name FROM sqlite_master WHERE type='table' AND name='incidents'") else []
        detections = db.rows(con, "SELECT detection_uid,title,severity,status,detection_type FROM p23_detections ORDER BY id DESC LIMIT 50")
        return {"alerts": [dict(r) for r in alerts], "incidents": [dict(r) for r in incidents],
                "detections": [dict(r) for r in detections],
                "note": "Nur lesende Referenzen; keine automatischen Sanktionen."}
