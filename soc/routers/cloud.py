"""P22 – Cloud Security & Cloud Infrastructure Protection API.

Cloud-Connectoren werden nur vorbereitet und bleiben unverifiziert. Inventare sind
nicht vertrauenswürdige lokale Eingaben. Alle Mutationen benötigen eine Begründung
und werden im zentralen ``audit_log`` sowie in ``p22_audit_events`` protokolliert.
Kritische Response-Aktionen sind Dry-Runs mit zwei unabhängigen Freigaben.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field

from .. import cloud_intel, db, security
from ..api_helpers import actor, fail, integer

router = APIRouter(prefix="/api/cloud", tags=["cloud-security"])


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ReasonModel(StrictModel):
    reason: str = Field(min_length=1, max_length=500)


class ConnectorModel(StrictModel):
    provider: str = Field(min_length=1, max_length=40)
    account_ref: str = Field(min_length=1, max_length=200)
    auth_mode: str = Field(default="unbekannt", max_length=80)
    credential_ref: str = Field(default="", max_length=500)
    endpoint_hint: str = Field(default="", max_length=200)
    reason: str = Field(min_length=1, max_length=500)


class InventoryModel(StrictModel):
    source: str = Field(default="manual", max_length=60)
    source_ref: str = Field(default="", max_length=200)
    document: dict = Field(default_factory=dict)
    reason: str = Field(min_length=1, max_length=500)


class SettingsModel(StrictModel):
    updates: dict[str, int]
    reason: str = Field(min_length=1, max_length=500)


class FindingModel(StrictModel):
    status: str = Field(min_length=1, max_length=40)
    reason: str = Field(min_length=1, max_length=500)


class ResponseModel(StrictModel):
    resource_uid: str = Field(min_length=1, max_length=120)
    kind: str = Field(min_length=1, max_length=60)
    target: str = Field(default="", max_length=250)
    dry_run: bool = True
    reason: str = Field(min_length=1, max_length=500)


class FormatModel(StrictModel):
    format: str = Field(default="json", max_length=10)
    reason: str = Field(min_length=1, max_length=500)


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


def view_permission(current: dict = Depends(security.require("cloud.view"))) -> dict:
    return current


@router.get("/overview")
def overview(current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.overview(con)


@router.get("/connectors")
def connectors(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.connectors(con, integer(limit, "limit", 1, 500))


@router.post("/connectors")
def prepare_connector(data: ConnectorModel, request: Request,
                      current: dict = Depends(security.require("cloud.connector.prepare"))):
    with db.session(write=True) as con:
        return _run(cloud_intel.prepare_connector, data.provider, data.account_ref, data.auth_mode,
                    data.credential_ref, data.endpoint_hint, data.reason,
                    user=current, request=request, con=con)


@router.get("/inventories")
def inventories(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.inventories(con, integer(limit, "limit", 1, 500))


@router.post("/inventories")
def import_inventory(data: InventoryModel, request: Request,
                     current: dict = Depends(security.require("cloud.inventory.import"))):
    with db.session(write=True) as con:
        return _run(cloud_intel.import_inventory, data.source, data.source_ref, data.document,
                    data.reason, user=current, request=request, con=con)


@router.get("/resources")
def resources(q: str = "", min_risk: int = 0, provider: str = "", limit: int = 200, offset: int = 0,
              current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.resources(con, q[:200], integer(min_risk, "min_risk", 0, 100),
                                     provider[:40], integer(limit, "limit", 1, 500),
                                     integer(offset, "offset", 0, 100000))


@router.get("/resources/{resource_uid}")
def resource_detail(resource_uid: str, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(cloud_intel.resource_detail, resource_uid, con=con)


@router.post("/resources/{resource_uid}/report")
def report(resource_uid: str, data: FormatModel, request: Request,
           current: dict = Depends(security.require("cloud.export"))):
    with db.session(write=True) as con:
        content, media = _run(cloud_intel.report, resource_uid, data.format, user=current,
                              request=request, con=con, reason=data.reason)
    media_type = "application/json" if media == "application/json" else "text/csv; charset=utf-8"
    return Response(content=content.encode("utf-8"), media_type=media_type,
                    headers={"Content-Disposition": 'attachment; filename="PHASE22-cloud-report.' +
                             ("json" if media == "application/json" else "csv") + '"'})


@router.post("/refresh")
def refresh(data: ReasonModel, request: Request,
            current: dict = Depends(security.require("cloud.analyze"))):
    with db.session(write=True) as con:
        return _run(cloud_intel.refresh, data.reason, user=current, request=request, con=con)


@router.get("/services")
def services(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.services(con, integer(limit, "limit", 1, 500))


@router.get("/identities")
def identities(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.cloud_identities(con, integer(limit, "limit", 1, 500))


@router.get("/permissions")
def permissions(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.permissions(con, integer(limit, "limit", 1, 500))


@router.get("/networks")
def networks(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.networks(con, integer(limit, "limit", 1, 500))


@router.get("/storages")
def storages(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.storages(con, integer(limit, "limit", 1, 500))


@router.get("/encryption")
def encryption(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.encryption(con, integer(limit, "limit", 1, 500))


@router.get("/secrets")
def secrets(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.secrets(con, integer(limit, "limit", 1, 500))


@router.get("/configs")
def configs(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.configs(con, integer(limit, "limit", 1, 500))


@router.get("/compliance")
def compliance(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.compliance(con, integer(limit, "limit", 1, 500))


@router.get("/vulnerabilities")
def vulnerabilities(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.vulnerabilities(con, integer(limit, "limit", 1, 500))


@router.get("/threat-intel")
def threat_intel(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.threat_intel(con, integer(limit, "limit", 1, 500))


@router.get("/assets")
def assets(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.assets(con, integer(limit, "limit", 1, 500))


@router.get("/risk")
def risk(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.risk(con, integer(limit, "limit", 1, 500))


@router.get("/events")
def events(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.events(con, integer(limit, "limit", 1, 500))


@router.get("/detection")
def detection(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.detection_view(con, integer(limit, "limit", 1, 500))


@router.get("/findings")
def findings(status: str = "", severity: str = "", limit: int = 200,
             current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.findings(con, status[:40], severity[:40], integer(limit, "limit", 1, 500))


@router.patch("/findings/{finding_uid}")
def resolve_finding(finding_uid: str, data: FindingModel, request: Request,
                    current: dict = Depends(security.require("cloud.analyze"))):
    with db.session(write=True) as con:
        return _run(cloud_intel.resolve_finding, finding_uid, data.status, data.reason,
                    user=current, request=request, con=con)


@router.get("/response-actions")
def response_actions(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.response_actions(con, integer(limit, "limit", 1, 500))


@router.post("/response-actions")
def create_response(data: ResponseModel, request: Request,
                    current: dict = Depends(security.require("cloud.response.manage"))):
    if not data.dry_run:
        fail(400, "P22 führt keine produktiven Cloud-Änderungen aus; nur Dry-Run und Vier-Augen-Freigabe")
    with db.session(write=True) as con:
        return _run(cloud_intel.create_response, data.resource_uid, data.kind, data.target, True,
                    data.reason, user=current, request=request, con=con)


@router.post("/response-actions/{action_uid}/approve")
def approve_response(action_uid: str, data: ReasonModel, request: Request,
                     current: dict = Depends(security.require("cloud.response.approve"))):
    with db.session(write=True) as con:
        return _run(cloud_intel.approve_response, action_uid, data.reason,
                    user=current, request=request, con=con)


@router.get("/audit")
def audit(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.audit_events(con, integer(limit, "limit", 1, 500))


@router.get("/settings")
def get_settings(current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.settings(con)


@router.post("/settings")
def update_settings(data: SettingsModel, request: Request,
                    current: dict = Depends(security.require("cloud.settings.manage"))):
    with db.session(write=True) as con:
        return _run(cloud_intel.update_settings, data.updates, user=current,
                    request=request, con=con, reason=data.reason)
