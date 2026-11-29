"""P18: Asset Intelligence, CMDB und EASM – API mit serverseitigem RBAC."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field

from .. import asset_intel, db, security
from ..api_helpers import actor, fail, integer

router = APIRouter(prefix="/api/assets", tags=["asset-intelligence"])


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ReasonModel(StrictModel):
    reason: str = Field(default="", max_length=500)


class ItemData(StrictModel):
    name: str
    ci_type: str = "unknown"
    ip: str = ""
    environment: str = "unbekannt"
    owner: str = "unbekannt"
    criticality: str = "unknown"
    status: str = "unknown"
    attributes: dict = {}
    reason: str = Field(default="", max_length=500)


class UpdateData(StrictModel):
    updates: dict
    reason: str = Field(default="", max_length=500)


class RelationData(StrictModel):
    from_uid: str
    to_uid: str
    relation_type: str
    criticality: str = "unknown"
    description: str = ""
    reason: str = Field(default="", max_length=500)


class SourceData(StrictModel):
    name: str
    kind: str
    endpoint: str = ""
    reason: str = Field(default="", max_length=500)


class ImportData(StrictModel):
    records: list
    reason: str = Field(default="", max_length=500)


class FormatData(StrictModel):
    format: str = "json"
    reason: str = Field(default="", max_length=500)


class SettingsData(StrictModel):
    updates: dict
    reason: str = Field(default="", max_length=500)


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


@router.get("/overview")
def overview(current: dict = Depends(security.require("assets.view"))):
    with db.session() as con:
        return asset_intel.overview(con)


@router.get("/items")
def items(ci_type: str = "", status: str = "", q: str = "", limit: int = 100, offset: int = 0,
          current: dict = Depends(security.require("assets.view"))):
    with db.session() as con:
        return asset_intel.items(con, ci_type, status, q, integer(limit, "limit", 1, 500),
                                 integer(offset, "offset", 0, 100000))


@router.post("/items")
def create_item(data: ItemData, request: Request,
                current: dict = Depends(security.require("assets.ci.manage"))):
    with db.session(write=True) as con:
        return _run(asset_intel.create_item, data.name, data.ci_type, data.ip, data.environment,
                    data.owner, data.criticality, data.status, data.attributes,
                    user=current, request=request, con=con, reason=data.reason)


@router.get("/items/{ci_uid}")
def get_item(ci_uid: str, current: dict = Depends(security.require("assets.view"))):
    with db.session() as con:
        return _lookup(asset_intel.get_item, ci_uid, con=con)


@router.patch("/items/{ci_uid}")
def update_item(ci_uid: str, data: UpdateData, request: Request,
                current: dict = Depends(security.require("assets.ci.manage"))):
    with db.session(write=True) as con:
        return _run(asset_intel.update_item, ci_uid, data.updates,
                    user=current, request=request, con=con, reason=data.reason)


@router.post("/sync-assets")
def sync_assets(data: ReasonModel, request: Request,
                current: dict = Depends(security.require("assets.ci.manage"))):
    with db.session(write=True) as con:
        return _run(asset_intel.sync_assets, user=current, request=request,
                    con=con, reason=data.reason)


@router.get("/relations")
def relations(ci_uid: str = "", limit: int = 200,
              current: dict = Depends(security.require("assets.view"))):
    with db.session() as con:
        return asset_intel.relations(con, ci_uid, integer(limit, "limit", 1, 500))


@router.post("/relations")
def create_relation(data: RelationData, request: Request,
                    current: dict = Depends(security.require("assets.relation.manage"))):
    with db.session(write=True) as con:
        return _run(asset_intel.create_relation, data.from_uid, data.to_uid, data.relation_type,
                    data.criticality, data.description, user=current, request=request,
                    con=con, reason=data.reason)


@router.delete("/relations/{relation_uid}")
def delete_relation(relation_uid: str, data: ReasonModel, request: Request,
                    current: dict = Depends(security.require("assets.relation.manage"))):
    with db.session(write=True) as con:
        return _run(asset_intel.delete_relation, relation_uid, user=current, request=request,
                    con=con, reason=data.reason)


@router.get("/service-map")
def service_map(current: dict = Depends(security.require("assets.view"))):
    with db.session() as con:
        return asset_intel.service_map(con)


@router.get("/sources")
def sources(current: dict = Depends(security.require("assets.view"))):
    with db.session() as con:
        return asset_intel.sources(con)


@router.post("/sources")
def create_source(data: SourceData, request: Request,
                  current: dict = Depends(security.require("assets.discovery.manage"))):
    with db.session(write=True) as con:
        return _run(asset_intel.create_source, data.name, data.kind, data.endpoint,
                    user=current, request=request, con=con, reason=data.reason)


@router.get("/discovered")
def discovered(source_uid: str = "", limit: int = 100, offset: int = 0,
               current: dict = Depends(security.require("assets.view"))):
    with db.session() as con:
        return asset_intel.discovered(con, source_uid, integer(limit, "limit", 1, 500),
                                      integer(offset, "offset", 0, 100000))


@router.post("/sources/{source_uid}/import")
def import_records(source_uid: str, data: ImportData, request: Request,
                   current: dict = Depends(security.require("assets.discovery.manage"))):
    with db.session(write=True) as con:
        return _run(asset_intel.import_records, source_uid, data.records,
                    user=current, request=request, con=con, reason=data.reason)


@router.get("/scans")
def scans(limit: int = 100, current: dict = Depends(security.require("assets.view"))):
    with db.session() as con:
        return asset_intel.scans(con, integer(limit, "limit", 1, 500))


@router.post("/exposures/refresh")
def refresh_exposures(data: ReasonModel, request: Request,
                      current: dict = Depends(security.require("assets.reconcile"))):
    with db.session(write=True) as con:
        return _run(asset_intel.refresh_exposures, user=current, request=request,
                    con=con, reason=data.reason)


@router.get("/exposures")
def exposures(kind: str = "", limit: int = 200,
              current: dict = Depends(security.require("assets.view"))):
    with db.session() as con:
        return asset_intel.exposures(con, kind, integer(limit, "limit", 1, 500))


@router.post("/reconciliation")
def reconciliation(data: ReasonModel, request: Request,
                   current: dict = Depends(security.require("assets.reconcile"))):
    with db.session(write=True) as con:
        return _run(asset_intel.reconciliation, user=current, request=request,
                    con=con, reason=data.reason)


@router.get("/gaps")
def gaps(limit: int = 200, current: dict = Depends(security.require("assets.view"))):
    with db.session() as con:
        return asset_intel.gaps(con, integer(limit, "limit", 1, 500))


@router.post("/discovered/{discovery_uid}/adopt")
def adopt_discovery(discovery_uid: str, data: ReasonModel, request: Request,
                    current: dict = Depends(security.require("assets.reconcile"))):
    with db.session(write=True) as con:
        return _run(asset_intel.adopt_discovery, discovery_uid, user=current,
                    request=request, con=con, reason=data.reason)


@router.get("/vulnerabilities")
def vulnerabilities(limit: int = 200, current: dict = Depends(security.require("assets.view"))):
    with db.session() as con:
        return asset_intel.vulnerabilities_view(con, integer(limit, "limit", 1, 500))


@router.get("/network")
def network(limit: int = 200, current: dict = Depends(security.require("assets.view"))):
    with db.session() as con:
        return asset_intel.network_view(con, integer(limit, "limit", 1, 500))


@router.get("/risk")
def risk(limit: int = 200, current: dict = Depends(security.require("assets.view"))):
    with db.session() as con:
        return asset_intel.risk_view(con, integer(limit, "limit", 1, 500))


@router.get("/changes")
def changes(ci_uid: str = "", limit: int = 200,
            current: dict = Depends(security.require("assets.view"))):
    with db.session() as con:
        return asset_intel.changes(con, ci_uid, integer(limit, "limit", 1, 500))


@router.get("/audit")
def audit(limit: int = 200, current: dict = Depends(security.require("assets.view"))):
    with db.session() as con:
        return asset_intel.audit_events(con, integer(limit, "limit", 1, 500))


@router.post("/items/{ci_uid}/report")
def report(ci_uid: str, data: FormatData, request: Request,
           current: dict = Depends(security.require("assets.export"))):
    with db.session(write=True) as con:
        result = _run(asset_intel.report, ci_uid, data.format,
                      user=current, request=request, con=con, reason=data.reason)
    media = "application/json" if data.format == "json" else "text/csv; charset=utf-8"
    return Response(content=result["content"].encode("utf-8"), media_type=media,
                    headers={"Content-Disposition": f'attachment; filename="{result["filename"]}"'})


@router.post("/items/{ci_uid}/export")
def export(ci_uid: str, data: FormatData, request: Request,
           current: dict = Depends(security.require("assets.export"))):
    with db.session(write=True) as con:
        result = _run(asset_intel.export, ci_uid, data.format,
                      user=current, request=request, con=con, reason=data.reason)
    media = "application/json" if data.format == "json" else "text/csv; charset=utf-8"
    return Response(content=result["content"].encode("utf-8"), media_type=media)


@router.get("/settings")
def get_settings(current: dict = Depends(security.require("assets.view"))):
    with db.session() as con:
        return asset_intel.settings(con)


@router.post("/settings")
def update_settings(data: SettingsData, request: Request,
                    current: dict = Depends(security.require("assets.settings.manage"))):
    with db.session(write=True) as con:
        return _run(asset_intel.update_settings, data.updates,
                    user=current, request=request, con=con, reason=data.reason)
