"""P21 – Web Security & Application Protection API.

OpenAPI-Dokumente werden als nicht vertrauenswürdige Eingaben behandelt. Alle
Mutationen benötigen eine Begründung und werden im zentralen ``audit_log`` sowie
in ``p21_audit_events`` protokolliert. Kritische Response-Aktionen sind Dry-Runs
und erfordern zwei unabhängige Freigaben.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field

from .. import db, security, web_intel
from ..api_helpers import actor, fail, integer

router = APIRouter(prefix="/api/web", tags=["web-security"])


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ReasonModel(StrictModel):
    reason: str = Field(min_length=1, max_length=500)


class SpecModel(StrictModel):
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
    endpoint_uid: str = Field(min_length=1, max_length=120)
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


def view_permission(current: dict = Depends(security.require("web.view"))) -> dict:
    return current


@router.get("/overview")
def overview(current: dict = Depends(view_permission)):
    with db.session() as con:
        return web_intel.overview(con)


@router.get("/specs")
def specs(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return web_intel.specs(con, integer(limit, "limit", 1, 500))


@router.post("/specs")
def import_spec(data: SpecModel, request: Request,
                current: dict = Depends(security.require("web.spec.import"))):
    with db.session(write=True) as con:
        return _run(web_intel.import_spec, data.source, data.source_ref, data.document,
                    data.reason, user=current, request=request, con=con)


@router.get("/specs/{spec_uid}")
def spec_detail(spec_uid: str, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(web_intel.spec_detail, spec_uid, con=con)


@router.get("/endpoints")
def endpoints(q: str = "", min_risk: int = 0, limit: int = 200, offset: int = 0,
              current: dict = Depends(view_permission)):
    with db.session() as con:
        return web_intel.endpoints(con, q[:200], integer(min_risk, "min_risk", 0, 100),
                                   integer(limit, "limit", 1, 500),
                                   integer(offset, "offset", 0, 100000))


@router.get("/endpoints/{endpoint_uid}")
def endpoint_detail(endpoint_uid: str, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(web_intel.endpoint_detail, endpoint_uid, con=con)


@router.post("/endpoints/{endpoint_uid}/report")
def report(endpoint_uid: str, data: FormatModel, request: Request,
           current: dict = Depends(security.require("web.export"))):
    with db.session(write=True) as con:
        content, media = _run(web_intel.report, endpoint_uid, data.format, user=current,
                              request=request, con=con, reason=data.reason)
    media_type = "application/json" if media == "application/json" else "text/csv; charset=utf-8"
    return Response(content=content.encode("utf-8"), media_type=media_type,
                    headers={"Content-Disposition": 'attachment; filename="PHASE21-web-report.' +
                             ("json" if media == "application/json" else "csv") + '"'})


@router.post("/refresh")
def refresh(data: ReasonModel, request: Request,
            current: dict = Depends(security.require("web.analyze"))):
    with db.session(write=True) as con:
        return _run(web_intel.refresh, data.reason, user=current, request=request, con=con)


@router.get("/parameters")
def parameters(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return web_intel.parameters(con, integer(limit, "limit", 1, 500))


@router.get("/secrets")
def secrets(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return web_intel.secrets(con, integer(limit, "limit", 1, 500))


@router.get("/auth")
def auth(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return web_intel.auth(con, integer(limit, "limit", 1, 500))


@router.get("/headers")
def headers(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return web_intel.headers(con, integer(limit, "limit", 1, 500))


@router.get("/cookies")
def cookies(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return web_intel.cookies(con, integer(limit, "limit", 1, 500))


@router.get("/cors")
def cors(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return web_intel.cors(con, integer(limit, "limit", 1, 500))


@router.get("/vulnerabilities")
def vulnerabilities(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return web_intel.vulnerabilities(con, integer(limit, "limit", 1, 500))


@router.get("/threat-intel")
def threat_intel(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return web_intel.threat_intel(con, integer(limit, "limit", 1, 500))


@router.get("/assets")
def assets(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return web_intel.assets(con, integer(limit, "limit", 1, 500))


@router.get("/events")
def events(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return web_intel.events(con, integer(limit, "limit", 1, 500))


@router.get("/detection")
def detection(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return web_intel.detection_view(con, integer(limit, "limit", 1, 500))


@router.get("/findings")
def findings(status: str = "", severity: str = "", limit: int = 200,
             current: dict = Depends(view_permission)):
    with db.session() as con:
        return web_intel.findings(con, status, severity, integer(limit, "limit", 1, 500))


@router.patch("/findings/{finding_uid}")
def resolve_finding(finding_uid: str, data: FindingModel, request: Request,
                    current: dict = Depends(security.require("web.analyze"))):
    with db.session(write=True) as con:
        return _run(web_intel.resolve_finding, finding_uid, data.status, data.reason,
                    user=current, request=request, con=con)


@router.get("/response-actions")
def response_actions(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return web_intel.response_actions(con, integer(limit, "limit", 1, 500))


@router.post("/response-actions")
def create_response(data: ResponseModel, request: Request,
                    current: dict = Depends(security.require("web.response.manage"))):
    if not data.dry_run:
        fail(400, "P21 führt keine produktiven Response-Aktionen aus; nur Dry-Run und Vier-Augen-Freigabe")
    with db.session(write=True) as con:
        return _run(web_intel.create_response, data.endpoint_uid, data.kind, data.target, True,
                    data.reason, user=current, request=request, con=con)


@router.post("/response-actions/{action_uid}/approve")
def approve_response(action_uid: str, data: ReasonModel, request: Request,
                     current: dict = Depends(security.require("web.response.approve"))):
    with db.session(write=True) as con:
        return _run(web_intel.approve_response, action_uid, data.reason,
                    user=current, request=request, con=con)


@router.get("/audit")
def audit(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return web_intel.audit_events(con, integer(limit, "limit", 1, 500))


@router.get("/settings")
def get_settings(current: dict = Depends(view_permission)):
    with db.session() as con:
        return web_intel.settings(con)


@router.post("/settings")
def update_settings(data: SettingsModel, request: Request,
                    current: dict = Depends(security.require("web.settings.manage"))):
    with db.session(write=True) as con:
        return _run(web_intel.update_settings, data.updates, user=current,
                    request=request, con=con, reason=data.reason)
