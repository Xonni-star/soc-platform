"""P19: Identity Intelligence & Access Security – API, strikt RBAC-geschützt."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field

from .. import db, identity_intel, security
from ..api_helpers import actor, integer

router = APIRouter(prefix="/api/identity", tags=["identity-intelligence"])


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ReasonModel(StrictModel):
    reason: str = Field(default="", max_length=500)


class SettingsModel(StrictModel):
    updates: dict
    reason: str = Field(default="", max_length=500)


class RefreshModel(StrictModel):
    reason: str = Field(default="", max_length=500)


class LinkModel(StrictModel):
    user_id: int
    system_type: str
    system_ref: str
    access_level: str = "unbekannt"
    evidence: str = ""
    reason: str = Field(default="", max_length=500)


class DependencyModel(StrictModel):
    from_type: str
    from_ref: str
    to_type: str
    to_ref: str
    relation_type: str
    criticality: str = "unknown"
    description: str = ""
    reason: str = Field(default="", max_length=500)


class FindingModel(StrictModel):
    status: str
    reason: str = Field(default="", max_length=500)


class ReviewModel(StrictModel):
    title: str
    scope: str = "all"
    owner: str = "unbekannt"
    due_date: str = ""
    reason: str = Field(default="", max_length=500)


class DecisionModel(StrictModel):
    decision: str
    reason: str = Field(default="", max_length=500)


class FormatModel(StrictModel):
    format: str = "json"
    reason: str = Field(default="", max_length=500)


def _run(fn, *args, user: dict, request: Request, con, **kwargs):
    who, ip = actor(user, request)
    try:
        return fn(con, *args, actor=who, client_ip=ip, actor_id=user.get("user_id"), **kwargs)
    except LookupError as exc:
        from ..api_helpers import fail
        fail(404, str(exc))
    except ValueError as exc:
        from ..api_helpers import fail
        fail(400, str(exc))


def _lookup(fn, *args, con, **kwargs):
    from ..api_helpers import fail
    try:
        return fn(con, *args, **kwargs)
    except LookupError as exc:
        fail(404, str(exc))
    except ValueError as exc:
        fail(400, str(exc))


def view_permission(current: dict = Depends(security.require("identity.view"))) -> dict:
    return current


@router.get("/overview")
def overview(current: dict = Depends(view_permission)):
    with db.session() as con:
        return identity_intel.overview(con)


@router.get("/identities")
def identities(status: str = "", q: str = "", min_risk: int = 0, limit: int = 100, offset: int = 0,
               current: dict = Depends(view_permission)):
    with db.session() as con:
        return identity_intel.identities(con, status, q, integer(min_risk, "min_risk", 0, 100),
                                         integer(limit, "limit", 1, 500),
                                         integer(offset, "offset", 0, 100000))


@router.get("/identities/{user_id}")
def identity_detail(user_id: int, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(identity_intel.identity_detail, user_id, con=con)


@router.get("/roles")
def roles(current: dict = Depends(view_permission)):
    with db.session() as con:
        return identity_intel.roles(con)


@router.get("/permissions")
def permissions(q: str = "", limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return identity_intel.permissions(con, q, integer(limit, "limit", 1, 1000))


@router.get("/effective-access")
def effective_access(user_id: int, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(identity_intel.effective_permissions, user_id, con=con)


@router.get("/privileged")
def privileged(current: dict = Depends(view_permission)):
    with db.session() as con:
        return identity_intel.privileged(con)


@router.get("/mfa-posture")
def mfa_posture(current: dict = Depends(view_permission)):
    with db.session() as con:
        return identity_intel.mfa_posture(con)


@router.get("/sessions")
def sessions(active_only: bool = False, limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return identity_intel.sessions(con, active_only, integer(limit, "limit", 1, 500))


@router.get("/logins")
def logins(result: str = "", limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return identity_intel.login_activity(con, result, integer(limit, "limit", 1, 500))


@router.get("/auth-events")
def auth_events(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return identity_intel.auth_events(con, integer(limit, "limit", 1, 500))


@router.get("/links")
def links(user_id: int = 0, limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return identity_intel.links(con, user_id, integer(limit, "limit", 1, 500))


@router.post("/links/sync")
def sync_links(data: ReasonModel, request: Request,
               current: dict = Depends(security.require("identity.review.manage"))):
    with db.session(write=True) as con:
        return _run(identity_intel.sync_links, user=current, request=request,
                    con=con, reason=data.reason)


@router.post("/links")
def create_link(data: LinkModel, request: Request,
                current: dict = Depends(security.require("identity.review.manage"))):
    with db.session(write=True) as con:
        return _run(identity_intel.create_link, data.user_id, data.system_type, data.system_ref,
                    data.access_level, data.evidence, user=current, request=request,
                    con=con, reason=data.reason)


@router.get("/dependencies")
def dependencies(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return identity_intel.dependencies(con, integer(limit, "limit", 1, 500))


@router.post("/dependencies")
def create_dependency(data: DependencyModel, request: Request,
                      current: dict = Depends(security.require("identity.review.manage"))):
    with db.session(write=True) as con:
        return _run(identity_intel.create_dependency, data.from_type, data.from_ref, data.to_type,
                    data.to_ref, data.relation_type, data.criticality, data.description,
                    user=current, request=request, con=con, reason=data.reason)


@router.delete("/dependencies/{dependency_uid}")
def delete_dependency(dependency_uid: str, data: ReasonModel, request: Request,
                      current: dict = Depends(security.require("identity.review.manage"))):
    with db.session(write=True) as con:
        return _run(identity_intel.delete_dependency, dependency_uid, user=current,
                    request=request, con=con, reason=data.reason)


@router.get("/secrets")
def secrets(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return identity_intel.secrets(con, integer(limit, "limit", 1, 500))


@router.get("/rotation")
def rotation(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return identity_intel.rotation(con, integer(limit, "limit", 1, 500))


@router.get("/dormant")
def dormant(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return identity_intel.dormant(con, integer(limit, "limit", 1, 500))


@router.post("/refresh")
def refresh(data: RefreshModel, request: Request,
            current: dict = Depends(security.require("identity.review.manage"))):
    with db.session(write=True) as con:
        return _run(identity_intel.refresh, user=current, request=request,
                    con=con, reason=data.reason)


@router.get("/findings")
def findings(status: str = "", severity: str = "", limit: int = 200,
             current: dict = Depends(view_permission)):
    with db.session() as con:
        return identity_intel.findings(con, status, severity, integer(limit, "limit", 1, 500))


@router.patch("/findings/{finding_uid}")
def resolve_finding(finding_uid: str, data: FindingModel, request: Request,
                    current: dict = Depends(security.require("identity.review.manage"))):
    with db.session(write=True) as con:
        return _run(identity_intel.resolve_finding, finding_uid, data.status,
                    user=current, request=request, con=con, reason=data.reason)


@router.get("/risk-snapshots")
def risk_snapshots(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return identity_intel.risk_snapshots(con, integer(limit, "limit", 1, 500))


@router.get("/snapshots")
def snapshots(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return identity_intel.identity_snapshots(con, integer(limit, "limit", 1, 500))


@router.get("/reviews")
def reviews(status: str = "", limit: int = 100, current: dict = Depends(view_permission)):
    with db.session() as con:
        return identity_intel.reviews(con, status, integer(limit, "limit", 1, 500))


@router.post("/reviews")
def create_review(data: ReviewModel, request: Request,
                  current: dict = Depends(security.require("identity.review.manage"))):
    with db.session(write=True) as con:
        return _run(identity_intel.create_review, data.title, data.scope, data.owner,
                    data.due_date, user=current, request=request, con=con, reason=data.reason)


@router.get("/reviews/items")
def review_items(review_uid: str = "", limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return identity_intel.review_items(con, review_uid, integer(limit, "limit", 1, 500))


@router.patch("/reviews/items/{review_item_uid}")
def decide_review_item(review_item_uid: str, data: DecisionModel, request: Request,
                       current: dict = Depends(security.require("identity.review.manage"))):
    with db.session(write=True) as con:
        return _run(identity_intel.decide_review_item, review_item_uid, data.decision,
                    user=current, request=request, con=con, reason=data.reason)


@router.post("/reviews/{review_uid}/close")
def close_review(review_uid: str, data: ReasonModel, request: Request,
                 current: dict = Depends(security.require("identity.review.manage"))):
    with db.session(write=True) as con:
        return _run(identity_intel.close_review, review_uid, user=current, request=request,
                    con=con, reason=data.reason)


@router.get("/recommendations")
def recommendations(status: str = "", limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return identity_intel.recommendations(con, status, integer(limit, "limit", 1, 500))


@router.patch("/recommendations/{recommendation_uid}")
def decide_recommendation(recommendation_uid: str, data: DecisionModel, request: Request,
                          current: dict = Depends(security.require("identity.review.manage"))):
    with db.session(write=True) as con:
        return _run(identity_intel.decide_recommendation, recommendation_uid, data.decision,
                    user=current, request=request, con=con, reason=data.reason)


@router.post("/identities/{user_id}/report")
def report(user_id: int, data: FormatModel, request: Request,
           current: dict = Depends(security.require("identity.export"))):
    with db.session(write=True) as con:
        result = _run(identity_intel.report, user_id, data.format, user=current,
                      request=request, con=con, reason=data.reason)
    media = "application/json" if data.format == "json" else "text/csv; charset=utf-8"
    return Response(content=result["content"].encode("utf-8"), media_type=media,
                    headers={"Content-Disposition": f'attachment; filename="{result["filename"]}"'})


@router.get("/audit")
def audit(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return identity_intel.audit_events(con, integer(limit, "limit", 1, 500))


@router.get("/settings")
def get_settings(current: dict = Depends(view_permission)):
    with db.session() as con:
        return identity_intel.settings(con)


@router.post("/settings")
def update_settings(data: SettingsModel, request: Request,
                    current: dict = Depends(security.require("identity.settings.manage"))):
    with db.session(write=True) as con:
        return _run(identity_intel.update_settings, data.updates, user=current,
                    request=request, con=con, reason=data.reason)
