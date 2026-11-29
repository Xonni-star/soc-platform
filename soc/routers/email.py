"""P20: Email Security & Phishing Intelligence – API mit striktem RBAC.

Alle schreibenden Operationen benötigen eine Begründung und werden zentral
im ``audit_log`` sowie in ``p20_audit_events`` protokolliert. Es gibt keine
Endpunkte für Postfachzugriff, URL-Abruf, Anhangsausführung oder externe
Response-Umsetzung.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field

from .. import db, email_intel, security
from ..api_helpers import actor, fail, integer

router = APIRouter(prefix="/api/email", tags=["email-security"])


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ReasonModel(StrictModel):
    reason: str = Field(min_length=1, max_length=500)


class RefreshModel(StrictModel):
    reason: str = Field(min_length=1, max_length=500)


class IngestModel(StrictModel):
    source: str = "manual"
    source_ref: str = ""
    raw_eml: str = Field(default="", max_length=400000)
    subject: str = Field(default="", max_length=500)
    sender: str = Field(default="", max_length=300)
    recipients: list[str] = Field(default_factory=list, max_length=50)
    body_text: str = Field(default="", max_length=40000)
    body_html: str = Field(default="", max_length=200000)
    headers: dict[str, str] = Field(default_factory=dict, max_length=100)
    reason: str = Field(min_length=1, max_length=500)


class SettingsModel(StrictModel):
    updates: dict[str, int]
    reason: str = Field(min_length=1, max_length=500)


class FindingModel(StrictModel):
    status: str = Field(min_length=1, max_length=40)
    reason: str = Field(min_length=1, max_length=500)


class CampaignModel(StrictModel):
    status: str = Field(min_length=1, max_length=40)
    reason: str = Field(min_length=1, max_length=500)


class ResponseModel(StrictModel):
    message_uid: str = Field(min_length=1, max_length=120)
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


def view_permission(current: dict = Depends(security.require("email.view"))) -> dict:
    return current


@router.get("/overview")
def overview(current: dict = Depends(view_permission)):
    with db.session() as con:
        return email_intel.overview(con)


@router.get("/messages")
def messages(status: str = "", q: str = "", min_risk: int = 0, limit: int = 100, offset: int = 0,
             current: dict = Depends(view_permission)):
    with db.session() as con:
        return email_intel.messages(con, status, q, integer(min_risk, "min_risk", 0, 100),
                                    integer(limit, "limit", 1, 500),
                                    integer(offset, "offset", 0, 100000))


@router.post("/messages")
def ingest(data: IngestModel, request: Request,
           current: dict = Depends(security.require("email.message.ingest"))):
    with db.session(write=True) as con:
        return _run(email_intel.ingest_message, data.source, data.source_ref, data.raw_eml,
                    data.subject, data.sender, data.recipients, data.body_text, data.body_html,
                    data.headers, data.reason, user=current, request=request, con=con)


@router.get("/messages/{message_uid}")
def message_detail(message_uid: str, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(email_intel.message_detail, message_uid, con=con)


@router.post("/messages/{message_uid}/report")
def report(message_uid: str, data: FormatModel, request: Request,
           current: dict = Depends(security.require("email.export"))):
    with db.session(write=True) as con:
        result = _run(email_intel.report, message_uid, data.format, user=current,
                      request=request, con=con, reason=data.reason)
    media = "application/json" if data.format == "json" else "text/csv; charset=utf-8"
    return Response(content=result["content"].encode("utf-8"), media_type=media,
                    headers={"Content-Disposition": f'attachment; filename="{result["filename"]}"'})


@router.post("/refresh")
def refresh(data: RefreshModel, request: Request,
            current: dict = Depends(security.require("email.analyze"))):
    with db.session(write=True) as con:
        return _run(email_intel.refresh, data.reason, user=current, request=request, con=con)


@router.get("/headers")
def headers(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return email_intel.headers(con, integer(limit, "limit", 1, 500))


@router.get("/bodies")
def bodies(limit: int = 100, current: dict = Depends(view_permission)):
    with db.session() as con:
        return email_intel.bodies(con, integer(limit, "limit", 1, 500))


@router.get("/attachments")
def attachments(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return email_intel.attachments(con, integer(limit, "limit", 1, 500))


@router.get("/hashes")
def hashes(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return email_intel.hashes(con, integer(limit, "limit", 1, 500))


@router.get("/urls")
def urls(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return email_intel.urls(con, integer(limit, "limit", 1, 500))


@router.get("/url-risk")
def url_risk(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return email_intel.url_risk(con, integer(limit, "limit", 1, 500))


@router.get("/senders")
def senders(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return email_intel.senders(con, integer(limit, "limit", 1, 500))


@router.get("/recipients")
def recipients(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return email_intel.recipients(con, integer(limit, "limit", 1, 500))


@router.get("/identities")
def identities(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return email_intel.identities(con, integer(limit, "limit", 1, 500))


@router.get("/activity")
def activity(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return email_intel.activity(con, integer(limit, "limit", 1, 500))


@router.get("/iocs")
def ioc_matches(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return email_intel.ioc_matches(con, integer(limit, "limit", 1, 500))


@router.get("/threat-intel")
def threat_intel(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return email_intel.threat_intel(con, integer(limit, "limit", 1, 500))


@router.get("/detection")
def detection(current: dict = Depends(view_permission), limit: int = 200):
    with db.session() as con:
        return email_intel.detection_view(con, integer(limit, "limit", 1, 500))


@router.get("/events")
def events(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return email_intel.events(con, integer(limit, "limit", 1, 500))


@router.get("/findings")
def findings(status: str = "", severity: str = "", limit: int = 200,
             current: dict = Depends(view_permission)):
    with db.session() as con:
        return email_intel.findings(con, status, severity, integer(limit, "limit", 1, 500))


@router.patch("/findings/{finding_uid}")
def resolve_finding(finding_uid: str, data: FindingModel, request: Request,
                    current: dict = Depends(security.require("email.analyze"))):
    with db.session(write=True) as con:
        return _run(email_intel.resolve_finding, finding_uid, data.status, data.reason,
                    user=current, request=request, con=con)


@router.get("/campaigns")
def campaigns(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return email_intel.campaigns(con, integer(limit, "limit", 1, 500))


@router.get("/campaigns/{campaign_uid}/messages")
def campaign_messages(campaign_uid: str, limit: int = 200,
                      current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(email_intel.campaign_messages, campaign_uid,
                       integer(limit, "limit", 1, 500), con=con)


@router.patch("/campaigns/{campaign_uid}")
def set_campaign_status(campaign_uid: str, data: CampaignModel, request: Request,
                        current: dict = Depends(security.require("email.campaign.manage"))):
    with db.session(write=True) as con:
        return _run(email_intel.set_campaign_status, campaign_uid, data.status, data.reason,
                    user=current, request=request, con=con)


@router.get("/response-actions")
def response_actions(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return email_intel.response_actions(con, integer(limit, "limit", 1, 500))


@router.post("/response-actions")
def create_response(data: ResponseModel, request: Request,
                    current: dict = Depends(security.require("email.response.manage"))):
    if not data.dry_run:
        fail(400, "P20 führt keine produktiven Response-Aktionen aus; nur Dry-Run und Freigabe")
    with db.session(write=True) as con:
        return _run(email_intel.create_response, data.message_uid, data.kind, data.target, True,
                    data.reason,
                    user=current, request=request, con=con)


@router.post("/response-actions/{action_uid}/approve")
def approve_response(action_uid: str, data: ReasonModel, request: Request,
                     current: dict = Depends(security.require("email.response.manage"))):
    with db.session(write=True) as con:
        return _run(email_intel.approve_response, action_uid, data.reason,
                    user=current, request=request, con=con)


@router.get("/injections")
def injections(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return email_intel.injections(con, integer(limit, "limit", 1, 500))


@router.get("/audit")
def audit(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return email_intel.audit_events(con, integer(limit, "limit", 1, 500))


@router.get("/settings")
def get_settings(current: dict = Depends(view_permission)):
    with db.session() as con:
        return email_intel.settings(con)


@router.post("/settings")
def update_settings(data: SettingsModel, request: Request,
                    current: dict = Depends(security.require("email.settings.manage"))):
    with db.session(write=True) as con:
        return _run(email_intel.update_settings, data.updates, user=current,
                    request=request, con=con, reason=data.reason)
