"""P24 – Data Security, DLP & Information Protection API.

Alle Mutationen benötigen eine Begründung und werden zentral auditiert. Es gibt
keinen Fetch, kein Scannen, keine Inhaltsüberwachung und keine produktive
Blockierung. Response-Aktionen sind Dry-Runs mit zwei unabhängigen Freigaben.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field

from .. import data_security, db, security
from ..api_helpers import actor, fail, integer

router = APIRouter(prefix="/api/data-security", tags=["data-security"])


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ReasonModel(StrictModel):
    reason: str = Field(min_length=1, max_length=500)


class ConnectorModel(StrictModel):
    kind: str = Field(min_length=1, max_length=40)
    provider: str = Field(default="unbekannt", min_length=1, max_length=60)
    account_ref: str = Field(min_length=1, max_length=200)
    auth_mode: str = Field(default="unbekannt", max_length=80)
    credential_ref: str = Field(default="", max_length=500)
    endpoint_hint: str = Field(default="", max_length=200)
    reason: str = Field(min_length=1, max_length=500)


class InventoryModel(StrictModel):
    source: str = Field(default="manual", max_length=60)
    source_ref: str = Field(default="", max_length=200)
    document: dict[str, Any]
    reason: str = Field(min_length=1, max_length=500)


class SettingsModel(StrictModel):
    updates: dict[str, int]
    reason: str = Field(min_length=1, max_length=500)


class RuleUpdateModel(StrictModel):
    updates: dict[str, Any]
    reason: str = Field(min_length=1, max_length=500)


class FindingModel(StrictModel):
    status: str = Field(min_length=1, max_length=40)
    reason: str = Field(min_length=1, max_length=500)


class ReviewModel(StrictModel):
    asset_uid: str = Field(min_length=1, max_length=120)
    finding_uid: str = Field(default="", max_length=120)
    reason: str = Field(min_length=1, max_length=500)


class ReviewDecisionModel(StrictModel):
    decision: str = Field(min_length=1, max_length=40)
    corrected_classification: str = Field(default="", max_length=40)
    false_positive: bool = False
    reason: str = Field(min_length=1, max_length=500)


class PolicyModel(StrictModel):
    policy_id: str = Field(min_length=1, max_length=80)
    title: str = Field(min_length=1, max_length=200)
    classification: str = Field(min_length=1, max_length=40)
    channels: list[str] = Field(default_factory=list, max_length=20)
    destination_categories: list[str] = Field(default_factory=list, max_length=10)
    condition: dict[str, Any] = Field(default_factory=dict)
    action: str = Field(default="alert", max_length=40)
    severity: str = Field(default="medium", max_length=20)
    reason: str = Field(min_length=1, max_length=500)


class ExceptionModel(StrictModel):
    policy_id: str = Field(min_length=1, max_length=80)
    asset_uid: str = Field(min_length=1, max_length=120)
    user_ref: str = Field(default="", max_length=120)
    expires_at: str = Field(default="", max_length=40)
    reason: str = Field(min_length=1, max_length=500)


class StatusReasonModel(StrictModel):
    status: str = Field(min_length=1, max_length=40)
    reason: str = Field(min_length=1, max_length=500)


class InsiderReviewModel(StrictModel):
    review_status: str = Field(min_length=1, max_length=40)
    review_note: str = Field(default="", max_length=800)
    reason: str = Field(min_length=1, max_length=500)


class InvestigationModel(StrictModel):
    title: str = Field(min_length=1, max_length=200)
    asset_uid: str = Field(default="", max_length=120)
    dlp_event_uid: str = Field(default="", max_length=120)
    user_ref: str = Field(default="", max_length=120)
    reason: str = Field(min_length=1, max_length=500)


class InvestigationUpdateModel(StrictModel):
    status: str = Field(min_length=1, max_length=40)
    summary: str = Field(default="", max_length=1000)
    note: str = Field(default="", max_length=500)
    reason: str = Field(min_length=1, max_length=500)


class EvidenceModel(StrictModel):
    investigation_uid: str = Field(min_length=1, max_length=120)
    dlp_event_uid: str = Field(default="", max_length=120)
    kind: str = Field(default="metadata", max_length=40)
    p17_case_uid: str = Field(default="", max_length=120)
    reason: str = Field(min_length=1, max_length=500)


class ResponseModel(StrictModel):
    asset_uid: str = Field(default="", max_length=120)
    dlp_event_uid: str = Field(default="", max_length=120)
    kind: str = Field(min_length=1, max_length=60)
    target: str = Field(default="", max_length=250)
    dry_run: bool = True
    reason: str = Field(min_length=1, max_length=500)


class AiModel(StrictModel):
    asset_uid: str = Field(min_length=1, max_length=120)
    question: str = Field(min_length=1, max_length=1000)
    reason: str = Field(min_length=1, max_length=500)


class RetentionModel(StrictModel):
    name: str = Field(min_length=1, max_length=200)
    table_name: str = Field(min_length=1, max_length=80)
    retention_days: int = Field(ge=1, le=36500)
    reason: str = Field(min_length=1, max_length=500)


class ReportGenerateModel(StrictModel):
    report_type: str = Field(min_length=1, max_length=80)
    format: str = Field(default="json", max_length=10)
    period_from: str = Field(default="", max_length=40)
    period_to: str = Field(default="", max_length=40)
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


def view_permission(current: dict = Depends(security.require("data.view"))) -> dict:
    return current


@router.get("/overview")
def overview(current: dict = Depends(view_permission)):
    with db.session() as con:
        return data_security.overview(con)


@router.get("/settings")
def get_settings(current: dict = Depends(view_permission)):
    with db.session() as con:
        return data_security.settings(con)


@router.post("/settings")
def update_settings(data: SettingsModel, request: Request,
                    current: dict = Depends(security.require("data.settings.manage"))):
    with db.session(write=True) as con:
        return _run(data_security.update_settings, data.updates, user=current,
                    request=request, con=con, reason=data.reason)


@router.get("/audit")
def audit(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return data_security.audit_events(con, integer(limit, "limit", 1, 500))


@router.get("/sources")
def sources(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return data_security.inventories(con, integer(limit, "limit", 1, 500))


@router.get("/connectors")
def connectors(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return data_security.connectors(con, integer(limit, "limit", 1, 500))


@router.post("/connectors")
def prepare_connector(data: ConnectorModel, request: Request,
                      current: dict = Depends(security.require("data.source.manage"))):
    with db.session(write=True) as con:
        return _run(data_security.prepare_connector, data.kind, data.provider, data.account_ref,
                    data.auth_mode, data.credential_ref, data.endpoint_hint, data.reason,
                    user=current, request=request, con=con)


@router.get("/connector-tests")
def connector_tests(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return data_security.connector_tests(con, integer(limit, "limit", 1, 500))


@router.get("/connector-syncs")
def connector_syncs(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return data_security.connector_syncs(con, integer(limit, "limit", 1, 500))


@router.post("/connectors/{connector_uid}/test")
def test_connector(connector_uid: str, data: ReasonModel, request: Request,
                   current: dict = Depends(security.require("data.source.manage"))):
    with db.session(write=True) as con:
        return _run(data_security.test_connector, connector_uid, data.reason,
                    user=current, request=request, con=con)


@router.post("/connectors/{connector_uid}/retry")
def retry_connector(connector_uid: str, data: ReasonModel, request: Request,
                    current: dict = Depends(security.require("data.source.manage"))):
    with db.session(write=True) as con:
        return _run(data_security.retry_connector, connector_uid, data.reason,
                    user=current, request=request, con=con)


@router.get("/inventories")
def inventories(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return data_security.inventories(con, integer(limit, "limit", 1, 500))


@router.post("/inventories")
def import_inventory(data: InventoryModel, request: Request,
                     current: dict = Depends(security.require("data.inventory.import"))):
    with db.session(write=True) as con:
        return _run(data_security.import_inventory, data.source, data.source_ref,
                    data.document, data.reason, user=current, request=request, con=con)


@router.get("/assets")
def list_assets(q: str = "", classification: str = "", min_risk: int = 0,
                limit: int = 200, offset: int = 0, current: dict = Depends(view_permission)):
    with db.session() as con:
        return data_security.assets(con, q[:200], classification[:40],
                                    integer(min_risk, "min_risk", 0, 100),
                                    integer(limit, "limit", 1, 500),
                                    integer(offset, "offset", 0, 100000))


@router.get("/assets/{asset_uid}")
def asset_detail(asset_uid: str, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(data_security.asset_detail, asset_uid, con=con)


@router.get("/discovery-events")
def discovery_events(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return data_security.discovery_events(con, integer(limit, "limit", 1, 500))


@router.get("/classifications")
def classifications(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return data_security.classifications(con, integer(limit, "limit", 1, 500))


@router.get("/classification-rules")
def classification_rules(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return data_security.classification_rules(con, integer(limit, "limit", 1, 500))


@router.patch("/classification-rules/{rule_uid}")
def update_classification_rule(rule_uid: str, data: RuleUpdateModel, request: Request,
                               current: dict = Depends(security.require("data.classification.manage"))):
    with db.session(write=True) as con:
        return _run(data_security.update_classification_rule, rule_uid, data.updates, data.reason,
                    user=current, request=request, con=con)


@router.get("/findings")
def findings(status: str = "", limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return data_security.findings(con, status[:40], integer(limit, "limit", 1, 500))


@router.patch("/findings/{finding_uid}")
def resolve_finding(finding_uid: str, data: FindingModel, request: Request,
                    current: dict = Depends(security.require("data.classification.manage"))):
    with db.session(write=True) as con:
        return _run(data_security.resolve_finding, finding_uid, data.status, data.reason,
                    user=current, request=request, con=con)


@router.get("/reviews")
def reviews(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return data_security.reviews(con, integer(limit, "limit", 1, 500))


@router.post("/reviews")
def create_review(data: ReviewModel, request: Request,
                  current: dict = Depends(security.require("data.classification.manage"))):
    with db.session(write=True) as con:
        return _run(data_security.create_review, data.asset_uid, data.finding_uid, data.reason,
                    user=current, request=request, con=con)


@router.post("/reviews/{review_uid}/decide")
def decide_review(review_uid: str, data: ReviewDecisionModel, request: Request,
                  current: dict = Depends(security.require("data.classification.manage"))):
    with db.session(write=True) as con:
        return _run(data_security.decide_review, review_uid, data.decision,
                    data.corrected_classification, data.false_positive, data.reason,
                    user=current, request=request, con=con)


@router.get("/dlp/policies")
def dlp_policies(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return data_security.dlp_policies(con, integer(limit, "limit", 1, 500))


@router.post("/dlp/policies")
def create_policy(data: PolicyModel, request: Request,
                  current: dict = Depends(security.require("data.dlp.manage"))):
    with db.session(write=True) as con:
        return _run(data_security.create_policy, data.policy_id, data.title, data.classification,
                    data.channels, data.destination_categories, data.condition, data.action,
                    data.severity, data.reason, user=current, request=request, con=con)


@router.patch("/dlp/policies/{policy_id}")
def update_policy(policy_id: str, data: RuleUpdateModel, request: Request,
                  current: dict = Depends(security.require("data.dlp.manage"))):
    with db.session(write=True) as con:
        return _run(data_security.update_policy, policy_id, data.updates, data.reason,
                    user=current, request=request, con=con)


@router.get("/dlp/policy-versions")
def policy_versions(policy_id: str = "", limit: int = 200,
                    current: dict = Depends(view_permission)):
    with db.session() as con:
        return data_security.policy_versions(con, policy_id[:80], integer(limit, "limit", 1, 500))


@router.get("/dlp/policy-history")
def policy_history(policy_id: str = "", limit: int = 200,
                   current: dict = Depends(view_permission)):
    with db.session() as con:
        return data_security.policy_history(con, policy_id[:80], integer(limit, "limit", 1, 500))


@router.get("/dlp/exceptions")
def policy_exceptions(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return data_security.policy_exceptions(con, integer(limit, "limit", 1, 500))


@router.post("/dlp/exceptions")
def create_exception(data: ExceptionModel, request: Request,
                     current: dict = Depends(security.require("data.dlp.manage"))):
    with db.session(write=True) as con:
        return _run(data_security.create_exception, data.policy_id, data.asset_uid,
                    data.user_ref, data.expires_at, data.reason,
                    user=current, request=request, con=con)


@router.patch("/dlp/exceptions/{exception_uid}")
def decide_exception(exception_uid: str, data: StatusReasonModel, request: Request,
                     current: dict = Depends(security.require("data.dlp.manage"))):
    with db.session(write=True) as con:
        return _run(data_security.decide_exception, exception_uid, data.status, data.reason,
                    user=current, request=request, con=con)


@router.get("/dlp/events")
def dlp_events(status: str = "", severity: str = "", channel: str = "", limit: int = 200,
               current: dict = Depends(view_permission)):
    with db.session() as con:
        return data_security.dlp_events(con, status[:40], severity[:20], channel[:40],
                                        integer(limit, "limit", 1, 500))


@router.patch("/dlp/events/{event_uid}")
def update_dlp_event(event_uid: str, data: StatusReasonModel, request: Request,
                     current: dict = Depends(security.require("data.event.manage"))):
    with db.session(write=True) as con:
        return _run(data_security.update_dlp_event, event_uid, data.status, data.reason,
                    user=current, request=request, con=con)


@router.get("/exfiltration/findings")
def exfiltration_findings(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return data_security.exfiltration_findings(con, integer(limit, "limit", 1, 500))


@router.post("/exfiltration/findings/{finding_uid}/review")
def review_exfiltration(finding_uid: str, data: StatusReasonModel, request: Request,
                        current: dict = Depends(security.require("data.event.manage"))):
    with db.session(write=True) as con:
        return _run(data_security.review_exfiltration, finding_uid, data.status, data.reason,
                    user=current, request=request, con=con)


@router.get("/insider/indicators")
def insider_indicators(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return data_security.insider_indicators(con, integer(limit, "limit", 1, 500))


@router.post("/insider/indicators/{indicator_uid}/review")
def review_insider(indicator_uid: str, data: InsiderReviewModel, request: Request,
                   current: dict = Depends(security.require("data.event.manage"))):
    with db.session(write=True) as con:
        return _run(data_security.review_insider, indicator_uid, data.review_status,
                    data.review_note, data.reason, user=current, request=request, con=con)


@router.get("/access-events")
def access_events(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return data_security.access_events(con, integer(limit, "limit", 1, 500))


@router.get("/transfer-events")
def transfer_events(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return data_security.transfer_events(con, integer(limit, "limit", 1, 500))


@router.get("/file-events")
def file_events(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return data_security.file_events(con, integer(limit, "limit", 1, 500))


@router.get("/db-servers")
def db_servers(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return data_security.db_servers(con, integer(limit, "limit", 1, 500))


@router.get("/db-activities")
def db_activities(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return data_security.db_activities(con, integer(limit, "limit", 1, 500))


@router.get("/baselines")
def baselines(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return data_security.baselines(con, integer(limit, "limit", 1, 500))


@router.get("/risk")
def risk(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return data_security.risk(con, integer(limit, "limit", 1, 500))


@router.get("/correlations")
def correlations(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return data_security.correlations(con, integer(limit, "limit", 1, 500))


@router.get("/incidents")
def incidents(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return data_security.incidents(con, integer(limit, "limit", 1, 500))


@router.get("/investigations")
def investigations(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return data_security.investigations(con, integer(limit, "limit", 1, 500))


@router.get("/investigation-steps")
def investigation_steps(investigation_uid: str = "", limit: int = 200,
                        current: dict = Depends(view_permission)):
    with db.session() as con:
        return data_security.investigation_steps(con, investigation_uid[:120],
                                                 integer(limit, "limit", 1, 500))


@router.post("/investigations")
def create_investigation(data: InvestigationModel, request: Request,
                         current: dict = Depends(security.require("data.investigation.manage"))):
    with db.session(write=True) as con:
        return _run(data_security.create_investigation, data.title, data.asset_uid,
                    data.dlp_event_uid, data.user_ref, data.reason,
                    user=current, request=request, con=con)


@router.patch("/investigations/{investigation_uid}")
def update_investigation(investigation_uid: str, data: InvestigationUpdateModel, request: Request,
                         current: dict = Depends(security.require("data.investigation.manage"))):
    with db.session(write=True) as con:
        return _run(data_security.update_investigation, investigation_uid, data.status,
                    data.summary, data.note, data.reason, user=current, request=request, con=con)


@router.get("/evidence")
def evidence(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return data_security.evidence(con, integer(limit, "limit", 1, 500))


@router.post("/evidence")
def acquire_evidence(data: EvidenceModel, request: Request,
                     current: dict = Depends(security.require("data.evidence.manage"))):
    with db.session(write=True) as con:
        return _run(data_security.acquire_evidence, data.investigation_uid, data.dlp_event_uid,
                    data.kind, data.p17_case_uid, data.reason,
                    user=current, request=request, con=con)


@router.get("/response-actions")
def response_actions(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return data_security.response_actions(con, integer(limit, "limit", 1, 500))


@router.post("/response-actions")
def create_response(data: ResponseModel, request: Request,
                    current: dict = Depends(security.require("data.response.manage"))):
    if not data.dry_run:
        fail(400, "P24 führt keine produktive Blockierung aus; nur Dry-Run und Vier-Augen-Freigabe")
    with db.session(write=True) as con:
        return _run(data_security.create_response, data.asset_uid, data.dlp_event_uid,
                    data.kind, data.target, True, data.reason,
                    user=current, request=request, con=con)


@router.post("/response-actions/{action_uid}/approve")
def approve_response(action_uid: str, data: ReasonModel, request: Request,
                     current: dict = Depends(security.require("data.response.approve"))):
    with db.session(write=True) as con:
        return _run(data_security.approve_response, action_uid, data.reason,
                    user=current, request=request, con=con)


@router.get("/approvals")
def approvals(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return data_security.approvals(con, integer(limit, "limit", 1, 500))


@router.get("/ai-analyses")
def ai_analyses(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return data_security.ai_analyses(con, integer(limit, "limit", 1, 500))


@router.post("/ai-analyses")
def ai_analysis(data: AiModel, request: Request,
                current: dict = Depends(security.require("data.ai.analyze"))):
    with db.session(write=True) as con:
        return _run(data_security.ai_data_analysis, data.asset_uid, data.question, data.reason,
                    user=current, request=request, con=con)


@router.get("/retention/policies")
def retention_policies(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return data_security.retention_policies(con, integer(limit, "limit", 1, 500))


@router.post("/retention/policies")
def create_retention_policy(data: RetentionModel, request: Request,
                            current: dict = Depends(security.require("data.settings.manage"))):
    with db.session(write=True) as con:
        return _run(data_security.create_retention_policy, data.name, data.table_name,
                    data.retention_days, data.reason, user=current, request=request, con=con)


@router.get("/retention/runs")
def retention_runs(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return data_security.retention_runs(con, integer(limit, "limit", 1, 500))


@router.post("/retention/runs/{policy_uid}/run")
def run_retention(policy_uid: str, data: ReasonModel, request: Request,
                  current: dict = Depends(security.require("data.settings.manage"))):
    with db.session(write=True) as con:
        return _run(data_security.run_retention, policy_uid, data.reason,
                    user=current, request=request, con=con)


@router.get("/reports/catalog")
def report_catalog(current: dict = Depends(view_permission)):
    return data_security.report_catalog()


@router.get("/reports")
def report_history(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return data_security.reports(con, integer(limit, "limit", 1, 500))


@router.post("/reports/generate")
def generate_report(data: ReportGenerateModel, request: Request,
                    current: dict = Depends(security.require("data.export"))):
    with db.session(write=True) as con:
        content, media, report_uid = _run(
            data_security.generate_report, data.report_type, data.format, data.period_from,
            data.period_to, user=current, request=request, con=con, reason=data.reason)
    extension = str(data.format or "json").lower()
    return Response(content=content, media_type=media,
                    headers={"Content-Disposition": f'attachment; filename="{report_uid}.{extension}"',
                             "X-Report-Uid": report_uid})
