"""P22 – Cloud Security & Cloud Infrastructure Protection API.

Cloud-Connectoren werden nur vorbereitet und bleiben unverifiziert. Inventare sind
nicht vertrauenswürdige lokale Eingaben. Alle Mutationen benötigen eine Begründung
und werden im zentralen ``audit_log`` sowie in ``p22_audit_events`` protokolliert.
Kritische Response-Aktionen sind Dry-Runs mit zwei unabhängigen Freigaben.
"""
from __future__ import annotations

from typing import Any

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


class RuleUpdateModel(StrictModel):
    updates: dict[str, Any]
    reason: str = Field(min_length=1, max_length=500)


class RuleTestModel(StrictModel):
    sample: dict[str, Any]
    expected: str = Field(min_length=1, max_length=20)
    reason: str = Field(min_length=1, max_length=500)


class ExceptionModel(StrictModel):
    rule_id: str = Field(min_length=1, max_length=80)
    resource_uid: str = Field(min_length=1, max_length=120)
    owner: str = Field(default="unbekannt", max_length=120)
    expires_at: str = Field(default="", max_length=40)
    reason: str = Field(min_length=1, max_length=500)


class StatusReasonModel(StrictModel):
    status: str = Field(min_length=1, max_length=40)
    reason: str = Field(min_length=1, max_length=500)


class RemediationCreateModel(StrictModel):
    finding_uid: str = Field(min_length=1, max_length=120)
    owner: str = Field(default="unbekannt", max_length=120)
    due_at: str = Field(default="", max_length=40)
    reason: str = Field(min_length=1, max_length=500)


class RemediationUpdateModel(StrictModel):
    status: str = Field(min_length=1, max_length=40)
    evidence: str = Field(default="", max_length=500)
    retest_result: str = Field(default="unbekannt", max_length=80)
    reason: str = Field(min_length=1, max_length=500)


class InvestigationCreateModel(StrictModel):
    title: str = Field(min_length=1, max_length=200)
    incident_uid: str = Field(default="", max_length=120)
    resource_uid: str = Field(default="", max_length=120)
    finding_uid: str = Field(default="", max_length=120)
    reason: str = Field(min_length=1, max_length=500)


class InvestigationUpdateModel(StrictModel):
    status: str = Field(min_length=1, max_length=40)
    summary: str = Field(default="", max_length=1000)
    note: str = Field(default="", max_length=500)
    reason: str = Field(min_length=1, max_length=500)


class StixModel(StrictModel):
    bundle: dict[str, Any]
    source: str = Field(default="lokales STIX-Bundle", max_length=200)
    reason: str = Field(min_length=1, max_length=500)


class AiModel(StrictModel):
    resource_uid: str = Field(min_length=1, max_length=120)
    question: str = Field(min_length=1, max_length=1000)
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


@router.get("/providers")
def providers(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.providers(con, integer(limit, "limit", 1, 500))


@router.get("/accounts")
def accounts(provider: str = "", limit: int = 200, offset: int = 0,
             current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.accounts(con, provider[:40], integer(limit, "limit", 1, 500),
                                    integer(offset, "offset", 0, 100000))


@router.get("/accounts/{account_uid}")
def account_detail(account_uid: str, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(cloud_intel.account_detail, account_uid, con=con)


@router.get("/account-structure")
def account_structure(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.account_structure(con, integer(limit, "limit", 1, 500))


@router.get("/topology")
def topology(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.topology(con, integer(limit, "limit", 1, 500))


@router.get("/activity")
def activity(provider: str = "", account_ref: str = "", region: str = "", resource_type: str = "",
             principal: str = "", action: str = "", severity: str = "", hours: int = 0,
             limit: int = 200, offset: int = 0, current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.activity(con, provider[:40], account_ref[:200], region[:120],
                                    resource_type[:120], principal[:200], action[:200],
                                    severity[:40], integer(hours, "hours", 0, 8760),
                                    integer(limit, "limit", 1, 500),
                                    integer(offset, "offset", 0, 100000))


@router.get("/cspm/rules")
def cspm_rules(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.cspm_rules(con, integer(limit, "limit", 1, 500))


@router.patch("/cspm/rules/{rule_id}")
def update_cspm_rule(rule_id: str, data: RuleUpdateModel, request: Request,
                     current: dict = Depends(security.require("cloud.cspm.manage"))):
    with db.session(write=True) as con:
        return _run(cloud_intel.update_cspm_rule, rule_id, data.updates, data.reason,
                    user=current, request=request, con=con)


@router.post("/cspm/rules/{rule_id}/test")
def test_cspm_rule(rule_id: str, data: RuleTestModel, request: Request,
                   current: dict = Depends(security.require("cloud.cspm.manage"))):
    with db.session(write=True) as con:
        return _run(cloud_intel.test_cspm_rule, rule_id, data.sample, data.expected, data.reason,
                    user=current, request=request, con=con)


@router.get("/cspm/results")
def cspm_results(status: str = "", rule_id: str = "", limit: int = 200,
                 current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.cspm_results(con, status[:40], rule_id[:80],
                                        integer(limit, "limit", 1, 500))


@router.get("/cspm/history")
def cspm_history(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.cspm_rule_history(con, integer(limit, "limit", 1, 500))


@router.get("/cspm/exceptions")
def cspm_exceptions(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.cspm_exceptions(con, integer(limit, "limit", 1, 500))


@router.post("/cspm/exceptions")
def create_cspm_exception(data: ExceptionModel, request: Request,
                          current: dict = Depends(security.require("cloud.cspm.manage"))):
    with db.session(write=True) as con:
        return _run(cloud_intel.create_cspm_exception, data.rule_id, data.resource_uid,
                    data.reason, data.expires_at, data.owner,
                    user=current, request=request, con=con)


@router.patch("/cspm/exceptions/{exception_uid}")
def resolve_cspm_exception(exception_uid: str, data: StatusReasonModel, request: Request,
                           current: dict = Depends(security.require("cloud.cspm.manage"))):
    with db.session(write=True) as con:
        return _run(cloud_intel.resolve_cspm_exception, exception_uid, data.status, data.reason,
                    user=current, request=request, con=con)


@router.get("/remediations")
def remediations(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.remediations(con, integer(limit, "limit", 1, 500))


@router.post("/remediations")
def create_remediation(data: RemediationCreateModel, request: Request,
                       current: dict = Depends(security.require("cloud.remediation.manage"))):
    with db.session(write=True) as con:
        return _run(cloud_intel.create_remediation, data.finding_uid, data.owner, data.due_at,
                    data.reason, user=current, request=request, con=con)


@router.patch("/remediations/{remediation_uid}")
def update_remediation(remediation_uid: str, data: RemediationUpdateModel, request: Request,
                       current: dict = Depends(security.require("cloud.remediation.manage"))):
    with db.session(write=True) as con:
        return _run(cloud_intel.update_remediation, remediation_uid, data.status, data.evidence,
                    data.retest_result, data.reason, user=current, request=request, con=con)


@router.get("/containers")
def containers(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.containers(con, integer(limit, "limit", 1, 500))


@router.get("/images")
def images(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.images(con, integer(limit, "limit", 1, 500))


@router.get("/container-events")
def container_events(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.container_events(con, integer(limit, "limit", 1, 500))


@router.get("/kubernetes/clusters")
def kubernetes_clusters(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.kubernetes_clusters(con, integer(limit, "limit", 1, 500))


@router.get("/kubernetes/resources")
def kubernetes_resources(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.kubernetes_resources(con, integer(limit, "limit", 1, 500))


@router.get("/kubernetes/events")
def kubernetes_events(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.kubernetes_events(con, integer(limit, "limit", 1, 500))


@router.get("/workloads")
def workloads(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.workloads(con, integer(limit, "limit", 1, 500))


@router.get("/investigations")
def investigations(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.investigations(con, integer(limit, "limit", 1, 500))


@router.post("/investigations")
def create_investigation(data: InvestigationCreateModel, request: Request,
                         current: dict = Depends(security.require("cloud.investigation.manage"))):
    with db.session(write=True) as con:
        return _run(cloud_intel.create_investigation, data.title, data.incident_uid,
                    data.resource_uid, data.finding_uid, data.reason,
                    user=current, request=request, con=con)


@router.patch("/investigations/{investigation_uid}")
def update_investigation(investigation_uid: str, data: InvestigationUpdateModel, request: Request,
                         current: dict = Depends(security.require("cloud.investigation.manage"))):
    with db.session(write=True) as con:
        return _run(cloud_intel.update_investigation, investigation_uid, data.status,
                    data.summary, data.note, data.reason, user=current, request=request, con=con)


@router.get("/connector-health")
def connector_health(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.connector_health(con, integer(limit, "limit", 1, 500))


@router.get("/connector-syncs")
def connector_syncs(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.connector_syncs(con, integer(limit, "limit", 1, 500))


@router.get("/connector-tests")
def connector_tests(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.connector_tests(con, integer(limit, "limit", 1, 500))


@router.post("/connectors/{connector_uid}/test")
def test_connector(connector_uid: str, data: ReasonModel, request: Request,
                   current: dict = Depends(security.require("cloud.connector.manage"))):
    with db.session(write=True) as con:
        return _run(cloud_intel.test_connector, connector_uid, data.reason,
                    user=current, request=request, con=con)


@router.post("/connectors/{connector_uid}/retry")
def retry_connector(connector_uid: str, data: ReasonModel, request: Request,
                    current: dict = Depends(security.require("cloud.connector.manage"))):
    with db.session(write=True) as con:
        return _run(cloud_intel.retry_connector, connector_uid, data.reason,
                    user=current, request=request, con=con)


@router.get("/ti-enrichments")
def ti_enrichments(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.ti_enrichments(con, integer(limit, "limit", 1, 500))


@router.post("/ti-enrichments/stix")
def import_stix(data: StixModel, request: Request,
                current: dict = Depends(security.require("cloud.ti.import"))):
    with db.session(write=True) as con:
        return _run(cloud_intel.import_stix_bundle, data.bundle, data.source, data.reason,
                    user=current, request=request, con=con)


@router.get("/ai-analyses")
def ai_analyses(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.ai_analyses(con, integer(limit, "limit", 1, 500))


@router.post("/ai-analyses")
def ai_analysis(data: AiModel, request: Request,
                current: dict = Depends(security.require("cloud.ai.analyze"))):
    with db.session(write=True) as con:
        return _run(cloud_intel.ai_cloud_analysis, data.resource_uid, data.question, data.reason,
                    user=current, request=request, con=con)


@router.get("/incidents")
def cloud_incidents(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.cloud_incidents(con, integer(limit, "limit", 1, 500))


@router.get("/reports/catalog")
def report_catalog(current: dict = Depends(view_permission)):
    return cloud_intel.report_catalog()


@router.get("/reports")
def reports(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return cloud_intel.reports(con, integer(limit, "limit", 1, 500))


@router.post("/reports/generate")
def generate_report(data: ReportGenerateModel, request: Request,
                    current: dict = Depends(security.require("cloud.report.generate"))):
    with db.session(write=True) as con:
        content, media, report_uid = _run(
            cloud_intel.generate_report, data.report_type, data.format, data.period_from,
            data.period_to, user=current, request=request, con=con, reason=data.reason)
    extension = str(data.format or "json").lower()
    return Response(content=content, media_type=media,
                    headers={"Content-Disposition": f'attachment; filename="{report_uid}.{extension}"',
                             "X-Report-Uid": report_uid})
