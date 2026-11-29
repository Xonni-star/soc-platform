"""P27 – Vulnerability Remediation & Patch Operations API.

Alle Mutationen benötigen eine Begründung und werden zentral auditiert. Es gibt
keinen externen Versand, keine echte Ticket-/Asset-/Patch-Integration und keine
produktive Bereitstellung. Deployments sind ausschließlich dokumentierte
Dry-Runs mit Vier-Augen-Freigabe. P8 bleibt Eigentümer von CVEs,
Schwachstellen- und Inventardaten; P27 speichert nur Referenzen.
"""
from __future__ import annotations

import inspect
from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field

from .. import db, security
from ..api_helpers import actor, fail, integer

router = APIRouter(prefix="/api/patch-operations", tags=["patch-operations"])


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
    updates: dict[str, float]
    reason: str = Field(min_length=1, max_length=500)


class ImportModel(StrictModel):
    source: str = Field(default="manual", max_length=60)
    source_ref: str = Field(default="", max_length=200)
    document: dict[str, Any]
    reason: str = Field(min_length=1, max_length=500)


class ConnectorModel(StrictModel):
    kind: str = Field(min_length=1, max_length=40)
    provider: str = Field(default="unbekannt", min_length=1, max_length=60)
    account_ref: str = Field(min_length=1, max_length=200)
    auth_mode: str = Field(default="unbekannt", max_length=80)
    credential_ref: str = Field(default="", max_length=500)
    endpoint_hint: str = Field(default="", max_length=200)
    reason: str = Field(min_length=1, max_length=500)


class PrioritizeModel(StrictModel):
    score: float
    rationale: str = Field(default="", max_length=1000)
    reason: str = Field(min_length=1, max_length=500)


class ApprovalModel(ReasonModel):
    """Freigabe mit Begründung und Vier-Augen-Prinzip."""


class ExceptionApprovalModel(ApprovalModel):
    """Freigabe einer Risikoakzeptanz."""


class DeploymentApprovalModel(ApprovalModel):
    """Freigabe eines Deployment-Laufs."""


class DeploymentStartModel(ReasonModel):
    """Start eines dokumentierten lokalen Dry-Runs."""


class TaskStatusModel(StrictModel):
    status: str = Field(min_length=1, max_length=40)
    rationale: str = Field(default="", max_length=1000)
    note: str = Field(default="", max_length=1000)
    reason: str = Field(min_length=1, max_length=500)


class VerificationModel(StrictModel):
    result: str = Field(min_length=1, max_length=40)
    rationale: str = Field(default="", max_length=1000)
    reason: str = Field(min_length=1, max_length=500)


VerifyModel = VerificationModel


class AcknowledgeModel(ReasonModel):
    """Bestätigung eines lokalen Benachrichtigungsentwurfs."""


class AiModel(StrictModel):
    question: str = Field(min_length=1, max_length=1000)
    scope_uid: str = Field(default="", max_length=120)
    reason: str = Field(min_length=1, max_length=500)


class ReportGenerateModel(StrictModel):
    report_type: str = Field(min_length=1, max_length=80)
    format: str = Field(default="json", max_length=10)
    period_from: str = Field(default="", max_length=40)
    period_to: str = Field(default="", max_length=40)
    reason: str = Field(min_length=1, max_length=500)


def _limit(value) -> int:
    """Limit-Werte prüfen und anschließend auf 1..500 begrenzen."""
    try:
        raw = int(value)
    except (TypeError, ValueError):
        fail(400, "Ungültiger Limit-Wert")
    if raw < 1 or raw > 500:
        fail(400, "limit muss zwischen 1 und 500 liegen")
    return integer(raw, "limit", 1, 500)


def _service():
    """Dienst erst beim Aufruf laden, um Import-Zyklen zu vermeiden."""
    try:
        from .. import patch_operations as service
    except ImportError as exc:
        fail(500, f"Patch-Operations-Service nicht verfügbar: {exc}")
    return service


def _svc(*names: str):
    """Dienstfunktion am Aufrufzeitpunkt auflösen (Service bleibt austauschbar)."""
    service = _service()
    for name in names:
        fn = getattr(service, name, None)
        if callable(fn):
            return fn
    fail(500, "Patch-Operations-Service nicht verfügbar")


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


# Tabellenspezifische Schreibrechte für POST /entities/{table}.
_TABLE_PERMISSIONS = {
    "p27_sources": "patch.finding.manage",
    "p27_settings": "patch.policy.manage",
    "p27_audit_events": "patch.policy.manage",
    "p27_approvals": "patch.deployment.approve",
    "p27_connectors": "patch.policy.manage",
    "p27_connector_tests": "patch.policy.manage",
    "p27_findings": "patch.finding.manage",
    "p27_finding_links": "patch.finding.manage",
    "p27_prioritizations": "patch.prioritization.manage",
    "p27_exceptions": "patch.exception.manage",
    "p27_tasks": "patch.task.manage",
    "p27_task_dependencies": "patch.task.manage",
    "p27_asset_groups": "patch.assetgroup.manage",
    "p27_asset_group_members": "patch.assetgroup.manage",
    "p27_policies": "patch.policy.manage",
    "p27_patch_catalog": "patch.catalog.manage",
    "p27_patch_packages": "patch.catalog.manage",
    "p27_patch_compliance": "patch.compliance.manage",
    "p27_sla_policies": "patch.sla.manage",
    "p27_sla_tracking": "patch.sla.manage",
    "p27_maintenance_windows": "patch.maintenance.manage",
    "p27_schedule_entries": "patch.maintenance.manage",
    "p27_change_records": "patch.change.manage",
    "p27_deployment_plans": "patch.plan.manage",
    "p27_plan_steps": "patch.plan.manage",
    "p27_deployment_runs": "patch.deployment.manage",
    "p27_run_targets": "patch.deployment.manage",
    "p27_rollback_plans": "patch.rollback.manage",
    "p27_rollback_actions": "patch.rollback.manage",
    "p27_verifications": "patch.verification.manage",
    "p27_test_results": "patch.verification.manage",
    "p27_evidence": "patch.evidence.manage",
    "p27_metrics": "patch.policy.manage",
    "p27_analytics_snapshots": "patch.policy.manage",
    "p27_lessons_learned": "patch.evidence.manage",
    "p27_compliance_records": "patch.compliance.manage",
    "p27_notifications": "patch.maintenance.manage",
    "p27_notification_templates": "patch.maintenance.manage",
    "p27_ai_analyses": "patch.ai.analyze",
    "p27_reports": "patch.export",
    "p27_event_links": "patch.policy.manage",
    "p27_baselines": "patch.policy.manage",
    "p27_export_audit": "patch.export",
}


def entity_permission(table: str, current: dict = Depends(security.current_user)) -> dict:
    """Tabellenspezifisches Schreibrecht für POST /entities/{table}."""
    permission = _TABLE_PERMISSIONS.get(table)
    if permission is None:
        fail(400, "Ungültige Entität")
    if not security.has_permission(current, permission):
        fail(403, f"Berechtigung '{permission}' fehlt")
    return current


def _create_entity(table: str, data: dict, reason: str, *, user: dict,
                   request: Request, con) -> dict:
    specs = getattr(_service(), "ENTITY_SPECS", None)
    if specs is not None and table not in specs:
        fail(400, "Ungültige Entität")
    if table not in _TABLE_PERMISSIONS:
        fail(400, "Ungültige Entität")
    return _run(_svc("create_entity"), table, data, reason,
                user=user, request=request, con=con)


def _entities(table: str, limit: int, q: str = "", scope_uid: str = "", *, con) -> dict:
    fn = _svc("entities")
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        params = {}
    accepts_kwargs = any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values())
    filters = {}
    if "q" in params or accepts_kwargs:
        filters["q"] = q[:200]
    if "scope_uid" in params or accepts_kwargs:
        filters["scope_uid"] = scope_uid[:120]
    return _lookup(fn, table, _limit(limit), con=con, **filters)


def _connector_tests(limit: int, *, con) -> dict:
    fn = getattr(_service(), "connector_tests", None)
    if callable(fn):
        return _lookup(fn, _limit(limit), con=con)
    return _entities("p27_connector_tests", limit, con=con)


def _run_import(data: ImportModel, *, user: dict, request: Request, con):
    """Lokales Import-Dokument mit kompatiblen Dienstsignaturen übergeben."""
    fn = _svc("import_document", "import_sources")
    try:
        params = [p.name for p in inspect.signature(fn).parameters.values()]
    except (TypeError, ValueError):
        params = []
    if params and len(params) > 1 and params[1] in {"document", "doc"}:
        return _run(fn, data.document, data.reason, source=data.source,
                    source_ref=data.source_ref, user=user, request=request, con=con)
    return _run(fn, data.source, data.source_ref, data.document, data.reason,
                user=user, request=request, con=con)


def _run_task_status(task_uid: str, data: TaskStatusModel, *, user: dict,
                     request: Request, con):
    """Statusänderung mit kompatiblen Dienstsignaturen aufrufen."""
    fn = _svc("status_task", "update_task_status", "set_task_status",
              "change_task_status", "task_status", "update_task")
    note = data.note or data.rationale
    try:
        names = [p.name for p in inspect.signature(fn).parameters.values()
                 if p.kind in (inspect.Parameter.POSITIONAL_ONLY,
                               inspect.Parameter.POSITIONAL_OR_KEYWORD)]
    except (TypeError, ValueError):
        names = []
    if names and names[0] in {"con", "connection", "db"}:
        names = names[1:]
    core = [name for name in names
            if name not in {"reason", "actor", "client_ip", "actor_id", "ip", "user"}]
    detail = note if "note" in names else data.rationale
    if not core or len(core) >= 3:
        return _run(fn, task_uid, data.status, detail, data.reason,
                    user=user, request=request, con=con)
    return _run(fn, task_uid, data.status, data.reason,
                user=user, request=request, con=con)


def view_permission(current: dict = Depends(security.require("patch.view"))) -> dict:
    return current


@router.get("/overview")
def overview(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _svc("overview")(con)


@router.get("/settings")
def get_settings(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _svc("settings")(con)


@router.post("/settings")
def update_settings(data: SettingsModel, request: Request,
                    current: dict = Depends(security.require("patch.policy.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("update_settings"), data.updates, data.reason,
                    user=current, request=request, con=con)


@router.get("/audit")
def audit(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("audit_events", "audit"), _limit(limit), con=con)


@router.get("/sources")
def sources(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("sources"), _limit(limit), con=con)


@router.post("/sources/import")
def import_sources(data: ImportModel, request: Request,
                   current: dict = Depends(security.require("patch.finding.manage"))):
    with db.session(write=True) as con:
        return _run_import(data, user=current, request=request, con=con)


@router.get("/connectors")
def connectors(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("connectors"), _limit(limit), con=con)


@router.post("/connectors")
def prepare_connector(data: ConnectorModel, request: Request,
                      current: dict = Depends(security.require("patch.policy.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("prepare_connector"), data.kind, data.provider,
                    data.account_ref, data.auth_mode, data.credential_ref,
                    data.endpoint_hint, data.reason, user=current, request=request, con=con)


@router.get("/connector-tests")
def connector_tests(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _connector_tests(limit, con=con)


@router.post("/connectors/{connector_uid}/test")
def test_connector(connector_uid: str, data: ReasonModel, request: Request,
                   current: dict = Depends(security.require("patch.policy.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("test_connector"), connector_uid, data.reason,
                    user=current, request=request, con=con)


@router.post("/connectors/{connector_uid}/retry")
def retry_connector(connector_uid: str, data: ReasonModel, request: Request,
                    current: dict = Depends(security.require("patch.policy.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("retry_connector"), connector_uid, data.reason,
                    user=current, request=request, con=con)


@router.get("/entities/{table}")
def entities(table: str, q: str = "", scope_uid: str = "", limit: int = 200,
             current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities(table, limit, q, scope_uid, con=con)


@router.post("/entities/{table}")
def create_entity(table: str, data: EntityModel, request: Request,
                  current: dict = Depends(entity_permission)):
    with db.session(write=True) as con:
        return _create_entity(table, data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/correlations")
def correlations(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("correlations"), _limit(limit), con=con)


@router.get("/findings")
def findings(q: str = "", scope_uid: str = "", limit: int = 200,
             current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p27_findings", limit, q, scope_uid, con=con)


@router.post("/findings/{finding_uid}/prioritize")
def prioritize_finding_endpoint(finding_uid: str, data: PrioritizeModel, request: Request,
                                current: dict = Depends(security.require("patch.prioritization.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("prioritize_finding"), finding_uid, data.score, data.rationale,
                    data.reason, user=current, request=request, con=con)


@router.get("/prioritizations")
def prioritizations(q: str = "", scope_uid: str = "", limit: int = 200,
                    current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p27_prioritizations", limit, q, scope_uid, con=con)


@router.get("/exceptions")
def exceptions(q: str = "", scope_uid: str = "", limit: int = 200,
               current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p27_exceptions", limit, q, scope_uid, con=con)


@router.post("/exceptions/{exception_uid}/approve")
def approve_exception_endpoint(exception_uid: str, data: ExceptionApprovalModel,
                               request: Request,
                               current: dict = Depends(security.require("patch.exception.approve"))):
    with db.session(write=True) as con:
        return _run(_svc("approve_exception"), exception_uid, data.reason,
                    user=current, request=request, con=con)


@router.get("/tasks")
def tasks(q: str = "", scope_uid: str = "", limit: int = 200,
          current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p27_tasks", limit, q, scope_uid, con=con)


@router.post("/tasks/{task_uid}/status")
def update_task_status_endpoint(task_uid: str, data: TaskStatusModel, request: Request,
                                current: dict = Depends(security.require("patch.task.manage"))):
    with db.session(write=True) as con:
        return _run_task_status(task_uid, data, user=current, request=request, con=con)


@router.get("/task-dependencies")
def task_dependencies(q: str = "", scope_uid: str = "", limit: int = 200,
                      current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p27_task_dependencies", limit, q, scope_uid, con=con)


@router.get("/asset-groups")
def asset_groups(q: str = "", scope_uid: str = "", limit: int = 200,
                 current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p27_asset_groups", limit, q, scope_uid, con=con)


@router.get("/asset-group-members")
def asset_group_members(q: str = "", scope_uid: str = "", limit: int = 200,
                        current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p27_asset_group_members", limit, q, scope_uid, con=con)


@router.get("/policies")
def policies(q: str = "", scope_uid: str = "", limit: int = 200,
             current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p27_policies", limit, q, scope_uid, con=con)


@router.get("/catalog")
def catalog(q: str = "", scope_uid: str = "", limit: int = 200,
            current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p27_patch_catalog", limit, q, scope_uid, con=con)


@router.get("/packages")
def packages(q: str = "", scope_uid: str = "", limit: int = 200,
             current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p27_patch_packages", limit, q, scope_uid, con=con)


@router.get("/compliance")
def compliance(q: str = "", scope_uid: str = "", limit: int = 200,
               current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p27_patch_compliance", limit, q, scope_uid, con=con)


@router.get("/sla-policies")
def sla_policies(q: str = "", scope_uid: str = "", limit: int = 200,
                 current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p27_sla_policies", limit, q, scope_uid, con=con)


@router.get("/sla-tracking")
def sla_tracking(q: str = "", scope_uid: str = "", limit: int = 200,
                 current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p27_sla_tracking", limit, q, scope_uid, con=con)


@router.get("/maintenance-windows")
def maintenance_windows(q: str = "", scope_uid: str = "", limit: int = 200,
                        current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p27_maintenance_windows", limit, q, scope_uid, con=con)


@router.get("/schedule-entries")
def schedule_entries(q: str = "", scope_uid: str = "", limit: int = 200,
                     current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p27_schedule_entries", limit, q, scope_uid, con=con)


@router.get("/change-records")
def change_records(q: str = "", scope_uid: str = "", limit: int = 200,
                   current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p27_change_records", limit, q, scope_uid, con=con)


@router.get("/deployment-plans")
def deployment_plans(q: str = "", scope_uid: str = "", limit: int = 200,
                     current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p27_deployment_plans", limit, q, scope_uid, con=con)


@router.get("/plan-steps")
def plan_steps(q: str = "", scope_uid: str = "", limit: int = 200,
               current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p27_plan_steps", limit, q, scope_uid, con=con)


@router.get("/deployment-runs")
def deployment_runs(q: str = "", scope_uid: str = "", limit: int = 200,
                    current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p27_deployment_runs", limit, q, scope_uid, con=con)


@router.post("/deployment-runs/{run_uid}/approve")
def approve_deployment_endpoint(run_uid: str, data: DeploymentApprovalModel,
                                request: Request,
                                current: dict = Depends(security.require("patch.deployment.approve"))):
    with db.session(write=True) as con:
        return _run(_svc("approve_deployment"), run_uid, data.reason,
                    user=current, request=request, con=con)


@router.post("/deployment-runs/{run_uid}/start")
def start_dry_run_endpoint(run_uid: str, data: DeploymentStartModel, request: Request,
                           current: dict = Depends(security.require("patch.deployment.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("start_dry_run"), run_uid, data.reason,
                    user=current, request=request, con=con)


@router.get("/run-targets")
def run_targets(q: str = "", scope_uid: str = "", limit: int = 200,
                current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p27_run_targets", limit, q, scope_uid, con=con)


@router.get("/rollback-plans")
def rollback_plans(q: str = "", scope_uid: str = "", limit: int = 200,
                   current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p27_rollback_plans", limit, q, scope_uid, con=con)


@router.get("/rollback-actions")
def rollback_actions(q: str = "", scope_uid: str = "", limit: int = 200,
                     current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p27_rollback_actions", limit, q, scope_uid, con=con)


@router.get("/verifications")
def verifications(q: str = "", scope_uid: str = "", limit: int = 200,
                  current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p27_verifications", limit, q, scope_uid, con=con)


@router.post("/verifications/{verification_uid}/verify")
def verify_deployment_endpoint(verification_uid: str, data: VerificationModel,
                               request: Request,
                               current: dict = Depends(security.require("patch.verification.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("verify_deployment"), verification_uid, data.result,
                    data.rationale, data.reason, user=current, request=request, con=con)


@router.get("/test-results")
def test_results(q: str = "", scope_uid: str = "", limit: int = 200,
                 current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p27_test_results", limit, q, scope_uid, con=con)


@router.get("/evidence")
def evidence(q: str = "", scope_uid: str = "", limit: int = 200,
             current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p27_evidence", limit, q, scope_uid, con=con)


@router.get("/metrics")
def metrics(q: str = "", scope_uid: str = "", limit: int = 200,
            current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p27_metrics", limit, q, scope_uid, con=con)


@router.get("/analytics-snapshots")
def analytics_snapshots(q: str = "", scope_uid: str = "", limit: int = 200,
                        current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p27_analytics_snapshots", limit, q, scope_uid, con=con)


@router.get("/lessons-learned")
def lessons_learned(q: str = "", scope_uid: str = "", limit: int = 200,
                    current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p27_lessons_learned", limit, q, scope_uid, con=con)


@router.get("/compliance-records")
def compliance_records(q: str = "", scope_uid: str = "", limit: int = 200,
                       current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p27_compliance_records", limit, q, scope_uid, con=con)


@router.get("/notifications")
def notifications(q: str = "", scope_uid: str = "", limit: int = 200,
                  current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p27_notifications", limit, q, scope_uid, con=con)


@router.post("/notifications/{notification_uid}/acknowledge")
def acknowledge_notification_endpoint(notification_uid: str, data: AcknowledgeModel,
                                      request: Request,
                                      current: dict = Depends(security.require("patch.maintenance.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("acknowledge_notification"), notification_uid, data.reason,
                    user=current, request=request, con=con)


@router.get("/notification-templates")
def notification_templates(q: str = "", scope_uid: str = "", limit: int = 200,
                           current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p27_notification_templates", limit, q, scope_uid, con=con)


@router.get("/ai-analyses")
def ai_analyses(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p27_ai_analyses", limit, con=con)


@router.post("/ai-analyses")
def ai_analysis(data: AiModel, request: Request,
                current: dict = Depends(security.require("patch.ai.analyze"))):
    with db.session(write=True) as con:
        return _run(_svc("ai_patch_analysis", "ai_analysis"), data.question, data.reason,
                    user=current, request=request, con=con)


@router.get("/reports/catalog")
def report_catalog(current: dict = Depends(view_permission)):
    return _svc("report_catalog")()


@router.get("/reports")
def report_history(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("reports"), _limit(limit), con=con)


@router.post("/reports/generate")
def generate_report(data: ReportGenerateModel, request: Request,
                    current: dict = Depends(security.require("patch.export"))):
    with db.session(write=True) as con:
        content, media, report_uid = _run(
            _svc("generate_report"), data.report_type, data.format, data.period_from,
            data.period_to, user=current, request=request, con=con, reason=data.reason)
    extension = str(data.format or "json").lower()
    uid = str(report_uid).replace('"', "").replace("\r", "").replace("\n", "")
    return Response(content=content, media_type=media or "application/json",
                    headers={"Content-Disposition": f'attachment; filename="{uid}.{extension}"',
                             "X-Report-Uid": uid})


@router.get("/baselines")
def baselines(q: str = "", scope_uid: str = "", limit: int = 200,
              current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p27_baselines", limit, q, scope_uid, con=con)


@router.get("/export-audit")
def export_audit(q: str = "", scope_uid: str = "", limit: int = 200,
                 current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p27_export_audit", limit, q, scope_uid, con=con)
