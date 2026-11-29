"""P25 – Business Continuity, Disaster Recovery & Crisis Management API.

Alle Mutationen benötigen eine Begründung und werden zentral auditiert. Es gibt
keinen Fetch, keine Backup-Mutation und keine produktive Wiederherstellung.
Wiederherstellungsaktionen sind Dry-Runs mit zwei unabhängigen Freigaben.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field

from .. import business_continuity, db, security
from ..api_helpers import actor, fail, integer

router = APIRouter(prefix="/api/business-continuity", tags=["business-continuity"])


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ReasonModel(StrictModel):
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


class EntityModel(StrictModel):
    data: dict[str, Any]
    reason: str = Field(min_length=1, max_length=500)


class UpdateModel(StrictModel):
    updates: dict[str, Any]
    reason: str = Field(min_length=1, max_length=500)


class StatusReasonModel(StrictModel):
    status: str = Field(min_length=1, max_length=40)
    reason: str = Field(min_length=1, max_length=500)


class ClosureModel(StrictModel):
    closure_report: str = Field(default="", max_length=2000)
    reason: str = Field(min_length=1, max_length=500)


class AiModel(StrictModel):
    crisis_uid: str = Field(min_length=1, max_length=120)
    question: str = Field(min_length=1, max_length=1000)
    reason: str = Field(min_length=1, max_length=500)


class EscalateModel(StrictModel):
    target_level: int = Field(ge=1, le=5)
    reason: str = Field(min_length=1, max_length=500)


class TaskStatusModel(StrictModel):
    status: str = Field(min_length=1, max_length=40)
    note: str = Field(default="", max_length=500)
    reason: str = Field(min_length=1, max_length=500)


class RestoreCompleteModel(StrictModel):
    actual_rto: int = Field(ge=-1, le=1000000)
    result: str = Field(max_length=1000)
    issues: list[str] = Field(default_factory=list, max_length=50)
    reason: str = Field(min_length=1, max_length=500)


class OperationModel(StrictModel):
    plan_uid: str = Field(default="", max_length=120)
    crisis_uid: str = Field(default="", max_length=120)
    kind: str = Field(min_length=1, max_length=60)
    scope: str = Field(min_length=1, max_length=300)
    dry_run: bool = True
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


def _create_entity(table: str, data: dict, reason: str, *, user: dict,
                   request: Request, con) -> dict:
    if table not in business_continuity.ENTITY_SPECS:
        fail(400, "Ungültige Entität")
    return _run(business_continuity._insert_entity, table, data, reason,
                user=user, request=request, con=con, action="bc_entity_created")


def view_permission(current: dict = Depends(security.require("bc.view"))) -> dict:
    return current


@router.get("/overview")
def overview(current: dict = Depends(view_permission)):
    with db.session() as con:
        return business_continuity.overview(con)


@router.get("/settings")
def get_settings(current: dict = Depends(view_permission)):
    with db.session() as con:
        return business_continuity.settings(con)


@router.post("/settings")
def update_settings(data: SettingsModel, request: Request,
                    current: dict = Depends(security.require("bc.settings.manage"))):
    with db.session(write=True) as con:
        return _run(business_continuity.update_settings, data.updates, data.reason,
                    user=current, request=request, con=con)


@router.get("/audit")
def audit(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return business_continuity.audit_events(con, integer(limit, "limit", 1, 500))


@router.get("/sources")
def sources(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return business_continuity.inventories(con, integer(limit, "limit", 1, 500))


@router.post("/sources/import")
def import_inventory(data: ImportModel, request: Request,
                     current: dict = Depends(security.require("bc.process.manage"))):
    with db.session(write=True) as con:
        return _run(business_continuity.import_inventory, data.source, data.source_ref,
                    data.document, data.reason, user=current, request=request, con=con)


@router.get("/connectors")
def connectors(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return business_continuity.connectors(con, integer(limit, "limit", 1, 500))


@router.post("/connectors")
def prepare_connector(data: ConnectorModel, request: Request,
                      current: dict = Depends(security.require("bc.settings.manage"))):
    with db.session(write=True) as con:
        return _run(business_continuity.prepare_connector, data.kind, data.provider,
                    data.account_ref, data.auth_mode, data.credential_ref, data.endpoint_hint,
                    data.reason, user=current, request=request, con=con)


@router.get("/connector-tests")
def connector_tests(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(business_continuity.entities, "p25_connector_tests",
                       integer(limit, "limit", 1, 500), con=con)


@router.post("/connectors/{connector_uid}/test")
def test_connector(connector_uid: str, data: ReasonModel, request: Request,
                   current: dict = Depends(security.require("bc.settings.manage"))):
    with db.session(write=True) as con:
        return _run(business_continuity.test_connector, connector_uid, data.reason,
                    user=current, request=request, con=con)


@router.post("/connectors/{connector_uid}/retry")
def retry_connector(connector_uid: str, data: ReasonModel, request: Request,
                    current: dict = Depends(security.require("bc.settings.manage"))):
    with db.session(write=True) as con:
        return _run(business_continuity.retry_connector, connector_uid, data.reason,
                    user=current, request=request, con=con)


@router.get("/entities/{table}")
def entities(table: str, q: str = "", scope_uid: str = "", limit: int = 200,
             current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(business_continuity.entities, table,
                       integer(limit, "limit", 1, 500), q[:200], scope_uid[:120], con=con)


@router.get("/business-processes")
def business_processes(q: str = "", criticality: str = "", limit: int = 200,
                       current: dict = Depends(view_permission)):
    with db.session() as con:
        return business_continuity.business_processes(con, q[:200], criticality[:40],
                                                      integer(limit, "limit", 1, 500))


@router.post("/business-processes")
def create_process(data: EntityModel, request: Request,
                   current: dict = Depends(security.require("bc.process.manage"))):
    with db.session(write=True) as con:
        return _run(business_continuity.create_process, data.data, data.reason,
                    user=current, request=request, con=con)


@router.get("/business-processes/{process_uid}")
def process_detail(process_uid: str, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(business_continuity.process_detail, process_uid, con=con)


@router.patch("/business-processes/{process_uid}")
def update_process(process_uid: str, data: UpdateModel, request: Request,
                   current: dict = Depends(security.require("bc.process.manage"))):
    with db.session(write=True) as con:
        return _run(business_continuity.update_process, process_uid, data.updates, data.reason,
                    user=current, request=request, con=con)


@router.get("/impact-assessments")
def impact_assessments(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(business_continuity.entities, "p25_impact_assessments",
                       integer(limit, "limit", 1, 500), con=con)


@router.post("/impact-assessments")
def create_impact(data: EntityModel, request: Request,
                  current: dict = Depends(security.require("bc.impact.manage"))):
    with db.session(write=True) as con:
        return _run(business_continuity.create_impact, data.data, data.reason,
                    user=current, request=request, con=con)


@router.get("/risks")
def risk(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return business_continuity.risk(con, integer(limit, "limit", 1, 500))


@router.get("/dependencies")
def dependencies(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(business_continuity.entities, "p25_dependencies",
                       integer(limit, "limit", 1, 500), con=con)


@router.post("/dependencies")
def create_dependency(data: EntityModel, request: Request,
                      current: dict = Depends(security.require("bc.dependency.manage"))):
    with db.session(write=True) as con:
        return _run(business_continuity.create_dependency, data.data, data.reason,
                    user=current, request=request, con=con)


@router.get("/objectives")
def objectives(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(business_continuity.entities, "p25_recovery_objectives",
                       integer(limit, "limit", 1, 500), con=con)


@router.post("/objectives")
def create_objective(data: EntityModel, request: Request,
                     current: dict = Depends(security.require("bc.objective.manage"))):
    with db.session(write=True) as con:
        return _run(business_continuity.create_objective, data.data, data.reason,
                    user=current, request=request, con=con)


@router.patch("/objectives/{objective_uid}")
def update_objective(objective_uid: str, data: UpdateModel, request: Request,
                     current: dict = Depends(security.require("bc.objective.manage"))):
    with db.session(write=True) as con:
        return _run(business_continuity.update_objective, objective_uid, data.updates,
                    data.reason, user=current, request=request, con=con)


@router.get("/objective-history")
def objective_history(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return business_continuity.objective_history(con, integer(limit, "limit", 1, 500))


@router.get("/backup-risk")
def backup_risk(current: dict = Depends(view_permission)):
    with db.session() as con:
        return business_continuity.backup_risks(con)


@router.get("/correlations")
def correlations(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return business_continuity.correlations(con, integer(limit, "limit", 1, 500))


@router.get("/incidents")
def incidents(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return business_continuity.incidents(con, integer(limit, "limit", 1, 500))


@router.get("/plans")
def plans(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(business_continuity.entities, "p25_dr_plans",
                       integer(limit, "limit", 1, 500), con=con)


@router.post("/plans")
def create_plan(data: EntityModel, request: Request,
                current: dict = Depends(security.require("bc.plan.manage"))):
    with db.session(write=True) as con:
        return _run(business_continuity.create_plan, data.data, data.reason,
                    user=current, request=request, con=con)


@router.get("/plans/{plan_uid}")
def plan_detail(plan_uid: str, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(business_continuity.plan_detail, plan_uid, con=con)


@router.patch("/plans/{plan_uid}")
def update_plan(plan_uid: str, data: UpdateModel, request: Request,
                current: dict = Depends(security.require("bc.plan.manage"))):
    with db.session(write=True) as con:
        return _run(business_continuity.update_plan, plan_uid, data.updates, data.reason,
                    user=current, request=request, con=con)


@router.get("/plan-steps")
def plan_steps(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(business_continuity.entities, "p25_recovery_steps",
                       integer(limit, "limit", 1, 500), con=con)


@router.post("/plan-steps")
def create_step(data: EntityModel, request: Request,
                current: dict = Depends(security.require("bc.plan.manage"))):
    with db.session(write=True) as con:
        return _run(business_continuity.create_step, data.data, data.reason,
                    user=current, request=request, con=con)


@router.patch("/plan-steps/{step_uid}")
def update_step(step_uid: str, data: UpdateModel, request: Request,
                current: dict = Depends(security.require("bc.plan.manage"))):
    with db.session(write=True) as con:
        return _run(business_continuity.update_step, step_uid, data.updates, data.reason,
                    user=current, request=request, con=con)


@router.get("/backup-systems")
def backup_systems(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return business_continuity.backup_systems(con, integer(limit, "limit", 1, 500))


@router.post("/backup-systems")
def create_backup_system(data: EntityModel, request: Request,
                         current: dict = Depends(security.require("bc.backup.manage"))):
    with db.session(write=True) as con:
        return _run(business_continuity.create_backup_system, data.data, data.reason,
                    user=current, request=request, con=con)


@router.get("/backup-jobs")
def backup_jobs(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(business_continuity.entities, "p25_backup_jobs",
                       integer(limit, "limit", 1, 500), con=con)


@router.post("/backup-jobs")
def create_backup_job(data: EntityModel, request: Request,
                      current: dict = Depends(security.require("bc.backup.manage"))):
    with db.session(write=True) as con:
        return _run(business_continuity.create_backup_job, data.data, data.reason,
                    user=current, request=request, con=con)


@router.get("/snapshots")
def snapshots(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(business_continuity.entities, "p25_backup_snapshots",
                       integer(limit, "limit", 1, 500), con=con)


@router.post("/snapshots")
def create_snapshot(data: EntityModel, request: Request,
                    current: dict = Depends(security.require("bc.backup.manage"))):
    with db.session(write=True) as con:
        return _run(business_continuity.create_snapshot, data.data, data.reason,
                    user=current, request=request, con=con)


@router.get("/restore-points")
def restore_points(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(business_continuity.entities, "p25_restore_points",
                       integer(limit, "limit", 1, 500), con=con)


@router.post("/restore-points")
def create_restore_point(data: EntityModel, request: Request,
                         current: dict = Depends(security.require("bc.backup.manage"))):
    with db.session(write=True) as con:
        return _run(business_continuity.create_restore_point, data.data, data.reason,
                    user=current, request=request, con=con)


@router.get("/restore-tests")
def restore_tests(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(business_continuity.entities, "p25_restore_tests",
                       integer(limit, "limit", 1, 500), con=con)


@router.post("/restore-tests")
def create_restore_test(data: EntityModel, request: Request,
                        current: dict = Depends(security.require("bc.restore.manage"))):
    with db.session(write=True) as con:
        return _run(business_continuity.create_restore_test, data.data, data.reason,
                    user=current, request=request, con=con)


@router.post("/restore-tests/{test_uid}/approve")
def approve_restore_test(test_uid: str, data: ReasonModel, request: Request,
                         current: dict = Depends(security.require("bc.restore.approve"))):
    with db.session(write=True) as con:
        return _run(business_continuity.approve_restore_test, test_uid, data.reason,
                    user=current, request=request, con=con)


@router.post("/restore-tests/{test_uid}/complete")
def complete_restore_test(test_uid: str, data: RestoreCompleteModel, request: Request,
                          current: dict = Depends(security.require("bc.restore.manage"))):
    with db.session(write=True) as con:
        return _run(business_continuity.complete_restore_test, test_uid, data.actual_rto,
                    data.result, data.issues, data.reason, user=current, request=request, con=con)


@router.get("/ransomware-cases")
def ransomware_cases(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(business_continuity.entities, "p25_ransomware_cases",
                       integer(limit, "limit", 1, 500), con=con)


@router.post("/ransomware-cases")
def create_ransomware_case(data: EntityModel, request: Request,
                           current: dict = Depends(security.require("bc.restore.manage"))):
    with db.session(write=True) as con:
        return _run(business_continuity.create_ransomware_case, data.data, data.reason,
                    user=current, request=request, con=con)


@router.post("/ransomware-steps/{step_uid}")
def update_ransomware_step(step_uid: str, data: StatusReasonModel, request: Request,
                           current: dict = Depends(security.require("bc.restore.manage"))):
    with db.session(write=True) as con:
        return _run(business_continuity.update_ransomware_step, step_uid, data.status,
                    data.reason, user=current, request=request, con=con)


@router.get("/recovery-operations")
def recovery_operations(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(business_continuity.entities, "p25_recovery_operations",
                       integer(limit, "limit", 1, 500), con=con)


@router.post("/recovery-operations")
def create_operation(data: OperationModel, request: Request,
                     current: dict = Depends(security.require("bc.restore.manage"))):
    if not data.dry_run:
        fail(400, "P25 führt keine produktive Wiederherstellung aus; nur Dry-Run und Vier-Augen-Freigabe")
    with db.session(write=True) as con:
        return _run(business_continuity.create_operation, data.plan_uid, data.crisis_uid,
                    data.kind, data.scope, True, data.reason,
                    user=current, request=request, con=con)


@router.post("/recovery-operations/{operation_uid}/approve")
def approve_operation(operation_uid: str, data: ReasonModel, request: Request,
                      current: dict = Depends(security.require("bc.restore.approve"))):
    with db.session(write=True) as con:
        return _run(business_continuity.approve_operation, operation_uid, data.reason,
                    user=current, request=request, con=con)


@router.get("/crises")
def crises(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(business_continuity.entities, "p25_crises",
                       integer(limit, "limit", 1, 500), con=con)


@router.post("/crises")
def create_crisis(data: EntityModel, request: Request,
                  current: dict = Depends(security.require("bc.crisis.manage"))):
    with db.session(write=True) as con:
        return _run(business_continuity.create_crisis, data.data, data.reason,
                    user=current, request=request, con=con)


@router.get("/crises/{crisis_uid}")
def crisis_detail(crisis_uid: str, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(business_continuity.crisis_detail, crisis_uid, con=con)


@router.post("/crises/{crisis_uid}/activate")
def activate_crisis(crisis_uid: str, data: ReasonModel, request: Request,
                    current: dict = Depends(security.require("bc.crisis.activate"))):
    with db.session(write=True) as con:
        return _run(business_continuity.activate_crisis, crisis_uid, data.reason,
                    user=current, request=request, con=con)


@router.post("/crises/{crisis_uid}/escalate")
def escalate_crisis(crisis_uid: str, data: EscalateModel, request: Request,
                    current: dict = Depends(security.require("bc.crisis.escalate"))):
    with db.session(write=True) as con:
        return _run(business_continuity.escalate_crisis, crisis_uid, data.target_level,
                    data.reason, user=current, request=request, con=con)


@router.post("/crises/{crisis_uid}/close")
def close_crisis(crisis_uid: str, data: ClosureModel, request: Request,
                 current: dict = Depends(security.require("bc.crisis.manage"))):
    with db.session(write=True) as con:
        return _run(business_continuity.close_crisis, crisis_uid, data.closure_report,
                    data.reason, user=current, request=request, con=con)


@router.get("/tasks")
def tasks(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(business_continuity.entities, "p25_tasks",
                       integer(limit, "limit", 1, 500), con=con)


@router.post("/tasks")
def create_task(data: EntityModel, request: Request,
                current: dict = Depends(security.require("bc.task.manage"))):
    with db.session(write=True) as con:
        return _run(business_continuity.create_task, data.data, data.reason,
                    user=current, request=request, con=con)


@router.post("/tasks/{task_uid}/status")
def update_task(task_uid: str, data: TaskStatusModel, request: Request,
                current: dict = Depends(security.require("bc.task.manage"))):
    with db.session(write=True) as con:
        return _run(business_continuity.update_task, task_uid, data.status, data.note,
                    data.reason, user=current, request=request, con=con)


@router.get("/communications")
def communications(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(business_continuity.entities, "p25_communications",
                       integer(limit, "limit", 1, 500), con=con)


@router.post("/communications")
def create_communication(data: EntityModel, request: Request,
                         current: dict = Depends(security.require("bc.communication.manage"))):
    with db.session(write=True) as con:
        return _run(business_continuity.create_communication, data.data, data.reason,
                    user=current, request=request, con=con)


@router.post("/communications/{communication_uid}/acknowledge")
def acknowledge_communication(communication_uid: str, data: ReasonModel, request: Request,
                              current: dict = Depends(security.require("bc.communication.manage"))):
    with db.session(write=True) as con:
        return _run(business_continuity.acknowledge_communication, communication_uid,
                    data.reason, user=current, request=request, con=con)


@router.get("/infrastructure")
def infrastructure(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(business_continuity.entities, "p25_infrastructure",
                       integer(limit, "limit", 1, 500), con=con)


@router.post("/infrastructure")
def create_infrastructure(data: EntityModel, request: Request,
                          current: dict = Depends(security.require("bc.infrastructure.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p25_infrastructure", data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/infra-dependencies")
def infra_dependencies(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(business_continuity.entities, "p25_infra_dependencies",
                       integer(limit, "limit", 1, 500), con=con)


@router.post("/infra-dependencies")
def create_infra_dependency(data: EntityModel, request: Request,
                            current: dict = Depends(security.require("bc.dependency.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p25_infra_dependencies", data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/exercises")
def exercises(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(business_continuity.entities, "p25_exercises",
                       integer(limit, "limit", 1, 500), con=con)


@router.post("/exercises")
def create_exercise(data: EntityModel, request: Request,
                    current: dict = Depends(security.require("bc.exercise.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p25_exercises", data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/exercise-results")
def exercise_results(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(business_continuity.entities, "p25_exercise_results",
                       integer(limit, "limit", 1, 500), con=con)


@router.post("/exercise-results")
def create_exercise_result(data: EntityModel, request: Request,
                           current: dict = Depends(security.require("bc.exercise.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p25_exercise_results", data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/suppliers")
def suppliers(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(business_continuity.entities, "p25_suppliers",
                       integer(limit, "limit", 1, 500), con=con)


@router.post("/suppliers")
def create_supplier(data: EntityModel, request: Request,
                    current: dict = Depends(security.require("bc.supplier.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p25_suppliers", data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/timeline")
def timeline(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(business_continuity.entities, "p25_timeline_events",
                       integer(limit, "limit", 1, 500), con=con)


@router.post("/timeline")
def add_timeline_event(data: EntityModel, request: Request,
                       current: dict = Depends(security.require("bc.decision.manage"))):
    with db.session(write=True) as con:
        return _run(business_continuity.add_timeline_event, data.data, data.reason,
                    user=current, request=request, con=con)


@router.get("/decisions")
def decisions(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(business_continuity.entities, "p25_decisions",
                       integer(limit, "limit", 1, 500), con=con)


@router.post("/decisions")
def create_decision(data: EntityModel, request: Request,
                    current: dict = Depends(security.require("bc.decision.manage"))):
    with db.session(write=True) as con:
        return _run(business_continuity.create_decision, data.data, data.reason,
                    user=current, request=request, con=con)


@router.get("/evidence")
def evidence(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(business_continuity.entities, "p25_evidence",
                       integer(limit, "limit", 1, 500), con=con)


@router.post("/evidence")
def create_evidence(data: EntityModel, request: Request,
                    current: dict = Depends(security.require("bc.decision.manage"))):
    with db.session(write=True) as con:
        return _run(business_continuity.create_evidence, data.data, data.reason,
                    user=current, request=request, con=con)


@router.get("/approvals")
def approvals(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(business_continuity.entities, "p25_approvals",
                       integer(limit, "limit", 1, 500), con=con)


@router.get("/ai-analyses")
def ai_analyses(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(business_continuity.entities, "p25_ai_analyses",
                       integer(limit, "limit", 1, 500), con=con)


@router.post("/ai-analyses")
def ai_analysis(data: AiModel, request: Request,
                current: dict = Depends(security.require("bc.ai.analyze"))):
    with db.session(write=True) as con:
        return _run(business_continuity.ai_crisis_analysis, data.crisis_uid, data.question,
                    data.reason, user=current, request=request, con=con)


@router.get("/reports/catalog")
def report_catalog(current: dict = Depends(view_permission)):
    return business_continuity.report_catalog()


@router.get("/reports")
def report_history(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return business_continuity.reports(con, integer(limit, "limit", 1, 500))


@router.post("/reports/generate")
def generate_report(data: ReportGenerateModel, request: Request,
                    current: dict = Depends(security.require("bc.export"))):
    with db.session(write=True) as con:
        content, media, report_uid = _run(
            business_continuity.generate_report, data.report_type, data.format, data.period_from,
            data.period_to, user=current, request=request, con=con, reason=data.reason)
    extension = str(data.format or "json").lower()
    return Response(content=content, media_type=media,
                    headers={"Content-Disposition": f'attachment; filename="{report_uid}.{extension}"',
                             "X-Report-Uid": report_uid})
