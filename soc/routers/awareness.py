"""P26 – Security Awareness & Human Risk API.

Alle Mutationen benötigen eine Begründung und werden zentral auditiert. Es gibt
keinen externen Versand, keine echte Credential-Erfassung, keine produktive
Kampagne und keine externen KI-Provider. Phishing-Simulationen sind vorbereitete
Dry-Runs mit dokumentierter Vier-Augen-Freigabe.
"""
from __future__ import annotations

import inspect
from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field

from .. import db, human_risk, security
from ..api_helpers import actor, fail, integer

router = APIRouter(prefix="/api/awareness", tags=["awareness"])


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


class ReviewModel(StrictModel):
    decision: str = Field(min_length=1, max_length=40)
    rationale: str = Field(default="", max_length=1000)
    reason: str = Field(min_length=1, max_length=500)


class TriageModel(StrictModel):
    status: str = Field(min_length=1, max_length=40)
    rationale: str = Field(default="", max_length=1000)
    reason: str = Field(min_length=1, max_length=500)


class AcknowledgeModel(StrictModel):
    reason: str = Field(min_length=1, max_length=500)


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


def _svc(*names: str):
    """Dienstfunktion am Aufrufzeitpunkt auflösen (Service bleibt austauschbar)."""
    for name in names:
        fn = getattr(human_risk, name, None)
        if callable(fn):
            return fn
    fail(500, "Awareness-Service nicht verfügbar")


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
    specs = getattr(human_risk, "ENTITY_SPECS", None)
    if specs is not None and table not in specs:
        fail(400, "Ungültige Entität")
    return _run(_svc("create_entity"), table, data, reason,
                user=user, request=request, con=con)


def _entities(table: str, limit: int, q: str = "", scope_uid: str = "", *, con) -> dict:
    fn = _svc("entities")
    params = inspect.signature(fn).parameters
    accepts_kwargs = any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values())
    filters = {}
    if "q" in params or accepts_kwargs:
        filters["q"] = q[:200]
    if "scope_uid" in params or accepts_kwargs:
        filters["scope_uid"] = scope_uid[:120]
    return _lookup(fn, table, _limit(limit), con=con, **filters)


def view_permission(current: dict = Depends(security.require("awareness.view"))) -> dict:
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
                    current: dict = Depends(security.require("awareness.settings.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("update_settings"), data.updates, data.reason,
                    user=current, request=request, con=con)


@router.get("/audit")
def audit(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("audit_events", "audit"),
                       _limit(limit), con=con)


@router.get("/sources")
def sources(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("sources", "inventories"),
                       _limit(limit), con=con)


@router.post("/sources/import")
def import_sources(data: ImportModel, request: Request,
                   current: dict = Depends(security.require("awareness.employee.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("import_sources", "import_inventory", "import_document"),
                    data.source, data.source_ref, data.document, data.reason,
                    user=current, request=request, con=con)


@router.get("/connectors")
def connectors(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("connectors"), _limit(limit), con=con)


@router.post("/connectors")
def prepare_connector(data: ConnectorModel, request: Request,
                      current: dict = Depends(security.require("awareness.settings.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("prepare_connector"), data.kind, data.provider,
                    data.account_ref, data.auth_mode, data.credential_ref,
                    data.endpoint_hint, data.reason, user=current, request=request, con=con)


@router.get("/connector-tests")
def connector_tests(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p26_connector_tests", limit, con=con)


@router.post("/connectors/{connector_uid}/test")
def test_connector(connector_uid: str, data: ReasonModel, request: Request,
                   current: dict = Depends(security.require("awareness.settings.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("test_connector"), connector_uid, data.reason,
                    user=current, request=request, con=con)


@router.post("/connectors/{connector_uid}/retry")
def retry_connector(connector_uid: str, data: ReasonModel, request: Request,
                    current: dict = Depends(security.require("awareness.settings.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("retry_connector"), connector_uid, data.reason,
                    user=current, request=request, con=con)


@router.get("/entities/{table}")
def entities(table: str, q: str = "", scope_uid: str = "", limit: int = 200,
             current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities(table, limit, q, scope_uid, con=con)


@router.get("/correlations")
def correlations(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("correlations"), _limit(limit), con=con)


@router.get("/employees")
def employees(q: str = "", scope_uid: str = "", limit: int = 200,
              current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p26_employees", limit, q, scope_uid, con=con)


@router.post("/employees")
def create_employee(data: EntityModel, request: Request,
                    current: dict = Depends(security.require("awareness.employee.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p26_employees", data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/departments")
def departments(q: str = "", scope_uid: str = "", limit: int = 200,
                current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p26_departments", limit, q, scope_uid, con=con)


@router.post("/departments")
def create_department(data: EntityModel, request: Request,
                      current: dict = Depends(security.require("awareness.employee.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p26_departments", data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/trainings")
def trainings(q: str = "", scope_uid: str = "", limit: int = 200,
              current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p26_trainings", limit, q, scope_uid, con=con)


@router.post("/trainings")
def create_training(data: EntityModel, request: Request,
                    current: dict = Depends(security.require("awareness.training.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p26_trainings", data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/courses")
def courses(q: str = "", scope_uid: str = "", limit: int = 200,
            current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p26_courses", limit, q, scope_uid, con=con)


@router.post("/courses")
def create_course(data: EntityModel, request: Request,
                  current: dict = Depends(security.require("awareness.course.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p26_courses", data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/modules")
def modules(q: str = "", scope_uid: str = "", limit: int = 200,
            current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p26_modules", limit, q, scope_uid, con=con)


@router.post("/modules")
def create_module(data: EntityModel, request: Request,
                  current: dict = Depends(security.require("awareness.course.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p26_modules", data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/learning-paths")
def learning_paths(q: str = "", scope_uid: str = "", limit: int = 200,
                   current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p26_learning_paths", limit, q, scope_uid, con=con)


@router.post("/learning-paths")
def create_learning_path(data: EntityModel, request: Request,
                         current: dict = Depends(security.require("awareness.path.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p26_learning_paths", data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/path-steps")
def path_steps(q: str = "", scope_uid: str = "", limit: int = 200,
               current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p26_path_steps", limit, q, scope_uid, con=con)


@router.post("/path-steps")
def create_path_step(data: EntityModel, request: Request,
                     current: dict = Depends(security.require("awareness.path.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p26_path_steps", data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/enrollments")
def enrollments(q: str = "", scope_uid: str = "", limit: int = 200,
                current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p26_enrollments", limit, q, scope_uid, con=con)


@router.post("/enrollments")
def create_enrollment(data: EntityModel, request: Request,
                      current: dict = Depends(security.require("awareness.training.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p26_enrollments", data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/progress")
def progress(q: str = "", scope_uid: str = "", limit: int = 200,
             current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p26_progress", limit, q, scope_uid, con=con)


@router.post("/progress")
def create_progress(data: EntityModel, request: Request,
                    current: dict = Depends(security.require("awareness.training.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p26_progress", data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/quizzes")
def quizzes(q: str = "", scope_uid: str = "", limit: int = 200,
            current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p26_quizzes", limit, q, scope_uid, con=con)


@router.post("/quizzes")
def create_quiz(data: EntityModel, request: Request,
                current: dict = Depends(security.require("awareness.quiz.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p26_quizzes", data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/questions")
def questions(q: str = "", scope_uid: str = "", limit: int = 200,
              current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p26_questions", limit, q, scope_uid, con=con)


@router.post("/questions")
def create_question(data: EntityModel, request: Request,
                    current: dict = Depends(security.require("awareness.quiz.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p26_questions", data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/quiz-attempts")
def quiz_attempts(q: str = "", scope_uid: str = "", limit: int = 200,
                  current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p26_quiz_attempts", limit, q, scope_uid, con=con)


@router.post("/quiz-attempts")
def create_quiz_attempt(data: EntityModel, request: Request,
                        current: dict = Depends(security.require("awareness.quiz.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p26_quiz_attempts", data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/answers")
def answers(q: str = "", scope_uid: str = "", limit: int = 200,
            current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p26_answers", limit, q, scope_uid, con=con)


@router.post("/answers")
def create_answer(data: EntityModel, request: Request,
                  current: dict = Depends(security.require("awareness.quiz.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p26_answers", data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/certificates")
def certificates(q: str = "", scope_uid: str = "", limit: int = 200,
                 current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p26_certificates", limit, q, scope_uid, con=con)


@router.post("/certificates")
def create_certificate(data: EntityModel, request: Request,
                       current: dict = Depends(security.require("awareness.certificate.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p26_certificates", data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/qualifications")
def qualifications(q: str = "", scope_uid: str = "", limit: int = 200,
                   current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p26_qualifications", limit, q, scope_uid, con=con)


@router.post("/qualifications")
def create_qualification(data: EntityModel, request: Request,
                         current: dict = Depends(security.require("awareness.certificate.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p26_qualifications", data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/content-items")
def content_items(q: str = "", scope_uid: str = "", limit: int = 200,
                  current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p26_content_items", limit, q, scope_uid, con=con)


@router.post("/content-items")
def create_content_item(data: EntityModel, request: Request,
                        current: dict = Depends(security.require("awareness.content.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p26_content_items", data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/content-revisions")
def content_revisions(q: str = "", scope_uid: str = "", limit: int = 200,
                      current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p26_content_revisions", limit, q, scope_uid, con=con)


@router.post("/content-revisions")
def create_content_revision(data: EntityModel, request: Request,
                            current: dict = Depends(security.require("awareness.content.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p26_content_revisions", data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/campaigns")
def campaigns(q: str = "", scope_uid: str = "", limit: int = 200,
              current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p26_campaigns", limit, q, scope_uid, con=con)


@router.post("/campaigns")
def create_campaign(data: EntityModel, request: Request,
                    current: dict = Depends(security.require("awareness.campaign.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p26_campaigns", data.data, data.reason,
                              user=current, request=request, con=con)


@router.post("/campaigns/{campaign_uid}/approve")
def approve_campaign_endpoint(campaign_uid: str, data: ReasonModel, request: Request,
                              current: dict = Depends(security.require("awareness.approve"))):
    with db.session(write=True) as con:
        return _run(_svc("approve_campaign"), campaign_uid, data.reason,
                    user=current, request=request, con=con)


@router.get("/campaign-audiences")
def campaign_audiences(q: str = "", scope_uid: str = "", limit: int = 200,
                       current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p26_campaign_audiences", limit, q, scope_uid, con=con)


@router.post("/campaign-audiences")
def create_campaign_audience(data: EntityModel, request: Request,
                             current: dict = Depends(security.require("awareness.campaign.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p26_campaign_audiences", data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/phishing-templates")
def phishing_templates(q: str = "", scope_uid: str = "", limit: int = 200,
                       current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p26_phishing_templates", limit, q, scope_uid, con=con)


@router.post("/phishing-templates")
def create_phishing_template(data: EntityModel, request: Request,
                             current: dict = Depends(security.require("awareness.phishing.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p26_phishing_templates", data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/phishing-simulations")
def phishing_simulations(q: str = "", scope_uid: str = "", limit: int = 200,
                         current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p26_phishing_simulations", limit, q, scope_uid, con=con)


@router.post("/phishing-simulations")
def create_phishing_simulation(data: EntityModel, request: Request,
                               current: dict = Depends(security.require("awareness.phishing.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p26_phishing_simulations", data.data, data.reason,
                              user=current, request=request, con=con)


@router.post("/phishing-simulations/{simulation_uid}/approve")
def approve_simulation_endpoint(simulation_uid: str, data: ReasonModel, request: Request,
                                current: dict = Depends(security.require("awareness.phishing.approve"))):
    with db.session(write=True) as con:
        return _run(_svc("approve_simulation"), simulation_uid, data.reason,
                    user=current, request=request, con=con)


@router.get("/phishing-recipients")
def phishing_recipients(q: str = "", scope_uid: str = "", limit: int = 200,
                        current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p26_phishing_recipients", limit, q, scope_uid, con=con)


@router.post("/phishing-recipients")
def create_phishing_recipient(data: EntityModel, request: Request,
                              current: dict = Depends(security.require("awareness.phishing.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p26_phishing_recipients", data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/phishing-events")
def phishing_events(q: str = "", scope_uid: str = "", limit: int = 200,
                    current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p26_phishing_events", limit, q, scope_uid, con=con)


@router.post("/phishing-events")
def create_phishing_event(data: EntityModel, request: Request,
                          current: dict = Depends(security.require("awareness.phishing.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p26_phishing_events", data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/phishing-reports")
def phishing_reports(q: str = "", scope_uid: str = "", limit: int = 200,
                     current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p26_phishing_reports", limit, q, scope_uid, con=con)


@router.post("/phishing-reports")
def create_phishing_report(data: EntityModel, request: Request,
                           current: dict = Depends(security.require("awareness.phishing.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p26_phishing_reports", data.data, data.reason,
                              user=current, request=request, con=con)


@router.post("/phishing-reports/{report_uid}/triage")
def triage_phishing_report_endpoint(report_uid: str, data: TriageModel, request: Request,
                                    current: dict = Depends(security.require("awareness.phishing.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("triage_phishing_report"), report_uid, data.status,
                    data.rationale, data.reason, user=current, request=request, con=con)


@router.get("/social-engineering-scenarios")
def social_engineering_scenarios(q: str = "", scope_uid: str = "", limit: int = 200,
                                 current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p26_social_engineering_scenarios", limit, q, scope_uid, con=con)


@router.post("/social-engineering-scenarios")
def create_social_engineering_scenario(data: EntityModel, request: Request,
                                       current: dict = Depends(security.require("awareness.phishing.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p26_social_engineering_scenarios", data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/human-risks")
def human_risks(q: str = "", scope_uid: str = "", limit: int = 200,
                current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p26_human_risks", limit, q, scope_uid, con=con)


@router.post("/human-risks")
def create_human_risk(data: EntityModel, request: Request,
                      current: dict = Depends(security.require("awareness.risk.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p26_human_risks", data.data, data.reason,
                              user=current, request=request, con=con)


@router.post("/human-risks/{risk_uid}/review")
def review_human_risk_endpoint(risk_uid: str, data: ReviewModel, request: Request,
                               current: dict = Depends(security.require("awareness.approve"))):
    with db.session(write=True) as con:
        return _run(_svc("review_human_risk"), risk_uid, data.decision,
                    data.rationale, data.reason, user=current, request=request, con=con)


@router.get("/risk-factors")
def risk_factors(q: str = "", scope_uid: str = "", limit: int = 200,
                 current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p26_risk_factors", limit, q, scope_uid, con=con)


@router.post("/risk-factors")
def create_risk_factor(data: EntityModel, request: Request,
                       current: dict = Depends(security.require("awareness.risk.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p26_risk_factors", data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/risk-interventions")
def risk_interventions(q: str = "", scope_uid: str = "", limit: int = 200,
                       current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p26_risk_interventions", limit, q, scope_uid, con=con)


@router.post("/risk-interventions")
def create_risk_intervention(data: EntityModel, request: Request,
                             current: dict = Depends(security.require("awareness.risk.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p26_risk_interventions", data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/calendar")
def calendar(q: str = "", scope_uid: str = "", limit: int = 200,
             current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p26_calendar", limit, q, scope_uid, con=con)


@router.post("/calendar")
def create_calendar(data: EntityModel, request: Request,
                    current: dict = Depends(security.require("awareness.calendar.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p26_calendar", data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/calendar-entries")
def calendar_entries(q: str = "", scope_uid: str = "", limit: int = 200,
                     current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p26_calendar_entries", limit, q, scope_uid, con=con)


@router.post("/calendar-entries")
def create_calendar_entry(data: EntityModel, request: Request,
                          current: dict = Depends(security.require("awareness.calendar.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p26_calendar_entries", data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/notifications")
def notifications(q: str = "", scope_uid: str = "", limit: int = 200,
                  current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p26_notifications", limit, q, scope_uid, con=con)


@router.post("/notifications")
def create_notification(data: EntityModel, request: Request,
                        current: dict = Depends(security.require("awareness.notification.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p26_notifications", data.data, data.reason,
                              user=current, request=request, con=con)


@router.post("/notifications/{notification_uid}/acknowledge")
def acknowledge_notification_endpoint(notification_uid: str, data: AcknowledgeModel,
                                       request: Request,
                                       current: dict = Depends(security.require("awareness.notification.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("acknowledge_notification"), notification_uid, data.reason,
                    user=current, request=request, con=con)


@router.get("/notification-templates")
def notification_templates(q: str = "", scope_uid: str = "", limit: int = 200,
                           current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p26_notification_templates", limit, q, scope_uid, con=con)


@router.post("/notification-templates")
def create_notification_template(data: EntityModel, request: Request,
                                 current: dict = Depends(security.require("awareness.notification.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p26_notification_templates", data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/governance-records")
def governance_records(q: str = "", scope_uid: str = "", limit: int = 200,
                       current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p26_governance_records", limit, q, scope_uid, con=con)


@router.post("/governance-records")
def create_governance_record(data: EntityModel, request: Request,
                             current: dict = Depends(security.require("awareness.governance.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p26_governance_records", data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/consents")
def consents(q: str = "", scope_uid: str = "", limit: int = 200,
             current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p26_consents", limit, q, scope_uid, con=con)


@router.post("/consents")
def create_consent(data: EntityModel, request: Request,
                   current: dict = Depends(security.require("awareness.governance.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p26_consents", data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/approvals")
def approvals(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p26_approvals", limit, con=con)


@router.get("/ai-analyses")
def ai_analyses(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p26_ai_analyses", limit, con=con)


@router.post("/ai-analyses")
def ai_analysis(data: AiModel, request: Request,
                current: dict = Depends(security.require("awareness.ai.analyze"))):
    with db.session(write=True) as con:
        return _run(_svc("ai_awareness_analysis"), data.question, data.reason,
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
                    current: dict = Depends(security.require("awareness.export"))):
    with db.session(write=True) as con:
        content, media, report_uid = _run(
            _svc("generate_report"), data.report_type, data.format, data.period_from,
            data.period_to, user=current, request=request, con=con, reason=data.reason)
    extension = str(data.format or "json").lower()
    return Response(content=content, media_type=media,
                    headers={"Content-Disposition": f'attachment; filename="{report_uid}.{extension}"',
                             "X-Report-Uid": report_uid})
