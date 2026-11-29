"""P28 – Security Architecture Center API.

Exakt 55 eindeutige Pfade unter ``/api/security-architecture``. Alle Endpunkte
benötigen Authentifizierung; lesende Endpunkte benötigen ``archsec.view``.
Mutationen benötigen eine Begründung (1–500 Zeichen) und das passende
``archsec.*``-Recht. Es gibt keinen Netzwerkzugriff, keine Live-Discovery,
keine externen Provider, keine automatischen Architekturänderungen und keine
automatischen Sanktionen.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field

from .. import db, security
from ..api_helpers import actor, fail, integer

router = APIRouter(prefix="/api/security-architecture", tags=["archsec"])


class StrictModel(BaseModel):
    model_config = ConfigDict(extra='forbid')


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
    endpoint_hint: str = Field(default="", max_length=200)
    reason: str = Field(min_length=1, max_length=500)


class AnalysisModel(StrictModel):
    question: str = Field(min_length=1, max_length=1000)
    reason: str = Field(min_length=1, max_length=500)


class ApprovalModel(StrictModel):
    decision: str = Field(min_length=1, max_length=40)
    reason: str = Field(min_length=1, max_length=500)


class ReportGenerateModel(StrictModel):
    report_type: str = Field(min_length=1, max_length=80)
    format: str = Field(default="json", max_length=10)
    period_from: str = Field(default="", max_length=40)
    period_to: str = Field(default="", max_length=40)
    reason: str = Field(min_length=1, max_length=500)


def _limit(value) -> int:
    try:
        raw = int(value)
    except (TypeError, ValueError):
        fail(400, "Ungültiger Limit-Wert")
    if raw < 1 or raw > 500:
        fail(400, "limit muss zwischen 1 und 500 liegen")
    return integer(raw, "limit", 1, 500)


def _service():
    try:
        from .. import archsec as service
    except ImportError as exc:
        fail(500, f"P28-Service nicht verfügbar: {exc}")
    return service


def _svc(*names: str):
    service = _service()
    for name in names:
        fn = getattr(service, name, None)
        if callable(fn):
            return fn
    fail(500, "P28-Service nicht verfügbar")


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


_TABLE_PERMISSIONS = {
    "p28_settings": "archsec.policy.manage", "p28_audit": "archsec.policy.manage",
    "p28_sources": "archsec.source.manage", "p28_connectors": "archsec.connector.manage",
    "p28_connector_tests": "archsec.connector.manage", "p28_approvals": "archsec.approval.manage",
    "p28_references": "archsec.reference.manage",
    "p28_components": "archsec.inventory.manage",
    "p28_component_links": "archsec.inventory.manage",
    "p28_trust_zones": "archsec.zone.manage",
    "p28_zone_boundaries": "archsec.zone.manage",
    "p28_boundary_controls": "archsec.boundary.manage",
    "p28_data_flows": "archsec.flow.manage", "p28_flow_steps": "archsec.flow.manage",
    "p28_controls": "archsec.control.manage", "p28_control_mappings": "archsec.control.manage",
    "p28_decisions": "archsec.decision.manage",
    "p28_decision_options": "archsec.decision.manage",
    "p28_reviews": "archsec.review.manage", "p28_review_schedule": "archsec.review.manage",
    "p28_review_findings": "archsec.review.manage",
    "p28_exceptions": "archsec.exception.manage",
    "p28_exception_conditions": "archsec.exception.manage",
    "p28_architecture_risks": "archsec.risk.manage",
    "p28_risk_treatments": "archsec.risk.manage",
    "p28_posture_scores": "archsec.posture.manage",
    "p28_posture_history": "archsec.posture.manage",
    "p28_evidence_refs": "archsec.evidence.manage",
    "p28_evidence_links": "archsec.evidence.manage",
    "p28_changes": "archsec.change.manage", "p28_change_impacts": "archsec.change.manage",
    "p28_gaps": "archsec.change.manage",
    "p28_objectives": "archsec.policy.manage", "p28_initiatives": "archsec.policy.manage",
    "p28_metrics": "archsec.policy.manage", "p28_data_points": "archsec.posture.manage",
    "p28_snapshots": "archsec.posture.manage", "p28_baselines": "archsec.policy.manage",
    "p28_analysis": "archsec.analysis.run", "p28_flag_state": "archsec.policy.manage",
    "p28_notifications": "archsec.policy.manage", "p28_reports": "archsec.report.manage",
    "p28_export_audit": "archsec.export",
}


def view_permission(current: dict = Depends(security.require("archsec.view"))) -> dict:
    return current


def entity_permission(table: str, current: dict = Depends(security.current_user)) -> dict:
    permission = _TABLE_PERMISSIONS.get(table)
    if permission is None:
        fail(400, "Ungültige Entität")
    if not security.has_permission(current, permission):
        fail(403, f"Berechtigung '{permission}' fehlt")
    return current


def _entities(table: str, limit: int, con) -> dict:
    if table not in _service().P28_TABLES:
        fail(400, "Ungültige Entität")
    return _lookup(_svc("entities"), table, _limit(limit), con=con)


def _create_entity(table: str, data: dict, reason: str, *, user: dict,
                   request: Request, con) -> dict:
    if table not in _service().ENTITY_SPECS or table not in _TABLE_PERMISSIONS:
        fail(400, "Ungültige Entität")
    return _run(_svc("create_entity"), table, data, reason,
                user=user, request=request, con=con)


def _update_entity(table: str, uid: str, updates: dict, reason: str, *, user: dict,
                   request: Request, con) -> dict:
    if table not in _service().ENTITY_SPECS or table not in _TABLE_PERMISSIONS:
        fail(400, "Ungültige Entität")
    return _run(_svc("update_entity"), table, uid, updates, reason,
                user=user, request=request, con=con)


def _category(name: str, con):
    return _lookup(_svc("category"), name, con=con)


# ---------------------------------------------------------------------------
# Übersicht, Einstellungen, Audit, Health
# ---------------------------------------------------------------------------
@router.get("/overview")
def overview(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("overview"), con=con)


@router.get("/settings")
def get_settings(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("settings"), con=con)


@router.post("/settings")
def update_settings(data: SettingsModel, request: Request,
                    current: dict = Depends(security.require("archsec.policy.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("update_settings"), data.updates, data.reason,
                    user=current, request=request, con=con)


@router.get("/settings/hard-boundaries")
def hard_boundaries(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("hard_boundaries"), con=con)


@router.get("/audit")
def audit(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("audit_events"), _limit(limit), con=con)


@router.get("/health")
def health(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("health"), con=con)


# ---------------------------------------------------------------------------
# Quellen, Connectoren und Import
# ---------------------------------------------------------------------------
@router.get("/sources")
def sources(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("sources"), _limit(limit), con=con)


@router.post("/sources/import")
def import_sources(data: ImportModel, request: Request,
                   current: dict = Depends(security.require("archsec.source.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("import_document"), data.document, data.source, data.source_ref,
                    data.reason, user=current, request=request, con=con)


@router.get("/connectors")
def connectors(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("connectors"), _limit(limit), con=con)


@router.post("/connectors")
def prepare_connector(data: ConnectorModel, request: Request,
                      current: dict = Depends(security.require("archsec.connector.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("prepare_connector"), data.kind, data.provider, data.account_ref,
                    data.auth_mode, data.endpoint_hint, data.reason,
                    user=current, request=request, con=con)


@router.get("/connector-tests")
def connector_tests(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("connector_tests"), _limit(limit), con=con)


@router.get("/connector-tests/{test_uid}")
def connector_test(test_uid: str, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("connector_test"), test_uid, con=con)


@router.post("/connectors/{connector_uid}/test")
def test_connector(connector_uid: str, data: ReasonModel, request: Request,
                   current: dict = Depends(security.require("archsec.connector.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("test_connector"), connector_uid, data.reason,
                    user=current, request=request, con=con)


@router.post("/connectors/{connector_uid}/retry")
def retry_connector(connector_uid: str, data: ReasonModel, request: Request,
                    current: dict = Depends(security.require("archsec.connector.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("retry_connector"), connector_uid, data.reason,
                    user=current, request=request, con=con)


# ---------------------------------------------------------------------------
# Generische Entitäten und Fachkategorien
# ---------------------------------------------------------------------------
@router.get("/entities/{table}")
def entities(table: str, limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities(table, limit, con=con)


@router.post("/entities/{table}")
def create_entity(table: str, data: EntityModel, request: Request,
                  current: dict = Depends(security.current_user)):
    entity_permission(table, current)
    with db.session(write=True) as con:
        return _create_entity(table, data.data, data.reason,
                              user=current, request=request, con=con)


@router.post("/entities/{table}/{uid}")
def update_entity(table: str, uid: str, data: UpdateModel, request: Request,
                  current: dict = Depends(security.current_user)):
    entity_permission(table, current)
    with db.session(write=True) as con:
        return _update_entity(table, uid, data.updates, data.reason,
                              user=current, request=request, con=con)


@router.get("/references")
def references(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("references", con)


@router.get("/inventory")
def inventory(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("inventory", con)


@router.get("/component-links")
def component_links(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("component_links", con)


@router.get("/zones")
def zones(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("zones", con)


@router.get("/boundaries")
def boundaries(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("boundaries", con)


@router.get("/boundary-controls")
def boundary_controls(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("boundary_controls", con)


@router.get("/data-flows")
def data_flows(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("data_flows", con)


@router.get("/flow-steps")
def flow_steps(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("flow_steps", con)


@router.get("/controls")
def controls(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("controls", con)


@router.get("/control-mappings")
def control_mappings(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("control_mappings", con)


@router.get("/decisions")
def decisions(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("decisions", con)


@router.get("/decisions/{decision_uid}/options")
def decision_options(decision_uid: str, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("decision_options"), decision_uid, con=con)


@router.get("/reviews")
def reviews(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("reviews", con)


@router.get("/reviews/{review_uid}/findings")
def review_findings(review_uid: str, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("review_findings"), review_uid, con=con)


@router.get("/exceptions")
def exceptions(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("exceptions", con)


@router.get("/exceptions/{exception_uid}/conditions")
def exception_conditions(exception_uid: str, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("exception_conditions"), exception_uid, con=con)


@router.get("/risks")
def risks(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("risks", con)


@router.get("/risks/{risk_uid}/treatments")
def risk_treatments(risk_uid: str, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("risk_treatments"), risk_uid, con=con)


@router.get("/posture")
def posture(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("posture", con)


@router.post("/posture/assess")
def assess_posture(data: ReasonModel, request: Request,
                   current: dict = Depends(security.require("archsec.posture.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("assess_posture"), data.reason,
                    user=current, request=request, con=con)


@router.get("/posture/history")
def posture_history(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("posture_history", con)


@router.get("/evidence")
def evidence(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("evidence", con)


@router.get("/evidence/links")
def evidence_links(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("evidence_links", con)


@router.get("/changes")
def changes(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("changes", con)


@router.get("/changes/{change_uid}/impacts")
def change_impacts(change_uid: str, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("change_impacts"), change_uid, con=con)


@router.get("/gaps")
def gaps(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("gaps", con)


@router.get("/objectives")
def objectives(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("objectives", con)


@router.get("/initiatives")
def initiatives(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("initiatives", con)


@router.get("/metrics")
def metrics(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("metrics", con)


@router.get("/data-points")
def data_points(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("data_points", con)


@router.get("/snapshots")
def snapshots(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("snapshots", con)


@router.get("/baseline")
def baseline(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("baseline", con)


@router.get("/analysis")
def analysis_list(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("analysis", con)


@router.post("/analysis")
def analysis(data: AnalysisModel, request: Request,
             current: dict = Depends(security.require("archsec.analysis.run"))):
    with db.session(write=True) as con:
        return _run(_svc("analysis"), data.question, data.reason,
                    user=current, request=request, con=con)


@router.get("/notifications")
def notifications(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("notifications", con)


@router.get("/approvals")
def approvals(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("approvals", con)


@router.post("/approvals/{approval_uid}/decide")
def decide_approval(approval_uid: str, data: ApprovalModel, request: Request,
                    current: dict = Depends(security.require("archsec.approval.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("decide_approval"), approval_uid, data.decision, data.reason,
                    user=current, request=request, con=con)


@router.post("/recalculate")
def recalculate(data: ReasonModel, request: Request,
                current: dict = Depends(security.require("archsec.posture.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("recalculate"), data.reason,
                    user=current, request=request, con=con)


# ---------------------------------------------------------------------------
# Berichte und Exporte
# ---------------------------------------------------------------------------
@router.get("/reports/catalog")
def report_catalog(current: dict = Depends(view_permission)):
    return _svc("report_catalog")()


@router.get("/reports")
def reports(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("reports"), _limit(limit), con=con)


@router.post("/reports/generate")
def generate_report(data: ReportGenerateModel, request: Request,
                    current: dict = Depends(security.require("archsec.export"))):
    with db.session(write=True) as con:
        content, media, report_uid = _run(
            _svc("generate_report"), data.report_type, data.format, data.period_from,
            data.period_to, user=current, request=request, con=con, reason=data.reason)
    extension = str(data.format or "json").lower()
    uid = str(report_uid).replace('"', "").replace("\r", "").replace("\n", "")
    return Response(content=content, media_type=media or "application/json",
                    headers={"Content-Disposition": f'attachment; filename="{uid}.{extension}"',
                             "X-Report-Uid": uid})


@router.get("/export-audit")
def export_audit(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("export_audit"), _limit(limit), con=con)
