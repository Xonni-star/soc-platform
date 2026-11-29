"""P30 – SOC Metrics, Performance & Executive Intelligence API.

Exakt 55 eindeutige Pfade unter ``/api/secmetrics``. Alle Endpunkte benötigen
Authentifizierung; lesende Endpunkte benötigen ``secmetrics.view``. Mutationen
benötigen eine Begründung und das jeweilige ``secmetrics.*``-Recht. Es gibt
keinen Netzwerkzugriff, keine externen Feeds und keine destruktiven Aktionen.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field

from .. import db, security
from ..api_helpers import actor, fail, integer

router = APIRouter(prefix="/api/secmetrics", tags=["secmetrics"])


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
    endpoint_hint: str = Field(default="", max_length=200)
    reason: str = Field(min_length=1, max_length=500)


class AlertStatusModel(StrictModel):
    status: str = Field(min_length=1, max_length=40)
    note: str = Field(default="", max_length=1000)
    reason: str = Field(min_length=1, max_length=500)


class AiModel(StrictModel):
    question: str = Field(min_length=1, max_length=1000)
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
        from .. import secmetrics as service
    except ImportError as exc:
        fail(500, f"P30-Service nicht verfügbar: {exc}")
    return service


def _svc(*names: str):
    service = _service()
    for name in names:
        fn = getattr(service, name, None)
        if callable(fn):
            return fn
    fail(500, "P30-Service nicht verfügbar")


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
    "p30_sources": "secmetrics.source.manage",
    "p30_connectors": "secmetrics.connector.manage",
    "p30_connector_tests": "secmetrics.connector.manage",
    "p30_metric_catalog": "secmetrics.definition.manage",
    "p30_metric_definitions": "secmetrics.definition.manage",
    "p30_definition_versions": "secmetrics.definition.manage",
    "p30_dimensions": "secmetrics.definition.manage",
    "p30_targets": "secmetrics.definition.manage",
    "p30_slo_evaluations": "secmetrics.definition.manage",
    "p30_metric_alerts": "secmetrics.alert.manage",
    "p30_alert_routes": "secmetrics.alert.manage",
    "p30_cost_entries": "secmetrics.cost.manage",
    "p30_capacity_entries": "secmetrics.strategy.manage",
    "p30_strategy_objectives": "secmetrics.strategy.manage",
    "p30_strategy_initiatives": "secmetrics.strategy.manage",
    "p30_executive_briefings": "secmetrics.policy.manage",
    "p30_approvals": "secmetrics.approval.manage",
}


def view_permission(current: dict = Depends(security.require("secmetrics.view"))) -> dict:
    return current


def entity_permission(table: str, current: dict = Depends(security.current_user)) -> dict:
    permission = _TABLE_PERMISSIONS.get(table)
    if permission is None:
        fail(400, "Ungültige Entität")
    if not security.has_permission(current, permission):
        fail(403, f"Berechtigung '{permission}' fehlt")
    return current


def _entities(table: str, limit: int, con) -> dict:
    if table not in _service().P30_TABLES:
        fail(400, "Ungültige Entität")
    return _lookup(_svc("entities"), table, _limit(limit), con=con)


def _create_entity(table: str, data: dict, reason: str, *, user: dict,
                   request: Request, con) -> dict:
    if table not in _service().ENTITY_SPECS or table not in _TABLE_PERMISSIONS:
        fail(400, "Ungültige Entität")
    return _run(_svc("create_entity"), table, data, reason,
                user=user, request=request, con=con)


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
                    current: dict = Depends(security.require("secmetrics.policy.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("update_settings"), data.updates, data.reason,
                    user=current, request=request, con=con)


@router.get("/audit")
def audit(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("audit_events"), _limit(limit), con=con)


@router.get("/sources")
def sources(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("sources"), _limit(limit), con=con)


@router.post("/sources/import")
def import_sources(data: ImportModel, request: Request,
                   current: dict = Depends(security.require("secmetrics.source.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("import_document"), data.document, data.source,
                    data.source_ref, data.reason, user=current, request=request, con=con)


@router.get("/connectors")
def connectors(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("connectors"), _limit(limit), con=con)


@router.post("/connectors")
def prepare_connector(data: ConnectorModel, request: Request,
                      current: dict = Depends(security.require("secmetrics.connector.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("prepare_connector"), data.kind, data.provider,
                    data.account_ref, data.auth_mode, data.endpoint_hint, data.reason,
                    user=current, request=request, con=con)


@router.get("/connector-tests")
def connector_tests(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("connector_tests"), _limit(limit), con=con)


@router.post("/connectors/{connector_uid}/test")
def test_connector(connector_uid: str, data: ReasonModel, request: Request,
                   current: dict = Depends(security.require("secmetrics.connector.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("test_connector"), connector_uid, data.reason,
                    user=current, request=request, con=con)


@router.post("/connectors/{connector_uid}/retry")
def retry_connector(connector_uid: str, data: ReasonModel, request: Request,
                    current: dict = Depends(security.require("secmetrics.connector.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("retry_connector"), connector_uid, data.reason,
                    user=current, request=request, con=con)


@router.get("/entities/{table}")
def entities(table: str, limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities(table, limit, con=con)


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


@router.get("/catalog")
def catalog(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("catalog"), _limit(limit), con=con)


@router.get("/definitions")
def definitions(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("definitions"), _limit(limit), con=con)


@router.get("/definition-versions")
def definition_versions(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("definition_versions"), _limit(limit), con=con)


@router.get("/dimensions")
def dimensions(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("dimensions"), _limit(limit), con=con)


@router.get("/data-points")
def data_points(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("data_points"), _limit(limit), con=con)


@router.get("/aggregates")
def aggregates(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("aggregates"), _limit(limit), con=con)


@router.get("/snapshots")
def snapshots(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("snapshots"), _limit(limit), con=con)


@router.get("/snapshot-series")
def snapshot_series(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("snapshot_series"), _limit(limit), con=con)


@router.get("/targets")
def targets(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("targets"), _limit(limit), con=con)


@router.get("/slo-evaluations")
def slo_evaluations(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("slo_evaluations"), _limit(limit), con=con)


@router.get("/alerts")
def alerts(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("metric_alerts"), _limit(limit), con=con)


@router.post("/alerts/{alert_uid}/status")
def alert_status(alert_uid: str, data: AlertStatusModel, request: Request,
                 current: dict = Depends(security.require("secmetrics.alert.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("alert_status"), alert_uid, data.status, data.note, data.reason,
                    user=current, request=request, con=con)


@router.get("/alert-history")
def alert_history(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("alert_history"), _limit(limit), con=con)


@router.get("/alert-routes")
def alert_routes(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("alert_routes"), _limit(limit), con=con)


@router.get("/event-links")
def event_links(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p30_event_links", limit, con=con)


@router.get("/incident-links")
def incident_links(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p30_incident_links", limit, con=con)


def _category(name: str, con):
    return _lookup(_svc("category"), name, con=con)


@router.get("/operational")
def operational(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("operational", con)


@router.get("/incidents")
def incidents(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("incidents", con)


@router.get("/alert-metrics")
def alert_metrics(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("alerts", con)


@router.get("/detections")
def detections(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("detections", con)


@router.get("/analysts")
def analysts(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("analysts", con)


@router.get("/teams")
def teams(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("teams", con)


@router.get("/sla")
def sla(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("sla", con)


@router.get("/efficiency")
def efficiency(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("efficiency", con)


@router.get("/soar")
def soar(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("soar", con)


@router.get("/threat-intel")
def threat_intel(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("threat_intel", con)


@router.get("/vulnerabilities")
def vulnerabilities(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("vulnerabilities", con)


@router.get("/risks")
def risks(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("risks", con)


@router.get("/compliance")
def compliance(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("compliance", con)


@router.get("/quality")
def quality(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("quality", con)


@router.get("/costs")
def costs(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("costs", con)


@router.get("/capacity")
def capacity(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("capacity", con)


@router.get("/strategy")
def strategy(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("strategy", con)


@router.get("/strategy/objectives")
def strategy_objectives(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p30_strategy_objectives", limit, con=con)


@router.get("/strategy/initiatives")
def strategy_initiatives(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p30_strategy_initiatives", limit, con=con)


@router.get("/executive")
def executive(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("executive", con)


@router.get("/reports/catalog")
def report_catalog(current: dict = Depends(view_permission)):
    return _svc("report_catalog")()


@router.get("/reports")
def reports(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("reports"), _limit(limit), con=con)


@router.post("/reports/generate")
def generate_report(data: ReportGenerateModel, request: Request,
                    current: dict = Depends(security.require("secmetrics.export"))):
    with db.session(write=True) as con:
        content, media, report_uid = _run(
            _svc("generate_report"), data.report_type, data.format, data.period_from,
            data.period_to, user=current, request=request, con=con, reason=data.reason)
    extension = str(data.format or "json").lower()
    uid = str(report_uid).replace('"', "").replace("\r", "").replace("\n", "")
    return Response(content=content, media_type=media or "application/json",
                    headers={"Content-Disposition": f'attachment; filename="{uid}.{extension}"',
                             "X-Report-Uid": uid})


@router.get("/notifications")
def notifications(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p30_notifications", limit, con=con)


@router.get("/ai-analyses")
def ai_analyses(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p30_ai_analyses", limit, con=con)


@router.post("/ai-analyses")
def ai_analysis(data: AiModel, request: Request,
                current: dict = Depends(security.require("secmetrics.ai.analyze"))):
    with db.session(write=True) as con:
        return _run(_svc("ai_analysis"), data.question, data.reason,
                    user=current, request=request, con=con)


@router.get("/export-audit")
def export_audit(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("export_audit"), _limit(limit), con=con)


@router.post("/recalculate")
def recalculate(data: ReasonModel, request: Request,
                current: dict = Depends(security.require("secmetrics.snapshot.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("recalculate"), data.reason,
                    user=current, request=request, con=con)


@router.get("/baseline")
def baseline(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("baseline", con)
