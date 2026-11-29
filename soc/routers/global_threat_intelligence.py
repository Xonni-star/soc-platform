"""P31 – Global Threat Intelligence & Geopolitical Risk API.

Exakt 55 eindeutige Pfade unter ``/api/global-threat-intelligence``. Alle
Endpunkte benötigen Authentifizierung; lesende Endpunkte benötigen
``gtintel.view``. Mutationen benötigen das passende ``gtintel.*``-Recht und
eine nicht leere Begründung. Es gibt keine Netzwerkzugriffe, keine Live-
Collection und keine automatische Attribution.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field

from .. import db, security
from ..api_helpers import actor, fail, integer

router = APIRouter(prefix="/api/global-threat-intelligence",
                   tags=["global-threat-intelligence"])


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


class FeedModel(StrictModel):
    source_ref: str = Field(min_length=1, max_length=200)
    document: dict[str, Any]
    reason: str = Field(min_length=1, max_length=500)


class ConnectorModel(StrictModel):
    kind: str = Field(min_length=1, max_length=40)
    provider: str = Field(default="unbekannt", min_length=1, max_length=60)
    account_ref: str = Field(min_length=1, max_length=200)
    auth_mode: str = Field(default="unbekannt", max_length=80)
    endpoint_hint: str = Field(default="", max_length=200)
    reason: str = Field(min_length=1, max_length=500)


class SignalModel(StrictModel):
    target_uid: str = Field(min_length=1, max_length=200)
    score: float | None = Field(default=None, ge=0, le=100)
    reason: str = Field(min_length=1, max_length=500)


class RiskModel(StrictModel):
    data: dict[str, Any]
    reason: str = Field(min_length=1, max_length=500)


class ExposureModel(StrictModel):
    data: dict[str, Any]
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


class ApprovalModel(StrictModel):
    approval_uid: str = Field(min_length=1, max_length=200)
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
        from .. import gtintel as service
    except ImportError as exc:
        fail(500, f"P31-Service nicht verfügbar: {exc}")
    return service


def _svc(*names: str):
    service = _service()
    for name in names:
        fn = getattr(service, name, None)
        if callable(fn):
            return fn
    fail(500, "P31-Service nicht verfügbar")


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
    "p31_settings": "gtintel.policy.manage", "p31_audit": "gtintel.policy.manage",
    "p31_sources": "gtintel.source.manage", "p31_connectors": "gtintel.connector.manage",
    "p31_connector_tests": "gtintel.connector.manage", "p31_approvals": "gtintel.policy.manage",
    "p31_indicators": "gtintel.indicator.manage",
    "p31_indicator_sightings": "gtintel.indicator.manage",
    "p31_feeds": "gtintel.feed.manage", "p31_feed_items": "gtintel.feed.manage",
    "p31_actors": "gtintel.actor.manage", "p31_actor_aliases": "gtintel.actor.manage",
    "p31_campaigns": "gtintel.campaign.manage", "p31_campaign_links": "gtintel.campaign.manage",
    "p31_observations": "gtintel.observation.manage",
    "p31_signals": "gtintel.signal.manage",
    "p31_signal_correlations": "gtintel.correlation.manage",
    "p31_correlations": "gtintel.correlation.manage",
    "p31_scores": "gtintel.score.manage", "p31_score_history": "gtintel.score.manage",
    "p31_mitre_techniques": "gtintel.mitre.manage", "p31_mitre_mappings": "gtintel.mitre.manage",
    "p31_exposures": "gtintel.exposure.manage", "p31_exposure_factors": "gtintel.exposure.manage",
    "p31_vulnerabilities": "gtintel.exposure.manage", "p31_assets": "gtintel.exposure.manage",
    "p31_asset_exposures": "gtintel.exposure.manage",
    "p31_remediation_actions": "gtintel.remediation.manage",
    "p31_remediation_history": "gtintel.remediation.manage",
    "p31_risks": "gtintel.risk.manage", "p31_risk_scores": "gtintel.risk.manage",
    "p31_geopolitical_events": "gtintel.risk.manage",
    "p31_geopolitical_indicators": "gtintel.risk.manage",
    "p31_watchlist": "gtintel.watchlist.manage",
    "p31_watchlist_items": "gtintel.watchlist.manage",
    "p31_hunt_queue": "gtintel.hunt.manage", "p31_hunt_tasks": "gtintel.hunt.manage",
    "p31_metrics": "gtintel.policy.manage", "p31_data_points": "gtintel.score.manage",
    "p31_snapshots": "gtintel.score.manage", "p31_ai_analyses": "gtintel.ai.analyze",
    "p31_reports": "gtintel.report.manage", "p31_export_audit": "gtintel.export",
}


def view_permission(current: dict = Depends(security.require("gtintel.view"))) -> dict:
    return current


def entity_permission(table: str, current: dict = Depends(security.current_user)) -> dict:
    permission = _TABLE_PERMISSIONS.get(table)
    if permission is None:
        fail(400, "Ungültige Entität")
    if not security.has_permission(current, permission):
        fail(403, f"Berechtigung '{permission}' fehlt")
    return current


def _entities(table: str, limit: int, con) -> dict:
    if table not in _service().P31_TABLES:
        fail(400, "Ungültige Entität")
    return _lookup(_svc("entities"), table, _limit(limit), con=con)


def _create_entity(table: str, data: dict, reason: str, *, user: dict,
                   request: Request, con) -> dict:
    if table not in _service().ENTITY_SPECS or table not in _TABLE_PERMISSIONS:
        fail(400, "Ungültige Entität")
    return _run(_svc("create_entity"), table, data, reason,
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
                    current: dict = Depends(security.require("gtintel.policy.manage"))):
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
# Quellen, Connectoren und Entitäten
# ---------------------------------------------------------------------------
@router.get("/sources")
def sources(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("sources"), _limit(limit), con=con)


@router.post("/sources/import")
def import_sources(data: ImportModel, request: Request,
                   current: dict = Depends(security.require("gtintel.source.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("import_document"), data.document, data.source,
                    data.source_ref, data.reason, user=current, request=request, con=con)


@router.get("/connectors")
def connectors(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("connectors"), _limit(limit), con=con)


@router.post("/connectors")
def prepare_connector(data: ConnectorModel, request: Request,
                      current: dict = Depends(security.require("gtintel.connector.manage"))):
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
                   current: dict = Depends(security.require("gtintel.connector.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("test_connector"), connector_uid, data.reason,
                    user=current, request=request, con=con)


@router.post("/connectors/{connector_uid}/retry")
def retry_connector(connector_uid: str, data: ReasonModel, request: Request,
                    current: dict = Depends(security.require("gtintel.connector.manage"))):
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
        return _lookup(_svc("correlations"), con=con)


@router.post("/correlations")
def create_correlation(data: EntityModel, request: Request,
                       current: dict = Depends(security.require("gtintel.correlation.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p31_correlations", data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/catalog")
def catalog(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("catalog"), _limit(limit), con=con)


# ---------------------------------------------------------------------------
# Bedrohungsreferenzen
# ---------------------------------------------------------------------------
@router.get("/indicators")
def indicators(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        result = _category("indicators", con)
        result["entities"] = _entities("p31_indicators", limit, con=con)
        return result


@router.post("/indicators")
def create_indicator(data: EntityModel, request: Request,
                     current: dict = Depends(security.require("gtintel.indicator.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p31_indicators", data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/indicators/{indicator_uid}/sightings")
def indicator_sightings(indicator_uid: str, limit: int = 200,
                        current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("indicator_sightings"), indicator_uid, _limit(limit), con=con)


@router.get("/feeds")
def feeds(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        result = _category("feeds", con)
        result["entities"] = _entities("p31_feeds", limit, con=con)
        return result


@router.post("/feeds/ingest")
def ingest_feed(data: FeedModel, request: Request,
                current: dict = Depends(security.require("gtintel.feed.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("ingest_feed"), data.document, data.source_ref, data.reason,
                    user=current, request=request, con=con)


@router.get("/actors")
def actors(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        # Actors bleiben implizit leer: P7 ist Owner, P31 erfindet keine Actors.
        result = _entities("p31_actors", limit, con=con)
        result["metrics"] = _category("actors", con)
        result["attribution_status"] = "unverified"
        result["owner"] = "P7"
        return result


@router.get("/actors/{actor_uid}/profile")
def actor_profile(actor_uid: str, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("actor_profile"), actor_uid, con=con)


@router.get("/campaigns")
def campaigns(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        # Campaigns bleiben implizit leer: P7 ist Owner, P31 erfindet keine Kampagnen.
        result = _entities("p31_campaigns", limit, con=con)
        result["metrics"] = _category("campaigns", con)
        result["attribution_status"] = "unverified"
        result["owner"] = "P7"
        return result


@router.get("/campaigns/{campaign_uid}/timeline")
def campaign_timeline(campaign_uid: str, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("campaign_timeline"), campaign_uid, con=con)


@router.get("/observations")
def observations(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        result = _category("observations", con)
        result["entities"] = _entities("p31_observations", limit, con=con)
        return result


@router.post("/observations")
def create_observation(data: EntityModel, request: Request,
                       current: dict = Depends(security.require("gtintel.observation.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p31_observations", data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/signals")
def signals(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        result = _category("signals", con)
        result["entities"] = _entities("p31_signals", limit, con=con)
        return result


@router.post("/signals")
def create_signal(data: EntityModel, request: Request,
                  current: dict = Depends(security.require("gtintel.signal.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p31_signals", data.data, data.reason,
                              user=current, request=request, con=con)


@router.post("/signals/{signal_uid}/correlate")
def correlate_signal(signal_uid: str, data: SignalModel, request: Request,
                     current: dict = Depends(security.require("gtintel.correlation.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("correlate_signal"), signal_uid, data.target_uid, data.score,
                    data.reason, user=current, request=request, con=con)


@router.get("/scores")
def scores(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        result = _category("scoring", con)
        result["entities"] = _entities("p31_scores", limit, con=con)
        return result


@router.post("/scores")
def create_score(data: EntityModel, request: Request,
                 current: dict = Depends(security.require("gtintel.score.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p31_scores", data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/scores/history")
def score_history(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p31_score_history", limit, con=con)


@router.get("/mitre")
def mitre(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        result = _category("mitre", con)
        result["entities"] = _entities("p31_mitre_techniques", limit, con=con)
        return result


@router.post("/mitre")
def create_mitre(data: EntityModel, request: Request,
                 current: dict = Depends(security.require("gtintel.mitre.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p31_mitre_techniques", data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/mitre/coverage")
def mitre_coverage(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("mitre_category"), con=con)


@router.get("/exposure")
def exposure(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("exposure", con)


@router.post("/exposure/assess")
def assess_exposure(data: ExposureModel, request: Request,
                    current: dict = Depends(security.require("gtintel.exposure.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("assess_exposure"), data.data, data.reason,
                    user=current, request=request, con=con)


@router.get("/vulnerabilities")
def vulnerabilities(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        result = _category("vulnerabilities", con)
        result["entities"] = _entities("p31_vulnerabilities", limit, con=con)
        return result


@router.get("/assets")
def assets(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        result = _category("assets", con)
        result["entities"] = _entities("p31_assets", limit, con=con)
        return result


@router.get("/remediation")
def remediation(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        result = _category("remediation", con)
        result["entities"] = _entities("p31_remediation_actions", limit, con=con)
        return result


@router.post("/remediation")
def create_remediation(data: EntityModel, request: Request,
                       current: dict = Depends(security.require("gtintel.remediation.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p31_remediation_actions", data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/risks")
def risks(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        result = _category("risk", con)
        result["entities"] = _entities("p31_risks", limit, con=con)
        return result


@router.post("/risk/score")
def score_risk(data: RiskModel, request: Request,
               current: dict = Depends(security.require("gtintel.risk.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("score_risk"), data.data, data.reason,
                    user=current, request=request, con=con)


@router.get("/geopolitics")
def geopolitics(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        result = _category("geopolitics", con)
        result["entities"] = _entities("p31_geopolitical_events", limit, con=con)
        return result


@router.post("/geopolitics")
def create_geopolitical_event(data: EntityModel, request: Request,
                              current: dict = Depends(security.require("gtintel.risk.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p31_geopolitical_events", data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/watchlist")
def watchlist(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        result = _category("watchlist", con)
        result["entities"] = _entities("p31_watchlist", limit, con=con)
        return result


@router.post("/watchlist")
def create_watchlist(data: EntityModel, request: Request,
                     current: dict = Depends(security.require("gtintel.watchlist.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p31_watchlist", data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/hunt-queue")
def hunt_queue(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        result = _category("hunt", con)
        result["entities"] = _entities("p31_hunt_queue", limit, con=con)
        return result


@router.post("/hunt-queue")
def create_hunt(data: EntityModel, request: Request,
                current: dict = Depends(security.require("gtintel.hunt.manage"))):
    with db.session(write=True) as con:
        return _create_entity("p31_hunt_queue", data.data, data.reason,
                              user=current, request=request, con=con)


@router.get("/metrics")
def metrics(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("metric_data"), _limit(limit), con=con)


@router.get("/ai-analyses")
def ai_analyses(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p31_ai_analyses", limit, con=con)


@router.post("/ai-analyses")
def ai_analysis(data: AiModel, request: Request,
                current: dict = Depends(security.require("gtintel.ai.analyze"))):
    with db.session(write=True) as con:
        return _run(_svc("ai_analysis"), data.question, data.reason,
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
                    current: dict = Depends(security.require("gtintel.export"))):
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
        return _lookup(_svc("notifications"), _limit(limit), con=con)


@router.get("/export-audit")
def export_audit(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("export_audit"), _limit(limit), con=con)


@router.post("/recalculate")
def recalculate(data: ReasonModel, request: Request,
                current: dict = Depends(security.require("gtintel.score.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("recalculate"), data.reason,
                    user=current, request=request, con=con)


@router.get("/baseline")
def baseline(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("baseline", con)


@router.get("/data-points")
def data_points(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _entities("p31_data_points", limit, con=con)


@router.get("/snapshots")
def snapshots(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("snapshots"), _limit(limit), con=con)


@router.get("/snapshot-series")
def snapshot_series(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("snapshot_series"), _limit(limit), con=con)


@router.get("/approvals")
def approvals(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("approvals"), _limit(limit), con=con)


@router.post("/approvals")
def approve(data: ApprovalModel, request: Request,
            current: dict = Depends(security.require("gtintel.policy.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("approve"), data.approval_uid, data.reason,
                    user=current, request=request, con=con)


@router.get("/objectives")
def objectives(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("objectives"), _limit(limit), con=con)


@router.get("/initiatives")
def initiatives(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("initiatives"), _limit(limit), con=con)
