"""P29 – Supply Chain Risk Center API.

Exakt 55 eindeutige Pfade unter ``/api/supply-chain-risk``. Alle Endpunkte
benötigen Authentifizierung; lesende Endpunkte benötigen ``supply.view``.
Mutationen benötigen eine Begründung (1–500 Zeichen) und das passende
``supply.*``-Recht. Es gibt keine externen Feeds, keine Signaturprüfung,
keine Provenance-Verifikation, keine automatischen Sanktionen, keine
automatische Patch-Empfehlung und keinen ausgehenden Netzwerkzugriff.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field

from .. import db, security
from ..api_helpers import actor, fail, integer

router = APIRouter(prefix="/api/supply-chain-risk", tags=["supply"])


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
    format: str = Field(default="csv", max_length=10)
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
        from .. import supply as service
    except ImportError as exc:
        fail(500, f"P29-Service nicht verfügbar: {exc}")
    return service


def _svc(*names: str):
    service = _service()
    for name in names:
        fn = getattr(service, name, None)
        if callable(fn):
            return fn
    fail(500, "P29-Service nicht verfügbar")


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
    "p29_settings": "supply.settings.manage", "p29_audit": "supply.settings.manage",
    "p29_sources": "supply.source.manage", "p29_connectors": "supply.connector.manage",
    "p29_connector_tests": "supply.connector.manage", "p29_approvals": "supply.settings.manage",
    "p29_references": "supply.reference.manage",
    "p29_suppliers": "supply.supplier.manage",
    "p29_supplier_assessments": "supply.supplier.manage",
    "p29_products": "supply.product.manage",
    "p29_components": "supply.component.manage",
    "p29_dependencies": "supply.dependency.manage",
    "p29_artifacts": "supply.artifact.manage",
    "p29_artifact_hashes": "supply.artifact.manage",
    "p29_declarations": "supply.declaration.manage",
    "p29_declaration_items": "supply.declaration.manage",
    "p29_access_refs": "supply.access.manage",
    "p29_risks": "supply.risk.manage", "p29_risk_treatments": "supply.risk.manage",
    "p29_incidents": "supply.incident.manage", "p29_incident_impacts": "supply.incident.manage",
    "p29_reviews": "supply.review.manage", "p29_review_findings": "supply.review.manage",
    "p29_exceptions": "supply.exception.manage",
    "p29_exception_conditions": "supply.exception.manage",
    "p29_posture_scores": "supply.posture.manage",
    "p29_posture_history": "supply.posture.manage",
    "p29_evidence_refs": "supply.evidence.manage",
    "p29_evidence_links": "supply.evidence.manage",
    "p29_changes": "supply.change.manage", "p29_change_impacts": "supply.change.manage",
    "p29_gaps": "supply.change.manage",
    "p29_objectives": "supply.settings.manage", "p29_initiatives": "supply.settings.manage",
    "p29_metrics": "supply.settings.manage", "p29_data_points": "supply.posture.manage",
    "p29_snapshots": "supply.posture.manage", "p29_baselines": "supply.settings.manage",
    "p29_analysis": "supply.posture.manage", "p29_flag_state": "supply.settings.manage",
    "p29_notifications": "supply.settings.manage", "p29_reports": "supply.report.manage",
    "p29_export_audit": "supply.export",
}


def view_permission(current: dict = Depends(security.require("supply.view"))) -> dict:
    return current


def entity_permission(table: str, current: dict = Depends(security.current_user)) -> dict:
    permission = _TABLE_PERMISSIONS.get(table)
    if permission is None:
        fail(400, "Ungültige Entität")
    if not security.has_permission(current, permission):
        fail(403, f"Berechtigung '{permission}' fehlt")
    return current


def _entities(table: str, limit: int, con) -> dict:
    if table not in _service().P29_TABLES:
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
                    current: dict = Depends(security.require("supply.settings.manage"))):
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
                   current: dict = Depends(security.require("supply.source.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("import_document"), data.document, data.source, data.source_ref,
                    data.reason, user=current, request=request, con=con)


@router.get("/connectors")
def connectors(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("connectors"), _limit(limit), con=con)


@router.post("/connectors")
def prepare_connector(data: ConnectorModel, request: Request,
                      current: dict = Depends(security.require("supply.connector.manage"))):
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
                   current: dict = Depends(security.require("supply.connector.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("test_connector"), connector_uid, data.reason,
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


@router.get("/suppliers")
def suppliers(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("suppliers", con)


@router.get("/suppliers/{supplier_uid}/assessments")
def supplier_assessments(supplier_uid: str, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("supplier_assessments"), supplier_uid, con=con)


@router.get("/products")
def products(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("products", con)


@router.get("/components")
def components(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("components", con)


@router.get("/dependencies")
def dependencies(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("dependencies", con)


@router.get("/artifacts")
def artifacts(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("artifacts", con)


@router.get("/artifacts/{artifact_uid}/hashes")
def artifact_hashes(artifact_uid: str, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("artifact_hashes"), artifact_uid, con=con)


@router.get("/declarations")
def declarations(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("declarations", con)


@router.get("/declarations/{declaration_uid}/items")
def declaration_items(declaration_uid: str, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("declaration_items"), declaration_uid, con=con)


@router.get("/access-references")
def access_references(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("access_refs", con)


@router.get("/references")
def references(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("references", con)


@router.get("/search")
def search(q: str = "", limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("search"), q, _limit(limit), con=con)


@router.get("/risks")
def risks(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("risks", con)


@router.get("/risks/{risk_uid}/treatments")
def risk_treatments(risk_uid: str, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("risk_treatments"), risk_uid, con=con)


@router.get("/incidents")
def incidents(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("incidents", con)


@router.get("/incidents/{incident_uid}/impacts")
def incident_impacts(incident_uid: str, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("incident_impacts"), incident_uid, con=con)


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


@router.get("/posture")
def posture(current: dict = Depends(view_permission)):
    with db.session() as con:
        return _category("posture", con)


@router.post("/posture/assess")
def assess_posture(data: ReasonModel, request: Request,
                   current: dict = Depends(security.require("supply.posture.manage"))):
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
             current: dict = Depends(security.require("supply.posture.manage"))):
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
                    current: dict = Depends(security.require("supply.settings.manage"))):
    with db.session(write=True) as con:
        return _run(_svc("decide_approval"), approval_uid, data.decision, data.reason,
                    user=current, request=request, con=con)


@router.post("/recalculate")
def recalculate(data: ReasonModel, request: Request,
                current: dict = Depends(security.require("supply.posture.manage"))):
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
                    current: dict = Depends(security.require("supply.export"))):
    with db.session(write=True) as con:
        content, media, report_uid = _run(
            _svc("generate_report"), data.report_type, data.format, data.period_from,
            data.period_to, user=current, request=request, con=con, reason=data.reason)
    extension = str(data.format or "csv").lower()
    uid = str(report_uid).replace('"', "").replace("\r", "").replace("\n", "")
    return Response(content=content, media_type=media or "application/json",
                    headers={"Content-Disposition": f'attachment; filename="{uid}.{extension}"',
                             "X-Report-Uid": uid})


@router.get("/export-audit")
def export_audit(limit: int = 200, current: dict = Depends(view_permission)):
    with db.session() as con:
        return _lookup(_svc("export_audit"), _limit(limit), con=con)
