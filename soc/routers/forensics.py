"""P17: API des digitalen Forensiksystems.

Lesezugriffe benötigen ``forensics.view``. Erhebung, Integritätsprüfung,
Beweiskette, Analysen, Aufbewahrungsverfügungen und Exporte haben eigene
Berechtigungen. Jede schreibende Operation wird zentral auditiert.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, File, Request, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field

from .. import db, forensics, security
from ..api_helpers import actor, fail, integer

router = APIRouter(prefix="/api/forensics", tags=["digital-forensics"])


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ReasonModel(StrictModel):
    reason: str = Field(default="", max_length=500)


class CaseData(StrictModel):
    title: str
    description: str = ""
    case_type: str = "investigation"
    priority: str = "medium"
    incident_id: int | None = None
    lead: str = ""
    reason: str = Field(default="", max_length=500)


class CaseUpdate(StrictModel):
    updates: dict
    reason: str = Field(default="", max_length=500)


class AcquireData(StrictModel):
    source_type: str
    source_ref: str
    reason: str = Field(default="", max_length=500)


class IncidentData(StrictModel):
    incident_id: int
    reason: str = Field(default="", max_length=500)


class AnalysisData(StrictModel):
    analysis_type: str
    reason: str = Field(default="", max_length=500)


class TransferData(StrictModel):
    holder_to: str
    reason: str = Field(default="", max_length=500)


class SealData(StrictModel):
    sealed: bool
    reason: str = Field(default="", max_length=500)


class HoldData(StrictModel):
    evidence_uid: str = ""
    reason: str = Field(default="", max_length=500)


class FormatData(StrictModel):
    format: str = "json"
    reason: str = Field(default="", max_length=500)


class SettingsData(StrictModel):
    updates: dict
    reason: str = Field(default="", max_length=500)


def _run(fn, *args, user: dict, request: Request, con, **kwargs):
    who, ip = actor(user, request)
    try:
        return fn(con, *args, actor=who, ip=ip, actor_id=user.get("user_id"), **kwargs)
    except LookupError as exc:
        fail(404, str(exc))
    except ValueError as exc:
        fail(400, str(exc))
    except FileNotFoundError as exc:
        fail(404, str(exc))


def _lookup(fn, *args, con, **kwargs):
    try:
        return fn(con, *args, **kwargs)
    except LookupError as exc:
        fail(404, str(exc))
    except ValueError as exc:
        fail(400, str(exc))


@router.get("/overview")
def overview(days: int = 7, current: dict = Depends(security.require("forensics.view"))):
    with db.session() as con:
        return forensics.overview(con, integer(days, "days", 1, 365))


@router.get("/cases")
def cases(status: str = "", limit: int = 100, offset: int = 0,
          current: dict = Depends(security.require("forensics.view"))):
    with db.session() as con:
        return forensics.cases(con, status, integer(limit, "limit", 1, 500),
                               integer(offset, "offset", 0, 100000))


@router.post("/cases")
def create_case(data: CaseData, request: Request,
                current: dict = Depends(security.require("forensics.case.manage"))):
    with db.session(write=True) as con:
        return _run(forensics.create_case, data.title, data.description, data.case_type,
                    data.priority, data.incident_id, data.lead,
                    user=current, request=request, con=con, reason=data.reason)


@router.get("/cases/{case_uid}")
def get_case(case_uid: str, current: dict = Depends(security.require("forensics.view"))):
    with db.session() as con:
        return _lookup(forensics.get_case, case_uid, con=con)


@router.patch("/cases/{case_uid}")
def update_case(case_uid: str, data: CaseUpdate, request: Request,
                current: dict = Depends(security.require("forensics.case.manage"))):
    with db.session(write=True) as con:
        return _run(forensics.update_case, case_uid, data.updates,
                    user=current, request=request, con=con, reason=data.reason)


@router.post("/cases/{case_uid}/acquire")
def acquire(case_uid: str, data: AcquireData, request: Request,
            current: dict = Depends(security.require("forensics.evidence.collect"))):
    with db.session(write=True) as con:
        return _run(forensics.acquire_record, case_uid, data.source_type, data.source_ref,
                    user=current, request=request, con=con, reason=data.reason)


@router.post("/cases/{case_uid}/collect-incident")
def collect_incident(case_uid: str, data: IncidentData, request: Request,
                     current: dict = Depends(security.require("forensics.evidence.collect"))):
    with db.session(write=True) as con:
        return _run(forensics.collect_incident, case_uid, data.incident_id,
                    user=current, request=request, con=con, reason=data.reason)


@router.post("/cases/{case_uid}/upload")
async def upload(case_uid: str, file: UploadFile = File(...), reason: str = "",
                 current: dict = Depends(security.require("forensics.evidence.collect"))):
    data = await file.read()
    with db.session(write=True) as con:
        return _run(forensics.acquire_file, case_uid, file.filename or "", data,
                    user=current, request=Request(scope={"type": "http", "client": ("127.0.0.1", 0),
                                                         "headers": [], "method": "POST", "path": ""}),
                    con=con, reason=reason[:500])


@router.get("/evidence")
def evidence(source_type: str = "", hash_status: str = "", case_uid: str = "",
             limit: int = 100, offset: int = 0,
             current: dict = Depends(security.require("forensics.view"))):
    with db.session() as con:
        return forensics.evidence(con, source_type, hash_status, case_uid,
                                  integer(limit, "limit", 1, 500), integer(offset, "offset", 0, 100000))


@router.get("/evidence/{evidence_uid}")
def get_evidence(evidence_uid: str, current: dict = Depends(security.require("forensics.view"))):
    with db.session() as con:
        return _lookup(forensics.get_evidence, evidence_uid, con=con)


@router.post("/evidence/{evidence_uid}/verify")
def verify(evidence_uid: str, data: ReasonModel, request: Request,
           current: dict = Depends(security.require("forensics.evidence.verify"))):
    with db.session(write=True) as con:
        return _run(forensics.verify, evidence_uid, user=current, request=request,
                    con=con, reason=data.reason)


@router.post("/evidence/verify-all")
def verify_all(data: ReasonModel, request: Request,
               current: dict = Depends(security.require("forensics.evidence.verify"))):
    with db.session(write=True) as con:
        return _run(forensics.verify_all, user=current, request=request, con=con, reason=data.reason)


@router.get("/verifications")
def verifications(evidence_uid: str = "", outcome: str = "", limit: int = 200,
                  current: dict = Depends(security.require("forensics.view"))):
    with db.session() as con:
        return forensics.verifications(con, evidence_uid, outcome, integer(limit, "limit", 1, 500))


@router.post("/evidence/{evidence_uid}/transfer")
def transfer(evidence_uid: str, data: TransferData, request: Request,
             current: dict = Depends(security.require("forensics.custody.manage"))):
    with db.session(write=True) as con:
        return _run(forensics.transfer, evidence_uid, data.holder_to,
                    user=current, request=request, con=con, reason=data.reason)


@router.patch("/evidence/{evidence_uid}/seal")
def seal(evidence_uid: str, data: SealData, request: Request,
         current: dict = Depends(security.require("forensics.custody.manage"))):
    with db.session(write=True) as con:
        return _run(forensics.seal, evidence_uid, data.sealed,
                    user=current, request=request, con=con, reason=data.reason)


@router.get("/custody")
def custody(evidence_uid: str = "", case_uid: str = "", limit: int = 200,
            current: dict = Depends(security.require("forensics.view"))):
    with db.session() as con:
        return forensics.custody(con, evidence_uid, case_uid, integer(limit, "limit", 1, 500))


@router.post("/analyses")
def analyze(data: AnalysisData, request: Request,
            current: dict = Depends(security.require("forensics.analysis.manage"))):
    # evidence_uid wird über den Query-Parameter übergeben, damit das Modell
    # streng bleibt und keine unbekannten Felder akzeptiert.
    evidence_uid = request.query_params.get("evidence_uid", "")
    if not evidence_uid:
        fail(400, "evidence_uid ist erforderlich")
    with db.session(write=True) as con:
        return _run(forensics.analyze, evidence_uid, data.analysis_type,
                    user=current, request=request, con=con, reason=data.reason)


@router.get("/analyses")
def analyses(evidence_uid: str = "", case_uid: str = "", limit: int = 100,
             current: dict = Depends(security.require("forensics.view"))):
    with db.session() as con:
        return forensics.analyses(con, evidence_uid, case_uid, integer(limit, "limit", 1, 500))


@router.get("/findings")
def findings(case_uid: str = "", severity: str = "", limit: int = 200,
             current: dict = Depends(security.require("forensics.view"))):
    with db.session() as con:
        return forensics.findings(con, case_uid, severity, integer(limit, "limit", 1, 500))


@router.get("/artifacts")
def artifacts(case_uid: str = "", artifact_type: str = "", limit: int = 200,
              current: dict = Depends(security.require("forensics.view"))):
    with db.session() as con:
        return forensics.artifacts(con, case_uid, artifact_type, integer(limit, "limit", 1, 500))


@router.get("/timeline")
def timeline(case_uid: str, limit: int = 500,
             current: dict = Depends(security.require("forensics.view"))):
    with db.session() as con:
        return _lookup(forensics.timeline, case_uid, con=con,
                       limit=integer(limit, "limit", 1, 1000))


@router.get("/linked/alerts")
def linked_alerts(case_uid: str, limit: int = 200,
                  current: dict = Depends(security.require("forensics.view"))):
    with db.session() as con:
        return _lookup(forensics.linked_alerts, case_uid, con=con,
                       limit=integer(limit, "limit", 1, 500))


@router.get("/linked/incidents")
def linked_incidents(case_uid: str, limit: int = 100,
                     current: dict = Depends(security.require("forensics.view"))):
    with db.session() as con:
        return _lookup(forensics.linked_incidents, case_uid, con=con,
                       limit=integer(limit, "limit", 1, 500))


@router.get("/search")
def search(q: str, limit: int = 100,
           current: dict = Depends(security.require("forensics.view"))):
    with db.session() as con:
        return _lookup(forensics.search, q, con=con, limit=integer(limit, "limit", 1, 500))


@router.post("/cases/{case_uid}/holds")
def legal_hold(case_uid: str, data: HoldData, request: Request,
               current: dict = Depends(security.require("forensics.legal_hold.manage"))):
    with db.session(write=True) as con:
        return _run(forensics.legal_hold, case_uid, data.evidence_uid,
                    user=current, request=request, con=con, reason=data.reason)


@router.post("/holds/{hold_uid}/release")
def release_hold(hold_uid: str, data: ReasonModel, request: Request,
                 current: dict = Depends(security.require("forensics.legal_hold.manage"))):
    with db.session(write=True) as con:
        return _run(forensics.release_hold, hold_uid, user=current, request=request,
                    con=con, reason=data.reason)


@router.get("/holds")
def holds(case_uid: str = "", limit: int = 100,
          current: dict = Depends(security.require("forensics.view"))):
    with db.session() as con:
        return forensics.holds(con, case_uid, integer(limit, "limit", 1, 500))


@router.post("/cases/{case_uid}/reports")
def create_report(case_uid: str, data: FormatData, request: Request,
                  current: dict = Depends(security.require("forensics.report.manage"))):
    with db.session(write=True) as con:
        return _run(forensics.create_report, case_uid, data.format,
                    user=current, request=request, con=con, reason=data.reason)


@router.get("/reports")
def reports(case_uid: str = "", limit: int = 100,
            current: dict = Depends(security.require("forensics.view"))):
    with db.session() as con:
        return forensics.reports(con, case_uid, integer(limit, "limit", 1, 500))


@router.get("/reports/{report_uid}/download")
def download_report(report_uid: str,
                    current: dict = Depends(security.require("forensics.report.manage"))):
    with db.session() as con:
        filename, content, mime = _lookup(forensics.report_content, report_uid, con=con)
    return Response(content=content, media_type=mime,
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@router.post("/cases/{case_uid}/exports")
def create_export(case_uid: str, data: FormatData, request: Request,
                  current: dict = Depends(security.require("forensics.report.manage"))):
    with db.session(write=True) as con:
        return _run(forensics.create_export, case_uid, data.format,
                    user=current, request=request, con=con, reason=data.reason)


@router.get("/exports")
def exports(case_uid: str = "", limit: int = 100,
            current: dict = Depends(security.require("forensics.view"))):
    with db.session() as con:
        return forensics.exports(con, case_uid, integer(limit, "limit", 1, 500))


@router.get("/exports/{export_uid}/download")
def download_export(export_uid: str,
                    current: dict = Depends(security.require("forensics.report.manage"))):
    with db.session() as con:
        filename, content, mime = _lookup(forensics.export_content, export_uid, con=con)
    return Response(content=content, media_type=mime,
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@router.get("/audit")
def audit(limit: int = 200, current: dict = Depends(security.require("forensics.view"))):
    with db.session() as con:
        return forensics.audit_events(con, integer(limit, "limit", 1, 500))


@router.get("/settings")
def get_settings(current: dict = Depends(security.require("forensics.view"))):
    with db.session() as con:
        return forensics.settings(con)


@router.post("/settings")
def update_settings(data: SettingsData, request: Request,
                    current: dict = Depends(security.require("forensics.settings.manage"))):
    with db.session(write=True) as con:
        return _run(forensics.update_settings, data.updates, user=current,
                    request=request, con=con, reason=data.reason)
