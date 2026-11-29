"""Phase 15: API des SOC Quality Assurance Centers.

Alle Lesezugriffe benötigen ``quality.view``. Jede schreibende Operation
verlangt eine eigene Berechtigung und eine Begründung; Actor, IP, Zeitpunkt,
Objekt sowie alt/neu werden im zentralen ``audit_log`` gespeichert.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from .. import db, quality, security
from ..api_helpers import actor, fail, integer

router = APIRouter(prefix="/api/quality", tags=["quality-assurance"])


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ReasonModel(StrictModel):
    reason: str = Field(default="", max_length=500)


class SettingsData(StrictModel):
    updates: dict
    reason: str = Field(default="", max_length=500)


class TestRunData(StrictModel):
    profile: str
    reason: str = Field(default="", max_length=500)


class DetectionReviewData(StrictModel):
    alert_id: int
    verdict: str
    reason: str = Field(default="", max_length=500)
    proposed_tuning: str = Field(default="", max_length=500)


class IssueData(StrictModel):
    title: str
    description: str = ""
    category: str = "general"
    severity: str = "medium"
    owner: str = ""
    evidence: dict = {}
    recommendation: str = ""
    data_quality: str = "unknown"
    due_at: str = ""
    reason: str = ""


class IssueUpdateData(StrictModel):
    updates: dict
    reason: str = Field(default="", max_length=500)


class NoteData(StrictModel):
    note: str
    reason: str = Field(default="", max_length=500)


class RcaData(StrictModel):
    issue_id: int
    method: str = "5_why"
    problem_statement: str
    contributing_factors: list = []
    root_cause: str = ""
    corrective_action: str = ""
    evidence: dict = {}
    confidence: str = "unknown"
    reason: str = ""


class RcaUpdateData(StrictModel):
    updates: dict
    reason: str = Field(default="", max_length=500)


class ImprovementData(StrictModel):
    title: str
    description: str = ""
    issue_id: int | None = None
    rca_id: int | None = None
    priority: str = "medium"
    owner: str = ""
    success_criteria: str = ""
    measured_effect: str = ""
    due_at: str = ""
    reason: str = ""


class ImprovementUpdateData(StrictModel):
    updates: dict
    reason: str = Field(default="", max_length=500)


class ChangeData(StrictModel):
    title: str
    change_type: str = "configuration"
    scope: str = ""
    risk: str = "unknown"
    rollback_available: bool = False
    improvement_id: int | None = None
    detail: str = ""
    implemented_at: str = ""
    reason: str = ""


class ChangeUpdateData(StrictModel):
    updates: dict
    reason: str = Field(default="", max_length=500)


class SloTargetData(StrictModel):
    name: str
    metric_key: str
    scope: str = "global"
    comparator: str = "min"
    target_value: float
    window_minutes: int = 60
    enabled: bool = True
    owner: str = ""
    description: str = ""
    reason: str = ""


def _run(fn, *args, user: dict, request: Request, con, **kwargs):
    who, ip = actor(user, request)
    try:
        return fn(con, *args, actor=who, ip=ip, actor_id=user.get("user_id"), **kwargs)
    except ValueError as exc:
        code = 404 if "nicht vorhanden" in str(exc).lower() else 400
        fail(code, str(exc))


def _reason(data) -> str:
    return getattr(data, "reason", "") or ""


# ---------------------------------------------------------------------------
# Dashboard, Module und Qualitätsbereiche
# ---------------------------------------------------------------------------

@router.get("/overview")
def overview(days: int = 7, current: dict = Depends(security.require("quality.view"))):
    with db.session() as con:
        return quality.overview(con, days)


@router.get("/modules")
def modules(days: int = 7, current: dict = Depends(security.require("quality.view"))):
    with db.session() as con:
        return quality.module_scores(con, days)


@router.get("/detection")
def detection(days: int = 7, limit: int = 100, offset: int = 0,
              current: dict = Depends(security.require("quality.view"))):
    with db.session() as con:
        return quality.detection_quality(con, days, limit, offset)


@router.post("/detection/reviews")
def create_detection_review(data: DetectionReviewData, request: Request,
                            current: dict = Depends(security.require("quality.review"))):
    with db.session(write=True) as con:
        return _run(quality.create_detection_review, data.alert_id, data.verdict, data.reason,
                    data.proposed_tuning, user=current, request=request, con=con)


@router.get("/data")
def data_quality(days: int = 7, current: dict = Depends(security.require("quality.view"))):
    with db.session() as con:
        return quality.data_quality(con, days)


@router.get("/integrations")
def integrations(limit: int = 100, current: dict = Depends(security.require("quality.view"))):
    with db.session() as con:
        return quality.integration_reliability(con, limit)


@router.get("/soar")
def soar(limit: int = 100, offset: int = 0,
         current: dict = Depends(security.require("quality.view"))):
    with db.session() as con:
        return quality.soar_quality(con, limit, offset)


@router.get("/performance")
def performance(current: dict = Depends(security.require("quality.view"))):
    with db.session() as con:
        return quality.performance(con)


@router.get("/slo")
def slo(limit: int = 100, current: dict = Depends(security.require("quality.view"))):
    with db.session() as con:
        return quality.slo_summary(con, limit)


@router.post("/slo/targets")
def create_slo_target(data: SloTargetData, request: Request,
                      current: dict = Depends(security.require("quality.slo.manage"))):
    with db.session(write=True) as con:
        return _run(quality.create_slo_target, data.model_dump(exclude={"reason"}),
                    reason=_reason(data), user=current, request=request, con=con)


@router.post("/slo/evaluate")
def evaluate_slo(data: ReasonModel, request: Request,
                 current: dict = Depends(security.require("quality.slo.manage"))):
    with db.session(write=True) as con:
        return _run(quality.evaluate_slo_targets, reason=_reason(data),
                    user=current, request=request, con=con)


@router.get("/security")
def security_quality(days: int = 7, current: dict = Depends(security.require("quality.view"))):
    with db.session() as con:
        return quality.security_quality(con, days)


@router.get("/ai/recommendations")
def ai_recommendations(limit: int = 100, current: dict = Depends(security.require("quality.view"))):
    with db.session() as con:
        return quality.ai_recommendations(con, limit)


# ---------------------------------------------------------------------------
# Test Management und Runner
# ---------------------------------------------------------------------------

@router.get("/test/profiles")
def test_profiles(current: dict = Depends(security.require("quality.view"))):
    return quality.test_profiles()


@router.get("/test/cases")
def test_cases(current: dict = Depends(security.require("quality.view"))):
    return quality.test_cases()


@router.get("/test/runs")
def test_runs(status: str = "", profile: str = "", limit: int = 100, offset: int = 0,
              current: dict = Depends(security.require("quality.view"))):
    with db.session() as con:
        return quality.list_test_runs(con, limit, offset, status, profile)


@router.post("/test/runs")
def start_test_run(data: TestRunData, request: Request,
                   current: dict = Depends(security.require("quality.test.run"))):
    with db.session(write=True) as con:
        return _run(quality.start_test_run, data.profile, reason=_reason(data),
                    user=current, request=request, con=con)


@router.get("/test/runs/{run_uid}")
def get_test_run(run_uid: str, current: dict = Depends(security.require("quality.view"))):
    with db.session() as con:
        try:
            return quality.get_test_run(con, run_uid)
        except ValueError as exc:
            fail(404, str(exc))


@router.post("/test/runs/{run_uid}/cancel")
def cancel_test_run(run_uid: str, data: ReasonModel, request: Request,
                    current: dict = Depends(security.require("quality.test.cancel"))):
    with db.session(write=True) as con:
        return _run(quality.cancel_test_run, run_uid, reason=_reason(data),
                    user=current, request=request, con=con)


# ---------------------------------------------------------------------------
# Quality Issues, RCA, Continuous Improvement, Regression
# ---------------------------------------------------------------------------

@router.get("/issues")
def issues(status: str = "", severity: str = "", q: str = "", limit: int = 100, offset: int = 0,
           current: dict = Depends(security.require("quality.view"))):
    with db.session() as con:
        return quality.list_issues(con, status, severity, q, limit, offset)


@router.post("/issues")
def create_issue(data: IssueData, request: Request,
                 current: dict = Depends(security.require("quality.issue.manage"))):
    payload = data.model_dump(exclude={"reason"})
    payload["reason"] = _reason(data)
    with db.session(write=True) as con:
        return _run(quality.create_issue, payload, reason=_reason(data),
                    user=current, request=request, con=con)


@router.get("/issues/{issue_uid}")
def get_issue(issue_uid: str, current: dict = Depends(security.require("quality.view"))):
    with db.session() as con:
        try:
            return quality.get_issue(con, issue_uid)
        except ValueError as exc:
            fail(404, str(exc))


@router.patch("/issues/{issue_uid}")
def update_issue(issue_uid: str, data: IssueUpdateData, request: Request,
                 current: dict = Depends(security.require("quality.issue.manage"))):
    with db.session(write=True) as con:
        return _run(quality.update_issue, issue_uid, data.updates, reason=_reason(data),
                    user=current, request=request, con=con)


@router.post("/issues/{issue_uid}/comments")
def comment_issue(issue_uid: str, data: NoteData, request: Request,
                  current: dict = Depends(security.require("quality.issue.manage"))):
    with db.session(write=True) as con:
        return _run(quality.add_issue_event, issue_uid, data.note, reason=_reason(data),
                    user=current, request=request, con=con)


@router.get("/rcas")
def rcas(limit: int = 100, offset: int = 0,
         current: dict = Depends(security.require("quality.view"))):
    with db.session() as con:
        return quality.list_rcas(con, limit, offset)


@router.post("/rcas")
def create_rca(data: RcaData, request: Request,
               current: dict = Depends(security.require("quality.rca.manage"))):
    payload = data.model_dump(exclude={"reason"})
    with db.session(write=True) as con:
        return _run(quality.create_rca, payload, reason=_reason(data),
                    user=current, request=request, con=con)


@router.patch("/rcas/{rca_uid}")
def update_rca(rca_uid: str, data: RcaUpdateData, request: Request,
               current: dict = Depends(security.require("quality.rca.manage"))):
    with db.session(write=True) as con:
        return _run(quality.update_rca, rca_uid, data.updates, reason=_reason(data),
                    user=current, request=request, con=con)


@router.get("/improvements")
def improvements(status: str = "", limit: int = 100, offset: int = 0,
                 current: dict = Depends(security.require("quality.view"))):
    with db.session() as con:
        return quality.list_improvements(con, status, limit, offset)


@router.post("/improvements")
def create_improvement(data: ImprovementData, request: Request,
                       current: dict = Depends(security.require("quality.improvement.manage"))):
    payload = data.model_dump(exclude={"reason"})
    with db.session(write=True) as con:
        return _run(quality.create_improvement, payload, reason=_reason(data),
                    user=current, request=request, con=con)


@router.patch("/improvements/{improvement_uid}")
def update_improvement(improvement_uid: str, data: ImprovementUpdateData, request: Request,
                       current: dict = Depends(security.require("quality.improvement.manage"))):
    with db.session(write=True) as con:
        return _run(quality.update_improvement, improvement_uid, data.updates,
                    reason=_reason(data), user=current, request=request, con=con)


@router.get("/changes")
def changes(limit: int = 100, offset: int = 0,
            current: dict = Depends(security.require("quality.view"))):
    with db.session() as con:
        return quality.list_changes(con, limit, offset)


@router.post("/changes")
def create_change(data: ChangeData, request: Request,
                  current: dict = Depends(security.require("quality.change.manage"))):
    payload = data.model_dump(exclude={"reason"})
    with db.session(write=True) as con:
        return _run(quality.create_change, payload, reason=_reason(data),
                    user=current, request=request, con=con)


@router.patch("/changes/{change_uid}")
def update_change(change_uid: str, data: ChangeUpdateData, request: Request,
                  current: dict = Depends(security.require("quality.change.manage"))):
    with db.session(write=True) as con:
        return _run(quality.update_change, change_uid, data.updates, reason=_reason(data),
                    user=current, request=request, con=con)


# ---------------------------------------------------------------------------
# Berichte und Einstellungen
# ---------------------------------------------------------------------------

class ReportData(StrictModel):
    kind: str
    format: str = "pdf"
    days: int = 7
    reason: str = Field(default="", max_length=500)


@router.get("/reports")
def reports(limit: int = 100, offset: int = 0,
            current: dict = Depends(security.require("quality.view"))):
    with db.session() as con:
        return quality.list_reports(con, limit, offset)


@router.post("/reports")
def create_report(data: ReportData, request: Request,
                  current: dict = Depends(security.require("quality.report.manage"))):
    with db.session(write=True) as con:
        result = _run(quality.build_report, data.kind, data.format, data.days,
                      reason=_reason(data), user=current, request=request, con=con)
    content = result.pop("content")
    headers = {"Content-Disposition": f'attachment; filename="{result["filename"]}"'}
    return Response(content=content, media_type=result["media_type"], headers=headers)


@router.get("/reports/{report_uid}")
def get_report(report_uid: str, current: dict = Depends(security.require("quality.view"))):
    with db.session() as con:
        try:
            row = quality.get_report(con, report_uid)
        except ValueError as exc:
            fail(404, str(exc))
        row.pop("content", None)
        return row


@router.get("/reports/{report_uid}/download")
def download_report(report_uid: str, current: dict = Depends(security.require("quality.report.manage"))):
    with db.session() as con:
        try:
            row = quality.get_report(con, report_uid)
        except ValueError as exc:
            fail(404, str(exc))
    media = {".pdf": "application/pdf", ".csv": "text/csv", ".json": "application/json"}
    suffix = "." + str(row.get("format", ""))
    return Response(content=row.get("content") or b"",
                    media_type=media.get(suffix, "application/octet-stream"),
                    headers={"Content-Disposition": f'attachment; filename="{row["filename"]}"'})


@router.get("/settings")
def get_settings(current: dict = Depends(security.require("quality.view"))):
    with db.session() as con:
        return quality.settings(con)


@router.post("/settings")
def post_settings(data: SettingsData, request: Request,
                  current: dict = Depends(security.require("quality.settings.manage"))):
    with db.session(write=True) as con:
        return _run(quality.update_settings, data.updates, reason=_reason(data),
                    user=current, request=request, con=con)
