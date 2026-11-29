"""P16: API der sicheren SOC Cyber Range und Detection-Validierung.

Alle Endpunkte verlangen ``range.view``. Simulation, Abbruch, Regel- und
Einstellungsänderungen haben eigene Berechtigungen und erzeugen zentrale
Audit-Einträge. Es gibt keine Endpunkte für echte Angriffe oder Egress.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field

from .. import cyber_range, db, security
from ..api_helpers import actor, fail, integer

router = APIRouter(prefix="/api/range", tags=["cyber-range"])


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ReasonModel(StrictModel):
    reason: str = Field(default="", max_length=500)


class RunData(StrictModel):
    scenario_uid: str
    reason: str = Field(default="", max_length=500)


class RuleData(StrictModel):
    enabled: bool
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


def _lookup(fn, *args, con, **kwargs):
    """Read-only-Aufrufe ohne Actor-Argument, aber mit expliziten Fehlercodes."""
    try:
        return fn(con, *args, **kwargs)
    except LookupError as exc:
        fail(404, str(exc))
    except ValueError as exc:
        fail(400, str(exc))


@router.get("/overview")
def overview(days: int = 7, current: dict = Depends(security.require("range.view"))):
    days = integer(days, "days", 1, 365)
    with db.session() as con:
        return cyber_range.overview(con, days)


@router.get("/scenarios")
def scenarios(limit: int = 100, current: dict = Depends(security.require("range.view"))):
    with db.session() as con:
        return cyber_range.scenarios(con, integer(limit, "limit", 1, 500))


@router.get("/rules")
def rules(limit: int = 100, current: dict = Depends(security.require("range.view"))):
    with db.session() as con:
        return cyber_range.rules(con, integer(limit, "limit", 1, 500))


@router.get("/rules/history")
def rule_history(limit: int = 100, current: dict = Depends(security.require("range.view"))):
    with db.session() as con:
        return cyber_range.rule_history(con, integer(limit, "limit", 1, 500))


@router.patch("/rules/{rule_id}")
def toggle_rule(rule_id: str, data: RuleData, request: Request,
                current: dict = Depends(security.require("range.rule.manage"))):
    with db.session(write=True) as con:
        return _run(cyber_range.toggle_rule, rule_id, data.enabled,
                    user=current, request=request, con=con, reason=data.reason)


@router.get("/runs")
def runs(status: str = "", scenario_uid: str = "", limit: int = 100, offset: int = 0,
         current: dict = Depends(security.require("range.view"))):
    with db.session() as con:
        return cyber_range.list_runs(con, status, scenario_uid,
                                     integer(limit, "limit", 1, 500), integer(offset, "offset", 0, 100000))


@router.post("/runs")
def start_run(data: RunData, request: Request,
              current: dict = Depends(security.require("range.simulate"))):
    with db.session(write=True) as con:
        who, ip = actor(current, request)
        return _run(cyber_range.start_run, data.scenario_uid,
                    user=current, request=request, con=con, reason=data.reason)


@router.get("/runs/{run_uid}")
def get_run(run_uid: str, current: dict = Depends(security.require("range.view"))):
    with db.session() as con:
        return _lookup(cyber_range.get_run, run_uid, con=con)


@router.post("/runs/{run_uid}/cancel")
def cancel_run(run_uid: str, data: ReasonModel, request: Request,
               current: dict = Depends(security.require("range.cancel"))):
    with db.session(write=True) as con:
        return _run(cyber_range.cancel_run, run_uid, user=current, request=request,
                    con=con, reason=data.reason)


@router.get("/runs/{run_uid}/events")
def generated_events(run_uid: str, limit: int = 200, offset: int = 0,
                     current: dict = Depends(security.require("range.view"))):
    with db.session() as con:
        return _lookup(cyber_range.generated_events, run_uid, con=con,
                       limit=integer(limit, "limit", 1, 500),
                       offset=integer(offset, "offset", 0, 100000))


@router.get("/runs/{run_uid}/timeline")
def timeline(run_uid: str, current: dict = Depends(security.require("range.view"))):
    with db.session() as con:
        return _lookup(cyber_range.timeline, run_uid, con=con)


@router.post("/runs/{run_uid}/replay")
def replay(run_uid: str, current: dict = Depends(security.require("range.view"))):
    with db.session() as con:
        return _lookup(cyber_range.replay, run_uid, con=con)


@router.get("/validation")
def validation(run_uid: str = "", limit: int = 100,
               current: dict = Depends(security.require("range.view"))):
    with db.session() as con:
        return cyber_range.validation(con, run_uid, integer(limit, "limit", 1, 500))


@router.get("/metrics")
def metrics(limit: int = 100, current: dict = Depends(security.require("range.view"))):
    with db.session() as con:
        return cyber_range.metrics(con, integer(limit, "limit", 1, 500))


@router.get("/mitre/matrix")
def mitre_matrix(current: dict = Depends(security.require("range.view"))):
    with db.session() as con:
        return cyber_range.mitre_matrix(con)


@router.get("/audit")
def audit_events(limit: int = 100, current: dict = Depends(security.require("range.view"))):
    with db.session() as con:
        return cyber_range.audit_events(con, integer(limit, "limit", 1, 500))


@router.get("/reports")
def reports(days: int = 7, format: str = "json",
            current: dict = Depends(security.require("range.report.manage"))):
    days = integer(days, "days", 1, 365)
    if format not in ("json", "csv"):
        fail(400, "format muss json oder csv sein")
    with db.session() as con:
        return cyber_range.report(con, days, format)


@router.get("/settings")
def get_settings(current: dict = Depends(security.require("range.view"))):
    with db.session() as con:
        return cyber_range.settings(con)


@router.post("/settings")
def update_settings(data: SettingsData, request: Request,
                    current: dict = Depends(security.require("range.settings.manage"))):
    with db.session(write=True) as con:
        return _run(cyber_range.update_settings, data.updates, user=current,
                    request=request, con=con, reason=data.reason)
