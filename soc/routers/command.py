"""Phase 14: API des SOC Command Center und der Mission-Control-Operationen.

Alle Endpunkte nutzen ausschließlich bestehende Module und Tabellen. Jede
Änderung wird serverseitig autorisiert, validiert und im zentralen audit_log
mit alt/neu und Begründung protokolliert.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel

from .. import command_center, security
from ..api_helpers import actor, fail, integer

router = APIRouter(prefix="/api/command", tags=["command-center"])


class StatusData(BaseModel):
    status: str
    reason: str = ""


class SettingsData(BaseModel):
    updates: dict = {}


class AnalystStatusData(BaseModel):
    status: str
    note: str = ""


class AvailabilityData(BaseModel):
    starts_at: str
    ends_at: str
    status: str = "available"
    reason: str = ""


class TeamData(BaseModel):
    id: str
    name: str
    description: str = ""


class MemberData(BaseModel):
    user_id: int
    role: str = "member"


class TaskData(BaseModel):
    incident_id: int
    title: str
    description: str = ""
    assigned_to: str = ""
    due_at: str = ""
    priority: str = "P3"


class UpdatesData(BaseModel):
    updates: dict = {}


class AssignData(BaseModel):
    assigned_to: str = ""


class DependencyData(BaseModel):
    depends_on: int


class CommandRoleData(BaseModel):
    role: str
    user_id: int | None = None


class ToggleData(BaseModel):
    active: bool


class NotificationData(BaseModel):
    event_type: str
    title: str
    body: str = ""
    recipient: str = ""
    role: str = ""
    priority: str = "info"


class HandoverData(BaseModel):
    from_user_id: int
    to_user_id: int
    summary: str
    open_items: list = []


def _run(fn, *args, user: dict, request: Request, **kwargs):
    """Führt eine schreibende Operation mit Actor, IP und Audit-Kontext aus."""
    con = kwargs.pop("con")
    who, ip = actor(user, request)
    try:
        return fn(con, *args, actor=who, ip=ip, actor_id=user.get("user_id"), **kwargs)
    except ValueError as exc:
        code = 404 if "nicht vorhanden" in str(exc).lower() else 400
        fail(code, str(exc))


# ---------------------------------------------------------------------------
# Command Dashboard
# ---------------------------------------------------------------------------

@router.get("/overview")
def overview(current: dict = Depends(security.require("command_center.view"))):
    from .. import db
    with db.session() as con:
        return command_center.overview(con)


@router.get("/status")
def get_status(current: dict = Depends(security.require("command_center.view"))):
    from .. import db
    with db.session() as con:
        return command_center.status(con)


@router.post("/status")
def set_status(data: StatusData, request: Request,
               current: dict = Depends(security.require("command_center.manage"))):
    from .. import db
    with db.session(write=True) as con:
        return _run(command_center.set_status, data.status, data.reason,
                    user=current, request=request, con=con)


@router.get("/settings")
def get_settings(current: dict = Depends(security.require("command_center.view"))):
    from .. import db
    with db.session() as con:
        return command_center.settings(con)


@router.post("/settings")
def post_settings(data: SettingsData, request: Request,
                  current: dict = Depends(security.require("command_center.manage"))):
    from .. import db
    with db.session(write=True) as con:
        return _run(command_center.update_settings, data.updates,
                    user=current, request=request, con=con)


# ---------------------------------------------------------------------------
# Live Operations Wall
# ---------------------------------------------------------------------------

@router.get("/wall")
def wall(kind: str = "", severity: str = "", q: str = "", since: str = "", until: str = "",
         limit: int = 0, offset: int = 0,
         current: dict = Depends(security.require("operations.view"))):
    from .. import db
    with db.session() as con:
        try:
            return command_center.operations_wall(
                con, kind=kind, severity=severity, q=q, since=since, until=until,
                limit=limit or None, offset=integer(offset, 0))
        except ValueError as exc:
            fail(400, str(exc))


# ---------------------------------------------------------------------------
# Analysten und Teams
# ---------------------------------------------------------------------------

@router.get("/analysts")
def list_analysts(current: dict = Depends(security.require("analysts.view"))):
    from .. import db
    with db.session() as con:
        return {"items": command_center.analysts(con)}


@router.patch("/analysts/{user_id}/status")
def patch_analyst_status(user_id: int, data: AnalystStatusData, request: Request,
                         current: dict = Depends(security.require("analysts.manage"))):
    from .. import db
    with db.session(write=True) as con:
        return _run(command_center.set_analyst_status, user_id, data.status, data.note,
                    user=current, request=request, con=con)


@router.post("/analysts/{user_id}/availability")
def post_availability(user_id: int, data: AvailabilityData, request: Request,
                      current: dict = Depends(security.require("analysts.manage"))):
    from .. import db
    with db.session(write=True) as con:
        return _run(command_center.set_availability, user_id, data.starts_at, data.ends_at,
                    data.status, data.reason, user=current, request=request, con=con)


@router.delete("/analysts/availability/{availability_id}")
def delete_availability(availability_id: int, request: Request,
                        current: dict = Depends(security.require("analysts.manage"))):
    from .. import db
    with db.session(write=True) as con:
        return _run(command_center.remove_availability, availability_id,
                    user=current, request=request, con=con)


@router.get("/teams")
def list_teams(current: dict = Depends(security.require("teams.view"))):
    from .. import db
    with db.session() as con:
        return {"items": command_center.teams(con)}


@router.post("/teams")
def post_team(data: TeamData, request: Request,
              current: dict = Depends(security.require("teams.manage"))):
    from .. import db
    with db.session(write=True) as con:
        return _run(command_center.create_team, data.id, data.name, data.description,
                    user=current, request=request, con=con)


@router.post("/teams/{team_id}/members")
def post_member(team_id: str, data: MemberData, request: Request,
                current: dict = Depends(security.require("teams.manage"))):
    from .. import db
    with db.session(write=True) as con:
        return _run(command_center.add_team_member, team_id, data.user_id, data.role,
                    user=current, request=request, con=con)


@router.delete("/teams/{team_id}/members/{user_id}")
def delete_member(team_id: str, user_id: int, request: Request,
                  current: dict = Depends(security.require("teams.manage"))):
    from .. import db
    with db.session(write=True) as con:
        return _run(command_center.remove_team_member, team_id, user_id,
                    user=current, request=request, con=con)


# ---------------------------------------------------------------------------
# Aufgaben und Incident-Koordination
# ---------------------------------------------------------------------------

@router.get("/tasks")
def list_tasks(status: str = "", assignee: str = "", priority: str = "", incident_id: int = 0,
               q: str = "", limit: int = 100, offset: int = 0,
               current: dict = Depends(security.require("operations.view"))):
    from .. import db
    with db.session() as con:
        try:
            return command_center.tasks(con, status_filter=status, assignee=assignee,
                                        priority=priority, incident_id=incident_id, q=q,
                                        limit=integer(limit, 100, 1, 500),
                                        offset=integer(offset, 0))
        except ValueError as exc:
            fail(400, str(exc))


@router.post("/tasks")
def post_task(data: TaskData, request: Request,
              current: dict = Depends(security.require("tasks.manage"))):
    from .. import db
    with db.session(write=True) as con:
        return _run(command_center.create_task, data.incident_id, data.title, data.description,
                    data.assigned_to, data.due_at, data.priority,
                    user=current, request=request, con=con)


@router.patch("/tasks/{task_id}")
def patch_task(task_id: int, data: UpdatesData, request: Request,
               current: dict = Depends(security.require("tasks.manage"))):
    from .. import db
    with db.session(write=True) as con:
        return _run(command_center.update_task, task_id, data.updates,
                    user=current, request=request, con=con)


@router.post("/tasks/{task_id}/assign")
def assign_task(task_id: int, data: AssignData, request: Request,
                current: dict = Depends(security.require("tasks.assign"))):
    from .. import db
    with db.session(write=True) as con:
        return _run(command_center.assign_task, task_id, data.assigned_to,
                    user=current, request=request, con=con)


@router.post("/tasks/{task_id}/complete")
def complete_task(task_id: int, request: Request,
                  current: dict = Depends(security.require("tasks.manage"))):
    from .. import db
    with db.session(write=True) as con:
        return _run(command_center.complete_task, task_id,
                    user=current, request=request, con=con)


@router.post("/tasks/{task_id}/dependencies")
def post_dependency(task_id: int, data: DependencyData, request: Request,
                    current: dict = Depends(security.require("tasks.manage"))):
    from .. import db
    with db.session(write=True) as con:
        return _run(command_center.add_dependency, task_id, data.depends_on,
                    user=current, request=request, con=con)


@router.delete("/tasks/{task_id}/dependencies/{depends_on}")
def delete_dependency(task_id: int, depends_on: int, request: Request,
                      current: dict = Depends(security.require("tasks.manage"))):
    from .. import db
    with db.session(write=True) as con:
        return _run(command_center.remove_dependency, task_id, depends_on,
                    user=current, request=request, con=con)


@router.get("/incidents/{incident_id}/command")
def get_incident_command(incident_id: int,
                         current: dict = Depends(security.require("incidents.view"))):
    from .. import db
    with db.session() as con:
        try:
            return command_center.incident_command(con, incident_id)
        except ValueError as exc:
            fail(404, str(exc))


@router.post("/incidents/{incident_id}/command/roles")
def post_incident_role(incident_id: int, data: CommandRoleData, request: Request,
                       current: dict = Depends(security.require("incidents.coordinate"))):
    from .. import db
    if data.user_id is None:
        fail(400, "user_id erforderlich")
    with db.session(write=True) as con:
        return _run(command_center.assign_incident_role, incident_id, data.role, data.user_id,
                    user=current, request=request, con=con)


@router.delete("/incidents/{incident_id}/command/roles/{role}")
def delete_incident_role(incident_id: int, role: str, request: Request,
                         current: dict = Depends(security.require("incidents.coordinate"))):
    from .. import db
    with db.session(write=True) as con:
        return _run(command_center.remove_incident_role, incident_id, role,
                    user=current, request=request, con=con)


# ---------------------------------------------------------------------------
# Eskalationsmanagement
# ---------------------------------------------------------------------------

@router.get("/escalation/rules")
def get_escalation_rules(current: dict = Depends(security.require("operations.view"))):
    from .. import db
    with db.session() as con:
        return {"items": command_center.escalation_rules(con)}


@router.get("/escalation/events")
def get_escalation_events(limit: int = 100, offset: int = 0,
                          current: dict = Depends(security.require("operations.view"))):
    from .. import db
    with db.session() as con:
        return command_center.escalation_events(con, integer(limit, 100, 1, 500),
                                                integer(offset, 0))


@router.post("/escalation/rules/simulate")
def simulate_rule(data: dict, current: dict = Depends(security.require("operations.view"))):
    from .. import db
    with db.session() as con:
        try:
            return command_center.simulate_rule(con, data)
        except ValueError as exc:
            fail(400, str(exc))


@router.post("/escalation/rules")
def post_escalation_rule(data: dict, request: Request,
                         current: dict = Depends(security.require("operations.manage"))):
    from .. import db
    with db.session(write=True) as con:
        return _run(command_center.create_rule, data,
                    user=current, request=request, con=con)


@router.patch("/escalation/rules/{rule_id}")
def patch_escalation_rule(rule_id: int, data: dict, request: Request,
                          current: dict = Depends(security.require("operations.manage"))):
    from .. import db
    with db.session(write=True) as con:
        return _run(command_center.update_rule, rule_id, data,
                    user=current, request=request, con=con)


@router.post("/escalation/rules/{rule_id}/toggle")
def toggle_escalation_rule(rule_id: int, data: ToggleData, request: Request,
                           current: dict = Depends(security.require("operations.manage"))):
    from .. import db
    with db.session(write=True) as con:
        return _run(command_center.toggle_rule, rule_id, data.active,
                    user=current, request=request, con=con)


# ---------------------------------------------------------------------------
# Infrastruktur, Analytics, Benachrichtigungen, Schichten
# ---------------------------------------------------------------------------

@router.get("/infrastructure")
def get_infrastructure(current: dict = Depends(security.require("infrastructure.view"))):
    from .. import db
    with db.session() as con:
        return command_center.infrastructure(con)


@router.get("/analytics")
def get_analytics(days: int = 30,
                  current: dict = Depends(security.require("command_center.view"))):
    from .. import db
    with db.session() as con:
        try:
            return command_center.analytics(con, days)
        except ValueError as exc:
            fail(400, str(exc))


@router.get("/notifications")
def get_notifications(role: str = "", q: str = "", limit: int = 100, offset: int = 0,
                      current: dict = Depends(security.require("notifications.view"))):
    from .. import db
    with db.session() as con:
        return command_center.notifications(con, role=role, q=q,
                                            limit=integer(limit, 100, 1, 500),
                                            offset=integer(offset, 0))


@router.get("/notifications/routes")
def get_routes(current: dict = Depends(security.require("notifications.view"))):
    from .. import db
    with db.session() as con:
        return {"items": command_center.notification_routes(con)}


@router.post("/notifications/routes")
def post_route(data: dict, request: Request,
               current: dict = Depends(security.require("notifications.manage"))):
    from .. import db
    with db.session(write=True) as con:
        return _run(command_center.create_route, data,
                    user=current, request=request, con=con)


@router.patch("/notifications/routes/{route_id}")
def patch_route(route_id: int, data: dict, request: Request,
                current: dict = Depends(security.require("notifications.manage"))):
    from .. import db
    with db.session(write=True) as con:
        return _run(command_center.update_route, route_id, data,
                    user=current, request=request, con=con)


@router.delete("/notifications/routes/{route_id}")
def delete_route(route_id: int, request: Request,
                 current: dict = Depends(security.require("notifications.manage"))):
    from .. import db
    with db.session(write=True) as con:
        return _run(command_center.delete_route, route_id,
                    user=current, request=request, con=con)


@router.post("/notifications/send")
def post_notification(data: NotificationData, request: Request,
                      current: dict = Depends(security.require("notifications.manage"))):
    from .. import db
    with db.session(write=True) as con:
        return _run(command_center.send_notification, data.event_type, data.title, data.body,
                    data.recipient, data.role, data.priority,
                    user=current, request=request, con=con)


@router.get("/shifts")
def get_shifts(from_ts: str = "", to_ts: str = "", limit: int = 100, offset: int = 0,
               current: dict = Depends(security.require("shift_management.view"))):
    from .. import db
    with db.session() as con:
        try:
            return command_center.shifts(con, from_ts=from_ts, to_ts=to_ts,
                                         limit=integer(limit, 100, 1, 500),
                                         offset=integer(offset, 0))
        except ValueError as exc:
            fail(400, str(exc))


@router.post("/shifts")
def post_shift(data: dict, request: Request,
               current: dict = Depends(security.require("shift_management.manage"))):
    from .. import db
    with db.session(write=True) as con:
        return _run(command_center.create_shift, data,
                    user=current, request=request, con=con)


@router.post("/shifts/{shift_id}/assign")
def post_shift_assignment(shift_id: str, data: MemberData, request: Request,
                          current: dict = Depends(security.require("shift_management.manage"))):
    from .. import db
    with db.session(write=True) as con:
        return _run(command_center.assign_shift, shift_id, data.user_id, data.role,
                    user=current, request=request, con=con)


@router.post("/shifts/{shift_id}/handovers")
def post_handover(shift_id: str, data: HandoverData, request: Request,
                  current: dict = Depends(security.require("shift_management.manage"))):
    from .. import db
    with db.session(write=True) as con:
        return _run(command_center.create_handover, shift_id, data.from_user_id,
                    data.to_user_id, data.summary, data.open_items,
                    user=current, request=request, con=con)


@router.post("/handovers/{handover_id}/confirm")
def confirm_handover(handover_id: int, request: Request,
                     current: dict = Depends(security.require("shift_management.manage"))):
    from .. import db
    user_id = current.get("user_id")
    if not user_id:
        fail(400, "Benutzerkontext nicht verfügbar")
    with db.session(write=True) as con:
        return _run(command_center.confirm_handover, handover_id, int(user_id),
                    user=current, request=request, con=con)
