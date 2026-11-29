"""Analytics, Reports und Audit Trail."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response

from .. import analytics as analytics_core, db, health as health_core, notifications, reports, security
from ..api_helpers import actor, fail, integer

router = APIRouter(tags=["analytics"])


@router.get("/api/analytics/overview")
def overview(user: dict = Depends(security.require("analytics.read"))):
    return analytics_core.overview()


@router.get("/api/analytics/detail")
def detail(user: dict = Depends(security.require("analytics.read"))):
    return analytics_core.analytics_detail()


@router.get("/api/system/health")
def system_health(user: dict = Depends(security.require("analytics.read"))):
    """Regelbasierter Systemzustand für die Leitstelle (kein Durchschnittswert)."""
    return health_core.snapshot()


@router.get("/api/reports/situation.pdf")
def situation_pdf(user: dict = Depends(security.require("reports.export"))):
    return Response(reports.situation_report(), media_type="application/pdf",
                    headers={"Content-Disposition": 'attachment; filename="soc-lagebericht.pdf"'})


@router.get("/api/reports/export/{kind}.csv")
def export_csv(kind: str, user: dict = Depends(security.require("reports.export"))):
    try:
        filename, content = reports.export_csv(kind)
    except ValueError:
        fail(404, "Unbekannter Exporttyp")
    return Response(content, media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@router.get("/api/audit")
def audit_log(actor_filter: str = "", action: str = "", entity: str = "", limit: int = 200,
              offset: int = 0, user: dict = Depends(security.require("audit.read"))):
    clauses, args = ["1=1"], []
    if actor_filter:
        clauses.append("actor LIKE ?"); args.append(f"%{actor_filter}%")
    if action:
        clauses.append("action LIKE ?"); args.append(f"%{action}%")
    if entity:
        clauses.append("entity=?"); args.append(entity)
    where = " WHERE " + " AND ".join(clauses)
    with db.session() as con:
        total = con.execute("SELECT COUNT(*) FROM audit_log" + where, args).fetchone()[0]
        rows = db.rows(con, "SELECT * FROM audit_log" + where + " ORDER BY id DESC LIMIT ? OFFSET ?",
                       (*args, integer(limit, 200, 1, 1000), integer(offset, 0, 0)))
    return {"total": total, "items": rows}


@router.get("/api/notifications")
def list_notifications(unread_only: bool = False, limit: int = 100, offset: int = 0,
                       from_date: str = "", ref_type: str = "",
                       user: dict = Depends(security.current_user)):
    """Eigene Benachrichtigungen inklusive Verlauf, pro User gelesen."""
    with db.session() as con:
        base = ("FROM notifications n LEFT JOIN notification_reads r "
                "ON r.notification_id=n.id AND r.username=? "
                "WHERE (n.recipient='all' OR n.recipient=?)")
        args = [user["usr"], user["usr"]]
        clauses = []
        if unread_only:
            clauses.append("r.notification_id IS NULL")
        if from_date:
            clauses.append("n.ts>=?")
            args.append(from_date)
        if ref_type:
            clauses.append("n.ref_type=?")
            args.append(ref_type)
        where = (" AND " + " AND ".join(clauses)) if clauses else ""
        total = con.execute("SELECT COUNT(*) " + base + where, args).fetchone()[0]
        sql = ("SELECT n.*, CASE WHEN r.notification_id IS NULL THEN 0 ELSE 1 END AS read_by_user, "
               "r.read_at " + base + where + " ORDER BY n.id DESC LIMIT ? OFFSET ?")
        rows = db.rows(con, sql, (*args, integer(limit, 100, 1, 500), integer(offset, 0, 0)))
    return {"total": total, "items": rows}


@router.post("/api/notifications/{notification_id}/read")
def mark_read(notification_id: int, user: dict = Depends(security.current_user)):
    with db.session(write=True) as con:
        allowed = db.one(con, "SELECT 1 FROM notifications WHERE id=? AND (recipient='all' OR recipient=?)",
                         (notification_id, user["usr"]))
        if not allowed:
            fail(404, "Benachrichtigung nicht gefunden")
        notifications.mark_read(con, notification_id, user["usr"])
    return {"ok": True}
