"""Analytics, Reports und Audit Trail."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response

from .. import analytics as analytics_core, db, reports, security
from ..api_helpers import actor, fail, integer

router = APIRouter(tags=["analytics"])


@router.get("/api/analytics/overview")
def overview(user: dict = Depends(security.require("analytics.read"))):
    return analytics_core.overview()


@router.get("/api/analytics/detail")
def detail(user: dict = Depends(security.require("analytics.read"))):
    return analytics_core.analytics_detail()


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
def notifications(unread_only: bool = False, user: dict = Depends(security.current_user)):
    with db.session() as con:
        sql = ("SELECT n.*, EXISTS(SELECT 1 FROM notification_reads r "
               "WHERE r.notification_id=n.id AND r.username=?) AS read_by_user "
               "FROM notifications n WHERE (n.recipient='all' OR n.recipient=?)")
        args = [user["usr"], user["usr"]]
        if unread_only:
            sql += (" AND NOT EXISTS(SELECT 1 FROM notification_reads r2 "
                    "WHERE r2.notification_id=n.id AND r2.username=?)")
            args.append(user["usr"])
        sql += " ORDER BY n.id DESC LIMIT 100"
        return {"items": db.rows(con, sql, args)}


@router.post("/api/notifications/{notification_id}/read")
def mark_read(notification_id: int, user: dict = Depends(security.current_user)):
    with db.session(write=True) as con:
        allowed = db.one(con, "SELECT 1 FROM notifications WHERE id=? AND (recipient='all' OR recipient=?)",
                         (notification_id, user["usr"]))
        if not allowed:
            fail(404, "Benachrichtigung nicht gefunden")
        con.execute("INSERT OR REPLACE INTO notification_reads(notification_id,username,read_at) VALUES(?,?,?)",
                    (notification_id, user["usr"], db.now()))
    return {"ok": True}
