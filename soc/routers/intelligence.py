"""Phase 11: SOC Intelligence & Risk Center.

Alle Endpunkte nutzen ausschließlich bestehende SOC-Tabellen und die zentrale
Risiko-Engine. Es werden keine erfundenen Kennzahlen oder Beziehungen erzeugt.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Request, Response, status as http_status
from pydantic import BaseModel, Field

from .. import db, risk_engine, security
from ..api_helpers import actor, fail, integer
from ..reports import build_pdf

router = APIRouter(prefix="/api/intelligence", tags=["intelligence-risk-center"])


class StatusUpdate(BaseModel):
    status: str = Field(min_length=1, max_length=40)
    reason: str = Field(default="", max_length=500)


class RiskCaseCreate(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    description: str = Field(default="", max_length=2000)
    owner: str = Field(default="", max_length=120)
    priority: str = Field(default="Zeitnah", max_length=40)
    due_at: str = Field(default="", max_length=40)


class CaseLink(BaseModel):
    link_type: str = Field(min_length=1, max_length=40)
    ref_module: str = Field(min_length=1, max_length=40)
    ref_id: str = Field(min_length=1, max_length=120)


class CaseComment(BaseModel):
    comment: str = Field(min_length=1, max_length=2000)


class RiskAcceptance(BaseModel):
    reason: str = Field(min_length=5, max_length=1000)
    approver: str = Field(default="", max_length=120)
    expires_at: str = Field(default="", max_length=40)


class ConfigUpdate(BaseModel):
    value: str = Field(min_length=1, max_length=200)


def _j(value, default):
    try:
        parsed = json.loads(str(value or ""))
        return parsed if isinstance(parsed, type(default)) else default
    except (ValueError, TypeError):
        return default


def _audit(con, who, ip, action, entity, entity_id, detail, user_id=None, severity="info"):
    db.audit(con, who, action, entity, entity_id, detail, actor_id=user_id, ip=ip, severity=severity)


def _case(con, case_id: int):
    row = db.one(con, "SELECT * FROM risk_cases WHERE id=?", (case_id,))
    if not row:
        fail(http_status.HTTP_404_NOT_FOUND, "Risk Case nicht gefunden")
    return row


# ---------------------------------------------------------------------------
# Dashboard, Score, Posture
# ---------------------------------------------------------------------------

@router.get("/dashboard")
def dashboard(current: dict = Depends(security.require("intelligence.view"))):
    with db.session() as con:
        score = db.one(con, "SELECT * FROM security_score_snapshots ORDER BY id DESC LIMIT 1")
        latest_risk = db.one(con, "SELECT COUNT(*) n FROM risk_assessments WHERE level IN ('critical','high') "
                                  "AND ts>=?", ((datetime.now(timezone.utc) - timedelta(days=7)).isoformat(),))["n"]
        return {
            "security_score": score["score"] if score else None,
            "security_grade": score["grade"] if score else "unknown",
            "score_ts": score["ts"] if score else None,
            "data_quality": score["data_quality"] if score else 0,
            "critical_incidents": db.one(con, "SELECT COUNT(*) n FROM incidents WHERE status NOT IN "
                                              "('closed','resolved','Gelöst') AND priority_code='P1'")["n"],
            "open_incidents": db.one(con, "SELECT COUNT(*) n FROM incidents WHERE status NOT IN "
                                          "('closed','resolved','Gelöst')")["n"],
            "critical_vulnerabilities": db.one(con, "SELECT COUNT(*) n FROM vulnerabilities WHERE closed_at IS NULL "
                                                    "AND (UPPER(severity)='CRITICAL' OR cvss>=9.0)")["n"],
            "active_iocs": db.one(con, "SELECT COUNT(*) n FROM iocs WHERE active=1 AND is_demo=0")["n"],
            "open_alerts": db.one(con, "SELECT COUNT(*) n FROM alerts WHERE status IN "
                                       "('new','acknowledged','in_progress')")["n"],
            "monitored_assets": db.one(con, "SELECT COUNT(*) n FROM assets WHERE is_demo=0")["n"],
            "at_risk_assets": latest_risk,
            "active_soar_runs": db.one(con, "SELECT COUNT(*) n FROM soar_executions WHERE status IN "
                                            "('running','pending')")["n"],
            "failed_automations": db.one(con, "SELECT COUNT(*) n FROM soar_executions WHERE status IN "
                                              "('failed','error')")["n"],
            "overdue_remediations": db.one(con, "SELECT COUNT(*) n FROM vulnerabilities WHERE closed_at IS NULL "
                                                "AND due_date<>'' AND due_date<?", (db.now(),))["n"],
            "source_availability": db.one(con, "SELECT COUNT(*) ok,COUNT(*) total FROM data_sources WHERE enabled=1"),
            "open_risk_cases": db.one(con, "SELECT COUNT(*) n FROM risk_cases WHERE status NOT IN "
                                          "('Geschlossen','Behoben','Akzeptiert')")["n"],
            "open_recommendations": db.one(con, "SELECT COUNT(*) n FROM security_recommendations WHERE status='offen'")["n"],
        }


@router.get("/score")
def get_score(current: dict = Depends(security.require("intelligence.view"))):
    with db.session() as con:
        row = db.one(con, "SELECT * FROM security_score_snapshots ORDER BY id DESC LIMIT 1")
        if not row:
            return {"available": False, "reason": "Noch keine Score-Berechnung durchgeführt",
                    "grade": "unknown", "score": None}
        return {"available": True, "score": row["score"], "grade": row["grade"], "ts": row["ts"],
                "period": row["period"], "scope": row["scope"], "asset_group": row["asset_group"],
                "factors": _j(row["factors"], []), "data_quality": row["data_quality"],
                "data_quality_level": row["data_quality_level"], "sources": _j(row["sources"], []),
                "limitations": _j(row["limitations"], []),
                "model_version": db.one(con, "SELECT value FROM risk_config WHERE key='score.model_version'")}
        

@router.get("/score/history")
def score_history(period: str = "", limit: int = 100,
                  current: dict = Depends(security.require("intelligence.view"))):
    with db.session() as con:
        sql = "SELECT * FROM security_score_snapshots WHERE 1=1"
        args = []
        if period:
            sql += " AND period=?"
            args.append(period)
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(integer(limit, 100, 1, 500))
        return {"items": db.rows(con, sql, tuple(args))}


@router.post("/recalculate")
def recalculate(request: Request, current: dict = Depends(security.require("intelligence.manage"))):
    who, ip = actor(current, request)
    with db.session(write=True) as con:
        score = risk_engine.calculate_security_score(con, actor=who)
        posture = risk_engine.assess_posture(con, actor=who)
        _audit(con, who, ip, "intelligence_recalculated", "intelligence", "score",
               f"score={score['score']}; posture={len(posture)}", current.get("user_id"))
        return {"score": score, "posture": posture}


@router.get("/posture")
def posture(current: dict = Depends(security.require("intelligence.view"))):
    with db.session() as con:
        rows = db.rows(con, "SELECT * FROM posture_assessments WHERE id IN "
                            "(SELECT MAX(id) FROM posture_assessments GROUP BY category) "
                            "ORDER BY category")
        for r in rows:
            r["recommendations"] = _j(r["recommendations"], [])
            r["sources"] = _j(r["sources"], [])
        return {"items": rows}


@router.get("/posture/history")
def posture_history(category: str = "", limit: int = 200,
                    current: dict = Depends(security.require("intelligence.view"))):
    with db.session() as con:
        sql = "SELECT * FROM posture_assessments WHERE 1=1"
        args = []
        if category:
            sql += " AND category=?"
            args.append(category)
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(integer(limit, 200, 1, 500))
        return {"items": db.rows(con, sql, tuple(args))}


# ---------------------------------------------------------------------------
# Intelligence Feed & Korrelationen
# ---------------------------------------------------------------------------

@router.get("/feed")
def feed(category: str = "", severity: str = "", source: str = "", asset_id: str = "",
         status: str = "", date_from: str = "", date_to: str = "", limit: int = 100,
         current: dict = Depends(security.require("intelligence.view"))):
    with db.session() as con:
        sql = "SELECT * FROM intelligence_feed WHERE 1=1"
        args = []
        for field, value in (("category", category), ("severity", severity),
                             ("source_module", source), ("asset_id", asset_id), ("status", status)):
            if value:
                sql += f" AND {field}=?"
                args.append(value)
        if date_from:
            sql += " AND ts>=?"
            args.append(date_from)
        if date_to:
            sql += " AND ts<=?"
            args.append(date_to)
        sql += " ORDER BY ts DESC LIMIT ?"
        args.append(integer(limit, 100, 1, 500))
        return {"items": db.rows(con, sql, tuple(args))}


@router.post("/feed/refresh")
def refresh_feed(request: Request, current: dict = Depends(security.require("intelligence.manage"))):
    who, ip = actor(current, request)
    with db.session(write=True) as con:
        items = risk_engine.build_feed(con)
        _audit(con, who, ip, "intelligence_feed_refreshed", "intelligence", "feed",
               f"{len(items)} Einträge", current.get("user_id"))
        return {"items": items, "count": len(items)}


@router.get("/correlations")
def correlations(limit: int = 100, current: dict = Depends(security.require("intelligence.view"))):
    with db.session() as con:
        return {"items": db.rows(con, "SELECT * FROM intelligence_correlations "
                                      "ORDER BY id DESC LIMIT ?", (integer(limit, 100, 1, 500),))}


@router.post("/correlations/run")
def run_correlations(request: Request, window_minutes: int = 60,
                     current: dict = Depends(security.require("intelligence.manage"))):
    who, ip = actor(current, request)
    with db.session(write=True) as con:
        results = risk_engine.correlate(con, integer(window_minutes, 60, 5, 1440))
        _audit(con, who, ip, "intelligence_correlations_run", "intelligence", "correlations",
               f"{len(results)} Korrelationen", current.get("user_id"))
        return {"items": results, "count": len(results)}


# ---------------------------------------------------------------------------
# Risikobewertungen
# ---------------------------------------------------------------------------

@router.get("/risk/assessments")
def risk_assessments(asset_id: str = "", level: str = "", category: str = "", limit: int = 100,
                     current: dict = Depends(security.require("risk.view"))):
    with db.session() as con:
        sql = ("SELECT a.* FROM risk_assessments a WHERE a.id IN "
               "(SELECT MAX(id) FROM risk_assessments GROUP BY asset_id,category)")
        args = []
        for field, value in (("asset_id", asset_id), ("level", level), ("category", category)):
            if value:
                sql += f" AND a.{field}=?"
                args.append(value)
        sql += " ORDER BY a.score DESC LIMIT ?"
        args.append(integer(limit, 100, 1, 500))
        items = db.rows(con, sql, tuple(args))
        for r in items:
            for key in ("factors", "evidence", "recommendations", "sources", "limitations"):
                r[key] = _j(r[key], [])
        return {"items": items}


@router.get("/risk/{assessment_uid}")
def risk_detail(assessment_uid: str, current: dict = Depends(security.require("risk.view"))):
    with db.session() as con:
        row = db.one(con, "SELECT * FROM risk_assessments WHERE assessment_uid=?", (assessment_uid,))
        if not row:
            fail(http_status.HTTP_404_NOT_FOUND, "Risikobewertung nicht gefunden")
        for key in ("factors", "evidence", "recommendations", "sources", "limitations"):
            row[key] = _j(row[key], [])
        return row


@router.get("/risk/history/{asset_id}")
def risk_history(asset_id: str, limit: int = 100,
                 current: dict = Depends(security.require("risk.view"))):
    with db.session() as con:
        return {"items": db.rows(con, "SELECT * FROM risk_history WHERE asset_id=? "
                                      "ORDER BY id DESC LIMIT ?",
                                 (asset_id, integer(limit, 100, 1, 500)))}


@router.post("/risk/calculate")
def calculate_risks(request: Request, current: dict = Depends(security.require("risk.manage"))):
    who, ip = actor(current, request)
    with db.session(write=True) as con:
        cfg = risk_engine.config_values(con)
        results = []
        for asset in db.rows(con, "SELECT id FROM assets WHERE is_demo=0"):
            result = risk_engine.assess_asset(con, asset["id"], cfg)
            results.append(risk_engine.persist_assessment(con, result, who))
        _audit(con, who, ip, "risk_assessments_calculated", "intelligence", "risk",
               f"{len(results)} Assets bewertet", current.get("user_id"))
        return {"count": len(results), "items": [{"asset_id": r["asset_id"], "score": r["score"],
                                                  "level": r["level"]} for r in results]}


@router.get("/config")
def get_config(current: dict = Depends(security.require("risk.view"))):
    with db.session() as con:
        return {"items": db.rows(con, "SELECT * FROM risk_config ORDER BY key"),
                "defaults": risk_engine.DEFAULT_CONFIG}


@router.put("/config/{key}")
def update_config(key: str, body: ConfigUpdate, request: Request,
                  current: dict = Depends(security.require("risk_config.manage"))):
    if key not in risk_engine.DEFAULT_CONFIG:
        fail(http_status.HTTP_404_NOT_FOUND, "Unbekannter Konfigurationsschlüssel")
    try:
        value = float(body.value)
    except ValueError:
        fail(http_status.HTTP_400_BAD_REQUEST, "Numerischer Wert erforderlich")
    maximum = risk_engine.MAX_CONFIG.get(key)
    if value < 0 or (maximum is not None and value > maximum):
        fail(http_status.HTTP_400_BAD_REQUEST,
             f"Wert außerhalb des erlaubten Bereichs (0–{maximum or 'unbegrenzt'})")
    who, ip = actor(current, request)
    with db.session(write=True) as con:
        old = db.one(con, "SELECT value FROM risk_config WHERE key=?", (key,))
        con.execute("INSERT INTO risk_config(key,value,description,updated_by,updated_at) "
                    "VALUES(?,?,?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,"
                    "updated_by=excluded.updated_by,updated_at=excluded.updated_at",
                    (key, str(value), risk_engine.DEFAULT_CONFIG.get(key, ""), who, db.now()))
        _audit(con, who, ip, "risk_config_updated", "intelligence", key,
               f"alt={old['value'] if old else '–'} neu={value}", current.get("user_id"), "warning")
        return {"key": key, "value": value}


# ---------------------------------------------------------------------------
# Asset Intelligence
# ---------------------------------------------------------------------------

@router.get("/assets/{asset_id}")
def asset_intelligence(asset_id: str, current: dict = Depends(security.require("intelligence.view"))):
    with db.session() as con:
        asset = db.one(con, "SELECT * FROM assets WHERE id=?", (asset_id,))
        if not asset:
            fail(http_status.HTTP_404_NOT_FOUND, "Asset nicht gefunden")
        profile = db.one(con, "SELECT * FROM asset_risk_profiles WHERE asset_id=? ORDER BY id DESC LIMIT 1",
                         (asset_id,))
        risk = db.one(con, "SELECT * FROM risk_assessments WHERE asset_id=? ORDER BY id DESC LIMIT 1",
                      (asset_id,))
        relations = []
        for v in db.rows(con, "SELECT cve,severity,patch_status FROM vulnerabilities WHERE asset_id=? "
                              "AND closed_at IS NULL", (asset_id,)):
            relations.append({"type": "schwachstelle", "ref": v["cve"], "detail": v["severity"],
                              "confidence": "confirmed"})
        for i in db.rows(con, "SELECT incident_uid,title,status FROM incidents WHERE affected_systems LIKE ? "
                              "OR systems LIKE ? LIMIT 20", ("%" + asset_id + "%", "%" + asset["name"] + "%")):
            relations.append({"type": "incident", "ref": i["incident_uid"], "detail": i["title"],
                              "confidence": "probable"})
        for n in db.rows(con, "SELECT dst_ip,dst_port,suspicious FROM network_connections WHERE asset_id=? "
                              "ORDER BY id DESC LIMIT 20", (asset_id,)):
            relations.append({"type": "netzwerkverbindung", "ref": n["dst_ip"] + ":" + n["dst_port"],
                              "detail": "auffällig" if n["suspicious"] else "beobachtet",
                              "confidence": "confirmed" if n["suspicious"] else "possible"})
        for a in db.rows(con, "SELECT alert_uid,title,severity FROM alerts WHERE systems LIKE ? "
                              "OR dst_ip=? OR src_ip=? LIMIT 20", ("%" + asset_id + "%", asset.get("ip"), asset.get("ip"))):
            relations.append({"type": "alert", "ref": a["alert_uid"], "detail": a["title"],
                              "confidence": "confirmed"})
        return {"asset": asset,
                "risk": {"score": risk["score"], "level": risk["level"],
                         "factors": _j(risk["factors"], [])} if risk else None,
                "profile": profile, "relations": relations,
                "data_sources": db.rows(con, "SELECT id,name,status FROM data_sources WHERE enabled=1")}


# ---------------------------------------------------------------------------
# MITRE ATT&CK Coverage
# ---------------------------------------------------------------------------

@router.get("/mitre/coverage")
def mitre_coverage(current: dict = Depends(security.require("intelligence.view"))):
    with db.session() as con:
        rows = db.rows(con, "SELECT * FROM detection_coverage ORDER BY technique_code")
        return {"items": rows,
                "note": "Regel vorhanden bedeutet nicht zuverlässige Erkennung. "
                        "Status unterscheidet Regel, Test, Auslösung und echte Ereignisse."}


@router.post("/mitre/refresh")
def refresh_coverage(request: Request, current: dict = Depends(security.require("intelligence.manage"))):
    who, ip = actor(current, request)
    with db.session(write=True) as con:
        rows = risk_engine.mitre_coverage(con)
        _audit(con, who, ip, "mitre_coverage_refreshed", "intelligence", "mitre",
               f"{len(rows)} Techniken", current.get("user_id"))
        return {"count": len(rows)}


# ---------------------------------------------------------------------------
# Empfehlungen
# ---------------------------------------------------------------------------

@router.get("/recommendations")
def recommendations(status: str = "", priority: str = "", limit: int = 100,
                    current: dict = Depends(security.require("intelligence.view"))):
    with db.session() as con:
        sql = "SELECT * FROM security_recommendations WHERE 1=1"
        args = []
        if status:
            sql += " AND status=?"
            args.append(status)
        if priority:
            sql += " AND priority=?"
            args.append(priority)
        sql += " ORDER BY ts DESC LIMIT ?"
        args.append(integer(limit, 100, 1, 500))
        return {"items": db.rows(con, sql, tuple(args))}


@router.post("/recommendations/refresh")
def refresh_recommendations(request: Request, current: dict = Depends(security.require("intelligence.manage"))):
    who, ip = actor(current, request)
    with db.session(write=True) as con:
        recs = risk_engine.generate_recommendations(con, who)
        _audit(con, who, ip, "recommendations_generated", "intelligence", "recommendations",
               f"{len(recs)} Empfehlungen", current.get("user_id"))
        return {"count": len(recs), "items": recs}


@router.post("/recommendations/{rec_id}/status")
def recommendation_status(rec_id: int, body: StatusUpdate, request: Request,
                          current: dict = Depends(security.require("recommendation.manage"))):
    if body.status not in risk_engine.RECOMMENDATION_STATUSES:
        fail(http_status.HTTP_400_BAD_REQUEST, "Ungültiger Empfehlungsstatus")
    who, ip = actor(current, request)
    with db.session(write=True) as con:
        row = db.one(con, "SELECT * FROM security_recommendations WHERE id=?", (rec_id,))
        if not row:
            fail(http_status.HTTP_404_NOT_FOUND, "Empfehlung nicht gefunden")
        con.execute("UPDATE security_recommendations SET status=?,updated_at=? WHERE id=?",
                    (body.status, db.now(), rec_id))
        _audit(con, who, ip, "recommendation_status_changed", "intelligence", row["rec_uid"],
               f"alt={row['status']} neu={body.status}; {body.reason}", current.get("user_id"))
        return {"id": rec_id, "status": body.status}


# ---------------------------------------------------------------------------
# Risk Cases
# ---------------------------------------------------------------------------

@router.get("/risk-cases")
def risk_cases(status: str = "", limit: int = 100,
               current: dict = Depends(security.require("risk.view"))):
    with db.session() as con:
        sql = "SELECT * FROM risk_cases WHERE 1=1"
        args = []
        if status:
            sql += " AND status=?"
            args.append(status)
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(integer(limit, 100, 1, 500))
        return {"items": db.rows(con, sql, tuple(args))}


@router.post("/risk-cases", status_code=http_status.HTTP_201_CREATED)
def create_case(body: RiskCaseCreate, request: Request,
                current: dict = Depends(security.require("risk_case.create"))):
    if body.priority not in ("Sofort handeln", "Hohe Priorität", "Zeitnah", "Beobachten"):
        fail(http_status.HTTP_400_BAD_REQUEST, "Ungültige Priorität")
    who, ip = actor(current, request)
    uid = "RCASE-" + uuid.uuid4().hex[:10].upper()
    with db.session(write=True) as con:
        con.execute("INSERT INTO risk_cases(case_uid,ts,title,description,status,owner,priority,due_at,"
                    "created_by,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (uid, db.now(), body.title, body.description, "Neu", body.owner, body.priority,
                     body.due_at or None, who, db.now()))
        case_id = con.execute("SELECT last_insert_rowid() id").fetchone()["id"]
        con.execute("INSERT INTO risk_case_actions(case_id,ts,actor,action,detail) VALUES(?,?,?,?,?)",
                    (case_id, db.now(), who, "created", body.title))
        _audit(con, who, ip, "risk_case_created", "intelligence", uid, body.title, current.get("user_id"))
        return {"id": case_id, "case_uid": uid, "status": "Neu"}


@router.get("/risk-cases/{case_id}")
def case_detail(case_id: int, current: dict = Depends(security.require("risk.view"))):
    with db.session() as con:
        case = _case(con, case_id)
        return {"case": case, "links": db.rows(con, "SELECT * FROM risk_case_links WHERE case_id=? "
                                                    "ORDER BY id DESC", (case_id,)),
                "actions": db.rows(con, "SELECT * FROM risk_case_actions WHERE case_id=? ORDER BY id DESC",
                                   (case_id,))}


@router.post("/risk-cases/{case_id}/status")
def case_status(case_id: int, body: StatusUpdate, request: Request,
                current: dict = Depends(security.require("risk_case.update"))):
    if body.status not in risk_engine.RISK_CASE_STATUSES:
        fail(http_status.HTTP_400_BAD_REQUEST, "Ungültiger Risk-Case-Status")
    who, ip = actor(current, request)
    with db.session(write=True) as con:
        case = _case(con, case_id)
        old = case["status"]
        con.execute("UPDATE risk_cases SET status=?,updated_at=?,closed_at=?,closure_reason=? WHERE id=?",
                    (body.status, db.now(),
                     db.now() if body.status in ("Geschlossen", "Behoben") else case["closed_at"],
                     body.reason if body.status in ("Geschlossen", "Behoben") else "",
                     case_id))
        if body.status in ("Geschlossen", "Behoben") and not body.reason:
            con.execute("UPDATE risk_cases SET status=? WHERE id=?", (old, case_id))
            fail(http_status.HTTP_400_BAD_REQUEST, "Abschluss benötigt eine Begründung")
        con.execute("INSERT INTO risk_case_actions(case_id,ts,actor,action,detail) VALUES(?,?,?,?,?)",
                    (case_id, db.now(), who, "status", f"{old} → {body.status}; {body.reason}"))
        _audit(con, who, ip, "risk_case_status_changed", "intelligence", case["case_uid"],
               f"alt={old} neu={body.status}; {body.reason}", current.get("user_id"))
        return {"status": body.status}


@router.post("/risk-cases/{case_id}/comment", status_code=http_status.HTTP_201_CREATED)
def case_comment(case_id: int, body: CaseComment, request: Request,
                 current: dict = Depends(security.require("risk_case.update"))):
    who, ip = actor(current, request)
    with db.session(write=True) as con:
        case = _case(con, case_id)
        con.execute("INSERT INTO risk_case_actions(case_id,ts,actor,action,detail) VALUES(?,?,?,?,?)",
                    (case_id, db.now(), who, "comment", body.comment))
        _audit(con, who, ip, "risk_case_commented", "intelligence", case["case_uid"],
               body.comment[:200], current.get("user_id"))
        return {"status": "ok"}


@router.post("/risk-cases/{case_id}/link", status_code=http_status.HTTP_201_CREATED)
def case_link(case_id: int, body: CaseLink, request: Request,
              current: dict = Depends(security.require("risk_case.update"))):
    who, ip = actor(current, request)
    with db.session(write=True) as con:
        case = _case(con, case_id)
        con.execute("INSERT INTO risk_case_links(case_id,link_type,ref_module,ref_id,added_by,added_at) "
                    "VALUES(?,?,?,?,?,?)",
                    (case_id, body.link_type, body.ref_module, body.ref_id, who, db.now()))
        con.execute("INSERT INTO risk_case_actions(case_id,ts,actor,action,detail) VALUES(?,?,?,?,?)",
                    (case_id, db.now(), who, "link", f"{body.ref_module}:{body.ref_id}"))
        _audit(con, who, ip, "risk_case_linked", "intelligence", case["case_uid"],
               f"{body.ref_module}/{body.ref_id}", current.get("user_id"))
        return {"status": "ok"}


@router.post("/risk-cases/{case_id}/accept")
def case_accept(case_id: int, body: RiskAcceptance, request: Request,
                current: dict = Depends(security.require("risk_acceptance.approve"))):
    who, ip = actor(current, request)
    with db.session(write=True) as con:
        case = _case(con, case_id)
        con.execute("UPDATE risk_cases SET status='Akzeptiert',updated_at=?,closure_reason=? WHERE id=?",
                    (db.now(), f"{body.reason} | Genehmiger: {body.approver or who} | "
                               f"Ablauf: {body.expires_at or 'unbekannt'}", case_id))
        con.execute("INSERT INTO risk_case_actions(case_id,ts,actor,action,detail) VALUES(?,?,?,?,?)",
                    (case_id, db.now(), who, "accepted", body.reason))
        _audit(con, who, ip, "risk_accepted", "intelligence", case["case_uid"],
               f"{body.reason}; Genehmiger={body.approver or who}; Ablauf={body.expires_at}",
               current.get("user_id"), "warning")
        return {"status": "Akzeptiert"}


# ---------------------------------------------------------------------------
# Executive Overview & Reporting
# ---------------------------------------------------------------------------

@router.get("/executive")
def executive(current: dict = Depends(security.require("executive.view"))):
    with db.session() as con:
        score = db.one(con, "SELECT score,grade,ts,data_quality FROM security_score_snapshots "
                            "ORDER BY id DESC LIMIT 1")
        posture = db.rows(con, "SELECT category,score,level,trend FROM posture_assessments WHERE id IN "
                               "(SELECT MAX(id) FROM posture_assessments GROUP BY category)")
        top_risks = db.rows(con, "SELECT asset_id,score,level,ts FROM risk_assessments WHERE id IN "
                                 "(SELECT MAX(id) FROM risk_assessments GROUP BY asset_id) "
                                 "ORDER BY score DESC LIMIT 10")
        return {"security_score": score, "posture": posture, "top_risks": top_risks,
                "statement": ("Automatisch aus echten SOC-Daten abgeleitet; keine zertifizierte "
                              "Sicherheitsgarantie.")}


@router.get("/reports/export", operation_id="export_intelligence_report_get")
@router.post("/reports/export", operation_id="export_intelligence_report_post")
def export_report(format: str = "json", period_days: int = 30, request: Request = None,
                  current: dict = Depends(security.require("reports.export"))):
    if format not in ("json", "csv", "pdf"):
        fail(http_status.HTTP_400_BAD_REQUEST, "Ungültiges Exportformat")
    who, ip = actor(current, request)
    days = integer(period_days, 30, 1, 365)
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")
    with db.session(write=True) as con:
        score = db.one(con, "SELECT * FROM security_score_snapshots WHERE ts>=? ORDER BY id DESC LIMIT 1", (cutoff,))
        risks = db.rows(con, "SELECT * FROM risk_assessments WHERE ts>=? ORDER BY score DESC LIMIT 100", (cutoff,))
        recs = db.rows(con, "SELECT * FROM security_recommendations WHERE ts>=? ORDER BY id DESC LIMIT 100", (cutoff,))
        cases = db.rows(con, "SELECT * FROM risk_cases WHERE ts>=? ORDER BY id DESC LIMIT 100", (cutoff,))
        payload = {"generated_at": db.now(), "period_days": days,
                   "data_sources": ["security_score_snapshots", "risk_assessments",
                                    "security_recommendations", "risk_cases"],
                   "method": risk_engine.MODEL_VERSION, "limitations": [
                       "Bewertungen basieren ausschließlich auf lokal vorhandenen SOC-Daten",
                       "Keine Compliance-Bestätigung ohne dokumentierte Nachweise"],
                   "score": score, "risks": risks, "recommendations": recs, "cases": cases}
        if format == "json":
            content = json.dumps(payload, indent=2, default=str).encode()
            media = "application/json"
            ext = "json"
        elif format == "csv":
            out = io.StringIO()
            writer = csv.writer(out)
            writer.writerow(["Typ", "Referenz", "Wert", "Zeit"])
            if score:
                writer.writerow(["Score", score["grade"], score["score"], score["ts"]])
            for r in risks:
                writer.writerow(["Risiko", r["assessment_uid"], r["score"], r["ts"]])
            for r in recs:
                writer.writerow(["Empfehlung", r["rec_uid"], r["priority"], r["ts"]])
            content = out.getvalue().encode("utf-8-sig")
            media = "text/csv"
            ext = "csv"
        else:
            sections = [
                ("Kennzahlen", [[f"Security Score: {score['score'] if score else 'unbekannt'}",
                                 f"Zeitraum: {days} Tage"]]),
                ("Top-Risiken", [[r["assessment_uid"], r["score"], r["level"]] for r in risks[:20]] or
                 [["Keine Risikobewertungen vorhanden"]]),
                ("Empfehlungen", [[r["rec_uid"], r["priority"], r["title"]] for r in recs[:20]] or
                 [["Keine Empfehlungen vorhanden"]]),
                ("Einschränkungen", payload["limitations"]),
            ]
            content = build_pdf("SOC Intelligence Report", f"Zeitraum {days} Tage – {db.now()}", sections)
            media = "application/pdf"
            ext = "pdf"
        sha = hashlib.sha256(content).hexdigest()
        _audit(con, who, ip, "intelligence_report_exported", "intelligence", "report",
               f"{format}; sha256={sha[:16]}; {len(content)} Bytes", current.get("user_id"))
        return Response(content=content, media_type=media, headers={
            "Content-Disposition": f'attachment; filename="soc-intelligence-{db.now()[:10]}.{ext}"'})
