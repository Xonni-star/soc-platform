"""Phase 12: Governance, Compliance, Nachweise, Audits und Maßnahmen.

Alle Endpunkte nutzen vorhandene SOC-Tabellen als Nachweisbasis. Es werden
keine Konformität oder Zertifizierungen behauptet; fehlende Nachweise bleiben
explizit ``unknown``. Schreibzugriffe sind RBAC-geschützt und auditiert.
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

from .. import db, governance, security
from ..api_helpers import actor, fail, integer
from ..reports import build_pdf

router = APIRouter(prefix="/api/governance", tags=["governance-compliance-audit"])


class EvaluateBody(BaseModel):
    framework_id: str = Field(default="", max_length=60)


class EvidenceCreate(BaseModel):
    control_id: str = Field(min_length=1, max_length=80)
    source_module: str = Field(min_length=1, max_length=40)
    source_ref: str = Field(min_length=1, max_length=160)
    title: str = Field(default="Nachweis", max_length=200)
    detail: str = Field(default="", max_length=1000)


class PolicyCreate(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    scope: str = Field(default="", max_length=120)
    version: str = Field(default="1.0", max_length=40)
    owner: str = Field(default="", max_length=120)
    review_due: str = Field(default="", max_length=40)
    content: str = Field(default="", max_length=6000)


class ApprovalBody(BaseModel):
    reason: str = Field(min_length=3, max_length=1000)
    approver: str = Field(default="", max_length=120)


class AuditCreate(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    framework_id: str = Field(default="", max_length=60)
    scope: str = Field(default="", max_length=300)
    auditor: str = Field(default="", max_length=120)
    due_at: str = Field(default="", max_length=40)


class StatusBody(BaseModel):
    status: str = Field(min_length=1, max_length=60)
    reason: str = Field(default="", max_length=1000)


class FindingCreate(BaseModel):
    audit_id: int
    control_id: str = Field(default="", max_length=80)
    title: str = Field(min_length=3, max_length=200)
    description: str = Field(default="", max_length=2000)
    severity: str = Field(default="medium", max_length=30)
    owner: str = Field(default="", max_length=120)
    due_at: str = Field(default="", max_length=40)
    evidence_ref: str = Field(default="", max_length=160)


class RemediationCreate(BaseModel):
    finding_id: int
    title: str = Field(min_length=3, max_length=200)
    owner: str = Field(default="", max_length=120)
    due_at: str = Field(default="", max_length=40)
    priority: str = Field(default="normal", max_length=30)
    measures: str = Field(default="", max_length=2000)


def _j(value, default):
    try:
        parsed = json.loads(str(value or ""))
        return parsed if isinstance(parsed, type(default)) else default
    except (ValueError, TypeError):
        return default


def _audit(con, who, ip, action, entity, entity_id, detail, current=None, severity="info"):
    db.audit(con, who, action, entity, entity_id, detail,
             actor_id=(current or {}).get("user_id"), ip=ip, severity=severity)


def _row(con, table: str, row_id, label="Eintrag"):
    row = db.one(con, f"SELECT * FROM {table} WHERE id=?", (row_id,))
    if not row:
        fail(http_status.HTTP_404_NOT_FOUND, f"{label} nicht gefunden")
    return row


# ---------------------------------------------------------------------------
# Übersicht, Frameworks und Controls
# ---------------------------------------------------------------------------

@router.get("/dashboard")
def dashboard(current: dict = Depends(security.require("compliance.view"))):
    with db.session() as con:
        summary = governance.compliance_summary(con)
        return {
            "score": summary["score"], "counts": summary["counts"], "total": summary["total"],
            "assessed": summary["assessed"], "frameworks": db.rows(
                con, "SELECT f.*,COUNT(c.id) n FROM compliance_frameworks f LEFT JOIN compliance_controls c "
                     "ON c.framework_id=f.id AND c.active=1 WHERE f.active=1 GROUP BY f.id ORDER BY f.name"),
            "open_findings": db.one(con, "SELECT COUNT(*) n FROM audit_findings WHERE status NOT IN "
                                         "('geschlossen','akzeptiert')")["n"],
            "open_remediations": db.one(con, "SELECT COUNT(*) n FROM remediation_tasks WHERE status "
                                             "NOT IN ('abgeschlossen','verworfen')")["n"],
            "open_audits": db.one(con, "SELECT COUNT(*) n FROM compliance_audits WHERE status IN "
                                       "('Neu','Laufend')")["n"],
            "overdue": db.one(con, "SELECT COUNT(*) n FROM compliance_calendar WHERE due_at<? "
                                   "AND status='offen'", (db.now(),))["n"],
            "evidence": db.one(con, "SELECT COUNT(*) n FROM control_evidence")["n"],
            "statement": summary["statement"], "model_version": summary["model_version"],
        }


@router.get("/frameworks")
def frameworks(current: dict = Depends(security.require("compliance.view"))):
    with db.session() as con:
        return {"items": db.rows(con, "SELECT f.*,COUNT(c.id) controls FROM compliance_frameworks f "
                                      "LEFT JOIN compliance_controls c ON c.framework_id=f.id "
                                      "WHERE f.active=1 GROUP BY f.id ORDER BY f.name")}


@router.get("/controls")
def controls(framework_id: str = "", status: str = "", limit: int = 200,
             current: dict = Depends(security.require("compliance.view"))):
    with db.session() as con:
        sql = ("SELECT c.*,a.status AS assessment_status,a.score,a.ts AS assessed_at,"
               "a.evidence_count FROM compliance_controls c LEFT JOIN control_assessments a "
               "ON a.id=(SELECT MAX(id) FROM control_assessments WHERE control_id=c.id) WHERE c.active=1")
        args = []
        if framework_id:
            sql += " AND c.framework_id=?"
            args.append(framework_id)
        if status:
            sql += " AND a.status=?"
            args.append(status)
        sql += " ORDER BY c.framework_id,c.code LIMIT ?"
        args.append(integer(limit, 200, 1, 500))
        return {"items": db.rows(con, sql, tuple(args))}


@router.post("/controls/evaluate")
def evaluate(body: EvaluateBody, request: Request,
             current: dict = Depends(security.require("compliance.manage"))):
    who, ip = actor(current, request)
    with db.session(write=True) as con:
        results = governance.evaluate_controls(con, body.framework_id, who)
        _audit(con, who, ip, "compliance_controls_evaluated", "governance", body.framework_id or "all",
               f"{len(results)} Controls bewertet", current)
        return {"count": len(results), "items": results}


@router.get("/controls/{control_id}")
def control_detail(control_id: str, current: dict = Depends(security.require("compliance.view"))):
    with db.session() as con:
        control = db.one(con, "SELECT * FROM compliance_controls WHERE id=?", (control_id,))
        if not control:
            fail(http_status.HTTP_404_NOT_FOUND, "Control nicht gefunden")
        assessments = db.rows(con, "SELECT * FROM control_assessments WHERE control_id=? "
                                   "ORDER BY id DESC LIMIT 50", (control_id,))
        for a in assessments:
            for key in ("gaps", "limitations", "source_refs"):
                a[key] = _j(a[key], [])
        return {"control": control, "assessments": assessments,
                "evidence": db.rows(con, "SELECT * FROM control_evidence WHERE control_id=? "
                                         "ORDER BY id DESC LIMIT 100", (control_id,))}


# ---------------------------------------------------------------------------
# Nachweise
# ---------------------------------------------------------------------------

@router.get("/evidence")
def evidence_list(control_id: str = "", source_module: str = "", limit: int = 200,
                  current: dict = Depends(security.require("compliance.view"))):
    with db.session() as con:
        sql = "SELECT * FROM control_evidence WHERE 1=1"
        args = []
        if control_id:
            sql += " AND control_id=?"
            args.append(control_id)
        if source_module:
            sql += " AND source_module=?"
            args.append(source_module)
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(integer(limit, 200, 1, 500))
        return {"items": db.rows(con, sql, tuple(args))}


@router.post("/evidence", status_code=http_status.HTTP_201_CREATED)
def evidence_create(body: EvidenceCreate, request: Request,
                    current: dict = Depends(security.require("evidence.manage"))):
    who, ip = actor(current, request)
    with db.session(write=True) as con:
        if not db.one(con, "SELECT id FROM compliance_controls WHERE id=?", (body.control_id,)):
            fail(http_status.HTTP_404_NOT_FOUND, "Control nicht gefunden")
        if not governance._source_exists(con, body.source_module, body.source_ref):
            fail(http_status.HTTP_404_NOT_FOUND, "Nachweisquelle nicht in der SOC-Datenbank vorhanden")
        digest = hashlib.sha256((body.control_id + body.source_module + body.source_ref +
                                 db.now() + uuid.uuid4().hex).encode()).hexdigest()
        uid = "EV-" + digest[:14].upper()
        con.execute(
            "INSERT INTO control_evidence(evidence_uid,control_id,ts,source_module,source_ref,title,"
            "detail,sha256,actor,created_by) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (uid, body.control_id, db.now(), body.source_module, body.source_ref, body.title,
             body.detail, digest, who, who))
        _audit(con, who, ip, "compliance_evidence_added", "governance", uid,
               f"{body.source_module}/{body.source_ref}; {body.title}", current)
        return {"evidence_uid": uid}


# ---------------------------------------------------------------------------
# Richtlinien
# ---------------------------------------------------------------------------

@router.get("/policies")
def policies(current: dict = Depends(security.require("compliance.view"))):
    with db.session() as con:
        return {"items": db.rows(con, "SELECT * FROM compliance_policies ORDER BY id DESC")}


@router.post("/policies", status_code=http_status.HTTP_201_CREATED)
def policy_create(body: PolicyCreate, request: Request,
                  current: dict = Depends(security.require("compliance.manage"))):
    who, ip = actor(current, request)
    uid = "POL-" + uuid.uuid4().hex[:10].upper()
    with db.session(write=True) as con:
        con.execute(
            "INSERT INTO compliance_policies(policy_uid,title,scope,version,status,owner,review_due,"
            "content,source,created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (uid, body.title, body.scope, body.version, "Entwurf", body.owner, body.review_due or None,
             body.content, "manual", who, db.now(), db.now()))
        _audit(con, who, ip, "compliance_policy_created", "governance", uid, body.title, current)
        return {"policy_uid": uid, "status": "Entwurf"}


@router.post("/policies/{policy_id}/approve")
def policy_approve(policy_id: int, body: ApprovalBody, request: Request,
                   current: dict = Depends(security.require("compliance.approve"))):
    who, ip = actor(current, request)
    with db.session(write=True) as con:
        policy = _row(con, "compliance_policies", policy_id, "Richtlinie")
        con.execute("UPDATE compliance_policies SET status='Genehmigt',approved_by=?,approved_at=?,"
                    "updated_at=? WHERE id=?",
                    (body.approver or who, db.now(), db.now(), policy_id))
        _audit(con, who, ip, "compliance_policy_approved", "governance", policy["policy_uid"],
               f" Genehmiger={body.approver or who}; {body.reason}", current, "warning")
        return {"status": "Genehmigt"}


# ---------------------------------------------------------------------------
# Audits und Findings
# ---------------------------------------------------------------------------

@router.get("/audits")
def audits(current: dict = Depends(security.require("compliance.view"))):
    with db.session() as con:
        return {"items": db.rows(con, "SELECT * FROM compliance_audits ORDER BY id DESC")}


@router.post("/audits", status_code=http_status.HTTP_201_CREATED)
def audit_create(body: AuditCreate, request: Request,
                 current: dict = Depends(security.require("audit.manage"))):
    who, ip = actor(current, request)
    uid = "AUD-" + uuid.uuid4().hex[:10].upper()
    with db.session(write=True) as con:
        con.execute(
            "INSERT INTO compliance_audits(audit_uid,title,framework_id,scope,auditor,started_at,due_at,"
            "status,created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,'Neu',?,?,?)",
            (uid, body.title, body.framework_id, body.scope, body.auditor, db.now(),
             body.due_at or None, who, db.now(), db.now()))
        _audit(con, who, ip, "compliance_audit_created", "governance", uid, body.title, current)
        return {"audit_uid": uid}


@router.get("/audits/{audit_id}")
def audit_detail(audit_id: int, current: dict = Depends(security.require("compliance.view"))):
    with db.session() as con:
        row = _row(con, "compliance_audits", audit_id, "Audit")
        return {"audit": row,
                "findings": db.rows(con, "SELECT * FROM audit_findings WHERE audit_id=? ORDER BY id DESC",
                                    (audit_id,))}


@router.post("/audits/{audit_id}/status")
def audit_status(audit_id: int, body: StatusBody, request: Request,
                 current: dict = Depends(security.require("audit.manage"))):
    if body.status not in governance.AUDIT_STATUSES:
        fail(http_status.HTTP_400_BAD_REQUEST, "Ungültiger Audit-Status")
    if body.status == "Abgeschlossen" and not body.reason:
        fail(http_status.HTTP_400_BAD_REQUEST, "Abschluss benötigt eine Begründung")
    who, ip = actor(current, request)
    with db.session(write=True) as con:
        row = _row(con, "compliance_audits", audit_id, "Audit")
        con.execute("UPDATE compliance_audits SET status=?,conclusion=?,updated_at=?,closed_at=? "
                    "WHERE id=?",
                    (body.status, body.reason, db.now(),
                     db.now() if body.status in ("Abgeschlossen", "Abgebrochen") else row["closed_at"],
                     audit_id))
        _audit(con, who, ip, "compliance_audit_status_changed", "governance", row["audit_uid"],
               f"alt={row['status']} neu={body.status}; {body.reason}", current)
        return {"status": body.status}


@router.get("/findings")
def findings(status: str = "", limit: int = 200,
             current: dict = Depends(security.require("compliance.view"))):
    with db.session() as con:
        sql = "SELECT * FROM audit_findings WHERE 1=1"
        args = []
        if status:
            sql += " AND status=?"
            args.append(status)
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(integer(limit, 200, 1, 500))
        return {"items": db.rows(con, sql, tuple(args))}


@router.post("/findings", status_code=http_status.HTTP_201_CREATED)
def finding_create(body: FindingCreate, request: Request,
                   current: dict = Depends(security.require("audit.manage"))):
    if body.severity not in ("critical", "high", "medium", "low", "info"):
        fail(http_status.HTTP_400_BAD_REQUEST, "Ungültiger Schweregrad")
    who, ip = actor(current, request)
    uid = "FND-" + uuid.uuid4().hex[:10].upper()
    with db.session(write=True) as con:
        audit = _row(con, "compliance_audits", body.audit_id, "Audit")
        if body.control_id and not db.one(con, "SELECT id FROM compliance_controls WHERE id=?",
                                          (body.control_id,)):
            fail(http_status.HTTP_404_NOT_FOUND, "Control nicht gefunden")
        con.execute(
            "INSERT INTO audit_findings(finding_uid,audit_id,control_id,title,description,severity,status,"
            "owner,due_at,evidence_ref,created_by,created_at,updated_at) "
            "VALUES(?,?,?,?,?,?,'offen',?,?,?,?,?,?)",
            (uid, body.audit_id, body.control_id, body.title, body.description, body.severity,
             body.owner, body.due_at or None, body.evidence_ref, who, db.now(), db.now()))
        _audit(con, who, ip, "compliance_finding_created", "governance", uid,
               f"{audit['audit_uid']}: {body.title}", current)
        return {"finding_uid": uid}


@router.post("/findings/{finding_id}/status")
def finding_status(finding_id: int, body: StatusBody, request: Request,
                   current: dict = Depends(security.require("remediation.manage"))):
    if body.status not in governance.FINDING_STATUSES:
        fail(http_status.HTTP_400_BAD_REQUEST, "Ungültiger Finding-Status")
    if body.status in ("geschlossen", "akzeptiert") and not body.reason:
        fail(http_status.HTTP_400_BAD_REQUEST, "Abschluss/Akzeptanz benötigt eine Begründung")
    who, ip = actor(current, request)
    with db.session(write=True) as con:
        row = _row(con, "audit_findings", finding_id, "Finding")
        con.execute("UPDATE audit_findings SET status=?,closure_reason=?,updated_at=?,closed_at=? "
                    "WHERE id=?",
                    (body.status, body.reason, db.now(),
                     db.now() if body.status in ("geschlossen", "akzeptiert") else row["closed_at"],
                     finding_id))
        _audit(con, who, ip, "compliance_finding_status_changed", "governance", row["finding_uid"],
               f"alt={row['status']} neu={body.status}; {body.reason}", current)
        return {"status": body.status}


# ---------------------------------------------------------------------------
# Maßnahmen, Monitoring, Crosswalks, Kalender
# ---------------------------------------------------------------------------

@router.get("/remediation")
def remediation(current: dict = Depends(security.require("compliance.view"))):
    with db.session() as con:
        return {"items": db.rows(con, "SELECT t.*,f.finding_uid FROM remediation_tasks t "
                                      "LEFT JOIN audit_findings f ON f.id=t.finding_id "
                                      "ORDER BY t.id DESC")}


@router.post("/remediation", status_code=http_status.HTTP_201_CREATED)
def remediation_create(body: RemediationCreate, request: Request,
                       current: dict = Depends(security.require("remediation.manage"))):
    who, ip = actor(current, request)
    uid = "REM-" + uuid.uuid4().hex[:10].upper()
    with db.session(write=True) as con:
        finding = _row(con, "audit_findings", body.finding_id, "Finding")
        con.execute(
            "INSERT INTO remediation_tasks(task_uid,finding_id,title,owner,due_at,status,priority,"
            "measures,created_by,created_at,updated_at) VALUES(?,?,?,?,?,'offen',?,?,?,?,?)",
            (uid, body.finding_id, body.title, body.owner, body.due_at or None, body.priority,
             body.measures, who, db.now(), db.now()))
        _audit(con, who, ip, "compliance_remediation_created", "governance", uid,
               f"{finding['finding_uid']}: {body.title}", current)
        return {"task_uid": uid}


@router.post("/remediation/{task_id}/status")
def remediation_status(task_id: int, body: StatusBody, request: Request,
                       current: dict = Depends(security.require("remediation.manage"))):
    if body.status not in governance.REMEDIATION_STATUSES:
        fail(http_status.HTTP_400_BAD_REQUEST, "Ungültiger Maßnahmenstatus")
    if body.status in ("abgeschlossen", "verworfen") and not body.reason:
        fail(http_status.HTTP_400_BAD_REQUEST, "Abschluss benötigt eine Begründung")
    who, ip = actor(current, request)
    with db.session(write=True) as con:
        row = _row(con, "remediation_tasks", task_id, "Maßnahme")
        con.execute("UPDATE remediation_tasks SET status=?,closure_reason=?,updated_at=?,completed_at=? "
                    "WHERE id=?",
                    (body.status, body.reason, db.now(),
                     db.now() if body.status == "abgeschlossen" else row["completed_at"], task_id))
        _audit(con, who, ip, "compliance_remediation_status_changed", "governance", row["task_uid"],
               f"alt={row['status']} neu={body.status}; {body.reason}", current)
        return {"status": body.status}


@router.get("/monitoring")
def monitoring(limit: int = 200, current: dict = Depends(security.require("compliance.view"))):
    with db.session() as con:
        return {"items": db.rows(con, "SELECT * FROM compliance_monitoring ORDER BY id DESC LIMIT ?",
                                 (integer(limit, 200, 1, 500),))}


@router.post("/monitoring/run")
def monitoring_run(body: EvaluateBody, request: Request,
                   current: dict = Depends(security.require("compliance.manage"))):
    who, ip = actor(current, request)
    with db.session(write=True) as con:
        results = governance.run_monitoring(con, body.framework_id, who)
        _audit(con, who, ip, "compliance_monitoring_run", "governance", body.framework_id or "all",
               f"{len(results)} Prüfungen ausgeführt", current)
        return {"count": len(results), "items": results}


@router.get("/crosswalks")
def crosswalks(current: dict = Depends(security.require("compliance.view"))):
    with db.session() as con:
        return {"items": db.rows(con, "SELECT * FROM control_crosswalks ORDER BY source_control,target_control")}


@router.post("/crosswalks/refresh")
def crosswalk_refresh(request: Request,
                      current: dict = Depends(security.require("compliance.manage"))):
    who, ip = actor(current, request)
    with db.session(write=True) as con:
        added = governance.refresh_crosswalks(con, who)
        _audit(con, who, ip, "compliance_crosswalks_refreshed", "governance", "crosswalks",
               f"{added} neue Zuordnungen", current)
        return {"added": added}


@router.get("/calendar")
def calendar(current: dict = Depends(security.require("compliance.view"))):
    with db.session() as con:
        return {"items": db.rows(con, "SELECT * FROM compliance_calendar ORDER BY due_at")}


@router.post("/calendar/refresh")
def calendar_refresh(request: Request,
                     current: dict = Depends(security.require("compliance.manage"))):
    who, ip = actor(current, request)
    with db.session(write=True) as con:
        items = governance.build_calendar(con, who)
        _audit(con, who, ip, "compliance_calendar_refreshed", "governance", "calendar",
               f"{len(items)} Fälligkeiten aus echten Daten abgeleitet", current)
        return {"count": len(items), "items": items}


# ---------------------------------------------------------------------------
# Export
# ---------------------------------------------------------------------------

@router.get("/reports/export", operation_id="export_governance_report_get")
@router.post("/reports/export", operation_id="export_governance_report_post")
def export_report(format: str = "json", framework_id: str = "", period_days: int = 30,
                  request: Request = None,
                  current: dict = Depends(security.require("reports.export"))):
    if format not in ("json", "csv", "pdf"):
        fail(http_status.HTTP_400_BAD_REQUEST, "Ungültiges Exportformat")
    who, ip = actor(current, request)
    days = integer(period_days, 30, 1, 365)
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")
    with db.session(write=True) as con:
        summary = governance.compliance_summary(con, framework_id)
        assessments = db.rows(con, "SELECT * FROM control_assessments WHERE ts>=? ORDER BY id DESC LIMIT 200",
                              (cutoff,))
        findings = db.rows(con, "SELECT * FROM audit_findings WHERE created_at>=? ORDER BY id DESC LIMIT 200",
                           (cutoff,))
        remediations = db.rows(con, "SELECT * FROM remediation_tasks WHERE created_at>=? "
                                    "ORDER BY id DESC LIMIT 200", (cutoff,))
        payload = {"generated_at": db.now(), "period_days": days, "framework_id": framework_id,
                   "model_version": governance.MODEL_VERSION,
                   "statement": summary["statement"],
                   "limitations": ["Keine Compliance-Bestätigung ohne externe Prüfung",
                                   "Nachweise stammen ausschließlich aus lokalen SOC-Daten"],
                   "summary": {k: v for k, v in summary.items() if k != "items"},
                   "assessments": assessments, "findings": findings, "remediations": remediations}
        if format == "json":
            content = json.dumps(payload, indent=2, default=str).encode()
            media, ext = "application/json", "json"
        elif format == "csv":
            out = io.StringIO()
            writer = csv.writer(out)
            writer.writerow(["Typ", "Referenz", "Status", "Wert", "Zeit"])
            for a in assessments:
                writer.writerow(["Control", a["control_id"], a["status"], a["score"], a["ts"]])
            for f in findings:
                writer.writerow(["Finding", f["finding_uid"], f["status"], f["severity"], f["created_at"]])
            for r in remediations:
                writer.writerow(["Maßnahme", r["task_uid"], r["status"], r["priority"], r["created_at"]])
            content = out.getvalue().encode("utf-8-sig")
            media, ext = "text/csv", "csv"
        else:
            sections = [
                ("Kennzahlen", [["Controls", summary["total"], "Bewertet", summary["assessed"]],
                                ["Nachweis-Score", summary["score"], "Zeitraum", f"{days} Tage"]]),
                ("Statusverteilung", [[k, v] for k, v in summary["counts"].items()]),
                ("Findings", [[f["finding_uid"], f["severity"], f["status"]] for f in findings[:20]] or
                 [["Keine Findings im Zeitraum"]]),
                ("Einschränkungen", payload["limitations"]),
            ]
            content = build_pdf("SOC Governance Report", f"Zeitraum {days} Tage – {db.now()}", sections)
            media, ext = "application/pdf", "pdf"
        sha = hashlib.sha256(content).hexdigest()
        uid = "GREP-" + uuid.uuid4().hex[:10].upper()
        con.execute("INSERT INTO compliance_reports(report_uid,ts,framework_id,period_days,format,sha256,"
                    "size_bytes,created_by) VALUES(?,?,?,?,?,?,?,?)",
                    (uid, db.now(), framework_id, days, format, sha, len(content), who))
        _audit(con, who, ip, "compliance_report_exported", "governance", uid,
               f"{format}; sha256={sha[:16]}; {len(content)} Bytes", current)
        return Response(content=content, media_type=media, headers={
            "Content-Disposition": f'attachment; filename="soc-governance-{db.now()[:10]}.{ext}"'})
