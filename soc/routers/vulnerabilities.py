"""Vulnerability Management mit risikobasierter Priorisierung."""
from __future__ import annotations

from datetime import date, datetime, timezone

from fastapi import APIRouter, Depends, Request, status as http_status
from pydantic import BaseModel

from .. import db, security
from ..api_helpers import actor, fail

router = APIRouter(prefix="/api/vulnerabilities", tags=["vulnerabilities"])

EXPLOIT_WEIGHT = {"public": 2.0, "known": 1.4, "local": 0.8, "unknown": 0.5}
CRITICALITY_WEIGHT = {"critical": 1.5, "high": 1.25, "medium": 1.0, "low": 0.8}


def risk_score(row: dict) -> float:
    score = float(row.get("cvss") or 0) * 10
    score *= EXPLOIT_WEIGHT.get(row.get("exploitability", "unknown"), 0.5)
    score *= CRITICALITY_WEIGHT.get(row.get("criticality", "medium"), 1.0)
    if (row.get("threat_hits") or 0) > 0:
        score *= 1.2
    return round(min(1000.0, score), 1)


class VulnData(BaseModel):
    cve: str
    title: str
    cvss: float
    asset_id: str = ""
    severity: str = "medium"
    exploitability: str = "unknown"
    patch_status: str = "open"
    owner: str = ""
    due_date: str = ""
    measures: str = ""


class VulnPatch(BaseModel):
    patch_status: str | None = None
    owner: str | None = None
    due_date: str | None = None
    measures: str | None = None
    closed_at: str | None = None


@router.get("")
def list_vulns(user: dict = Depends(security.require("vulns.read"))):
    with db.session() as con:
        rows = db.rows(con,
            "SELECT v.*, COALESCE(a.criticality,'medium') AS criticality, "
            "(SELECT COUNT(*) FROM iocs i WHERE i.active=1 AND "
            "(i.value LIKE '%'||v.cve||'%' OR i.tags LIKE '%'||v.cve||'%')) AS threat_hits "
            "FROM vulnerabilities v LEFT JOIN assets a ON a.id=v.asset_id ORDER BY v.id DESC")
    for row in rows:
        row["risk"] = risk_score(row)
        row["overdue"] = bool(row["due_date"] and row["due_date"] < date.today().isoformat()
                              and not row["closed_at"])
    rows.sort(key=lambda row: row["risk"], reverse=True)
    return {"items": rows}


@router.post("", status_code=http_status.HTTP_201_CREATED)
def add_vuln(data: VulnData, request: Request, user: dict = Depends(security.require("vulns.write"))):
    who, ip = actor(user, request)
    if not 0 <= data.cvss <= 10:
        fail(http_status.HTTP_400_BAD_REQUEST, "CVSS muss zwischen 0 und 10 liegen")
    if data.patch_status not in ("open", "in_progress", "patched", "closed"):
        fail(http_status.HTTP_400_BAD_REQUEST, "Ungültiger Patch-Status")
    closed_at = db.now() if data.patch_status == "closed" else None
    cve = data.cve.strip().upper()[:40]
    with db.session(write=True) as con:
        row = db.one(con, "SELECT is_demo FROM vulnerabilities WHERE cve=? AND asset_id=?",
                     (cve, data.asset_id[:80]))
        con.execute("INSERT INTO vulnerabilities(cve,title,cvss,asset_id,severity,exploitability,"
                    "patch_status,owner,due_date,measures,discovered_at,closed_at,is_demo) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) "
                    "ON CONFLICT(cve,asset_id) DO UPDATE SET title=excluded.title,cvss=excluded.cvss,"
                    "severity=excluded.severity,exploitability=excluded.exploitability,"
                    "patch_status=excluded.patch_status,owner=excluded.owner,due_date=excluded.due_date,"
                    "measures=excluded.measures,discovered_at=excluded.discovered_at,closed_at=excluded.closed_at",
                    (cve, data.title[:200], data.cvss, data.asset_id[:80], data.severity,
                     data.exploitability, data.patch_status, data.owner[:120], data.due_date[:20],
                     data.measures[:1000], db.now(), closed_at, int(bool(row and row["is_demo"]))))
        db.audit(con, who, "vulnerability_added", "vulnerabilities", data.cve, data.title[:120],
                 user["user_id"], ip, "warning")
    return {"ok": True}


@router.put("/{vuln_id}")
def update_vuln(vuln_id: int, data: VulnPatch, request: Request,
                user: dict = Depends(security.require("vulns.write"))):
    who, ip = actor(user, request)
    payload = {k: v for k, v in data.model_dump(exclude_unset=True).items() if v is not None}
    if not payload:
        fail(http_status.HTTP_400_BAD_REQUEST, "Keine Änderungen")
    if "patch_status" in payload:
        if payload["patch_status"] not in ("open", "in_progress", "patched", "closed"):
            fail(http_status.HTTP_400_BAD_REQUEST, "Ungültiger Patch-Status")
        if "closed_at" not in payload:
            payload["closed_at"] = (datetime.now(timezone.utc).isoformat(timespec="seconds")
                                    if payload["patch_status"] == "closed" else None)
    with db.session(write=True) as con:
        con.execute("UPDATE vulnerabilities SET " + ",".join(f"{k}=?" for k in payload) + " WHERE id=?",
                    (*payload.values(), vuln_id))
        db.audit(con, who, "vulnerability_updated", "vulnerabilities", vuln_id,
                 ",".join(payload.keys()), user["user_id"], ip)
    return {"ok": True}


@router.get("/stats")
def stats(user: dict = Depends(security.require("vulns.read"))):
    with db.session() as con:
        return {
            "open": db.one(con, "SELECT COUNT(*) AS n FROM vulnerabilities WHERE closed_at IS NULL")["n"],
            "critical": db.one(con, "SELECT COUNT(*) AS n FROM vulnerabilities WHERE severity='critical' "
                                    "AND closed_at IS NULL")["n"],
            "overdue": db.one(con, "SELECT COUNT(*) AS n FROM vulnerabilities WHERE due_date<? AND closed_at IS NULL",
                              (date.today().isoformat(),))["n"],
            "by_status": db.rows(con, "SELECT patch_status, COUNT(*) AS n FROM vulnerabilities "
                                      "WHERE closed_at IS NULL GROUP BY patch_status"),
        }
