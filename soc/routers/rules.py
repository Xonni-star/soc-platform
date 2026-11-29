"""Detection Rules: sichere Regelverwaltung, SIGMA-Teilmenge und Historie.

Regeln werden ausschließlich als validierte Daten gespeichert. Es findet
weder eval/exec noch eine dynamische SQL-Konstruktion aus Benutzereingaben
statt. Jede Änderung ist versioniert und im Auditpfad dokumentiert.
"""
from __future__ import annotations

import json

from fastapi import APIRouter, Depends, Request, status as http_status
from pydantic import BaseModel, ConfigDict, Field

from .. import db, detection, rules as rules_core, security
from ..api_helpers import actor, fail, integer

router = APIRouter(prefix="/api/rules", tags=["detection-rules"])


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RulePayload(StrictModel):
    id: str = Field(default="", max_length=64)
    name: str = Field(default="", max_length=120)
    description: str = Field(default="", max_length=1000)
    category: str = Field(default="general", max_length=40)
    severity: str = Field(default="medium", max_length=20)
    action: str = Field(default="alert", max_length=30)
    conditions: dict = Field(default_factory=dict)
    threshold: int = Field(default=0, ge=0, le=100000)
    window_seconds: int = Field(default=300, ge=30, le=86400)
    group_by: str = Field(default="src_ip", max_length=40)
    exceptions: list[str] = Field(default_factory=list, max_length=50)
    mitre: list[str] = Field(default_factory=list, max_length=20)
    status: str = Field(default="active", max_length=20)
    version: int = Field(default=1, ge=1, le=10000)
    sigma: str = Field(default="", max_length=20000)


class SigmaPayload(StrictModel):
    yaml: str = Field(min_length=20, max_length=20000)
    name: str = Field(default="", max_length=120)
    enabled: bool = True


class RuleTestPayload(StrictModel):
    limit: int = Field(default=200, ge=1, le=500)


def _get_rule(con, rule_id: str) -> dict:
    row = db.one(con, "SELECT * FROM detection_rules WHERE id=?", (rule_id[:64],))
    if not row:
        fail(http_status.HTTP_404_NOT_FOUND, "Regel nicht gefunden")
    return row


def _write_rule(con, data: dict, who: str, ip: str, actor_id, action: str) -> dict:
    clean, error = rules_core.validate_rule(data)
    if error:
        fail(http_status.HTTP_400_BAD_REQUEST, error)
    clean.setdefault("updated_at", db.now())
    clean.setdefault("updated_by", who)
    version = int(clean["version"])
    existing = db.one(con, "SELECT * FROM detection_rules WHERE id=?", (clean["id"],))
    if action == "create" and existing:
        fail(http_status.HTTP_409_CONFLICT, "Regel-ID bereits vorhanden")
    if action == "update" and not existing:
        fail(http_status.HTTP_404_NOT_FOUND, "Regel nicht gefunden")
    if existing and action == "update":
        version = int(existing["version"]) + 1
        clean["version"] = version
    columns = ("name,description,category,severity,action,conditions,threshold,window_seconds,"
               "group_by,exceptions,mitre,status,enabled,version,sigma,updated_at,updated_by")
    keys = columns.split(",")
    placeholders = ",".join("?" for _ in keys)
    updates = ",".join(f"{key}=excluded.{key}" for key in keys)
    con.execute(
        f"INSERT INTO detection_rules(id,created_by,created_at,{columns}) VALUES(?,?,?,{placeholders}) "
        f"ON CONFLICT(id) DO UPDATE SET {updates}",
        (clean["id"], who, db.now(), *[clean[key] for key in keys]))
    con.execute("UPDATE detection_rules SET eval_count=?,hit_count=? WHERE id=?",
                (existing["eval_count"] if existing else 0,
                 existing["hit_count"] if existing else 0, clean["id"]))
    rules_core.history(con, clean["id"], version, action, who, clean,
                       f"Quelle {ip or 'lokal'}; {action}")
    db.audit(con, who, f"rule_{action}", "detection_rules", clean["id"],
             f"{clean['name']} v{version}", actor_id, ip, "warning")
    return clean


@router.get("")
def list_rules(status: str = "", category: str = "", severity: str = "", q: str = "",
               limit: int = 100, offset: int = 0,
               user: dict = Depends(security.require("rules.view"))):
    clauses, args = ["1=1"], []
    for field, value in (("status", status), ("category", category), ("severity", severity)):
        if value:
            clauses.append(f"{field}=?")
            args.append(value)
    if q:
        clauses.append("(name LIKE ? OR id LIKE ? OR description LIKE ?)")
        args.extend([f"%{q}%"] * 3)
    where = " WHERE " + " AND ".join(clauses)
    with db.session() as con:
        total = con.execute("SELECT COUNT(*) FROM detection_rules" + where, args).fetchone()[0]
        rows = db.rows(con, "SELECT * FROM detection_rules" + where +
                       " ORDER BY id LIMIT ? OFFSET ?",
                       (*args, integer(limit, 100, 1, 500), integer(offset, 0, 0)))
    for row in rows:
        parsed = rules_core.row_to_rule(row)
        row["conditions"] = parsed["conditions"]
        row["exceptions"] = parsed["exceptions"]
        row["enabled"] = bool(row["enabled"])
    return {"total": total, "items": rows}


@router.get("/correlations/config")
def correlation_config(user: dict = Depends(security.require("rules.view"))):
    """Konfigurierte Zeitfenster, Schwellenwerte und Ausnahmen der Korrelation."""
    return {"scenarios": {
        name: {"window_seconds": window, "threshold": detection.CORRELATION_THRESHOLDS[name],
               "exceptions": detection.CORRELATION_EXCEPTIONS[name],
               "severity": detection.CORRELATION_SEVERITY[name],
               "mitre": detection.CORRELATION_MITRE[name]}
        for name, window in detection.CORRELATION_WINDOWS.items()}}


@router.get("/{rule_id}")
def get_rule(rule_id: str, user: dict = Depends(security.require("rules.view"))):
    with db.session() as con:
        row = rules_core.row_to_rule(_get_rule(con, rule_id))
        row["history"] = db.rows(
            con, "SELECT version,action,changed_by,changed_at,detail FROM detection_rule_history "
                 "WHERE rule_id=? ORDER BY version DESC LIMIT 50", (rule_id[:64],))
    return row


@router.get("/{rule_id}/history")
def rule_history(rule_id: str, user: dict = Depends(security.require("rules.view"))):
    with db.session() as con:
        _get_rule(con, rule_id)
        rows = db.rows(con, "SELECT version,action,changed_by,changed_at,snapshot,detail "
                            "FROM detection_rule_history WHERE rule_id=? ORDER BY version DESC LIMIT 100",
                       (rule_id[:64],))
    for row in rows:
        try:
            row["snapshot"] = json.loads(row["snapshot"] or "{}")
        except ValueError:
            row["snapshot"] = {}
    return {"total": len(rows), "items": rows}


@router.get("/{rule_id}/sigma")
def export_sigma(rule_id: str, user: dict = Depends(security.require("rules.view"))):
    import yaml
    with db.session() as con:
        rule = rules_core.row_to_rule(_get_rule(con, rule_id))
    sigma = rules_core.rule_to_sigma(rule)
    sigma["description"] = (sigma.get("description", "") +
                            " | Export der SIGMA-Teilmenge des SOC; Conditions bitte prüfen.")[:1000]
    return {"yaml": yaml.safe_dump(sigma, allow_unicode=True, sort_keys=False),
            "note": "Unterstützte Teilmenge:Selection equality/contains, condition selection [and not filter], timeframe"}


@router.post("", status_code=http_status.HTTP_201_CREATED)
def create_rule(data: RulePayload, request: Request,
                user: dict = Depends(security.require("rules.manage"))):
    who, ip = actor(user, request)
    payload = data.model_dump()
    payload["mitre"] = [str(item).upper() for item in payload["mitre"]]
    with db.session(write=True) as con:
        created = _write_rule(con, payload, who, ip, user["user_id"], "create")
    return {"ok": True, "rule": created}


@router.put("/{rule_id}")
def update_rule(rule_id: str, data: RulePayload, request: Request,
                user: dict = Depends(security.require("rules.manage"))):
    who, ip = actor(user, request)
    payload = data.model_dump()
    payload["id"] = rule_id[:64]
    payload["mitre"] = [str(item).upper() for item in payload["mitre"]]
    with db.session(write=True) as con:
        updated = _write_rule(con, payload, who, ip, user["user_id"], "update")
    return {"ok": True, "rule": updated}


@router.post("/{rule_id}/status")
def set_rule_status(rule_id: str, data: dict, request: Request,
                    user: dict = Depends(security.require("rules.manage"))):
    wanted = str(data.get("status", "")).lower()
    if wanted not in {"active", "inactive"}:
        fail(http_status.HTTP_400_BAD_REQUEST, "Status muss active oder inactive sein")
    who, ip = actor(user, request)
    with db.session(write=True) as con:
        row = _get_rule(con, rule_id)
        version = int(row["version"]) + 1
        con.execute("UPDATE detection_rules SET status=?,enabled=?,version=?,updated_at=?,updated_by=? "
                    "WHERE id=?", (wanted, 1 if wanted == "active" else 0, version, db.now(), who, rule_id))
        rules_core.history(con, rule_id[:64], version, "status_change", who, {"status": wanted}, ip)
        db.audit(con, who, "rule_status", "detection_rules", rule_id, wanted, user["user_id"], ip, "warning")
    return {"ok": True, "status": wanted, "version": version}


@router.post("/sigma/import", status_code=http_status.HTTP_201_CREATED)
def import_sigma(data: SigmaPayload, request: Request,
                 user: dict = Depends(security.require("rules.manage"))):
    try:
        draft = rules_core.sigma_to_rule(data.yaml)
        if data.name:
            draft["name"] = data.name[:120]
    except ValueError as exc:
        fail(http_status.HTTP_400_BAD_REQUEST, str(exc))
    if not data.enabled:
        draft["status"] = "inactive"
    who, ip = actor(user, request)
    with db.session(write=True) as con:
        created = _write_rule(con, draft, who, ip, user["user_id"], "sigma_import")
    return {"ok": True, "rule": created}


@router.post("/{rule_id}/test")
def test_rule(rule_id: str, data: RuleTestPayload,
              user: dict = Depends(security.require("rules.view"))):
    """Trockenlauf gegen reale Events – ohne Alarme, ohne Statusänderung."""
    with db.session() as con:
        row = rules_core.row_to_rule(_get_rule(con, rule_id))
        conditions, error = rules_core.validate_conditions(row["conditions"])
        if error:
            fail(http_status.HTTP_400_BAD_REQUEST, error)
        events = db.rows(con, "SELECT * FROM events ORDER BY id DESC LIMIT ?",
                         (integer(data.limit, 200, 1, 500),))
        matches = []
        for event in events:
            try:
                matched, reason = detection._condition_matches(con, event, conditions)
            except Exception as exc:
                matched, reason = False, f"Auswertungsfehler: {exc}"[:200]
            if matched:
                matches.append({"id": event["id"], "ts": event["ts"],
                                "event_uid": event["event_uid"], "reason": reason})
                if len(matches) >= 20:
                    break
    return {"rule_id": rule_id, "evaluated": len(events), "matches": len(matches),
            "samples": matches, "dry_run": True}
