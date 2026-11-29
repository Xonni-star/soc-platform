"""P17 – digitales Forensiksystem mit Beweiskette und echter Integritätsprüfung.

Das System ist keine Dateiablage: jeder Beweismittel excerpts stammt aus einer
realen Quelle (Event, Alert, Incident, Audit, Range-Event oder hochgeladene
Datei), erhält einen kanonischen SHA-256-Fingerabdruck, eine lückenlose
Beweiskette, nachvollziehbare Analysen und eine rekonstruierbare Timeline.
Dateien werden ausschließlich unter ``config.FORENSICS_DIR`` mit generierten
Namen abgelegt; es wird kein Code ausgeführt und kein Pfad aus Benutzerdaten
verwendet.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import os
import re
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import bridge, config, db

SOURCE_TABLES = {
    "event": ("events", "event_uid"),
    "alert": ("alerts", "alert_uid"),
    "incident": ("incidents", "incident_uid"),
    "audit": ("audit_log", "id"),
    "range_event": ("p16_generated_events", "event_uid"),
}
ANALYSIS_TYPES = ("metadata", "indicators", "strings", "entropy", "timeline", "correlation")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,24}\b", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,24}\b", re.IGNORECASE)
STRING_RE = re.compile(rb"[\x20-\x7e]{6,}")
TIME_RE = re.compile(r"\b20\d{2}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?\b")


def audit_change(con, actor, ip, action, entity, entity_id, old, new,
                 reason="", severity="info", actor_id=None, case_uid="", evidence_uid="") -> None:
    detail = json.dumps({"ts": db.now(), "old": old or {}, "new": new or {},
                         "reason": str(reason or "")[:500]},
                        ensure_ascii=False, sort_keys=True, default=str)
    db.audit(con, actor, action, entity, entity_id, detail,
             actor_id=actor_id, ip=ip, severity=severity)
    con.execute("INSERT INTO p17_audit_events(case_uid,evidence_uid,action,actor,detail,created_at) "
                "VALUES(?,?,?,?,?,?)", (case_uid[:120], evidence_uid[:120], action[:80],
                                        str(actor)[:120], detail, db.now()))


def publish(action: str, case_uid: str, actor: str) -> None:
    try:
        bridge.publish_sync({"kind": "forensics", "action": str(action)[:60],
                             "case_uid": str(case_uid)[:120], "actor": str(actor)[:120],
                             "ts": db.now()})
    except Exception:
        pass


def _settings(con) -> dict[str, str]:
    return {r["key"]: r["value"] for r in db.rows(con, "SELECT key,value FROM p17_settings")}


def settings(con) -> dict:
    return {"items": [{"key": k, "value": v} for k, v in sorted(_settings(con).items())],
            "hash_algorithm": config.FORENSICS_HASH_ALGORITHM,
            "upload_dir": "forensics (relativ zum SOC_DATA_DIR)",
            "allowed_extensions": list(config.FORENSICS_ALLOWED_EXTENSIONS)}


def update_settings(con, updates: dict, actor, ip, reason, actor_id=None) -> dict:
    allowed = {"forensics.max_upload_bytes", "forensics.max_evidence_per_case",
               "forensics.retention_days"}
    before = _settings(con)
    changes = []
    for key, value in (updates or {}).items():
        if key not in allowed:
            raise ValueError(f"Einstellung {key} ist nicht änderbar")
        number = int(value)
        if number < 1 or number > 100_000_000:
            raise ValueError("Wert muss zwischen 1 und 100000000 liegen")
        if key == "forensics.max_upload_bytes":
            number = min(number, config.FORENSICS_MAX_UPLOAD_BYTES)
        if key == "forensics.max_evidence_per_case":
            number = min(number, config.FORENSICS_MAX_EVIDENCE_PER_CASE)
        con.execute("UPDATE p17_settings SET value=?,updated_at=?,updated_by=? WHERE key=?",
                    (str(number), db.now(), str(actor)[:120], key))
        changes.append({"key": key, "old": before.get(key, ""), "new": str(number)})
    audit_change(con, actor, ip, "forensics_settings_updated", "p17_settings",
                 ",".join(sorted(c["key"] for c in changes)), {"items": before}, {"items": changes},
                 reason, actor_id=actor_id)
    return settings(con)


def _canonical(data) -> bytes:
    return json.dumps(data, ensure_ascii=False, sort_keys=True, default=str,
                      separators=(",", ":")).encode("utf-8")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _load_bytes(con, row: dict) -> bytes:
    if row["storage_path"]:
        path = (config.DATA_DIR / row["storage_path"]).resolve()
        base = config.FORENSICS_DIR.resolve()
        if base not in path.parents or not path.is_file():
            raise FileNotFoundError("Beweisdatei nicht im Forensik-Verzeichnis gefunden")
        return path.read_bytes()
    payload = json.loads(row.get("payload") or "{}")
    return _canonical(payload.get("record", payload))


def _finding(con, analysis_id, evidence_id, case_id, kind, title, detail, severity="info") -> None:
    con.execute("INSERT INTO p17_findings(analysis_id,evidence_id,case_id,kind,title,detail,"
                "severity,created_at) VALUES(?,?,?,?,?,?,?,?)",
                (analysis_id, evidence_id, case_id, kind[:60], title[:200], detail[:2000],
                 severity[:20], db.now()))


def _custody(con, evidence_id, case_id, action, actor, actor_id, ip, reason,
             holder_from="", holder_to="", hash_before="", hash_after="") -> None:
    con.execute("INSERT INTO p17_custody_events(evidence_id,case_id,action,actor,actor_id,ip,"
                "holder_from,holder_to,reason,hash_before,hash_after,created_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (evidence_id, case_id, action[:60], str(actor)[:120], actor_id, str(ip)[:80],
                 holder_from[:120], holder_to[:120], str(reason or "")[:500],
                 hash_before, hash_after, db.now()))


def _timeline_entry(con, case_id, evidence_id, ts, source_type, title, detail, actor="") -> None:
    con.execute("INSERT INTO p17_timeline(case_id,evidence_id,ts,source_type,title,detail,actor,created_at) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (case_id, evidence_id, str(ts or db.now())[:40], source_type[:40],
                 title[:200], str(detail)[:1000], str(actor)[:120], db.now()))


def _case(con, case_uid: str) -> dict:
    row = db.one(con, "SELECT * FROM p17_cases WHERE case_uid=?", (case_uid[:120],))
    if not row:
        raise LookupError("Forensischer Fall nicht gefunden")
    return row


def _evidence(con, evidence_uid: str) -> dict:
    row = db.one(con, "SELECT * FROM p17_evidence WHERE evidence_uid=?", (evidence_uid[:120],))
    if not row:
        raise LookupError("Beweismittel nicht gefunden")
    return row


def _check_case_open(con, case: dict) -> None:
    if case["status"] == "closed":
        raise ValueError("Fall ist geschlossen; neue Beweismittel erfordern einen erneuten Fall")
    limit = min(int(_settings(con).get("forensics.max_evidence_per_case", 500)),
                config.FORENSICS_MAX_EVIDENCE_PER_CASE)
    count = int((db.one(con, "SELECT COUNT(*) n FROM p17_evidence WHERE case_id=?",
                        (case["id"],)) or {})["n"])
    if count >= limit:
        raise ValueError("Maximale Anzahl an Beweismitteln für diesen Fall erreicht")


def overview(con, days: int = 7) -> dict:
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")
    scalar = lambda sql, args=(): int((db.one(con, sql, args) or {}).get("n") or 0)
    data = {
        "cases": scalar("SELECT COUNT(*) n FROM p17_cases"),
        "open_cases": scalar("SELECT COUNT(*) n FROM p17_cases WHERE status='open'"),
        "evidence": scalar("SELECT COUNT(*) n FROM p17_evidence"),
        "evidence_recent": scalar("SELECT COUNT(*) n FROM p17_evidence WHERE acquired_at>=?", (cutoff,)),
        "verified": scalar("SELECT COUNT(*) n FROM p17_evidence WHERE hash_status='verified'"),
        "mismatch": scalar("SELECT COUNT(*) n FROM p17_evidence WHERE hash_status='mismatch'"),
        "unverified": scalar("SELECT COUNT(*) n FROM p17_evidence WHERE hash_status='unverified'"),
        "custody_events": scalar("SELECT COUNT(*) n FROM p17_custody_events"),
        "analyses": scalar("SELECT COUNT(*) n FROM p17_analyses"),
        "findings": scalar("SELECT COUNT(*) n FROM p17_findings"),
        "artifacts": scalar("SELECT COUNT(*) n FROM p17_artifacts"),
        "legal_holds": scalar("SELECT COUNT(*) n FROM p17_legal_holds WHERE released_at IS NULL"),
        "reports": scalar("SELECT COUNT(*) n FROM p17_reports"),
        "hash_algorithm": config.FORENSICS_HASH_ALGORITHM,
        "generated_at": db.now(),
    }
    return data


def cases(con, status: str = "", limit: int = 100, offset: int = 0) -> dict:
    where, args = "", ()
    if status:
        where, args = " WHERE status=?", (status[:40],)
    total = int((db.one(con, "SELECT COUNT(*) n FROM p17_cases" + where, args) or {})["n"])
    rows = db.rows(con, "SELECT * FROM p17_cases" + where + " ORDER BY id DESC LIMIT ? OFFSET ?",
                   args + (limit, offset))
    for row in rows:
        row["summary"] = json.loads(row.get("summary") or "{}")
        row["evidence_count"] = int((db.one(con, "SELECT COUNT(*) n FROM p17_evidence WHERE case_id=?",
                                            (row["id"],)) or {})["n"])
    return {"items": rows, "total": total, "limit": limit, "offset": offset}


def get_case(con, case_uid: str) -> dict:
    row = _case(con, case_uid)
    row["summary"] = json.loads(row.get("summary") or "{}")
    row["evidence"] = db.rows(con, "SELECT evidence_uid,title,source_type,source_ref,hash_status,"
                                    "hash_sha256,size_bytes,sealed,legal_hold,acquired_at "
                                    "FROM p17_evidence WHERE case_id=? ORDER BY id", (row["id"],))
    row["custody"] = db.rows(con, "SELECT * FROM p17_custody_events WHERE case_id=? ORDER BY id DESC LIMIT 200",
                             (row["id"],))
    row["timeline"] = db.rows(con, "SELECT * FROM p17_timeline WHERE case_id=? ORDER BY ts,id LIMIT 500",
                              (row["id"],))
    row["findings"] = db.rows(con, "SELECT * FROM p17_findings WHERE case_id=? ORDER BY id DESC LIMIT 200",
                              (row["id"],))
    row["artifacts"] = db.rows(con, "SELECT * FROM p17_artifacts WHERE case_id=? ORDER BY id DESC LIMIT 200",
                               (row["id"],))
    row["holds"] = db.rows(con, "SELECT * FROM p17_legal_holds WHERE case_id=? ORDER BY id DESC",
                           (row["id"],))
    return row


def create_case(con, title: str, description: str, case_type: str, priority: str,
                incident_id, lead: str, reason: str, actor, ip, actor_id=None) -> dict:
    uid = "PHASE17-CASE-" + uuid.uuid4().hex[:10].upper()
    if incident_id:
        exists = db.one(con, "SELECT id FROM incidents WHERE id=?", (int(incident_id),))
        if not exists:
            raise LookupError("Verknüpfter Incident nicht gefunden")
    con.execute("INSERT INTO p17_cases(case_uid,title,description,case_type,status,priority,incident_id,"
                "lead,created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (uid, title[:200], description[:2000], case_type[:60], "open", priority[:20],
                 incident_id, lead[:120], str(actor)[:120], db.now(), db.now()))
    audit_change(con, actor, ip, "forensics_case_created", "p17_cases", uid, {},
                 {"title": title, "case_type": case_type, "incident_id": incident_id},
                 reason, actor_id=actor_id, case_uid=uid)
    _timeline_entry(con, db.one(con, "SELECT id FROM p17_cases WHERE case_uid=?", (uid,))["id"],
                    None, db.now(), "case", "Fall eröffnet", description, actor)
    publish("case_created", uid, actor)
    return get_case(con, uid)


def update_case(con, case_uid: str, updates: dict, reason: str, actor, ip, actor_id=None) -> dict:
    case = _case(con, case_uid)
    allowed = {"title", "description", "status", "priority", "lead", "incident_id"}
    changed = {}
    for key, value in (updates or {}).items():
        if key not in allowed:
            raise ValueError(f"Fallfeld {key} nicht änderbar")
        if key == "status" and value not in ("open", "in_progress", "closed"):
            raise ValueError("Ungültiger Fallstatus")
        if key == "priority" and value not in ("low", "medium", "high", "critical"):
            raise ValueError("Ungültige Priorität")
        if key == "incident_id" and value not in (None, ""):
            if not db.one(con, "SELECT id FROM incidents WHERE id=?", (int(value),)):
                raise LookupError("Verknüpfter Incident nicht gefunden")
            value = int(value)
        changed[key] = value
    if not changed:
        raise ValueError("Keine änderbaren Felder übergeben")
    columns = ",".join(f"{k}=?" for k in changed)
    con.execute(f"UPDATE p17_cases SET {columns},updated_at=?,closed_at=? WHERE id=?",
                tuple(changed.values()) + (db.now(),
                                           db.now() if changed.get("status") == "closed" else None,
                                           case["id"]))
    audit_change(con, actor, ip, "forensics_case_updated", "p17_cases", case_uid,
                 {k: case[k] for k in changed}, changed, reason, actor_id=actor_id, case_uid=case_uid)
    _timeline_entry(con, case["id"], None, db.now(), "case", "Fall aktualisiert",
                    json.dumps(changed, ensure_ascii=False), actor)
    publish("case_updated", case_uid, actor)
    return get_case(con, case_uid)


def _insert_evidence(con, case: dict, values: dict, actor, ip, actor_id, reason) -> dict:
    uid = "PHASE17-EVD-" + uuid.uuid4().hex[:12].upper()
    con.execute("INSERT INTO p17_evidence(evidence_uid,case_id,source_type,source_ref,artifact_type,"
                "title,description,acquired_at,acquired_by,acquisition_method,hash_sha256,"
                "hash_algorithm,size_bytes,mime_type,storage_path,original_name,hash_status,"
                "verified_at,payload) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (uid, case["id"], values["source_type"], values.get("source_ref", "")[:200],
                 values.get("artifact_type", "record")[:60], values["title"][:200],
                 values.get("description", "")[:2000], db.now(), str(actor)[:120],
                 values.get("acquisition_method", "record_snapshot")[:60], values["hash"],
                 config.FORENSICS_HASH_ALGORITHM, int(values.get("size_bytes", 0)),
                 values.get("mime_type", "application/json")[:80], values.get("storage_path", ""),
                 values.get("original_name", "")[:200], "verified", db.now(),
                 json.dumps(values.get("payload", {}), ensure_ascii=False, sort_keys=True)))
    eid = int(con.execute("SELECT last_insert_rowid()").fetchone()[0])
    _custody(con, eid, case["id"], "acquired", actor, actor_id, ip, reason,
             holder_to=str(actor)[:120], hash_after=values["hash"])
    _timeline_entry(con, case["id"], eid, values.get("event_ts") or db.now(),
                    "evidence", "Beweismittel erhoben", values["title"], actor)
    audit_change(con, actor, ip, "forensics_evidence_acquired", "p17_evidence", uid, {},
                 {"source_type": values["source_type"], "source_ref": values.get("source_ref", ""),
                  "hash_sha256": values["hash"], "size_bytes": values.get("size_bytes", 0)},
                 reason, actor_id=actor_id, case_uid=case["case_uid"], evidence_uid=uid)
    publish("evidence_acquired", case["case_uid"], actor)
    return _evidence(con, uid)


def acquire_record(con, case_uid: str, source_type: str, source_ref: str,
                   reason: str, actor, ip, actor_id=None) -> dict:
    case = _case(con, case_uid)
    _check_case_open(con, case)
    if source_type not in SOURCE_TABLES:
        raise ValueError("unbekannter Quelltyp")
    table, key = SOURCE_TABLES[source_type]
    row = db.one(con, f"SELECT * FROM {table} WHERE {key}=?", (str(source_ref)[:200],))
    if not row:
        raise LookupError("Quelldatensatz nicht gefunden")
    raw = _canonical(row)
    summary = {k: row.get(k) for k in
               ("ts", "detected_at", "created_at", "title", "severity", "actor", "event_type",
                "action", "incident_uid", "alert_uid", "event_uid") if k in row}
    title = str(row.get("title") or row.get("action") or f"{source_type} {source_ref}")[:200]
    return _insert_evidence(con, case, {
        "source_type": source_type, "source_ref": str(source_ref)[:200],
        "artifact_type": "record_snapshot", "title": title,
        "description": "kanonischer SHA-256 über den unveränderten Datenbankdatensatz",
        "acquisition_method": "record_snapshot", "hash": _sha256(raw), "size_bytes": len(raw),
        "mime_type": "application/json",
        "payload": {"source_table": table, "source_key": key, "record": row, "summary": summary},
        "event_ts": summary.get("ts") or summary.get("detected_at") or summary.get("created_at"),
    }, actor, ip, actor_id, reason)


def collect_incident(con, case_uid: str, incident_id: int, reason: str,
                     actor, ip, actor_id=None) -> dict:
    incident = db.one(con, "SELECT * FROM incidents WHERE id=?", (int(incident_id),))
    if not incident:
        raise LookupError("Incident nicht gefunden")
    collected = []
    for event in db.rows(con, "SELECT e.* FROM events e JOIN incident_events ie ON ie.event_id=e.id "
                              "WHERE ie.incident_id=? ORDER BY e.ts LIMIT 100", (incident["id"],)):
        collected.append(acquire_record(con, case_uid, "event", event["event_uid"],
                                        reason, actor, ip, actor_id))
    for alert in db.rows(con, "SELECT * FROM alerts WHERE event_id IN "
                              "(SELECT event_id FROM incident_events WHERE incident_id=?) "
                              "ORDER BY id LIMIT 100", (incident["id"],)):
        collected.append(acquire_record(con, case_uid, "alert", alert["alert_uid"],
                                        reason, actor, ip, actor_id))
    collected.append(acquire_record(con, case_uid, "incident", incident["incident_uid"],
                                    reason, actor, ip, actor_id))
    return {"incident_id": incident["id"], "count": len(collected),
            "evidence_uids": [e["evidence_uid"] for e in collected]}


def acquire_file(con, case_uid: str, filename: str, data: bytes,
                 reason: str, actor, ip, actor_id=None) -> dict:
    case = _case(con, case_uid)
    _check_case_open(con, case)
    if not data:
        raise ValueError("Datei ist leer")
    max_bytes = min(int(_settings(con).get("forensics.max_upload_bytes", 5 * 1024 * 1024)),
                    config.FORENSICS_MAX_UPLOAD_BYTES)
    if len(data) > max_bytes:
        raise ValueError("Datei überschreitet das konfigurierte Größenlimit")
    original = Path(str(filename or "evidence.bin").replace("\\", "/")).name[:200] or "evidence.bin"
    extension = Path(original).suffix.lower()
    if extension not in config.FORENSICS_ALLOWED_EXTENSIONS:
        raise ValueError("Dateityp ist nicht freigegeben")
    uid = "PHASE17-FILE-" + uuid.uuid4().hex[:12].upper()
    relative = f"forensics/{uid}.bin"
    path = config.FORENSICS_DIR / f"{uid}.bin"
    temp = config.FORENSICS_DIR / f"{uid}.part"
    try:
        temp.write_bytes(data)
        os.chmod(temp, 0o600)
        os.replace(temp, path)
    finally:
        if temp.exists():
            temp.unlink()
    try:
        return _insert_evidence(con, case, {
            "source_type": "file", "source_ref": original, "artifact_type": "uploaded_file",
            "title": original, "description": "lokale Beweissicherung mit SHA-256 und magic-byte Typ",
            "acquisition_method": "file_upload", "hash": _sha256(data), "size_bytes": len(data),
            "mime_type": _magic_type(data), "storage_path": relative, "original_name": original,
            "payload": {"original_name": original, "extension": extension,
                        "detected_type": _magic_type(data), "byte_count": len(data)},
        }, actor, ip, actor_id, reason)
    except Exception:
        path.unlink(missing_ok=True)
        raise


def _magic_type(data: bytes) -> str:
    signatures = ((b"%PDF", "application/pdf"), (b"\x89PNG", "image/png"),
                  (b"\xff\xd8\xff", "image/jpeg"), (b"PK\x03\x04", "application/zip"))
    for magic, mime in signatures:
        if data.startswith(magic):
            return mime
    try:
        data[:4096].decode("utf-8")
        return "text/plain"
    except UnicodeDecodeError:
        return "application/octet-stream"


def evidence(con, source_type: str = "", hash_status: str = "", case_uid: str = "",
             limit: int = 100, offset: int = 0) -> dict:
    where, args = [], []
    if source_type:
        where.append("source_type=?"); args.append(source_type[:40])
    if hash_status:
        where.append("hash_status=?"); args.append(hash_status[:20])
    if case_uid:
        where.append("case_id=(SELECT id FROM p17_cases WHERE case_uid=?)"); args.append(case_uid[:120])
    clause = " WHERE " + " AND ".join(where) if where else ""
    total = int((db.one(con, "SELECT COUNT(*) n FROM p17_evidence" + clause, tuple(args)) or {})["n"])
    rows = db.rows(con, "SELECT * FROM p17_evidence" + clause + " ORDER BY id DESC LIMIT ? OFFSET ?",
                   tuple(args) + (limit, offset))
    for row in rows:
        row["payload"] = json.loads(row.get("payload") or "{}")
    return {"items": rows, "total": total, "limit": limit, "offset": offset}


def get_evidence(con, evidence_uid: str) -> dict:
    row = _evidence(con, evidence_uid)
    row["payload"] = json.loads(row.get("payload") or "{}")
    row["custody"] = db.rows(con, "SELECT * FROM p17_custody_events WHERE evidence_id=? ORDER BY id",
                             (row["id"],))
    row["verifications"] = db.rows(con, "SELECT * FROM p17_verifications WHERE evidence_id=? ORDER BY id DESC",
                                   (row["id"],))
    row["analyses"] = db.rows(con, "SELECT * FROM p17_analyses WHERE evidence_id=? ORDER BY id DESC",
                              (row["id"],))
    row["artifacts"] = db.rows(con, "SELECT * FROM p17_artifacts WHERE evidence_id=? ORDER BY id DESC",
                               (row["id"],))
    return row


def verify(con, evidence_uid: str, reason: str, actor, ip, actor_id=None) -> dict:
    row = _evidence(con, evidence_uid)
    try:
        actual = _sha256(_load_bytes(con, row))
    except (FileNotFoundError, OSError, ValueError):
        actual = ""
    outcome = "verified" if actual and actual == row["hash_sha256"] else (
        "missing" if not actual else "mismatch")
    con.execute("INSERT INTO p17_verifications(evidence_id,expected_hash,actual_hash,outcome,actor,"
                "reason,created_at) VALUES(?,?,?,?,?,?,?)",
                (row["id"], row["hash_sha256"], actual, outcome, str(actor)[:120],
                 str(reason or "")[:500], db.now()))
    con.execute("UPDATE p17_evidence SET hash_status=?,verified_at=? WHERE id=?",
                (outcome, db.now(), row["id"]))
    _custody(con, row["id"], row["case_id"], "verified", actor, actor_id, ip, reason,
             hash_before=row["hash_sha256"], hash_after=actual)
    audit_change(con, actor, ip, "forensics_evidence_verified", "p17_evidence", evidence_uid,
                 {"hash_status": row["hash_status"]}, {"hash_status": outcome, "actual_hash": actual},
                 reason, actor_id=actor_id, case_uid=db.one(
                     con, "SELECT case_uid FROM p17_cases WHERE id=?", (row["case_id"],))["case_uid"],
                 evidence_uid=evidence_uid)
    return {"evidence_uid": evidence_uid, "outcome": outcome,
            "expected_hash": row["hash_sha256"], "actual_hash": actual}


def verify_all(con, reason: str, actor, ip, actor_id=None) -> dict:
    rows = db.rows(con, "SELECT evidence_uid FROM p17_evidence ORDER BY id LIMIT 500")
    results = [verify(con, r["evidence_uid"], reason, actor, ip, actor_id) for r in rows]
    return {"checked": len(results),
            "verified": sum(1 for r in results if r["outcome"] == "verified"),
            "mismatch": sum(1 for r in results if r["outcome"] == "mismatch"),
            "missing": sum(1 for r in results if r["outcome"] == "missing")}


def verifications(con, evidence_uid: str = "", outcome: str = "", limit: int = 200) -> dict:
    where, args = [], []
    if evidence_uid:
        where.append("evidence_id=(SELECT id FROM p17_evidence WHERE evidence_uid=?)")
        args.append(evidence_uid[:120])
    if outcome:
        where.append("outcome=?"); args.append(outcome[:20])
    clause = " WHERE " + " AND ".join(where) if where else ""
    rows = db.rows(con, "SELECT v.*,e.evidence_uid FROM p17_verifications v "
                        "JOIN p17_evidence e ON e.id=v.evidence_id" + clause +
                        " ORDER BY v.id DESC LIMIT ?", tuple(args) + (limit,))
    return {"items": rows}


def custody(con, evidence_uid: str = "", case_uid: str = "", limit: int = 200) -> dict:
    where, args = [], []
    if evidence_uid:
        where.append("c.evidence_id=(SELECT id FROM p17_evidence WHERE evidence_uid=?)")
        args.append(evidence_uid[:120])
    if case_uid:
        where.append("c.case_id=(SELECT id FROM p17_cases WHERE case_uid=?)")
        args.append(case_uid[:120])
    clause = " WHERE " + " AND ".join(where) if where else ""
    rows = db.rows(con, "SELECT c.*,e.evidence_uid FROM p17_custody_events c "
                        "JOIN p17_evidence e ON e.id=c.evidence_id" + clause +
                        " ORDER BY c.id DESC LIMIT ?", tuple(args) + (limit,))
    return {"items": rows}


def transfer(con, evidence_uid: str, holder_to: str, reason: str, actor, ip, actor_id=None) -> dict:
    row = _evidence(con, evidence_uid)
    case = _case_uid(con, row["case_id"])
    _custody(con, row["id"], row["case_id"], "transferred", actor, actor_id, ip, reason,
             holder_from=row["acquired_by"], holder_to=holder_to)
    audit_change(con, actor, ip, "forensics_custody_transferred", "p17_evidence", evidence_uid,
                 {"holder": row["acquired_by"]}, {"holder": holder_to}, reason,
                 actor_id=actor_id, case_uid=case, evidence_uid=evidence_uid)
    return {"evidence_uid": evidence_uid, "holder_to": holder_to}


def _case_uid(con, case_id: int) -> str:
    return (db.one(con, "SELECT case_uid FROM p17_cases WHERE id=?", (case_id,)) or {}).get("case_uid", "")


def seal(con, evidence_uid: str, sealed: bool, reason: str, actor, ip, actor_id=None) -> dict:
    row = _evidence(con, evidence_uid)
    if row["legal_hold"] and not sealed:
        raise ValueError("Beweismittel unter Aufbewahrungsverfügung kann nicht entsiegelt werden")
    con.execute("UPDATE p17_evidence SET sealed=? WHERE id=?", (1 if sealed else 0, row["id"]))
    _custody(con, row["id"], row["case_id"], "sealed" if sealed else "unsealed", actor,
             actor_id, ip, reason, hash_before=row["hash_sha256"], hash_after=row["hash_sha256"])
    audit_change(con, actor, ip, "forensics_evidence_sealed" if sealed else "forensics_evidence_unsealed",
                 "p17_evidence", evidence_uid, {"sealed": row["sealed"]}, {"sealed": bool(sealed)},
                 reason, actor_id=actor_id, case_uid=_case_uid(con, row["case_id"]),
                 evidence_uid=evidence_uid)
    return {"evidence_uid": evidence_uid, "sealed": bool(sealed)}


def legal_hold(con, case_uid: str, evidence_uid: str, reason: str,
               actor, ip, actor_id=None) -> dict:
    case = _case(con, case_uid)
    evidence_id = None
    if evidence_uid:
        evidence = _evidence(con, evidence_uid)
        if evidence["case_id"] != case["id"]:
            raise ValueError("Beweismittel gehört nicht zu diesem Fall")
        evidence_id = evidence["id"]
        con.execute("UPDATE p17_evidence SET legal_hold=1 WHERE id=?", (evidence_id,))
    con.execute("UPDATE p17_cases SET legal_hold=1 WHERE id=?", (case["id"],))
    uid = "PHASE17-HOLD-" + uuid.uuid4().hex[:10].upper()
    con.execute("INSERT INTO p17_legal_holds(hold_uid,case_id,evidence_id,reason,actor,created_at) "
                "VALUES(?,?,?,?,?,?)", (uid, case["id"], evidence_id, str(reason or "")[:500],
                                        str(actor)[:120], db.now()))
    audit_change(con, actor, ip, "forensics_legal_hold", "p17_cases", case_uid,
                 {"legal_hold": case["legal_hold"]}, {"legal_hold": 1, "hold_uid": uid},
                 reason, actor_id=actor_id, case_uid=case_uid, evidence_uid=evidence_uid)
    return {"hold_uid": uid, "case_uid": case_uid, "active": True}


def release_hold(con, hold_uid: str, reason: str, actor, ip, actor_id=None) -> dict:
    hold = db.one(con, "SELECT * FROM p17_legal_holds WHERE hold_uid=?", (hold_uid[:120],))
    if not hold:
        raise LookupError("Aufbewahrungsverfügung nicht gefunden")
    if hold["released_at"]:
        raise ValueError("Aufbewahrungsverfügung ist bereits aufgehoben")
    con.execute("UPDATE p17_legal_holds SET released_at=?,release_reason=? WHERE id=?",
                (db.now(), str(reason or "")[:500], hold["id"]))
    remaining = int((db.one(con, "SELECT COUNT(*) n FROM p17_legal_holds "
                                 "WHERE case_id=? AND released_at IS NULL", (hold["case_id"],)) or {})["n"])
    con.execute("UPDATE p17_cases SET legal_hold=? WHERE id=?", (1 if remaining else 0, hold["case_id"]))
    if hold["evidence_id"]:
        other = int((db.one(con, "SELECT COUNT(*) n FROM p17_legal_holds "
                                  "WHERE evidence_id=? AND released_at IS NULL",
                             (hold["evidence_id"],)) or {})["n"])
        con.execute("UPDATE p17_evidence SET legal_hold=? WHERE id=?", (1 if other else 0, hold["evidence_id"]))
    case_uid = _case_uid(con, hold["case_id"])
    audit_change(con, actor, ip, "forensics_legal_hold_released", "p17_legal_holds", hold_uid,
                 {"released_at": None}, {"released_at": db.now(), "reason": reason},
                 reason, actor_id=actor_id, case_uid=case_uid)
    return {"hold_uid": hold_uid, "active": False}


def holds(con, case_uid: str = "", limit: int = 100) -> dict:
    base = ("SELECT h.*,c.case_uid,e.evidence_uid FROM p17_legal_holds h "
            "JOIN p17_cases c ON c.id=h.case_id "
            "LEFT JOIN p17_evidence e ON e.id=h.evidence_id")
    if case_uid:
        rows = db.rows(con, base + " WHERE h.case_id=(SELECT id FROM p17_cases WHERE case_uid=?) "
                                   "ORDER BY h.id DESC LIMIT ?", (case_uid[:120], limit))
    else:
        rows = db.rows(con, base + " ORDER BY h.id DESC LIMIT ?", (limit,))
    return {"items": rows}


def _text_for(row: dict) -> str:
    payload = json.loads(row.get("payload") or "{}")
    return _canonical(payload.get("record", payload)).decode("utf-8", "replace")


def _artifact(con, case_id, evidence_id, artifact_type, value, source) -> bool:
    value = value[:300]
    exists = db.one(con, "SELECT id FROM p17_artifacts WHERE case_id=? AND artifact_type=? AND value=?",
                    (case_id, artifact_type, value))
    if exists:
        return False
    con.execute("INSERT INTO p17_artifacts(artifact_uid,case_id,evidence_id,artifact_type,value,source,"
                "first_seen,created_at) VALUES(?,?,?,?,?,?,?,?)",
                ("PHASE17-ART-" + uuid.uuid4().hex[:10].upper(), case_id, evidence_id,
                 artifact_type, value, source[:120], db.now(), db.now()))
    return True


def analyze(con, evidence_uid: str, analysis_type: str, reason: str,
            actor, ip, actor_id=None) -> dict:
    row = _evidence(con, evidence_uid)
    if analysis_type not in ANALYSIS_TYPES:
        raise ValueError("unbekannter Analysetyp")
    case_uid = _case_uid(con, row["case_id"])
    uid = "PHASE17-ANA-" + uuid.uuid4().hex[:10].upper()
    try:
        raw = _load_bytes(con, row)
    except (FileNotFoundError, OSError, ValueError):
        raw = b""
    text = _text_for(row) if not row["storage_path"] else raw[:1_000_000].decode("utf-8", "replace")
    result: dict = {"evidence_uid": evidence_uid, "analysis_type": analysis_type,
                    "hash_status": row["hash_status"], "findings": 0}
    con.execute("INSERT INTO p17_analyses(analysis_uid,evidence_id,case_id,analysis_type,"
                "parameters,result,created_by,created_at) VALUES(?,?,?,?,?,?,?,?)",
                (uid, row["id"], row["case_id"], analysis_type,
                 json.dumps({"reason": reason[:500]}, ensure_ascii=False), "{}",
                 str(actor)[:120], db.now()))
    analysis_id = int(con.execute("SELECT last_insert_rowid()").fetchone()[0])
    if row["hash_status"] == "mismatch":
        _finding(con, analysis_id, row["id"], row["case_id"], "integrity",
                 "Integritätsabweichung erkannt",
                 "Der aktuelle Fingerabdruck weicht vom erhobenen Wert ab", "high")

    if analysis_type == "metadata":
        payload = json.loads(row.get("payload") or "{}")
        result.update({"source_type": row["source_type"], "source_ref": row["source_ref"],
                       "mime_type": row["mime_type"], "size_bytes": row["size_bytes"],
                       "hash_sha256": row["hash_sha256"], "keys": sorted(payload.keys())})
        _finding(con, analysis_id, row["id"], row["case_id"], "metadata",
                 "Metadaten ausgewertet", f"{len(payload)} Felder, {row['size_bytes']} Bytes")
    elif analysis_type == "indicators":
        indicators = []
        for pattern, kind in ((IPV4_RE, "ipv4"), (EMAIL_RE, "email"), (DOMAIN_RE, "domain")):
            for value in pattern.findall(text):
                if kind == "ipv4":
                    try:
                        address = ipaddress.ip_address(value)
                        if address.is_loopback or address.is_unspecified:
                            continue
                    except ValueError:
                        continue
                indicators.append((kind, value.lower()))
        created = sum(1 for kind, value in dict.fromkeys(indicators)
                      if _artifact(con, row["case_id"], row["id"], kind, value, evidence_uid))
        result.update({"indicators": len(set(indicators)), "artifacts_created": created})
        _finding(con, analysis_id, row["id"], row["case_id"], "indicators",
                 "Indikatoren extrahiert", f"{created} neue Artefakte aus echten Beweismitteln")
    elif analysis_type == "strings":
        strings = [m.decode("ascii", "replace") for m in STRING_RE.findall(raw[:1_000_000])][:200]
        result.update({"strings": strings[:50], "count": len(strings)})
        for value in strings[:20]:
            _artifact(con, row["case_id"], row["id"], "string", value, evidence_uid)
        _finding(con, analysis_id, row["id"], row["case_id"], "strings",
                 "Lesbare Zeichenfolgen extrahiert", f"{len(strings)} Treffer (max. 200)")
    elif analysis_type == "entropy":
        entropy = 0.0
        if raw:
            counts: dict[int, int] = {}
            for byte in raw:
                counts[byte] = counts.get(byte, 0) + 1
            entropy = -sum((n / len(raw)) * math.log2(n / len(raw)) for n in counts.values())
        result.update({"entropy_bits_per_byte": round(entropy, 4), "sample_bytes": len(raw)})
        _finding(con, analysis_id, row["id"], row["case_id"], "entropy",
                 "Shannon-Entropie berechnet", f"{entropy:.4f} Bit/Byte über {len(raw)} Bytes")
    elif analysis_type == "timeline":
        stamps = TIME_RE.findall(text)
        result.update({"timestamps": stamps[:100], "count": len(stamps)})
        for stamp in dict.fromkeys(stamps[:50]):
            _timeline_entry(con, row["case_id"], row["id"], stamp, "artifact",
                            "Zeitstempel aus Beweismittel", evidence_uid, actor)
        _finding(con, analysis_id, row["id"], row["case_id"], "timeline",
                 "Timeline-Einträge rekonstruiert", f"{len(set(stamps))} eindeutige Zeitstempel")
    else:  # correlation
        values = [r["value"] for r in db.rows(con, "SELECT value FROM p17_artifacts WHERE evidence_id=?",
                                              (row["id"],))]
        contents = {}
        for other in db.rows(con, "SELECT id,evidence_uid,storage_path,payload FROM p17_evidence "
                                  "WHERE case_id=? AND id<>? LIMIT 200",
                             (row["case_id"], row["id"])):
            try:
                contents[other["evidence_uid"]] = _load_bytes(con, other).decode("utf-8", "replace")
            except (FileNotFoundError, OSError, ValueError):
                contents[other["evidence_uid"]] = ""
        matches = []
        for value in values[:50]:
            for evidence_uid, content in contents.items():
                if value.lower() in content.lower():
                    matches.append({"value": value, "evidence_uid": evidence_uid})
        result.update({"artifacts_checked": len(values), "matches": matches[:100],
                       "match_count": len(matches)})
        for match in matches[:50]:
            _finding(con, analysis_id, row["id"], row["case_id"], "correlation",
                     "Artefakt in weiterem Beweismittel gefunden",
                     f"{match['value']} erscheint in {match['evidence_uid']}")
    result["findings"] = int((db.one(con, "SELECT COUNT(*) n FROM p17_findings WHERE analysis_id=?",
                                     (analysis_id,)) or {})["n"])
    con.execute("UPDATE p17_analyses SET result=? WHERE id=?",
                (json.dumps(result, ensure_ascii=False, sort_keys=True), analysis_id))
    _custody(con, row["id"], row["case_id"], "analysed", actor, actor_id, ip, reason,
             hash_before=row["hash_sha256"], hash_after=row["hash_sha256"])
    audit_change(con, actor, ip, "forensics_analysis_created", "p17_analyses", uid, {},
                 {"analysis_type": analysis_type, "findings": result["findings"]}, reason,
                 actor_id=actor_id, case_uid=case_uid, evidence_uid=evidence_uid)
    return {"analysis_uid": uid, **result}


def analyses(con, evidence_uid: str = "", case_uid: str = "", limit: int = 100) -> dict:
    where, args = [], []
    if evidence_uid:
        where.append("a.evidence_id=(SELECT id FROM p17_evidence WHERE evidence_uid=?)")
        args.append(evidence_uid[:120])
    if case_uid:
        where.append("a.case_id=(SELECT id FROM p17_cases WHERE case_uid=?)")
        args.append(case_uid[:120])
    clause = " WHERE " + " AND ".join(where) if where else ""
    rows = db.rows(con, "SELECT a.*,e.evidence_uid FROM p17_analyses a "
                        "JOIN p17_evidence e ON e.id=a.evidence_id" + clause +
                        " ORDER BY a.id DESC LIMIT ?", tuple(args) + (limit,))
    for row in rows:
        row["result"] = json.loads(row.get("result") or "{}")
    return {"items": rows}


def findings(con, case_uid: str = "", severity: str = "", limit: int = 200) -> dict:
    where, args = [], []
    if case_uid:
        where.append("case_id=(SELECT id FROM p17_cases WHERE case_uid=?)"); args.append(case_uid[:120])
    if severity:
        where.append("severity=?"); args.append(severity[:20])
    clause = " WHERE " + " AND ".join(where) if where else ""
    return {"items": db.rows(con, "SELECT * FROM p17_findings" + clause + " ORDER BY id DESC LIMIT ?",
                             tuple(args) + (limit,))}


def artifacts(con, case_uid: str = "", artifact_type: str = "", limit: int = 200) -> dict:
    where, args = [], []
    if case_uid:
        where.append("case_id=(SELECT id FROM p17_cases WHERE case_uid=?)"); args.append(case_uid[:120])
    if artifact_type:
        where.append("artifact_type=?"); args.append(artifact_type[:40])
    clause = " WHERE " + " AND ".join(where) if where else ""
    return {"items": db.rows(con, "SELECT * FROM p17_artifacts" + clause + " ORDER BY id DESC LIMIT ?",
                             tuple(args) + (limit,))}


def timeline(con, case_uid: str, limit: int = 500) -> dict:
    case = _case(con, case_uid)
    return {"case_uid": case_uid,
            "items": db.rows(con, "SELECT * FROM p17_timeline WHERE case_id=? ORDER BY ts,id LIMIT ?",
                             (case["id"], limit))}


def linked_alerts(con, case_uid: str, limit: int = 200) -> dict:
    case = _case(con, case_uid)
    return {"items": db.rows(con, "SELECT a.*,e.title event_title FROM p17_evidence x "
                                   "JOIN events e ON e.event_uid=x.source_ref "
                                   "JOIN alerts a ON a.event_id=e.id "
                                   "WHERE x.case_id=? AND x.source_type='event' "
                                   "ORDER BY a.id DESC LIMIT ?", (case["id"], limit))}


def linked_incidents(con, case_uid: str, limit: int = 100) -> dict:
    case = _case(con, case_uid)
    return {"items": db.rows(con, "SELECT i.* FROM p17_cases c JOIN incidents i ON i.id=c.incident_id "
                                   "WHERE c.id=? LIMIT ?", (case["id"], limit))}


def search(con, q: str, limit: int = 100) -> dict:
    term = str(q or "").strip()[:200]
    if len(term) < 2:
        raise ValueError("Suchbegriff muss mindestens zwei Zeichen enthalten")
    like = "%" + term + "%"
    return {
        "query": term,
        "cases": db.rows(con, "SELECT case_uid,title,status FROM p17_cases WHERE title LIKE ? "
                              "OR description LIKE ? ORDER BY id DESC LIMIT ?", (like, like, limit)),
        "evidence": db.rows(con, "SELECT evidence_uid,title,source_type,hash_status FROM p17_evidence "
                                 "WHERE title LIKE ? OR description LIKE ? OR payload LIKE ? "
                                 "ORDER BY id DESC LIMIT ?", (like, like, like, limit)),
        "artifacts": db.rows(con, "SELECT * FROM p17_artifacts WHERE value LIKE ? ORDER BY id DESC LIMIT ?",
                             (like, limit)),
        "findings": db.rows(con, "SELECT * FROM p17_findings WHERE title LIKE ? OR detail LIKE ? "
                                 "ORDER BY id DESC LIMIT ?", (like, like, limit)),
        "timeline": db.rows(con, "SELECT * FROM p17_timeline WHERE title LIKE ? OR detail LIKE ? "
                                 "ORDER BY id DESC LIMIT ?", (like, like, limit)),
    }


def _case_payload(con, case: dict) -> dict:
    return {
        "case": case,
        "evidence": db.rows(con, "SELECT evidence_uid,title,source_type,source_ref,hash_sha256,"
                                    "hash_status,size_bytes,acquired_at,sealed,legal_hold "
                                    "FROM p17_evidence WHERE case_id=? ORDER BY id", (case["id"],)),
        "custody": db.rows(con, "SELECT * FROM p17_custody_events WHERE case_id=? ORDER BY id",
                           (case["id"],)),
        "verifications": db.rows(con, "SELECT v.*,e.evidence_uid FROM p17_verifications v "
                                       "JOIN p17_evidence e ON e.id=v.evidence_id "
                                       "WHERE e.case_id=? ORDER BY v.id", (case["id"],)),
        "findings": db.rows(con, "SELECT * FROM p17_findings WHERE case_id=? ORDER BY id", (case["id"],)),
        "artifacts": db.rows(con, "SELECT * FROM p17_artifacts WHERE case_id=? ORDER BY id", (case["id"],)),
        "timeline": db.rows(con, "SELECT * FROM p17_timeline WHERE case_id=? ORDER BY ts,id", (case["id"],)),
        "generated_at": db.now(),
    }


def create_report(con, case_uid: str, fmt: str, reason: str, actor, ip, actor_id=None) -> dict:
    case = _case(con, case_uid)
    if fmt not in ("json", "csv"):
        raise ValueError("format muss json oder csv sein")
    data = _case_payload(con, case)
    if fmt == "json":
        content = json.dumps(data, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")
        filename = case_uid + ".json"
    else:
        lines = ["uid,title,source_type,hash_status,sha256,size_bytes,acquired_at"]
        for item in data["evidence"]:
            lines.append(",".join(json.dumps(item.get(k, ""), ensure_ascii=False)
                                   for k in ("evidence_uid", "title", "source_type", "hash_status",
                                             "hash_sha256", "size_bytes", "acquired_at")))
        content = ("\n".join(lines) + "\n").encode("utf-8")
        filename = case_uid + ".csv"
    uid = "PHASE17-REP-" + uuid.uuid4().hex[:10].upper()
    con.execute("INSERT INTO p17_reports(report_uid,case_id,kind,format,content,filename,"
                "created_by,created_at,reason) VALUES(?,?,?,?,?,?,?,?,?)",
                (uid, case["id"], "forensic_case_report", fmt, content, filename,
                 str(actor)[:120], db.now(), str(reason or "")[:500]))
    audit_change(con, actor, ip, "forensics_report_created", "p17_reports", uid, {},
                 {"case_uid": case_uid, "format": fmt, "filename": filename}, reason,
                 actor_id=actor_id, case_uid=case_uid)
    return {"report_uid": uid, "format": fmt, "filename": filename, "size_bytes": len(content)}


def reports(con, case_uid: str = "", limit: int = 100) -> dict:
    if case_uid:
        rows = db.rows(con, "SELECT report_uid,case_id,kind,format,filename,created_by,created_at,reason "
                            "FROM p17_reports WHERE case_id=(SELECT id FROM p17_cases WHERE case_uid=?) "
                            "ORDER BY id DESC LIMIT ?", (case_uid[:120], limit))
    else:
        rows = db.rows(con, "SELECT r.report_uid,r.kind,r.format,r.filename,r.created_by,r.created_at,"
                            "c.case_uid FROM p17_reports r JOIN p17_cases c ON c.id=r.case_id "
                            "ORDER BY r.id DESC LIMIT ?", (limit,))
    return {"items": rows}


def report_content(con, report_uid: str) -> tuple[str, bytes, str]:
    row = db.one(con, "SELECT * FROM p17_reports WHERE report_uid=?", (report_uid[:120],))
    if not row:
        raise LookupError("Forensischer Bericht nicht gefunden")
    mime = "application/json" if row["format"] == "json" else "text/csv; charset=utf-8"
    return row["filename"], bytes(row["content"] or b""), mime


def create_export(con, case_uid: str, fmt: str, reason: str, actor, ip, actor_id=None) -> dict:
    case = _case(con, case_uid)
    if fmt not in ("json", "csv"):
        raise ValueError("format muss json oder csv sein")
    data = _case_payload(con, case)
    content = json.dumps(data, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8") \
        if fmt == "json" else report_content_case_csv(data)
    uid = "PHASE17-EXP-" + uuid.uuid4().hex[:10].upper()
    con.execute("INSERT INTO p17_exports(export_uid,case_id,format,content,created_by,created_at,reason) "
                "VALUES(?,?,?,?,?,?,?)", (uid, case["id"], fmt, content, str(actor)[:120],
                                          db.now(), str(reason or "")[:500]))
    audit_change(con, actor, ip, "forensics_export_created", "p17_exports", uid, {},
                 {"case_uid": case_uid, "format": fmt, "size_bytes": len(content)}, reason,
                 actor_id=actor_id, case_uid=case_uid)
    return {"export_uid": uid, "format": fmt, "size_bytes": len(content)}


def report_content_case_csv(data: dict) -> bytes:
    lines = ["ts,source_type,title,detail,actor"]
    for item in data["timeline"]:
        lines.append(",".join(json.dumps(item.get(k, ""), ensure_ascii=False)
                               for k in ("ts", "source_type", "title", "detail", "actor")))
    return ("\n".join(lines) + "\n").encode("utf-8")


def exports(con, case_uid: str = "", limit: int = 100) -> dict:
    if case_uid:
        rows = db.rows(con, "SELECT export_uid,format,created_by,created_at,reason FROM p17_exports "
                            "WHERE case_id=(SELECT id FROM p17_cases WHERE case_uid=?) "
                            "ORDER BY id DESC LIMIT ?", (case_uid[:120], limit))
    else:
        rows = db.rows(con, "SELECT e.export_uid,e.format,e.created_at,c.case_uid FROM p17_exports e "
                            "JOIN p17_cases c ON c.id=e.case_id ORDER BY e.id DESC LIMIT ?", (limit,))
    return {"items": rows}


def export_content(con, export_uid: str) -> tuple[str, bytes, str]:
    row = db.one(con, "SELECT * FROM p17_exports WHERE export_uid=?", (export_uid[:120],))
    if not row:
        raise LookupError("Forensischer Export nicht gefunden")
    mime = "application/json" if row["format"] == "json" else "text/csv; charset=utf-8"
    filename = f"{row['export_uid']}.{row['format']}"
    return filename, bytes(row["content"] or b""), mime


def audit_events(con, limit: int = 200) -> dict:
    return {"items": db.rows(con, "SELECT * FROM p17_audit_events ORDER BY id DESC LIMIT ?", (limit,))}
