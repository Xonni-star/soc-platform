"""Phase 15: SOC Quality Assurance, Reliability und Continuous Improvement.

Dieses Modul aggregiert ausschließlich vorhandene SOC-Datenquellen. Es erzeugt
keine erfundenen Messwerte: fehlende Daten, Provider oder Zuordnungen werden
explizit als ``unbekannt`` bzw. ``data_available=false`` ausgewiesen. Der
Test Runner führt nur serverseitig definierte Profile in einem temporären,
isolierten ``SOC_DATA_DIR`` aus; Freiform-Befehle aus der UI sind nicht
möglich.
"""
from __future__ import annotations

import csv
import io
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import bridge, config, db, health as health_module, integrations as integrations_module
from . import reports as report_module, siem_metrics, worker

ROOT = Path(__file__).resolve().parent.parent

PROFILES: dict[str, dict] = {
    "phase15": {
        "label": "P15-Qualitätssuite",
        "description": "Isolierte P15-Tests mit eindeutigem PHASE15-Marker.",
        "argv": ("-m", "pytest", "-q", "-p", "no:warnings", "-m", "phase15"),
        "timeout": config.QUALITY_TEST_TIMEOUT_SECONDS,
        "marker": "PHASE15-TEST-PROFILE",
    },
    "regression": {
        "label": "API- und Regressionssuite",
        "description": "Bestehende API-, Regressions- und P14-Operationstests.",
        "argv": ("-m", "pytest", "-q", "-p", "no:warnings", "tests/test_api.py",
                 "tests/test_regressions.py", "tests/test_phase14.py"),
        "timeout": config.QUALITY_TEST_TIMEOUT_SECONDS,
        "marker": "PHASE15-TEST-REGRESSION",
    },
    "security": {
        "label": "Sicherheits- und IAM-Suite",
        "description": "Normalisierung, Kryptografie, Rollen und MFA.",
        "argv": ("-m", "pytest", "-q", "-p", "no:warnings", "tests/test_security.py",
                 "tests/test_phase3.py"),
        "timeout": config.QUALITY_TEST_TIMEOUT_SECONDS,
        "marker": "PHASE15-TEST-SECURITY",
    },
    "full": {
        "label": "Vollständige Suite",
        "description": "Alle registrierten Tests im isolierten Datenverzeichnis.",
        "argv": ("-m", "pytest", "-q", "-p", "no:warnings"),
        "timeout": max(config.QUALITY_TEST_TIMEOUT_SECONDS, 600),
        "marker": "PHASE15-TEST-FULL",
    },
}

RUN_STATUSES = ("queued", "running", "passed", "failed", "cancelled", "timeout", "error")
ISSUE_STATUSES = ("open", "in_progress", "waiting", "resolved", "closed")
ISSUE_SEVERITIES = ("critical", "high", "medium", "low", "info")
RCA_STATUSES = ("draft", "in_review", "confirmed", "rejected")
IMPROVEMENT_STATUSES = ("planned", "in_progress", "done", "cancelled")
CHANGE_STATUSES = ("planned", "verified", "failed", "rolled_back")
REVIEW_VERDICTS = ("true_positive", "false_positive", "needs_tuning", "uncertain")
SLO_COMPARATORS = ("min", "max")
SETTING_KEYS = {
    "quality.dashboard.cache_seconds", "quality.analytics.max_days",
    "quality.report.max_rows", "quality.test.timeout_seconds",
    "quality.test.max_output_bytes", "quality.ai.optional", "quality.ai.auto_apply",
}

ISSUE_FIELDS = {
    "title", "description", "category", "severity", "status", "owner",
    "evidence", "recommendation", "data_quality", "due_at",
}
RCA_FIELDS = {
    "method", "problem_statement", "contributing_factors", "root_cause",
    "corrective_action", "evidence", "confidence", "status",
}
IMPROVEMENT_FIELDS = {
    "title", "description", "status", "priority", "owner", "success_criteria",
    "measured_effect", "due_at",
}
CHANGE_FIELDS = {
    "title", "change_type", "scope", "risk", "verification_result",
    "rollback_available", "detail", "implemented_at", "verified_at",
}

_cache: dict[str, tuple[float, object]] = {}
_processes: dict[int, subprocess.Popen] = {}
_lock = threading.Lock()


# ---------------------------------------------------------------------------
# Grundfunktionen
# ---------------------------------------------------------------------------

def invalidate_cache() -> None:
    """Nur für Tests und nach Konfigurationsänderungen."""
    _cache.clear()


def _cached(key: str, factory):
    ttl = max(0, config.QUALITY_SNAPSHOT_CACHE_SECONDS)
    hit = _cache.get(key)
    if hit and time.monotonic() - hit[0] < ttl:
        return hit[1]
    value = factory()
    _cache[key] = (time.monotonic(), value)
    return value


def _json(value, default):
    if isinstance(value, type(default)):
        return value
    try:
        parsed = json.loads(str(value or ""))
        return parsed if isinstance(parsed, type(default)) else default
    except (TypeError, ValueError):
        return default


def _text(value, field: str, limit: int = 500, required: bool = True) -> str:
    text = str(value or "").strip()
    if required and not text:
        raise ValueError(f"{field} darf nicht leer sein")
    return text[:limit]


def _choice(value, allowed, field: str) -> str:
    text = str(value or "").strip()
    if text not in allowed:
        raise ValueError(f"{field} muss einem der Werte {', '.join(allowed)} entsprechen")
    return text


def _int(value, field: str, low: int, high: int) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field} muss eine ganze Zahl sein") from exc
    if number < low or number > high:
        raise ValueError(f"{field} muss zwischen {low} und {high} liegen")
    return number


def _float(value, field: str, low: float, high: float) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field} muss eine Zahl sein") from exc
    if not low <= number <= high or number != number:
        raise ValueError(f"{field} muss zwischen {low} und {high} liegen")
    return number


def _iso(value, field: str, allow_empty: bool = False) -> str:
    text = str(value or "").strip()
    if not text:
        if allow_empty:
            return ""
        raise ValueError(f"{field} darf nicht leer sein")
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"{field} ist kein gültiger Zeitstempel") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat(timespec="seconds")


def _cutoff(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")


def _scalar(con, sql: str, args=()) -> int:
    row = db.one(con, sql, args)
    return int((row or {}).get("n") or 0)


def _uid(prefix: str) -> str:
    return f"PHASE15-{prefix}-{uuid.uuid4().hex[:12].upper()}"


def audit_change(con, actor, ip, action, entity, entity_id, old, new,
                 reason="", severity="info", actor_id=None) -> None:
    """Zentrales Audit mit Actor, Aktion, Zeitpunkt, Objekt, alt/neu und Grund."""
    detail = json.dumps({
        "ts": db.now(),
        "old": old or {},
        "new": new or {},
        "reason": str(reason or "")[:500],
    }, ensure_ascii=False, sort_keys=True, default=str)
    db.audit(con, actor, action, entity, entity_id, detail,
             actor_id=actor_id, ip=ip, severity=severity)


def publish(action: str, entity_id, actor: str) -> None:
    """Kurzes WS-Signal ohne sensitive Daten."""
    bridge.publish_sync({"kind": "quality", "action": str(action)[:60],
                         "entity": str(entity_id)[:120], "actor": str(actor)[:120],
                         "ts": db.now()})


def _unknown(reason: str) -> dict:
    return {"available": False, "status": "unbekannt", "reason": reason, "value": None}


def _score_from_ratio(ratio: float | None, reason: str = "") -> dict:
    if ratio is None:
        return {"value": None, "status": "unbekannt", "reason": reason or "keine Daten"}
    value = round(max(0.0, min(100.0, ratio * 100.0)), 1)
    status = "gut" if value >= 80 else ("warnung" if value >= 50 else "kritisch")
    return {"value": value, "status": status, "reason": reason or "aus realen Zählungen"}


# ---------------------------------------------------------------------------
# Einstellungen und Übersicht
# ---------------------------------------------------------------------------

def settings(con) -> dict:
    configured = {r["key"]: r["value"] for r in db.rows(con, "SELECT key,value FROM quality_settings")}
    defaults = {
        "quality.dashboard.cache_seconds": config.QUALITY_SNAPSHOT_CACHE_SECONDS,
        "quality.analytics.max_days": config.QUALITY_ANALYTICS_MAX_DAYS,
        "quality.report.max_rows": config.QUALITY_REPORT_MAX_ROWS,
        "quality.test.timeout_seconds": config.QUALITY_TEST_TIMEOUT_SECONDS,
        "quality.test.max_output_bytes": config.QUALITY_TEST_MAX_OUTPUT_BYTES,
        "quality.ai.optional": 1,
        "quality.ai.auto_apply": 0,
    }
    items = []
    for key, default in defaults.items():
        raw = configured.get(key, str(default))
        try:
            value = int(raw)
        except (TypeError, ValueError):
            value = default
        items.append({"key": key, "value": value, "source": "configured" if key in configured else "default"})
    return {"items": items, "count": len(items), "generated_at": db.now()}


def update_settings(con, updates: dict, actor, ip, reason, actor_id=None) -> dict:
    if not isinstance(updates, dict) or not updates:
        raise ValueError("updates darf nicht leer sein")
    unknown = sorted(set(updates) - SETTING_KEYS)
    if unknown:
        raise ValueError("Unbekannte Einstellung: " + ", ".join(unknown[:5]))
    old = {r["key"]: r["value"] for r in db.rows(
        con, "SELECT key,value FROM quality_settings WHERE key IN (%s)" %
        ",".join("?" * len(updates)), tuple(updates))}
    new = {}
    for key, raw in updates.items():
        value = _int(raw, key, 0, 86400)
        if key == "quality.ai.auto_apply" and value != 0:
            raise ValueError("Automatische KI-Änderungen sind nicht erlaubt")
        new[key] = str(value)
        con.execute("INSERT INTO quality_settings(key,value,updated_at,updated_by) VALUES(?,?,?,?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at, "
                    "updated_by=excluded.updated_by", (key, new[key], db.now(), actor))
    invalidate_cache()
    audit_change(con, actor, ip, "quality_settings_updated", "quality_settings", "batch",
                 old, new, reason, actor_id=actor_id)
    publish("settings_updated", "batch", actor)
    return {"updated": new, "reason": reason}


def overview(con, days: int = 7) -> dict:
    days = _int(days, "days", 1, config.QUALITY_ANALYTICS_MAX_DAYS)
    cutoff = _cutoff(days)
    health = _cached("health", health_module.snapshot)
    metrics = _cached("metrics", siem_metrics.metrics)
    counts = {
        "active_issues": _scalar(con, "SELECT COUNT(*) AS n FROM quality_issues WHERE status IN ('open','in_progress')"),
        "closed_issues": _scalar(con, "SELECT COUNT(*) AS n FROM quality_issues WHERE status IN ('resolved','closed')"),
        "test_runs": _scalar(con, "SELECT COUNT(*) AS n FROM quality_test_runs"),
        "running_test_runs": _scalar(con, "SELECT COUNT(*) AS n FROM quality_test_runs WHERE status IN ('queued','running')"),
        "failed_test_runs": _scalar(con, "SELECT COUNT(*) AS n FROM quality_test_runs WHERE status IN ('failed','error','timeout')"),
        "improvements_open": _scalar(con, "SELECT COUNT(*) AS n FROM quality_improvements WHERE status IN ('planned','in_progress')"),
        "rcas": _scalar(con, "SELECT COUNT(*) AS n FROM quality_rcas"),
        "slo_targets": _scalar(con, "SELECT COUNT(*) AS n FROM quality_slo_targets WHERE enabled=1"),
        "reports": _scalar(con, "SELECT COUNT(*) AS n FROM quality_reports"),
        "detection_reviews": _scalar(con, "SELECT COUNT(*) AS n FROM quality_detection_reviews"),
    }
    limitations = []
    if not counts["test_runs"]:
        limitations.append("Keine Testläufe vorhanden – Runner-Ausführung erforderlich")
    if not metrics.get("data_available"):
        limitations.append("Keine SIEM-Ereignisse im Betrachtungszeitraum")
    if health.get("status") != "normal":
        limitations.extend([f["title"] for f in health.get("findings", [])[:5]])
    return {
        "generated_at": db.now(),
        "window_days": days,
        "counts": counts,
        "health": {"status": health.get("status"), "availability": health.get("availability")},
        "pipeline": {"status": metrics.get("pipeline_status"), "events_24h": metrics.get("events_24h"),
                     "latency_ms": metrics.get("processing_latency_ms"),
                     "queue_utilization_percent": metrics.get("queue_utilization_percent")},
        "modules": module_scores(con, days)["items"],
        "limitations": limitations,
        "data_available": bool(counts["test_runs"] or counts["active_issues"] or metrics.get("data_available")),
    }


def module_scores(con, days: int = 7) -> dict:
    days = _int(days, "days", 1, config.QUALITY_ANALYTICS_MAX_DAYS)
    metrics = _cached("metrics", siem_metrics.metrics)
    health = _cached("health", health_module.snapshot)
    cutoff = _cutoff(days)
    checks = {
        "events": _score_from_ratio(1.0 if metrics.get("data_available") else None,
                                    "SIEM-Ereignisse vorhanden" if metrics.get("data_available") else "keine Events"),
        "health": _score_from_ratio(1.0 if health.get("status") == "normal" else
                                    (0.5 if health.get("status") == "warning" else 0.0),
                                    "regelbasierter Systemzustand"),
        "data": _score_from_ratio(
            1.0 - min(1.0, (metrics.get("failed_events_hour", 0) + metrics.get("dropped_events_hour", 0)) /
                      max(1, metrics.get("events_per_hour", 0)))
            if metrics.get("data_available") else None, "ungültige/verworfene Ereignisse"),
        "integration": _score_from_ratio(
            _scalar(con, "SELECT COUNT(*) AS n FROM integrations WHERE status='connected'") /
            max(1, _scalar(con, "SELECT COUNT(*) AS n FROM integrations"))
            if _scalar(con, "SELECT COUNT(*) AS n FROM integrations") else None,
            "erfolgreich getestete Integrationen"),
        "detection": _score_from_ratio(
            _scalar(con, "SELECT COUNT(*) AS n FROM detection_rules WHERE enabled=1 AND hit_count>0") /
            max(1, _scalar(con, "SELECT COUNT(*) AS n FROM detection_rules WHERE enabled=1"))
            if _scalar(con, "SELECT COUNT(*) AS n FROM detection_rules WHERE enabled=1") else None,
            "Regeln mit echten Treffern"),
        "soar": _score_from_ratio(
            1.0 - (_scalar(con, "SELECT COUNT(*) AS n FROM soar_executions WHERE status IN ('error','denied')") /
                   max(1, _scalar(con, "SELECT COUNT(*) AS n FROM soar_executions")))
            if _scalar(con, "SELECT COUNT(*) AS n FROM soar_executions") else None,
            "SOAR-Ausführungen ohne Fehler"),
        "sla": _score_from_ratio(
            1.0 - (_scalar(con, "SELECT COUNT(*) AS n FROM sla_tracking WHERE state='breached'") /
                   max(1, _scalar(con, "SELECT COUNT(*) AS n FROM sla_tracking")))
            if _scalar(con, "SELECT COUNT(*) AS n FROM sla_tracking") else None,
            "SLA-Verletzungen"),
        "performance": _score_from_ratio(
            1.0 - min(1.0, float(metrics.get("queue_utilization_percent") or 0) / 100.0)
            if metrics.get("data_available") else None, "Queue-Auslastung"),
        "audit": _score_from_ratio(1.0 if _scalar(con, "SELECT COUNT(*) AS n FROM audit_log WHERE ts>=?", (cutoff,)) else 0.0,
                                   "Audit-Einträge im Zeitraum"),
        "ai": _unknown("Kein verifizierter KI-Provider – optionale Empfehlungen nicht verfügbar"),
    }
    labels = {
        "events": "Event-Pipeline", "health": "System Health", "data": "Datenqualität",
        "integration": "Integration Reliability", "detection": "Detection Quality",
        "soar": "SOAR Quality", "sla": "SLA-Erfüllung", "performance": "Performance",
        "audit": "Audit & IAM", "ai": "KI-Optional",
    }
    items = []
    for key, result in checks.items():
        items.append(dict({"key": key, "module": labels[key]},
                          **result if isinstance(result, dict) else {"value": None, "status": "unbekannt"}))
    return {"items": items, "generated_at": db.now(), "window_days": days}


# ---------------------------------------------------------------------------
# Test Management und Runner
# ---------------------------------------------------------------------------

def test_profiles() -> dict:
    items = []
    for key, profile in PROFILES.items():
        items.append({
            "id": key, "label": profile["label"], "description": profile["description"],
            "timeout_seconds": profile["timeout"], "marker": profile["marker"],
            "command": "python -m pytest " + " ".join(a for a in profile["argv"] if not a.startswith("-m") or a == "-m"),
            "isolated": True, "allow_custom_arguments": False,
        })
    return {"items": items, "count": len(items)}


def test_cases() -> dict:
    items = []
    for path in sorted((ROOT / "tests").glob("test_*.py")):
        text = path.read_text(encoding="utf-8", errors="replace")
        count = len(re.findall(r"^\s*def test_", text, re.MULTILINE))
        markers = sorted(set(re.findall(r"@pytest\.mark\.(phase\d+)", text)))
        items.append({"file": path.name, "tests": count,
                      "markers": markers or ["unmarked"], "phase15": "PHASE15" in text})
    return {"items": items, "total_tests": sum(i["tests"] for i in items), "generated_at": db.now()}


def list_test_runs(con, limit=100, offset=0, status: str = "", profile: str = "") -> dict:
    limit = _int(limit, "limit", 1, config.QUALITY_MAX_LIMIT)
    offset = _int(offset, "offset", 0, 1000000)
    clauses, args = ["1=1"], []
    if status:
        clauses.append("status=?"); args.append(_choice(status, RUN_STATUSES, "status"))
    if profile:
        clauses.append("profile=?"); args.append(profile)
    where = " WHERE " + " AND ".join(clauses)
    total = _scalar(con, "SELECT COUNT(*) AS n FROM quality_test_runs" + where, args)
    rows = db.rows(con, "SELECT id,run_uid,profile,status,requested_by,requested_by_id,reason,"
                        "started_at,finished_at,duration_ms,exit_code,summary,cancel_requested "
                        "FROM quality_test_runs" + where + " ORDER BY id DESC LIMIT ? OFFSET ?",
                   (*args, limit, offset))
    return {"total": total, "items": rows, "statuses": RUN_STATUSES}


def get_test_run(con, run_uid: str) -> dict:
    row = db.one(con, "SELECT * FROM quality_test_runs WHERE run_uid=?", (run_uid[:120],))
    if not row:
        raise ValueError("Testlauf nicht vorhanden")
    row["summary"] = _json(row.get("summary"), {})
    return row


def start_test_run(con, profile: str, actor, actor_id, reason, ip) -> dict:
    profile_key = str(profile or "").strip()
    if profile_key not in PROFILES:
        raise ValueError("Testprofil ist nicht freigegeben")
    active = _scalar(con, "SELECT COUNT(*) AS n FROM quality_test_runs WHERE status IN ('queued','running')")
    if active >= config.QUALITY_TEST_MAX_PARALLEL:
        raise ValueError("Maximale Anzahl paralleler Testläufe erreicht")
    run_uid = _uid("RUN")
    data_dir = tempfile.mkdtemp(prefix="soc-quality-run-")
    command = " ".join([sys.executable, *PROFILES[profile_key]["argv"]])
    con.execute(
        "INSERT INTO quality_test_runs(run_uid,profile,command,status,requested_by,requested_by_id,"
        "reason,started_at,data_dir) VALUES(?,?,?,?,?,?,?,?,?)",
        (run_uid, profile_key, command[:2000], "queued", actor, actor_id,
         _text(reason, "reason", 500, required=False), db.now(), data_dir))
    audit_change(con, actor, ip, "quality_test_started", "quality_test_run", run_uid,
                 {}, {"profile": profile_key, "isolated": True, "command": command},
                 reason, actor_id=actor_id)
    publish("test_started", run_uid, actor)
    row = db.one(con, "SELECT id FROM quality_test_runs WHERE run_uid=?", (run_uid,))
    thread = threading.Thread(target=_execute_test_run,
                              args=(int(row["id"]), profile_key, data_dir),
                              name="soc-quality-test", daemon=True)
    thread.start()
    return {"run_uid": run_uid, "status": "queued", "profile": profile_key, "isolated": True}


def _env_for_run(data_dir: str) -> dict:
    # Nur explizit erlaubte Variablen; keine Secrets der laufenden SOC-Instanz.
    return {
        "PATH": os.getenv("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "PYTHONPATH": str(ROOT),
        "HOME": data_dir,
        "LANG": "C.UTF-8",
        "PYTHONUNBUFFERED": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "SOC_DATA_DIR": data_dir,
        "SOC_ADMIN_USER": "admin",
        "SOC_ADMIN_PASSWORD": "QualityRunPassw0rd!",
        "SOC_JWT_SECRET": "quality-run-secret-not-for-production",
        "SOC_DEMO_ALLOWED": "1",
        "SOC_SYSLOG_ENABLED": "0",
        "SOC_AI_ENABLED": "0",
        "SOC_AI_ALLOW_EXTERNAL": "0",
        "SOC_AI_ALLOW_PRIVATE": "0",
    }


def _truncate(text: str) -> str:
    limit = config.QUALITY_TEST_MAX_OUTPUT_BYTES
    encoded = (text or "").encode("utf-8", errors="replace")
    if len(encoded) <= limit:
        return text or ""
    return encoded[-limit:].decode("utf-8", errors="replace")


def _parse_summary(stdout: str, stderr: str, returncode: int, status: str) -> dict:
    text = stdout + "\n" + stderr
    passed = re.findall(r"(\d+) passed", text)
    failed = re.findall(r"(\d+) failed", text)
    errors = re.findall(r"(\d+) error", text)
    return {
        "passed": int(passed[-1]) if passed else 0,
        "failed": int(failed[-1]) if failed else 0,
        "errors": int(errors[-1]) if errors else 0,
        "exit_code": returncode,
        "status": status,
        "basis": "pytest-Ausgabe des isolierten Laufs",
    }


def _finish_run(run_id: int, status: str, exit_code: int | None, stdout: str, stderr: str,
                started_epoch: float) -> None:
    duration = int((time.time() - started_epoch) * 1000)
    summary = _parse_summary(stdout, stderr, int(exit_code or 0), status)
    with db.session(write=True) as con:
        row = db.one(con, "SELECT run_uid,requested_by,requested_by_id,data_dir FROM quality_test_runs WHERE id=?", (run_id,))
        if not row:
            return
        con.execute("UPDATE quality_test_runs SET status=?,finished_at=?,duration_ms=?,exit_code=?,"
                    "stdout=?,stderr=?,summary=? WHERE id=?",
                    (status, db.now(), duration, exit_code, _truncate(stdout), _truncate(stderr),
                     json.dumps(summary, ensure_ascii=False), run_id))
        audit_change(con, row["requested_by"], "", "quality_test_finished", "quality_test_run",
                     row["run_uid"], {"status": "running"}, {"status": status, "summary": summary},
                     "automatischer Abschluss des isolierten Testlaufs",
                     actor_id=row["requested_by_id"])
    publish("test_finished", row["run_uid"], row["requested_by"])
    data_dir = row.get("data_dir") or ""
    if data_dir.startswith(tempfile.gettempdir()) and Path(data_dir).name.startswith("soc-quality-run-"):
        shutil.rmtree(data_dir, ignore_errors=True)


def _execute_test_run(run_id: int, profile_key: str, data_dir: str) -> None:
    started = time.time()
    profile = PROFILES[profile_key]
    stdout, stderr, status, code = "", "", "error", None
    try:
        with db.session(write=True) as con:
            con.execute("UPDATE quality_test_runs SET status='running' WHERE id=? AND status='queued'", (run_id,))
        with db.session() as con:
            row = db.one(con, "SELECT cancel_requested FROM quality_test_runs WHERE id=?", (run_id,))
        if row and row["cancel_requested"]:
            _finish_run(run_id, "cancelled", None, "", "vor Start abgebrochen", started)
            return
        proc = subprocess.Popen(
            [sys.executable, *profile["argv"]], cwd=str(ROOT), env=_env_for_run(data_dir),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            start_new_session=True)
        with _lock:
            _processes[run_id] = proc
        try:
            stdout, stderr = proc.communicate(timeout=profile["timeout"])
            code = proc.returncode
            status = "passed" if code == 0 else "failed"
        except subprocess.TimeoutExpired:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                proc.kill()
            stdout, stderr = proc.communicate(timeout=15)
            code, status = None, "timeout"
            stderr += f"\nPHASE15-TEST-TIMEOUT nach {profile['timeout']} Sekunden"
    except Exception as exc:  # Fehlerisolierung: ein Lauf darf das SOC nicht beeinträchtigen.
        stderr = f"PHASE15-TEST-ERROR: {type(exc).__name__}: {str(exc)[:500]}"
        status, code = "error", None
    finally:
        with _lock:
            _processes.pop(run_id, None)
    _finish_run(run_id, status, code, stdout, stderr, started)


def cancel_test_run(con, run_uid: str, actor, ip, reason, actor_id=None) -> dict:
    row = db.one(con, "SELECT id,status,requested_by FROM quality_test_runs WHERE run_uid=?", (run_uid[:120],))
    if not row:
        raise ValueError("Testlauf nicht vorhanden")
    if row["status"] not in ("queued", "running"):
        raise ValueError("Testlauf ist nicht mehr aktiv")
    old = {"status": row["status"]}
    con.execute("UPDATE quality_test_runs SET cancel_requested=1 WHERE id=?", (row["id"],))
    with _lock:
        proc = _processes.get(int(row["id"]))
    if proc and proc.poll() is None:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            proc.kill()
    audit_change(con, actor, ip, "quality_test_cancelled", "quality_test_run", run_uid,
                 old, {"status": "cancelled", "cancel_requested": 1}, reason,
                 severity="warning", actor_id=actor_id)
    publish("test_cancelled", run_uid, actor)
    return {"run_uid": run_uid, "cancel_requested": True}


# ---------------------------------------------------------------------------
# Qualitätsbereiche
# ---------------------------------------------------------------------------

def detection_quality(con, days=7, limit=100, offset=0) -> dict:
    days = _int(days, "days", 1, config.QUALITY_ANALYTICS_MAX_DAYS)
    limit = _int(limit, "limit", 1, config.QUALITY_MAX_LIMIT)
    offset = _int(offset, "offset", 0, 1000000)
    cutoff = _cutoff(days)
    rows = db.rows(con,
        "SELECT r.id,r.name,r.severity,r.enabled,r.eval_count,r.hit_count,"
        "(SELECT COUNT(*) FROM alerts a WHERE a.rule_id=r.id AND a.ts>=?) AS alerts,"
        "(SELECT COUNT(*) FROM alerts a WHERE a.rule_id=r.id AND a.false_positive=1 AND a.ts>=?) AS false_positives "
        "FROM detection_rules r ORDER BY r.id DESC LIMIT ? OFFSET ?",
        (cutoff, cutoff, limit, offset))
    for row in rows:
        ev = int(row.get("eval_count") or 0)
        hits = int(row.get("hit_count") or 0)
        alerts = int(row.get("alerts") or 0)
        fp = int(row.get("false_positives") or 0)
        row["hit_rate_percent"] = round(100.0 * hits / ev, 2) if ev else None
        row["false_positive_rate_percent"] = round(100.0 * fp / alerts, 2) if alerts else None
        row["data_available"] = bool(ev or alerts)
    total = _scalar(con, "SELECT COUNT(*) AS n FROM detection_rules")
    reviews = db.rows(con,
        "SELECT rv.id,rv.alert_id,rv.verdict,rv.reason,rv.reviewer,rv.created_at,a.title,a.severity "
        "FROM quality_detection_reviews rv LEFT JOIN alerts a ON a.id=rv.alert_id "
        "ORDER BY rv.id DESC LIMIT 100")
    return {"total": total, "items": rows, "reviews": reviews, "window_days": days,
            "limitations": [] if total else ["Keine Detection Rules vorhanden"]}


def create_detection_review(con, alert_id, verdict, reason, proposed_tuning, actor, ip, actor_id=None) -> dict:
    alert_id = _int(alert_id, "alert_id", 1, 100000000)
    verdict = _choice(verdict, REVIEW_VERDICTS, "verdict")
    if not db.one(con, "SELECT id FROM alerts WHERE id=?", (alert_id,)):
        raise ValueError("Alert nicht vorhanden")
    con.execute("INSERT INTO quality_detection_reviews(alert_id,verdict,reason,proposed_tuning,reviewer,created_at) "
                "VALUES(?,?,?,?,?,?)", (alert_id, verdict, _text(reason, "reason", 500, required=False),
                                        _text(proposed_tuning, "proposed_tuning", 500, required=False),
                                        actor, db.now()))
    rid = con.execute("SELECT last_insert_rowid() AS id").fetchone()["id"]
    audit_change(con, actor, ip, "quality_detection_review_created", "quality_detection_review",
                 rid, {}, {"alert_id": alert_id, "verdict": verdict},
                 "Review ohne Änderung produktiver Alarme oder Regeln", actor_id=actor_id)
    publish("detection_review_created", rid, actor)
    return {"id": int(rid), "alert_id": alert_id, "verdict": verdict}


def data_quality(con, days=7) -> dict:
    days = _int(days, "days", 1, config.QUALITY_ANALYTICS_MAX_DAYS)
    cutoff = _cutoff(days)
    raw = {r["status"]: r["n"] for r in db.rows(
        con, "SELECT status,COUNT(*) AS n FROM raw_events WHERE received_at>=? GROUP BY status", (cutoff,))}
    events = db.one(con, "SELECT COUNT(*) AS n, SUM(CASE WHEN normalized_json='' OR normalized_json IS NULL "
                         "THEN 1 ELSE 0 END) AS unnormalized, "
                         "SUM(CASE WHEN enrichment_status!='enriched' THEN 1 ELSE 0 END) AS unenriched "
                         "FROM events WHERE ts>=?", (cutoff,)) or {}
    sources = db.rows(con, "SELECT id,name,status,last_success,last_error,event_count FROM data_sources "
                           "ORDER BY name")
    health_events = db.rows(con, "SELECT id,title,level,status,created_at FROM health_events "
                                 "WHERE status='open' ORDER BY id DESC LIMIT 100")
    issues = db.rows(con, "SELECT issue_uid,title,status,severity,created_at FROM quality_issues "
                          "WHERE category='data_quality' ORDER BY id DESC LIMIT 100")
    total_raw = sum(raw.values())
    invalid = sum(raw.get(k, 0) for k in ("invalid", "dead", "error"))
    return {
        "generated_at": db.now(), "window_days": days,
        "raw_events": raw, "events": int(events.get("n") or 0),
        "unnormalized_events": int(events.get("unnormalized") or 0),
        "unenriched_events": int(events.get("unenriched") or 0),
        "invalid_event_rate_percent": round(100.0 * invalid / total_raw, 2) if total_raw else None,
        "sources": sources, "health_events": health_events, "issues": issues,
        "data_available": bool(total_raw or events.get("n")),
        "limitations": [] if total_raw else ["Keine Rohereignisse im Zeitraum"],
    }


def integration_reliability(con, limit=100) -> dict:
    limit = _int(limit, "limit", 1, config.QUALITY_MAX_LIMIT)
    rows = db.rows(con, "SELECT id,name,type,status,last_test,error,description "
                        "FROM integrations ORDER BY name LIMIT ?", (limit,))
    now_dt = datetime.now(timezone.utc)
    for row in rows:
        last = row.get("last_test") or row.get("last_sync")
        age = None
        if last:
            try:
                parsed = datetime.fromisoformat(str(last).replace("Z", "+00:00"))
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=timezone.utc)
                age = int((now_dt - parsed).total_seconds())
            except ValueError:
                age = None
        row["last_check_age_seconds"] = age
        row["error"] = str(row.get("error") or "")[:300]
        row["stale"] = age is None or age > max(900, config.HEALTH_SOURCE_STALE_SECONDS * 4)
    connected = integrations_module.connected_types()
    total = _scalar(con, "SELECT COUNT(*) AS n FROM integrations")
    ok = _scalar(con, "SELECT COUNT(*) AS n FROM integrations WHERE status='connected'")
    return {
        "items": rows, "connected_types": connected,
        "availability_percent": round(100.0 * ok / total, 1) if total else None,
        "data_available": bool(total),
        "limitations": [] if total else ["Keine Integrationen konfiguriert – Status bleibt unbekannt"],
    }


def soar_quality(con, limit=100, offset=0) -> dict:
    limit = _int(limit, "limit", 1, config.QUALITY_MAX_LIMIT)
    offset = _int(offset, "offset", 0, 1000000)
    statuses = {r["status"]: r["n"] for r in db.rows(
        con, "SELECT status,COUNT(*) AS n FROM soar_executions GROUP BY status")}
    items = db.rows(con, "SELECT id,ts,rule_id,action,target,status,detail,approved_by,approval_ts "
                         "FROM soar_executions ORDER BY id DESC LIMIT ? OFFSET ?", (limit, offset))
    total = _scalar(con, "SELECT COUNT(*) AS n FROM soar_executions")
    critical_pending = _scalar(con, "SELECT COUNT(*) AS n FROM soar_executions "
                                    "WHERE status='pending_approval' AND action IN ('block_ip','isolate_endpoint','change_firewall')")
    return {"total": total, "items": items, "statuses": statuses,
            "critical_actions_pending": critical_pending,
            "data_available": bool(total),
            "limitations": ([] if total else ["Keine SOAR-Ausführungen vorhanden"]) +
                           (["Kritische Aktionen bleiben manuell und werden nicht automatisch ausgeführt"]
                            if critical_pending else [])}


def performance(con) -> dict:
    metrics = _cached("metrics", siem_metrics.metrics)
    worker_state = worker.status()
    health = _cached("health", health_module.snapshot)
    return {
        "generated_at": db.now(),
        "events_per_second": metrics.get("events_per_second"),
        "events_per_hour": metrics.get("events_per_hour"),
        "processing_latency_ms": metrics.get("processing_latency_ms"),
        "queue": worker_state.get("queue"),
        "queue_utilization_percent": metrics.get("queue_utilization_percent"),
        "error_rate_hour_percent": metrics.get("error_rate_hour_percent"),
        "pipeline_status": metrics.get("pipeline_status"),
        "worker_alive": worker_state.get("worker_alive"),
        "websocket_clients": health.get("websocket_clients"),
        "data_available": bool(metrics.get("data_available")),
        "limitations": [] if metrics.get("data_available") else ["Keine Event-Performance-Messwerte vorhanden"],
    }


def slo_summary(con, limit=100) -> dict:
    limit = _int(limit, "limit", 1, config.QUALITY_MAX_LIMIT)
    targets = db.rows(con, "SELECT * FROM quality_slo_targets ORDER BY id DESC LIMIT ?", (limit,))
    evaluations = db.rows(con, "SELECT e.*,t.name,t.metric_key,t.comparator FROM quality_slo_evaluations e "
                               "JOIN quality_slo_targets t ON t.id=e.target_id "
                               "ORDER BY e.id DESC LIMIT ?", (limit,))
    incident_sla = db.rows(con, "SELECT state,COUNT(*) AS n FROM sla_tracking GROUP BY state")
    return {"targets": targets, "evaluations": evaluations, "incident_sla": incident_sla,
            "data_available": bool(targets or incident_sla), "generated_at": db.now()}


def create_slo_target(con, data: dict, actor, ip, actor_id=None, reason="") -> dict:
    name = _text(data.get("name"), "name", 200)
    metric_key = _text(data.get("metric_key"), "metric_key", 120)
    comparator = _choice(data.get("comparator", "min"), SLO_COMPARATORS, "comparator")
    target_value = _float(data.get("target_value"), "target_value", 0, 100000)
    window = _int(data.get("window_minutes", 60), "window_minutes", 1, 10080)
    uid = _uid("SLO")
    con.execute("INSERT INTO quality_slo_targets(target_uid,name,metric_key,scope,comparator,target_value,"
                "window_minutes,enabled,owner,description,created_by,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (uid, name, metric_key, _text(data.get("scope", "global"), "scope", 120, False),
                 comparator, target_value, window, 1 if data.get("enabled", True) else 0,
                 _text(data.get("owner", ""), "owner", 120, False),
                 _text(data.get("description", ""), "description", 500, False), actor, db.now(), db.now()))
    tid = con.execute("SELECT last_insert_rowid() AS id").fetchone()["id"]
    audit_change(con, actor, ip, "quality_slo_target_created", "quality_slo_target", uid,
                 {}, {"name": name, "metric_key": metric_key, "target_value": target_value},
                 reason or "SLO-Ziel angelegt", actor_id=actor_id)
    publish("slo_target_created", uid, actor)
    return {"id": int(tid), "target_uid": uid}


def _observed_metric(con, metric_key: str) -> dict:
    key = str(metric_key or "").strip()
    metrics = _cached("metrics", siem_metrics.metrics)
    if key == "pipeline.latency_ms":
        value = metrics.get("processing_latency_ms")
        return {"value": value, "sample_count": metrics.get("events_24h", 0), "source": "siem_metrics"}
    if key == "pipeline.queue_utilization_percent":
        return {"value": metrics.get("queue_utilization_percent"),
                "sample_count": metrics.get("events_per_hour", 0), "source": "siem_metrics"}
    if key == "ingestion.error_rate_hour_percent":
        return {"value": metrics.get("error_rate_hour_percent"),
                "sample_count": metrics.get("events_per_hour", 0), "source": "siem_metrics"}
    if key == "detection.hit_rate_percent":
        ev = _scalar(con, "SELECT COALESCE(SUM(eval_count),0) AS n FROM detection_rules WHERE enabled=1")
        hits = _scalar(con, "SELECT COALESCE(SUM(hit_count),0) AS n FROM detection_rules WHERE enabled=1")
        return {"value": round(100.0 * hits / ev, 2) if ev else None, "sample_count": ev,
                "source": "detection_rules.eval_count/hit_count"}
    if key == "integration.connected_percent":
        total = _scalar(con, "SELECT COUNT(*) AS n FROM integrations")
        ok = _scalar(con, "SELECT COUNT(*) AS n FROM integrations WHERE status='connected'")
        return {"value": round(100.0 * ok / total, 2) if total else None, "sample_count": total,
                "source": "integrations.status"}
    if key == "quality.test_success_rate_percent":
        total = _scalar(con, "SELECT COUNT(*) AS n FROM quality_test_runs WHERE status IN ('passed','failed','error','timeout')")
        ok = _scalar(con, "SELECT COUNT(*) AS n FROM quality_test_runs WHERE status='passed'")
        return {"value": round(100.0 * ok / total, 2) if total else None, "sample_count": total,
                "source": "quality_test_runs"}
    return {"value": None, "sample_count": 0, "source": "unbekannte Metrik"}


def evaluate_slo_targets(con, actor, ip, reason, actor_id=None) -> dict:
    targets = db.rows(con, "SELECT * FROM quality_slo_targets WHERE enabled=1 ORDER BY id")
    created = []
    now_dt = datetime.now(timezone.utc)
    for target in targets:
        observed = _observed_metric(con, target["metric_key"])
        value = observed.get("value")
        available = value is not None
        if available:
            met = (value >= target["target_value"]) if target["comparator"] == "min" else (value <= target["target_value"])
        else:
            met = False
        window_start = (now_dt - timedelta(minutes=int(target["window_minutes"]))).isoformat(timespec="seconds")
        con.execute("INSERT INTO quality_slo_evaluations(target_id,window_start,window_end,observed_value,"
                    "target_value,met,data_available,sample_count,details,evaluated_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (target["id"], window_start, now_dt.isoformat(timespec="seconds"), value,
                     target["target_value"], 1 if met else 0, 1 if available else 0,
                     int(observed.get("sample_count") or 0),
                     json.dumps(observed, ensure_ascii=False), db.now()))
        eid = con.execute("SELECT last_insert_rowid() AS id").fetchone()["id"]
        created.append({"id": int(eid), "target_uid": target["target_uid"], "met": bool(met),
                        "data_available": available})
    invalidate_cache()
    audit_change(con, actor, ip, "quality_slo_evaluated", "quality_slo_evaluation", "batch",
                 {}, {"evaluations": created}, reason, actor_id=actor_id)
    publish("slo_evaluated", "batch", actor)
    return {"evaluations": created, "count": len(created)}


# ---------------------------------------------------------------------------
# Issues, RCA, Improvements, Changes
# ---------------------------------------------------------------------------

def _insert_issue_event(con, issue_id, event_type, note, actor, old="", new="") -> None:
    con.execute("INSERT INTO quality_issue_events(issue_id,event_type,note,old_value,new_value,actor,created_at) "
                "VALUES(?,?,?,?,?,?,?)", (issue_id, event_type, str(note or "")[:500],
                                          str(old or "")[:500], str(new or "")[:500], actor, db.now()))


def list_issues(con, status="", severity="", q="", limit=100, offset=0) -> dict:
    limit = _int(limit, "limit", 1, config.QUALITY_MAX_LIMIT)
    offset = _int(offset, "offset", 0, 1000000)
    clauses, args = ["1=1"], []
    if status:
        clauses.append("status=?"); args.append(_choice(status, ISSUE_STATUSES, "status"))
    if severity:
        clauses.append("severity=?"); args.append(_choice(severity, ISSUE_SEVERITIES, "severity"))
    if q:
        clauses.append("(title LIKE ? OR description LIKE ? OR issue_uid LIKE ?)")
        args.extend([f"%{q[:200]}%"] * 3)
    where = " WHERE " + " AND ".join(clauses)
    total = _scalar(con, "SELECT COUNT(*) AS n FROM quality_issues" + where, args)
    rows = db.rows(con, "SELECT * FROM quality_issues" + where + " ORDER BY id DESC LIMIT ? OFFSET ?",
                   (*args, limit, offset))
    for row in rows:
        row["evidence"] = _json(row.get("evidence"), {})
    return {"total": total, "items": rows, "statuses": ISSUE_STATUSES}


def get_issue(con, issue_uid: str) -> dict:
    row = db.one(con, "SELECT * FROM quality_issues WHERE issue_uid=?", (issue_uid[:120],))
    if not row:
        raise ValueError("Qualitätsproblem nicht vorhanden")
    row["evidence"] = _json(row.get("evidence"), {})
    row["events"] = db.rows(con, "SELECT * FROM quality_issue_events WHERE issue_id=? ORDER BY id", (row["id"],))
    return row


def create_issue(con, data: dict, actor, ip, actor_id=None, reason="") -> dict:
    title = _text(data.get("title"), "title", 300)
    severity = _choice(data.get("severity", "medium"), ISSUE_SEVERITIES, "severity")
    category = _text(data.get("category", "general"), "category", 120)
    uid = _uid("ISSUE")
    ts = db.now()
    con.execute("INSERT INTO quality_issues(issue_uid,title,description,category,severity,status,source_kind,"
                "source_id,owner,evidence,recommendation,data_quality,created_by,created_at,updated_at,due_at) "
                "VALUES(?,?,?,?,?,'open',?,?,?,?,?,?,?,?,?,?)",
                (uid, title, _text(data.get("description", ""), "description", 2000, False), category,
                 severity, _text(data.get("source_kind", ""), "source_kind", 120, False),
                 _text(data.get("source_id", ""), "source_id", 120, False),
                 _text(data.get("owner", ""), "owner", 120, False),
                 json.dumps(_json(data.get("evidence", {}), {}), ensure_ascii=False),
                 _text(data.get("recommendation", ""), "recommendation", 1000, False),
                 _text(data.get("data_quality", "unknown"), "data_quality", 60, False),
                 actor, ts, ts, _iso(data.get("due_at"), "due_at", True)))
    iid = con.execute("SELECT last_insert_rowid() AS id").fetchone()["id"]
    _insert_issue_event(con, int(iid), "created", "Qualitätsproblem erfasst", actor)
    audit_change(con, actor, ip, "quality_issue_created", "quality_issue", uid, {},
                 {"title": title, "category": category, "severity": severity},
                 reason or "Qualitätsproblem aus realen SOC-Daten erfasst", actor_id=actor_id)
    publish("issue_created", uid, actor)
    return {"id": int(iid), "issue_uid": uid}


def update_issue(con, issue_uid: str, data: dict, actor, ip, actor_id=None, reason="") -> dict:
    row = db.one(con, "SELECT * FROM quality_issues WHERE issue_uid=?", (issue_uid[:120],))
    if not row:
        raise ValueError("Qualitätsproblem nicht vorhanden")
    updates = {k: v for k, v in data.items() if k in ISSUE_FIELDS}
    if not updates:
        raise ValueError("Keine erlaubten Felder vorhanden")
    if "status" in updates:
        updates["status"] = _choice(updates["status"], ISSUE_STATUSES, "status")
    if "severity" in updates:
        updates["severity"] = _choice(updates["severity"], ISSUE_SEVERITIES, "severity")
    if "evidence" in updates:
        updates["evidence"] = json.dumps(_json(updates["evidence"], {}), ensure_ascii=False)
    if "due_at" in updates:
        updates["due_at"] = _iso(updates["due_at"], "due_at", True)
    old = {k: row.get(k) for k in updates}
    if "status" in updates and updates["status"] in ("resolved", "closed"):
        updates["closed_at"] = db.now()
    columns = ",".join(f"{k}=?" for k in updates)
    con.execute(f"UPDATE quality_issues SET {columns},updated_at=? WHERE id=?",
                (*updates.values(), db.now(), row["id"]))
    _insert_issue_event(con, int(row["id"]), "updated", str(data.get("note", ""))[:500],
                        actor, json.dumps(old, default=str), json.dumps(updates, default=str))
    audit_change(con, actor, ip, "quality_issue_updated", "quality_issue", issue_uid,
                 old, updates, (reason or str(data.get("reason", "")))[:500], actor_id=actor_id)
    publish("issue_updated", issue_uid, actor)
    return {"issue_uid": issue_uid, "updated": sorted(updates)}


def add_issue_event(con, issue_uid: str, note: str, actor, ip, actor_id=None, reason="") -> dict:
    row = db.one(con, "SELECT id FROM quality_issues WHERE issue_uid=?", (issue_uid[:120],))
    if not row:
        raise ValueError("Qualitätsproblem nicht vorhanden")
    note = _text(note, "note", 500)
    _insert_issue_event(con, int(row["id"]), "comment", note, actor)
    audit_change(con, actor, ip, "quality_issue_commented", "quality_issue", issue_uid,
                 {}, {"note": note}, reason or "Kommentar ohne Statusänderung", actor_id=actor_id)
    return {"issue_uid": issue_uid, "note": note}


def list_rcas(con, limit=100, offset=0) -> dict:
    limit = _int(limit, "limit", 1, config.QUALITY_MAX_LIMIT)
    offset = _int(offset, "offset", 0, 1000000)
    total = _scalar(con, "SELECT COUNT(*) AS n FROM quality_rcas")
    rows = db.rows(con, "SELECT r.*,i.title AS issue_title FROM quality_rcas r "
                        "LEFT JOIN quality_issues i ON i.id=r.issue_id ORDER BY r.id DESC LIMIT ? OFFSET ?",
                   (limit, offset))
    return {"total": total, "items": rows}


def create_rca(con, data: dict, actor, ip, actor_id=None, reason="") -> dict:
    issue_id = _int(data.get("issue_id"), "issue_id", 1, 100000000)
    if not db.one(con, "SELECT id FROM quality_issues WHERE id=?", (issue_id,)):
        raise ValueError("Qualitätsproblem nicht vorhanden")
    uid = _uid("RCA")
    con.execute("INSERT INTO quality_rcas(rca_uid,issue_id,method,problem_statement,contributing_factors,"
                "root_cause,corrective_action,evidence,confidence,status,created_by,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,'draft',?,?,?)",
                (uid, issue_id, _text(data.get("method", "5_why"), "method", 60, False),
                 _text(data.get("problem_statement"), "problem_statement", 2000),
                 json.dumps(_json(data.get("contributing_factors", []), []), ensure_ascii=False),
                 _text(data.get("root_cause", ""), "root_cause", 2000, False),
                 _text(data.get("corrective_action", ""), "corrective_action", 2000, False),
                 json.dumps(_json(data.get("evidence", {}), {}), ensure_ascii=False),
                 _text(data.get("confidence", "unknown"), "confidence", 60, False),
                 actor, db.now(), db.now()))
    rid = con.execute("SELECT last_insert_rowid() AS id").fetchone()["id"]
    audit_change(con, actor, ip, "quality_rca_created", "quality_rca", uid, {},
                 {"issue_id": issue_id, "problem_statement": str(data.get("problem_statement"))[:200]},
                 reason or "Root-Cause-Analyse erfasst", actor_id=actor_id)
    publish("rca_created", uid, actor)
    return {"id": int(rid), "rca_uid": uid}


def update_rca(con, rca_uid: str, data: dict, actor, ip, actor_id=None, reason="") -> dict:
    row = db.one(con, "SELECT * FROM quality_rcas WHERE rca_uid=?", (rca_uid[:120],))
    if not row:
        raise ValueError("Root-Cause-Analyse nicht vorhanden")
    updates = {k: v for k, v in data.items() if k in RCA_FIELDS}
    if not updates:
        raise ValueError("Keine erlaubten Felder vorhanden")
    if "status" in updates:
        updates["status"] = _choice(updates["status"], RCA_STATUSES, "status")
        if updates["status"] == "confirmed":
            updates["reviewed_by"] = actor
            updates["reviewed_at"] = db.now()
    for key in ("contributing_factors", "evidence"):
        if key in updates:
            updates[key] = json.dumps(_json(updates[key], [] if key == "contributing_factors" else {}),
                                      ensure_ascii=False)
    old = {k: row.get(k) for k in updates}
    columns = ",".join(f"{k}=?" for k in updates)
    con.execute(f"UPDATE quality_rcas SET {columns},updated_at=? WHERE id=?",
                (*updates.values(), db.now(), row["id"]))
    audit_change(con, actor, ip, "quality_rca_updated", "quality_rca", rca_uid, old, updates,
                 str(data.get("reason", ""))[:500], actor_id=actor_id)
    publish("rca_updated", rca_uid, actor)
    return {"rca_uid": rca_uid, "updated": sorted(updates)}


def list_improvements(con, status="", limit=100, offset=0) -> dict:
    limit = _int(limit, "limit", 1, config.QUALITY_MAX_LIMIT)
    offset = _int(offset, "offset", 0, 1000000)
    clauses, args = ["1=1"], []
    if status:
        clauses.append("status=?"); args.append(_choice(status, IMPROVEMENT_STATUSES, "status"))
    where = " WHERE " + " AND ".join(clauses)
    total = _scalar(con, "SELECT COUNT(*) AS n FROM quality_improvements" + where, args)
    rows = db.rows(con, "SELECT * FROM quality_improvements" + where +
                        " ORDER BY id DESC LIMIT ? OFFSET ?", (*args, limit, offset))
    return {"total": total, "items": rows, "statuses": IMPROVEMENT_STATUSES}


def create_improvement(con, data: dict, actor, ip, actor_id=None, reason="") -> dict:
    title = _text(data.get("title"), "title", 300)
    uid = _uid("IMPROVE")
    issue_id = data.get("issue_id")
    rca_id = data.get("rca_id")
    if issue_id not in (None, ""):
        issue_id = _int(issue_id, "issue_id", 1, 100000000)
    else:
        issue_id = None
    if rca_id not in (None, ""):
        rca_id = _int(rca_id, "rca_id", 1, 100000000)
    else:
        rca_id = None
    con.execute("INSERT INTO quality_improvements(improvement_uid,title,description,issue_id,rca_id,status,"
                "priority,owner,success_criteria,measured_effect,due_at,created_by,created_at,updated_at) "
                "VALUES(?,?,?,?,?,'planned',?,?,?,?,?,?,?,?)",
                (uid, title, _text(data.get("description", ""), "description", 2000, False),
                 issue_id, rca_id, _text(data.get("priority", "medium"), "priority", 60, False),
                 _text(data.get("owner", ""), "owner", 120, False),
                 _text(data.get("success_criteria", ""), "success_criteria", 1000, False),
                 _text(data.get("measured_effect", ""), "measured_effect", 1000, False),
                 _iso(data.get("due_at"), "due_at", True), actor, db.now(), db.now()))
    iid = con.execute("SELECT last_insert_rowid() AS id").fetchone()["id"]
    audit_change(con, actor, ip, "quality_improvement_created", "quality_improvement", uid, {},
                 {"title": title, "issue_id": issue_id, "rca_id": rca_id},
                 reason or "Verbesserungsmaßnahme erfasst; keine automatische Produktivänderung",
                 actor_id=actor_id)
    publish("improvement_created", uid, actor)
    return {"id": int(iid), "improvement_uid": uid}


def update_improvement(con, improvement_uid: str, data: dict, actor, ip, actor_id=None, reason="") -> dict:
    row = db.one(con, "SELECT * FROM quality_improvements WHERE improvement_uid=?", (improvement_uid[:120],))
    if not row:
        raise ValueError("Verbesserungsmaßnahme nicht vorhanden")
    updates = {k: v for k, v in data.items() if k in IMPROVEMENT_FIELDS}
    if not updates:
        raise ValueError("Keine erlaubten Felder vorhanden")
    if "status" in updates:
        updates["status"] = _choice(updates["status"], IMPROVEMENT_STATUSES, "status")
        if updates["status"] == "in_progress" and not row["started_at"]:
            updates["started_at"] = db.now()
        if updates["status"] == "done":
            updates["completed_at"] = db.now()
    if "due_at" in updates:
        updates["due_at"] = _iso(updates["due_at"], "due_at", True)
    old = {k: row.get(k) for k in updates}
    columns = ",".join(f"{k}=?" for k in updates)
    con.execute(f"UPDATE quality_improvements SET {columns},updated_at=? WHERE id=?",
                (*updates.values(), db.now(), row["id"]))
    audit_change(con, actor, ip, "quality_improvement_updated", "quality_improvement", improvement_uid,
                 old, updates, (reason or str(data.get("reason", "")))[:500], actor_id=actor_id)
    publish("improvement_updated", improvement_uid, actor)
    return {"improvement_uid": improvement_uid, "updated": sorted(updates)}


def list_changes(con, limit=100, offset=0) -> dict:
    limit = _int(limit, "limit", 1, config.QUALITY_MAX_LIMIT)
    offset = _int(offset, "offset", 0, 1000000)
    total = _scalar(con, "SELECT COUNT(*) AS n FROM quality_changes")
    rows = db.rows(con, "SELECT * FROM quality_changes ORDER BY id DESC LIMIT ? OFFSET ?", (limit, offset))
    return {"total": total, "items": rows}


def create_change(con, data: dict, actor, ip, actor_id=None, reason="") -> dict:
    title = _text(data.get("title"), "title", 300)
    uid = _uid("CHANGE")
    improvement_id = data.get("improvement_id")
    if improvement_id not in (None, ""):
        improvement_id = _int(improvement_id, "improvement_id", 1, 100000000)
    else:
        improvement_id = None
    con.execute("INSERT INTO quality_changes(change_uid,title,change_type,scope,risk,verification_result,"
                "rollback_available,improvement_id,detail,implemented_at,verified_at,created_by,created_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (uid, title, _text(data.get("change_type", "configuration"), "change_type", 120, False),
                 _text(data.get("scope", ""), "scope", 200, False),
                 _text(data.get("risk", "unknown"), "risk", 60, False), "unknown",
                 1 if data.get("rollback_available") else 0, improvement_id,
                 _text(data.get("detail", ""), "detail", 2000, False),
                 _iso(data.get("implemented_at"), "implemented_at", True), None, actor, db.now()))
    cid = con.execute("SELECT last_insert_rowid() AS id").fetchone()["id"]
    audit_change(con, actor, ip, "quality_change_created", "quality_change", uid, {},
                 {"title": title, "scope": str(data.get("scope", ""))[:200]},
                 reason or "Änderung dokumentiert; Freigabe und Verifikation bleiben getrennt",
                 actor_id=actor_id)
    publish("change_created", uid, actor)
    return {"id": int(cid), "change_uid": uid}


def update_change(con, change_uid: str, data: dict, actor, ip, actor_id=None, reason="") -> dict:
    row = db.one(con, "SELECT * FROM quality_changes WHERE change_uid=?", (change_uid[:120],))
    if not row:
        raise ValueError("Änderung nicht vorhanden")
    updates = {k: v for k, v in data.items() if k in CHANGE_FIELDS}
    if not updates:
        raise ValueError("Keine erlaubten Felder vorhanden")
    if "verification_result" in updates:
        updates["verification_result"] = _choice(updates["verification_result"],
                                                 ("unknown", "passed", "failed"), "verification_result")
        if updates["verification_result"] in ("passed", "failed"):
            updates["verified_at"] = db.now()
    if "rollback_available" in updates:
        updates["rollback_available"] = 1 if updates["rollback_available"] else 0
    for key in ("implemented_at", "verified_at"):
        if key in updates:
            updates[key] = _iso(updates[key], key, True)
    old = {k: row.get(k) for k in updates}
    columns = ",".join(f"{k}=?" for k in updates)
    con.execute(f"UPDATE quality_changes SET {columns} WHERE id=?", (*updates.values(), row["id"]))
    audit_change(con, actor, ip, "quality_change_updated", "quality_change", change_uid, old, updates,
                 str(data.get("reason", ""))[:500], actor_id=actor_id)
    publish("change_updated", change_uid, actor)
    return {"change_uid": change_uid, "updated": sorted(updates)}


# ---------------------------------------------------------------------------
# Security Quality, KI-Empfehlungen und Berichte
# ---------------------------------------------------------------------------

def security_quality(con, days=7) -> dict:
    days = _int(days, "days", 1, config.QUALITY_ANALYTICS_MAX_DAYS)
    cutoff = _cutoff(days)
    from .iam_catalog import CRITICAL_PERMISSIONS
    critical_grants = 0
    if CRITICAL_PERMISSIONS:
        marks = ",".join("?" * len(CRITICAL_PERMISSIONS))
        critical_grants = _scalar(con, f"SELECT COUNT(*) AS n FROM role_permissions WHERE permission IN ({marks})",
                                  tuple(CRITICAL_PERMISSIONS))
    health = _cached("health", health_module.snapshot)
    return {
        "generated_at": db.now(), "window_days": days,
        "audit_events": _scalar(con, "SELECT COUNT(*) AS n FROM audit_log WHERE ts>=?", (cutoff,)),
        "auth_events": _scalar(con, "SELECT COUNT(*) AS n FROM auth_events WHERE ts>=?", (cutoff,)),
        "failed_logins": _scalar(con, "SELECT COUNT(*) AS n FROM login_history WHERE result='failure' AND ts>=?", (cutoff,)),
        "mfa_users": _scalar(con, "SELECT COUNT(*) AS n FROM users WHERE mfa_enabled=1 AND active=1"),
        "active_users": _scalar(con, "SELECT COUNT(*) AS n FROM users WHERE active=1"),
        "critical_permission_grants": critical_grants,
        "ai_injections": _scalar(con, "SELECT COUNT(*) AS n FROM ai_injection_events WHERE ts>=?", (cutoff,)),
        "ai_pending_approvals": _scalar(con, "SELECT COUNT(*) AS n FROM ai_approvals WHERE status='pending'"),
        "ai_provider_verified": _scalar(con, "SELECT COUNT(*) AS n FROM ai_providers WHERE verified=1 AND enabled=1"),
        "health_findings": health.get("findings", []),
        "data_available": bool(_scalar(con, "SELECT COUNT(*) AS n FROM audit_log WHERE ts>=?", (cutoff,))),
        "limitations": ["KI-Provider nicht verifiziert – Empfehlungen nur optional"]
                       if not _scalar(con, "SELECT COUNT(*) AS n FROM ai_providers WHERE verified=1 AND enabled=1") else [],
    }


def ai_recommendations(con, limit=100) -> dict:
    limit = _int(limit, "limit", 1, config.QUALITY_MAX_LIMIT)
    rows = db.rows(con, "SELECT rec_uid,ts,title,description,rationale,category,priority,status,source,created_by "
                        "FROM security_recommendations ORDER BY id DESC LIMIT ?", (limit,))
    for row in rows:
        row["ai_generated"] = "ai" in f"{row.get('source','')} {row.get('created_by','')}".lower()
        row["advisory_only"] = True
    return {"items": rows, "provider_verified": bool(_scalar(
        con, "SELECT COUNT(*) AS n FROM ai_providers WHERE verified=1 AND enabled=1")),
        "auto_apply": False,
        "limitations": ["Empfehlungen werden nie automatisch produktiv angewendet"]}


def _report_sections(con, kind: str, days: int) -> list[tuple[str, list]]:
    cutoff = _cutoff(days)
    if kind in ("overview", "all"):
        o = overview(con, days)
        sections = [("Kennzahlen", [["Kennzahl", "Wert"]] +
                     [[k.replace("_", " "), str(v)] for k, v in o["counts"].items()])]
        sections.append(("Einschränkungen", [str(x) for x in o["limitations"]] or ["keine"]))
        if kind == "all":
            sections.extend(_report_sections(con, "modules", days))
            sections.extend(_report_sections(con, "issues", days))
        return sections
    if kind == "modules":
        return [("Modulqualität", [["Modul", "Wert", "Status", "Grund"]] +
                 [[m["module"], "" if m["value"] is None else m["value"], m["status"], m["reason"]]
                  for m in module_scores(con, days)["items"]])]
    if kind == "detection":
        rows = db.rows(con, "SELECT name,severity,eval_count,hit_count,status FROM detection_rules ORDER BY id DESC LIMIT 500")
        return [("Detection Rules", [["Name", "Severity", "Evals", "Hits", "Status"]] +
                [[r["name"], r["severity"], r["eval_count"], r["hit_count"], r["status"]] for r in rows])]
    if kind == "data":
        return [("Datenqualität", [["Tabelle/Signal", "Wert"]] +
                [[f"raw_events.{k}", v] for k, v in data_quality(con, days)["raw_events"].items()])]
    if kind == "integration":
        return [("Integrationen", [["Name", "Typ", "Status", "Letzter Test", "Fehler"]] +
                [[r["name"], r["type"], r["status"], r["last_test"] or "-", r["error"][:80]]
                 for r in integration_reliability(con)["items"]])]
    if kind == "soar":
        return [("SOAR", [["Zeit", "Aktion", "Status", "Freigabe"]] +
                [[r["ts"], r["action"], r["status"], r["approved_by"] or "-"]
                 for r in soar_quality(con)["items"]])]
    if kind == "performance":
        p = performance(con)
        return [("Performance", [["Metrik", "Wert"]] +
                [[k, str(v)] for k, v in p.items() if k not in ("generated_at", "limitations")])]
    if kind == "slo":
        return [("SLO", [["Ziel", "Metrik", "Zielwert", "Vergleich"]] +
                [[r["name"], r["metric_key"], r["target_value"], r["comparator"]]
                 for r in db.rows(con, "SELECT name,metric_key,target_value,comparator FROM quality_slo_targets ORDER BY id DESC LIMIT 500")])]
    if kind == "issues":
        return [("Qualitätsprobleme", [["ID", "Titel", "Kategorie", "Severity", "Status"]] +
                [[r["issue_uid"], r["title"], r["category"], r["severity"], r["status"]]
                 for r in db.rows(con, "SELECT * FROM quality_issues WHERE created_at>=? ORDER BY id DESC LIMIT 500", (cutoff,))])]
    if kind == "tests":
        return [("Testläufe", [["ID", "Profil", "Status", "Dauer ms", "Ergebnis"]] +
                [[r["run_uid"], r["profile"], r["status"], r["duration_ms"],
                  json.dumps(_json(r["summary"], {}), ensure_ascii=False)[:80]]
                 for r in db.rows(con, "SELECT * FROM quality_test_runs ORDER BY id DESC LIMIT 500")])]
    raise ValueError("Unbekannter Berichtstyp")


REPORT_KINDS = ("all", "overview", "modules", "detection", "data", "integration",
                "soar", "performance", "slo", "issues", "tests")


def build_report(con, kind: str, fmt: str, days: int, actor, ip, actor_id=None, reason="") -> dict:
    kind = _choice(kind, REPORT_KINDS, "kind")
    fmt = _choice(fmt, ("pdf", "csv", "json"), "format")
    days = _int(days, "days", 1, config.QUALITY_ANALYTICS_MAX_DAYS)
    sections = _report_sections(con, kind, days)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    if fmt == "pdf":
        content = report_module.build_pdf(
            "SOC Qualitätsbericht", f"Typ {kind} · Zeitraum {days} Tage · {db.now()} · aus realen SOC-Daten",
            sections)
        media_type, suffix = "application/pdf", "pdf"
    elif fmt == "json":
        content = json.dumps({"kind": kind, "days": days, "generated_at": db.now(),
                              "sections": [{"title": t, "rows": r} for t, r in sections]},
                             ensure_ascii=False, indent=2).encode("utf-8")
        media_type, suffix = "application/json", "json"
    else:
        out = io.StringIO()
        writer = csv.writer(out)
        for heading, rows in sections:
            writer.writerow([heading])
            for row in rows:
                writer.writerow(row if isinstance(row, list) else [row])
            writer.writerow([])
        content = out.getvalue().encode("utf-8-sig")
        media_type, suffix = "text/csv", "csv"
    filename = f"soc-quality-{kind}-{stamp}.{suffix}"
    uid = _uid("REPORT")
    con.execute("INSERT INTO quality_reports(report_uid,kind,format,filename,filters,content,created_by,created_at) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (uid, kind, fmt, filename, json.dumps({"days": days}), content, actor, db.now()))
    audit_change(con, actor, ip, "quality_report_created", "quality_report", uid,
                 {}, {"kind": kind, "format": fmt, "filename": filename},
                 reason or "Qualitätsbericht aus bestehenden SOC-Daten erzeugt", actor_id=actor_id)
    publish("report_created", uid, actor)
    return {"report_uid": uid, "filename": filename, "media_type": media_type,
            "content": content, "size": len(content)}


def list_reports(con, limit=100, offset=0) -> dict:
    limit = _int(limit, "limit", 1, config.QUALITY_MAX_LIMIT)
    offset = _int(offset, "offset", 0, 1000000)
    total = _scalar(con, "SELECT COUNT(*) AS n FROM quality_reports")
    rows = db.rows(con, "SELECT id,report_uid,kind,format,filename,filters,created_by,created_at, "
                        "LENGTH(content) AS size FROM quality_reports ORDER BY id DESC LIMIT ? OFFSET ?",
                   (limit, offset))
    return {"total": total, "items": rows}


def get_report(con, report_uid: str) -> dict:
    row = db.one(con, "SELECT * FROM quality_reports WHERE report_uid=?", (report_uid[:120],))
    if not row:
        raise ValueError("Qualitätsbericht nicht vorhanden")
    row["filters"] = _json(row.get("filters"), {})
    return row
