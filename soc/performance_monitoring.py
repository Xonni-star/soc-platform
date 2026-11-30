"""Echte Laufzeitmessung und SLO-Bewertung für P36.

Die Werte stammen ausschließlich aus HTTP-Requests, die dieser Prozess
tatsächlich bearbeitet hat, sowie aus dem vorhandenen health/worker-Stack.
Es gibt keine erfundenen Durchschnitte, keine Persistenz von Messwerten und
keine Produktions-SLA-Zusage: der Ringpuffer ist begrenzt und prozesslokal.
"""
from __future__ import annotations

import math
import os
import re
import threading
import uuid
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Iterable

from . import __version__, db, health as health_core, worker

SAMPLE_LIMIT = max(100, int(os.getenv("SOC_PERF_SAMPLE_LIMIT", "2000")))
SLO_MIN_SAMPLES = 20
SLO_TARGETS = {
    "api_p95_latency_ms": 500.0,
    "api_5xx_rate_percent": 1.0,
    "queue_utilization_percent": 80.0,
}
PERCENTILE_METHOD = "linear_interpolation"

_samples: deque[dict] = deque(maxlen=SAMPLE_LIMIT)
_lock = threading.Lock()
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                     r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def reset() -> None:
    """Expliziter Neustart des Messfensters (auch für isolierte Tests)."""
    with _lock:
        _samples.clear()


def normalize_path(path: str) -> str:
    """Entfernt Query-Parameter und ersetzt IDs – nie Sensitiva in Metriken."""
    clean = str(path or "").split("?", 1)[0]
    segments = []
    for part in clean.split("/"):
        if part.isdigit() or _UUID_RE.fullmatch(part):
            segments.append(":id")
        else:
            segments.append(part)
    return "/".join(segments)


def record(method: str, path: str, status: int, duration_ms: float) -> None:
    """Zeichnet einen tatsächlich bearbeiteten Request auf."""
    try:
        value = round(max(0.0, float(duration_ms)), 3)
    except (TypeError, ValueError):
        value = 0.0
    sample = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "method": str(method or "UNKNOWN").upper(),
        "path": normalize_path(path),
        "status": int(status),
        "duration_ms": value,
    }
    with _lock:
        _samples.append(sample)


def _snapshot_samples() -> list[dict]:
    with _lock:
        return list(_samples)


def percentile(values: Iterable[float], fraction: float) -> float | None:
    """Linear interpoliertes Perzentil; ``None`` bei leerer Stichprobe."""
    ordered = sorted(float(value) for value in values)
    if not ordered:
        return None
    if len(ordered) == 1:
        return round(ordered[0], 3)
    rank = (len(ordered) - 1) * min(1.0, max(0.0, fraction))
    lower = math.floor(rank)
    upper = math.ceil(rank)
    if lower == upper:
        result = ordered[lower]
    else:
        result = ordered[lower] + (ordered[upper] - ordered[lower]) * (rank - lower)
    return round(result, 3)


def _within_window(samples: list[dict], window_seconds: int | None) -> list[dict]:
    if window_seconds is None:
        return samples
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=window_seconds)
    return [sample for sample in samples
            if datetime.fromisoformat(sample["ts"]) >= cutoff]


def summary(window_seconds: int | None = None) -> dict:
    """Aggregiert echte Requests; leere Fenster werden explizit gekennzeichnet."""
    samples = _within_window(_snapshot_samples(), window_seconds)
    result = {
        "data_available": bool(samples),
        "samples": len(samples),
        "window_seconds": window_seconds,
        "percentile_method": PERCENTILE_METHOD,
        "sample_limit": SAMPLE_LIMIT,
        "slo_min_samples": SLO_MIN_SAMPLES,
    }
    if not samples:
        result["message"] = "Keine Messwerte im gewählten Fenster – keine Aussage möglich."
        return result

    durations = [sample["duration_ms"] for sample in samples]
    first = datetime.fromisoformat(samples[0]["ts"])
    last = datetime.fromisoformat(samples[-1]["ts"])
    span = max(0.0, (last - first).total_seconds())
    errors_5xx = sum(1 for s in samples if s["status"] >= 500)
    errors_4xx = sum(1 for s in samples if 400 <= s["status"] < 500)
    by_endpoint: dict[str, list[dict]] = defaultdict(list)
    for sample in samples:
        by_endpoint[f"{sample['method']} {sample['path']}"].append(sample)

    result.update({
        "generated_at": db.now(),
        "first_sample_at": samples[0]["ts"],
        "last_sample_at": samples[-1]["ts"],
        "observed_window_seconds": round(span, 3),
        "requests_per_minute": round(len(samples) / span * 60, 2) if span > 0 else None,
        "requests_per_minute_basis": (f"{len(samples)} Requests in {span:.3f}s"
                                      if span > 0 else "Zeitraum zu kurz für eine Rate"),
        "duration_ms": {
            "p50": percentile(durations, 0.50),
            "p95": percentile(durations, 0.95),
            "p99": percentile(durations, 0.99),
            "min": round(min(durations), 3),
            "max": round(max(durations), 3),
            "mean": round(sum(durations) / len(durations), 3),
        },
        "status_counts": {
            "2xx": sum(1 for s in samples if 200 <= s["status"] < 300),
            "3xx": sum(1 for s in samples if 300 <= s["status"] < 400),
            "4xx": errors_4xx,
            "5xx": errors_5xx,
        },
        "error_rates_percent": {
            "4xx": round(100.0 * errors_4xx / len(samples), 2),
            "5xx": round(100.0 * errors_5xx / len(samples), 2),
        },
        "by_endpoint": [
            {
                "endpoint": endpoint,
                "requests": len(items),
                "p95_ms": percentile([s["duration_ms"] for s in items], 0.95),
                "5xx": sum(1 for s in items if s["status"] >= 500),
            }
            for endpoint, items in sorted(by_endpoint.items(),
                                          key=lambda item: (-len(item[1]), item[0]))
        ],
    })
    return result


def slo_status(health: dict | None = None) -> dict:
    """Bewertet explizite Ziele; zu kleine Stichproben bleiben unbewertet."""
    metrics = summary()
    samples = metrics["samples"]
    health = health if health is not None else health_core.snapshot()
    checks: list[dict] = []

    def add(objective: str, description: str, target: str, observed: object,
            status: str, basis: str) -> None:
        checks.append({
            "objective": objective, "description": description, "target": target,
            "observed": observed, "status": status, "basis": basis,
        })

    enough = samples >= SLO_MIN_SAMPLES
    observed_p95 = metrics.get("duration_ms", {}).get("p95")
    add("api_p95_latency_ms", "p95 der gemessenen Antwortzeiten dieses Prozesses",
        f"<= {SLO_TARGETS['api_p95_latency_ms']:.0f} ms", observed_p95,
        ("met" if observed_p95 is not None and observed_p95 <= SLO_TARGETS["api_p95_latency_ms"]
         else "violated") if enough else "insufficient_data",
        f"{samples} Requests, Minimum {SLO_MIN_SAMPLES}")

    observed_5xx = metrics.get("error_rates_percent", {}).get("5xx")
    add("api_5xx_rate_percent", "Anteil interner Fehler an den gemessenen Requests",
        f"<= {SLO_TARGETS['api_5xx_rate_percent']:.1f} %", observed_5xx,
        ("met" if observed_5xx is not None and observed_5xx <= SLO_TARGETS["api_5xx_rate_percent"]
         else "violated") if enough else "insufficient_data",
        f"{samples} Requests, Minimum {SLO_MIN_SAMPLES}")

    db_ok = health.get("database") == "connected"
    add("database_connected", "Datenbankverbindung der laufenden Instanz", "connected",
        health.get("database", "unknown"), "met" if db_ok else "violated",
        "health.snapshot() – echte SQLite-Prüfung")

    worker_alive = bool(health.get("worker_alive"))
    add("worker_alive", "Event-Pipeline-Worker der laufenden Instanz", "alive",
        "alive" if worker_alive else "not alive", "met" if worker_alive else "violated",
        "health.snapshot() – Worker-Thread")

    utilisation = health.get("counts", {}).get("queue_utilization_percent")
    utilisation_status = "insufficient_data"
    if isinstance(utilisation, (int, float)):
        utilisation_status = ("met" if utilisation <= SLO_TARGETS["queue_utilization_percent"]
                              else "violated")
    add("queue_utilization_percent", "Auslastung der Event-Queue",
        f"<= {SLO_TARGETS['queue_utilization_percent']:.0f} %", utilisation,
        utilisation_status, "health.snapshot() – worker.status()")

    return {
        "generated_at": db.now(),
        "scope": "in-process, eine Instanz, kein Produktions-SLA",
        "min_samples": SLO_MIN_SAMPLES,
        "checks": checks,
        "met": sum(1 for c in checks if c["status"] == "met"),
        "violated": sum(1 for c in checks if c["status"] == "violated"),
        "insufficient_data": sum(1 for c in checks if c["status"] == "insufficient_data"),
    }


def snapshot() -> dict:
    """Gesamtbild aus echten Request-Messungen, SLOs und vorhandenem Health-Stack."""
    health = health_core.snapshot()
    state = worker.status()
    return {
        "generated_at": db.now(),
        "runtime": {
            "version": __version__,
            "worker_alive": state["worker_alive"],
            "worker_uptime_seconds": state["uptime_seconds"],
            "queue": state["queue"],
        },
        "requests": summary(window_seconds=300),
        "slo": slo_status(health=health),
        "health": {
            "status": health["status"],
            "availability": health["availability"],
            "database": health["database"],
            "findings": len(health["findings"]),
            "queue_utilization_percent": health["counts"]["queue_utilization_percent"],
        },
        "limits": [
            "Messung prozesslokal und begrenzt auf "
            f"{SAMPLE_LIMIT} Requests (kein verteilter Trace)",
            "Kein Prometheus-Export, keine Persistenz, keine Produktions-SLA-Zusage",
            "SLOs mit weniger als "
            f"{SLO_MIN_SAMPLES} Requests bleiben insufficient_data",
        ],
    }
