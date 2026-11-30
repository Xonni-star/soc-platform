"""Reproduzierbare lokale Performance-Messung für P36.

Der Probe läuft ausschließlich gegen eine isolierte SOC-Instanz im selben
Prozess (TestClient). Ergebnisse sind echte Messwerte dieser Umgebung und
kein Produktions-Benchmark.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT = ROOT / "docs" / "P36_PERFORMANCE_RESULTS.json"
ENDPOINTS = ("/api/health/live", "/api/system/health", "/api/live/metrics",
             "/api/analytics/overview")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--requests", type=int, default=200,
                        help="Anzahl Requests pro Endpunkt (Standard: 200)")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--keep-data", action="store_true",
                        help="Temporäres SOC_DATA_DIR nicht löschen")
    args = parser.parse_args()
    if args.requests < 1:
        parser.error("--requests muss >= 1 sein")

    data_dir = Path(tempfile.mkdtemp(prefix="soc-p36-probe-"))
    os.environ["SOC_DATA_DIR"] = str(data_dir)
    os.environ.setdefault("SOC_ADMIN_USER", "admin")
    os.environ["SOC_ADMIN_PASSWORD"] = "ProbeAdminPassw0rd!"
    os.environ.setdefault("SOC_JWT_SECRET", "p36-probe-only-secret")
    os.environ["SOC_DEMO_ALLOWED"] = "1"
    os.environ["SOC_SYSLOG_ENABLED"] = "0"
    os.environ["SOC_AI_ENABLED"] = "0"
    os.environ["SOC_AI_ALLOW_EXTERNAL"] = "0"
    os.environ["SOC_AI_ALLOW_PRIVATE"] = "0"
    sys.path.insert(0, str(ROOT))

    from fastapi.testclient import TestClient  # noqa: E402

    from soc import __version__, performance_monitoring as pm  # noqa: E402
    from soc.app import app  # noqa: E402

    try:
        with TestClient(app, base_url="https://p36-probe.local") as client:
            login = client.post("/api/auth/login", json={
                "username": "admin", "password": os.environ["SOC_ADMIN_PASSWORD"]})
            assert login.status_code == 200, login.text
            headers = {"Authorization": "Bearer " + login.json()["token"]}
            pm.reset()
            failures: list[dict] = []
            started = time.perf_counter()
            for endpoint in ENDPOINTS:
                for _ in range(args.requests):
                    response = client.get(endpoint, headers=headers)
                    if response.status_code != 200:
                        failures.append({"endpoint": endpoint,
                                         "status": response.status_code})
            wall_seconds = time.perf_counter() - started
            measured = pm.summary()
            slo = pm.slo_status()
            total_requests = measured["samples"]
            report = {
                "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "scope": "lokaler In-Process-TestClient, isoliertes SOC_DATA_DIR, "
                         "kein Produktions-Benchmark",
                "version": __version__,
                "python": platform.python_version(),
                "platform": platform.platform(),
                "machine": platform.machine(),
                "requests_per_endpoint": args.requests,
                "endpoints": list(ENDPOINTS),
                "requested_total": args.requests * len(ENDPOINTS),
                "successful_total": total_requests - len(failures),
                "failures": failures,
                "wall_seconds": round(wall_seconds, 3),
                "throughput_requests_per_second": round(
                    total_requests / wall_seconds, 2) if wall_seconds > 0 else None,
                "measured": measured,
                "slo": slo,
                "note": "Alle Werte stammen aus echten Antworten dieses Probe-Laufs; "
                        "Perzentile sind linear interpoliert und prozesslokal.",
            }
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n",
                                   encoding="utf-8")
            print(json.dumps({
                "output": str(args.output), "requests": total_requests,
                "wall_seconds": report["wall_seconds"],
                "throughput_rps": report["throughput_requests_per_second"],
                "p50_ms": measured["duration_ms"]["p50"],
                "p95_ms": measured["duration_ms"]["p95"],
                "p99_ms": measured["duration_ms"]["p99"],
                "failures": len(failures),
            }, ensure_ascii=False))
            return 0 if not failures else 1
    finally:
        if args.keep_data:
            print(f"Testdaten: {data_dir}")
        else:
            shutil.rmtree(data_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
