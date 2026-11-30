"""P37 – Release-Readiness nur aus vorhandenen, echten Nachweisen."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from soc import release_readiness as rr

ROOT = Path(__file__).resolve().parent.parent
pytestmark = pytest.mark.phase37


def _clone_required(tmp_path: Path) -> Path:
    for rel in rr.REQUIRED_FILES:
        source = ROOT / rel
        if not source.is_file():
            continue
        target = tmp_path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
    return tmp_path


def _by_id(report: dict) -> dict:
    return {item["id"]: item for item in report["checks"]}


def test_real_repository_has_no_failed_gate():
    report = rr.evaluate(root=ROOT)
    failed = [item for item in report["checks"] if item["status"] == "fail"]
    assert failed == [], failed

    checks = _by_id(report)
    for check_id in ("required_artifacts", "version_consistency", "dependency_lock",
                     "sbom", "licenses", "dockerfile", "compose", "env_defaults",
                     "ci_declaration", "database_hardening", "backup_restore"):
        assert checks[check_id]["status"] == "pass", check_id

    # Bewusst KEIN Erfolg ohne echte Nachweise.
    assert checks["security_scanners"]["status"] == "prepared_unverified"
    assert checks["production_readiness"]["status"] == "not_provided"
    assert checks["test_evidence"]["status"] == "not_provided"
    assert report["release_ready"] is False
    assert "NICHT FREIGEGEBEN" in report["release_decision"]


def test_missing_artifact_is_reported_as_failure(tmp_path):
    report = rr.evaluate(root=tmp_path)
    checks = _by_id(report)
    assert checks["required_artifacts"]["status"] == "fail"
    assert "soc/app.py" in checks["required_artifacts"]["detail"]
    assert report["release_ready"] is False


def test_insecure_compose_is_detected(tmp_path):
    clone = _clone_required(tmp_path)
    compose = clone / "docker-compose.yml"
    text = compose.read_text(encoding="utf-8")
    text = text.replace("read_only: true", "read_only: false")
    compose.write_text(text, encoding="utf-8")

    checks = _by_id(rr.evaluate(root=clone))
    assert checks["compose"]["status"] == "fail"
    assert "read_only" in checks["compose"]["detail"]


def test_test_log_parser_distinguishes_success_and_failure(tmp_path):
    good = tmp_path / "good.log"
    good.write_text("............ 588 passed, 1 warning in 766.82s (0:12:46)\n",
                    encoding="utf-8")
    bad = tmp_path / "bad.log"
    bad.write_text("1 failed, 579 passed, 1 warning in 713.50s\n", encoding="utf-8")

    ok = _by_id(rr.evaluate(root=ROOT, test_log=good))["test_evidence"]
    assert ok["status"] == "pass"
    assert "passed=588" in ok["detail"]

    failed = _by_id(rr.evaluate(root=ROOT, test_log=bad))["test_evidence"]
    assert failed["status"] == "fail"
    assert "failed=1" in failed["detail"]


def test_cli_writes_json_and_markdown(tmp_path):
    clone = _clone_required(tmp_path / "repo")
    output_json = tmp_path / "RELEASE_READINESS.json"
    output_md = tmp_path / "RELEASE_READINESS.md"

    result = subprocess.run(
        [sys.executable, str(ROOT / "tools/release_readiness.py"),
         "--root", str(clone),
         "--json-output", str(output_json),
         "--markdown-output", str(output_md)],
        cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr

    data = json.loads(output_json.read_text(encoding="utf-8"))
    assert data["release_ready"] is False
    assert data["checks"]
    markdown = output_md.read_text(encoding="utf-8")
    assert "| Prüfung | Status | Nachweis |" in markdown
    assert "prepared_unverified" in markdown
    assert "NICHT FREIGEGEBEN" in markdown
