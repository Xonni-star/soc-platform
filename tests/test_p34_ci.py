"""P34: echte Prüfung der CI-/Supply-Chain-Artefakte (keine GitHub-Run-Simulation)."""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from soc import __version__
from soc.app import app

ROOT = Path(__file__).resolve().parent.parent
HASH_RE = re.compile(r"^[0-9a-f]{64}$")


def _read(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def _yaml(path: str) -> dict:
    data = yaml.safe_load(_read(path))
    assert isinstance(data, dict)
    return data


def test_ci_workflow_has_real_static_test_and_container_jobs():
    wf = _yaml(".github/workflows/ci.yml")
    jobs = wf.get("jobs", {})
    assert {"static-checks", "tests", "container"} <= set(jobs)
    text = json.dumps(jobs)

    assert "compileall" in text
    assert "esprima" in text
    assert "openapi" in text.lower()
    assert "pytest" in text
    assert "SOC_DATA_DIR" in text
    assert "/tmp/" in text
    assert "docker" in text.lower()
    assert "compose" in text.lower()
    assert "build" in text.lower()

    # Kein Deployment, kein Registry-Push, keine Klartext-Secrets.
    lowered = text.lower()
    for forbidden in ("docker push", "kubectl apply", "deploy:", "ssh ", "curl -d"):
        assert forbidden not in lowered
    assert "secrets." not in text


def test_security_workflow_is_prepared_not_claimed_as_executed():
    wf = _yaml(".github/workflows/security.yml")
    assert wf.get("jobs")
    text = json.dumps(wf).lower()
    assert "workflow_dispatch" in text or "schedule" in text
    doc = _read("docs/P34_CI_CD.md").lower()
    assert "nicht ausgeführt" in doc or "keine durchgeführte" in doc


def test_dependabot_and_precommit_are_valid_and_pinned():
    dep = _yaml(".github/dependabot.yml")
    assert dep.get("version") == 2
    assert isinstance(dep.get("updates"), list) and dep["updates"]
    ecosystems = {item.get("package-ecosystem") for item in dep["updates"]}
    assert {"pip", "github-actions"} <= ecosystems

    pre = _yaml(".pre-commit-config.yaml")
    repos = pre.get("repos", [])
    assert repos
    for repo in repos:
        rev = str(repo.get("rev", ""))
        assert rev and rev.lower() not in {"main", "master", "head"}, repo
        assert repo.get("hooks")


def test_requirements_lock_has_real_hashes_for_all_direct_dependencies():
    lock = _read("requirements.lock.txt")
    direct = []
    for line in _read("requirements.txt").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            direct.append(re.split(r"[=<>!~\[]", line, maxsplit=1)[0].strip().lower())

    parsed: dict[str, set[str]] = {}
    for line in lock.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?==([^\s]+)(.*)$", line)
        assert match, line
        name = match.group(1).lower()
        hashes = set(re.findall(r"--hash=sha256:([0-9a-f]{64})", match.group(3)))
        assert hashes, line
        parsed.setdefault(name, set()).update(hashes)

    for name in direct:
        assert name in parsed, f"{name} fehlt im Lockfile"
    assert sum(len(v) for v in parsed.values()) >= len(direct)
    assert "--hash=sha256" in lock
    assert "python" in lock.lower()


def test_lock_covers_both_pypi_and_piwheels_digests():
    """Regression: GitHub (PyPI) und lokale piwheels-Config liefern andere Bytes."""
    lock = _read("requirements.lock.txt")
    header = "\n".join(line for line in lock.splitlines()
                       if line.startswith("#")).lower()
    assert "pypi" in header and "piwheels" in header

    anyio = next(line for line in lock.splitlines() if line.startswith("anyio=="))
    hashes = set(re.findall(r"--hash=sha256:([0-9a-f]{64})", anyio))
    # Der CI-Lauf 46339224686 meldete den PyPI-Hash c66ae634..., während die
    # lokale /etc/pip.conf (piwheels) fb6d6b62... liefert. Beide müssen im Lock
    # stehen, sonst schlägt --require-hashes auf einer der beiden Umgebungen fehl.
    assert "c66ae634e0b8228396b801741beb3294326d4b6102f7bba4041c0dfb58c29026" in hashes
    assert "fb6d6b620c86cadcf53fe3a0b7852291376429322f424588bff67f7bc94469a7" in hashes


def test_sbom_is_cyclonedx_and_contains_installed_components():
    sbom = json.loads(_read("docs/P34_SBOM.json"))
    assert sbom.get("bomFormat") == "CycloneDX"
    assert sbom.get("specVersion") == "1.5"
    assert isinstance(sbom.get("components"), list) and sbom["components"]
    for comp in sbom["components"]:
        assert comp.get("name") and comp.get("version")
    names = {c["name"].lower() for c in sbom["components"]}
    for required in ("fastapi", "uvicorn", "pytest", "cryptography"):
        assert required in names

    # Der Generator ist INNERHALB einer Umgebung deterministisch. Ein Vergleich
    # gegen die committete SBOM ist dagegen unzulässig: diese wurde in der
    # Arbeitsumgebung (356 Distributionen) erzeugt, der GitHub-Runner hat eine
    # andere Umgebung (Lauf 46339224686: u. a. Babel/Sphinx statt lokaler Pakete).
    # Dieser cross-environment-Vergleich war der dritte CI-Fehler von PR #10.
    outputs = [Path("/tmp/opencode/p34-sbom-retest1.json"),
               Path("/tmp/opencode/p34-sbom-retest2.json")]
    for out in outputs:
        result = subprocess.run(
            [sys.executable, "tools/generate_sbom.py", "--output", str(out)],
            cwd=ROOT, capture_output=True, text=True, timeout=120,
        )
        assert result.returncode == 0, result.stderr
    first = json.loads(outputs[0].read_text(encoding="utf-8"))
    second = json.loads(outputs[1].read_text(encoding="utf-8"))
    assert first["components"] == second["components"]
    assert first["serialNumber"] == second["serialNumber"]

    # Die committete SBOM selbst muss vollständig sortiert sein.
    keys = [(c["name"].lower(), c["version"]) for c in sbom["components"]]
    assert keys == sorted(keys)


def test_license_inventory_is_present_and_honest():
    doc = _read("docs/P34_LICENSES.md").lower()
    assert "lizenz" in doc
    assert "unknown" in doc or "nicht deklariert" in doc
    assert "keine rechtliche" in doc or "keine rechtsberatung" in doc
    for name in ("fastapi", "uvicorn", "cryptography"):
        assert name in doc


def test_version_is_defined_once_and_matches_api():
    assert __version__ == "1.1.0"
    assert app.version == __version__
    health = app.openapi()["paths"]["/api/health"]["get"]
    assert health is not None
