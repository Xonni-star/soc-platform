"""P37 – maschinell prüfbare Release-Readiness, ohne erfundene Scan-Ergebnisse.

Dieses Modul prüft vorhandene Artefakte und Deklarationen. Es führt keine
Security-Scanner aus, behauptet kein Deployment und setzt keine Produktivfreigabe.
Fehlende Nachweise werden als ``not_provided`` oder ``prepared_unverified``
ausgewiesen, niemals als Erfolg.
"""
from __future__ import annotations

import json
import re
import subprocess
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent

REQUIRED_FILES = (
    "soc/__init__.py",
    "soc/app.py",
    "soc/security.py",
    "soc/db_hardening.py",
    "soc/backup.py",
    "soc/proxy.py",
    "requirements.txt",
    "requirements.lock.txt",
    "Dockerfile",
    "docker-compose.yml",
    ".env.example",
    ".github/workflows/ci.yml",
    ".github/workflows/security.yml",
    "docs/P32_SECURITY_AUDIT.md",
    "P33_DATABASE_HARDENING.md",
    "docs/P34_SBOM.json",
    "docs/P34_LICENSES.md",
    "docs/P35_FRONTEND_E2E.md",
    "docs/P36_PERFORMANCE_MONITORING.md",
    "docs/P36_PERFORMANCE_RESULTS.json",
    "tools/performance_probe.py",
)

KNOWN_ISSUES = (
    "Keine externen Security-Scanner (Bandit, pip-audit, Syft, Gitleaks) ausgeführt; "
    "der Workflow ist vorbereitet, nicht verifiziert.",
    "Keine Signatur, keine Provenance-Bescheinigung und kein Registry-Push vorhanden.",
    "Kein Produktiv-Deployment, keine TLS-Terminierung im Repo und keine Produktiv-DB-Prüfung.",
    "SQLite ist ein Single-Writer-System; die Skalierbarkeit mehrerer Instanzen ist nicht belegt.",
    "Externe Feeds, Firewalls, Wazuh und KI-Anbieter bleiben prepared_unverified bzw. deaktiviert.",
    "P28/P29 sind Neuspezifikationen ohne verifizierte externe Integration.",
)


def _check(check_id: str, title: str, status: str, evidence: str, detail: str) -> dict:
    return {"id": check_id, "title": title, "status": status,
            "evidence": evidence, "detail": detail}


def _read(root: Path, rel: str) -> str:
    return (root / rel).read_text(encoding="utf-8")


def _git_commit(root: Path) -> str:
    try:
        result = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--short", "HEAD"],
            capture_output=True, text=True, timeout=10, check=False)
        return result.stdout.strip() if result.returncode == 0 else "unavailable"
    except (OSError, subprocess.SubprocessError):
        return "unavailable"


def _version(root: Path) -> tuple[str | None, bool, str]:
    try:
        init = _read(root, "soc/__init__.py")
        app = _read(root, "soc/app.py")
    except FileNotFoundError:
        return None, False, "soc/__init__.py oder soc/app.py fehlt"
    match = re.search(r"__version__\s*=\s*[\"']([^\"']+)[\"']", init)
    version = match.group(1) if match else None
    ok = bool(version) and "version=__version__" in app
    return version, ok, ("einmal deklariert und von app.version verwendet"
                         if ok else "Version fehlt oder wird nicht von app.version genutzt")


def _lock_ok(root: Path) -> tuple[bool, str]:
    try:
        lock = _read(root, "requirements.lock.txt")
        direct = _read(root, "requirements.txt")
    except FileNotFoundError:
        return False, "Lockfile oder requirements.txt fehlt"
    names = []
    for line in direct.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            names.append(re.split(r"[=<>!~\[]", line, maxsplit=1)[0].strip().lower())
    hashes = re.findall(r"--hash=sha256:([0-9a-f]{64})", lock)
    distinct = {re.sub(r"\[[^\]]+\]", "", line.split("==", 1)[0]).lower()
                for line in lock.splitlines()
                if "==" in line and not line.startswith("#")}
    ok = bool(hashes) and len(hashes) >= 100 and all(name in distinct for name in names)
    detail = (f"{len(hashes)} SHA-256-Hashes, {len(distinct)} gepinnte Pakete, "
              f"{len(names)} direkte Abhängigkeiten")
    return ok, detail


def _sbom_ok(root: Path) -> tuple[bool, str]:
    try:
        sbom = json.loads(_read(root, "docs/P34_SBOM.json"))
    except (FileNotFoundError, json.JSONDecodeError):
        return False, "docs/P34_SBOM.json fehlt oder ist kein JSON"
    components = sbom.get("components")
    if not isinstance(components, list) or not components:
        return False, "SBOM enthält keine Komponenten"
    keys = [(str(c.get("name", "")).lower(), str(c.get("version", ""))) for c in components]
    ok = (sbom.get("bomFormat") == "CycloneDX"
          and str(sbom.get("specVersion", "")).startswith("1.")
          and all(name and version for name, version in keys)
          and keys == sorted(keys))
    return ok, (f"CycloneDX {sbom.get('specVersion')}, {len(components)} Komponenten, "
                f"sortiert={keys == sorted(keys)}")


def _licenses_ok(root: Path) -> tuple[bool, str]:
    try:
        text = _read(root, "docs/P34_LICENSES.md").lower()
    except FileNotFoundError:
        return False, "docs/P34_LICENSES.md fehlt"
    ok = "lizenz" in text and ("unknown" in text or "nicht deklariert" in text)
    return ok, "Lizenzinventar mit expliziter Unbekannt-Kennzeichnung" if ok else "unvollständig"


def _dockerfile_ok(root: Path) -> tuple[bool, str]:
    try:
        text = _read(root, "Dockerfile")
    except FileNotFoundError:
        return False, "Dockerfile fehlt"
    required = ("USER 10001:10001", "HEALTHCHECK", "pip==24.0",
                "PYTHONDONTWRITEBYTECODE", "CMD [\"")
    missing = [token for token in required if token not in text]
    return not missing, ("Non-Root, Healthcheck, gepinnter pip, exec-CMD"
                         if not missing else f"fehlt: {', '.join(missing)}")


def _compose_ok(root: Path) -> tuple[bool, str]:
    try:
        compose = yaml.safe_load(_read(root, "docker-compose.yml"))
    except (FileNotFoundError, yaml.YAMLError):
        return False, "docker-compose.yml fehlt oder ist ungültiges YAML"
    services = compose.get("services") or {}
    service = services.get("soc") or (next(iter(services.values())) if services else {})
    ports = [str(p) for p in service.get("ports", [])]
    deploy = service.get("deploy", {}).get("security_opt", []) or []
    security_opt = list(service.get("security_opt", [])) + list(deploy)
    checks = {
        "loopback_bind": any(port.startswith("127.0.0.1:") for port in ports),
        "cap_drop_all": "cap_drop: ALL" in _read(root, "docker-compose.yml")
                        or service.get("cap_drop") == ["ALL"],
        "no_new_privileges": any("no-new-privileges" in str(item) for item in security_opt),
        "read_only": bool(service.get("read_only")),
        "healthcheck": bool(service.get("healthcheck")),
        "pids_limit": bool(service.get("pids_limit")),
    }
    failed = [name for name, ok in checks.items() if not ok]
    return not failed, (f"{len(checks) - len(failed)}/{len(checks)} Härtungsmerkmale"
                        if not failed else f"fehlt: {', '.join(failed)}")


def _env_ok(root: Path) -> tuple[bool, str]:
    try:
        text = _read(root, ".env.example")
    except FileNotFoundError:
        return False, ".env.example fehlt"
    demo_off = re.search(r"^SOC_DEMO_ALLOWED=0\s*$", text, re.MULTILINE) is not None
    secret_set = re.search(r"^SOC_JWT_SECRET=.+$", text, re.MULTILINE) is not None
    restore_off = (re.search(r"^SOC_BACKUP_RESTORE_PRODUCTION_ENABLED=0\s*$",
                             text, re.MULTILINE) is not None)
    ok = demo_off and not secret_set and restore_off
    return ok, ("Demo aus, kein JWT-Secret im Beispiel, Restore-Produktion aus"
                if ok else "unsichere Voreinstellung gefunden")


def _ci_ok(root: Path) -> tuple[bool, str]:
    try:
        wf = yaml.safe_load(_read(root, ".github/workflows/ci.yml")) or {}
    except (FileNotFoundError, yaml.YAMLError):
        return False, "CI-Workflow fehlt oder ist ungültiges YAML"
    jobs = wf.get("jobs") or {}
    text = json.dumps(jobs).lower()
    required = {"static-checks", "tests", "container"} <= set(jobs)
    ok = (required and "pytest" in text and "soc_data_dir" in text
          and "build" in text and "docker push" not in text and "secrets." not in text)
    return bool(ok), ("statische Prüfung, Tests mit SOC_DATA_DIR, lokaler Build; kein Push"
                      if ok else "CI-Deklaration unvollständig")


def _db_ok(root: Path) -> tuple[bool, str]:
    try:
        text = _read(root, "soc/db_hardening.py")
    except FileNotFoundError:
        return False, "soc/db_hardening.py fehlt"
    ok = ("FILE_MODE = 0o600" in text and "DATA_DIR_MODE = 0o700" in text
          and "def prepare_data_directory" in text)
    return ok, ("P32-Befund 0644 behoben: 0700/0600 beim Start" if ok
                else "Dateimodus-Härtung fehlt")


def _backup_ok(root: Path) -> tuple[bool, str]:
    try:
        text = _read(root, "soc/backup.py")
    except FileNotFoundError:
        return False, "soc/backup.py fehlt"
    ok = "def create_backup" in text and "def restore_backup" in text
    return ok, "Backup und Restore vorhanden" if ok else "Backup/Restore-Funktionen fehlen"


def _test_evidence(test_log: Path | None) -> dict:
    if test_log is None:
        return _check("test_evidence", "Echtes Testprotokoll", "not_provided",
                      "-", "Kein Protokoll übergeben; keine Aussage zu Tests")
    path = Path(test_log)
    if not path.is_file():
        return _check("test_evidence", "Echtes Testprotokoll", "not_provided",
                      str(path), "Protokoll existiert nicht")
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return _check("test_evidence", "Echtes Testprotokoll", "not_provided",
                      str(path), f"Protokoll nicht lesbar: {exc}")
    passed = re.findall(r"(\d+)\s+passed", text)
    failed = re.findall(r"(\d+)\s+failed", text)
    count = int(passed[-1]) if passed else 0
    failures = int(failed[-1]) if failed else 0
    summary = next((line.strip() for line in reversed(text.splitlines())
                    if "passed" in line), "-")
    status = "pass" if count > 0 and failures == 0 else "fail"
    return _check("test_evidence", "Echtes Testprotokoll", status, str(path),
                  f"{summary} (passed={count}, failed={failures})")


def evaluate(root: Path | str | None = None, test_log: Path | str | None = None) -> dict:
    """Bewertet vorhandene Nachweise eines Repository-Stands."""
    base = Path(root) if root is not None else ROOT
    log = Path(test_log) if test_log is not None else None
    checks: list[dict] = []

    missing = [name for name in REQUIRED_FILES if not (base / name).is_file()]
    checks.append(_check(
        "required_artifacts", "Notwendige Artefakte vorhanden",
        "pass" if not missing else "fail",
        f"{len(REQUIRED_FILES) - len(missing)}/{len(REQUIRED_FILES)} Dateien",
        "keine fehlenden Dateien" if not missing else f"fehlt: {', '.join(missing)}"))

    version, version_ok, version_detail = _version(base)
    checks.append(_check("version_consistency", "Version konsistent deklariert",
                         "pass" if version_ok else "fail", str(version), version_detail))

    for check_id, title, fn in (
        ("dependency_lock", "Abhängigkeiten mit echten Hashes", _lock_ok),
        ("sbom", "CycloneDX-SBOM vorhanden", _sbom_ok),
        ("licenses", "Lizenzinventar vorhanden", _licenses_ok),
        ("dockerfile", "Container-Härtung", _dockerfile_ok),
        ("compose", "Compose-Härtung", _compose_ok),
        ("env_defaults", "Sichere Voreinstellungen im Beispiel", _env_ok),
        ("ci_declaration", "CI-Deklaration ohne Deployment", _ci_ok),
        ("database_hardening", "Dateimodi der Datenbank gehärtet", _db_ok),
        ("backup_restore", "Backup und Restore vorhanden", _backup_ok),
    ):
        ok, detail = fn(base)
        checks.append(_check(check_id, title, "pass" if ok else "fail", detail, detail))

    checks.append(_test_evidence(log))
    checks.append(_check(
        "security_scanners", "Externe Security-Scanner", "prepared_unverified",
        ".github/workflows/security.yml",
        "Workflow vorbereitet; keine ausgeführten Scan-Ergebnisse vorhanden oder geprüft"))
    checks.append(_check(
        "production_readiness", "Produktivfreigabe", "not_provided",
        "kein Deployment, keine Produktiv-DB-Prüfung",
        "TLS-Terminierung extern; keine produktive Verifikation durchgeführt"))

    by_id = {item["id"]: item for item in checks}
    gates = [item for item in checks
             if item["id"] not in {"security_scanners", "production_readiness"}]
    release_ready = (all(item["status"] == "pass" for item in gates)
                     and by_id["security_scanners"]["status"] == "pass"
                     and by_id["production_readiness"]["status"] == "pass")

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "scope": "statische Prüfung vorhandener Artefakte; kein Penetrationstest, "
                 "keine Produktivfreigabe",
        "version": version,
        "commit": _git_commit(base),
        "checks": checks,
        "summary": dict(Counter(item["status"] for item in checks)),
        "release_ready": release_ready,
        "release_decision": ("FREIGEGEBEN" if release_ready
                             else "NICHT FREIGEGEBEN – Nachweise unvollständig"),
        "known_issues": list(KNOWN_ISSUES),
    }


def render_markdown(report: dict) -> str:
    lines = [
        "# P37 – Release-Readiness (maschinell geprüft)",
        "",
        f"**Zeitpunkt (UTC):** {report['generated_at']}",
        "",
        f"**Version:** {report['version']} · **Commit:** {report['commit']}",
        "",
        f"**Entscheidung:** {report['release_decision']}",
        "",
        report["scope"],
        "",
        "| Prüfung | Status | Nachweis |",
        "|---|---|---|",
    ]
    for item in report["checks"]:
        lines.append(f"| {item['title']} | `{item['status']}` | {item['evidence']} |")
    lines += ["", f"Summe: {json.dumps(report['summary'], ensure_ascii=False)}", "",
              "## Bekannte offene Punkte", ""]
    lines += [f"- {issue}" for issue in report["known_issues"]]
    lines += ["", "Kein Scannerlauf, keine Signatur, kein Deployment und keine "
              "Produktivdatenbankprüfung werden behauptet.", ""]
    return "\n".join(lines)
