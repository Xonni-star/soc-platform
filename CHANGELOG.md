# Changelog

Alle Einträge stammen aus tatsächlich vorhandenen Commits, PRs und
Nachweisen im Repository. Es werden keine Produktivfreigaben behauptet.

## [1.1.0] – 2026-11-30 (P33–P36, noch keine Produktivfreigabe)

### P33 – Production Hardening (PR #9, `6497b85`, Merge `6eb28c9`)
- `soc/backup.py`: SQLite-Online-Backup, Manifest, Prüfsummen, Verschlüsselung,
  Rotation und Restore mit Produktions-Sperre.
- `soc/db_hardening.py`: rekursiv `0700`/`0600`, WAL/Integritätsprüfung und
  Schutz vor Mutations-Migrationen zur Laufzeit. Der P32-Befund `0644` ist damit
  behoben.
- `soc/proxy.py`, `deploy/nginx.conf`, `Dockerfile`, `docker-compose.yml`:
  HTTPS-/Proxy-Härtung, Non-Root-Container, Capability-Drop, Loopback-Bind,
  Health-Probes.
- Echter Docker-Build (`sha256:176083e…`) und Container-Smoke `healthy`;
  Gesamtsuite `573 passed`, Exit 0. P33 bewusst **nicht** produktionsreif.

### P34 – CI/CD und Supply Chain (PR #10 `ed4f5fe`, Follow-up PR #14 `93067dd`)
- Workflows `ci.yml`, `security.yml`, Dependabot, Pre-Commit.
- `requirements.lock.txt` mit 45 Pin-Zeilen und 1269 SHA-256-Hashes aus PyPI
  sowie lokalen piwheels-Artefakten; Both-Digests-Regression für `anyio`.
- `tools/generate_sbom.py`, `docs/P34_SBOM.json`, `docs/P34_LICENSES.md`.
- Version auf `soc.__version__ = 1.1.0` vereinheitlicht.
- Reale GitHub-Läufe: `46341754938` nach PR #14 erfolgreich (4/4 Jobs).
  Security-Scans bleiben `prepared_unverified`.

### P35 – Frontend-E2E (PR #15, `4493ec0` / `caa12cc`, Merge `8da53b7`)
- `tests/e2e_cdp.py`: echter headless Chromium via CDP und Python `websockets`,
  da Playwright/Selenium/Node nicht verfügbar sind. Kein DOM-Stub, kein Skip,
  kein xfail.
- Sieben E2E-Tests: Login/Fehllogin, Shell, Navigation, Dashboard-Daten,
  `ws/live`-Authentifizierung, Logout, responsive Layouts.
- Fokussuite `7 passed` (44,48 s), Gesamtsuite `588 passed` (766,82 s),
  GitHub-Lauf `46343851345` erfolgreich (4/4 Jobs).

### P36 – Performance und Monitoring (Branch `feature/p36-performance-monitoring`)
- `soc/performance_monitoring.py`: prozesslokaler Ringpuffer, Pfadnormalisierung,
  p50/p95/p99, 4xx/5xx-Raten, fünf SLOs mit `insufficient_data` bei zu kleiner
  Stichprobe.
- FastAPI-Middleware misst reale Antwortzeiten; drei geschützte Routen unter
  `/api/monitoring/*`.
- `tools/performance_probe.py` und `docs/P36_PERFORMANCE_RESULTS.json` liefern
  echte In-Process-Messwerte (800 Requests, 0 Fehler, p95 448,623 ms) auf
  Linux/aarch64 – kein Produktions-Benchmark.
- Acht neue Tests mit Marker `phase36`.

## [1.0.0] – vor P33 (P1–P32)
- Bestehende SOC-Plattform mit RBAC/MFA, Event-Pipeline, Alerting, SOAR,
  Analytics, Berichten und umfangreichen Phasentests.
- P30: Security Metrics/Performance/Executive Intelligence.
- P31: Global Threat Intelligence. P32: Systeminventar, Security-Audit und
  Production-Readiness-Bestandsaufnahme. P28/P29 blieben Neuspezifikationen mit
  deaktivierten bzw. `prepared_unverified`-Integrationen.

## [Unreleased] – P37
- `soc/release_readiness.py`: vierzehn Prüfungen aus vorhandenen Nachweisen;
  Testprotokoll, Lock-Hashes, SBOM, Lizenzen, Container-/Compose-Härtung,
  CI-Deklaration und DB-Dateimodi.
- `tools/release_readiness.py` erzeugt `RELEASE_READINESS.json/.md`.
- `tests/test_p37_release_readiness.py`: fünf Tests mit Marker `phase37`,
  inklusive Negativfälle für fehlende Artefakte, unsichere Compose und
  fehlgeschlagene Testprotokolle.
- `docs/P37_SECURITY_AUDIT.md`, `P37_SECURITY_AUDIT_REPORT.md`,
  `SOC_PLATFORM_FINAL_ENTERPRISE_AUDIT.md` mit 14 Kategorien und 0–10-Werten.
- Gesamtsuite `601 passed`, `release_ready: false`, **keine Produktivfreigabe**.
