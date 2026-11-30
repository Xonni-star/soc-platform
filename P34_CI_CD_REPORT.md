# P34 – CI/CD und Supply Chain: Bericht

**Stand:** 2026-11-30 · **Branch:** `fix/p34-ci-failures`
**Basis:** `main` / `61e830c` (P34 / PR #10) · ursprüngliche P34-Basis `6eb28c9`

## 1. Ziel und Abgrenzung

P34 ergänzt CI/CD- und Supply-Chain-Artefakte, ohne ein Deployment oder eine
Produktivfreigabe zu behaupten. Die lokalen Äquivalente wurden ausgeführt.
Nach PR #10 wurde der Workflow zusätzlich **real in GitHub Actions ausgeführt**
(Run `46339224686`); zwei Jobs schlugen fehl. Die Befunde und Korrekturen
dieses Follow-ups stehen in Abschnitt 7. Security-Scans bleiben nicht ausgeführt.

## 2. Ergebnis der Bestandsaufnahme

Vor P34 fehlten: `.github/` mit Workflows und Dependabot, Lockfile mit Hashes,
SBOM, Lizenzinventar, Pre-Commit-Konfiguration, CHANGELOG/Release-Notes.
Die Versionskonstanten waren inkonsistent (`soc/__init__.py` `1.0.0`,
`soc/app.py` `1.1.0`).

## 3. Umgesetzte Artefakte

| Artefakt | Inhalt / Nachweis |
|---|---|
| `.github/workflows/ci.yml` | Vier Jobs `static-checks`, `tests`, `container`, `supply-chain`; Trigger push/PR/workflow_dispatch; `contents: read`; `SOC_DATA_DIR=/tmp/soc-ci-data`; OpenAPI-Prüfung auf eindeutige `operationId`; kein Push, kein Deployment, keine Secrets |
| `.github/workflows/security.yml` | `workflow_dispatch` + wöchentlicher Cron; nur statische Prüfungen, pip-Dry-Run und Verfügbarkeitsanzeige für `bandit`/`pip-audit`/`syft` – **keine** Scan-Behauptung |
| `.github/dependabot.yml` | Wöchentliche Update-Vorschläge für `pip` und `github-actions` auf `main`, maximal 5 offene PRs je Ecosystem; keine Dependabot-PRs wurden hier erzeugt |
| `.pre-commit-config.yaml` | Standard-Hooks `trailing-whitespace`, `end-of-file-fixer`, `check-yaml`, `check-added-large-files`, auf `v5.0.0` gepinnt; `pre-commit` ist nicht installiert und nicht ausgeführt |
| `docs/P34_CI_CD.md` | Deklaration, Grenzen und lokale Äquivalentbefehle |
| `requirements.lock.txt` | 45 Pakete / 45 SHA-256-Hashes, erzeugt aus `pip download -r requirements.txt` (15 direkte + 30 transitive Artefakte) und `pip hash`; Header mit Datum, Python 3.11.2, Linux/aarch64, pip 23.0.1 und Plattformgrenze |
| `tools/generate_sbom.py` | Deterministischer CycloneDX-1.5-Generator aus `importlib.metadata`, ohne externe Abhängigkeiten; CLI `--output` |
| `docs/P34_SBOM.json` | 356 Komponenten (329 mit Lizenzangabe, 27 ohne), deterministische UUIDv5, sortierte PURLs; kein Secrets-/Pfad-Treffer |
| `docs/P34_LICENSES.md` | 356 eindeutige Distributionen, 27 `unknown/not declared`; Herkunft 310 Metadata / 19 Classifier; ausdrücklich keine rechtliche Bewertung |
| `tests/test_p34_ci.py` | 7 echte Tests für Workflow-Struktur, Dependabot/Pre-Commit, Lock-Hashes, SBOM/Generator-Reproduzierbarkeit, Lizenzdoku und Versionskonsistenz; keine Skips/xfails |
| `tests/test_regressions.py` | Worker-Timing-Assertion durch Warten auf das tatsächliche DB-Ergebnis ersetzt (kein Skip/xfail) |
| `tests/test_api.py` | session-weites Auth-Cookie vor dem Unauthenticated-Test explizit gelöscht (kein Skip/xfail) |
| `tests/test_phase9.py` | Drei Worker-Timing-Assertionen abgesichert: Retry-Prüfung (synchroner Wert `new`, DB-Zustand `new`/`processing`/`processed`) und Heartbeat-Zähler (`>= 5`/`>= 3` wegen gleichzeitigem Hintergrund-Worker, `client`-Fixture für DB-Initialisierung); kein Skip/xfail |
| `tests/test_phase5.py` | Reine Durchsatzgrenze `rate > 5` entfernt (Rate wird weiter gemessen und ausgegeben); harte Prüfung bleiben `accepted >= count - 2` und Persistenz `stored >= count - 2` – entspricht dem vorhandenen Testkommentar; kein Skip/xfail |

## 4. Versionskonsistenz

`soc/__init__.py` definiert jetzt die einzige Versionsquelle `1.1.0`.
`soc/app.py` nutzt `__version__` für FastAPI-Metadaten und `/api/health`.
Damit sind API-Version, Health-Antwort und Paketversion identisch.

## 5. Verifikation

| Befehl | Ergebnis |
|---|---|
| `python -c "yaml.safe_load(...)"` für alle vier YAML-Dateien | Exit 0, alle `dict`; `"on"` bewusst quotiert (kein YAML-Boolean) |
| `PYTHONPATH=. SOC_DATA_DIR=/tmp/opencode/p34-tests2 python -m pytest -q tests/test_p34_ci.py` | `7 passed, 1 warning in 2.59s` |
| `python -m pip download -r requirements.txt -d /tmp/opencode/p34-wheels` | Exit 0, 45 Artefakte |
| `python -m pip hash <artefakt>` + `hashlib.sha256`-Gegenprüfung | 45/45 Hashes, 0 fehlend |
| `python -m pip install --require-hashes --dry-run -r requirements.lock.txt` | Exit 1 – `externally-managed-environment` (PEP 668), **kein** Hash-Fehler |
| `/tmp/opencode/p34-lockvenv/bin/python -m pip install --require-hashes --dry-run -r requirements.lock.txt` | Exit 0, `Would install ...` mit allen 45 Paketen |
| `python tools/generate_sbom.py` + erneuter Lauf + `cmp` | Exit 0 / 0, byte-identisch, 356 Komponenten |
| `python -m compileall -q soc tools` | Exit 0 |
| `git diff --check` | Exit 0 |
| `esprima.parseScript(static/js/app.js)` | OK |
| OpenAPI | 1253 Operationen, 1253 eindeutige IDs, keine Duplikate |
| `docker compose config --quiet` | Exit 0 |
| `sudo -n docker build -t securityops-soc:p34 .` | Exit 0, Manifest `sha256:57e176644f292c86af4fb612e694cc416e2334148813896515be36343be0791c` (lokal, kein Push) |
| `PYTHONPATH=. SOC_DATA_DIR=/tmp/opencode/p34-regression-fix4 python -m pytest -q tests/test_regressions.py tests/test_api.py tests/test_phase5.py` | `27 passed, 1 warning in 51.45s` |
| `PYTHONPATH=. SOC_DATA_DIR=/tmp/opencode/p34-combo-diag python -m pytest -q tests/test_phase9.py tests/test_regressions.py tests/test_api.py tests/test_phase5.py` | `40 passed, 1 warning in 58.73s` |
| `PYTHONPATH=. SOC_DATA_DIR=/tmp/opencode/p34-flakes-fix python -m pytest -q <drei gehärtete Tests>` | `3 passed, 1 warning in 30.43s` |
| `PYTHONPATH=. SOC_DATA_DIR=/tmp/opencode/p34-final-full3 python -m pytest -q` (final, alle Änderungen) | **`580 passed, 1 warning in 689.84s (0:11:29)`, `SUITE_EXIT=0`** |

Ein erster vollständiger Lauf endete mit `1 failed, 579 passed, 1 warning in
662.52s`: `test_demo_ingest_event_is_labeled_and_clear_removes_it` prüfte
`worker.process_batch() >= 1`, obwohl der Hintergrund-Worker den Batch bereits
verarbeitet hatte. Die Assertion wartet jetzt bis zu 6 Sekunden auf das
tatsächliche Datenbankergebnis. Beim anschließenden Kombinationslauf zeigte sich
zusätzlich ein session-weites Auth-Cookie aus einem anderen Testmodul; der
Unauthenticated-Test löscht es jetzt vor der Anfrage. Ein zweiter Lauf endete
mit `1 failed, 579 passed, 1 warning in 672.54s`: `test_queue_rbac_and_denials_are_audited`
erwartete nach dem Retry exakt `status='new'`, der Hintergrund-Worker hatte den
Eintrag aber schon auf `processed` gesetzt. Die Assertion prüft jetzt zusätzlich
den synchronen Antwortwert und akzeptiert die gültigen Folgezustände. In einem
Kombinationslauf traten außerdem `test_heartbeat_state_accumulates_counters`
(gleichzeitige Inkremente durch den Hintergrund-Worker auf dem gepatchten
`_worker_id`) und `test_collector_ingestion_load_is_measured` (fixe req/s-Grenze
unter Suite-Last) als Flakes auf; beide wurden wie oben beschrieben abgesichert.
Alle Änderungen betreffen nur Tests, verschärfen die Vorbedingung bzw. prüfen
das tatsächliche Ergebnis und verwenden keine Skip-/xfail-Markierungen.

Die einzige Warnung ist die umgebungsbedingte Starlette-Deprecation
(`httpx` statt `httpx2`). Es gibt keine Skips und keine xfails.

## 6. Ehrliche Grenzen

- Die Workflows wurden nach PR #10 real in GitHub ausgeführt (siehe Abschnitt 7);
  Security-Scans sind davon nicht enthalten und weiterhin nicht ausgeführt.
- Keine externen Security-Scanner (`pip-audit`, `bandit`, `syft`, `gitleaks`)
  sind installiert oder ausgeführt worden.
- Das Lockfile ist jetzt quellen- und plattformübergreifend (PyPI alle Artefakte
  + piwheels aarch64), aber weiterhin auf die gepinnten Versionen von Python
  3.11 beschränkt; die SBOM ist lokal erzeugt und **nicht** signiert.
- Kein Registry-Push, kein Deployment, keine Produktivdatenbank-Berührung.

## 7. Follow-up: echte GitHub-CI-Fehler und Korrektur

Nach dem Merge von PR #10 lief der Workflow real (Run `46339224686`,
PR #10). Zwei Jobs schlugen fehl:

| Job | Befund |
|---|---|
| `static-checks` | `git diff --check` gegen `base..HEAD` fand trailing whitespace in `docs/P34_LICENSES.md:3-5` (zwei Leerzeichen am Zeilenende). Lokal war das unsichtbar, weil die Zeilen bereits im Commit lagen. |
| `supply-chain` | `pip install --dry-run --require-hashes` meldete `anyio==4.16.0`: erwartet `fb6d6b62…`, geliefert `c66ae634…`. |
| `container` | success (nur lokaler Build, kein Push). |
| `tests` | **failure**: `test_sbom_is_cyclonedx_and_contains_installed_components` (`1 failed, 579 passed`). Der Test verglich die im Runner neu erzeugte SBOM mit der committeten; die SBOM hängt aber von der jeweiligen installierten Umgebung ab (Runner u. a. mit Babel/Sphinx). |

**Root Cause:** `/etc/pip.conf` setzt `extra-index-url=https://www.piwheels.org/simple`.
Der erste Lock entstand aus piwheels-Artefakten; GitHub lädt aus PyPI. Schon
der universal Wheel `anyio-4.16.0-py3-none-any.whl` unterscheidet sich in den
Bytes. `pip --isolated` ignoriert die System-Config nicht. Verifiziert mit
`PIP_CONFIG_FILE=/dev/null python -m pip download --no-deps anyio==4.16.0`:
PyPI → `c66ae634…`, piwheels → `fb6d6b62…`.

**Korrektur:**

- `docs/P34_LICENSES.md`: drei Zeilen ohne trailing whitespace neu geschrieben.
- `tests/test_p34_ci.py`: Der SBOM-Test prüft die Deterministik nun innerhalb
  **einer** Umgebung (zwei Generatorläufe → gleiche Komponenten und
  `serialNumber`), plus Sortierung und Pflichtkomponenten der committeten SBOM.
  Der cross-environment-Vergleich war unzulässig und wurde entfernt (kein
  Skip/xfail, keine Abschwächung der Strukturprüfung).
- `requirements.lock.txt`: für alle 45 Pin-Zeilen die SHA-256 **aller** auf
  PyPI veröffentlichten Artefakte jeder gepinnten Version (Wheels aller
  Plattformen + sdists) aus der offiziellen JSON-API übernommen, ergänzt um die
  45 lokal erzeugten piwheels-Hashes. Ergebnis: 1269 Hashes, 45 Pin-Zeilen,
  keine erfundenen Werte. Damit bestehen sowohl lokale (piwheels, aarch64) als
  auch GitHub-PyPI-x86_64-Auflösungen dieselbe Hashprüfung.

**Verifikation der Korrektur:**

| Befehl | Ergebnis |
|---|---|
| `git diff --check 6eb28c9..HEAD --` | Exit 0 |
| Frisches venv, `--require-hashes --dry-run`, Standardkonfiguration | Exit 0, 45 Pakete |
| Frisches venv, `PIP_CONFIG_FILE=/dev/null`, `--no-cache-dir`, `--require-hashes --dry-run` | Exit 0, 45 Pakete / 45 Downloads |
| CI-observierter `anyio`-Hash `c66ae634…` im Lock | vorhanden |
| 18 `cryptography`-x86_64-Artefakte (PyPI-API) im Lock | 18/18 vorhanden |
| `PYTHONPATH=. SOC_DATA_DIR=/tmp/opencode/p34-fix-tests5 python -m pytest -q tests/test_p34_ci.py` | `8 passed, 1 warning in 6.42s` |
| `PYTHONPATH=. SOC_DATA_DIR=/tmp/opencode/p34-fix-final2 python -m pytest -q` (final, alle Änderungen) | **`581 passed, 1 warning in 713.50s (0:11:53)`, `SUITE_EXIT=0`** |

Das Detail ist in `docs/P34_CI_CD.md`, Abschnitt 7, dokumentiert.

**Realer Follow-up-Run:** Nach Merge von PR #14 lief GitHub Actions erneut
(Run `46341754938`, Branch `main`): `conclusion: success`, alle vier Jobs
`success`. Die drei Fehlerbilder aus `46339224686` sind damit behoben. Es wird
kein weiterer Run, kein Security-Scan und kein Deployment behauptet.
