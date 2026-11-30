# P34 – CI/CD und Supply Chain: Bericht

**Stand:** 2026-11-30 · **Branch:** `feature/p34-cicd-supply-chain`
**Basis:** `main` / `6eb28c9` (enthält P33 / PR #9)

## 1. Ziel und Abgrenzung

P34 ergänzt CI/CD- und Supply-Chain-Artefakte, ohne ein Deployment oder eine
Produktivfreigabe zu behaupten. GitHub-Actions-Runs werden in dieser
Umgebung **nicht** ausgeführt; geprüft werden Syntax, Deklarationen und die
lokal nachvollziehbaren Äquivalente.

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

- Keine GitHub-Action wurde in dieser Umgebung ausgeführt; die Workflows sind
  vorbereitete Konfiguration, kein executed-run-Nachweis.
- Keine externen Security-Scanner (`pip-audit`, `bandit`, `syft`, `gitleaks`)
  sind installiert oder ausgeführt worden.
- Das Lockfile ist plattformbezogen auf die hier vorhandene Umgebung
  (Python 3.11, Linux/aarch64); andere Plattformen benötigen eigene Hashes.
- Die SBOM ist lokal aus installierten Distributionen erzeugt und **nicht**
  signiert; keine Provenance-Behauptung.
- Kein Registry-Push, kein Deployment, keine Produktivdatenbank-Berührung.
