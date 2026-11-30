# P34 – CI/CD-Dokumentation

Stand: Follow-up auf `fix/p34-ci-failures` (Baseline `main/61e830c`).
Die ursprüngliche Deklaration entstand auf `feature/p34-cicd-supply-chain`
(Baseline `main/6eb28c9`).

## 1. Status und Geltungsbereich

Diese Datei beschreibt die deklarierten Workflows und das, was tatsächlich
passiert ist. Die lokalen Äquivalente (Tests, Build, Statik) wurden in der
Arbeitsumgebung ausgeführt. Zusätzlich wurde der Workflow nach PR #10
**real in GitHub Actions ausgeführt** (Run `46339224686`). Dabei schlugen zwei
Jobs fehl; die Ursachen und Korrekturen sind in Abschnitt 7 dokumentiert.
Es gibt weiterhin **keine** Security-Scan-Befunde: `bandit`, `pip-audit`,
`syft` und `gitleaks` wurden weder lokal noch auf GitHub ausgeführt.

Es gab keinen Push in eine Registry, kein Deployment, keinen Zugriff auf eine
Produktivdatenbank und keine externen Live-Integrationen (keine Wazuh-/SIEM-/
SMTP-/KI-Endpunkte). Alle Datenpfade in den Workflows zeigen auf
`SOC_DATA_DIR=/tmp/soc-ci-data`.

## 2. `ci.yml` – was der Workflow tut

Trigger:

- `push` auf `main` und `feature/**`
- `pull_request` gegen `main`
- `workflow_dispatch` (manuell)

Berechtigung: `contents: read`. Es werden keine Secrets verwendet.

| Job | Schritte (in dieser Reihenfolge) |
| --- | --- |
| `static-checks` | `actions/checkout@v4` mit `fetch-depth: 0`; `actions/setup-python@v5` mit Python 3.11 und pip-Cache; `python -m pip install -r requirements.txt`; `python -m compileall -q soc`; `python -c "import esprima,pathlib; esprima.parseScript(pathlib.Path('static/js/app.js').read_text())"`; `git diff --check` gegen die Basis-SHA; OpenAPI-Prüfung per Python-Snippet |
| `tests` | Checkout; Python 3.11; Installation; `mkdir -p "$SOC_DATA_DIR"`; `python -m pytest -q` – ohne `--skip`, `-k`-Filter oder Xfail-Flags |
| `container` | Checkout; `docker compose config --quiet`; `docker build -t securityops-soc:ci .` – nur lokal, **kein** `docker push`, kein Deployment |
| `supply-chain` | Checkout; Python 3.11; bedingte Lock-Prüfung; bedingte SBOM-Strukturprüfung |

### 2.1 `git diff --check`

Der Checkout ist vorhanden, daher ist der Befehl zulässig. Nach einem frischen
Checkout wäre ein nacktes `git diff --check` jedoch leer und damit aussagelos.
Der Workflow verwendet deshalb:

- bei `pull_request`: `github.event.pull_request.base.sha` als Basis,
- bei `push`: `github.event.before`, sofern nicht die Null-SHA,
- bei `workflow_dispatch` oder fehlender Basis: nacktes `git diff --check`
  mit ausdrücklicher Meldung, dass kein Vergleich stattfindet.

Damit werden nur hinzugefügte Zeilen des Vergleichs auf Whitespace-Fehler geprüft.
Ein leerer Fall wird nicht als besonderes Ergebnis ausgegeben.

### 2.2 OpenAPI-Prüfung

Das Snippet importiert `soc.app:app` (der Lifespan und damit die DB-Initialisierung
laufen dadurch nicht), ruft `app.openapi()` auf und prüft für alle HTTP-Operationen:

- eine vorhandene, nicht leere `operationId`,
- Eindeutigkeit dieser IDs über alle Pfade und Methoden.

Bei Verstoß endet der Schritt mit einem Fehler und benennt die betroffenen
Operationen. Es wird keine Änderung am Schema vorgenommen.

### 2.3 Supply-Chain-Schritt (nur Prüfung vorhandener Artefakte)

- `requirements.lock.txt`: Wenn die Datei fehlt, wird das ausdrücklich gemeldet;
  die Prüfung gilt dann **nicht** als ausgeführt und nicht als Erfolgsbeleg.
  Ist sie vorhanden, wird die Unterstützung von `pip install --dry-run`
  anhand der `pip --help`-Ausgabe festgestellt. Nur bei Unterstützung läuft
  `python -m pip install --dry-run --require-hashes -r requirements.lock.txt`.
  Ohne Unterstützung gibt es eine Warnung statt eines Fehlschlags; die Doku
  weist das als nicht ausgeführt aus.
- `docs/P34_SBOM.json`: Wenn die Datei fehlt, wird das ebenfalls gemeldet und
  nichts geprüft. Ist sie vorhanden, wird mit der Python-Standardbibliothek
  `json.loads` angewendet und geprüft, dass das Dokument nicht leer ist und
  ein vorhandenes Feld `components` eine Liste ist. Das ist **keine**
  SBOM-Erzeugung, keine Signaturprüfung und keine Schwachstellenbewertung.

Die Dateien `requirements.lock.txt` und `docs/P34_SBOM.json` können aus anderen
Arbeitsrunden stammen; dieser Workflow setzt ihre Existenz nicht voraus.

## 3. `security.yml` – vorbereitet, keine Scans

Trigger: `workflow_dispatch` und `schedule` (wöchentlich, Montag 04:17 UTC,
`cron: "17 4 * * 1"`). Jobname: `prepared`.

Der Job führt aus: Checkout; Python 3.11; `python -m compileall -q soc`;
eine statische Python-Prüfung, dass die vier vorbereiteten Konfigurationsdateien
vorhanden sind; `python -m pip install --dry-run -r requirements.txt`, falls die
installierte pip-Version `--dry-run` anbietet (sonst Warnung); eine
**Verfügbarkeitsanzeige** für `bandit`, `pip-audit` und `syft`.

Wichtig: Die Verfügbarkeitsanzeige führt die Tools **nicht** aus. Ein „verfügbar“
ist kein Scan-Ergebnis. In dieser Umgebung sind `bandit`, `pip-audit` und `syft`
**nicht installiert und nicht ausgeführt** worden. Der Workflow behauptet keine
Scans, keine Befunde und keine Coverage. Das pip-Dry-Run löst Abhängigkeiten
auf, installiert aber nichts; es ist ebenfalls kein Sicherheits-Scan.

## 4. `dependabot.yml` und `.pre-commit-config.yaml`

- `dependabot.yml` ist eine reine Konfiguration: wöchentlich (Mo 06:00 UTC)
  Update-Vorschläge für `pip` und `github-actions`, beide auf `main`,
  maximal 5 offene PRs je Ecosystem. Keine versteckten Zielbranches, keine
  geheimen Repositorys. In dieser Arbeitsrunde wurden keine Dependabot-PRs
  erzeugt; Vorschläge entstehen erst, wenn GitHub die Konfiguration aktiviert.
- `.pre-commit-config.yaml` deklariert die Standard-Hooks
  `trailing-whitespace`, `end-of-file-fixer`, `check-yaml` und
  `check-added-large-files` aus `pre-commit-hooks`, gepinnt auf `rev: v5.0.0`.
  **Vorbereitet, nicht ausgeführt:** `pre-commit` ist in dieser Umgebung nicht
  installiert; es wurde kein Hook ausgeführt und kein Ergebnis erzeugt.

## 5. Begründung der Action-Versionen

- `actions/checkout@v4`: etablierte, auf GitHub-Hosted-Runnern verfügbare
  Version; `fetch-depth: 0` nur im `static-checks`-Job, weil dort ein
  Basis-SHA-Vergleich benötigt wird.
- `actions/setup-python@v5` mit Python 3.11: bewusst konservativ gewählt.
  Die Version ist auf GitHub-Hosted-Runnern verfügbar und entspricht der
  im Projekt verwendeten Python-Version. Eine neuere Major-Version wurde
  ohne eigene Prüfung nicht eingeführt. Es werden keine Drittanbieter-Actions
  mit Statusbehauptungen verwendet.

## 6. Äquivalente Befehle lokal

Voraussetzungen: Python 3.11, pip, Docker mit Compose-Plugin. In einem
Checkout des Repositories:

```bash
python -m pip install -r requirements.txt
SOC_DATA_DIR=/tmp/soc-ci-data python -m compileall -q soc
SOC_DATA_DIR=/tmp/soc-ci-data python -c "import esprima,pathlib; esprima.parseScript(pathlib.Path('static/js/app.js').read_text())"
SOC_DATA_DIR=/tmp/soc-ci-data python -m pytest -q
docker compose config --quiet
docker build -t securityops-soc:ci .
```

Äquivalent zur OpenAPI-Prüfung (gleiche Logik wie im Workflow):

```bash
SOC_DATA_DIR=/tmp/soc-ci-data python - <<'PY'
from soc.app import app
schema = app.openapi()
ids = [op["operationId"] for item in schema["paths"].values()
       for method, op in item.items() if method.lower() in {"get", "post", "put", "patch", "delete", "head", "options", "trace"}]
assert len(ids) == len(set(ids)), "operationIds nicht eindeutig"
print(len(ids), "eindeutige operationIds")
PY
```

Nur falls die Artefakte tatsächlich vorhanden sind:

```bash
python -m pip install --dry-run --require-hashes -r requirements.lock.txt
python -c 'import json,pathlib; json.loads(pathlib.Path("docs/P34_SBOM.json").read_text(encoding="utf-8"))'
```

Whitespace im lokalen Diff (entspricht dem PR-/Push-Fall des Workflows):

```bash
git diff --check "$(git merge-base HEAD main)" HEAD --
```

`pre-commit` ist hier nicht installiert. Falls es lokal nachgerüstet wird:

```bash
python -m pip install pre-commit
pre-commit run --all-files
```

Auch dieser Befehl wurde **nicht** ausgeführt.

## 7. Tatsächlich ausgeführter GitHub-Run (PR #10, Run `46339224686`)

Der Workflow lief nach dem Merge von PR #10 real. Ergebnisse der vier Jobs:

| Job | Ergebnis | Befund |
|---|---|---|
| `static-checks` | **failure** | `git diff --check` fand trailing whitespace in `docs/P34_LICENSES.md:3-5` (Zeilen endeten mit zwei Leerzeichen). Lokal war der Fehler unsichtbar, weil die Zeilen bereits committet waren; der Workflow prüft korrekt `base..HEAD`. |
| `tests` | **failure** | `test_sbom_is_cyclonedx_and_contains_installed_components` verglich die im CI neu erzeugte SBOM mit der committeten SBOM. Die SBOM wird aus `importlib.metadata.distributions()` der **jeweiligen Umgebung** erzeugt; der Runner hat andere Pakete (u. a. Babel/Sphinx) als die Arbeitsumgebung. `1 failed, 579 passed`. |
| `container` | **success** | `docker compose config --quiet` und lokaler Image-Build auf dem Runner. Kein Push, kein Deployment. |
| `supply-chain` | **failure** | `pip install --dry-run --require-hashes` meldete Hash-Abweichung für `anyio==4.16.0`: erwartet `fb6d6b62…`, geliefert `c66ae634…`. |

### 7.1 Root Cause des Lockfile-Fehlers

Die lokale pip-Konfiguration `/etc/pip.conf` enthält
`extra-index-url=https://www.piwheels.org/simple` (piwheels.org). Der erste
P34-Lock wurde daher aus **piwheels-Artefakten** erzeugt. GitHub-Runner laden
ausschließlich aus PyPI; schon der plattformunabhängige `anyio`-Wheel hat dort
andere Bytes (nachweisbar mit `PIP_CONFIG_FILE=/dev/null pip download`).
`--isolated` unterdrückt *nicht* die System-`/etc/pip.conf`, sondern nur
Umgebungsvariablen und User-Config.

### 7.2 Korrektur

- `docs/P34_LICENSES.md`: drei Zeilen mit trailing whitespace bereinigt;
  `git diff --check` gegen `6eb28c9..HEAD` ist jetzt Exit 0.
- `tests/test_p34_ci.py`: Der SBOM-Test prüft jetzt die Deterministik des
  Generators **innerhalb einer Umgebung** (zwei Läufe, gleiche Komponenten und
  `serialNumber`) sowie Sortierung und Pflichtkomponenten der committeten SBOM.
  Der unzulässige Vergleich zweier unterschiedlicher Umgebungen wurde entfernt;
  der Test bleibt inhaltlich streng und ohne Skip/xfail.
- `requirements.lock.txt`: für alle 45 gepinnten Versionen werden die SHA-256
  **aller auf PyPI veröffentlichten Artefakte** (Wheels aller Plattformen plus
  sdists) aus der offiziellen JSON-API
  (`https://pypi.org/pypi/<name>/<version>/json`) übernommen und zusätzlich die
  45 lokal heruntergeladenen piwheels-Artefakte. Damit akzeptiert `--require-hashes`
  beide Quellen und beide Plattformen (aarch64 lokal, x86_64 auf GitHub).
  Kein Hash ist erfunden; die Gesamtzahl beträgt 1269 über 45 Pin-Zeilen.

### 7.3 Verifikation der Korrektur

| Prüfung | Ergebnis |
|---|---|
| `git diff --check` gegen `6eb28c9..HEAD` | Exit 0 |
| Frisches venv, Standardkonfiguration (piwheels), `--require-hashes --dry-run` | Exit 0, 45 Pakete |
| Frisches venv, `PIP_CONFIG_FILE=/dev/null`, `--no-cache-dir`, `--require-hashes --dry-run` | Exit 0, 45 Pakete, 45 Downloads |
| CI-observierter `anyio`-Hash `c66ae634…` im Lock | vorhanden |
| 18 `cryptography`-x86_64-Artefakte aus der PyPI-API im Lock | 18/18 vorhanden |
| `tests/test_p34_ci.py` | 8 passed (nach Entfernung des unzulässigen Cross-Environment-SBOM-Vergleichs) |
| `PYTHONPATH=. SOC_DATA_DIR=/tmp/opencode/p34-fix-final2 python -m pytest -q` | `581 passed, 1 warning in 713.50s`, Exit 0 |

Der erneute GitHub-Run nach dem Merge von PR #14 (`46341754938`, Branch `main`)
wurde tatsächlich ausgewertet: **`success`**, alle vier Jobs `success`
(`Statische Prüfungen`, `Vorhandene Supply-Chain-Artefakte prüfen`,
`Tests mit isoliertem SOC_DATA_DIR`, `Compose-Konfiguration und lokaler
Image-Build`). Damit sind die drei Fehlerbilder aus `46339224686` behoben.

## 8. Grenzen und offene Punkte

- Kein Registry-Push, kein Deployment, kein Secret-Zugriff, keine Badges.
- Keine Vulnerability-Scans: `bandit`, `pip-audit` und `syft` sind nicht
  installiert und nicht ausgeführt; `security.yml` zeigt nur Verfügbarkeit an.
- `security.yml` wurde bisher nicht ausgeführt; es gibt keine Scan-Befunde.
- `pre-commit`-Hooks sind deklariert, aber nicht gelaufen.
- Der `container`-Job baut ausschließlich lokal; Bildintegrität und
  Basis-Image-Signatur sind nicht geprüft.
- Der GitHub-Run `46339224686` insgesamt war `failure` (drei Jobs). Der
  Follow-up-Run `46341754938` war `success` (vier von vier Jobs); weitere
  Runs oder Security-Scans werden hier nicht behauptet.
