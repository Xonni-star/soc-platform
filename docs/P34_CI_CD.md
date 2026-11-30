# P34 – CI/CD-Dokumentation (vorbereitet, nicht ausgeführt)

Stand: Arbeitsrunde auf `feature/p34-cicd-supply-chain` (Baseline `main/6eb28c9`).

## 1. Status und Geltungsbereich

Diese Datei beschreibt **exakt die deklarierten Workflows**, nicht deren Ergebnisse.
In dieser Umgebung wurden **keine GitHub-Actions-Runs ausgeführt**, keine
Container-Images gebaut, keine Tests der Gesamtsuite gestartet und keine
Sicherheits-Scans durchgeführt. Es gibt daher keine Pass/Fail-Aussage, keine
Laufzeiten, keine Badges und keine geprüften Artefakte.

Es gab keinen Push, kein Deployment, keinen Registry-Zugriff, keine Produktivdatenbank
und keine externen Live-Integrationen (keine Wazuh-/SIEM-/SMTP-/KI-Endpunkte).
Alle Datenpfade in den Workflows zeigen auf `SOC_DATA_DIR=/tmp/soc-ci-data`.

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

## 7. Grenzen und offene Punkte

- Es gibt keine Aussage über den Erfolg eines GitHub-Runs; die Workflows sind
  syntaktisch vorbereitet, aber in dieser Umgebung nicht ausgeführt worden.
- pytest-Ergebnisse, OpenAPI-Ergebnisse, JavaScript-Parsergebnisse,
  Compose-Validierung und Image-Build sind nicht belegt.
- Kein Registry-Push, kein Deployment, kein Secret-Zugriff, keine Badges.
- Keine Vulnerability-Scans: `bandit`, `pip-audit` und `syft` sind nicht
  installiert und nicht ausgeführt; `security.yml` zeigt nur Verfügbarkeit an.
- `requirements.lock.txt` und `docs/P34_SBOM.json` werden nur geprüft, falls
  sie vorhanden sind; ihre Erzeugung liegt außerhalb dieser Arbeitsrunde.
- Der `pip --dry-run`-Pfad ist versionsabhängig; bei fehlender Unterstützung
  bleibt die Prüfung bewusst unbewertet (Warnung statt Erfolgsmeldung).
- `pre-commit`-Hooks sind deklariert, aber nicht gelaufen.
- Der `container`-Job baut ausschließlich lokal; die Bildintegrität und ein
  Basis-Image-Digest sind nicht geprüft.
