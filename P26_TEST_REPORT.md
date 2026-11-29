# P26 – Testbericht: Security Awareness & Human Risk

Stand: 2026-11-29  
Branch: `feature/p26-security-awareness-human-risk`  
Basis: `79c9248` (P25, Schema 25)

## 1. Umgebung

Alle automatisierten Tests liefen in einem isolierten `SOC_DATA_DIR` mit eigenen
Secrets. Die produktive Datenbank `data/soc.sqlite3` wurde nicht verändert.
Externe Provider, echte Nachrichtenversände, Zugangsdatenerhebung, HR-Feeds und
externe KI sind nicht verfügbar und in P26 hart deaktiviert.

Die manuelle Browserprüfung lief ebenfalls gegen eine isolierte Datenbank unter
`/tmp/opencode/p26-browser` (Uvicorn `0.0.0.0:8443`), nicht gegen produktive
Daten.

## 2. Ergebnisübersicht

| Prüfung | Ergebnis |
|---|---|
| `.venv/bin/python -m pytest -m phase26 -q` | **33 passed, 328 deselected, 3 warnings in 27.15s** |
| `.venv/bin/python -m pytest -q` | **361 passed, 3 warnings in 201.68s** |
| `.venv/bin/python -m py_compile soc/*.py soc/routers/*.py` | erfolgreich |
| Import `soc.app` | erfolgreich, exakt **55** OpenAPI-Pfade unter `/api/awareness` |
| `esprima.parseScript(static/js/app.js)` | erfolgreich |
| Ansichten `data-view="awareness-*"` | exakt **21** |
| `VIEWS` / `TITLES` / `VIEW_ACCESS` / `GROUPS` je `awareness-` | exakt **21 / 21 / 21 / 21** |
| Präfixzähler `VIEWS['email-` / `VIEWS['web-` / `VIEWS['cloud-` | unverändert **22 / 16 / 21** |
| `git diff --check` | erfolgreich |
| `sha256sum data/soc.sqlite3` | `4595de21610c936d1cb74ba9ea099aa1a52b5be52f9854b397064b66d6e69154` (unverändert) |

Die drei Warnungen stammen aus bestehenden FastAPI-/Starlette-Deprecations und
doppelten Operation IDs in den Routern `intelligence.py` und `governance.py`;
sie betreffen P26 nicht.

## 3. Manuelle Browservalidierung

Nach Anmeldung als Admin wurden nacheinander alle 21 Navigationseinträge der
Gruppe `SECURITY AWARENESS & HUMAN RISK` aufgerufen. Alle Ansichten renderten mit
dem erwarteten Titel, nicht leer und ohne sichtbare Fehlermeldung:

`awareness-command-center`, `awareness-employee`, `awareness-training-center`,
`awareness-learning-platform`, `awareness-course-management`,
`awareness-quiz-assessment`, `awareness-phishing-simulation`,
`awareness-phishing-reporting`, `awareness-social-engineering`,
`awareness-campaign-management`, `awareness-human-risk`,
`awareness-learning-paths`, `awareness-certificates`,
`awareness-content-library`, `awareness-calendar`,
`awareness-department-analytics`, `awareness-ai-assistant`,
`awareness-compliance-governance`, `awareness-notifications`,
`awareness-reports`, `awareness-settings`.

Ergebnis: **0 Browser-Konsolenfehler**, **80 erfasste `/api/awareness`-Aufrufe,
davon 0 mit Status 4xx oder 5xx**.

## 4. Abgedeckte Prüffelder

- **Schema**: additives Schema 26, `SCHEMA_VERSION = 26`, exakt 43 `p26_*`-Tabellen,
  idempotentes `init_db()`, 13 Settings, 8 Vorlagen, 5 Kategorien und die
  Detection-Regel `p26-human-risk-high`; Schema 25 bleibt unverändert und wird
  zuerst ausgeführt.
- **Konfiguration**: alle sechs hart deaktivierten Awareness-Flags, Grenzwerte
  und die sechs Connector-Arten `hr`, `lms`, `mail`, `phishing`, `identity`, `ai`.
- **RBAC**: 21 `awareness.*`-Berechtigungen, `read_only` ausschließlich
  `awareness.view`, kritische Rechte ohne `awareness.view`, `awareness.export`
  und `awareness.ai.analyze`; alle 55 Endpunkte benötigen Authentifizierung und
  die passende Berechtigung.
- **API**: exakt 55 eindeutige Pfade, strikt validierte Pydantic-Modelle
  (`extra="forbid"`), Mutationen mit Pflichtbegründung und Audit.
- **Sicherheitsgrenzen**: keine Netzwerk-, Subprocess-, `eval`- oder `exec`-Pfade
  im P26-Service; vorhandene lokale Engines werden reused; P23 wird nicht
  vorgetäuscht.
- **Datenschutz**: pseudonyme `employee_ref`, Redaction von Kontaktdaten und
  Secrets, keine verdeckte Überwachung, keine automatische Bestrafung,
  erklärbare Human-Risk-Scores mit Faktoren und Quellen.
- **Import**: nicht vertrauenswürdige lokale JSON-Dokumente, Größen-/Anzahlgrenzen,
  Duplikaterkennung, maskierte Werte, echte lokale Detection-/SOAR-Korrelation.
- **Phishing und Kampagnen**: Dry-Run- und Versand-Flag standardmäßig 0,
  Empfänger nur nach Freigabe, zwei verschiedene Freigaber mit Ausschluss des
  Antragstellers, doppelte Freigabe abgelehnt.
- **Workflows**: Human-Risk-Review, Phishing-Triage und
  Benachrichtigungs-Kenntnahme mit Begründung, Audit und nachvollziehbarem Status.
- **KI**: lokal-deterministische Analyse mit Quellen und Unsicherheiten;
  Prompt-Injection wird blockiert und in `ai_injection_events` protokolliert.
- **Berichte**: 11 Typen als JSON, CSV und PDF mit `X-Report-Uid`,
  `Content-Disposition: attachment`, Grenzwerten und Ablehnung unbekannter Typen.
- **Connectoren**: `prepared_unverified`, `enabled=0`, `verified=0`, Quota/Rate
  `nicht abgefragt`, Berechtigungen `unbekannt`, Endpunkte und Secrets redacted;
  Test/Retry ändern nur den Dokumentationsstatus und senden nichts.
- **Performance**: 20 aufeinanderfolgende GET-Anfragen unter 20 Sekunden.

## 5. Bewertung

P26 ist funktional vollständig und innerhalb der definierten Datenschutz- und
Sicherheitsgrenzen umgesetzt. Es wurden keine echten externen Integrationen,
Nachrichtenversände, Zugangsdatenerhebungen, automatischen Maßnahmen gegen
Personen oder KI-Provider aufgerufen oder vorgetäuscht. Offen bleibt
ausschließlich, dass Push und Pull Request ohne Git-Remote und ohne `gh` nicht
möglich sind; der lokale Commit wird auf dem P26-Branch dokumentiert.


---

## Nachtrag 2026-11-29 – GitHub-Veröffentlichung

Zum Zeitpunkt des ursprünglichen Berichts gab es in dieser Umgebung kein
Git-Remote und kein `gh`-CLI; Push und Pull Request waren nicht möglich.
Inzwischen ist GitHub CLI `2.23.0` installiert und als `Xonni-star` angemeldet;
`origin = https://github.com/Xonni-star/soc-platform.git`. Alle 27 lokalen
Branches wurden am 2026-11-29 dorthin gepusht. Es wurden **keine** Pull
Requests erstellt und **keine** Branches gemergt. `data/` und `.env` sind via
`.gitignore` ausgeschlossen; keine Secrets oder Datenbankdateien wurden
übertragen.

Der GitHub-Remote ist ausschließlich Quellcode-Verwaltung und keine
Fachintegration mit `SecurityOps Platform`. Details: `docs/P32_FINAL_REPORT.md`,
Abschnitt 8.
