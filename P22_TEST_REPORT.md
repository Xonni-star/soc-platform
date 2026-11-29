# P22 – Testbericht

## Durchführung

Alle Tests laufen mit `.venv/bin/python -m pytest` und isoliertem `SOC_DATA_DIR` aus
`tests/conftest.py`. Die produktive Datenbank `data/soc.sqlite3` wird nicht verändert.
Es gibt keine echten Cloud-Konten; verwendet werden ausschließlich lokale, syntaktisch
kontrollierte Inventardokumente und bereits vorhandene SOC-Datensätze.

| Lauf | Ergebnis |
|---|---|
| `.venv/bin/python -m pytest -m phase22 -q` | 33 passed |
| `.venv/bin/python -m pytest -q` | 282 passed |
| `.venv/bin/python -m py_compile soc/*.py soc/routers/*.py` | erfolgreich |
| `esprima.parseScript(static/js/app.js)` über den Phase-22-Test | erfolgreich |
| `git diff --check` | erfolgreich |
| SHA-256 `data/soc.sqlite3` | unverändert |

## E2E-Abdeckung

- Schema 23 additiv und idempotent; 51 `p22_*`-Tabellen; 3 Provider, 22 CSPM-Regeln,
  gesperrte Defaults und die P4-Regel `p22-cloud-high`.
- Exakt 21 Navigationseinträge und echte View-Handler; gültige JavaScript-Syntax.
- 64 OpenAPI-Pfade / 72 Operationen; keine Fetch-, Scan-, Connect-, Apply-, Execute- oder
  Verify-Pfade.
- Authentifizierungspflicht auf allen Cloud-Endpunkten; `read_only` kann nur lesen und erhält
  bei allen getesteten Mutationen HTTP 403.
- Serverseitiges RBAC für Import, CSPM, Remediation, Investigation, Connector-Test/Retry,
  STIX, KI, Berichte, Response und Einstellungen.
- Vollständiger lokaler Workflow: Import → Korrelation → CSPM → Finding → Remediation →
  Investigation → Bericht → Audit.
- Connector bleibt `prepared_unverified`, `enabled=0`, `verified=0`; Credential-Referenz
  wird redigiert; lokale Tests und Retry erzeugen keine Cloud-API-Aufrufe.
- Container, Images, Kubernetes, Workloads und Aktivität werden aus lokalen Inventaren
  normalisiert und in den passenden Ansichten nachgewiesen.

## Sicherheitsabdeckung

- Keine Netzwerk-, Shell-, Fetch-, Eval- oder Exec-Pfade im P22-Dienst (Quelltextprüfung).
- Redaction von Geheimnissen in Ressourcen, Konfigurationen, Berichten, Logs und Audit.
- Echte P4-Regelausführung, Alerts und SOAR-Auswertung bei hohen Risiken.
- Korrelation mit echten lokalen Datensätzen aus P6, P7, P8, P11, P12, P18 und P19.
- Finding-Lebenszyklus mit Begründungspflicht.
- Dry-Run-Response mit Selbstablehnung, Doppelablehnung und zwei unabhängigen Genehmigern;
  Endzustand `approved_manual` ohne produktive Änderung.
- Prompt-Injection wird blockiert (HTTP 400), persistiert und auditiert, obwohl die Anfrage
  abgelehnt wird.
- Berichtskatalog mit 15 Typen und echten Downloads in JSON, CSV und PDF inklusive Metadaten.
- Grenzwerte sind änderbar; gesperrte externe Zugriffe sind nicht änderbar.
- Deduplizierung identischer Inventare und getestete UID-Eindeutigkeit bei mehreren Ressourcen.

## Performanceabdeckung

Ein lokales Inventar mit 200 Ressourcen wird importiert; Import und die Kernansichten
(`/resources`, `/cspm/results`, `/overview`, `/findings`, `/reports/catalog`) liegen jeweils
unter 20 Sekunden. Es werden keine externen Systeme kontaktiert.

## Nicht testbar ohne externe Systeme

Es gibt keine verifizierten AWS-, Azure- oder GCP-Zugänge, keine echten Cloud-APIs, keine
TAXII-Server und keine produktiven Cloud-Änderungen. Provider-Quota, Rate-Limit und
Berechtigungsfehler bleiben deshalb `nicht abgefragt` bzw. `unbekannt` und sind als bekannte
Einschränkung im Abschlussaudit dokumentiert.

## Früher festgestellte und behobene Fehler

Während der Entwicklung wurden UID-Kollisionen bei Connector-Sync/-Health/-Test, eine
Variablenüberschattung bei der Analyse mehrerer Ressourcen, die Medientyp-Zuordnung im
Berichtsendpunkt, ein falsches Feld im KI-Analysten, eine fehlende Health-Gesamtzahl und der
Rollback des Injection-Audits bei HTTP-Ablehnung behoben. Alle Punkte sind erneut getestet.
