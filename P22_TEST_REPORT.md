# P22 – Testbericht

## Durchführung
Alle Tests laufen mit `.venv/bin/python -m pytest` und isoliertem `SOC_DATA_DIR` aus
`tests/conftest.py`. Die produktive Datenbank `data/soc.sqlite3` wird nicht verändert.

| Lauf | Ergebnis |
|---|---|
| `.venv/bin/python -m pytest -m phase22 -q` | 15 passed |
| `.venv/bin/python -m pytest -q` | 264 passed |
| `.venv/bin/python -m py_compile soc/cloud_intel.py soc/routers/cloud.py soc/db.py soc/app.py soc/config.py soc/iam_catalog.py` | erfolgreich |
| `esprima.parseScript(static/js/app.js)` über den Phase-22-Test | erfolgreich |
| `git diff --check` | erfolgreich |
| SHA-256 `data/soc.sqlite3` | unverändert |

## Abdeckung
- Schema 22 additiv und idempotent; 22 `p22_*`-Tabellen; gesperrte Defaults; P4-Regel
  `p22-cloud-high`.
- 21 Views und Navigationseinträge; gültige JavaScript-Syntax; strikte Submit-ID-Guards.
- 28 API-Pfade in OpenAPI; keine Fetch-, Scan-, Connect-, Apply- oder Execute-Pfade.
- Authentifizierungspflicht auf allen Cloud-Endpunkten; `read_only` kann nur lesen.
- serverseitiges RBAC für Import, Connector, Analyse, Response, Freigabe und Einstellungen.
- Connector bleibt `prepared_unverified`, `enabled=0`, `verified=0`; Credential-Referenz
  wird redigiert.
- lokaler Inventarimport ohne Netzwerk-/Executionspfade; Redaction von Geheimnissen in
  Ressourcen, Konfigurationen, Berichten und Audit.
- echte P4-Regelausführung, Alerts und SOAR-Ausführung bei hohen Risiken.
- Korrelation mit echten lokalen Datensätzen aus P7, P8, P11, P12, P18 und P19.
- Finding-Lebenszyklus mit Begründungspflicht.
- Dry-Run-Response mit Selbstablehnung, Doppelablehnung und zwei unabhängigen Genehmigern.
- JSON-/CSV-Export als echter Download; Deduplizierung identischer Inventare.
- Grenzwerte änderbar; gesperrte externe Zugriffe nicht änderbar.
- Rekorrelation vorhandener Ressourcen.

## Nicht testbar ohne externe Systeme
Es gibt keine verifizierten AWS-, Azure- oder GCP-Zugänge, keine echten Cloud-APIs und keine
produktiven Cloud-Änderungen. Die Tests verwenden ausschließlich lokale, syntaktisch
kontrollierte Inventardokumente und vorhandene SOC-Datensätze.
