# P21 – Testbericht

## Ausführung
```bash
.venv/bin/python -m pytest -m phase21 -q
.venv/bin/python -m pytest -q
.venv/bin/python -m py_compile soc/web_intel.py soc/routers/web.py soc/app.py soc/db.py soc/config.py soc/iam_catalog.py
.venv/bin/python -c "import esprima; esprima.parseScript(open('static/js/app.js').read())"
git diff --check
sha256sum data/soc.sqlite3
```

## Ergebnisse
| Prüfung | Ergebnis |
|---|---|
| `pytest -m phase21` | 13 passed |
| vollständige Testsuite | 249 passed |
| `py_compile` der geänderten Python-Dateien | erfolgreich |
| `esprima.parseScript(static/js/app.js)` | erfolgreich |
| `git diff --check` | erfolgreich |
| Produktivdatenbank unverändert | bestätigt |

## Abgedeckte P21-Tests
1. Schema 21 additiv und idempotent, 17 Tabellen, gesperrte Einstellungen, Seed-Regel.
2. Frontend: genau 16 Web-Views mit Navigation, TITLES, VIEW_ACCESS und CSS; gültiges JavaScript.
3. OpenAPI: 27 Pfade, keine Fetch-/Scan-/Proxy-/Execute-/WAF-Apply-Endpunkte, RBAC-Metadaten.
4. Authentifizierung auf allen Lese- und Schreibendpunkten.
5. `read_only` kann lesen, aber nicht mutieren.
6. Redaction, externe `$ref`, CORS-Wildcard und keine Klartextwerte in API/Audit.
7. Import mit echter P4-Detection, Alert und Auditkette inklusive SOAR-Auswertung.
8. Korrelation mit echten P7-IOC-, P8-Schwachstellen-, P18-CI- und P19-Identitätsdaten.
9. Finding-Lifecycle mit Begründungspflicht und alt/neu-Audit.
10. Response-Dry-Run mit Vier-Augen-Prinzip, Selbstablehnung, Duplikatablehnung und
    `approved_manual`.
11. JSON-/CSV-Bericht mit Begründung, Redaction und Dedup.
12. Einstellungsgrenzen und gesperrte externe Zugriffe.
13. Quellcode-Prüfung ohne Netzwerk-, Subprozess- oder dynamische Ausführungspfade.

## Isolierung
Alle Tests laufen mit `SOC_DATA_DIR` aus `tests/conftest.py`. Die produktive Datenbank
`data/soc.sqlite3` wird nicht geöffnet oder verändert. Es werden keine externen Dienste
kontaktiert.
