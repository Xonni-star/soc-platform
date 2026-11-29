# P20 – Testbericht

## Ausführung
```bash
.venv/bin/python -m pytest -m phase20 -q
.venv/bin/python -m pytest -q
.venv/bin/python -m py_compile soc/email_intel.py soc/routers/email.py soc/app.py soc/db.py
.venv/bin/python -c "import esprima; esprima.parseScript(open('static/js/app.js').read())"
```

## Ergebnisse
| Prüfung | Ergebnis |
|---|---|
| `pytest -m phase20` | 14 passed |
| vollständige Testsuite | 236 passed |
| `py_compile` der geänderten Python-Dateien | erfolgreich |
| `esprima.parseScript(static/js/app.js)` | erfolgreich |
| Produktivdatenbank unverändert | bestätigt |

## Abgedeckte P20-Tests
1. Schema 20 additiv und idempotent, 17 Tabellen, gesperrte Einstellungen.
2. Frontend: genau 22 Email-Views mit Navigation, TITLES, VIEW_ACCESS und CSS.
3. OpenAPI: 29 Pfade, keine Fetch-/Send-/Postfach-Endpunkte, RBAC-Metadaten.
4. Authentifizierung auf allen Lese- und Schreibendpunkten.
5. `read_only` kann lesen, aber nicht mutieren.
6. Sichere HTML-, Header-, URL- und Injection-Verarbeitung inklusive Redaction.
7. EML-Ingest mit echter P4-Detection, Alert und Auditkette.
8. IOC-Korrelation mit vorhandenen P7-Daten.
9. Identitäts- und Aktivitätskorrelation mit P3/P19 und lokalen Logins.
10. Kampagnenbildung aus zwei Nachrichten inklusive Statusänderung.
11. Finding-Lifecycle und Response-Dry-Run mit Freigabe und Ablehnung produktiver Aktion.
12. JSON-/CSV-Bericht mit Begründung, Redaction und Dedup.
13. Einstellungsgrenzen und gesperrte externe Zugriffe.
14. Quellcode-Prüfung ohne Netzwerk-, Subprozess- oder dynamische Ausführungspfade.

## Isolierung
Alle Tests laufen mit `SOC_DATA_DIR` aus `tests/conftest.py`. Die produktive Datenbank
`data/soc.sqlite3` wird nicht geöffnet oder verändert. Es werden keine externen Dienste
kontaktiert.
