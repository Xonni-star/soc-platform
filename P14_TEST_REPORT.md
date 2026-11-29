# P14 – Testbericht

## Isolierung

Alle Tests nutzen das `SOC_DATA_DIR` aus `tests/conftest.py` (temporäres
Verzeichnis `/tmp/soc-pytest-*`). P14-Tests verwenden ausschließlich eindeutige
`PHASE14-*`-Marker. Produktive Daten unter `data/` wurden nicht verändert.

## Commands und echte Ergebnisse

1. Syntax:

   ```
   .venv/bin/python -m py_compile soc/command_center.py soc/routers/command.py \
     soc/app.py soc/db.py soc/iam_catalog.py soc/config.py tests/test_phase14.py
   ```

   Ergebnis: ohne Fehler.

2. JavaScript-Syntax:

   ```
   .venv/bin/python -c "import esprima,pathlib; esprima.parseScript(pathlib.Path('static/js/app.js').read_text())"
   ```

   Ergebnis: ohne Fehler.

3. P14-Teilmenge:

   ```
   .venv/bin/python -m pytest -q -p no:warnings -m phase14
   ```

   Ergebnis: **14 passed**.

4. Gesamtsuite:

   ```
   .venv/bin/python -m pytest -q -p no:warnings
   ```

   Ergebnis: **134 passed** (120 vor P14 + 14 neue P14-Tests).

5. API-Smoke-Test (isoliertes `SOC_DATA_DIR`, Admin-Login): alle 14
   GET-Endpunkte lieferten HTTP 200. Schreibende Endpunkte für Status,
   Einstellungen, Analystenstatus, Verfügbarkeit, Teams, Aufgaben,
   Eskalationsregeln, Benachrichtigungsrouten/-versand, Schichten und
   Besetzung lieferten HTTP 200; ungültige Kanalwerte wurden mit HTTP 400
   abgewiesen.

## Abdeckung der P14-Tests

- Schema v14 idempotent, neue Tabellen, Migrationsspalten, Indizes.
- OpenAPI enthält alle Command-Pfade.
- Authentifizierung: alle GETs ohne/ungültigen Token → 401/403.
- `read_only` darf lesen, aber keine Command-Mutation ausführen.
- Dashboard/Wall/Analytics: echte Zähler, Filter, Pagination,
  `last_updated_at`, `stale`, `unbekannt` bei fehlenden Zeitpunkten.
- Status und Einstellungen: Audit mit `old`/`new`/Grund, Mass Assignment 400.
- Analysten: Status, Verfügbarkeit, unbekannte ID 404, Nicht-SOC-ID 400.
- Aufgaben: Abhängigkeiten, Zyklus- und Incident-Grenze, Abschluss erst nach
  erledigten Voraussetzungen, Mass Assignment 400.
- Eskalation: Simulation ohne Speicherung, Zyklus/Selbstreferenz/Grenzwerte
  400, Toggle und Audit.
- Benachrichtigungen: Rollenrouten, Duplikat 400, ungültiger Kanal 400,
  Versand an echte Rollenmitglieder, Audit.
- Schichten: Planungsfenster, Besetzung, Übergabe nur durch zugeordnete
  Personen, Bestätigung nur durch Empfänger, Audit.
- Infrastruktur: Health und verifizierte Integrationen ohne erfundene Komponenten.
- Frontend-Verdrahtung: 11 Views, alle Navigationslinks, Endpunkt-Aufrufe,
  Debounce, WS-Signal, Vollbild und CSS-Klassen.

## Zusätzliche Härtung

Während der P14-Tests fiel eine zeitfensterabhängige Flakiness im bestehenden
MFA-Replay-Test auf. Die Replay-Prüfung verwendet jetzt den tatsächlich
bestätigten TOTP-Zeitschritt statt der aktuellen Uhrzeit. Der vorherige Test
konnte einen Code am Ende seines Fensters im nächsten Fenster erneut
akzeptieren. Die Änderung ist in `soc/security.py` und
`soc/routers/auth.py` dokumentiert und durch die vollständige Suite gedeckt.
