# P15 – Testbericht (tatsächliche Ergebnisse)

Umgebung: Python 3.11 (`.venv`), FastAPI/Starlette TestClient, isoliertes `SOC_DATA_DIR` aus `tests/conftest.py`. Produktivdaten unter `data/` wurden nicht verändert.

## Ausgeführte Prüfungen

| Prüfung | Ergebnis |
|---|---|
| `.venv/bin/python -m py_compile soc/app.py soc/quality.py soc/routers/quality.py tests/test_phase15.py` | erfolgreich |
| `.venv/bin/python -c "import esprima; esprima.parseScript(open('static/js/app.js').read())"` | `app.js syntax ok` |
| `.venv/bin/python -m pytest -q -p no:warnings -m phase15` | `19 passed, 134 deselected in 3.89s` |
| `.venv/bin/python -m pytest -q -p no:warnings` | `153 passed in 49.50s` |

## Inhalt der Phase-15-Tests

- Schema v15 idempotent, 12 Tabellen, BLOB-Spalte vorhanden.
- OpenAPI enthält alle Quality-Pfade inklusive Detail-, Cancel- und Download-Routen.
- Alle Quality-Endpunkte verlangen Authentifizierung.
- `read_only` darf lesen, aber nicht mutieren.
- Overview-Zähler stimmen mit echten Datenbankzählungen überein.
- Modulwerte behalten `unbekannt` samt Begründung.
- Testprofile sind feste Allowlist; Marker `PHASE15-*`, keine Custom-Args.
- Runner-Umgebung isoliert, KI aus, keine fremden Secrets.
- Ungültiges Profil wird mit 400 abgewiesen.
- Fake-Popen prüft exakte `python -m pytest`-Argumente, isoliertes `SOC_DATA_DIR`, fehlendes `shell=True`, echte Ausgabeparsung und Audit.
- Abbruch wird auditiert; Detection Review nutzt realen Alert.
- Issue-Lebenszyklus, IDOR-Schutz, RCA/Improvement/Change/SLO und Audit.
- Report wird mit persistiertem BLOB erzeugt und exakt heruntergeladen.
- `quality.ai.auto_apply = 1` und unbekannte Settings werden abgelehnt.
- Frontend-Registries: Navigation, 17 Views, Handler und CSS vorhanden.

## Nicht ausgeführt / nicht verifiziert

- Kein echter Aufruf eines externen KI-Providers.
- Kein Produktivdatenexport, keine echte Mail- oder Cloud-Integration.
- Kein Push/PR (kein `git remote`, `gh` nicht verfügbar).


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
