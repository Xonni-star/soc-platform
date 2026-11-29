# P15 – Implementierungsbericht

## Umgesetzte Dateien

| Datei | Änderung |
|---|---|
| `soc/db.py` | `SCHEMA_VERSION = 15`, `SCHEMA15`, `init_db()`-Aufruf, `_seed_quality()` |
| `soc/config.py` | Cache-, Zeitfenster-, Limit-, Timeout-, Output- und History-Grenzwerte |
| `soc/iam_catalog.py` | 11 `quality.*`-Berechtigungen, Rollenbündel, Critical-Permissions |
| `soc/quality.py` | Neuer Service mit Dashboard, Runner, Reviews, SLO, Issue/RCA/Improvement/Change, Reports, Settings, Audit |
| `soc/routers/quality.py` | Neuer `/api/quality`-Router mit RBAC und strikter Validierung |
| `soc/app.py` | Router-Registrierung, WebSocket-Berechtigung `quality` |
| `static/index.html` | `SOC QUALITY ASSURANCE` mit 17 Navigationseinträgen |
| `static/js/app.js` | 17 Views, Render-Helfer, Klick-/Submit-Delegation |
| `static/css/soc.css` | `.grid.four`, Qualitäts-Balken, Formular- und Detailstile |
| `pytest.ini` | Marker `phase15` |
| `tests/test_phase15.py` | 19 isolierte Phase-15-Tests |

## Wesentliche Entscheidungen

- Keine neue Detection-Engine, kein neues SIEM, kein zweites Audit-System: P15 aggregiert und bewertet bestehende Daten.
- Issues, RCAs, Maßnahmen und Changes sind nachvollziehbar verkettet; alle Mutationen benötigen eine Begründung und erzeugen Audit-Einträge.
- Report-Inhalte werden als BLOB persistiert, damit ein Download exakt dem gespeicherten Bericht entspricht.
- Die Testprofile sind eine Allowlist; `shell=True`, freie Argumente und Produktivdatenpfade sind ausgeschlossen.
- Read-only-Rollen dürfen lesen, aber keine Qualitätsdaten verändern oder Tests starten.

## Reales Testergebnis

- `pytest -q -p no:warnings -m phase15`: **19 passed**
- `pytest -q -p no:warnings`: **153 passed**
- `esprima.parseScript(static/js/app.js)`: Syntax gültig
- Python-Byte-Compile aller geänderten Module: erfolgreich

Die Produktivdatenbank `data/soc.sqlite3` blieb unverändert; Referenz: `/tmp/opencode/p15-data-baseline.txt`.
