# P32 – Test-Report

**Stand:** 2026-11-29 · **Branch:** `feature/p32-system-integration-production-readiness`
**Grundlage:** `FACTS.md`/`facts.json` und ein zusätzlicher vollständiger
Suite-Lauf auf dem P32-Branch (`/tmp/opencode/p32-full-suite.log`, Exit-Code 0).
P32 selbst umfasst ausschließlich Dokumentation, der dokumentierte Code blieb
unverändert. Alle Zeiten und Zahlen sind lokale Ergebnisse.

## 1. Vollständige Suite

| Ergebnis | Wert |
|---|---|
| Passed | **443** |
| Skipped | **1** |
| Warnings | **3** |
| Laufzeit (P31-Stand, aus `FACTS.md`) | **363,35 s** |
| Laufzeit (P32-Verifikation, 2026-11-29) | **305,58 s (0:05:05)** |

Beide Läufe ergaben dieselben Resultate: 443 passed, 1 skipped, 3 warnings.
Die dritte Warnung ist in der P32-Verifikation als
`StarletteDeprecationWarning` zu `httpx`/`starlette.testclient` attributiert.
- Der damalige Skip war der optionale Demo-Readonly-Benutzer in
  `tests/test_phase30.py`; 2026-11-30 durch echten API-Test ersetzt.
- **P30-Suite (historisch):** 18 passed, 1 skipped. **P31-Suite:** 19 passed.
- **Final 2026-11-30:** `551 passed, 1 warning in 700.47s`, kein Skip; die
  doppelten OpenAPI-IDs sind behoben, 1251/1251 IDs eindeutig. Verbleibend ist
  nur die `StarletteDeprecationWarning`.
- Die AST-Zählung ergibt **395 Testfunktionen** in 27 Testdateien; durch
  Parametrisierung ergeben sich 443 Testfälle. Die höheren Fallzahlen der
  P30/P31-Suiten gegenüber den jeweiligen 16 Testfunktionen erklären sich
  daraus ebenfalls.

## 2. Testfunktionen nach Datei (AST-Zählung)

| Datei | Funktionen | Datei | Funktionen |
|---|---:|---|---:|
| `test_api.py` | 8 | `test_phase4.py` | 7 |
| `test_phase2.py` | 6 | `test_phase5.py` | 10 |
| `test_phase3.py` | 11 | `test_phase6.py` | 13 |
| `test_phase11.py` | 19 | `test_phase12.py` | 12 |
| `test_phase13.py` | 10 | `test_phase14.py` | 14 |
| `test_phase15.py` | 19 | `test_phase16.py` | 15 |
| `test_phase17.py` | 18 | `test_phase18.py` | 17 |
| `test_phase19.py` | 19 | `test_phase20.py` | 14 |
| `test_phase21.py` | 13 | `test_phase22.py` | 31 |
| `test_phase24.py` | 26 | `test_phase25.py` | 16 |
| `test_phase26.py` | 22 | `test_phase27.py` | 26 |
| `test_phase30.py` | 16 | `test_phase31.py` | 16 |
| `test_pipeline.py` | 4 | `test_regressions.py` | 9 |
| `test_security.py` | 4 | **Summe** | **395** |

## 3. Marker und Abdeckungslücken

Deklarierte Marker: `phase5`, `phase6`, `phase7`, `phase8`, `phase9`,
`phase10`, `phase11`, `phase12`, `phase13`, `phase14`, `phase15`, `phase16`,
`phase17`, `phase18`, `phase19`, `phase20`, `phase21`, `phase22`, `phase24`,
`phase25`, `phase26`, `phase27`, `phase30`, `phase31`.

- **Nachtrag:** `phase7`–`phase10` haben jetzt eigene Testdateien
  (`tests/test_phase7.py` bis `test_phase10.py`) mit 12/11/13/11 Tests. P9 bleibt
  zusätzlich über P4/P5 abgedeckt.
- **Nachtrag:** `tests/test_phase23.py` (13), `tests/test_phase28.py` (23) und
  `tests/test_phase29.py` (24) sind vorhanden. P28/P29 sind dokumentierte
  Neuspezifikationen; die alten Aussagen galten nur zum P32-Erstellungsstand.
- Die 3 Warnungen sind: zwei `UserWarning`s zu doppelten Operation-IDs in
  `soc/routers/intelligence.py` und `soc/routers/governance.py` (funktional
  ohne 4xx/5xx, aber aufräumen) sowie eine `StarletteDeprecationWarning` zu
  `httpx`/`starlette.testclient` beim Import von `TestClient`. Die
  P31-Faktenbasis benannte die dritte Warnung nicht; die P32-Verifikation
  liefert die Attribution aus dem Suite-Log.

## 4. Behobene Flakiness

Zwei Ursachen wurden während P30 behoben:

1. Der P27-Schemaassert prüfte `>= 27` statt `== 27`.
2. Der Ingestion-Test prüft nun das sichtbare Event statt nur das Ergebnis von
   `process_batch()`.

## 5. Browserprüfungen (lokal, isoliert)

| Prüfung | Views | Konsolenfehler | API-Anfragen | 4xx/5xx |
|---|---:|---:|---:|---:|
| P30, Port 8445 | 24/24 | 0 | 108 `/api/secmetrics` | 0 |
| P31, Port 8448 | 24/24 | 0 | 59 P31-API-Anfragen | 0 |
| P27 | 21/21 | 0 | 76 `/api/patch-operations` | 0 |

Dies sind lokale Isoliertests der Views, keine Produktivüberwachung. Sie
belegen keine Verfügbarkeitsziele und keine Lastfähigkeit.

## 6. Einordnung

Die Suite war zum P32-Stand vollständig grün bis auf einen optionalen Skip und
drei dokumentierte Warnungen. **Nachtrag:** Die fehlenden Testsuiten für
P7–P10/P23/P28/P29 sind nachgeholt. Final 2026-11-30: `551 passed, 1 warning in
700.47s`, kein Skip; Details in `SOC_OPEN_PHASES_COMPLETION_REPORT.md`. Auf dem
P32-Branch bestätigte der erneute Lauf 443 passed, 1 skipped, 3 warnings. P32
selbst enthält keine eigenen Testfunktionen und keine Codeänderungen.
