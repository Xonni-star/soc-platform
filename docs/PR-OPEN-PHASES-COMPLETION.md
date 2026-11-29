# PR: Abschluss der offenen Phasen P7–P10, P23, P28 und P29

Basis: `main` (`6020e01`, Tree identisch mit `5846b0d`)  
Review-Branch: `integration/open-phases-completion`  
Datum: 2026-11-30

## Ziel

Die zuvor fehlenden Phasen vollständig prüfen, implementieren, testen, dokumentieren und kontrolliert integrieren. Kein Neubau bestehender P1–P32-Funktionen, keine Mockups, keine externen Live-Daten und keine destruktiven Aktionen.

## Änderungen

### Kontrollierte Integration

- P28 `6612375` → `025680f`
- P7–P10 `5db2130` → `3641779`
- P23 `974b084` → `5f8728e`
- P29 `7465bbb` → `edfdb17`
- Konflikte in `soc/app.py`, `soc/config.py`, `soc/db.py`, `soc/iam_catalog.py` manuell aufgelöst; alle Router, Flags, Rollen und Tabellen bleiben erhalten.

### Phasen

- **P7–P10:** echte Testdateien mit 12/11/13/11 Tests; `sync_feed()` auditiert Actor/IP.
- **P23:** `soc/netintel.py`, 57 Operationen, 36 Pfade, 21 `p23_*`-Tabellen, 12 Views, 7 Rechte, lokale deterministische Detektion, keine externen Scans/Firewall-Aktionen.
- **P28:** `soc/archsec.py`, 55 Pfade, 43 `p28_*`-Tabellen, 24 Views, 21 Rechte, 11 Berichte; dokumentierte Neuspezifikation.
- **P29:** `soc/supply.py`, 55 Pfade, 43 `p29_*`-Tabellen, 24 Views, 21 Rechte, 11 Berichte; dokumentierte Neuspezifikation.

### Statuskorrektur

- `soc/secmetrics.py` und `tests/test_phase30.py` verweisen auf reale lokale P28/P29-Posture-Tabellen statt auf `unavailable`.
- `soc/db.py` seedet P23/P28/P29-Quellen als lokal verfügbar; ohne Daten bleibt der Metrikwert `missing`.
- `README.md`, `docs/P32_*.md` und `P27/P30/P31_FINAL_AUDIT.md` enthalten klare Nachträge zum neuen Realstand.
- `SOC_OPEN_PHASES_COMPLETION_REPORT.md` dokumentiert alle 12 Pflichtabschnitte.

## Verifikation

- Gezielte Marker P7–P10/P23/P28/P29: `94 passed, 457 deselected, 3 warnings in 110.68s`.
- Gezielte Marker inklusive P30: `112 passed, 1 skipped, 438 deselected, 3 warnings in 120.27s`.
- Vollständige Integrationssuite: `550 passed, 1 skipped, 3 warnings in 662.09s` (Exit 0).
- `py_compile` aller `soc/*.py`, `soc/routers/*.py`, `tests/*.py`, `esprima.parseScript()` für `static/js/app.js` und `git diff --check`: erfolgreich.
- Isoliertes `SOC_DATA_DIR`; `SCHEMA_VERSION = 29`; 635 Tabellen; 1036 eindeutige OpenAPI-Pfade.

## Review-Hinweise

- P28/P29 sind keine Rekonstruktion historischer Inhalte. Nur Namen, `unavailable`-Status, P30-Seed-Zeilen und Metriken waren historisch belegt.
- Externe Feeds, Live-Discovery, externe KI, Signatur-/Provenance-Prüfung, automatische Sanktionen und Firewall-Änderungen sind hart deaktiviert.
- Keine interaktive Browserprüfung für P28/P29; JS-Syntax und echte API-Tests sind vorhanden.
- Bekannte Warnungen und der optionale Demo-Skip bleiben offen und sind nicht maskiert.
- Kein Force-Push, kein Reset, kein blinder Merge. PRs werden nur nach Verifikation erstellt.

## Status

PR #8 wurde am 2026-11-30 kontrolliert in `main` gemergt; Merge-Commit `97b9994`. PRs #4–#7 dokumentieren die einzelnen Phasen, bleiben bewusst offen und wurden nicht gemergt. Kein Force-Push, kein Reset. Der geprüfte Integrationsstand ist unverändert: `550 passed, 1 skipped, 3 warnings in 662.09s`.
