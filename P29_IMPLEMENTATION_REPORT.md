# P29 Supply Chain Risk – Implementierungsbericht

> **Einordnung:** P29 ist eine **ausdrückliche Neuspezifikation** auf dem Branch
> `feature/p29-original-phase-implementation` (Basis `6612375`). Es gibt keine
> historische P29-Planung und keine rekonstruierbare P29-Funktionalität. Die
> belegte Ausgangslage ist in `P29_SPECIFICATION.md:1-30` dokumentiert.

## 1. Status der Umsetzung

| Status | Umfang |
|---|---|
| **Implementiert** | Service, API, additive DB-Strukturen, RBAC, Frontend, Berichte, Exporte, Audit, lokale Risikobewertung, harte Grenzen |
| **Getestet** | 24 gezielte Tests (`-m phase29`) im isolierten `SOC_DATA_DIR`; Ergebnisse in `P29_TEST_REPORT.md` |
| **Vorbereitet** | UID-Referenzen auf P18/P19/P25/P27/P17/P11/P12, `prepared_unverified`-Connectoren, lokal deklarierte Komponentenlisten |
| **Simuliert** | Keine externen Systeme. Alle „Quellen“, Connectoren und Artefakte sind lokale Dokumentationen ohne Netzwerkwirkung. |
| **Nicht implementiert** | Externe Feeds, Signaturprüfung, Provenance-Verifikation, automatische Sanktionen, automatische Patch-Empfehlung, ausgehender Netzwerkzugriff, externe KI |

## 2. Realisierte Komponenten

### Service
`soc/supply.py` enthält die komplette lokale Domänenlogik:

- 43 `p29_*`-Entitätsspezifikationen (`soc/supply.py:81`),
- 24 View-IDs (`soc/supply.py:71`),
- 11 Berichtstypen (`soc/supply.py:56`),
- sechs hart deaktivierte Flags (`soc/supply.py:50`),
- auditierte Mutationen mit `actor()`, Client-IP und Begründung (`soc/supply.py:315`),
- hart deaktivierte Grenzen (`soc/supply.py:363`),
- deterministische lokale Risikobewertung (`soc/supply.py:831`),
- echte CSV-/PDF-/JSON-Exporte (`soc/supply.py:1077`).

Alle Eingaben werden von Steuerzeichen, E-Mail-/Telefonmustern und
Secret-Zuweisungen bereinigt. Fehlende Werte werden nie als erfolgreiche
Sicherheitslage ausgegeben: `value=None`, `value_kind='missing'`,
`data_available=0`.

### API
`soc/routers/supply_chain.py:21` registriert exakt **55** eindeutige Pfade unter
`/api/supply-chain-risk`. Lesende Pfade verlangen `supply.view`; schreibende
Pfade verlangen ein spezifisches `supply.*`-Recht und eine Begründung mit 1–500
Zeichen. Alle Pydantic-Modelle nutzen `extra='forbid'`
(`soc/routers/supply_chain.py:24`). Der Router ist in `soc/app.py:19` importiert
und in `soc/app.py:104` registriert.

### Datenbank
`soc/db.py` ergänzt ausschließlich additive Strukturen:

- `_P29_COMMON_COLUMNS` (`soc/db.py:7729`),
- `_P29_TABLE_SPECS` mit 43 Tabellen,UIDs, Indizes und FKs (`soc/db.py:7733`),
- `SCHEMA_P29` (`soc/db.py:7796`), ausgeführt in `init_db()` (`soc/db.py:7823`),
- idempotentes Seeding nur für Settings, Quellstatus, sechs Flags und
  `missing`-Metriken (`soc/db.py:7956`, Aufruf `soc/db.py:7953`).

`SCHEMA_VERSION` bleibt **29** (`soc/db.py:15`). Es gibt keine destruktive
Migration, keine Änderung an `SCHEMA28`/`SCHEMA29` und keine fremden Tabellen.

### RBAC
21 Rechte in `soc/iam_catalog.py:320` ff. `read_only` erhält ausschließlich
`supply.view` (`soc/iam_catalog.py:602`); `auditor` zusätzlich `supply.export`;
`admin` erhält alle Rechte. Alle Mutationen sind zusätzlich über
`CRITICAL_PERMISSIONS` (`soc/iam_catalog.py:606`) absicherbar.

### Frontend
24 Views in einer eigenen Navigationsgruppe „SUPPLY CHAIN RISK CENTER“:

- Navigation: `static/index.html:438` ff.,
- View-IDs und Titel: `static/js/app.js:1351` ff.,
- echte API-Spezifikationen: `static/js/app.js:18525` ff.,
- View-Registrierung: `static/js/app.js:18694` ff.,
- API-Basis: `static/js/app.js:18282`.

Jede View nutzt reale Endpunkte, Filter, Detailansichten, Lade-/Leer-/Fehlerzustände
und – wo vorhanden – Exportbuttons. Es gibt keine toten Buttons und keine
Veränderung an den P28-Views.

### Berichte und Exporte
Elf Berichtstypen liefern JSON, CSV und PDF über die vorhandenen Mechanismen
(`reportlab` für PDF, `StringIO` für CSV). Jeder Export erzeugt einen
`p29_reports`- und `p29_export_audit`-Eintrag sowie `X-Report-Uid`.

## 3. Bewusste Grenzen

- Kein Netzwerkzugriff, keine externen Provider, keine externe KI.
- Keine Ownership-Übernahme: P18/P19/P25/P27/P17/P11/P12 werden nur per UID
  referenziert.
- Keine Duplikate von P8-Schwachstellen oder P17-Artefakten.
- Keine automatischen destruktiven Aktionen; Freigaben dokumentieren nur.
- Die P30-Aussage „P29 unavailable“ (`soc/secmetrics.py:865-866`,
  `P30_FINAL_AUDIT.md:129`) bleibt bis zur zentralen Integrationsphase
  unverändert; sie wird nicht als historische Planung umgedeutet.
