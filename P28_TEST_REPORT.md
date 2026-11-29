# P28-Testbericht – Security Architecture Center

> **Nachtrag 2026-11-30:** Die hier dokumentierten Warnungen und der Skip
> betreffen den P28-Erstellungsstand. Nach der Gesamtintegration wurden die
> doppelten OpenAPI-IDs und der Demo-Skip behoben; Final: `551 passed, 1 warning in 700.47s`.

## 1. Umfang und Isolation

Getestet wurde der Branch
`feature/p28-original-phase-implementation` auf Basis von `5846b0d`. Alle Tests
laufen im isolierten `SOC_DATA_DIR` aus `tests/conftest.py`. Die
Produktivdatenbank wird von den Tests nicht benötigt. Der Marker `phase28`
wurde in `pytest.ini` ergänzt.

## 2. Verbindliche Zähler

| Prüfung | Ergebnis |
|---|---:|
| `SCHEMA_VERSION` | 29 |
| `p28_*`-Tabellen | 43 |
| `archsec.*`-Rechte | 21 |
| Pfade unter `/api/security-architecture` in OpenAPI | 55 |
| Views in Navigation und `P28_SPECS` | 24 |
| Berichtstypen | 11 |
| Hart deaktivierte Flags | 6 |

## 3. Phasensuite

`pytest -m phase28 -q`: **23 passed, 444 deselected, 3 warnings in 31.64s**.

Abgedeckt sind:

- exaktes Schema mit 43 Tabellen, Indizes, FKs und Idempotenz bei erneutem
  `init_db()`;
- 21 Rechte inklusive `read_only` (nur `view`), `auditor` (view+export),
  `soc_manager` (20 Rechte ohne `archsec.policy.manage`) und `admin` (alle);
- exakt 55 OpenAPI-Pfade und 40 lesende Endpunkte mit HTTP 200;
- 11 Berichtstypen und vier Exportformate (`json`, `csv`, `xlsx`, `pdf`) mit
  echten Bytes, `X-Report-Uid`, `Content-Disposition` und `p28_export_audit`;
- strikte Request-Modelle (`extra='forbid'`), Begründungspflicht, ungültige
  Typen/Formate/Limits, 404-Fälle und 403 für Read-only-Mutationen;
- `prepared_unverified`-Connectoren ohne Netzwerkzugriff, Test/Retry ohne
  Verbindung;
- lokale Redaction bei `sources/import` (kein Klartext-Secret in `p28_*`);
- Entitäts-CRUD mit FKs, Detailpfaden und `audit_log`/`p28_audit`-Einträgen;
- hart gesperrte Flags und abgelehnte Flag-Updates;
- deterministische Posture (`local_deterministic_v1`) mit zwei identischen
  Bewertungen und Historie;
- versionierte Snapshots mit zehn Datenpunkten;
- lokale Analyse mit Injection-Block und Audit;
- Freigaben ohne automatische Änderung und ohne Doppelentscheidung;
- schreibfreie Lesepfade für Reviews/Evidenzen (keine erfundenen Fakten);
- `missing`-Semantik (`value=None`, `value_kind='missing'`,
  `data_available=0`) und harte Integrationsgrenzen;
- statisches Verbot von Netzwerkmarkern und Fremdschreibzugriffen.

## 4. Vollständige Suite

`pytest -q`: **466 passed, 1 skipped, 3 warnings in 550.85s (0:09:10)**.

Der einzige Skip ist der optionale Demo-Readonly-Benutzer aus
`tests/test_phase30.py:256`: „Demo-Readonly-Benutzer ist in dieser Umgebung
nicht aktiv“. Die Suite lief ausschließlich gegen die isolierte Testdatenbank.

## 5. Warnungen

Es sind drei Warnungen gemeldet, alle aus bestehendem Framework-/Router-Code:

1. `StarletteDeprecationWarning`: `httpx` mit `starlette.testclient` ist
   veraltet; `httpx2` wird empfohlen (`fastapi/testclient.py:1`).
2. `UserWarning`: doppelte Operation ID
   `export_report_api_intelligence_reports_export_get` in
   `soc/routers/intelligence.py`.
3. `UserWarning`: doppelte Operation ID
   `export_report_api_governance_reports_export_get` in
   `soc/routers/governance.py`.

P28 erzeugt keine eigenen Warnungen. Die beiden OpenAPI-Warnungen werden beim
Aufruf von `app.openapi()` sichtbar und betreffen ausschließlich ältere
Router; sie wurden nicht unterdrückt und nicht durch P28 verursacht.

## 6. Statische Prüfungen

| Prüfung | Ergebnis |
|---|---|
| `python -m py_compile` für alle geänderten Python-Dateien | erfolgreich |
| ESPrima-Parse von `static/js/app.js` | erfolgreich |
| `git diff --check` | keine Findings |

## 7. Nicht durchgeführt

Eine interaktive Browserprüfung mit Konsolen-/Netzwerkzählung wurde in diesem
Arbeitsschritt **nicht** durchgeführt. Die Frontend-Integration wurde statisch
über Navigation, View-Registry, API-Pfade, Export-Handler, Filter, Detail- und
Fehlerzustände geprüft; die API-Seite zusätzlich über echte HTTP-Tests.

## 8. Ergebnis

Alle 23 P28-Tests und alle 466 ausführbaren Tests der Gesamtsuite bestehen.
Es gibt keine neuen Fehler und keine neu eingeführten Warnungen.
