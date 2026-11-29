# P29 Supply Chain Risk – Testbericht

**Status:** durchgeführt. Tests: `tests/test_phase29.py`, Marker `phase29`,
isoliertes `SOC_DATA_DIR` aus `tests/conftest.py`. Es gibt keine reinen
Datei-Existenz- oder 200-only-Tests: jeder Test prüft echte HTTP-Antworten,
Datenbankzustände, Byte-Inhalte oder Regex-Verträge.

> **Nachtrag 2026-11-30:** Die damaligen drei Warnungen und der Demo-Skip sind
> im finalen Integrationsstand behoben bzw. reduziert; Final: `551 passed, 1 warning in 700.47s`, kein Skip.

## 1. Gezielter Lauf

Befehl:

```
python -m pytest -m phase29 -q
```

Ergebnis: **24 passed, 467 deselected, 3 warnings in 30.14s**.

Die drei Warnungen sind vorbestehende FastAPI-Warnungen zu doppelten
Operation-IDs in `soc/routers/intelligence.py` und `soc/routers/governance.py`.
Sie wurden nicht maskiert und stammen nicht aus P29.

## 2. Testfälle im Detail

| Test | Was wirklich geprüft wird |
|---|---|
| `test_schema_exactly_43_p29_tables_and_idempotent` | exakt 43 Tabellen in Code, DDL und SQLite; jeder Tabelle Indizes, FKs nur auf `p29_*`; `SCHEMA_VERSION=29`; `SCHEMA28`/`SCHEMA29` unberührt; zweite `init_db()` ändert keine Zeilen |
| `test_permissions_rbac_and_hard_flags` | exakt 21 `supply.*`-Rechte; Admin alle; `read_only` nur `supply.view`; `soc_manager` ohne `supply.settings.manage`; `auditor` nur View+Export; sechs Flags hart `False` |
| `test_openapi_exact_55_paths` | OpenAPI-Pfade == exakt die 55 spezifizierten Suffixe unter `/api/supply-chain-risk` |
| `test_frontend_24_views_navigation_and_real_api_calls` | 24 View-IDs/Titel in JS == Service; 24 `data-view`-Links in HTML; `P29_SPECS`, `VIEWS[id]`, `VIEW_ACCESS`, Filter-/Detail-/Export-/Fehler-/Lade-Marker; P28-Navigation vorhanden |
| `test_all_read_endpoints_return_200` | alle 36 lesenden Pfade liefern echte JSON-Antworten |
| `test_report_catalog_and_11_types` | 11 eindeutige Berichtstypen in API und Service |
| `test_report_export_headers_bytes_and_audit` | JSON/CSV/PDF mit echtem `Content-Type`, `X-Report-Uid`, `Content-Disposition`, >100 Bytes, typischen Inhalten (`rows`, `missing`, CSV-Spalten, `%PDF`) und wachsendem `p29_export_audit` |
| `test_strict_models_and_invalid_inputs` | 400 für unbekannten Berichtstyp/Format/Leerbegründung/Tabelle/Query, 422 für `extra='forbid'`, 404 für fehlende UID, 400 für ungültigen Parent-FK |
| `test_read_only_permissions_forbidden` | echter `read_only`-Login; GET erlaubt; acht Mutationen werden mit 401/403 abgewiesen |
| `test_missing_data_never_positive` | `supply_chain_context` = `None`/`missing`/`0` in API und DB; alle `missing`-Metriken konsistent; sechs harte Grenzen `false` |
| `test_connectors_prepared_unverified` | Connector `prepared_unverified`, `enabled=0`, `verified=0`, `network_calls=0`, `credential_ref` redaktiert; lokaler Test `checked=false`, `result='not_verified'` |
| `test_local_import_redacts_secrets` | importiertes Klartextsecret erscheint in keiner Antwort und in keiner Textspalte irgendeiner P29-Tabelle |
| `test_entity_crud_audit_and_detail` | Anlegen, Kindabruf, Update, 404; DB-Zustand; `audit_log` und `p29_audit` enthalten `supply_entity_created`/`supply_entity_updated` |
| `test_flag_settings_hard_locked` | gesperrte und unbekannte Settings → 400; sechs Flag-Zeilen `locked=1`, `value_text='False'` |
| `test_posture_is_local_deterministic` | zwei Bewertungen desselben lokalen Bestands liefern identischen Wert; `measured`, `data_available=1`, `local_deterministic_v1`; Historie wächst |
| `test_recalculation_creates_versioned_snapshot` | Snapshot und zehn Datenpunkte; alle Werte konsistent `missing`/`measured` mit passendem `data_available` |
| `test_local_analysis_deterministic_and_injection_blocked` | lokale Analyse mit Modus/Quellen/Unsicherheiten; Prompt-Injection → 400, Audit-Eintrag, kein Analyse-Datensatz |
| `test_approval_flow_documents_without_auto_change` | Freigabe dokumentiert `automatic_change=false` und `automatic_sanction=false`; Doppelfreigabe → 400 |
| `test_reads_do_not_invent_entities` | fünf Lesepfade erzeugen keine neuen Entitäten (Zähler unverändert) |
| `test_report_rows_reflect_local_documents` | Bericht enthält lokal angelegte Lieferanten und UID-Referenzen; `meta.sources` und `missing`-Hinweis korrekt |
| `test_foreign_uid_references_do_not_write_foreign_tables` | P18/P19-UID-Referenzen ändern `assets`, `identities`, `risk_assessments`, `control_assessments` nicht |
| `test_no_external_integration_or_foreign_writes` | keine Netzwerk-/HTTP-Bibliotheken in Service/Router/Frontend; alle flags vorhanden; SQL-Schreibzugriffe nur `p29_*` plus zentrale Audit-Tabellen; `extra='forbid'` |

(Parametrisiert: `test_report_export_headers_bytes_and_audit` läuft dreimal für
`json`, `csv`, `pdf`; damit 24 Testfälle insgesamt.)

## 3. Vollständige Suite

Befehl:

```
python -m pytest -q
```

Ergebnis: **490 passed, 1 skipped, 3 warnings in 582.16s (0:09:42)**.
Baseline vor P29: `466 passed, 1 skipped, 3 warnings in 550.85s`. Der
Zuwachs um exakt 24 Tests entspricht dem P29-Block; es gibt keine Regression.
Der einzige Skip ist der vorbestehende Demo-Readonly-Test in
`tests/test_phase30.py:256`. Die drei Warnungen entsprechen denen aus dem
gezielten Lauf (Starlette-Deprecation sowie die beiden bekannten doppelten
Operation-IDs) und wurden nicht maskiert.

## 4. Bewertung

- Alle P29-Zielzahlen sind aus Code, Datenbank, OpenAPI und Frontend
  nachgewiesen: 43 Tabellen, 24 Views, 55 Pfade, 21 Rechte, 11 Berichtstypen,
  sechs harte Flags.
- Fehlerfälle, RBAC, Redaktion, Missing-Semantik, Audit und echte
  Export-Bytes sind gegen die laufende Anwendung geprüft, nicht nur gegen Dateien.
- Es wurden keine bestehenden Tests oder geschützten Dateien verändert.
