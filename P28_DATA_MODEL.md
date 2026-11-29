# P28 – Datenmodell (`p28_*`)

## 1. Additive, idempotente Struktur

P28 ergänzt die Datenbank ausschließlich um **43 neue Tabellen**. Alle werden
mit `CREATE TABLE IF NOT EXISTS` angelegt; es gibt keine `DROP`, `ALTER` mit
Datenverlust, keinen Reset und keine Migration bestehender Daten.
`SCHEMA_VERSION` bleibt **29**. Die Namen `SCHEMA28`/`SCHEMA29` gehören
weiterhin zu P30/P31 und wurden nicht verändert.

Das Schema wird in `soc/db.py` aus `_P28_TABLE_SPECS` und
`_P28_COMMON_COLUMNS` erzeugt. Jede Tabelle besitzt:

- `id INTEGER PRIMARY KEY AUTOINCREMENT`;
- eine stabile, eindeutige `*_uid`-Spalte;
- `parent_uid` mit FK, sofern eine übergeordnete P28-Entität existiert;
- gemeinsame Felder für Status, Kategorie, Werte und Missing-Semantik;
- Zeitstempel `created_at`, `updated_at`, Actor `created_by`, `reason`.
- Indizes auf UID und `parent_uid`.

Zentrale Schreibzugriffe des Service bleiben auf `p28_*` plus `audit_log`
(über `db.audit`) und `ai_injection_events` (bei blockierter Injection)
beschränkt. Fremdtabellen werden nicht beschrieben.

## 2. Tabellenübersicht (43)

| Tabelle | UID | FK (`parent_uid`) |
|---|---|---|
| `p28_settings` | `setting_uid` | – |
| `p28_audit` | `audit_uid` | – |
| `p28_sources` | `source_uid` | – |
| `p28_connectors` | `connector_uid` | – |
| `p28_connector_tests` | `test_uid` | `p28_connectors.connector_uid` |
| `p28_approvals` | `approval_uid` | – |
| `p28_references` | `reference_uid` | – |
| `p28_components` | `component_uid` | `p28_references.reference_uid` |
| `p28_component_links` | `link_uid` | `p28_components.component_uid` |
| `p28_trust_zones` | `zone_uid` | – |
| `p28_zone_boundaries` | `boundary_uid` | `p28_trust_zones.zone_uid` |
| `p28_boundary_controls` | `control_link_uid` | `p28_zone_boundaries.boundary_uid` |
| `p28_data_flows` | `flow_uid` | – |
| `p28_flow_steps` | `step_uid` | `p28_data_flows.flow_uid` |
| `p28_controls` | `control_uid` | – |
| `p28_control_mappings` | `mapping_uid` | `p28_controls.control_uid` |
| `p28_decisions` | `decision_uid` | – |
| `p28_decision_options` | `option_uid` | `p28_decisions.decision_uid` |
| `p28_reviews` | `review_uid` | – |
| `p28_review_schedule` | `schedule_uid` | `p28_reviews.review_uid` |
| `p28_review_findings` | `finding_uid` | `p28_reviews.review_uid` |
| `p28_exceptions` | `exception_uid` | – |
| `p28_exception_conditions` | `condition_uid` | `p28_exceptions.exception_uid` |
| `p28_architecture_risks` | `risk_uid` | – |
| `p28_risk_treatments` | `treatment_uid` | `p28_architecture_risks.risk_uid` |
| `p28_posture_scores` | `score_uid` | – |
| `p28_posture_history` | `history_uid` | `p28_posture_scores.score_uid` |
| `p28_evidence_refs` | `evidence_uid` | – |
| `p28_evidence_links` | `link_uid` | `p28_evidence_refs.evidence_uid` |
| `p28_changes` | `change_uid` | – |
| `p28_change_impacts` | `impact_uid` | `p28_changes.change_uid` |
| `p28_gaps` | `gap_uid` | – |
| `p28_objectives` | `objective_uid` | – |
| `p28_initiatives` | `initiative_uid` | `p28_objectives.objective_uid` |
| `p28_metrics` | `metric_uid` | – |
| `p28_data_points` | `point_uid` | – |
| `p28_snapshots` | `snapshot_uid` | – |
| `p28_baselines` | `baseline_uid` | – |
| `p28_analysis` | `analysis_uid` | – |
| `p28_flag_state` | `flag_uid` | – |
| `p28_notifications` | `notification_uid` | – |
| `p28_reports` | `report_uid` | – |
| `p28_export_audit` | `export_uid` | – |

## 3. Fachgruppen

| Gruppe | Tabellen | Zweck |
|---|---|---|
| Betrieb | `p28_settings`, `p28_audit`, `p28_flag_state` | auditierbare Konfiguration, Audit, harte Flags |
| Quellen | `p28_sources`, `p28_connectors`, `p28_connector_tests` | lokale Dokumentation und unverifizierte Connector-Vorbereitung |
| Freigaben | `p28_approvals` | dokumentierte Entscheidungen ohne automatische Wirkung |
| Architektur | `p28_references`, `p28_components`, `p28_component_links`, `p28_trust_zones`, `p28_zone_boundaries`, `p28_boundary_controls`, `p28_data_flows`, `p28_flow_steps` | Inventar, Zonen, Grenzen, Flüsse, UID-Referenzen |
| Steuerung | `p28_controls`, `p28_control_mappings`, `p28_decisions`, `p28_decision_options` | Controls und ADRs |
| Bewertung | `p28_reviews`, `p28_review_schedule`, `p28_review_findings`, `p28_exceptions`, `p28_exception_conditions`, `p28_architecture_risks`, `p28_risk_treatments` | Reviews, Ausnahmen, Risiken und Behandlungen |
| Posture/Evidenzen | `p28_posture_scores`, `p28_posture_history`, `p28_evidence_refs`, `p28_evidence_links` | lokale deterministische Bewertung und Evidenzreferenzen |
| Veränderung | `p28_changes`, `p28_change_impacts`, `p28_gaps` | Änderungshistorie und Lücken |
| Planung/Messung | `p28_objectives`, `p28_initiatives`, `p28_metrics`, `p28_data_points`, `p28_snapshots`, `p28_baselines`, `p28_analysis` | Ziele, versionierte Datenpunkte, lokale Analyse |
| Ausgabe | `p28_notifications`, `p28_reports`, `p28_export_audit` | Benachrichtigungen und auditierte Exporte |

## 4. Gemeinsame Wertesemantik

Für alle bewerteten Felder gilt:

- `value = NULL`, `value_kind = 'missing'`, `data_available = 0`, wenn keine
  lokale Dokumentation vorhanden ist;
- `data_quality = 'missing'` bzw. `'unknown'`, solange nichts dokumentiert ist;
- `sources` und `limitations` sind JSON-Arrays mit Modul-/Tabellenangaben;
- `details`, `old_values`, `new_values` und `snapshot` sind JSON-Objekte;
- niemals wird ein fehlender Wert als `0`, „ok“ oder gute Sicherheitslage
  ausgegeben.

`overview` liefert Zähler aus echten P28-Tabellen; `posture` ist `None`, solange
keine lokale Bewertung vorliegt. Nach `POST /posture/assess` wird ein
deterministischer Wert zwischen 0 und 100 gespeichert und historisiert.

## 5. Seed-Inhalte

`_seed_archsec(con)` ist idempotent und legt nur an:

- sechs Settings (`archsec.spec.max_bytes`, `archsec.max_items`,
  `archsec.report.max_rows`, `archsec.inline.max_chars`,
  `archsec.trend.window_days`, `archsec.posture.threshold`);
- sechs `p28_flag_state`-Einträge mit `locked=1`, `value_text='False'`;
- zwölf Quellstatus-Einträge, u. a. P18/P19/P22/P24/P11/P12/P8 als lokale
  UID-Referenzen und P28/externe Quellen als `unavailable`;
- 13 Metrikdefinitionen, alle anfänglich `value=None`, `value_kind='missing'`,
  `data_available=0`.

Es werden keine Komponenten, Zonen, Flüsse, Reviews, Evidenzen oder Bewertungen
erfunden. Ein zweiter `init_db()`-Lauf verändert keine Zählerstände.
