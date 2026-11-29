# P29 Supply Chain Risk – Datenmodell

**Status:** implementiert und getestet. Quellen: `soc/db.py:7729-7796`,
`soc/supply.py:81`. Es gibt exakt **43** neue `p29_*`-Tabellen. Alle Strukturen
sind additiv, idempotent und verwenden `CREATE TABLE IF NOT EXISTS`.
`SCHEMA_VERSION` bleibt 29 (`soc/db.py:15`).

## 1. Gemeinsame Spalten

Jede Tabelle besitzt:

- `id INTEGER PRIMARY KEY AUTOINCREMENT` (intern),
- eine eindeutige `*_uid`-Spalte,
- `parent_uid` mit FK auf die jeweilige Elterntabelle (sofern definiert),
- gemeinsame Fachspalten aus `title`, `status`, `category`, `metric_uid`,
  `period_from`, `period_to`, `value`, `value_kind`, `data_available`,
  `data_quality`, `sources`, `limitations`, `model_version`, `source_module`,
  `source_ref`, `source_type`, `unit`, `reason`, `details`, `created_by`,
  `created_at`, `updated_at` sowie Lieferketten-spezifische Spalten wie
  `supplier_uid`, `component_uid`, `artifact_uid`, `hash_value`,
  `verification_status`, `identity_uid`, `risk_uid`, `incident_uid`,
  `review_uid`, `exception_uid`, `evidence_uid`, `change_uid`, `report_uid`.

Jede Tabelle hat additionally einen UID-Index und einen `parent_uid`-Index.
Alle FKs zeigen ausschließlich auf andere `p29_*`-Tabellen.

## 2. Vollständige Tabellelliste (43)

| Nr. | Tabelle | UID | Eltern-FK |
|---|---|---|---|
| 1 | `p29_settings` | `setting_uid` | – |
| 2 | `p29_audit` | `audit_uid` | – |
| 3 | `p29_sources` | `source_uid` | – |
| 4 | `p29_connectors` | `connector_uid` | – |
| 5 | `p29_connector_tests` | `test_uid` | `p29_connectors.connector_uid` |
| 6 | `p29_approvals` | `approval_uid` | – |
| 7 | `p29_references` | `reference_uid` | – |
| 8 | `p29_suppliers` | `supplier_uid` | – |
| 9 | `p29_supplier_assessments` | `assessment_uid` | `p29_suppliers.supplier_uid` |
| 10 | `p29_products` | `product_uid` | – |
| 11 | `p29_components` | `component_uid` | – |
| 12 | `p29_dependencies` | `dependency_uid` | – |
| 13 | `p29_artifacts` | `artifact_uid` | – |
| 14 | `p29_artifact_hashes` | `hash_uid` | `p29_artifacts.artifact_uid` |
| 15 | `p29_declarations` | `declaration_uid` | – |
| 16 | `p29_declaration_items` | `item_uid` | `p29_declarations.declaration_uid` |
| 17 | `p29_access_refs` | `access_uid` | – |
| 18 | `p29_risks` | `risk_uid` | – |
| 19 | `p29_risk_treatments` | `treatment_uid` | `p29_risks.risk_uid` |
| 20 | `p29_incidents` | `incident_uid` | – |
| 21 | `p29_incident_impacts` | `impact_uid` | `p29_incidents.incident_uid` |
| 22 | `p29_reviews` | `review_uid` | – |
| 23 | `p29_review_findings` | `finding_uid` | `p29_reviews.review_uid` |
| 24 | `p29_exceptions` | `exception_uid` | – |
| 25 | `p29_exception_conditions` | `condition_uid` | `p29_exceptions.exception_uid` |
| 26 | `p29_posture_scores` | `score_uid` | – |
| 27 | `p29_posture_history` | `history_uid` | `p29_posture_scores.score_uid` |
| 28 | `p29_evidence_refs` | `evidence_uid` | – |
| 29 | `p29_evidence_links` | `link_uid` | `p29_evidence_refs.evidence_uid` |
| 30 | `p29_changes` | `change_uid` | – |
| 31 | `p29_change_impacts` | `impact_uid` | `p29_changes.change_uid` |
| 32 | `p29_gaps` | `gap_uid` | – |
| 33 | `p29_objectives` | `objective_uid` | – |
| 34 | `p29_initiatives` | `initiative_uid` | `p29_objectives.objective_uid` |
| 35 | `p29_metrics` | `metric_uid` | – |
| 36 | `p29_data_points` | `point_uid` | – |
| 37 | `p29_snapshots` | `snapshot_uid` | – |
| 38 | `p29_baselines` | `baseline_uid` | – |
| 39 | `p29_analysis` | `analysis_uid` | – |
| 40 | `p29_flag_state` | `flag_uid` | – |
| 41 | `p29_notifications` | `notification_uid` | – |
| 42 | `p29_reports` | `report_uid` | – |
| 43 | `p29_export_audit` | `export_uid` | – |

## 3. Seed-Inhalt (vorbereitet, keine erfundenen Fakten)

`_seed_supply()` (`soc/db.py:7956`) legt idempotent an:

- sechs Einstellungen (`supply.spec.max_bytes`, `supply.max_items`,
  `supply.report.max_rows`, `supply.inline.max_chars`,
  `supply.trend.window_days`, `supply.risk.threshold`),
- eine Quelle `SUPPLY-SRC-P29` mit Status `unavailable`,
- sechs Flag-Zeilen mit `locked=1`, `value_text='False'`, `status='enforced'`,
- 13 `missing`-Metriken, darunter `supply_chain_context` mit `value=NULL`,
  `value_kind='missing'`, `data_available=0`.

Es werden **keine** Lieferanten, Produkte, Komponenten, Abhängigkeiten,
Artefakte, Hashwerte, Reviews, Evidenzen oder Risiken erfunden.

## 4. Missing-Semantik

Fehlende Daten werden nie als `0` oder „gesund“ interpretiert. Jede
Bewertung und jeder Bericht liefert:

```
value = None
value_kind = 'missing'
data_available = 0
```

Nur tatsächlich dokumentierte Fakten erzeugen `value_kind='measured'` und
`data_available=1`.

## 5. Fremdmodule

P29 schreibt nie in Tabellen anderer Phasen. Referenzen auf
P18/P19/P25/P27/P17/P11/P12 werden als reine Text-UIDs in `p29_references`,
`p29_access_refs`, `p29_components`, `p29_incident_impacts` und
`p29_evidence_links` dokumentiert. Es gibt keine Ownership-Übernahme und keine
Duplikate von P8-CVEs oder P17-Artefakten.
