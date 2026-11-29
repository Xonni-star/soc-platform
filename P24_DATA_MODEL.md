# P24 – Datenmodell

Schema 24 ist additiv zu Schema 23. Es wurden keine vorhandenen Tabellen geändert.
`init_db()` ist idempotent und legt 41 `p24_*`-Tabellen an.

## Tabellenübersicht (41)

### Inventar, Klassifizierung und Risiko

`p24_sources`, `p24_owners`, `p24_assets`, `p24_classifications`,
`p24_classification_rules`, `p24_findings`, `p24_reviews`, `p24_risk_assessments`,
`p24_discovery_events`, `p24_behavior_baselines`.

### Ereignisse und DLP

`p24_access_events`, `p24_transfer_events`, `p24_file_events`, `p24_db_servers`,
`p24_db_activities`, `p24_dlp_policies`, `p24_policy_versions`, `p24_policy_history`,
`p24_policy_exceptions`, `p24_dlp_events`, `p24_exfiltration_findings`,
`p24_insider_indicators`.

### Korrelation, Untersuchung und Beweise

`p24_ioc_links`, `p24_compliance_links`, `p24_identity_links`, `p24_event_links`,
`p24_incident_links`, `p24_investigations`, `p24_investigation_events`, `p24_evidence`.

### Connectoren, Response, KI und Berichte

`p24_connectors`, `p24_connector_tests`, `p24_connector_syncs`,
`p24_response_actions`, `p24_approvals`, `p24_ai_analyses`, `p24_reports`.

### Betrieb, Aufbewahrung und Audit

`p24_settings`, `p24_retention_policies`, `p24_retention_runs`, `p24_audit_events`.

## Seed

- 5 Klassifizierungen: public, internal, confidential, restricted, personal.
- 8 Klassifizierungsregeln für Metadaten und Feldnamen.
- 12 DLP-Policies im Testmodus; Aktionen `alert`, `review`, `log` ohne Blockierung.
- 1 P4-Regel `p24-data-high` für lokale P24-Ereignisse.
- Keine aktivierten oder verifizierten Connectoren.

## Gesperrte Einstellungen

Folgende Einstellungen können nicht über die API geändert werden:

- `data.discovery.fetch_enabled`
- `data.discovery.scan_enabled`
- `data.response.production_enabled`
- `data.ai.external_enabled`

Änderbare Grenzwerte sind unter anderem `data.spec.max_bytes`, `data.assets.max`,
`data.access.max`, `data.transfers.max`, `data.findings.max`, `data.risk.high`,
`data.report.max_rows`, `data.inline.max_chars` und `data.retention.days`.

## Audit

Jede Mutation schreibt in die zentrale `audit_log` und zusätzlich in
`p24_audit_events`. Das Detail-JSON enthält `ts`, `old`, `new` und `reason`;
die Tabelle zusätzlich `actor`, `action`, `object_uid` und `created_at`.
