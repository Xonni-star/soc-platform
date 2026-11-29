# P30 – KPI-Katalog, Formeln und Definitionen

Jede Kennzahl wird mit `metric_uid`, `definition`, `formula`, `source`, `measurement_period`,
`data_quality`, `value_kind`, `version`, `owner` und `audit_ref` gespeichert. Die Formeln
sind deterministisch und aus dem lokalen Datenstand nachvollziehbar.

## Operational (14 Kennzahlen)

| KPI | Formel | Quelle |
|---|---|---|
| events_ingested | COUNT(events WHERE ts >= from AND ts < to) | `events.ts` |
| events_per_hour | events_ingested / Stunden(Fenster) | `events.ts` |
| ingestion_latency_p95 | PERCENTILE(events.latency_ms, 0.95) | `events.latency_ms` |
| queue_depth | COUNT(raw_events WHERE processed_at IS NULL) | `raw_events.processed_at` |
| error_rate | COUNT(raw_events WHERE error != '') / COUNT(raw_events) | `raw_events.error` |
| duplicate_ratio | SUM(duplicate_count) / COUNT(raw_events) | `raw_events.duplicate_count` |
| source_availability | COUNT(data_sources WHERE last_success >= from) / COUNT(data_sources) | `data_sources` |
| collector_availability | COUNT(collectors WHERE last_contact >= from) / COUNT(collectors) | `collectors` |
| rule_evaluations | COUNT(rule_executions WHERE ts >= from) | `rule_executions` |
| enrichment_pending | COUNT(events WHERE enrichment_status='pending') | `events` |
| dead_letter_count | COUNT(queue entries WHERE status='dead') | Queue-Tabellen |
| worker_lag_seconds | now − MAX(worker_state.heartbeat) | `worker_state` |
| normalization_rate | COUNT(events WHERE normalized_json != '') / COUNT(events) | `events` |
| active_sources | COUNT(data_sources WHERE status IN ('connected','active')) | `data_sources` |

## Incident Response (10)

- `MTTD` = AVG(`first_response_at` − `detected_at`) über Incidents mit beiden Zeitstempeln
  (P6). Ohne Zeitstempel: `missing`.
- `MTTA` = AVG(`acknowledged_at` − `ts`) über Alerts mit Quittierung (P4).
- `MTTR` = AVG(`resolved_at` − `detected_at`) über abgeschlossene Incidents.
- `MTR` = AVG(`restored_at` − `detected_at`) über wiederhergestellte Incidents.
- `incidents_open`, `incidents_critical`, `incidents_escalated`, `incident_reopen_rate`,
  `task_overdue_rate`, `evidence_coverage`.

## Alert-/Detection-Qualität (10)

- `alert_volume` = COUNT(alerts im Fenster).
- `false_positive_rate` = COUNT(false_positive=1) / COUNT(alerts mit Bewertung).
  Alerts ohne Bewertung werden separat als `unclassified` gezählt.
- `ack_rate` = COUNT(acknowledged_at) / COUNT(alerts).
- `rule_hit_rate` = SUM(hit_count) / SUM(eval_count) über `detection_rules`.
- `detection_coverage` = COUNT(DISTINCT detection_coverage.technique_code WHERE
  status='active') / COUNT(DISTINCT mitre_techniques.code).
- `alert_dup_ratio`, `escalation_rate`, `suppression_rate`, `rule_changes`,
  `unreviewed_detections`.

## Analyst/Team (8)

Nur aggregierte Werte: `tasks_completed_per_team`, `alerts_ack_per_shift`,
`incidents_assigned_per_team`, `shift_coverage_hours`, `handover_count`,
`availability_ratio`, `workload_index` (Task-/Alertzahl pro verfügbarer Schichtstunde),
`backlog_per_team`. Keine namensgebundenen Scores.

## SLA (6)

`first_response_compliance`, `resolution_compliance`, `breach_count`, `pause_hours`,
`escalation_count`, `p27_patch_sla_compliance` (aus P27-Referenzen, nicht neu definiert).

## Effizienz/SOAR (8)

`automation_rate` = COUNT(soar_executions status='executed') / COUNT(soar_executions);
`approval_pending`, `approval_denied`, `manual_actions`, `dedup_savings`,
`queue_utilization`, `mean_action_latency`, `error_rate_soar`, `playbook_coverage`
(immer `missing`, solange keine Playbook-Tabellen existieren).

## Threat Intel (7)

`active_iocs`, `feed_freshness_hours`, `correlation_hits`, `ti_enriched_incidents`,
`actor_references`, `confidence_distribution`, `p23_correlation` (`unavailable`).

## Vulnerability (7)

`open_vulns`, `critical_vulns`, `overdue_vulns`, `mean_time_to_remediate`,
`patch_compliance` (aus P27), `exploit_linked_vulns`, `remediation_backlog`.

## Risk/Compliance/Quality (12)

`security_score_trend`, `risk_case_age`, `high_risks_open`, `posture_score`,
`control_assessment_rate`, `open_audit_findings`, `evidence_freshness`,
`remediation_overdue`, `quality_score`, `test_pass_rate`, `open_quality_issues`,
`slo_compliance`.

## Cost/Capacity (8)

`cost_total` = SUM(`p30_cost_entries.amount`) nur bei vorhandenen Buchungen;
`cost_per_alert`, `cost_per_incident`, `licence_cost`, `capacity_ratio` =
verfügbare Schichtstunden / angeforderte Stunden, `queue_pressure`, `storage_growth`,
`agent_coverage`, `forecast_headroom` (`forecast`, mit Methodenreferenz).

## Executive/Strategie (10)

`executive_risk_index`, `kpi_target_attainment`, `strategy_objective_progress`,
`initiative_completion`, `board_critical_count`, `trend_direction`,
`external_threat_context` (P31-Referenz oder `missing`), `supply_chain_context`
(P29 `unavailable`), `architecture_context` (P28 `unavailable`), `data_quality_index`.

## Wertstatus

`measured` = direkt aus lokalen Tabellen berechnet; `estimated` = dokumentierte
Interpolation mit Quellreihe; `forecast` = dokumentierte lineare Fortschreibung;
`missing` = Quelle oder Zeitstempel fehlt. Ein `missing`-Wert hat immer `value = null`.
