# P16 – Datenmodell (Schema v16, additiv)

| Tabelle | Zweck | Schlüssel / Besonderheiten |
|---|---|---|
| `p16_mitre_techniques` | Katalog simulierter ATT&CK-Techniken | `code` PK, `tactic`, `name`, `description` |
| `p16_scenarios` | freigegebene harmlose Szenarien | `scenario_uid` UNIQUE, `category`, `difficulty`, `mitre` (JSON), `enabled` |
| `p16_rules` | Simulationsregeln | `rule_id` PK, `conditions` (JSON), `severity`, `mitre`, `version`, `enabled`, `created_by` |
| `p16_rule_history` | Regeländerungen | FK `rule_id` CASCADE, `action`, `old_value`, `new_value`, `actor`, `created_at` |
| `p16_runs` | Simulationsläufe | `run_uid` UNIQUE, `scenario_id` FK, `namespace` UNIQUE, `seed`, `status`, `summary` (JSON), `egress_enabled=0`, `destructive_actions_allowed=0`, `simulated_only=1`, `cancel_requested` |
| `p16_generated_events` | synthetische Marker-Events | FK `run_id` CASCADE, `event_uid` UNIQUE, `sequence`, `ts`, `event_type`, `source_ip`, `target_host`, `user_name`, `severity`, `mitre`, `payload` (JSON), `namespace` |
| `p16_expected_detections` | Ground Truth, vor dem Lauf festgelegt | FK `run_id` CASCADE, `expectation_uid` UNIQUE, `rule_id`, `mitre`, `severity`, `window_seconds`, `rationale` |
| `p16_actual_detections` | echte Treffer aus `detection._condition_matches()` | FK `run_id` CASCADE, `expectation_id` SET NULL, `alert_id` SET NULL, `event_uid`, `rule_id`, `detected_at`, `latency_ms`, `alert_generated`, `reason` |
| `p16_validation_results` | TP/FP/FN je Erwartung | FK `run_id` CASCADE, `expectation_id` SET NULL, `outcome`, `rule_id`, `detail`, `created_at` |
| `p16_validation_metrics` | berechnete Kennzahlen je Lauf | `run_id` PK/FK, `true_positive`, `false_positive`, `false_negative`, `true_negative`, `precision`, `recall`, `f1`, `detection_latency_ms`, `coverage`, `alert_generation_success_rate`, `calculated_at` |
| `p16_settings` | veränderbare operative Grenzwerte | `key` PK, `value`, `updated_at`, `updated_by`; Isolation Keys sind nicht änderbar |
| `p16_audit_events` | range-spezifische Ereigniskette | `run_uid`, `action`, `actor`, `detail` (JSON), `created_at` |

## Beziehung zur Produktivdatenbank

Alle P16-Tabellen sind additiv. Bestehende Tabellen (`alerts`, `audit_log`,
`rules`, `detection_rules`, `incidents`, `soar_executions`) werden nicht
umgebaut. Synthetische Alerts sind über `is_demo=1`, `reason` und
`correlation_id` eindeutig als Simulation gekennzeichnet und können jederzeit
von echten Alarmen unterschieden werden.

`schema_meta.version` wird auf 16 gesetzt; `init_db()` ist idempotent. Die
Produktivdatenbank wurde während der Implementierung nicht verändert.
