# P15 – Datenmodell

Schema-Version: 15 (additiv zu 14). Alle Tabellen liegen in derselben SOC-SQLite-Datenbank wie P1–P14.

| Tabelle | Zweck | Wichtige Felder / Beziehungen |
|---|---|---|
| `quality_snapshots` | Verdichtete Qualitätsmesswerte | `scope`, `key`, `value`, `details`, `data_available`, `created_at` |
| `quality_test_runs` | Isolierte Testläufe | `run_uid`, `profile`, `command`, `status`, `exit_code`, `stdout`, `stderr`, `summary`, `data_dir`, `cancel_requested`, `requested_by(_id)`, `reason` |
| `quality_issues` | Qualitätsprobleme | `issue_uid`, `severity`, `status`, `source_kind`, `source_id`, `owner`, `evidence`, `recommendation`, `data_quality` |
| `quality_issue_events` | Issue-Historie | Fremdschlüssel `issue_id`, `event_type`, `old_value`, `new_value`, `actor` |
| `quality_rcas` | Ursachenanalysen | `rca_uid`, `issue_id`, `method`, `problem_statement`, `root_cause`, `corrective_action`, `confidence`, `status` |
| `quality_improvements` | Maßnahmen | `improvement_uid`, `issue_id`, `rca_id`, `success_criteria`, `measured_effect`, `status`, `priority` |
| `quality_changes` | Änderungen und Verifikation | `change_uid`, `improvement_id`, `change_type`, `risk`, `verification_result`, `rollback_available` |
| `quality_detection_reviews` | Analystenurteile | `alert_id` → `alerts.id`, `verdict`, `proposed_tuning`, `reviewer`, `reason` |
| `quality_slo_targets` | SLO-Ziele | `target_uid`, `metric_key`, `comparator`, `target_value`, `window_minutes`, `enabled` |
| `quality_slo_evaluations` | Auswertungen | `target_id`, `observed_value`, `met`, `data_available`, `sample_count`, `details` |
| `quality_reports` | Gespeicherte Berichte | `report_uid`, `kind`, `format`, `filename`, `filters`, `content BLOB`, `created_by` |
| `quality_settings` | Grenzwerte und Optionen | `key`, `value`, `source`, `updated_at`, `updated_by` |

## Integrität

- Eindeutige `*_uid`-Spalten mit `UNIQUE`.
- Fremdschlüssel mit `ON DELETE CASCADE` bzw. `SET NULL` wo sinnvoll.
- Indizes auf Status, Zeit, Quelle und häufigen Filterspalten.
- Jede fachliche Änderung erzeugt zusätzlich einen zentralen `audit_log`-Eintrag mit `old`, `new`, `reason`, `actor`, `actor_id`, `ip`, `severity`.

## Datenvermeidung

Es werden keine vollständigen E-Mail-Inhalte, keine Secrets und keine fremden Produktivdaten gespeichert. Testläufe erhalten ein eigenes temporäres Datenverzeichnis; nach Abschluss wird es entfernt, wenn es dem kontrollierten Präfix entspricht.
