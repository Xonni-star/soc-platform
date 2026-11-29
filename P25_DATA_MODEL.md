# P25 – Datenmodell

Schema 25 ist additiv zu Schema 24. Vorhandene Tabellen werden nicht umgeschrieben.
`init_db()` bleibt idempotent.

## Tabellenübersicht (51 `p25_*`-Tabellen)

### Datenquellen und Betrieb

`p25_sources`, `p25_settings`, `p25_connectors`, `p25_connector_tests`,
`p25_audit_events`, `p25_reports`, `p25_ai_analyses`, `p25_approvals`.

### Business Impact Analysis

`p25_business_processes`, `p25_impact_assessments`, `p25_dependencies`,
`p25_recovery_objectives`, `p25_recovery_metrics`, `p25_contacts`.

### Disaster Recovery

`p25_dr_plans`, `p25_plan_versions`, `p25_recovery_steps`, `p25_backup_systems`,
`p25_backup_jobs`, `p25_backup_snapshots`, `p25_restore_points`, `p25_restore_tests`,
`p25_ransomware_cases`, `p25_ransomware_steps`, `p25_recovery_operations`.

### Krisenmanagement

`p25_crises`, `p25_crisis_levels`, `p25_escalation_rules`, `p25_crisis_teams`,
`p25_team_members`, `p25_tasks`, `p25_task_dependencies`, `p25_task_history`,
`p25_communications`, `p25_notifications`, `p25_templates`,
`p25_distribution_groups`, `p25_timeline_events`, `p25_decisions`, `p25_evidence`.

### Infrastruktur, Übungen und Lieferanten

`p25_infrastructure`, `p25_infra_dependencies`, `p25_exercises`,
`p25_exercise_results`, `p25_suppliers`.

### Optionale SOC-Korrelationen

`p25_event_links`, `p25_incident_links`, `p25_risk_links`, `p25_asset_links`,
`p25_cloud_links`, `p25_data_links`.

## Seed

- 4 Kritikalitätsstufen: `critical`, `high`, `medium`, `low`.
- 5 Krisenstufen: Beobachtung bis unternehmensweiter Notfall.
- 5 Eskalationsregeln mit definierten Rollen und Zeiten.
- 8 Kommunikationsvorlagen: interne Sicherheitswarnung, Krisenstab,
  Systemausfall, Ransomware, Datenverlust, Wiederherstellungsstatus,
  Entwarnung, Abschlussmeldung.
- Keine aktivierten oder verifizierten Connectoren.
- Gesperrte Defaults für Fetch, Produktiv-Restore, Backup-Mutation,
  externe Kommunikation und externe KI.

## Historisierung und Audit

Versionshistorie für DR-Pläne, Recovery-Schritte und Aufgaben; Soll-Ist-Verlauf
für RTO/RPO; Timeline und Decision Log für Krisen. Jede Mutation schreibt in
`audit_log` und `p25_audit_events` mit Actor, Action, Timestamp, Object,
Old/New und Reason.

## Freigaben

`p25_approvals` speichert Freigaben für kritische Aktionen. Der Antragsteller
ist ausgeschlossen; zwei verschiedene Benutzer mit `bc.approve` oder der
spezifischen Freigabeberechtigung werden benötigt.
