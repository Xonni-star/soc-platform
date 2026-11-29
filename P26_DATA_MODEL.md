# P26 – Datenmodell (additives Schema 26)

Stand: 2026-11-29  
Branch: `feature/p26-security-awareness-human-risk`

`SCHEMA_VERSION = 26`. `SCHEMA25` bleibt unverändert und wird vor `SCHEMA26`
ausgeführt. Es werden keine bestehenden Tabellen umgeschrieben.

## Exakt 43 `p26_*`-Tabellen

```text
p26_sources                       p26_settings
p26_audit_events                  p26_approvals
p26_departments                   p26_employees
p26_trainings                     p26_courses
p26_modules                       p26_learning_paths
p26_path_steps                    p26_enrollments
p26_progress                      p26_quizzes
p26_questions                     p26_quiz_attempts
p26_answers                       p26_certificates
p26_qualifications                p26_content_items
p26_content_revisions             p26_campaigns
p26_campaign_audiences            p26_phishing_templates
p26_phishing_simulations          p26_phishing_recipients
p26_phishing_events               p26_phishing_reports
p26_social_engineering_scenarios  p26_human_risks
p26_risk_factors                  p26_risk_interventions
p26_calendar                      p26_calendar_entries
p26_notifications                 p26_notification_templates
p26_governance_records            p26_consents
p26_ai_analyses                   p26_reports
p26_event_links                   p26_connectors
p26_connector_tests
```

## Seed

- `p26_settings`: hart deaktivierte Flags, `aw.approvals.required = 2`,
  Limits und Warnschwellen.
- Fünf lokale Human-Risk-Kategorien ohne automatische Sanktion.
- Acht lokale Benachrichtigungsvorlagen ohne Versand.
- Detection-Regel `p26-human-risk-high` mit `PHASE26`-Marker.

## Schutzziele

- Pseudonyme `employee_ref`; Kontaktdaten werden maskiert.
- Simulations- und Benachrichtigungsstatus sind standardmäßig `prepared`.
- Freigaben werden in `p26_approvals` und im Audit gespeichert.
- Correlationen nutzen echte lokale Treffer; ohne Treffer bleiben sie leer.
- Keine Tabelle speichert externe Zugangsdaten oder echte Empfängeradressen.
