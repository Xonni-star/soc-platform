# P26 – Implementierungsplan: Security Awareness & Human Risk

Stand: 2026-11-29  
Branch: `feature/p26-security-awareness-human-risk`  
Basis: `79c9248` (P25, Schema 25)

## 0. Unabhängigkeit und Grenzen

P26 ist unabhängig von der `SecurityOps Platform`. Es gibt keine Verbindung zu
diesem Projekt, keine externen Provider und keine produktiven Aktionen. Alle
Daten stammen aus der lokalen SOC-Datenbank oder aus explizit übermittelten,
nicht vertrauenswürdigen lokalen JSON-Dokumenten.

Datenschutz: Datenminimierung, pseudonyme `employee_ref`, keine verdeckte
Mitarbeiterüberwachung, keine automatische Bestrafung, erklärbare human-risk
Scores, transparente Hinweise für Menschen. Phishing-Simulationen sind nur
vorbereitete, freigegebene Dry-Runs mit genehmigten Empfängern. Es werden keine
echten Zugangsdaten erhoben, keine Nachrichten versendet und keine externen KI-
Provider kontaktiert.

## 1. Schema 26 (43 `p26_*`-Tabellen)

`p26_sources`, `p26_settings`, `p26_audit_events`, `p26_approvals`,
`p26_departments`, `p26_employees`, `p26_trainings`, `p26_courses`, `p26_modules`,
`p26_learning_paths`, `p26_path_steps`, `p26_enrollments`, `p26_progress`,
`p26_quizzes`, `p26_questions`, `p26_quiz_attempts`, `p26_answers`,
`p26_certificates`, `p26_qualifications`, `p26_content_items`,
`p26_content_revisions`, `p26_campaigns`, `p26_campaign_audiences`,
`p26_phishing_templates`, `p26_phishing_simulations`, `p26_phishing_recipients`,
`p26_phishing_events`, `p26_phishing_reports`,
`p26_social_engineering_scenarios`, `p26_human_risks`, `p26_risk_factors`,
`p26_risk_interventions`, `p26_calendar`, `p26_calendar_entries`,
`p26_notifications`, `p26_notification_templates`, `p26_governance_records`,
`p26_consents`, `p26_ai_analyses`, `p26_reports`, `p26_event_links`,
`p26_connectors`, `p26_connector_tests`.

Schema ist additiv; `SCHEMA_VERSION = 26`; `SCHEMA26`; `init_db()` führt es
idempotent aus; Seed legt Grenzwerte, 5 lokale Kategorien, 8 Vorlagen und die
Detection-Regel `p26-human-risk-high` an.

## 2. Konfiguration (hart deaktiviert)

- `AWARENESS_EXTERNAL_COMMS_ENABLED = False`
- `AWARENESS_PHISHING_SEND_ENABLED = False`
- `AWARENESS_REAL_CREDENTIAL_COLLECTION_ENABLED = False`
- `AWARENESS_EXTERNAL_AI_ENABLED = False`
- `AWARENESS_HR_FEED_ENABLED = False`
- `AWARENESS_AUTO_ENROLL_ENABLED = False`
- `AWARENESS_REQUIRED_APPROVALS = 2`
- Limits: `AWARENESS_MAX_DOC_BYTES`, `AWARENESS_MAX_EMPLOYEES`,
  `AWARENESS_MAX_CAMPAIGNS`, `AWARENESS_MAX_REPORT_ROWS`,
  `AWARENESS_MAX_INLINE_CHARS`, `AWARENESS_RISK_WARN_RATIO`.
- Connector-Arten: `hr`, `lms`, `mail`, `phishing`, `identity`, `ai`.

## 3. Berechtigungen (21)

`awareness.view`, `awareness.department.manage`, `awareness.employee.manage`,
`awareness.training.manage`, `awareness.course.manage`, `awareness.quiz.manage`,
`awareness.phishing.manage`, `awareness.phishing.approve`,
`awareness.report.manage`, `awareness.campaign.manage`, `awareness.risk.manage`,
`awareness.path.manage`, `awareness.certificate.manage`,
`awareness.content.manage`, `awareness.calendar.manage`,
`awareness.notification.manage`, `awareness.governance.manage`,
`awareness.ai.analyze`, `awareness.export`, `awareness.settings.manage`,
`awareness.approve`.

`read_only` erhält nur `awareness.view`. Kritische Rechte schließen
`awareness.view`, `awareness.export` und `awareness.ai.analyze` aus; alle
übrigen `awareness.*`-Rechte sind kritisch. `soc_admin` erhält Freigaberechte,
`analyst_l2` erhält `awareness.training.manage` und `awareness.course.manage`.

## 4. Service `soc/human_risk.py`

Enthalten: Redaction, zentrales Audit plus `p26_audit_events`, lokaler Import,
Connectoren nur `prepared_unverified`, Overview, Korrelationen, generische
`entities()`-Ansicht, `create_entity()` mit fester Tabellenfreigabe und
spezifischen Schutzregeln, sowie Spezialfunktionen:

- `approve_simulation(con, simulation_uid, reason, actor, client_ip, actor_id=None)`
- `approve_campaign(con, campaign_uid, reason, actor, client_ip, actor_id=None)`
- `review_human_risk(con, risk_uid, decision, rationale, reason, actor, client_ip, actor_id=None)`
- `triage_phishing_report(con, report_uid, status, rationale, reason, actor, client_ip, actor_id=None)`
- `acknowledge_notification(con, notification_uid, reason, actor, client_ip, actor_id=None)`
- `ai_awareness_analysis(con, question, reason, actor, client_ip, actor_id=None)`
- `report_catalog()`, `reports(con, limit)`, `generate_report(con, report_type, format, period_from, period_to, reason, actor, client_ip, actor_id=None)`

Freigaben: zwei verschiedene Freigaber, Antragsteller ausgeschlossen,
`awareness.phishing.approve` / `awareness.approve`; gespeichert in
`p26_approvals` und Audit.

## 5. API `/api/awareness` (55 Pfade)

`overview`, `settings` (GET/POST), `audit`, `sources` (GET), `sources/import`,
`connectors` (GET/POST), `connector-tests`, `connectors/{connector_uid}/test`,
`connectors/{connector_uid}/retry`, `entities/{table}`, `correlations`,
`employees`, `departments`, `trainings`, `courses`, `modules`, `learning-paths`,
`path-steps`, `enrollments`, `progress`, `quizzes`, `questions`, `quiz-attempts`,
`answers`, `certificates`, `qualifications`, `content-items`,
`content-revisions`, `campaigns`, `campaigns/{campaign_uid}/approve`,
`campaign-audiences`, `phishing-templates`, `phishing-simulations`,
`phishing-simulations/{simulation_uid}/approve`, `phishing-recipients`,
`phishing-events`, `phishing-reports`, `phishing-reports/{report_uid}/triage`,
`social-engineering-scenarios`, `human-risks`, `human-risks/{risk_uid}/review`,
`risk-factors`, `risk-interventions`, `calendar`, `calendar-entries`,
`notifications`, `notifications/{notification_uid}/acknowledge`,
`notification-templates`, `governance-records`, `consents`, `approvals`,
`ai-analyses`, `reports/catalog`, `reports`, `reports/generate`.

Alle GET benötigen `awareness.view`; Mutationen nutzen spezifische Rechte und
`reason`; Pydantic-Modelle sind strikt (`extra="forbid"`). Berichte: JSON/CSV/PDF.

## 6. Frontend (21 Ansichten)

Nav-Gruppe `SECURITY AWARENESS & HUMAN RISK`, `data-nav-group="aw"`,
`data-section="aw"`, `GROUPS = 'SOC SECURITY AWARENESS'`.

| ID | Titel |
|---|---|
| awareness-command-center | Awareness Command Center |
| awareness-employee | Mitarbeiterübersicht |
| awareness-training-center | Trainingszentrum |
| awareness-learning-platform | Lernplattform |
| awareness-course-management | Kursverwaltung |
| awareness-quiz-assessment | Quiz & Wissensprüfung |
| awareness-phishing-simulation | Phishing-Simulationszentrum |
| awareness-phishing-reporting | Phishing-Meldungen |
| awareness-social-engineering | Social-Engineering-Awareness |
| awareness-campaign-management | Kampagnenverwaltung |
| awareness-human-risk | Human Risk Management |
| awareness-learning-paths | Personalisierte Lernpfade |
| awareness-certificates | Zertifikate & Qualifikationen |
| awareness-content-library | Content Library |
| awareness-calendar | Awareness-Kalender |
| awareness-department-analytics | Abteilungsanalyse |
| awareness-ai-assistant | KI-Awareness-Assistent |
| awareness-compliance-governance | Compliance & Governance |
| awareness-notifications | Benachrichtigungen & Erinnerungen |
| awareness-reports | Berichte & Analyse |
| awareness-settings | Einstellungen |

Keine IDs mit Präfix `email-`, `web-`, `cloud-`. Alle Ansichten sind
API-basiert; keine toten Buttons; Datenschutz- und Simulationsgrenzen sichtbar.

## 7. Berichtstypen (11)

`awareness_status`, `training_compliance`, `phishing_simulation`,
`phishing_reporting`, `human_risk`, `department_analytics`, `learning_progress`,
`certification_status`, `campaign_effectiveness`, `governance_compliance`,
`lessons_learned`.

## 8. Tests und Dokumentation

`tests/test_phase26.py` mit Marker `phase26`, Docs `P26_API.md`,
`P26_DATA_SECURITY_BOUNDARIES.md`, `P26_OPERATIONS_GUIDE.md`,
`P26_TEST_REPORT.md`, `P26_FINAL_AUDIT.md`. Finaler Commit auf dem
P26-Branch; P27 folgt danach auf eigenem Branch.
