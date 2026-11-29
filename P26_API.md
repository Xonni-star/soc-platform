# P26 – API-Vertrag: Security Awareness & Human Risk

Stand: 2026-11-29  
Branch: `feature/p26-security-awareness-human-risk`  
Basis: `79c9248` (P25, Schema 25)

## 1. Grundlagen

- Basispräfix: `/api/awareness`
- Authentifizierung: wie im bestehenden SOC über Session-Cookie; alle Endpunkte
  erfordern `awareness.view` oder eine spezifischere `awareness.*`-Berechtigung.
- Schreibende Requests benötigen immer eine nicht leere `reason` (max. 500
  Zeichen) und erzeugen einen zentralen Audit-Eintrag.
- Alle Pydantic-Modelle verwenden `extra="forbid"`; unbekannte Felder werden mit
  422 abgelehnt.
- Listenparameter `limit` sind auf `1..500` begrenzt.
- Berichtsdownloads liefern `Content-Disposition: attachment` und `X-Report-Uid`.

## 2. Exakte Pfadmenge (55 eindeutige Pfade)

```text
GET  /api/awareness/overview
GET  /api/awareness/settings
POST /api/awareness/settings
GET  /api/awareness/audit
GET  /api/awareness/sources
POST /api/awareness/sources/import
GET  /api/awareness/connectors
POST /api/awareness/connectors
GET  /api/awareness/connector-tests
POST /api/awareness/connectors/{connector_uid}/test
POST /api/awareness/connectors/{connector_uid}/retry
GET  /api/awareness/entities/{table}
GET  /api/awareness/correlations
GET  /api/awareness/employees
POST /api/awareness/employees
GET  /api/awareness/departments
POST /api/awareness/departments
GET  /api/awareness/trainings
POST /api/awareness/trainings
GET  /api/awareness/courses
POST /api/awareness/courses
GET  /api/awareness/modules
POST /api/awareness/modules
GET  /api/awareness/learning-paths
POST /api/awareness/learning-paths
GET  /api/awareness/path-steps
POST /api/awareness/path-steps
GET  /api/awareness/enrollments
POST /api/awareness/enrollments
GET  /api/awareness/progress
POST /api/awareness/progress
GET  /api/awareness/quizzes
POST /api/awareness/quizzes
GET  /api/awareness/questions
POST /api/awareness/questions
GET  /api/awareness/quiz-attempts
POST /api/awareness/quiz-attempts
GET  /api/awareness/answers
POST /api/awareness/answers
GET  /api/awareness/certificates
POST /api/awareness/certificates
GET  /api/awareness/qualifications
POST /api/awareness/qualifications
GET  /api/awareness/content-items
POST /api/awareness/content-items
GET  /api/awareness/content-revisions
POST /api/awareness/content-revisions
GET  /api/awareness/campaigns
POST /api/awareness/campaigns
POST /api/awareness/campaigns/{campaign_uid}/approve
GET  /api/awareness/campaign-audiences
POST /api/awareness/campaign-audiences
GET  /api/awareness/phishing-templates
POST /api/awareness/phishing-templates
GET  /api/awareness/phishing-simulations
POST /api/awareness/phishing-simulations
POST /api/awareness/phishing-simulations/{simulation_uid}/approve
GET  /api/awareness/phishing-recipients
POST /api/awareness/phishing-recipients
GET  /api/awareness/phishing-events
POST /api/awareness/phishing-events
GET  /api/awareness/phishing-reports
POST /api/awareness/phishing-reports
POST /api/awareness/phishing-reports/{report_uid}/triage
GET  /api/awareness/social-engineering-scenarios
POST /api/awareness/social-engineering-scenarios
GET  /api/awareness/human-risks
POST /api/awareness/human-risks
POST /api/awareness/human-risks/{risk_uid}/review
GET  /api/awareness/risk-factors
POST /api/awareness/risk-factors
GET  /api/awareness/risk-interventions
POST /api/awareness/risk-interventions
GET  /api/awareness/calendar
POST /api/awareness/calendar
GET  /api/awareness/calendar-entries
POST /api/awareness/calendar-entries
GET  /api/awareness/notifications
POST /api/awareness/notifications
POST /api/awareness/notifications/{notification_uid}/acknowledge
GET  /api/awareness/notification-templates
POST /api/awareness/notification-templates
GET  /api/awareness/governance-records
POST /api/awareness/governance-records
GET  /api/awareness/consents
POST /api/awareness/consents
GET  /api/awareness/approvals
GET  /api/awareness/ai-analyses
POST /api/awareness/ai-analyses
GET  /api/awareness/reports/catalog
GET  /api/awareness/reports
POST /api/awareness/reports/generate
```

Die Pfadmenge ist abschließend; es gibt keine versteckten oder externen Adapter.

## 3. Berechtigungen

| Endpunktgruppe | Berechtigung für Mutation |
|---|---|
| `settings`, `connectors`, `connector-tests` | `awareness.settings.manage` |
| `sources/import`, `employees`, `departments` | `awareness.employee.manage` |
| `trainings`, `enrollments`, `progress` | `awareness.training.manage` |
| `courses`, `modules` | `awareness.course.manage` |
| `learning-paths`, `path-steps` | `awareness.path.manage` |
| `quizzes`, `questions`, `quiz-attempts`, `answers` | `awareness.quiz.manage` |
| `certificates`, `qualifications` | `awareness.certificate.manage` |
| `content-items`, `content-revisions` | `awareness.content.manage` |
| `campaigns`, `campaign-audiences` | `awareness.campaign.manage` |
| `campaigns/{uid}/approve`, `human-risks/{uid}/review` | `awareness.approve` |
| Phishing-Vorlagen, -Simulationen, -Empfänger, -Ereignisse, -Meldungen, Social Engineering | `awareness.phishing.manage` |
| `phishing-simulations/{uid}/approve` | `awareness.phishing.approve` |
| `human-risks`, `risk-factors`, `risk-interventions` | `awareness.risk.manage` |
| `calendar`, `calendar-entries` | `awareness.calendar.manage` |
| `notifications`, `notification-templates`, `notifications/{uid}/acknowledge` | `awareness.notification.manage` |
| `governance-records`, `consents` | `awareness.governance.manage` |
| `ai-analyses` | `awareness.ai.analyze` |
| `reports/generate` | `awareness.export` |

Alle GET-Endpunkte benötigen `awareness.view`. `read_only` besitzt ausschließlich
dieses Recht.

## 4. Payload-Modelle

```json
{"data": {"employee_ref": "EMP-0001", "department": "IT"}, "reason": "..."}
{"updates": {"status": "completed"}, "reason": "..."}
{"source": "LOCAL-JSON", "source_ref": "file.json", "document": {}, "reason": "..."}
{"kind": "lms", "provider": "lokal", "account_ref": "ref", "auth_mode": "none",
 "credential_ref": "redacted", "endpoint_hint": "redacted", "reason": "..."}
{"question": "...", "reason": "..."}
{"report_type": "awareness_status", "format": "json",
 "period_from": "2026-01-01", "period_to": "2026-12-31", "reason": "..."}
{"decision": "accepted", "rationale": "...", "reason": "..."}
{"status": "in_review", "rationale": "...", "reason": "..."}
```

## 5. Sicherheitsverhalten

- `sources/import` akzeptiert nur lokale, nicht vertrauenswürdige Dokumente bis
  `AWARENESS_MAX_DOC_BYTES`; Duplikate werden abgelehnt.
- Secrets, E-Mail-Adressen, Telefonnummern undToken-ähnliche Werte werden vor
  Speicherung, Antwort und Audit maskiert.
- Connectoren bleiben `prepared_unverified`, `enabled=0`, `verified=0`; Test und
  Retry dokumentieren nur den Status ohne Netzwerkzugriff.
- Phishing-Simulationen sind standardmäßig `dry_run=1`, `external=0`,
  `status=prepared`; Empfänger benötigen `status=approved`.
- Benachrichtigungen werden nie versendet; `delivery_status` bleibt
  `nicht versendet`.
- Die KI ist lokal-deterministisch über P13; externe Provider sind hart
  deaktiviert, Prompt-Injection wird protokolliert.

## 6. Berichte

Elf Typen, jeweils als `json`, `csv` und `pdf`:

`awareness_status`, `training_compliance`, `phishing_simulation`,
`phishing_reporting`, `human_risk`, `department_analytics`,
`learning_progress`, `certification_status`, `campaign_effectiveness`,
`governance_compliance`, `lessons_learned`.

Die Antwort enthält zusätzlich `X-Report-Uid` und einen Audit-Eintrag. Berichte
enthalten keine Klartext-Kontaktdaten und keine versteckten Personenprofile.
