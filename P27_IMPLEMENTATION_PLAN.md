# P27 – Implementierungsplan: Vulnerability Remediation & Patch Operations

Stand: 2026-11-29
Branch: `feature/p27-vulnerability-remediation-patch-management`
Basis: `4718762` (P26, Schema 26)

## 0. Unabhängigkeit und Grenzen

P27 ist unabhängig von der `SecurityOps Platform`. Es gibt keine Verbindung zu
diesem Projekt, keine externen Provider und keine produktiven Aktionen. Alle
Daten stammen aus der lokalen SOC-Datenbank oder aus explizit übermittelten,
nicht vertrauenswürdigen lokalen JSON-Dokumenten.

P27 ist eine **operative Erweiterung zu P8**. P8 bleibt alleiniger Eigentümer von
CVE-, Schwachstellen- und Asset-/Inventardaten. P27 speichert nur
Referenzen (`finding_ref`, `vulnerability_ref`, `asset_ref`, `cve_ref`) und
eigene Remediation-/Patch-Artefakte. Es werden keine CVEs, keine
Schwachstellendatensätze und keine Assets dupliziert oder angelegt.

Es gibt keinen echten Versand, keine echte Ticket-, Asset-, Patch- oder
Identitätsintegration, keine automatische Einplanung und keine Produktiv-Deployments.
Alle Deployments sind dokumentierte Dry-Runs mit Vier-Augen-Freigabe.

## 1. Schema 27 (43 `p27_*`-Tabellen)

`p27_sources`, `p27_settings`, `p27_audit_events`, `p27_approvals`,
`p27_connectors`, `p27_connector_tests`, `p27_findings`,
`p27_finding_links`, `p27_prioritizations`, `p27_exceptions`,
`p27_tasks`, `p27_task_dependencies`, `p27_asset_groups`,
`p27_asset_group_members`, `p27_policies`, `p27_patch_catalog`,
`p27_patch_packages`, `p27_patch_compliance`, `p27_sla_policies`,
`p27_sla_tracking`, `p27_maintenance_windows`, `p27_schedule_entries`,
`p27_change_records`, `p27_deployment_plans`, `p27_plan_steps`,
`p27_deployment_runs`, `p27_run_targets`, `p27_rollback_plans`,
`p27_rollback_actions`, `p27_verifications`, `p27_test_results`,
`p27_evidence`, `p27_metrics`, `p27_analytics_snapshots`,
`p27_lessons_learned`, `p27_compliance_records`, `p27_notifications`,
`p27_notification_templates`, `p27_ai_analyses`, `p27_reports`,
`p27_event_links`, `p27_baselines`, `p27_export_audit`.

Schema ist additiv; `SCHEMA_VERSION = 27`; `SCHEMA27`; `init_db()` führt es
idempotent aus; `SCHEMA26` bleibt unverändert und wird zuerst ausgeführt. Seed
legt Grenzwerte, Vorlagen, Kategorien und die Detection-Regel
`p27-patch-risk-high` an.

## 2. Konfiguration (hart deaktiviert)

- `PATCH_EXTERNAL_TICKET_ENABLED = False`
- `PATCH_DEPLOYMENT_EXECUTION_ENABLED = False`
- `PATCH_EXTERNAL_NOTIFICATIONS_ENABLED = False`
- `PATCH_EXTERNAL_AI_ENABLED = False`
- `PATCH_AUTO_SCHEDULE_ENABLED = False`
- `PATCH_ASSET_INVENTORY_SYNC_ENABLED = False`
- `PATCH_REQUIRED_APPROVALS = 2`
- Limits: `PATCH_MAX_DOC_BYTES`, `PATCH_MAX_FINDINGS`,
  `PATCH_MAX_RUNS`, `PATCH_MAX_REPORT_ROWS`, `PATCH_MAX_INLINE_CHARS`,
  `PATCH_RISK_WARN_RATIO`.
- Connector-Arten: `ticketing`, `asset`, `patch_source`, `identity`,
  `notification`, `ai`.

## 3. Berechtigungen (21)

`patch.view`, `patch.finding.manage`, `patch.prioritization.manage`,
`patch.exception.manage`, `patch.exception.approve`, `patch.task.manage`,
`patch.assetgroup.manage`, `patch.policy.manage`, `patch.catalog.manage`,
`patch.compliance.manage`, `patch.sla.manage`, `patch.maintenance.manage`,
`patch.change.manage`, `patch.plan.manage`, `patch.deployment.manage`,
`patch.deployment.approve`, `patch.rollback.manage`,
`patch.verification.manage`, `patch.evidence.manage`, `patch.ai.analyze`,
`patch.export`.

`read_only` erhält nur `patch.view`. Kritische Rechte schließen `patch.view`,
`patch.export` und `patch.ai.analyze` aus; alle übrigen `patch.*`-Rechte sind
kritisch. `soc_admin` erhält Freigaberechte, `analyst_l2` erhält
`patch.finding.manage` und `patch.task.manage`.

## 4. Service `soc/patch_operations.py`

Enthalten: Redaction, zentrales Audit plus `p27_audit_events`, lokaler Import,
Connectoren nur `prepared_unverified`, Overview, P8-Korrelationen, generische
`entities()`-Ansicht, `create_entity()` mit fester Tabellenfreigabe und
spezifischen Schutzregeln, sowie Spezialfunktionen:

- `prioritize_finding(con, finding_uid, score, rationale, reason, actor, client_ip, actor_id=None)`
- `approve_exception(con, exception_uid, reason, actor, client_ip, actor_id=None)`
- `approve_deployment(con, run_uid, reason, actor, client_ip, actor_id=None)`
- `start_dry_run(con, run_uid, reason, actor, client_ip, actor_id=None)`
- `verify_deployment(con, verification_uid, result, rationale, reason, actor, client_ip, actor_id=None)`
- `ai_patch_analysis(con, question, reason, actor, client_ip, actor_id=None)`
- `report_catalog()`, `reports(con, limit)`,
  `generate_report(con, report_type, format, period_from, period_to, reason, actor, client_ip, actor_id=None)`

Freigaben: zwei verschiedene Freigaber, Antragsteller ausgeschlossen,
`patch.exception.approve` / `patch.deployment.approve`; gespeichert in
`p27_approvals` und Audit. `start_dry_run()` ist nur nach Freigabe erlaubt und
setzt ausschließlich lokale Status-/Simulationswerte; es wird nichts deployt.

## 5. API `/api/patch-operations` (55 Pfade)

`overview`, `settings` (GET/POST), `audit`, `sources` (GET), `sources/import`,
`connectors` (GET/POST), `connector-tests`, `connectors/{connector_uid}/test`,
`connectors/{connector_uid}/retry`, `entities/{table}` (GET/POST),
`correlations`, `findings`, `findings/{finding_uid}/prioritize`,
`prioritizations`, `exceptions`, `exceptions/{exception_uid}/approve`,
`tasks`, `tasks/{task_uid}/status`, `task-dependencies`, `asset-groups`,
`asset-group-members`,
`policies`, `catalog`, `packages`, `compliance`, `sla-policies`,
`sla-tracking`, `maintenance-windows`, `schedule-entries`, `change-records`,
`deployment-plans`, `plan-steps`, `deployment-runs`,
`deployment-runs/{run_uid}/approve`, `deployment-runs/{run_uid}/start`,
`run-targets`, `rollback-plans`, `rollback-actions`, `verifications`,
`verifications/{verification_uid}/verify`, `test-results`, `evidence`,
`metrics`, `analytics-snapshots`, `lessons-learned`, `compliance-records`,
`notifications`, `notifications/{notification_uid}/acknowledge`,
`notification-templates`, `ai-analyses`, `reports/catalog`,
`reports`, `reports/generate`, `baselines`, `export-audit`.

Alle GET benötigen `patch.view`; Mutationen nutzen spezifische Rechte und
`reason`; Pydantic-Modelle sind strikt (`extra="forbid"`). Berichte: JSON/CSV/PDF.

## 6. Frontend (21 Ansichten)

Nav-Gruppe `VULNERABILITY REMEDIATION & PATCH OPERATIONS`,
`data-nav-group="p27"`, `data-section="p27"`,
`GROUPS = 'SOC PATCH OPERATIONS'`.

| ID | Titel |
|---|---|
| patch-command-center | Patch Command Center |
| patch-vulnerability-backlog | Schwachstellen-Backlog (P8-Links) |
| patch-prioritization | Remediation-Priorisierung |
| patch-exceptions | Risikoakzeptanz & Ausnahmen |
| patch-remediation-tasks | Remediation-Aufgaben |
| patch-asset-groups | Patch-Gruppen |
| patch-policies | Patch-Richtlinien |
| patch-catalog | Patch-Katalog |
| patch-compliance | Patch-Compliance |
| patch-sla-tracking | SLA-Verfolgung |
| patch-maintenance-windows | Wartungsfenster |
| patch-change-management | Change-Management |
| patch-deployment-plans | Deployment-Pläne |
| patch-deployment-runs | Deployment-Läufe |
| patch-rollback-plans | Rollback-Pläne |
| patch-verification | Verifikation |
| patch-evidence | Nachweise |
| patch-analytics | Patch-Analyse |
| patch-ai-assistant | KI-Patch-Assistent |
| patch-reports | Berichte & Analyse |
| patch-settings | Einstellungen |

Keine IDs mit Präfix `email-`, `web-`, `cloud-`. Alle Ansichten sind
API-basiert; keine toten Buttons; P8-Eigentümergrenzen, Dry-Run- und
Freigabegrenzen sind sichtbar.

## 7. Berichtstypen (11)

`remediation_status`, `patch_compliance`, `sla_performance`,
`deployment_readiness`, `deployment_results`, `exception_register`,
`risk_reduction`, `asset_group_coverage`, `rollback_readiness`,
`verification_evidence`, `lessons_learned`.

## 8. Tests und Dokumentation

`tests/test_phase27.py` mit Marker `phase27`, Docs `P27_API.md`,
`P27_DATA_MODEL.md`, `P27_DATA_SECURITY_BOUNDARIES.md`,
`P27_OPERATIONS_GUIDE.md`, `P27_RBAC.md`, `P27_TEST_REPORT.md`,
`P27_FINAL_AUDIT.md`. Finaler Commit auf dem P27-Branch; P28 folgt danach auf
eigenem Branch.
