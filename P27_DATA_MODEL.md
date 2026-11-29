# P27 – Datenmodell: Patch Operations

Schemaversion 27, additiv zu Schema 26. `SCHEMA26` bleibt unverändert und wird
zuerst ausgeführt. `init_db()` ist idempotent.

## Tabellen (43)

| Nr. | Tabelle | Zweck |
|---:|---|---|
| 1 | `p27_sources` | lokale, nicht vertrauenswürdige Importquellen |
| 2 | `p27_settings` | Grenzwerte und dokumentierte Betriebsparameter |
| 3 | `p27_audit_events` | P27-spezifische Auditspiegelung |
| 4 | `p27_approvals` | Vier-Augen-Freigaben mit Antragstellerausschluss |
| 5 | `p27_connectors` | vorbereitete, nicht verifizierte Connectoren |
| 6 | `p27_connector_tests` | Statusdokumentation ohne Netzwerkaufruf |
| 7 | `p27_findings` | Referenzen auf P8-Schwachstellen; keine CVE-Kopien |
| 8 | `p27_finding_links` | Verknüpfungen zu lokalen SOC-Objekten |
| 9 | `p27_prioritizations` | nachvollziehbare Priorisierungsentscheidungen |
| 10 | `p27_exceptions` | Risikoakzeptanz und Ausnahmen mit Begründung |
| 11 | `p27_tasks` | Remediation-Aufgaben ohne externe Ticketanbindung |
| 12 | `p27_task_dependencies` | Abhängigkeiten zwischen Aufgaben |
| 13 | `p27_asset_groups` | Patch-Gruppen als eigene Gruppierungsobjekte |
| 14 | `p27_asset_group_members` | Referenzen auf P8-Assets; keine Inventarkopie |
| 15 | `p27_policies` | Patch-Richtlinien und Eskalationsregeln |
| 16 | `p27_patch_catalog` | lokale Patch-Einträge; keine CVE-Duplikate |
| 17 | `p27_patch_packages` | Paket-, Versions- und Statusreferenzen |
| 18 | `p27_patch_compliance` | Soll-/Ist-Abgleich pro Gruppe |
| 19 | `p27_sla_policies` | SLA-Ziele pro Schweregrad |
| 20 | `p27_sla_tracking` | dokumentierte SLA-Statuswerte |
| 21 | `p27_maintenance_windows` | geplante, nicht automatisch gesetzte Fenster |
| 22 | `p27_schedule_entries` | Termine innerhalb der Wartungsfenster |
| 23 | `p27_change_records` | Change-Dokumentation mit Freigabespur |
| 24 | `p27_deployment_plans` | vorbereitete Deployment-Pläne |
| 25 | `p27_plan_steps` | Schritte der Deployment-Pläne |
| 26 | `p27_deployment_runs` | Dry-Runs mit Status und Freigaben |
| 27 | `p27_run_targets` | referenzierte Zielsysteme pro Lauf |
| 28 | `p27_rollback_plans` | vorbereitete Rollback-Pläne |
| 29 | `p27_rollback_actions` | einzelne Rollback-Schritte |
| 30 | `p27_verifications` | Ergebnisse der Nachprüfung |
| 31 | `p27_test_results` | lokale Testergebnisse der Verifikation |
| 32 | `p27_evidence` | Nachweise und Artefaktreferenzen |
| 33 | `p27_metrics` | abgeleitete Kennzahlen aus lokalen Daten |
| 34 | `p27_analytics_snapshots` | aggregierte Analyse-Zeitpunkte |
| 35 | `p27_lessons_learned` | dokumentierte Erkenntnisse |
| 36 | `p27_compliance_records` | Nachweise zu Richtlinien und Ausnahmen |
| 37 | `p27_notifications` | Entwürfe; Status `nicht versendet` |
| 38 | `p27_notification_templates` | lokale Vorlagen ohne Versand |
| 39 | `p27_ai_analyses` | lokal-deterministische KI-Ausgaben |
| 40 | `p27_reports` | generierte Berichte und Metadaten |
| 41 | `p27_event_links` | lokale Korrelationen zu SOC-Ereignissen |
| 42 | `p27_baselines` | dokumentierte Ausgangslagen |
| 43 | `p27_export_audit` | Audit der Berichtsexporte |

## Eigentümergrenze

P8 besitzt CVE-, Schwachstellen- und Asset-/Inventardaten. P27 speichert nur
UID-Referenzen auf diese Objekte und eigene operative Artefakte. Ein Import darf
weder `vulnerabilities`, `cve`-Tabellen noch Asset-Inventartabellen beschreiben
oder anlegen. P27 erzeugt keine echten Assets, keine echten Schwachstellen und
keine externen Tickets.

## Seed und Detection

Der Seed legt Settings-Einträge, Vorlagen, Kategorien und die Detection-Regel
`p27-patch-risk-high` an. Die Regel wird nur aus lokal dokumentierten,
hochriskanten P27-Zuständen ausgelöst und erzeugt einen SOC-internen Audit-/Event-
Link; sie kontaktiert keine externen Systeme.
