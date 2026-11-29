# P30 – Datenmodell (Schema 28)

Alle Tabellen sind additiv und beginnen mit `p30_`. `SCHEMA27` bleibt unverändert und wird vor
`SCHEMA28` ausgeführt.Die Ownership liegt ausschließlich bei P30; fremde Tabellen werden nie
beschrieben.

| # | Tabelle | Zweck |
|---:|---|---|
| 1 | `p30_sources` | registrierte, nicht vertrauenswürdige lokale Quellen (Referenzen) |
| 2 | `p30_settings` | dokumentierte Grenzwerte, keine hart deaktivierten Flags |
| 3 | `p30_audit_events` | P30-Auditspiegel (Akteur, Aktion, Grund, Zeit) |
| 4 | `p30_approvals` | Vier-Augen-Freigaben für Veröffentlichungen |
| 5 | `p30_connectors` | vorbereitete, nicht verifizierte Connector-Dokumentation |
| 6 | `p30_connector_tests` | Statusprotokoll ohne Netzwerkzugriff |
| 7 | `p30_metric_catalog` | KPI-Katalog mit Kategorie und Owner |
| 8 | `p30_metric_definitions` | Formel, Einheit, Fenster, Quellen, Version |
| 9 | `p30_definition_versions` | unveränderliche Definitionshistorie |
| 10 | `p30_dimensions` | erlaubte Dimensionen (Severity, Team, Framework, …) |
| 11 | `p30_data_points` | Einzelwerte mit `value_kind`, `data_available`, `data_quality` |
| 12 | `p30_aggregates` | Fensteraggregate (sum/avg/min/max/p95/count) |
| 13 | `p30_snapshots` | Momentaufnahmen mit Datenstand und Limitierungen |
| 14 | `p30_snapshot_series` | geordnete Zeitreihen zu Snapshots |
| 15 | `p30_targets` | versionierte Zielwerte und Schwellen |
| 16 | `p30_slo_evaluations` | P30-Auswertungen mit Referenz auf P15-SLOs |
| 17 | `p30_metric_alerts` | KPI-Schwellenalarme aus P30-Daten |
| 18 | `p30_alert_history` | Quittierung/Eskalation von KPI-Alarmen |
| 19 | `p30_alert_routes` | Rollen-/Kanalzuordnung ohne Versand |
| 20 | `p30_event_links` | UID-Referenzen auf Events |
| 21 | `p30_incident_links` | UID-Referenzen auf Incidents/Fälle |
| 22 | `p30_operational_metrics` | Durchsatz, Latenz, Queue, Quellenstatus |
| 23 | `p30_incident_metrics` | MTTD/MTTA/MTTR/MTR, Fallzahlen |
| 24 | `p30_detection_metrics` | Alertvolumen, FP-Rate, Rule-Hitrate, Coverage |
| 25 | `p30_analyst_metrics` | aggregierte Workload-Indikatoren ohne Personenbewertung |
| 26 | `p30_team_metrics` | Team-/Schichtauslastung und Übergaben |
| 27 | `p30_sla_metrics` | Erfüllungsgrad, Verstöße, Pausen, Eskalationen |
| 28 | `p30_efficiency_metrics` | Deduplizierung, Automatisierung, Queue-Auslastung |
| 29 | `p30_soar_metrics` | Regeln, Ausführungen, Freigaben, Aktionen |
| 30 | `p30_threat_intel_metrics` | IOCs, Feed-Frische, Korrelationen (P7/P11) |
| 31 | `p30_vulnerability_metrics` | offene/kritische/überfällige Schwachstellen, P27-Links |
| 32 | `p30_risk_metrics` | Score-/Posture-Trends, Risikofälle |
| 33 | `p30_compliance_metrics` | Kontrollabdeckung, Findings, Nachweise |
| 34 | `p30_quality_metrics` | Referenzen auf P15/P16-Qualitätsergebnisse |
| 35 | `p30_cost_entries` | ausschließlich manuell dokumentierte Kosten, keine Feeds |
| 36 | `p30_capacity_entries` | Kapazitätsindikatoren aus lokalen Systemtabellen |
| 37 | `p30_strategy_objectives` | Ziele/OKRs mit Owner und Zeitraum |
| 38 | `p30_strategy_initiatives` | Initiativen mit Ziel-/KPI-Referenz |
| 39 | `p30_executive_briefings` | Managementbriefings mit Limitations und Datenstand |
| 40 | `p30_reports` | Berichtsmetadaten (Typ, Format, Zeitraum, Zeilen, Bytes) |
| 41 | `p30_export_audit` | Exportprotokoll (Akteur, IP, Grund, Zeilen, Bytes) |
| 42 | `p30_notifications` | interne Entwürfe, `delivery_status = nicht versendet` |
| 43 | `p30_ai_analyses` | lokal-deterministische Analysen mit Quellen und Unsicherheiten |

## Datenqualitätsmodell

Jeder Messwertträger enthält `data_available`, `data_quality` (`unknown | low | medium | high |
confirmed`), `sources` (JSON-Array mit `module`, `table`, `field`, `observed_at`),
`limitations` (JSON-Array), `value_kind` (`measured | estimated | forecast | missing`),
`model_version`, `created_at` und `created_by`. `value` ist `NULL`, wenn
`data_available = 0` oder `value_kind = missing`.

## Ownershipsgrenze

P8 besitzt CVEs/Schwachstellen/Assets, P18 CMDB/EASM, P19 Identitäten, P27 Patch-Workflows,
P11 Risiken, P12 Compliance, P15 Qualität. P30 erzeugt daraus **ausschließlich abgeleitete
Kennzahlen in `p30_*`**. Es gibt keine `p30_events`, `p30_incidents`, `p30_assets`,
`p30_vulnerabilities`, `p30_iocs`, `p30_users`- oder `p30_audit_log`-Tabelle.
