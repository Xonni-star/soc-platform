# P22 – Datenmodell

Schema-Version: **23**. `SCHEMA23` ist additiv zu Schema 22; vorhandene Tabellen werden nicht
umgeschrieben. `db.init_db()` ist idempotent.

## Tabellenübersicht (51 `p22_*`-Tabellen)

### Inventar und Ressourcen
| Tabelle | Zweck | Besonderheiten |
|---|---|---|
| `p22_providers` | AWS/Azure/GCP-Katalog | 3 Seeds, `status=prepared_unverified`, `enabled=0`, `verified=0` |
| `p22_accounts` | Cloud-Konten | Subscription/Project/Org/Tenant, Owner, Criticality, `prepared_unverified` |
| `p22_organizations` | Organization/Management Group | nur aus lokalem Inventar, `verified=0` |
| `p22_subscriptions` | Azure Subscriptions | eindeutig pro Provider und Referenz |
| `p22_projects` | GCP Projects | eindeutig pro Provider und Referenz |
| `p22_regions` | Regionen | Bezug auf Konto und Provider |
| `p22_connectors` | vorbereitete Connectoren | `prepared_unverified`, `enabled=0`, `verified=0`; Credential nur `[REDACTED]` + Fingerprint |
| `p22_inventories` | lokale Inventarimporte | `source`, `spec_hash`, `doc_bytes`, `resources_count`; Unique `(source, spec_hash)` |
| `p22_resources` | normalisierte Cloud-Ressourcen | Risikoscore/-stufe, `verified=0`, JSON-Attribute |
| `p22_services` | Dienste je Ressource | Exposition, Kategorie, `verified=0` |
| `p22_resource_relationships` | Topologiekanten | `target_type`, `target_ref`, `relation` |
| `p22_activity` | Cloud-Aktivitäten | Zeitpunkt, Principal, Aktion, Severity |

### Identität, Netz und Storage
| Tabelle | Zweck | Besonderheiten |
|---|---|---|
| `p22_cloud_identities` | Cloud-Principals | Principal-Referenz, Typ, Zugriff, `verified=0` |
| `p22_permissions` | Berechtigungen je Principal | Scope, Effekt, Risikoscore |
| `p22_networks` | Netzwerkbereiche | CIDR, öffentlich, Ports, Protokoll, Risikoscore |
| `p22_storages` | Storage-Buckets | Verschlüsselung, öffentlich, Versionierung, Risikoscore |
| `p22_encryption` | Verschlüsselungsstatus | Art, Status, Key-Referenz, Risikoscore |
| `p22_secrets` | erkannte Geheimnisse | nur `[REDACTED]`, Art, Fingerprint; niemals Klartext |
| `p22_configs` | Konfigurationsschlüssel | `value_redacted`, Kategorie, Risikoscore |

### Container, Kubernetes und Workloads
| Tabelle | Zweck | Besonderheiten |
|---|---|---|
| `p22_containers` | Container pro Ressource/Cluster | privileged, root user, capabilities |
| `p22_images` | Images zu Containern | Registry, Tag, CVEs, Signaturstatus |
| `p22_container_events` | Container-Laufzeitereignisse | Art, Detail redigiert, Severity |
| `p22_k8s_clusters` | Kubernetes-Cluster | API-Exposition, Network Policy, RBAC-Risiko |
| `p22_k8s_resources` | Kubernetes-Objekte | Namespace, Host Path, Network Policy |
| `p22_k8s_events` | Kubernetes-Ereignisse | lokal dokumentiert, redigiert |
| `p22_workloads` | Workloads und Prozesse | Anomaliekennzeichen, Status |

### CSPM, Findings und Remediation
| Tabelle | Zweck | Besonderheiten |
|---|---|---|
| `p22_cspm_rules` | 22 declarative Regeln | `version`, `enabled`, Severity, Framework, Bedingungen |
| `p22_cspm_results` | Regelauswertung je Ressource | Status, Beleg, `rule_version`, Zeitpunkt |
| `p22_cspm_rule_history` | Regelhistorie | Aktivierung/Deaktivierung/Änderung mit Begründung |
| `p22_cspm_rule_tests` | Regeltests | Beispiel, erwartetes/true Ergebnis, Begründung |
| `p22_cspm_exceptions` | Ausnahmen | Rule/Ressource, Owner, Frist, Status, Widerruf |
| `p22_findings` | begründete Befunde | Status, Owner, Beleg, Auditspuren |
| `p22_remediations` | Maßnahmenlebenszyklus | Owner, Frist, Nachweis, Retest, Verifikation |
| `p22_investigations` | Untersuchungen | Titel, Status, Bezug zu P6-Incident und Ressource |
| `p22_investigation_events` | Investigationsbelege | Fortschritt, Notiz, Akteur, Zeitpunkt |

### Korrelation, Detection und Response
| Tabelle | Zweck | Besonderheiten |
|---|---|---|
| `p22_compliance_links` | P12-Controlverknüpfungen | nur bei echtem Tag/Code-Treffer |
| `p22_vuln_links` | P8-Schwachstellenverknüpfungen | CVE, Schwere, `match_source` |
| `p22_ioc_links` | P7-IOC-Treffer | Typ, Wert, Quelle, Konfidenz |
| `p22_asset_links` | P18-CMDB-Treffer | CI, Trefferquelle, `verified` aus P18 |
| `p22_risk_links` | P11-Risikokontext | Bewertungs-ID, Stufe, Score |
| `p22_events` | Verknüpfung zu echten P4-Ereignissen | `event_id`, Severity, Titel |
| `p22_response_actions` | Dry-Run-Aktionen | `dry_run=1`, Status, Antragsteller, Freigaben |
| `p22_approvals` | unabhängige Freigaben | Genehmiger-ID, Entscheidung, Begründung |

### Connector-Betrieb, TI, KI und Berichte
| Tabelle | Zweck | Besonderheiten |
|---|---|---|
| `p22_connector_health` | lokale Health-Einträge | Auth `unbekannt`, Quota/Rate-Limit `nicht abgefragt` |
| `p22_connector_syncs` | Sync-Historie | `items`, `error_count`, `retry_count`, `prepared_unverified` |
| `p22_connector_tests` | lokale Verbindungstests | Ergebnis `prepared_unverified`, Detail, Akteur |
| `p22_ti_enrichments` | STIX-/IOC-Anreicherung | Quelle, `source_type`, Konfidenz, Zeitpunkt, MITRE |
| `p22_ai_analyses` | lokale KI-Empfehlungen | `local_deterministic`, Zitate, Providerstatus, Injection-Flags |
| `p22_reports` | erzeugte Berichte | Typ, Format, Zeitraum, Methode, Quellen, Bytes |

### Konfiguration und Audit
| Tabelle | Zweck | Besonderheiten |
|---|---|---|
| `p22_settings` | Grenzwerte | gesperrte Flags für API/Scan/Response/Freigaben |
| `p22_audit_events` | eigene Auditkette zusätzlich zu `audit_log` | Objekt, Aktion, Akteur, Detail mit alt/neu/Grund |

## Gesperrte Einstellungen

Folgende Schlüssel werden nie über die API verändert:
`cloud.api.fetch_enabled`, `cloud.active.scan_enabled`,
`cloud.response.production_enabled`, `cloud.approvals.required`.
Sie bleiben in der Datenbank `0`/`2` und werden in der Ansicht aus `soc/config.py` gespiegelt.

Änderbare, plausibilisierte Grenzwerte sind unter anderem `cloud.spec.max_bytes`,
`cloud.resources.max`, `cloud.identities.max`, `cloud.permissions.max`, `cloud.secrets.max`,
`cloud.containers.max`, `cloud.kubernetes.max`, `cloud.activity.max`,
`cloud.ti.max_indicators`, `cloud.report.max_rows`, `cloud.review.max_items` und
`cloud.risk.high`.

## Seed

`_seed_cloud()` legt die P4-Regel `p22-cloud-high`, drei Provider und 22 CSPM-Regeln an. Die
P4-Conditions verlangen `event_type=generic`, `severity=high|critical` und `source` enthält
`PHASE22`. Es werden keine Cloud-Verbindungen, Konten, Ressourcen oder Erfolgsergebnisse
vorbelegt.
