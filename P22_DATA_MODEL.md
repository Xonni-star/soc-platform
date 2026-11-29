# P22 – Datenmodell

Schema-Version: **22**. Alle Tabellen sind additiv und werden idempotent angelegt.

| Tabelle | Zweck | Besonderheiten |
|---|---|---|
| `p22_connectors` | vorbereitete AWS/Azure/GCP-Connectoren | `status=prepared_unverified`, `enabled=0`, `verified=0`; Credential nur `[REDACTED]` + Fingerprint |
| `p22_inventories` | lokale Inventarimporte | `source`, `spec_hash`, `doc_bytes`, `resources_count`; Unique `(source, spec_hash)` |
| `p22_resources` | normalisierte Cloud-Ressourcen | Risikoscore/-stufe, `verified=0`, JSON-Attribute; FK auf Inventar |
| `p22_services` | Dienste je Ressource | Exposition, Kategorie, `verified=0`; Unique `(resource_uid, service_name)` |
| `p22_cloud_identities` | Cloud-Principals | Principal-Referenz, Typ, Zugriff, `verified=0`; Unique `(provider, principal_ref)` |
| `p22_permissions` | Berechtigungen je Principal | Scope, Effekt, Risikoscore; FK auf Cloud-Identität |
| `p22_networks` | Netzwerkbereiche | CIDR, öffentlich, Ports, Protokoll, Risikoscore |
| `p22_storages` | Storage-Buckets | Verschlüsselung, öffentlich, Versionierung, Risikoscore |
| `p22_encryption` | Verschlüsselungsstatus | Art, Status, Key-Referenz, Risikoscore |
| `p22_secrets` | erkannte Geheimnisse | nur `[REDACTED]`, Art, Fingerprint; niemals Klartext |
| `p22_configs` | Konfigurationsschlüssel | `value_redacted`, Kategorie, Risikoscore |
| `p22_compliance_links` | P12-Controlverknüpfungen | nur bei echtem Tag/Code-Treffer |
| `p22_vuln_links` | P8-Schwachstellenverknüpfungen | CVE, Schwere, `match_source` |
| `p22_ioc_links` | P7-IOC-Treffer | Typ, Wert, Quelle, Konfidenz |
| `p22_asset_links` | P18-CMDB-Treffer | CI, Trefferquelle, `verified` aus P18 |
| `p22_risk_links` | P11-Risikokontext | Bewertungs-ID, Stufe, Score |
| `p22_events` | Verknüpfung zu echten P4-Ereignissen | `event_id`, Severity, Titel |
| `p22_findings` | begründete Befunde | Status, Owner, Beleg, Auditspuren |
| `p22_response_actions` | Dry-Run-Aktionen | `dry_run=1`, Status, Antragsteller, Freigaben, Detail |
| `p22_approvals` | unabhängige Freigaben | Genehmiger-ID, Entscheidung, Begründung |
| `p22_settings` | Grenzwerte | gesperrte Flags für API/Scan/Response/Freigaben |
| `p22_audit_events` | eigene Auditkette zusätzlich zu `audit_log` | Objekt, Aktion, Akteur, Detail mit alt/neu/Grund |

## Gesperrte Einstellungen
Folgende Schlüssel werden nie über die API verändert:
`cloud.api.fetch_enabled`, `cloud.active.scan_enabled`,
`cloud.response.production_enabled`, `cloud.approvals.required`.
Sie bleiben in der Datenbank `0`/`2` und werden in der Ansicht aus `soc/config.py` gespiegelt.

## Seed
`_seed_cloud()` legt die P4-Regel `p22-cloud-high` an. Conditions verlangen
`event_type=generic`, `severity=high|critical` und `source` enthält `PHASE22`.
Es werden keine Cloud-Verbindungen, Ressourcen oder Erfolgsergebnisse vorbelegt.
