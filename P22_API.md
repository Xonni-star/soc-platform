# P22 – API

Basis: `/api/cloud`. Alle Endpunkte benötigen Authentifizierung und ein Passwort-Session-Token.
Alle Mutationen verwenden Pydantic-Modelle mit `extra="forbid"` und eine nicht leere
`reason`. Die OpenAPI-Spezifikation enthält **64 Pfade / 72 Operationen**.

Es gibt bewusst keine Pfade für Cloud-API-Abruf, aktives Scannen, Verbindungsaufbau,
Remote-Ausführung oder produktive Änderungen: `/fetch`, `/scan`, `/connect`, `/apply`,
`/execute` und `/verify` existieren nicht.

## Leseendpunkte (`cloud.view`)

| Methode | Pfad | Inhalt |
|---|---|---|
| GET | `/overview` | Kennzahlen, Grenzen und Hinweis „keine Live-Verbindung“ |
| GET | `/providers` | AWS/Azure/GCP-Katalog, ausschließlich `prepared_unverified` |
| GET | `/accounts` | Cloud-Konten aus lokalen Inventaren |
| GET | `/accounts/{account_uid}` | Konto mit Ressourcen, Connectoren und Syncs |
| GET | `/account-structure` | Organization, Subscription, Project, Region |
| GET | `/topology` | Ressourcenknoten und dokumentierte Beziehungen |
| GET | `/activity` | lokale Cloud-Aktivitäten, filterbar nach `action` |
| GET | `/connectors` | vorbereitete, unverifizierte Connectoren |
| GET | `/connector-health` | lokale Health-Einträge, Quota/Rate-Limit `nicht abgefragt` |
| GET | `/connector-syncs` | Sync-Historie inklusive Fehlern und Retry-Zähler |
| GET | `/connector-tests` | dokumentierte lokale Konfigurationstests |
| GET | `/inventories` | lokale Importe mit Hash, Größe und Ressourcenanzahl |
| GET | `/resources` | Ressourcen filtern nach `q`, `min_risk`, `provider`, `limit`, `offset` |
| GET | `/resources/{resource_uid}` | vollständige Ressource mit Korrelationen und Kontext |
| GET | `/services` | Dienste aus lokalen Inventaren |
| GET | `/identities` | Cloud-Principals mit echten P19-Treffern |
| GET | `/permissions` | dokumentierte Berechtigungen |
| GET | `/networks` | Netzwerkbereiche |
| GET | `/storages` | Storage-Merkmale |
| GET | `/encryption` | Verschlüsselungsstatus |
| GET | `/secrets` | nur Fingerabdrücke und `[REDACTED]` |
| GET | `/configs` | redigierte Konfigurationswerte |
| GET | `/compliance` | P12-Links inkl. aktuellem Assessment-Status |
| GET | `/vulnerabilities` | P8-Links mit P11-Risikokontext |
| GET | `/threat-intel` | lokale IOC-Treffer und vorhandene Feeds |
| GET | `/assets` | P18-CMDB-Treffer |
| GET | `/risk` | P11-Bewertungen |
| GET | `/events` | echte P4-Ereignisse und verknüpfte P6-Incidents |
| GET | `/detection` | P4-Regel, Rule Executions, Alerts und P10-SOAR-Ausführungen |
| GET | `/findings` | Findings, filterbar nach Status und Schwere |
| GET | `/cspm/rules` | 22 versionierte CSPM-Regeln |
| GET | `/cspm/results` | CSPM-Ergebnisse je Ressource und Regel |
| GET | `/cspm/history` | Aktivierung, Deaktivierung und Regeländerungen |
| GET | `/cspm/exceptions` | Ausnahmen mit Owner, Frist und Status |
| GET | `/remediations` | Maßnahmen mit Owner, Frist, Nachweis und Retest |
| GET | `/containers` | Container und Laufzeitmerkmale |
| GET | `/images` | Images, CVEs und Signaturstatus |
| GET | `/container-events` | redigierte Container-Ereignisse |
| GET | `/kubernetes/clusters` | Cluster und API-Exposition |
| GET | `/kubernetes/resources` | Kubernetes-Ressourcen und Risikomerkmale |
| GET | `/kubernetes/events` | Kubernetes-Ereignisse |
| GET | `/workloads` | Workloads und Prozessanomalien |
| GET | `/investigations` | Untersuchungen inklusive Belegen |
| GET | `/ti-enrichments` | lokale STIX-/IOC-Anreicherungen mit Quelle und Konfidenz |
| GET | `/ai-analyses` | lokale KI-Empfehlungen mit Quellenangaben |
| GET | `/incidents` | echte P6-Incidents, keine parallele Verwaltung |
| GET | `/response-actions` | Dry-Runs und Freigabestatus |
| GET | `/audit` | Einträge der eigenen Cloud-Auditkette |
| GET | `/settings` | Grenzwerte und gesperrte externe Zugriffe |
| GET | `/reports/catalog` | 15 benannte Berichtstypen |
| GET | `/reports` | erzeugte Berichte mit Zeitraum, Methode und Quellen |

## Mutationen

| Methode | Pfad | Recht | Hinweis |
|---|---|---|---|
| POST | `/connectors` | `cloud.connector.prepare` | nur `aws`, `azure`, `gcp`; immer `prepared_unverified` |
| POST | `/inventories` | `cloud.inventory.import` | lokales JSON-Dokument, kein Fetch |
| POST | `/refresh` | `cloud.analyze` | Rekorrelation vorhandener Ressourcen |
| PATCH | `/findings/{finding_uid}` | `cloud.analyze` | Statusänderung nur mit Begründung |
| PATCH | `/cspm/rules/{rule_id}` | `cloud.cspm.manage` | Aktivierung, Deaktivierung, Severity, Versionierung |
| POST | `/cspm/rules/{rule_id}/test` | `cloud.cspm.manage` | Regeltest gegen ein lokales Beispielobjekt |
| POST | `/cspm/exceptions` | `cloud.cspm.manage` | Ausnahme mit Owner, Frist und Begründung |
| PATCH | `/cspm/exceptions/{exception_uid}` | `cloud.cspm.manage` | Widerruf oder Statusänderung |
| POST | `/remediations` | `cloud.remediation.manage` | Maßnahme zu einem echten Finding |
| PATCH | `/remediations/{remediation_uid}` | `cloud.remediation.manage` | Status, Nachweis, Retest, Verifikation |
| POST | `/investigations` | `cloud.investigation.manage` | Untersuchung mit echtem P6-Incidentbezug |
| PATCH | `/investigations/{investigation_uid}` | `cloud.investigation.manage` | Fortschritt, Zusammenfassung, Beleg |
| POST | `/connectors/{connector_uid}/test` | `cloud.connector.manage` | lokale Prüfung, kein API-Aufruf |
| POST | `/connectors/{connector_uid}/retry` | `cloud.connector.manage` | Retry nur dokumentiert |
| POST | `/ti-enrichments/stix` | `cloud.ti.import` | lokales STIX-2-Bundle, kein TAXII-Abruf |
| POST | `/ai-analyses` | `cloud.ai.analyze` | lokale Empfehlung, Injection-Schutz, keine Änderung |
| POST | `/response-actions` | `cloud.response.manage` | `dry_run=true` zwingend |
| POST | `/response-actions/{action_uid}/approve` | `cloud.response.approve` | zwei unterschiedliche Genehmiger |
| POST | `/settings` | `cloud.settings.manage` | nur whitelistbare Grenzwerte |
| POST | `/resources/{resource_uid}/report` | `cloud.export` | Download als JSON oder CSV |
| POST | `/reports/generate` | `cloud.report.generate` | 15 Berichtstypen als JSON, CSV oder PDF |

## Berichtstypen

`cloud_security_overview`, `cloud_asset_inventory`, `cloud_security_posture_assessment`,
`cspm_findings`, `cloud_threat_detection`, `iam_risk_assessment`, `cloud_network_security`,
`storage_security`, `container_security`, `kubernetes_security`, `cloud_vulnerability_report`,
`cloud_compliance_assessment`, `cloud_risk_report`, `cloud_incident_report`,
`executive_cloud_security_report`.

Jeder Bericht enthält `berichtstyp`, `erstellt_am`, `zeitraum`, `methode`, `quellen` und einen
Hinweis auf fehlende Live-Verbindung sowie redigierte Geheimnisse.
