# P22 – API

Basis: `/api/cloud`. Alle Endpunkte benötigen Authentifizierung und ein Passwort-Session-Token.
Alle Mutationen verwenden Pydantic-Modelle mit `extra="forbid"` und eine nicht leere
`reason`. Die OpenAPI-Spezifikation enthält 28 Pfade / 32 Operationen.

## Leseendpunkte (`cloud.view`)
| Methode | Pfad | Inhalt |
|---|---|---|
| GET | `/overview` | Kennzahlen und Grenzen; keine externen Verbindungen |
| GET | `/connectors` | vorbereitete, unverifizierte Connectoren |
| GET | `/inventories` | lokale Importe mit Hash und Ressourcenanzahl |
| GET | `/resources` | Ressourcen filtern nach `q`, `min_risk`, `provider`, `limit`, `offset` |
| GET | `/resources/{resource_uid}` | vollständige Ressource inkl. Korrelationen und P19/Finding-/Response-/Incidentkontext |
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
| GET | `/response-actions` | Dry-Runs und Freigabestatus |
| GET | `/audit` | Einträge der eigenen Cloud-Auditkette |
| GET | `/settings` | Grenzwerte und gesperrte externe Zugriffe |

## Mutationen
| Methode | Pfad | Recht | Hinweis |
|---|---|---|---|
| POST | `/connectors` | `cloud.connector.prepare` | nur `aws`, `azure`, `gcp`; immer `prepared_unverified` |
| POST | `/inventories` | `cloud.inventory.import` | lokales JSON-Dokument, kein Fetch |
| POST | `/resources/{resource_uid}/report` | `cloud.export` | Download als JSON oder CSV |
| POST | `/refresh` | `cloud.analyze` | Rekorrelation vorhandener Ressourcen |
| PATCH | `/findings/{finding_uid}` | `cloud.analyze` | Statusänderung nur mit Begründung |
| POST | `/response-actions` | `cloud.response.manage` | `dry_run=true` zwingend |
| POST | `/response-actions/{action_uid}/approve` | `cloud.response.approve` | zwei unterschiedliche Genehmiger |
| POST | `/settings` | `cloud.settings.manage` | nur whitelistbare Grenzwerte |

## Nicht vorhanden
Es gibt bewusst keine Pfade für Cloud-API-Abruf, aktives Scannen, Verbindungsaufbau,
Remote-Ausführung oder produktive Änderungen: `/fetch`, `/scan`, `/connect`, `/apply`,
`/execute`. Ein Aufruf solcher Pfade ist nicht möglich.
