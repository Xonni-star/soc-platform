# P27 – API-Vertrag: Patch Operations

Basis: `4718762` (P26) · Prefix: `/api/patch-operations` · 55 eindeutige Pfade

Alle Endpunkte erfordern Authentifizierung. Lesezugriffe benötigen
`patch.view`. Schreibzugriffe benötigen die in der Tabelle genannte Berechtigung
und ein nicht leeres `reason`. Alle Pydantic-Modelle sind strikt
(`extra="forbid"`). Antworten enthalten keine Klarnamen, Kontaktdaten, Secrets
oder echten Zugangsdaten.

| Pfad | Methoden | Berechtigung (Mutation) |
|---|---|---|
| `/overview` | GET | – |
| `/settings` | GET, POST | `patch.policy.manage` |
| `/audit` | GET | – |
| `/sources` | GET | – |
| `/sources/import` | POST | `patch.finding.manage` |
| `/connectors` | GET, POST | `patch.policy.manage` |
| `/connector-tests` | GET | – |
| `/connectors/{connector_uid}/test` | POST | `patch.policy.manage` |
| `/connectors/{connector_uid}/retry` | POST | `patch.policy.manage` |
| `/entities/{table}` | GET, POST | tabellenspezifisch |
| `/correlations` | GET | – |
| `/findings` | GET | – |
| `/findings/{finding_uid}/prioritize` | POST | `patch.prioritization.manage` |
| `/prioritizations` | GET | – |
| `/exceptions` | GET | – |
| `/exceptions/{exception_uid}/approve` | POST | `patch.exception.approve` |
| `/tasks` | GET | – |
| `/tasks/{task_uid}/status` | POST | `patch.task.manage` |
| `/task-dependencies` | GET | – |
| `/asset-groups` | GET | – |
| `/asset-group-members` | GET | – |
| `/policies` | GET | – |
| `/catalog` | GET | – |
| `/packages` | GET | – |
| `/compliance` | GET | – |
| `/sla-policies` | GET | – |
| `/sla-tracking` | GET | – |
| `/maintenance-windows` | GET | – |
| `/schedule-entries` | GET | – |
| `/change-records` | GET | – |
| `/deployment-plans` | GET | – |
| `/plan-steps` | GET | – |
| `/deployment-runs` | GET | – |
| `/deployment-runs/{run_uid}/approve` | POST | `patch.deployment.approve` |
| `/deployment-runs/{run_uid}/start` | POST | `patch.deployment.manage` |
| `/run-targets` | GET | – |
| `/rollback-plans` | GET | – |
| `/rollback-actions` | GET | – |
| `/verifications` | GET | – |
| `/verifications/{verification_uid}/verify` | POST | `patch.verification.manage` |
| `/test-results` | GET | – |
| `/evidence` | GET | – |
| `/metrics` | GET | – |
| `/analytics-snapshots` | GET | – |
| `/lessons-learned` | GET | – |
| `/compliance-records` | GET | – |
| `/notifications` | GET | – |
| `/notifications/{notification_uid}/acknowledge` | POST | `patch.maintenance.manage` |
| `/notification-templates` | GET | – |
| `/ai-analyses` | GET, POST | `patch.ai.analyze` |
| `/reports/catalog` | GET | – |
| `/reports` | GET | – |
| `/reports/generate` | POST | `patch.export` |
| `/baselines` | GET | – |
| `/export-audit` | GET | – |

## Besondere Regeln

- `sources/import` akzeptiert ausschließlich ein lokales, nicht vertrauenswürdiges
  JSON-Dokument. Es findet kein Fetch statt. P8-Schwachstellen und Assets werden
  nur als Referenz übernommen; es werden keine CVE- oder Inventory-Datensätze
  angelegt.
- `connectors` erzeugen ausschließlich `prepared_unverified`-Einträge mit
  `enabled=0`, `verified=0`, maskierten Endpunkten und maskierten
  Credential-Referenzen. `test` und `retry` dokumentieren nur den Status und
  tätigen keine Netzwerkaufrufe.
- `approve` benötigt zwei verschiedene Freigaber; der Antragsteller ist
  ausgeschlossen. Eine zweite Freigabe durch denselben Benutzer wird abgelehnt.
- `start` ist nur nach Freigabe erlaubt und führt einen lokalen Dry-Run aus.
  `PATCH_DEPLOYMENT_EXECUTION_ENABLED` bleibt hart `False`; es wird nichts
  tatsächlich deployt und keine externe Kommunikation ausgelöst.
- `ai-analyses` nutzt ausschließlich die lokale deterministische P13-Engine.
  Prompt-Injection wird blockiert und protokolliert.
- `reports/generate` unterstützt die 11 P27-Typen als `json`, `csv` und `pdf`.
  Downloads setzen `Content-Disposition: attachment` und `X-Report-Uid`.

## Korrelationen

`/correlations` liest vorhandene lokale P8-Daten über Referenzen, zum Beispiel
`vulnerability_ref`, `asset_ref` und `finding_ref`. Ohne echte Treffer bleiben
die Abschnitte leer. Es werden keine Werte erfunden und kein P23-Modul
simuliert.
