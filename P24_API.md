# P24 – API

Basis: `/api/data-security`. Alle Antworten basieren auf lokalen Daten. Die
OpenAPI-Spezifikation enthält exakt 55 P24-Pfade.

## Lesend (`data.view`)

- `/overview`, `/settings`, `/audit`
- `/sources`, `/inventories`, `/connectors`, `/connector-tests`, `/connector-syncs`
- `/assets`, `/assets/{asset_uid}`, `/discovery-events`, `/classifications`,
  `/classification-rules`, `/findings`, `/reviews`
- `/dlp/policies`, `/dlp/policy-versions`, `/dlp/policy-history`, `/dlp/exceptions`,
  `/dlp/events`
- `/exfiltration/findings`, `/insider/indicators`
- `/access-events`, `/transfer-events`, `/file-events`, `/db-servers`, `/db-activities`,
  `/baselines`, `/risk`, `/correlations`, `/incidents`
- `/investigations`, `/investigation-steps`, `/evidence`
- `/response-actions`, `/approvals`, `/ai-analyses`
- `/retention/policies`, `/retention/runs`
- `/reports/catalog`, `/reports`

## Mutationen

| Methode | Pfad | Recht |
| --- | --- | --- |
| POST | `/settings` | `data.settings.manage` |
| POST | `/connectors` | `data.source.manage` |
| POST | `/connectors/{connector_uid}/test` | `data.source.manage` |
| POST | `/connectors/{connector_uid}/retry` | `data.source.manage` |
| POST | `/inventories` | `data.inventory.import` |
| PATCH | `/classification-rules/{rule_uid}` | `data.classification.manage` |
| PATCH | `/findings/{finding_uid}` | `data.classification.manage` |
| POST | `/reviews` | `data.classification.manage` |
| POST | `/reviews/{review_uid}/decide` | `data.classification.manage` |
| POST | `/dlp/policies` | `data.dlp.manage` |
| PATCH | `/dlp/policies/{policy_id}` | `data.dlp.manage` |
| POST | `/dlp/exceptions` | `data.dlp.manage` |
| PATCH | `/dlp/exceptions/{exception_uid}` | `data.dlp.manage` |
| PATCH | `/dlp/events/{event_uid}` | `data.event.manage` |
| POST | `/exfiltration/findings/{finding_uid}/review` | `data.event.manage` |
| POST | `/insider/indicators/{indicator_uid}/review` | `data.event.manage` |
| POST | `/investigations` | `data.investigation.manage` |
| PATCH | `/investigations/{investigation_uid}` | `data.investigation.manage` |
| POST | `/evidence` | `data.evidence.manage` |
| POST | `/response-actions` | `data.response.manage` |
| POST | `/response-actions/{action_uid}/approve` | `data.response.approve` |
| POST | `/ai-analyses` | `data.ai.analyze` |
| POST | `/retention/policies` | `data.settings.manage` |
| POST | `/retention/runs/{policy_uid}/run` | `data.settings.manage` |
| POST | `/reports/generate` | `data.export` |

Alle Mutationsmodelle verwenden `extra="forbid"` und verlangen eine Begründung.
Es gibt keine Endpunkte für Fetch, Scan, Connect, Apply, Execute oder Verify.

## Minimale Inventarstruktur

```json
{
  "assets": [{"name": "kunden.csv", "classification": "confidential",
              "owner": "team", "data_types": ["personal"]}],
  "access_events": [],
  "transfer_events": [],
  "file_events": [],
  "db_activities": [],
  "insider_hints": []
}
```

Der Import liefert Zählungen für Assets, Findings, DLP-Ereignisse, SOC-Ereignisse,
Exfiltrationshinweise und Insider-Hinweise. Er merkt sich den kanonischen Hash des
Dokuments und lehnt Duplicate ab.

## Berichtstypen

`data_security_overview`, `data_inventory`, `data_classification_report`,
`dlp_monitoring_report`, `data_exfiltration_report`, `insider_risk_report`,
`sensitive_access_report`, `email_data_protection_report`, `web_data_protection_report`,
`cloud_data_protection_report`, `database_activity_report`, `data_incident_report`.

Formate: `json`, `csv`, `pdf`. Jeder Bericht enthält Quellen, Erstellungszeitpunkt,
Zeitraum, Methode und maskierte Werte.
