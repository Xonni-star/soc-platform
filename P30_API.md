# P30 – API-Vertrag (`/api/secmetrics`)

Exakt 55 eindeutige Pfade. Alle Endpunkte erfordern Authentifizierung. GETs benötigen
`secmetrics.view`; Mutationen benötigen das genannte Recht sowie ein nicht leeres `reason`.
Request-Modelle verwenden `extra="forbid"`. Es gibt keine Netzwerk-, Fetch- oder
destruktiven Endpunkte.

| # | Pfad | Methoden | Recht (Mutation) |
|---:|---|---|---|
| 1 | `/overview` | GET | – |
| 2 | `/settings` | GET, POST | `secmetrics.policy.manage` |
| 3 | `/audit` | GET | – |
| 4 | `/sources` | GET | – |
| 5 | `/sources/import` | POST | `secmetrics.source.manage` |
| 6 | `/connectors` | GET, POST | `secmetrics.connector.manage` |
| 7 | `/connector-tests` | GET | – |
| 8 | `/connectors/{connector_uid}/test` | POST | `secmetrics.connector.manage` |
| 9 | `/connectors/{connector_uid}/retry` | POST | `secmetrics.connector.manage` |
| 10 | `/entities/{table}` | GET, POST | je Tabelle: `secmetrics.definition.manage`, `secmetrics.cost.manage`, `secmetrics.strategy.manage`, `secmetrics.alert.manage`, `secmetrics.approval.manage`, `secmetrics.source.manage` oder `secmetrics.connector.manage` |
| 11 | `/correlations` | GET | – |
| 12 | `/catalog` | GET | – |
| 13 | `/definitions` | GET | – |
| 14 | `/definition-versions` | GET | – |
| 15 | `/dimensions` | GET | – |
| 16 | `/data-points` | GET | – |
| 17 | `/aggregates` | GET | – |
| 18 | `/snapshots` | GET | – |
| 19 | `/snapshot-series` | GET | – |
| 20 | `/targets` | GET | – |
| 21 | `/slo-evaluations` | GET | – |
| 22 | `/alerts` | GET | – |
| 23 | `/alerts/{alert_uid}/status` | POST | `secmetrics.alert.manage` |
| 24 | `/alert-history` | GET | – |
| 25 | `/alert-routes` | GET | – |
| 26 | `/event-links` | GET | – |
| 27 | `/incident-links` | GET | – |
| 28 | `/operational` | GET | – |
| 29 | `/incidents` | GET | – |
| 30 | `/alert-metrics` | GET | – |
| 31 | `/detections` | GET | – |
| 32 | `/analysts` | GET | – |
| 33 | `/teams` | GET | – |
| 34 | `/sla` | GET | – |
| 35 | `/efficiency` | GET | – |
| 36 | `/soar` | GET | – |
| 37 | `/threat-intel` | GET | – |
| 38 | `/vulnerabilities` | GET | – |
| 39 | `/risks` | GET | – |
| 40 | `/compliance` | GET | – |
| 41 | `/quality` | GET | – |
| 42 | `/costs` | GET | – |
| 43 | `/capacity` | GET | – |
| 44 | `/strategy` | GET | – |
| 45 | `/strategy/objectives` | GET | – |
| 46 | `/strategy/initiatives` | GET | – |
| 47 | `/executive` | GET | – |
| 48 | `/reports/catalog` | GET | – |
| 49 | `/reports` | GET | – |
| 50 | `/reports/generate` | POST | `secmetrics.export` |
| 51 | `/notifications` | GET | – |
| 52 | `/ai-analyses` | GET, POST | `secmetrics.ai.analyze` |
| 53 | `/export-audit` | GET | – |
| 54 | `/recalculate` | POST | `secmetrics.snapshot.manage` |
| 55 | `/baseline` | GET | – |

## Berichtstypen (16)

`daily_soc`, `weekly_soc`, `monthly_soc`, `quarterly_soc`, `annual_soc`,
`executive_security`, `incident_performance`, `sla_performance`, `detection_coverage`,
`analyst_workload`, `team_performance`, `vulnerability_remediation`,
`compliance_performance`, `security_cost`, `capacity_planning`, `strategic_security`.

Formate: `json`, `csv`, `xlsx`, `pdf`. Antwortheader: `X-Report-Uid` und
`Content-Disposition: attachment`. Unbekannte Typen/Formate werden abgelehnt.

## Antwortprinzip

Jede Aggregation liefert `period`, `items` mit `metric_uid`, `value`, `value_kind`,
`data_available`, `data_quality`, `sources`, `limitations` und `generated_at`.
Fehlende Quellen erzeugen `value = null`, `value_kind = "missing"`, `data_available = 0`.
