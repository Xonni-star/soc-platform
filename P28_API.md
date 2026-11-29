# P28 – API-Vertrag (`/api/security-architecture`)

Exakt **55 eindeutige Pfade** unter `/api/security-architecture`. Alle
Endpunkte erfordern Authentifizierung. Jeder GET-Pfad benötigt
`archsec.view`; jeder schreibende Pfad benötigt das genannte Recht, ein nicht
leeres `reason` (1–500 Zeichen), `extra='forbid'` und erzeugt Audit-Einträge in
`p28_audit` und `audit_log`.

| # | Pfad | Methoden | Recht (Mutation) |
|---:|---|---|---|
| 1 | `/overview` | GET | – |
| 2 | `/settings` | GET, POST | `archsec.policy.manage` |
| 3 | `/settings/hard-boundaries` | GET | – |
| 4 | `/audit` | GET | – |
| 5 | `/health` | GET | – |
| 6 | `/sources` | GET | – |
| 7 | `/sources/import` | POST | `archsec.source.manage` |
| 8 | `/connectors` | GET, POST | `archsec.connector.manage` |
| 9 | `/connector-tests` | GET | – |
| 10 | `/connector-tests/{test_uid}` | GET | – |
| 11 | `/connectors/{connector_uid}/test` | POST | `archsec.connector.manage` |
| 12 | `/connectors/{connector_uid}/retry` | POST | `archsec.connector.manage` |
| 13 | `/entities/{table}` | GET, POST | je Tabelle, siehe Matrix unten |
| 14 | `/entities/{table}/{uid}` | POST | je Tabelle, siehe Matrix unten |
| 15 | `/references` | GET | – |
| 16 | `/inventory` | GET | – |
| 17 | `/component-links` | GET | – |
| 18 | `/zones` | GET | – |
| 19 | `/boundaries` | GET | – |
| 20 | `/boundary-controls` | GET | – |
| 21 | `/data-flows` | GET | – |
| 22 | `/flow-steps` | GET | – |
| 23 | `/controls` | GET | – |
| 24 | `/control-mappings` | GET | – |
| 25 | `/decisions` | GET | – |
| 26 | `/decisions/{decision_uid}/options` | GET | – |
| 27 | `/reviews` | GET | – |
| 28 | `/reviews/{review_uid}/findings` | GET | – |
| 29 | `/exceptions` | GET | – |
| 30 | `/exceptions/{exception_uid}/conditions` | GET | – |
| 31 | `/risks` | GET | – |
| 32 | `/risks/{risk_uid}/treatments` | GET | – |
| 33 | `/posture` | GET | – |
| 34 | `/posture/assess` | POST | `archsec.posture.manage` |
| 35 | `/posture/history` | GET | – |
| 36 | `/evidence` | GET | – |
| 37 | `/evidence/links` | GET | – |
| 38 | `/changes` | GET | – |
| 39 | `/changes/{change_uid}/impacts` | GET | – |
| 40 | `/gaps` | GET | – |
| 41 | `/objectives` | GET | – |
| 42 | `/initiatives` | GET | – |
| 43 | `/metrics` | GET | – |
| 44 | `/data-points` | GET | – |
| 45 | `/snapshots` | GET | – |
| 46 | `/baseline` | GET | – |
| 47 | `/analysis` | GET, POST | `archsec.analysis.run` |
| 48 | `/notifications` | GET | – |
| 49 | `/approvals` | GET | – |
| 50 | `/approvals/{approval_uid}/decide` | POST | `archsec.approval.manage` |
| 51 | `/recalculate` | POST | `archsec.posture.manage` |
| 52 | `/reports/catalog` | GET | – |
| 53 | `/reports` | GET | – |
| 54 | `/reports/generate` | POST | `archsec.export` |
| 55 | `/export-audit` | GET | – |

## Schreibrechte nach Entitätstabelle

| Tabelle(n) | Recht |
|---|---|
| `p28_settings`, `p28_audit`, `p28_objectives`, `p28_initiatives`, `p28_metrics`, `p28_baselines`, `p28_flag_state`, `p28_notifications` | `archsec.policy.manage` |
| `p28_sources` | `archsec.source.manage` |
| `p28_connectors`, `p28_connector_tests` | `archsec.connector.manage` |
| `p28_approvals` | `archsec.approval.manage` |
| `p28_references` | `archsec.reference.manage` |
| `p28_components`, `p28_component_links` | `archsec.inventory.manage` |
| `p28_trust_zones`, `p28_zone_boundaries` | `archsec.zone.manage` |
| `p28_boundary_controls` | `archsec.boundary.manage` |
| `p28_data_flows`, `p28_flow_steps` | `archsec.flow.manage` |
| `p28_controls`, `p28_control_mappings` | `archsec.control.manage` |
| `p28_decisions`, `p28_decision_options` | `archsec.decision.manage` |
| `p28_reviews`, `p28_review_schedule`, `p28_review_findings` | `archsec.review.manage` |
| `p28_exceptions`, `p28_exception_conditions` | `archsec.exception.manage` |
| `p28_architecture_risks`, `p28_risk_treatments` | `archsec.risk.manage` |
| `p28_posture_scores`, `p28_posture_history`, `p28_data_points`, `p28_snapshots` | `archsec.posture.manage` |
| `p28_evidence_refs`, `p28_evidence_links` | `archsec.evidence.manage` |
| `p28_changes`, `p28_change_impacts`, `p28_gaps` | `archsec.change.manage` |
| `p28_analysis` | `archsec.analysis.run` |
| `p28_reports` | `archsec.report.manage` |
| `p28_export_audit` | `archsec.export` |

## Berichtstypen (11)

`inventory_register`, `trust_boundary_review`, `data_flow_map`,
`control_coverage`, `adr_register`, `review_findings`, `exception_register`,
`architecture_risk`, `posture_summary`, `change_history`,
`executive_architecture_brief`.

Formate: `json`, `csv`, `xlsx`, `pdf`. Jeder Export liefert
`X-Report-Uid`, `Content-Disposition: attachment`, echte Bytes und einen
Eintrag in `p28_export_audit`. Unbekannte Typen/Formate werden mit 400
abgelehnt; unbekannte Felder mit 422.

## Antwortprinzip und Grenzen

Aggregationen liefern `items`, `value_kind`, `data_available`, `data_quality`,
`sources`, `limitations` und `note`. Fehlende Werte sind immer
`value=null`, `value_kind="missing"`, `data_available=0`. Es gibt keine
Fetch-, Proxy-, Live-Feed-, Live-Discovery- oder destruktiven Massen-Endpunkte.
`/sources/import` nimmt nur lokale JSON-Dokumente mit Injection-Prüfung und
Redaction an. `/connectors/{uid}/test` und `/retry` bauen keine Verbindung auf;
sie dokumentieren nur lokal `not_verified` mit `network_calls=0`.
`/analysis` ist lokal deterministisch und nutzt keine externe KI; erkannte
Prompt-Injection wird blockiert und auditiert.
