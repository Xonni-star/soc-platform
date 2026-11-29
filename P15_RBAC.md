# P15 – RBAC und Audit

## Neue Berechtigungen

`quality.view`, `quality.review`, `quality.issue.manage`, `quality.rca.manage`, `quality.improvement.manage`, `quality.change.manage`, `quality.test.run`, `quality.test.cancel`, `quality.slo.manage`, `quality.report.manage`, `quality.settings.manage`.

`quality.test.run`, `quality.test.cancel`, `quality.settings.manage` und `quality.report.manage` sind als kritisch eingestuft bzw. nur administrativen Rollenbündeln zugeordnet. Super-Admins behalten wie im bestehenden SOC alle Rechte.

## Rollenmatrix (Auszug)

| Rolle | Lesezugriff | Mutationen |
|---|---|---|
| `admin` / Super-Rolle | ja | alle Quality-Aktionen |
| `analyst` | ja | Reviews, Issues, RCA, Improvements, Changes, SLO, Reports |
| `auditor` | ja | Reports |
| `read_only` | ja | keine |

## Durchsetzung

Jeder Router verwendet `Depends(security.require(...))`; die UI blendet Aktionen nur zusätzlich ein (`can(...)`), ist aber nicht die Sicherheitsgrenze. Getestet wurde explizit, dass `read_only` alle Lesendpunkte nutzen, aber keine Mutation ausführen darf.

## Audit-Format

`quality.audit_change()` schreibt in `audit_log`:

- `actor`, `actor_id`, `ip`
- `action` (z. B. `quality_issue_updated`)
- `entity`, `entity_id`
- `detail` als JSON mit `ts`, `old`, `new`, `reason`

Beispielaktionen: `quality_test_started`, `quality_test_cancelled`, `quality_test_finished`, `quality_detection_review_created`, `quality_issue_created/updated`, `quality_rca_created`, `quality_improvement_created`, `quality_change_created/updated`, `quality_slo_target_created`, `quality_slo_evaluated`, `quality_report_created`, `quality_settings_updated`.
