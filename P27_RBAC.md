# P27 – RBAC: Patch Operations

## Berechtigungen (21)

| Berechtigung | Zweck |
|---|---|
| `patch.view` | lesender Zugriff auf alle P27-Ansichten und GET-Endpunkte |
| `patch.finding.manage` | lokale Finding-Referenzen und Importe pflegen |
| `patch.prioritization.manage` | Priorisierungen mit Begründung erfassen |
| `patch.exception.manage` | Ausnahmen und Risikoakzeptanzen vorbereiten |
| `patch.exception.approve` | Ausnahmen mit Vier-Augen-Prinzip freigeben |
| `patch.task.manage` | Remediation-Aufgaben und Status pflegen |
| `patch.assetgroup.manage` | Patch-Gruppen und referenzierte Mitglieder pflegen |
| `patch.policy.manage` | Richtlinien, Einstellungen und Connectoren vorbereiten |
| `patch.catalog.manage` | lokalen Patch-Katalog und Pakete pflegen |
| `patch.compliance.manage` | Compliance-Einträge pflegen |
| `patch.sla.manage` | SLA-Ziele und -Verfolgung pflegen |
| `patch.maintenance.manage` | Wartungsfenster, Termine und Benachrichtigungen pflegen |
| `patch.change.manage` | Change-Dokumentation pflegen |
| `patch.plan.manage` | Deployment- und Rollback-Pläne pflegen |
| `patch.deployment.manage` | Deployment-Läufe vorbereiten und Dry-Runs starten |
| `patch.deployment.approve` | Deployment-Läufe mit Vier-Augen-Prinzip freigeben |
| `patch.rollback.manage` | Rollback-Pläne und Aktionen pflegen |
| `patch.verification.manage` | Verifikationen und Testergebnisse erfassen |
| `patch.evidence.manage` | Nachweise und Lessons Learned pflegen |
| `patch.ai.analyze` | lokal-deterministische KI-Analyse aufrufen |
| `patch.export` | Berichte erzeugen und Exporte auditieren |

## Rollen

- `read_only`: ausschließlich `patch.view`.
- `analyst_l2`: zusätzlich `patch.finding.manage` und `patch.task.manage`.
- `soc_admin`: alle Rechte einschließlich der beiden Freigaberechte.

## Kritische Rechte

`patch.view`, `patch.export` und `patch.ai.analyze` sind **nicht** kritisch.
Alle übrigen `patch.*`-Rechte sind kritisch und dürfen nicht mit diesen drei
Rechten kombiniert werden. Freigaberechte sind ausschließlich `soc_admin` vorbehalten.

## Freigabeprozess

Für Ausnahmen und Deployment-Läufe gelten zwei verschiedene Freigaber. Der
Antragsteller darf nicht selbst freigeben. Eine erneute Freigabe durch denselben
Benutzer wird abgelehnt. Jede Freigabe wird in `p27_approvals`, im zentralen
Audit und in `p27_audit_events` dokumentiert. Ein Deployment-Dry-Run ist erst
nach zwei gültigen Freigaben möglich; die Freigabe ersetzt keine echte
Change-Genehmigung außerhalb der lokalen SOC-Plattform.
