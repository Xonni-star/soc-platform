# P21 – RBAC

## Berechtigungen
| Berechtigung | Zweck |
|---|---|
| `web.view` | Lesezugriff auf alle Web-Security-Ansichten |
| `web.spec.import` | OpenAPI-Dokument als untrusted Daten importieren |
| `web.analyze` | Analyse-Neuberechnung und Finding-Entscheidungen |
| `web.response.manage` | Response-Dry-Run vorbereiten |
| `web.response.approve` | kritische Response-Aktionen freigeben |
| `web.export` | Web-Sicherheitsberichte erstellen |
| `web.settings.manage` | Web-Grenzwerte ändern |

Kritisch: `web.spec.import`, `web.response.manage`, `web.response.approve`,
`web.settings.manage`. Diese Rechte darf nur ein Super Admin vergeben.

## Rollenbündel
- `read_only`: nur `web.view`.
- `analyst_l1`: `web.view`.
- `analyst_l2`: `web.view`, `web.spec.import`, `web.analyze`, `web.export`.
- `analyst_l3`: zusätzlich `web.response.manage`.
- `soc_admin`, `soc_manager`: zusätzlich `web.response.approve` und
  `web.settings.manage`.
- `auditor`: `web.view` und `web.export`.

## Durchsetzung
`security.require(...)` wird serverseitig je Route geprüft; die Frontend-Navigation und
Schaltflächen sind zusätzlich an `can(...)` gebunden, aber nicht die Sicherheitsgrenze.
Jede Mutation ruft `web_intel.audit_change(...)`, das eine Begründung erzwingt und sowohl
`audit_log` als auch `p21_audit_events` schreibt. Audit-Details enthalten `ts`, `old`, `new`
und `reason`; Geheimniswerte werden vorher maskiert.

## Vier-Augen-Prinzip
Die Freigabe benötigt zwei unterschiedliche Benutzer mit `web.response.approve`. Der
Antragsteller darf nicht selbst freigeben; eine erneute Freigabe durch denselben Benutzer
wird abgelehnt. Jede einzelne Freigabe wird mit Genehmiger, Zeitpunkt und Begründung in
`p21_approvals` und im zentralen Audit gespeichert.

## Nicht erlaubt
- kein Benutzer ohne `web.spec.import` kann Spezifikationen importieren;
- kein Benutzer ohne `web.response.manage` kann Response-Anträge erstellen;
- kein Benutzer kann `web.url.fetch_enabled`, `web.active.scan_enabled`,
  `web.response.production_enabled` oder `web.approvals.required` aktivieren;
- keine Rolle erhält die Möglichkeit, WAF, Firewall, DNS oder Anwendungen produktiv zu ändern.
