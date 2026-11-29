# P20 – RBAC

## Berechtigungen
| Berechtigung | Zweck |
|---|---|
| `email.view` | Lesezugriff auf alle Email-Intelligence-Ansichten |
| `email.message.ingest` | lokale Aufnahme einer Nachricht |
| `email.analyze` | Analyse-Neuberechnung und Finding-Entscheidungen |
| `email.campaign.manage` | Kampagnenstatus und Zuordnung bearbeiten |
| `email.response.manage` | Dry-Run vorbereiten und Freigabe dokumentieren |
| `email.export` | JSON-/CSV-Bericht erstellen |
| `email.settings.manage` | Grenzwerte ändern |

Kritisch: `email.message.ingest`, `email.response.manage`, `email.settings.manage`.

## Rollenbündel
- `read_only`: nur `email.view`.
- `analyst_l1`: `email.view`.
- `analyst_l2`: `email.view`, `email.message.ingest`, `email.analyze`,
  `email.campaign.manage`, `email.export`.
- `analyst_l3`, `admin`, `superadmin`: zusätzlich `email.response.manage` und
  `email.settings.manage`.
- `auditor`: `email.view` und `email.export`.

## Durchsetzung
`security.require(...)` wird serverseitig je Route geprüft; die Frontend-Navigation und
Schaltflächen sind zusätzlich an `can(...)` gebunden, aber nicht die Sicherheitsgrenze.
Jede Mutation ruft `email_intel.audit_change(...)`, das eine Begründung erzwingt und sowohl
`audit_log` als auch `p20_audit_events` schreibt. Audit-Details enthalten `ts`, `old`, `new`
und `reason`; Geheimniswerte werden vorher maskiert.

## Nicht erlaubt
- kein Benutzer ohne `email.message.ingest` kann Nachrichten einstellen;
- kein Benutzer ohne `email.response.manage` kann Freigaben erteilen;
- kein Benutzer kann `email.url.fetch_enabled`, `email.external.ingest_enabled` oder
  `email.attachment.execution_enabled` aktivieren;
- keine Rolle erhält die Möglichkeit, Postfächer, Firewalls oder DNS zu ändern.
