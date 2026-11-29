# P14 – API-Referenz

Basis: `/api/command`. Authentifizierung wie im bestehenden SOC über
`Authorization: Bearer <token>` oder das bestehende Session-Cookie. Jede Route
ruft `security.require(<recht>)` auf.

## Lesende Endpunkte

| Methode | Pfad | Recht | Antwort (Auszug) |
| --- | --- | --- | --- |
| GET | `/overview` | `command_center.view` | `kpis`, `latest`, `sources_connected`, `limitations`, `generated_at` |
| GET | `/status` | `command_center.view` | `status`, `reasons`, `inputs`, `manual_status`, `health` |
| GET | `/settings` | `command_center.view` | vier numerische Schwellenwerte |
| GET | `/wall` | `operations.view` | `items`, `total`, `limit`, `offset`, `filters`, `last_updated_at`, `stale` |
| GET | `/analysts` | `analysts.view` | Aktive SOC-Benutzer, Status, Verfügbarkeit, Last |
| GET | `/teams` | `teams.view` | Teams, Mitglieder, offene Incidents |
| GET | `/tasks` | `operations.view` | Aufgaben mit `depends_on`, Filtern und Pagination |
| GET | `/incidents/{id}/command` | `incidents.view` | `roles`, `unassigned` |
| GET | `/escalation/rules` | `operations.view` | Regeln inkl. Kette, Cooldown, Maximum |
| GET | `/escalation/events` | `operations.view` | protokollierte Eskalationen (`limit`, `offset`) |
| GET | `/infrastructure` | `infrastructure.view` | `health`, `integration_types`, `groups`, `limitations` |
| GET | `/analytics?days=1..90` | `command_center.view` | `mtd`, `mtta`, `mttr`, `mtr`, `sla`, `trend` |
| GET | `/notifications` | `notifications.view` | Nachrichten, `routes`, Pagination |
| GET | `/notifications/routes` | `notifications.view` | Rollenrouten |
| GET | `/shifts` | `shift_management.view` | Schichten, Besetzung, Übergaben, Pagination |

Filter der Wall: `kind`, `severity`, `q`, `since`, `until`, `limit` (1–500),
`offset`. Filter der Tasks: `status`, `assignee`, `priority`, `incident_id`,
`limit`, `offset`. Benachrichtigungen: `role`, `q`, `limit`, `offset`.
Schichten: `from_ts`, `to_ts`, `limit`, `offset`.

## Schreibende Endpunkte

| Methode | Pfad | Recht | Kernfelder |
| --- | --- | --- | --- |
| POST | `/status` | `command_center.manage` | `status`, `reason` (≥ 3 Zeichen) |
| POST | `/settings` | `command_center.manage` | `updates` mit erlaubten Schlüsseln |
| PATCH | `/analysts/{user_id}/status` | `analysts.manage` | `status`, `note` |
| POST | `/analysts/{user_id}/availability` | `analysts.manage` | `starts_at`, `ends_at`, `status`, `reason` |
| DELETE | `/analysts/availability/{id}` | `analysts.manage` | – |
| POST | `/teams` | `teams.manage` | `id`, `name`, `description` |
| POST | `/teams/{team_id}/members` | `teams.manage` | `user_id`, `role` |
| DELETE | `/teams/{team_id}/members/{user_id}` | `teams.manage` | – |
| POST | `/tasks` | `tasks.manage` | `incident_id`, `title`, `priority`, `assigned_to`, `due_at` |
| PATCH | `/tasks/{id}` | `tasks.manage` | `updates` (nur `title`, `description`, `due_at`, `priority`, `status`) |
| POST | `/tasks/{id}/assign` | `tasks.assign` | `assigned_to` |
| POST | `/tasks/{id}/complete` | `tasks.manage` | Abhängigkeiten müssen erledigt sein |
| POST | `/tasks/{id}/dependencies` | `tasks.manage` | `depends_on` (gleicher Incident, kein Zyklus) |
| DELETE | `/tasks/{id}/dependencies/{depends_on}` | `tasks.manage` | – |
| POST | `/incidents/{id}/command/roles` | `incidents.coordinate` | `role`, `user_id` |
| DELETE | `/incidents/{id}/command/roles/{role}` | `incidents.coordinate` | – |
| POST | `/escalation/rules/simulate` | `operations.view` | Regelpayload, **keine** Speicherung |
| POST | `/escalation/rules` | `operations.manage` | Regelpayload |
| PATCH | `/escalation/rules/{id}` | `operations.manage` | Teilfelder, Zyklusprüfung |
| POST | `/escalation/rules/{id}/toggle` | `operations.manage` | `active` |
| POST | `/notifications/routes` | `notifications.manage` | `event_type`, `role`, `channels` |
| PATCH | `/notifications/routes/{id}` | `notifications.manage` | Teilfelder |
| DELETE | `/notifications/routes/{id}` | `notifications.manage` | – |
| POST | `/notifications/send` | `notifications.manage` | `event_type`, `title`, `recipient` **oder** `role`, `priority` |
| POST | `/shifts` | `shift_management.manage` | `id`, `name`, `team_id`, `starts_at`, `ends_at`, `notes` |
| POST | `/shifts/{id}/assign` | `shift_management.manage` | `user_id`, `role` |
| POST | `/shifts/{id}/handovers` | `shift_management.manage` | `from_user_id`, `to_user_id`, `summary`, `open_items` |
| POST | `/handovers/{id}/confirm` | `shift_management.manage` | nur Empfänger der Übergabe |

## Fehler und Audit

- `400`: ungültige Werte, unbekannte Felder, Zyklen, Doppelregeln, Zeitfenster.
- `404`: Objekt nicht vorhanden (Meldung enthält „nicht vorhanden“).
- `401/403`: fehlende/ungültige Authentifizierung oder fehlendes Recht.
- Jede erfolgreiche Mutation erzeugt einen `audit_log`-Eintrag mit
  `actor`, `actor_id`, `ip`, `action`, `entity`, `entity_id`, `detail.old`,
  `detail.new`, `detail.reason` und `ts`.

Die Simulation von Eskalationsregeln ist ausdrücklich nicht schreibend und
wird nicht als echte Eskalation ausgegeben.
