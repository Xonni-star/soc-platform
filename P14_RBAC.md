# P14 – RBAC, Audit und Missbrauchsschutz

## Neue Rechte

`command_center.view`, `command_center.manage`, `operations.view`,
`operations.manage`, `analysts.view`, `analysts.manage`, `teams.view`,
`teams.manage`, `incidents.coordinate`, `tasks.assign`, `tasks.manage`,
`infrastructure.view`, `notifications.manage`, `shift_management.view`,
`shift_management.manage`.

Kritisch (nur Super-Admin vergibt): `command_center.manage`,
`operations.manage`, `shift_management.manage`.

## Rollenbündel

- `_COMMAND_VIEW`: `command_center.view`, `operations.view`, `analysts.view`,
  `teams.view`, `infrastructure.view`, `shift_management.view`.
- `_COMMAND_COORDINATE` = View + `tasks.assign`, `incidents.coordinate`,
  `notifications.manage`.
- `_COMMAND_MANAGE` = Coordinate + `operations.manage`, `analysts.manage`,
  `teams.manage`, `tasks.manage`, `shift_management.manage`.

Zuordnung: `admin` erhält alle Rechte; `soc_admin` Command-Management plus
`command_center.manage`; `soc_manager` und `analyst_l3` Coordinate;
`analyst_l2` View + `tasks.assign`; `analyst_l1`, `auditor` und `read_only`
nur View. `read_only` kann somit operative Daten lesen, aber keine Aktion
ausführen.

## Durchsetzung

- Jede API-Route deklariert ein konkretes Recht über
  `Depends(security.require(...))`. Die Prüfung erfolgt vor DB-Zugriff.
- Die UI blendet Aktionen über `can(...)` aus; das ist Komfort, nicht
  Sicherheitsgrenze. Der Server bleibt maßgeblich.
- Schreibende Aufrufe laufen durch `_run()` mit `actor`, IP und `actor_id`.

## Audit

`audit_change()` schreibt für jede Mutation in das zentrale `audit_log`:

- `actor`, `actor_id`, `ip`, `ts`,
- `action` (z. B. `command_status_changed`, `task_dependency_created`,
  `escalation_rule_updated`, `shift_handover_confirmed`),
- `entity`, `entity_id`,
- `detail.old`, `detail.new`, `detail.reason`.

Die Live-Wall zeigt Audit-Einträge als echte Ereignisse; WS-Signale enthalten
nur `action`, `entity`, `actor` und `ts`, niemals Inhalte oder Secrets.

## IDOR und Mass Assignment

- Alle IDs werden gegen bestehende Objekte geprüft; unbekannte IDs liefern 404.
- Pro Operation existiert eine Feld-Whitelist; unbekannte Felder führen zu 400
  (z. B. `role`, `password_hash`, `incident_id` in Task-Updates).
- Analystenstatus/Verfügbarkeit sind auf aktive SOC-Rollen beschränkt
  (`_analyst_user`); ein Managementkonto kann keine fremden Nicht-SOC-Benutzer
  mit Operativdaten verknüpfen.
- Aufgabenabhängigkeiten bleiben innerhalb desselben Incidents; Zyklen und
  Selbstabhängigkeiten sind gesperrt.
- Eskalationsketten werden auf Selbstreferenz und Zyklus geprüft; doppelte
  Regel-Zielkombinationen werden abgelehnt.
- Schichtübergaben dürfen nur von den zugeordneten Personen bestätigt werden.
- Nicht autorisierte Zugriffe und fehlende Felder werden nicht mit Daten,
  sondern mit generischen Fehlermeldungen beantwortet; sensible Werte
  erscheinen nicht in Logs oder WS-Signalen.
