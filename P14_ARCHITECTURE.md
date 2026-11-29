# P14 – Architektur: SOC Mission Control

## Ziel und Grenze

Phase 14 erweitert das bestehende, eigenständige SOC um eine operative
Mission-Control-Ebene. Alle Daten, Rechte, Audits und Live-Signale stammen aus
dieser Anwendung. Es gibt **keine** Verbindung, keinen Import, keine Kopie und
keine Abhängigkeit zu `SecurityOps-Platform`. Es wurden keine parallelen
Systeme oder doppelten Datenmodelle angelegt.

## Schichten

| Schicht | Verantwortung | Artefakte |
| --- | --- | --- |
| UI | 11 Navigationsbereiche, Filter, Dialoge, Live Wall, Vollbild | `static/index.html`, `static/js/app.js`, `static/css/soc.css` |
| API | Auth/RBAC pro Route, Pydantic-Validierung, Fehlerumsetzung | `soc/routers/command.py` |
| Service | Berechnung aus echten Daten, Validierung, Audit, WS-Signale | `soc/command_center.py` |
| Bestehende Module | Events, Alarme, Incidents, Tasks, Teams, SLA, Notifications, IAM, Health, Integrationen | `soc/db.py`, `soc/iam_catalog.py`, `soc/sla.py`, `soc/incident_notifications.py`, `soc/health.py`, `soc/integrations.py`, `soc/bridge.py` |
| Persistenz | SQLite unter `SOC_DATA_DIR`, Schema v14, Indizes | `soc/db.py` |

## Datenfluss

1. Der Browser ruft `/api/command/...` mit dem bestehenden JWT auf.
2. `security.require(...)` prüft die Berechtigung serverseitig, bevor eine
   Datenbankverbindung geöffnet wird.
3. Der Service liest ausschließlich vorhandene Tabellen. Fehlende Zeitpunkte,
   nicht verifizierte Integrationen und leere Zeiträume werden als
   `unbekannt`/`nicht verfügbar` mit Grund zurückgegeben, nie erfunden.
4. Schreiboperationen laufen in `db.session(write=True)`. `_run()` übergibt
   Actor, IP und `actor_id`; `audit_change()` schreibt in das zentrale
   `audit_log` mit `old`, `new`, `reason` und Zeitstempel.
5. `publish()` sendet ein kurzes, sensitives-freies Signal mit
   `kind: "command"` über die bestehende WebSocket-Brücke `/ws/live`.
   `app.js` bündelt Signale (min. 1200 ms Abstand, 300 ms Debounce) und lädt
   die Wall erneut.

## Features und Datenquellen

- **Command Dashboard / Lage / Analytics**: `events`, `alerts`, `incidents`,
  `incident_tasks`, `sla_tracking`, `sla_escalations`, `soar_executions`,
  `health.snapshot()`, `integrations.connected_types()`.
- **Live Wall**: vereinigte, begrenzte Sicht auf Events, Alarme, Incidents,
  Tasks, Benachrichtigungen, Audit und Schichtübergaben. Serverseitige
  Zeitfenster-, Typ-, Schwere- und Textfilter sowie `limit`/`offset`.
- **Analysten / Teams**: `users`, `user_roles`, `analyst_status`,
  `analyst_availability`, `teams`, `team_members`, offene Incidents/Tasks.
- **Planung**: `incident_tasks`, neue Abhängigkeiten, `shifts`,
  `shift_assignments`, `shift_handovers`.
- **Incident-Koordination**: bestehende `incidents` plus neue
  `incident_command_roles`.
- **Eskalation**: bestehende `escalation_rules`/`sla_escalations`, erweitert
  um `next_rule_id`, `cooldown_minutes`, `max_level`, `updated_by`.
- **Benachrichtigungen**: `notifications`, neue rollenabhängige
  `command_notification_routes`.

## Konfigurationsgrenzen

`SOC_COMMAND_WALL_MAX_ITEMS=500`, `SOC_COMMAND_WALL_DEFAULT_LIMIT=50`,
`SOC_COMMAND_WALL_STREAM_LIMIT=100`, `SOC_COMMAND_SNAPSHOT_CACHE=3`,
`SOC_COMMAND_ANALYTICS_MAX_DAYS=90`, `SOC_COMMAND_SHIFT_PLAN_MAX_DAYS=90`.
Alle Grenzwerte werden serverseitig erneut validiert.

## Schema

`SCHEMA_VERSION = 14`, additiv zu Phase 13. Die Migration ist idempotent und
ergänzt die vier Eskalationsspalten ohne vorhandene Daten zu verändern.
