# P14 – Datenmodell

## Schema-Version

`SCHEMA_VERSION = 14` (additiv zu Phase 13). `db.init_db()` ist idempotent;
die Migration ergänzt fehlende Spalten und Indizes, ohne Bestandsdaten zu
ändern. Produktive Daten unter `data/` wurden nicht berührt.

## Neue Tabellen

| Tabelle | Zweck | Besonderheit |
| --- | --- | --- |
| `command_status` | Manuelle Lagebewertung | `actor`, `actor_id`, `ts`, Begründung |
| `command_settings` | Vier erlaubte Schwellenwerte | `key` als Primärschlüssel, `updated_by` |
| `analyst_status` | Aktueller Analystenstatus | `user_id` FK, `ON DELETE CASCADE` |
| `analyst_availability` | Zeitraumbezogene Verfügbarkeit | `CHECK(ends_at > starts_at)`, Index `(user_id, starts_at, ends_at)` |
| `operation_task_dependencies` | Aufgabenabhängigkeiten | `(task_id, depends_on)` PK, `CHECK(task_id <> depends_on)` |
| `incident_command_roles` | Kommandorollen je Incident | `(incident_id, role)` PK, Index auf `(user_id, active)` |
| `command_notification_routes` | Rollenrouten | `UNIQUE(event_type, role)`, Kanäle als JSON-Liste |
| `shifts` | Schichtplanung | Zeitfenster, `CHECK(ends_at > starts_at)`, Index `(starts_at, ends_at)` |
| `shift_assignments` | Besetzung | `(shift_id, user_id)` PK, Index `(user_id, shift_id)` |
| `shift_handovers` | Übergaben | `status` `pending`/`confirmed`, `confirmed_at`, `confirmed_by` |

## Erweiterte bestehende Tabelle

`escalation_rules` erhält:

- `next_rule_id` – Folgeregel einer Kette,
- `cooldown_minutes` – Mindestabstand zwischen Eskalationen,
- `max_level` – Obergrenze der Eskalationsstufe,
- `updated_by` – letzter Bearbeiter.

Beim Anlegen/Passieren von Regeln werden Selbstreferenzen, Kettenzyklen und
doppelte Zielkombinationen abgelehnt. Vorhandene Regeln bleiben unverändert;
fehlende Werte werden über Defaults/Migration ergänzt.

## Wiederverwendete Tabellen (keine Duplikate)

`events`, `alerts`, `incidents`, `incident_events`, `incident_tasks`,
`teams`, `team_members`, `users`, `user_roles`, `roles`, `sla_tracking`,
`sla_escalations`, `notifications`, `assets`, `data_sources`, `collectors`,
`ingest_endpoints`, `integrations`, `audit_log`, `soar_executions`.

Kennzahlen werden zur Laufzeit aus diesen Tabellen berechnet. Es gibt keine
materialisierten Kopien dieser Daten.

## Indizes

Neu beziehungsweise genutzt: `idx_command_status_ts`,
`idx_analyst_availability_user`, `idx_task_dependencies_depends_on`,
`idx_incident_command_roles_user`, `idx_shifts_time`,
`idx_shift_assignments_user`, sowie die bestehenden Zeitindizes auf
`events`, `alerts`, `incidents`, `notifications` und `audit_log`.

## Unbekannte Werte

- Ohne Detektionszeitpunkt: `mtd.available=false`, `average_minutes=null`,
  `reason` gesetzt; kein Durchschnitt aus Platzhaltern.
- Ohne verifizierte Integration: `sources_connected=[]` und Hinweis in
  `limitations`.
- Ohne Daten: echte Nullwerte plus `data_available=false` und Hinweis, dass
  keine Beispieldaten verwendet werden.
- Ohne aktuelles Signal: Wall meldet `stale=true`, zeigt aber weiterhin echte
  historische Einträge.
- Rollen-/Benutzerzuordnungen, die nicht existieren oder nicht aktiv sind,
  werden als `unbekannt` behandelt und nicht erfunden.
