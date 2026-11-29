# P16 – RBAC

## Neue Berechtigungen

| Berechtigung | Beschreibung |
|---|---|
| `range.view` | Cyber Range ansehen, Läufe, Metriken, Matrix und Audit lesen |
| `range.simulate` | harmlose Simulationen starten |
| `range.cancel` | laufende Simulation abbrechen |
| `range.rule.manage` | Simulationsregeln aktivieren/deaktivieren |
| `range.report.manage` | Validierungsberichte erzeugen |
| `range.settings.manage` | operative Grenzwerte ändern |

## Rollenzuordnung

| Rolle | Rechte |
|---|---|
| `admin`, `soc_admin` | alle `range.*` inkl. Settings |
| `soc_manager`, `incident_commander` | View, Simulate, Cancel, Rule, Report |
| `analyst_l2` | View, Simulate, Cancel |
| `analyst_l3` | View, Simulate, Cancel |
| `auditor`, `read_only` | nur View (Berichte und alle Schreibzugriffe verweigert) |
| `analyst_l1` | keine Range-Berechtigung |

`range.simulate`, `range.cancel`, `range.rule.manage` und
`range.settings.manage` sind zusätzlich in `CRITICAL_PERMISSIONS` aufgenommen.

## Audit

Jede schreibende Operation ruft `audit_change()` auf und schreibt in
`audit_log`: Actor, Actor-ID, Client-IP (direkter Peer, kein vertrautes
`X-Forwarded-For`), Aktion, Entity, Entity-ID, `old`, `new`, `reason`,
 Zeitpunkt und Severity. Zusätzlich führt `p16_audit_events` eine
range-spezifische Kette über Start, Alert-Erzeugung, Abbruch und Abschluss.

Das Frontend blendet Aktionen über `can(...)` aus, ersetzt fehlende Rechte
durch explizite Hinweise und verlässt sich für die Actual Enforcement nicht
auf die UI: jeder Router prüft serverseitig erneut.
