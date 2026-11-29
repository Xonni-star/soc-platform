# P25 – RBAC

## Berechtigungen

`bc.view`, `bc.process.manage`, `bc.impact.manage`, `bc.dependency.manage`,
`bc.objective.manage`, `bc.plan.manage`, `bc.backup.manage`, `bc.restore.manage`,
`bc.restore.approve`, `bc.crisis.manage`, `bc.crisis.activate`, `bc.crisis.escalate`,
`bc.team.manage`, `bc.task.manage`, `bc.communication.manage`,
`bc.infrastructure.manage`, `bc.exercise.manage`, `bc.supplier.manage`,
`bc.decision.manage`, `bc.approve`, `bc.ai.analyze`, `bc.export`,
`bc.settings.manage`.

Alle Endpunkte prüfen Rechte serverseitig über `security.require(...)`. Die
Frontend-Navigation ist nur Darstellung und ersetzt keine Autorisierung.

## Rollenbündel

- `_BC_VIEW`: `bc.view`.
- `_BC_ANALYST`: BIA, Abhängigkeiten, RTO/RPO, Pläne, Backup-Monitoring,
  Aufgaben, Übungen, Lieferanten, KI und Export.
- `_BC_RESPONDER`: Analystenrechte plus Krisen, Aktivierung, Eskalation,
  Teams, Kommunikation, Infrastruktur, Recovery-Operationen und Entscheidungen.
- `_BC_ADMIN`: Responderrechte plus Connectoren, Restore-Freigaben,
  generische Freigaben und Einstellungen.

`read_only` erhält nur `bc.view`. `analyst_l2` erhält das Analystenbündel.
`soc_admin` erhält das Adminbündel.

## Kritische Rechte

Alle Rechte außer `bc.view`, `bc.export` und `bc.ai.analyze` sind kritisch und
nur berechtigten Administratoren zugänglich.

## Freigaben

Kritische Aktionen sind:

- Start produktiver Wiederherstellung
- Änderung von Backup-Konfigurationen
- Änderung an Infrastruktur
- Aktivierung von Notfallmaßnahmen
- Produktive Umschaltungen
- Wiederinbetriebnahme kompromittierter Systeme

P25 führt diese Aktionen nicht produktiv aus. Es erzeugt Dry-Run-Vorgänge mit
`pending_approval`. Zwei verschiedene Freigaber ohne den Antragsteller setzen
den Status auf `approved_manual`. Doppelte Freigaben werden abgelehnt.
