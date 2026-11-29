# P24 – RBAC

## Berechtigungen

P24 führt 14 Berechtigungen ein:

`data.view`, `data.source.manage`, `data.inventory.import`, `data.discovery.manage`,
`data.classification.manage`, `data.dlp.manage`, `data.event.manage`,
`data.response.manage`, `data.response.approve`, `data.investigation.manage`,
`data.evidence.manage`, `data.ai.analyze`, `data.export`, `data.settings.manage`.

Alle Endpunkte prüfen Rechte serverseitig über `security.require(...)`. Die
Frontend-Navigation ist nur eine Darstellung und ersetzt keine Autorisierung.

## Rollenbündel

- `_DATA_VIEW`: `data.view` für Lesezugriff.
- `_DATA_ANALYST`: Lensrecht plus Import, Discovery, Klassifizierung, DLP,
  Ereignisbearbeitung, Untersuchung, Beweise, lokale KI und Export.
- `_DATA_RESPONDER`: Analystenrechte plus `data.response.manage`.
- `_DATA_ADMIN`: Responderrechte plus Connector-Vorbereitung, Response-Freigabe
  und Einstellungen.

`read_only` erhält ausschließlich `data.view`. `analyst_l2` erhält das Analysten-
bündel, `soc_admin` das Adminbündel.

## Kritische Rechte

Alle P24-Rechte außer `data.view`, `data.export` und `data.ai.analyze` sind in
`CRITICAL_PERMISSIONS` enthalten und können nur von berechtigten Administratoren
vergeben werden.

## Vier-Augen-Prinzip

Dry-Run-Response-Aktionen werden mit `pending_approval` angelegt. Freigaben:

1. Der Antragsteller darf nicht selbst freigeben.
2. Zwei verschiedene Benutzer mit `data.response.approve` müssen freigeben.
3. Eine erneute Freigabe desselben Benutzers wird abgelehnt.
4. Der Status wechselt erst nach zwei Freigaben auf `approved_manual`.

Es wird keine produktive Blockierung ausgeführt. Die Umsetzung bleibt eine manuelle,
außerhalb von P24 dokumentierte Operatorhandlung.

## Audit

Mutationen erzeugen einen zentralen `audit_log`-Eintrag und einen
`p24_audit_events`-Eintrag mit Actor, Action, Timestamp, Objekt, alten und neuen
Werten sowie Begründung. Geheimnisartige Begründungswerte werden maskiert.
