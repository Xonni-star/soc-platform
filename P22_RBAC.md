# P22 – RBAC

Alle Berechtigungen werden serverseitig über `security.require(...)` geprüft. Die
Frontend-Berechtigungsanzeige steuert nur die Sichtbarkeit von Schaltflächen und ersetzt
niemals die serverseitige Prüfung. `read_only` kann alle 21 Ansichten lesen, aber keine
Mutation ausführen.

| Berechtigung | Zweck |
|---|---|
| `cloud.view` | Cloud-Ansichten und Leseendpunkte |
| `cloud.connector.prepare` | Connector nur unverifiziert vorbereiten |
| `cloud.connector.manage` | lokalen Connector-Test und Retry-Dokumentation ausführen |
| `cloud.inventory.import` | lokales Inventar als nicht vertrauenswürdige Eingabe importieren |
| `cloud.analyze` | Rekorrelation und Finding-Entscheidungen |
| `cloud.cspm.manage` | CSPM-Regeln, Ausnahmen, Tests und History verwalten |
| `cloud.remediation.manage` | Remediation mit Nachweis und Retest führen |
| `cloud.investigation.manage` | Investigations und Belege führen |
| `cloud.response.manage` | lokale Dry-Run-Aktionen vorbereiten |
| `cloud.response.approve` | kritische Response-Aktionen freigeben |
| `cloud.ti.import` | lokale STIX-Bundles importieren |
| `cloud.ai.analyze` | lokalen KI-Analysten aufrufen |
| `cloud.export` | Ressourcenberichte erstellen |
| `cloud.report.generate` | einen der 15 benannten Berichte erzeugen |
| `cloud.settings.manage` | erlaubte Analyse-Grenzwerte ändern |

## Rollenbündel

- `_CLOUD_VIEW`: `cloud.view`
- `_CLOUD_ANALYST`: View + Import + Analyze + Export + CSPM + Remediation + Investigation +
  TI-Import + KI-Analyse + Berichte
- `_CLOUD_RESPONDER`: Analyst + Response-Management
- `_CLOUD_ADMIN`: Responder + Connector-Vorbereitung/-Verwaltung + Freigabe + Einstellungen

`read_only` und `auditor` erhalten `cloud.view` und `cloud.export`. `analyst_l1` erhält nur
`cloud.view`. `analyst_l2` erhält das Analysten-Bündel, `analyst_l3` zusätzlich
Response-Management. `soc_manager`, `soc_admin` und `admin` erhalten das vollständige
Admin-Bündel.

## Kritische Rechte

Nur ein Super Admin darf folgende Rechte vergeben:
`cloud.connector.prepare`, `cloud.connector.manage`, `cloud.inventory.import`,
`cloud.cspm.manage`, `cloud.remediation.manage`, `cloud.investigation.manage`,
`cloud.response.manage`, `cloud.response.approve`, `cloud.ti.import`, `cloud.ai.analyze`,
`cloud.report.generate` und `cloud.settings.manage`.

`cloud.view`, `cloud.analyze` und `cloud.export` sind nicht als kritisch markiert.

## Vier-Augen-Prinzip

`cloud.response.approve` allein reicht nicht: Der Antragsteller darf nicht selbst freigeben,
doppelte Freigaben desselben Benutzers werden abgelehnt, und es müssen zwei unterschiedliche
Genehmiger vorhanden sein. Erst dann wechselt der Status auf `approved_manual`; die Umsetzung
bleibt eine manuelle Aufgabe außerhalb des SOC.

## Audit

Jede RBAC-relevante Aktion erzeugt einen zentralen `audit_log`-Eintrag mit Akteur, Aktion,
Objekt, Zeitpunkt, alt/neu und Begründung sowie einen zusätzlichen Eintrag in
`p22_audit_events`. Fehlgeschlagene Zugriffe werden nicht als Erfolg dargestellt.
