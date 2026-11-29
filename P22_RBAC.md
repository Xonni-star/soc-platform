# P22 – RBAC

Alle Berechtigungen werden serverseitig über `security.require(...)` geprüft. Die
Frontend-Berechtigungsanzeige steuert nur die Sichtbarkeit von Schaltflächen und ersetzt
niemals die serverseitige Prüfung.

| Berechtigung | Zweck |
|---|---|
| `cloud.view` | Cloud-Ansichten und Leseendpunkte |
| `cloud.connector.prepare` | Connector nur unverifiziert vorbereiten |
| `cloud.inventory.import` | lokales Inventar als nicht vertrauenswürdige Eingabe importieren |
| `cloud.analyze` | Rekorrelation und Finding-Entscheidungen |
| `cloud.response.manage` | lokale Dry-Run-Aktionen vorbereiten |
| `cloud.response.approve` | kritische Response-Aktionen freigeben |
| `cloud.export` | Cloud-Berichte erstellen |
| `cloud.settings.manage` | erlaubte Analyse-Grenzwerte ändern |

## Rollenbündel
- `_CLOUD_VIEW`: `cloud.view`
- `_CLOUD_ANALYST`: View + Import + Analyze + Export
- `_CLOUD_RESPONDER`: Analyst + Response-Management
- `_CLOUD_ADMIN`: Responder + Connector-Vorbereitung + Freigabe + Einstellungen

`read_only` und `auditor` erhalten `cloud.view` und `cloud.export`. `analyst_l1` erhält nur
`cloud.view`. `analyst_l2` erhält Analyse-, Import- und Exportrechte, `analyst_l3` zusätzlich
Response-Management. `soc_manager`, `soc_admin` und `admin` erhalten das vollständige
Admin-Bündel.

## Kritische Rechte
Nur ein Super Admin darf vergeben:
`cloud.connector.prepare`, `cloud.inventory.import`, `cloud.response.manage`,
`cloud.response.approve`, `cloud.settings.manage`.

## Vier-Augen-Prinzip
`cloud.response.approve` allein reicht nicht: Der Antragsteller darf nicht selbst freigeben,
doppelte Freigaben desselben Benutzers werden abgelehnt, und es müssen zwei unterschiedliche
Genehmiger vorhanden sein. Erst dann wechselt der Status auf `approved_manual`; die Umsetzung
bleibt eine manuelle Aufgabe außerhalb des SOC.
