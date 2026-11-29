# P24 – Betriebsanleitung

## Navigation

Die Navigation `SOC DATA SECURITY & INFORMATION PROTECTION` enthält exakt 20 Views:

Data Security Dashboard, Data Inventory, Data Discovery, Data Classification,
DLP Monitoring, DLP Policy Management, Data Exfiltration Detection, Insider Threat
Detection, Sensitive Data Access, Email Data Protection, Web Data Protection,
Cloud Data Protection, Database Activity Monitoring, Endpoint Data Protection,
Data Risk Center, Data Security Incidents, Investigations & Evidence,
Connectors & Integrations, Reports und Settings.

## Connector vorbereiten

1. View `Connectors & Integrations` öffnen.
2. Connector-Art, Anbieter, Referenz des Datenquelleninhabers und einen
   `credential_ref` angeben.
3. Der Connector bleibt `prepared_unverified`, `enabled=0`, `verified=0`.
4. Test und Retry dokumentieren den Status; es findet keine Verbindung statt.

Quoten, Ratenlimits und Berechtigungen bleiben `nicht abgefragt` beziehungsweise
`unbekannt`, solange keine echten, autorisierten Provider vorhanden sind.

## Inventar importieren

Minimalformat:

```json
{
  "assets": [{"name": "kunden.csv", "classification": "confidential",
              "owner": "team", "data_types": ["personal"]}],
  "access_events": [],
  "transfer_events": [],
  "file_events": [],
  "db_activities": [],
  "insider_hints": []
}
```

Der Import erzeugt Assets, Findings, DLP-Ereignisse, lokale P4-Ereignisse,
Exfiltrations- und Insider-Hinweise sowie Korrelationen. Er ist nur mit
`data.inventory.import` erlaubt und benötigt eine Begründung.

## Klassifizierung und DLP

- Klassifizierungsregeln können im Testmodus angepasst werden.
- Findings erhalten Status `open`, `reviewed`, `false_positive` oder `accepted`.
- Reviews können eine Klassifizierung manuell korrigieren.
- DLP-Policies versionieren Änderungen und dokumentieren Ausnahmen.
- DLP-Ereignisse werden von Menschen in `in_review`, `closed`, `false_positive`
  oder `escalated` überführt.

## Untersuchungen und Beweise

Untersuchungen verknüpfen Assets, DLP-Ereignisse und vorhandene P6-Incidents.
Beweise sind nur Metadaten und kanonische Hashes; Dateiinhalte werden nicht
erhoben. Bei Angabe eines vorhandenen P17-Falls wird zusätzlich eine
P17-Beweiskette erzeugt.

## Response und KI

Response-Aktionen sind Dry-Runs und benötigen zwei verschiedene Freigaben. Die
lokale KI erzeugt eine Empfehlung mit Zitaten; eine Injection-Frage wird
abgelehnt und auditiert. Es findet kein externer KI-Aufruf statt.

## Berichte, Einstellungen und Retention

12 Berichtstypen stehen als JSON, CSV und PDF zur Verfügung. Berichte enthalten
Quellen, Erstellungszeitpunkt, Zeitraum und Methode. Einstellungen sind
begrenzt; Fetch, Scan, produktive Response und externe KI sind gesperrt.
Aufbewahrungsrichtlinien werden dokumentiert; Löschungen erfolgen manuell.

## Bekannte Grenzen

Keine Live-Verbindung, keine echten Providerdaten, keine Inhaltsüberwachung,
keine produktive Blockierung, kein P23 und keine automatische Löschung.
