# P22 – Architektur: SOC Cloud Security & Cloud Infrastructure Protection Center

## Ziel
P22 erweitert das eigenständige SOC um Cloud-Inventaranalyse für AWS, Azure und GCP. Es gibt
keine Verbindung zur SecurityOps Platform und keine neue Detection- oder Response-Engine.

## Aufbau
- `soc/db.py`: `SCHEMA_VERSION = 22`, `SCHEMA22` mit 22 `p22_*`-Tabellen, sichere Defaults
  und die P4-Regel `p22-cloud-high`.
- `soc/cloud_intel.py`: zentraler Dienst für Connector-Vorbereitung, lokalen Inventarimport,
  Redaction, Risikobewertung, Korrelation, Dry-Run-Response, Berichte und Audit.
- `soc/routers/cloud.py`: 28 API-Pfade / 32 Operationen mit strikten Pydantic-Modellen
  (`extra="forbid"`), Begründungspflicht und serverseitigem RBAC.
- `soc/app.py`: Router-Registrierung und WebSocket-Recht `cloud`.
- `soc/config.py`: harte Limits; Cloud-API, aktives Scannen und produktive Response sind
  deaktiviert.
- `soc/iam_catalog.py`: acht `cloud.*`-Berechtigungen, Rollenbündel und kritische Rechte.
- `static/index.html`, `static/js/app.js`, `static/css/soc.css`: eigene Hauptnavigation
  `SOC CLOUD SECURITY` mit genau 21 funktionsfähigen Views.

## Datenfluss
1. Ein Connector wird nur vorbereitet: `prepared_unverified`, `enabled=0`, `verified=0`.
   Credential-Referenzen werden nicht im Klartext gespeichert.
2. Ein lokales JSON-Inventar wird als nicht vertrauenswürdige Eingabe geparst. Es gibt keinen
   Fetch, keine `$ref`-Auflösung, keine Ausführung und kein aktives Scannen.
3. Ressourcen, Dienste, Cloud-Identitäten, Berechtigungen, Netzwerke, Storage, Verschlüsselung,
   Geheimnisse, Konfigurationen und Compliance-Tags werden normalisiert. Geheimniswerte werden
   vor der Speicherung durch `[REDACTED]` und einen Fingerprint ersetzt.
4. Die Analyse korreliert mit vorhandenen Daten aus P7 (IOCs), P8 (Schwachstellen), P11
   (Risiko), P12 (Governance), P18 (CMDB) und P19 (Identitäten).
5. Bei `high`/`critical` wird ein normales P4-Ereignis (`source = PHASE22-CLOUD`) angelegt und
   von `detection.evaluate_event()` sowie `soar.evaluate()` ausgewertet. Die P6-Incidents und
   P10-SOAR-Ausführungen werden in den Cloud-Ansichten angezeigt.
6. Response-Aktionen sind ausschließlich lokale Dry-Runs mit zwei unabhängigen Freigaben.
   Produktive Cloud-Änderungen erfolgen manuell außerhalb des SOC.

## Grenzen
- Kein Cloud-API-Abruf, kein aktives Scannen, keine produktive Cloud-Änderung.
- Keine vorgetäuschten Verbindungen oder Erfolgsmeldungen; alle Ressourcen und Connectoren
  bleiben als unverifiziert gekennzeichnet.
- Fehlende Provider, Integrationen oder Zuordnungen werden als `unbekannt` bzw. „kein Treffer“
  dargestellt.
