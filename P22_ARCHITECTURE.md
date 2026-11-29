# P22 – Architektur: SOC Cloud Security & Cloud Infrastructure Protection Center

## Ziel

P22 erweitert das eigenständige SOC um Cloud-Inventaranalyse für AWS, Azure und GCP. Es gibt
keine Verbindung zur SecurityOps Platform, keine neue Detection- oder Response-Engine und
keine parallelen Datenmodelle.

## Aufbau

- `soc/db.py`: `SCHEMA_VERSION = 23`, `SCHEMA23` mit **51 `p22_*`-Tabellen**, sicheren Defaults,
  drei Provider-Seeds, 22 CSPM-Regeln und der P4-Regel `p22-cloud-high`.
- `soc/cloud_intel.py`: zentraler Dienst für Provider-/Account-/Connector-Verwaltung, lokalen
  Inventarimport, CSPM, Remediation, Investigations, Connector-Health, STIX, lokalen KI-Analysten,
  Berichte, Redaction, Risikobewertung, Korrelation, Dry-Run-Response und Audit.
- `soc/routers/cloud.py`: **64 API-Pfade / 72 Operationen** mit strikten Pydantic-Modellen
  (`extra="forbid"`), Begründungspflicht und serverseitigem RBAC.
- `soc/app.py`: Router-Registrierung und WebSocket-Recht `cloud`.
- `soc/config.py`: harte Limits für Dokumentgröße, Ressourcen, Identitäten, Berechtigungen,
  Geheimnisse, Container, Kubernetes, Aktivitäten, TI und Berichte. Cloud-API, aktives Scannen
  und produktive Response sind deaktiviert.
- `soc/iam_catalog.py`: **15 `cloud.*`-Berechtigungen**, Rollenbündel und kritische Rechte.
- `static/index.html`, `static/js/app.js`, `static/css/soc.css`: eigene Hauptnavigation
  `SOC CLOUD SECURITY` mit genau **21 funktionsfähigen Views** und echten Aktionshandlern.

## Datenfluss

1. Provider und Connectoren werden nur vorbereitet: `prepared_unverified`, `enabled=0`,
   `verified=0`. Credential-Referenzen werden nicht im Klartext gespeichert.
2. Ein lokales JSON-Inventar wird als nicht vertrauenswürdige Eingabe geparst. Es gibt keinen
   Fetch, keine `$ref`-Auflösung, keine Ausführung und kein aktives Scannen.
3. Ressourcen, Konten, Organization/Subscription/Project/Region, Dienste, Cloud-Identitäten,
   Berechtigungen, Netzwerke, Storage, Verschlüsselung, Geheimnisse, Konfigurationen, Container,
   Images, Kubernetes, Workloads und Aktivitäten werden normalisiert. Geheimniswerte werden vor
   der Speicherung durch `[REDACTED]` und einen Fingerprint ersetzt.
4. Die 22 CSPM-Regeln werden gegen lokale Fakten ausgewertet. Ergebnisse, Ausnahmen,
   Regelhistorie und Tests sind versioniert und auditiert.
5. Die Analyse korreliert mit vorhandenen Daten aus P6 (Incidents), P7 (IOCs), P8
   (Schwachstellen), P11 (Risiko), P12 (Governance), P18 (CMDB) und P19 (Identitäten).
6. Bei `high`/`critical` wird ein normales P4-Ereignis (`source = PHASE22-CLOUD`) angelegt und
   von `detection.evaluate_event()` sowie `soar.evaluate()` ausgewertet. P6-Incidents und
   P10-SOAR-Ausführungen werden in den Cloud-Ansichten angezeigt.
7. Findings erhalten Remediation mit Owner, Frist, Nachweis und Retest; Investigations
   dokumentieren Belege und verweisen auf echte Incidents.
8. Connector-Tests, Syncs und Health protokollieren ausschließlich lokale Prüfungen. Quota,
   Rate-Limit und Authentifizierungsstatus bleiben `nicht abgefragt` bzw. `unbekannt`.
9. STIX-Bundles werden lokal importiert; der KI-Analyst erzeugt deterministische Empfehlungen
   mit Quellen und ohne externe Provider-Aufrufe.
10. Response-Aktionen sind ausschließlich lokale Dry-Runs mit zwei unabhängigen Freigaben.
    Produktive Cloud-Änderungen erfolgen manuell außerhalb des SOC.

## Grenzen

- Kein Cloud-API-Abruf, kein aktives Scannen, keine produktive Cloud-Änderung.
- Keine vorgetäuschten Verbindungen oder Erfolgsmeldungen; alle Ressourcen und Connectoren
  bleiben als unverifiziert gekennzeichnet.
- Fehlende Provider, Integrationen oder Zuordnungen werden als `unbekannt` bzw. „kein Treffer“
  dargestellt.
- Keine zweite Detection-, SOAR-, Risk-, Incident- oder Asset-Engine.
