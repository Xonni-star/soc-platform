# P24 – Technischer Implementierungsplan

Ziel: eigenständiges **SOC Data Security, DLP & Information Protection Center** ohne jede
Verbindung zur `SecurityOps Platform`. P24 nutzt ausschließlich die vorhandene SOC-Architektur
(P1–P23) und ergänzt sie additiv. P23 ist in dieser Installation nicht implementiert; P24
bleibt dadurch eigenständig funktionsfähig und bietet nur optional vorbereitete, nicht
verifizierte Integrationsschnittstellen ohne vorgetäuschte Funktionalität.

## 1. Vorhandene Funktionen

- P3 RBAC mit `security.require(...)`, Rollenbündeln und kritischen Rechten.
- P4 Event-Pipeline mit `detection.evaluate_event()` und P4-Regeln.
- P5 Datenquellen, P6 Incidents, P7 TI, P8 Vulnerabilities, P9 Endpoint/Network,
  P10 SOAR, P11 Risk, P12 Governance, P13 AI inkl. Injection-Guardrails.
- P17 Forensics/Chain-of-Custody, P18 CMDB, P19 Identitäten.
- P20 Email Security, P21 Web Security, P22 Cloud Security mit lokalen, nicht vertrauenswürdigen
  Importen, Redaction, Settings, Audit und Dry-Run-Response.
- Zentrale Auditkette `audit_log` plus phasenspezifische Audit-Tabellen.
- Bestehendes Designsystem mit Dark Mode, KPI-Karten, Tabellen, Filtern und Formularen.

## 2. Fehlende Funktionen

- Zentrale Data-Asset- und DataSource-Inventur mit Klassifizierung und Owner.
- Kontrollierte Data Discovery nur aus autorisierten lokalen Dokumenten.
- Regelbasierte Klassifizierung sensibler Datenarten mit Review und Konfidenz.
- DLP-Regelkatalog mit Versionierung, Testmodus, Ausnahmen und Treffern.
- Exfiltrations-, Insider-Threat-, Zugriffs-, Datenbank-, Endpoint-, E-Mail-, Web- und
  Cloud-Datenüberwachung in einer gemeinsamen Datenflusssicht.
- Nachvollziehbarer Data Risk Score über P11.
- Data-Security-Incidents über P6, Beweise über P17, Response über P10, KI über P13.
- 20 Views, eigene API, Berichte, RBAC, Retention und Datenschutzkonzept.

## 3. Wiederverwendbare Komponenten

- `db.session()`, `db.rows()`, `db.one()`, `db.now()`, `audit_change()`, `redact()`,
  `safe_data()` nach P22-Vorbild.
- `detection.evaluate_event()` und `soar.evaluate()` – keine zweite Engine.
- P6 `incidents`/`incident_events`, P11 `risk_assessments`, P12 Compliance, P17 Evidence,
  P18 CI, P19 Identity-Links, P20 Email-Events, P21 Web-Endpunkte, P22 Cloud-Ressourcen.
- P13 `ai.check_injection()`, `ai.record_injection()`, `ai.list_providers()`.
- Frontend-Helfer aus `static/js/app.js` und CSS-Klassen aus `static/css/soc.css`.

## 4. Backend-Erweiterungen

- Neues Zentrum `soc/data_security.py` für Parser, Klassifizierung, DLP, Risiko, Korrelation,
  Reports, Review, Investigations und Audit.
- Neuer Router `soc/routers/data_security.py` unter `/api/data-security`.
- Registrierung in `soc/app.py` inklusive WebSocket-Recht.
- Additives Schema `SCHEMA24`, `SCHEMA_VERSION = 24`, Seed ohne Live-Daten.

## 5. Frontend-Erweiterungen

- Eigene Navigation `SOC DATA SECURITY & INFORMATION PROTECTION` mit exakt 20 Views.
- Echte Handler für Import, Discovery, Classification Review, DLP-Regeln/-Tests, Events,
  Exfiltration, Insider, Risk, Incidents, Investigations, Connectors, Reports und Settings.
- Keine Platzhalter- oder Demo-Oberflächen; leere Zustände und Fehlerzustände explizit.

## 6. Datenbankänderungen

- Additive `p24_*`-Tabellen für Assets, Quellen, Owner, Klassifizierung, Regeln, Events,
  Findings, Policies, Risiken, Incidents, Investigations, Evidence, Connectors, Retention,
  Settings und Audit.
- Eindeutige IDs, Indizes, Zeitstempel, Klassifizierung, Schweregrad, Quelle, Status,
  Nachweise und Korrelations-IDs; keine vollständigen Dokumentinhalte.

## 7. Schnittstellen und Connectoren

- Nur vorbereitete, unverifizierte Connectoren (`prepared_unverified`, `enabled=0`,
  `verified=0`) mit Secrets als `[REDACTED]` und Fingerprint.
- Keine Cloud-/Mail-/Datenbank-API-Aufrufe, kein aktives Scannen und keine produktive Response.
- Optional: Verknüpfung zu vorhandenen P20/P21/P22-Daten und P19/P18/P17 über echte Treffer;
  P23 bleibt als nicht vorhanden dokumentiert.

## 8. Sicherheitsanforderungen

- Serverseitiges RBAC je Aktion, Begründungspflicht, zentrales Audit mit alt/neu/Grund.
- Redaction in Daten, Logs, Berichten und Audit; kein Klartext-Secret.
- Dry-Run und Vier-Augen-Prinzip für jede produktive Response-Aktion.
- Kein Fetch, Shell, Eval, Exec, kein SSRF und keine externen KI-Aufrufe.

## 9. Datenschutzanforderungen

- Datenminimierung, Zweckbindung, Maskierung, konfigurierbare Retention und Löschkonzepte.
- Insider-Threat-Hinweise sind technische Hinweise, keine Schuldzuweisung; humane Prüfung,
  Zugriffsbeschränkung und Audit sensibler Ermittlungszugriffe.
- Keine verdeckte Mitarbeiterüberwachung und keine Bewertung persönlicher Merkmale.

## 10. Teststrategie

- Isoliertes `SOC_DATA_DIR`, lokale Inventardokumente ohne echte Zugangsdaten.
- Unit/Integration: Parser, Klassifizierung, DLP-Regeln, Risk Score, Redaction, RBAC, Audit.
- E2E: Quelle → Discovery → Klassifizierung → Policy-Test → DLP-Event → Alert → Incident →
  Investigation → Evidence → Response-Dry-Run → Freigabe → Bericht.
- Security: RBAC-Denial, Secrets-Leakage, Injection, Prompt-Injection, Export-Redaction.
- Performance: große lokale Inventare, hohe Eventzahl, viele Regeln, Dashboard und Export.

## Umsetzungsreihenfolge

1. Bestandsanalyse und Branch.
2. Schema 24, RBAC, Config, Seed.
3. Zentraler Dienst mit Parser, Klassifizierung, DLP, Risiko und Korrelation.
4. Router mit vollständiger API und Audit.
5. Frontend mit 20 Views und Handlern.
6. Tests (E2E, Security, Performance) und Fehlerbehebung.
7. Dokumentation inkl. 10-Kategorien-Abschlussaudit.
8. Commit und, sofern möglich, Push/PR; andernfalls Begründung dokumentieren.


---

## Nachtrag 2026-11-29 – GitHub-Veröffentlichung

Zum Zeitpunkt des ursprünglichen Berichts gab es in dieser Umgebung kein
Git-Remote und kein `gh`-CLI; Push und Pull Request waren nicht möglich.
Inzwischen ist GitHub CLI `2.23.0` installiert und als `Xonni-star` angemeldet;
`origin = https://github.com/Xonni-star/soc-platform.git`. Alle 27 lokalen
Branches wurden am 2026-11-29 dorthin gepusht. Es wurden **keine** Pull
Requests erstellt und **keine** Branches gemergt. `data/` und `.env` sind via
`.gitignore` ausgeschlossen; keine Secrets oder Datenbankdateien wurden
übertragen.

Der GitHub-Remote ist ausschließlich Quellcode-Verwaltung und keine
Fachintegration mit `SecurityOps Platform`. Details: `docs/P32_FINAL_REPORT.md`,
Abschnitt 8.
