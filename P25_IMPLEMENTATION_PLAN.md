# P25 – Implementierungsplan: SOC Business Continuity, Disaster Recovery & Crisis Management Center

Stand: 2026-11-29
Branch: `feature/p25-business-continuity-disaster-recovery`
Ausgangsbasis: `bc893ac` (P24, inklusive Schema 24)

## 0. Unabhängigkeit

P25 ist vollständig unabhängig von der `SecurityOps Platform`. Es entstehen keine
Datenbankverbindungen, APIs, Imports, Module oder Integrationen zu diesem anderen
Projekt. Alle Daten stammen aus der lokalen SOC-Datenbank oder aus explizit
autorisierten, nicht vertrauenswürdigen lokalen JSON-Dokumenten ohne Netzwerkzugriff.

## 1. Wiederverwendete Komponenten

| Komponente | Verwendung in P25 |
|---|---|
| P3 RBAC | `security.require(...)`, `iam_catalog.PERMISSIONS`, Rollenbündel, kritische Rechte |
| P4 Detection | Echte Regelausführung bei kritischen Krisen-/RTO-/Backup-Lagen |
| P6 Incidents | Verknüpfung kritischer Incidents mit Krisen und Wiederherstellungen |
| P7 TI | Optionale IOC-Korrelation lokaler Hinweise |
| P10 SOAR | Bestehender Evaluator für kontrollierte Notfall-Playbooks, keine zweite Engine |
| P11 Risk | Bestehende Risikobewertung für Kritikalität und Wiederherstellungsrisiko |
| P12 Governance | Compliance-Kontrollen für BIA, DR und Nachweise |
| P13 AI | `check_injection`, `record_injection`, lokale deterministische Analyse |
| P14 Mission Control | Gemeinsame Lage über bestehende Dashboard-/Event-APIs |
| P17 Forensics | Chain of Custody und Beweisketten über vorhandene P17-Strukturen |
| P18 CMDB | Kritische Assets, Abhängigkeiten, Standorte |
| P22 Cloud | Cloud-Abhängigkeiten und Cloud-Recovery-Kontext |
| P24 Data Security | Datenintegrität, Backup-Risiken, sensible Datenbestände |

P23 Network Intelligence bleibt in dieser Installation nicht implementiert und wird
weder vorgetäuscht noch als harte Abhängigkeit verwendet.

## 2. Notwendige Erweiterungen

- Additives Schema 25 mit neuen `p25_*`-Tabellen; keine vorhandene Tabelle wird
  umgeschrieben.
- Neue Konfigurationsgrenzen und hart gesperrte Flags für Fetch, aktive
  Wiederherstellung, Backup-Mutation, externe Kommunikation und externe KI.
- Neue Berechtigungen `bc.*` mit Rollenbündeln für Reader, Analyst, Responder,
  Crisis Manager und Admin.
- Neuer Service `soc/business_continuity.py` als zentrale Logik.
- Neuer Router `soc/routers/business_continuity.py` unter `/api/business-continuity`.
- Registrierung im FastAPI-App und WebSocket-Berechtigungszuordnung.
- Exakt 20 Navigationseinträge unter `BUSINESS CONTINUITY & CRISIS MANAGEMENT`
  mit echten API-gestützten Views.
- Neue Tests unter `tests/test_phase25.py`.

## 3. Neue Datenmodelle

Mindestens: BusinessProcess, BusinessImpactAssessment, BusinessDependency,
RecoveryObjective, RecoveryMetric, DisasterRecoveryPlan, RecoveryPlanVersion,
RecoveryStep, BackupSystem, BackupJob, BackupSnapshot, RestorePoint, RestoreTest,
RansomwareRecoveryCase, RansomwareStep, Crisis, CrisisLevel, EscalationRule,
CrisisTeam, CrisisTeamMember, CrisisTask, CrisisCommunication, CrisisNotification,
CommunicationTemplate, DistributionGroup, CriticalInfrastructureAsset,
InfrastructureDependency, RecoveryOperation, RecoveryExercise, ExerciseResult,
SupplierContinuityProfile, CrisisTimelineEvent, CrisisDecision, RecoveryEvidence,
CrisisReport, CrisisApproval, AiAnalysis, Connector und AuditEvent.

Alle Modelle erhalten Primärschlüssel, Statusfelder, Zeitstempel, Indizes und
nachvollziehbare Audit-Informationen. Historisierung erfolgt über Versions-,
Historien- und Timeline-Tabellen. Mandantenfähigkeit ist in der bestehenden SOC-
Architektur nicht vorhanden; P25 führt keine parallele Mandantenebene ein.

## 4. Neue APIs

`/api/business-continuity` enthält Dashboard, Inventarimport, BIA, Abhängigkeiten,
RTO/RPO, DR-Pläne, Recovery-Schritte, Backup-Monitoring, Restore-Tests,
Ransomware-Recovery, Krisen, Krisenstäbe, Notfallaufgaben, Kommunikation,
Infrastruktur, Recovery-Operationen, Übungen, Lieferanten, Timeline, Decision Log,
Beweise, Freigaben, KI, Berichte, Connectoren, Einstellungen und Audit.

Alle Mutationen benötigen eine Begründung, serverseitige Autorisierung und einen
Audit-Eintrag. Kritische Aktionen sind Dry-Runs und benötigen zwei verschiedene
Freigaben bei Ausschluss des Antragstellers.

## 5. Vorgesehene Integrationen

Optionale, lokale Korrelationen zu P6, P7, P11, P12, P17, P18, P22 und P24.
Fehlen passende Datensätze, bleiben Verknüpfungen leer und werden als solche
gekennzeichnet. Es gibt keine externen Live-Integrationen. Connector-Arten für
Backup, E-Mail, SMS, Teams, Slack und Webhook werden nur vorbereitet und bleiben
`prepared_unverified`, `enabled=0`, `verified=0`.

## 6. Abhängigkeiten zwischen SOC-Modulen

P25 hängt von den bestehenden SOC-Kerneln ab, nicht von einem separaten Projekt.
Die Reihenfolge ist: RBAC/Audit → lokale Daten → BIA/RTO/RPO → Pläne/Aufgaben →
Krisen/Response → Berichte. Es entsteht keine zyklische Abhängigkeit und keine
zweite SOAR-, Incident-, Risk- oder AI-Engine.

## 7. Umsetzungsreihenfolge

1. Branch und Bestandsanalyse.
2. Schema 25, Konfiguration, RBAC, Marker.
3. Zentralservice mit Parser, Redaction, Audit, CRUD, Berechnungen und Freigaben.
4. Router mit vollständigen, validierten Endpunkten.
5. App-Registrierung und 20 Frontend-Views.
6. Tests, Fehlerbehebung, Dokumentation, Abschlussaudit.
7. Commit; Push/PR nur bei vorhandenem Remote und `gh`.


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
