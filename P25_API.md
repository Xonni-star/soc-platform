# P25 – API: SOC Business Continuity, Disaster Recovery & Crisis Management

Stand: 2026-11-29  
Basis: `bc893ac` (P24), Schema 25  
Präfix: `/api/business-continuity`

## 1. Authentifizierung und Autorisierung

Alle Endpunkte verlangen ein gültiges SOC-JWT. Lesende Endpunkte benötigen
`bc.view`, schreibende Endpunkte eine spezifische `bc.*`-Berechtigung. Die
Berechtigungsprüfung erfolgt ausschließlich serverseitig über
`security.require(...)`. Alle Mutationen benötigen eine Begründung (`reason`)
und werden zentral über `db.audit(...)` sowie `p25_audit_events` protokolliert.
Request-Modelle sind strikt (`extra="forbid"`); unbekannte Felder werden abgelehnt.
`limit` ist auf 1–500 begrenzt.

## 2. Endpunkte

### Dashboard, Konfiguration und Audit

| Methode | Pfad | Berechtigung | Zweck |
|---|---|---|---|
| GET | `/overview` | `bc.view` | Aggregierte Kennzahlen aus lokalen P25-Tabellen |
| GET | `/settings` | `bc.view` | Grenzwerte und hart deaktivierte Flags |
| POST | `/settings` | `bc.settings.manage` | Erlaubte numerische Grenzwerte ändern |
| GET | `/audit` | `bc.view` | P25-Audit-Ereignisse |
| GET | `/sources` | `bc.view` | Importierte lokale Inventare |
| POST | `/sources/import` | `bc.process.manage` | Nicht vertrauenswürdiges lokales JSON importieren |
| GET | `/entities/{table}` | `bc.view` | Generische, freigegebene Listenansicht |
| GET | `/approvals` | `bc.view` | Dokumentierte Freigaben |

### Connectoren

| Methode | Pfad | Berechtigung | Zweck |
|---|---|---|---|
| GET | `/connectors` | `bc.view` | Vorbereitete Connectoren |
| POST | `/connectors` | `bc.settings.manage` | Connector vorbereiten, niemals verbinden |
| GET | `/connector-tests` | `bc.view` | Dokumentierte Testergebnisse |
| POST | `/connectors/{connector_uid}/test` | `bc.settings.manage` | Dokumentation ohne Netzwerkzugriff |
| POST | `/connectors/{connector_uid}/retry` | `bc.settings.manage` | Status zurück auf `prepared_unverified` |

### BIA, RTO/RPO und Abhängigkeiten

| Methode | Pfad | Berechtigung | Zweck |
|---|---|---|---|
| GET/POST | `/business-processes` | `bc.view` / `bc.process.manage` | Geschäftsprozesse |
| GET/PATCH | `/business-processes/{process_uid}` | `bc.view` / `bc.process.manage` | Detail und Änderung |
| GET/POST | `/impact-assessments` | `bc.view` / `bc.impact.manage` | Impact Scores |
| GET | `/risks` | `bc.view` | Erklärbare BIA-Risiken |
| GET/POST | `/dependencies` | `bc.view` / `bc.dependency.manage` | Prozessabhängigkeiten |
| GET/POST | `/objectives` | `bc.view` / `bc.objective.manage` | RTO/RPO-Ziele |
| PATCH | `/objectives/{objective_uid}` | `bc.objective.manage` | Ziel- und Ist-Werte |
| GET | `/objective-history` | `bc.view` | Soll-Ist-Historie |

### DR-Pläne, Backup und Wiederherstellung

| Methode | Pfad | Berechtigung | Zweck |
|---|---|---|---|
| GET/POST | `/plans` | `bc.view` / `bc.plan.manage` | DR-Pläne |
| GET/PATCH | `/plans/{plan_uid}` | `bc.view` / `bc.plan.manage` | Planversionen und Details |
| GET/POST | `/plan-steps` | `bc.view` / `bc.plan.manage` | Wiederherstellungsphasen |
| PATCH | `/plan-steps/{step_uid}` | `bc.plan.manage` | Schrittstatus |
| GET/POST | `/backup-systems` | `bc.view` / `bc.backup.manage` | Backup-Systeme (nur Monitoring) |
| GET/POST | `/backup-jobs` | `bc.view` / `bc.backup.manage` | Backup-Jobs |
| GET/POST | `/snapshots` | `bc.view` / `bc.backup.manage` | Snapshot-Metadaten |
| GET/POST | `/restore-points` | `bc.view` / `bc.backup.manage` | Wiederherstellungspunkte |
| GET/POST | `/restore-tests` | `bc.view` / `bc.restore.manage` | Restore-Tests |
| POST | `/restore-tests/{test_uid}/approve` | `bc.restore.approve` | Vier-Augen-Freigabe |
| POST | `/restore-tests/{test_uid}/complete` | `bc.restore.manage` | Abschluss nach Freigabe |
| GET/POST | `/ransomware-cases` | `bc.view` / `bc.restore.manage` | Ransomware-Recovery-Fälle |
| POST | `/ransomware-steps/{step_uid}` | `bc.restore.manage` | Checklistenstatus |
| GET/POST | `/recovery-operations` | `bc.view` / `bc.restore.manage` | Nur Dry-Runs |
| POST | `/recovery-operations/{operation_uid}/approve` | `bc.restore.approve` | Vier-Augen-Freigabe |
| GET | `/backup-risk` | `bc.view` | Risiken aus Backup-Metadaten |

### Krisenmanagement

| Methode | Pfad | Berechtigung | Zweck |
|---|---|---|---|
| GET/POST | `/crises` | `bc.view` / `bc.crisis.manage` | Krisen |
| GET | `/crises/{crisis_uid}` | `bc.view` | Timeline, Aufgaben, Entscheidungen |
| POST | `/crises/{crisis_uid}/activate` | `bc.crisis.activate` | Krisenstab aktivieren |
| POST | `/crises/{crisis_uid}/escalate` | `bc.crisis.escalate` | Krisenstufe ändern |
| POST | `/crises/{crisis_uid}/close` | `bc.crisis.manage` | Abschlussbericht |
| GET/POST | `/tasks` | `bc.view` / `bc.task.manage` | Notfallaufgaben |
| POST | `/tasks/{task_uid}/status` | `bc.task.manage` | Status und Historie |
| GET/POST | `/communications` | `bc.view` / `bc.communication.manage` | Nur vorbereitete interne Meldungen |
| POST | `/communications/{communication_uid}/acknowledge` | `bc.communication.manage` | Bestätigung dokumentieren |
| GET/POST | `/timeline` | `bc.view` / `bc.decision.manage` | Krisen-Timeline |
| GET/POST | `/decisions` | `bc.view` / `bc.decision.manage` | Decision Log |
| GET/POST | `/evidence` | `bc.view` / `bc.decision.manage` | Lokale Beweismetadaten, optional P17 |

### Infrastruktur, Übungen und Lieferanten

| Methode | Pfad | Berechtigung | Zweck |
|---|---|---|---|
| GET/POST | `/infrastructure` | `bc.view` / `bc.infrastructure.manage` | Kritische Infrastruktur |
| GET/POST | `/infra-dependencies` | `bc.view` / `bc.dependency.manage` | Abhängigkeiten |
| GET/POST | `/exercises` | `bc.view` / `bc.exercise.manage` | Recovery-Übungen |
| GET/POST | `/exercise-results` | `bc.view` / `bc.exercise.manage` | Übungsergebnisse |
| GET/POST | `/suppliers` | `bc.view` / `bc.supplier.manage` | Lieferantenkontinuität |

### Korrelationen, KI und Berichte

| Methode | Pfad | Berechtigung | Zweck |
|---|---|---|---|
| GET | `/correlations` | `bc.view` | Optionale lokale Korrelationen (P6/P7/P11/P12/P17/P18/P22/P24) |
| GET | `/incidents` | `bc.view` | Verknüpfte echte P6-Incidents |
| GET/POST | `/ai-analyses` | `bc.view` / `bc.ai.analyze` | Lokale deterministische Empfehlung |
| GET | `/reports/catalog` | `bc.view` | 11 benannte Berichtstypen |
| GET | `/reports` | `bc.view` | Berichtshistorie |
| POST | `/reports/generate` | `bc.export` | JSON/CSV/PDF-Download |

## 3. Rückgabe und Fehler

Listenlieferungen liefern `{"items": [...], "total": n}`. `LookupError` wird zu
HTTP 404, `ValueError` zu HTTP 400. Berichte werden als `Response` mit
`Content-Disposition: attachment` und Header `X-Report-Uid` zurückgegeben.
Fehlermeldungen enthalten keine Zugangsdaten; Secrets werden vor der Speicherung
maskiert und nur als SHA-256-Fingerabdruck abgelegt.

## 4. Grenzen

Es gibt keine Endpunkte für Fetch, aktives Scannen, Backup-Mutation,
Produktiv-Restore, externe Kommunikation oder externe KI. `dry_run=false` wird
mit HTTP 400 abgelehnt. Connector-Tests dokumentieren nur den Status
`prepared_unverified`; `enabled` und `verified` bleiben 0. P23 ist nicht
implementiert und wird nicht vorgetäuscht.
