# Phase 12 – SOC Governance, Compliance & Audit

Datum: 2026-11-29
Basis: `feature/p11-soc-intelligence-risk-center` (`d171204`)
Review-Branch: `feature/p12-soc-governance-compliance-audit` (lokal, nicht gepusht)
Schema: SQLite v12 (additiv, idempotent, datenerhaltend)

## 1. Ziel und Abgrenzung

Phase 12 ergänzt das eigenständige SOC um eine Nachweisstruktur für Governance, Compliance und Audit. Frameworks, Controls, Richtlinien, Nachweise, Audits, Findings, Maßnahmen, Monitoring, Crosswalks und ein Fälligkeitskalender bauen ausschließlich auf vorhandenen SOC-Daten auf.

Es gibt **keine Verbindung zu `SecurityOps-Platform`**, keine zweite Datenbank, keine zweite Auditpipeline und kein paralleles Rollenmodell. Es werden keine externen Prüfer, keine Zertifikate, keine Konformitätsbestätigung und keine erfundenen Nachweise simuliert.

Ein Control ist ein **Nachweisgegenstand**, kein Beweis für wirksame Umsetzung. Nicht vorhandene Nachweise führen zu `unknown`, nicht zu „erfüllt“. Bewertungen sind regelbasiert und keine Rechtsberatung.

## 2. Wiederverwendete Grundlagen

| Bereich | Status | Entscheidung |
| --- | --- | --- |
| FastAPI, SQLite/WAL, zentraler Worker | Phase 1–5 | unverändert wiederverwendet |
| IAM, RBAC, MFA, Sessions, JWT | Phase 3 | wiederverwendet; neue Berechtigungen additiv ergänzt |
| Zentrales `audit_log` | Phase 3–6 | einzige Audit-Senke für alle Phasen-12-Mutationen |
| Events, Alerts, Incidents, SLA | Phase 4/6 | Nachweisbasis für Incident- und SLA-Controls |
| Assets, Firewalls, Netzwerk, Endpoints | Phase 8/9 | Nachweisbasis für technische Controls |
| Vulnerabilities, Detection- und Korrelationsregeln | Phase 7/9/10 | Nachweisbasis für Schwachstellen- und Detection-Controls |
| Intelligence/Risk Center | Phase 11 | getrennt, aber komplementär; keine doppelte Bewertungslogik |
| PDF/CSV/JSON-Export (`reports.build_pdf`) | Phase 3/6/11 | wiederverwendet für Governance-Reports |
| WebSocket `/ws/live` | Phase 2/4/5 | unverändert; kein zweiter Live-Kanal |

## 3. Datenmodell (Schema v12)

Neue, additive Tabellen in `soc/db.py`:

| Tabelle | Zweck |
| --- | --- |
| `compliance_frameworks`, `compliance_controls` | Nachweisstruktur mehrerer Rahmenwerke mit gemeinsamem Prüfschlüssel |
| `control_evidence`, `control_assessments` | Nachweise, Status, Score, Lücken und Einschränkungen mit Historie |
| `compliance_policies` | Richtlinienentwürfe mit Version, Owner, Reviewdatum und Freigabe |
| `compliance_audits`, `audit_findings`, `remediation_tasks` | Audit-Lebenszyklus mit Feststellungen und Maßnahmen |
| `compliance_monitoring` | Periodische Prüfergebnisse je Control |
| `control_crosswalks` | Ableitbare Zuordnungen zwischen Controls mit identischem Prüfschlüssel |
| `compliance_calendar` | Fälligkeiten aus echten Policies, Audits, Findings und Maßnahmen |
| `compliance_reports` | Auditierte Exporte mit SHA-256, Größe und Urheber |

`init_db()` bleibt idempotent: DDL und Seeds verwenden `IF NOT EXISTS`/`INSERT OR IGNORE`. Bestehende Daten werden nicht überschrieben. Die Schema-Version wurde von 11 auf 12 erhöht.

## 4. Framework- und Control-Katalog

Geseedet werden fünf veröffentlichte Strukturvorlagen, ausdrücklich **ohne** Zertifizierungsanspruch:

- ISO/IEC 27001:2022 (Annex A)
- BSI IT-Grundschutz 2023 (Bausteine)
- NIST CSF 2.0 (Identify/Protect/Detect/Respond)
- CIS Controls v8 (Safeguards)
- DSGVO (Artikel als Nachweisstruktur, keine Rechtsberatung)

27 Controls nutzen elf gemeinsame Prüfschlüssel: `rbac`, `mfa`, `password_policy`, `audit_logging`, `monitoring`, `network_controls`, `endpoint_controls`, `incident_management`, `vulnerability_management`, `secret_protection`, `correlation_analysis`.

Gleicher Prüfschlüssel erzeugt einen `equivalent_check`-Crosswalk. Das verhindert getrennte, widersprüchliche Nachweiswege für denselben realen Sachverhalt.

### 4.1 Bewertungsstatus

| Status | Bedeutung |
| --- | --- |
| `implemented` | Nachweis aus vorhandenen Daten vollständig erfüllt |
| `partial` | Nachweis vorhanden, aber Lücken erkannt |
| `not_implemented` | Daten vorhanden, aber geforderter Zustand nicht belegt |
| `unknown` | Keine verlässlichen Daten oder kein Prüfmodul verfügbar |
| `not_applicable` | Reserviert für dokumentierte Nicht-Anwendbarkeit; wird nicht automatisch vergeben |

Jede Bewertung speichert Metriken, Quellreferenzen, Lücken, Einschränkungen, Methode, Modellversion `1.0` und Zeitpunkt. Ein fehlender Prüfschlüssel erzeugt `unknown` mit `method=unavailable`, niemals einen positiven Score.

Beispielhafte Ableitungen:

- MFA: aktive Benutzer vs. Benutzer mit aktiviertem MFA; ohne aktive Benutzer `unknown`.
- Audit Logging: Einträge in `audit_log` insgesamt und in den letzten sieben Tagen.
- Monitoring: aktivierte Datenquellen mit erfolgreichem Kontakt; keine aktivierte Quelle = `unknown`.
- Schwachstellen: offene vs. geschlossene Einträge in `vulnerabilities`.
- Incident Management: echte Incidents plus aktive SLA-Richtlinien und Verletzungen.
- Secret Protection: Einstellungen mit Verschlüsselungskennzeichen; keine entsprechenden Einstellungen = `unknown`.

## 5. API und RBAC

Alle Endpunkte liegen unter `/api/governance` und nutzen `security.require(...)`:

| Gruppe | Berechtigung |
| --- | --- |
| Dashboard, Frameworks, Controls, Nachweise, Audits, Findings, Maßnahmen, Monitoring, Crosswalks, Kalender | `compliance.view` |
| Control-Bewertung, Monitoring-Lauf, Crosswalk-/Kalender-Refresh, Richtlinien anlegen | `compliance.manage` |
| Nachweise hinzufügen | `evidence.manage` |
| Audit anlegen / Status ändern | `audit.manage` |
| Finding- und Maßnahmenstatus | `remediation.manage` |
| Richtlinienfreigabe | `compliance.approve` (CRITICAL_PERMISSIONS) |
| Export JSON/CSV/PDF (GET oder POST) | `reports.export` |

Rollen:

- `read_only` erhält bewusst **keinen** Compliance-Zugriff und kann keine Phase-12-Aktion ausführen.
- `analyst_l1`, `analyst_l2`, `analyst_l3` und `auditor` erhalten `compliance.view`.
- `auditor` zusätzlich `audit.manage` und `evidence.manage`, aber nicht `compliance.manage`, `remediation.manage` oder `compliance.approve`.
- `soc_admin` und `soc_manager` erhalten Verwaltungsrechte; `compliance.approve` bleibt Super Admin vorbehalten.

Abschluss, Akzeptanz, Freigabe und verworfene Maßnahmen benötigen serverseitig eine Begründung. Jede Mutation schreibt in `audit_log` mit Benutzer, Aktion, Zeitpunkt, Objekt, alt/neu und Begründung. Demos oder Platzhalter-Audits existieren nicht.

Nachweise dürfen nur auf Objekte verweisen, die tatsächlich in der SOC-Datenbank vorhanden sind; andernfalls gibt die API 404 zurück.

## 6. Worker, UI und Betrieb

Der zentrale Worker führt Governance-Prüfungen konfigurierbar im Abstand von `SOC_GOVERNANCE_INTERVAL` (Standard 3600 s, frühestens nach 60 s) aus: Control-Bewertungen und Kalenderableitung. Fehler werden geloggt und beeinträchtigen den SOC-Betrieb nicht.

Neue UI-Ansichten:

- **Governance Center** – Score, Frameworks, Statusverteilung, Nachweise, Monitoring, Crosswalks, Bewertung/Export
- **Controls & Nachweise** – gefilterte Controls, Bewertungshistorie, Nachweisverknüpfungen
- **Audits & Maßnahmen** – Audits, Findings, Maßnahmen, Kalender, Freigaben mit Begründung
- **Compliance-Richtlinien** – Entwürfe, Detailansicht und auditierte Freigabe

Alle Schaltflächen rufen echte Endpunkte auf. Nicht berechtigte Aktionen werden ausgeblendet und zusätzlich serverseitig mit 403 abgewiesen. Exporte nutzen die bestehende Download-Hilfe mit echtem Blob und Auth-Header.

## 7. Tests und Verifikation

`tests/test_phase12.py` nutzt ausschließlich das isolierte `SOC_DATA_DIR` aus `conftest.py` und eindeutige `PHASE12-*`-Marker. Geprüft werden:

- Schema-Idempotenz, Seeds und Kataloge
- Unbekannte Controls ohne Nachweis (`unknown`, Score 0, Einschränkung)
- Datenbasierte Bewertung, Historie und Audit
- Nachweiszwang auf reale SOC-Objekte
- Richtlinienentwurf mit expliziter, auditierter Freigabe
- Audit-/Finding-/Maßnahmen-Lebenszyklus mit Pflichtbegründung
- Monitoring, Kalender und Crosswalks aus echten Datensätzen
- Dashboard-Sprache ohne Compliance-Bestätigung
- Exporte JSON/CSV/PDF mit Audit und SHA-256
- Ablehnung ungültiger Statuswerte
- RBAC für anonyme, invalide und `read_only`-Zugriffe

Ausführung: `.venv/bin/python -m pytest -q -p no:warnings` → 110 bestanden (inkl. Phasen 1–11 und 12). `py_compile` für `soc/*.py`, `soc/routers/*.py` und `tests/*.py` erfolgreich. JS-Syntax mit `esprima` geprüft. Produktive Daten unter `data/` wurden nicht verändert.

## 8. Bekannte Grenzen

- Keine externen Prüfer, Zertifikate, Compliance-APIs oder Rechtsberatung sind angebunden; es werden keine entsprechenden Ergebnisse erfunden.
- Die Kataloge sind Nachweisstrukturen, keine vollständige normative Auslegung der Frameworks.
- `not_applicable` wird nicht automatisch vergeben, sondern erfordert eine bewusste, begründete Entscheidung in einem späteren Freigabeprozess.
- Die Datenqualität hängt von vorhandenen IAM-, Asset-, Schwachstellen- und Telemetriedaten ab; ohne diese bleibt die Aussage explizit `unknown`.
- Kein Push/PR möglich: kein GitHub-Remote und kein `gh`-CLI verfügbar. Das Review erfolgt lokal im Branch.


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
