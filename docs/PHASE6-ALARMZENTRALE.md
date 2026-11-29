# Phase 6 – Alarmzentrale & Incident Management

Datum: 2026-11-29
Basis: `feature/soc-phase5-live-monitoring` (`9c153b0`)
Review-Branch: `feature/soc-phase6-incident-management` (lokal, nicht gepusht)
Schema: SQLite v6

## 1. Ziel und Abgrenzung

Phase 6 ergänzt das eigenständige SOC um eine zentrale Alarmzentrale mit nachvollziehbarer Priorisierung, einen vollständigen Incident-Workflow mit Eskalation und SLA, ein regelbasiertes Benachrichtigungssystem sowie auditierte Incident-Berichte (PDF/CSV/JSON).

Es gibt **keine Verbindung zu `SecurityOps-Platform`**, dessen Repository, Datenbank, Benutzern, Modulen oder APIs. Alle neuen Daten durchlaufen die bestehende Phase-4/5-Pipeline. Es existiert keine zweite Event- oder Incident-Verarbeitung.

Es werden keine erfundenen Kennzahlen, keine simulierten Erfolge und keine Demo-Incidents erzeugt. Fehlende Daten werden als unbekannt/`–` dargestellt. Jede Bewertung ist über gespeicherte Faktoren und Begründungen nachvollziehbar.

## 2. Bestandsanalyse: wiederverwendet, erweitert, bewusst nicht neu gebaut

| Bereich | Status | Entscheidung |
| --- | --- | --- |
| FastAPI, SQLite/WAL, Worker mit Retry/DLQ/Idempotenz | Phase 1–5 | unverändert wiederverwendet |
| SIEM-Pipeline, Normalisierung, Enrichment, Detection, Korrelation | Phase 4 | wiederverwendet; `create_alert()` und `create_incident()` um Priorisierung/Historie/SLA/Benachrichtigungen erweitert |
| RBAC, MFA, Audit, JWT, Fernet | Phase 3 | wiederverwendet; neue Endpunkte nutzen `security.require(...)` |
| Benachrichtigungen (In-App/E-Mail) | Phase 3 | wiederverwendet; um Regelwerk, Dedup und Zustellprotokoll erweitert |
| Alerts/Incidents mit Statusvokabular | Phase 4 | wiederverwendet; Legacy-Werte bleiben in `detection.LEGACY_INCIDENT_STATUSES` gültig |
| Incident-Router `/api/incidents` | Phase 4 | unverändert kompatibel gehalten, manuelle Anlage um Priorisierung/SLA erweitert |
| WebSocket `/ws/live` | Phase 2/4/5 | unverändert wiederverwendet |

## 3. Architektur und Datenflüsse

```text
Event/Detection (P4/P5)
        |
        v
create_alert()  ──> Priorisierung (P1–P4, Begründung, Historie)
        |
        v
create_incident() ──> incident_alerts, SLA, Benachrichtigungen, Audit
        |
        v
Incident-Workflow: Status, Zuweisung, Tasks, Eskalation, Merge/Split
        |
        v
SLA-Worker (Response/Work/Resolution, Pausen, Warnungen, Breaches)
        |
        v
Benachrichtigungen (Regeln, Dedup, In-App, E-Mail-Protokoll)
        |
        v
Incident-Reports (PDF/CSV/JSON, SHA-256, Audit)
```

### Neue/erweiterte Module

| Datei | Zweck |
| --- | --- |
| `soc/prioritization.py` | Addierte, gewichtete Priorisierung mit Faktoren, Beweisen und Schwellen; kritischer Asset-Floor verhindert P4 bei kritischem Asset |
| `soc/sla.py` | Konfigurierbare SLA-Richtlinien, Geschäftszeiten, Pausen, Warnungen, Eskalation |
| `soc/incident_notifications.py` | Regelwerk, Erwähnungen, Dedup, In-App-/E-Mail-Zustellung |
| `soc/routers/incident_ops.py` | Neue geschützte API-Gruppen `/api/center`, `/api/incident-workflow`, `/api/sla`, `/api/notification-center`, `/api/incident-reports` |
| `soc/db.py` | Schema v6 mit Idempotenz-/Migrationslogik und realen Tier-1-Seeds |
| `soc/detection.py`, `soc/worker.py`, `soc/routers/incidents.py` | Hooks für Priorisierung, SLA und Benachrichtigungen |
| `static/index.html`, `static/js/app.js` | Navigation und Views für Alarmzentrale, Aufgaben, Eskalationen, SLA, Benachrichtigungen und Incident-Berichte |

## 4. Priorisierungsmodell (P1–P4)

Die Priorität ist **keine 1:1-Abbildung des Severity-Werts**. Sie entsteht aus addierten, gewichteten Faktoren:

| Faktor | Gewichte (Auszug) |
| --- | --- |
| Severity | info 3, low 8, medium 16, high 24, critical 30 |
| Asset-Kritikalität | low 2, medium 6, high 11, critical 15 |
| Benutzerrolle | read_only 0 … admin/soc_admin 12 |
| IOC-Treffer | info 1 … critical 8 |
| Wirkungstyp | policy_violation 2 … ransomware/data_exfiltration 10 |

Schwellen (konfigurierbar in `soc/config.py`):

- P1 ab `SOC_PRIORITY_P1_MIN` (Standard 60)
- P2 ab `SOC_PRIORITY_P2_MIN` (Standard 40)
- P3 ab `SOC_PRIORITY_P3_MIN` (Standard 20)
- darunter P4

Zusätzlich greift `SOC_PRIORITY_CRITICAL_ASSET_FLOOR` (Standard 25): Bei einem kritischen Asset darf die Priorität nicht unter P3 fallen. Ein niedriger Severity-Wert allein darf ein kritisches Asset also nicht auf P4 drücken.

Jede Bewertung speichert `priority_score`, `priority_code`, `priority_source` (`auto`/`manual`) und eine `explanation` mit `method`, `critical_asset_floor_applied`, `factors` (Label, Gewicht, Maximum, Beweis, Detail) und `history`. Manuelle Priorisierungen werden nicht durch automatische Neubewertung überschrieben und sind auditiert.

## 5. Incident-Workflow

- Statusmaschine mit erlaubten Übergängen; Legacy-Werte bleiben für bestehende Clients gültig.
- Zuweisung an Benutzer/Team, Claim/Release, Aufgaben mit Fälligkeit und Abschluss.
- Maßnahmen, Kommentare, Timeline aus `incident_actions`, `incident_history` und `audit_log`.
- Merge und Split sind explizite, auditierte Operationen; der Split schreibt die Umkehrung in die Historie.
- Kategorien und Erstellungsregeln steuern die automatische Incident-Erzeugung aus Alarmen.
- Gespeicherte Filter sind benutzerbezogen und limitiert.

## 6. SLA

- Getrennte Ziele für erste Reaktion, Bearbeitung und Lösung je Priorität (P1: 5/240/480 min … P4: 240/4320/8640 min).
- Optional Geschäftszeiten, Zeitzonen, Workdays und Feiertage aus `sla_policies`.
- Pausen werden begründet und protokolliert; die Pausenzeit wird von der SLA-Frist abgezogen.
- Warn- und Verletzungsereignisse erzeugen Benachrichtigungen und Eskalationen.
- Der Worker führt SLA-Prüfungen zentral aus; die Berechnung blockiert neither Ingestion noch UI.

## 7. Benachrichtigungen

- Ereignistypen: `incident_created`, `incident_assigned`, `sla_warning`, `sla_breach`, `incident_escalated`, `incident_status`, `incident_closed`, `comment_mention`, `task_due`, `report_exported`.
- Persönliche Einstellungen (In-App/E-Mail, Kanäle), Regelwerk mit Prioritätsfilter und Dedup-Fenster.
- E-Mail-Zustellung wird als `notification_deliveries` protokolliert; ohne konfigurierten SMTP-Endpunkt bleibt der Status explizit `pending`/`failed`.
- `@name`-Erwähnungen in Kommentaren erzeugen gezielte Benachrichtigungen.

## 8. Incident-Berichte

- Exporte als PDF, CSV und JSON mit vollständigem Incident-Kontext (Timeline, Actions, Events, Abschlussbericht).
- Jeder Export speichert `sha256`, `size_bytes`, `created_by`, `created_at` und einen Audit-Eintrag `incident_report_exported`.
- Exporte benötigen `reports.export`; die Historie ist über `/api/incident-reports/` filterbar.

## 9. RBAC (serverseitig)

Neue Berechtigungen u. a.: `alerts.prioritize`, `incidents.tasks`, `incidents.merge`, `incidents.split`, `sla.view`, `sla.configure`, `notifications.view`, `notifications.configure`, `saved_filters.manage`, `incident_categories.manage`, `incident_rules.manage`, `reports.view`, `reports.export`. Alle Endpunkte prüfen diese über `security.require(...)`; ein reines Ausblenden im Frontend findet nicht statt.

## 10. Tests

- `.venv/bin/python -m pytest -q`: **79 passed, 1 warning** (2026-11-29, vollständig ausgeführt).
- `.venv/bin/python -m pytest -q tests/test_phase6.py`: 13 Phase-6-Tests, alle grün.
- Markierung mit `pytest.ini`-Marker `phase6`; alle Tests nutzen isoliertes `SOC_DATA_DIR` unter `/tmp` und eindeutige `PHASE6-*`-Marker. Produktive Daten unter `data/` wurden nicht verändert.

## 11. Bekannte Einschränkungen

- E-Mail-Zustellung erfordert eine echte SMTP-Konfiguration; ohne diese bleibt sie protokolliert aber nicht zugestellt.
- Keine externe Framework-Anbindung; alle Bewertungen basieren ausschließlich auf lokalen Daten.
- SQLite bleibt ein zentraler Writer; SLA-/Benachrichtigungsprüfungen laufen im bestehenden Worker-Intervall.
- Kein Push/PR möglich: kein GitHub-Remote und kein `gh`-CLI vorhanden.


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
