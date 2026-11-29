# Phase 11 – SOC Intelligence & Risk Center

Datum: 2026-11-29
Basis: `feature/soc-phase6-incident-management` (`5965b0a`)
Review-Branch: `feature/p11-soc-intelligence-risk-center` (lokal, nicht gepusht)
Schema: SQLite v11 (additiv, idempotent, datenerhaltend)

## 1. Ziel und Abgrenzung

Phase 11 bündelt vorhandene Erkenntnisse aus den Phasen 4–10 zu einem nachvollziehbaren Intelligence- und Risikocenter: Security Score, Security Posture, Asset-Risikobewertungen, zentraler Feed, Korrelationen, MITRE-Abdeckung, Empfehlungen, Risk Cases und Management-Overview.

Es gibt **keine Verbindung zu `SecurityOps-Platform`**, keine zweite Datenbank, keine zweite Event-Pipeline, kein paralleles Rollenmodell und keine externen Provider-Aufrufe. Bewertungen entstehen ausschließlich aus lokal vorhandenen SOC-Tabellen. Fehlende, veraltete oder nicht zuordenbare Daten werden als Einschränkung ausgewiesen und senken die Datenqualität; sie werden nie als „sicher“ oder als positiver Wert interpretiert.

Es werden keine Demo-Kennzahlen, keine erfundenen Live-Zahlen und keine vorgetäuschten Integrationen erzeugt.

## 2. Wiederverwendete Grundlagen

| Bereich | Status | Entscheidung |
| --- | --- | --- |
| FastAPI, SQLite/WAL, zentraler Worker | Phase 1–5 | unverändert wiederverwendet |
| Events, Alerts, Incidents, Priorisierung, SLA | Phase 4/6 | als Datenbasis der Bewertung genutzt, nicht dupliziert |
| Assets, Netzwerk, Firewalls, Endpoints | Phase 8 | als Datenbasis für Kritikalität und Exposition genutzt |
| Vulnerabilities, IOCs, Threat Feeds, MITRE | Phase 7/9 | als Datenbasis für Threat- und Schwachstellenbewertung genutzt |
| Detection Rules, SOAR Rules/Executions | Phase 4/10 | als Datenbasis für Coverage und Response Readiness genutzt |
| RBAC, MFA, JWT, zentrales Audit | Phase 3 | unverändert wiederverwendet; neue Berechtigungen ergänzt |
| PDF/CSV-Export (`reports.build_pdf`) | Phase 3/6 | wiederverwendet für Intelligence-Reports |
| WebSocket `/ws/live` | Phase 2/4/5 | unverändert; Phase 11 erzeugt keinen zweiten Live-Kanal |

## 3. Datenmodell (Schema v11)

Neue, additive Tabellen in `soc/db.py`:

| Tabelle | Zweck |
| --- | --- |
| `risk_config` | Versionierbare, konfigurierbare Gewichte und Schwellen des Bewertungsmodells |
| `security_score_snapshots` | Historisierter Global-Score mit Faktoren, Quellen und Einschränkungen |
| `risk_assessments`, `risk_history` | Asset-Bewertungen mit Faktoren/Beweisen und vollständiger Änderungshistorie |
| `posture_assessments` | Posture je Kategorie inkl. Trend und Datenqualität |
| `intelligence_feed` | Aggregierte echte Funde mit Sprung zum Quellmodul |
| `intelligence_correlations` | Regelbasierte Mehrsignal-Korrelationen mit Konfidenz und Fenster |
| `security_recommendations` | Ableitungen aus realen Befunden mit Status und Begründung |
| `risk_cases`, `risk_case_links`, `risk_case_actions` | Manuelle Risikovorfälle mit Verknüpfungen, Kommentaren und Historie |
| `detection_coverage`, `asset_risk_profiles` | MITRE-Abdeckungsstatus und Asset-Profile |

`init_db()` bleibt idempotent: DDL und Seeds verwenden `IF NOT EXISTS`/`INSERT OR IGNORE`. Bestehende Daten werden nicht überschrieben. Die Schema-Version wurde direkt von 6 auf 11 gehoben, weil P7–P10 keine eigenen Schema-Versionen besitzen.

## 4. Bewertungsmodell (Version 1.0)

### 4.1 Asset-Risiko (0–100)

Addierte, gewichtete Faktoren mit dokumentierten Maxima:

| Faktor | Maximum | Standardgewicht | Quelle |
| --- | ---: | ---: | --- |
| Offene Schwachstellen (CVSS, Exploitability, Patchstatus) | 20 | 12 | `vulnerabilities` |
| Asset-Kritikalität | 15 | 10 | `assets.criticality` |
| Bestätigte IOC-Treffer | 12 | 10 | `iocs` + Asset-IP/Name/MAC |
| Offene Security Alerts | 12 | 8 | `alerts` |
| Zugehörige offene Incidents | 15 | 10 | `incidents` |
| Auffällige Netzwerkaktivität (7 Tage) | 8 | 6 | `network_connections` |
| Endpoint-Sicherheitszustand | 8 | 6 | `assets.status` |
| Datenqualität (Fehlende/veraltete Daten) | 8 | 5 | Inventar + Datenquellen + Ereignisse |

Stufen: critical ≥ 70, high ≥ 50, medium ≥ 30, sonst low. Grenzen unterliegen konfigurierbaren Schwellen in `risk_config`.

Dokumentierte Untergrenze: Ein als `critical` klassifiziertes Asset mit bestätigtem IOC-Treffer **oder** bestätigt ausnutzbarer kritischer Schwachstelle (CVSS ≥ 9.0) fällt nicht unter 50 (`risk.floor.critical_asset_confirmed`). Die Anwendung der Untergrenze wird in `limitations` ausgewiesen.

### 4.2 Globaler Security Score (0–100)

`100 − summierte, gedeckelte Abzüge`. Je Faktor: `Anzahl × konfiguriertes Gewicht`, maximal das Fünffache des Gewichts.

| Faktor | Standard-Abzug je Einheit | Quelle |
| --- | ---: | --- |
| Kritische offene Incidents | 12 | `incidents` |
| Kritische offene Schwachstellen | 8 | `vulnerabilities` |
| Aktive IOC-Einträge | 5 | `iocs` |
| SLA-Verletzungen | 6 | `sla_tracking` |
| Ausgefallene/unkontaktierte Datenquellen | 5 | `data_sources` |

Einstufung: normal ≥ 80, elevated ≥ 60, high ≥ 40, sonst critical. Bei Datenqualität < 30 ist die Einstufung `unknown` und wird als eingeschränkt aussagekräftig markiert.

### 4.3 Posture und Korrelationen

Posture wird aus realen Zählungen je Kategorie berechnet (`100 − Systeme×3 − offene Punkte×5`) und historisiert; Trends vergleichen den vorherigen Snapshot. Korrelationen entstehen nur bei mindestens zwei gleichzeitigen Signalen desselben Assets (Schwachstelle, IOC, Netzwerkauffälligkeit, offener Incident) und unterscheiden `probable` ab zwei und `confirmed` ab drei Signalen.

MITRE-Abdeckung unterscheidet bewusst `unbekannt`, `regel_vorhanden`, `regel_getestet`, `regel_ausgeloest` und `durch_ereignisse_bestaetigt`. Eine vorhandene Regel wird nicht mit zuverlässiger Erkennung gleichgesetzt.

## 5. API und RBAC

Alle Endpunkte liegen unter `/api/intelligence` und nutzen `security.require(...)`:

| Gruppe | Schreib-/Leseberechtigung |
| --- | --- |
| Dashboard, Score, Feed, Posture, MITRE, Empfehlungen, Asset-Intelligence, Executive | `intelligence.view` / `risk.view` / `executive.view` |
| Neuberechnung, Feed-Refresh, Korrelationen, MITRE-Refresh, Empfehlungen | `intelligence.manage` / `risk.manage` |
| Risikokonfiguration | `risk_config.manage` (CRITICAL_PERMISSIONS) |
| Risk Cases anlegen/bearbeiten | `risk_case.create` / `risk_case.update` |
| Risikoakzeptanz | `risk_acceptance.approve` (CRITICAL_PERMISSIONS, mit Genehmiger, Begründung und Ablauf) |
| Empfehlungsstatus | `recommendation.manage` |
| Export (JSON/CSV/PDF) | `reports.export` |

`read_only` erhält nur Lesezugriff auf das Intelligence-Dashboard; alle Mutationen werden serverseitig mit 403 abgewiesen. Jede Mutation schreibt in `audit_log` mit Benutzer, Aktion, Zeitpunkt, Objekt, alt/neu und Begründung.

## 6. Worker, UI und Betrieb

Der zentrale Worker führt intelligence-Berechnungen konfigurierbar im Abstand von `SOC_INTELLIGENCE_INTERVAL` (Standard 900 s, frühestens nach 60 s) aus: Score, Posture, Feed und Empfehlungen. Bei Fehlern bleibt der SOC-Betrieb unbeeinträchtigt; der Fehler wird geloggt. Neuberechnungen sind zusätzlich manuell über die UI auslösbar.

Neue UI-Ansichten: `Intelligence Center`, `Risk Cases`, `Management Overview`. Alle Schaltflächen rufen echte Endpunkte auf; nicht berechtigte Aktionen werden ausgeblendet oder serverseitig abgewiesen. Exporte laden echte Dateien über die bestehende Download-Hilfe herunter.

## 7. Tests und Verifikation

`tests/test_phase11.py` nutzt ausschließlich das isolierte `SOC_DATA_DIR` aus `conftest.py` und eindeutige `PHASE11-*`-Marker. Geprüft werden:

- Schema-Idempotenz und Seeds
- Score-Berechnung, Grenzen, Faktoren, Historie und Konfigurationsänderungen
- Asset-Risiko aus echten Daten inkl. kritischer Untergrenze und Datenqualität
- Feed, Posture, MITRE-Abdeckung, Korrelationen und Empfehlungen
- Full Lifecycle von Risk Cases inkl. Abschlussbegründung und Risikoakzeptanz
- Exporte (JSON/CSV/PDF) mit Audit
- RBAC ( ungültiger Token, fehlender Token, `read_only` ohne Schreibzugriff)

Ausführung: `.venv/bin/python -m pytest -q` → 98 bestanden (inkl. Phase 1–6). Produktive Daten unter `data/` wurden nicht verändert.

## 8. Bekannte Grenzen

- Keine externen Threat-Intelligence-, Vulnerability- oder Endpoint-Provider sind konfiguriert; es werden keine externen Daten erfunden.
- Risiko- und Score-Werte sind regelbasiert und keine zertifizierte Sicherheitseinschätzung.
- Die Datenqualität hängt von vorhandenen Asset-, Schwachstellen- und Telemetriedaten ab; ohne diese bleibt die Aussagekraft explizit eingeschränkt.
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
