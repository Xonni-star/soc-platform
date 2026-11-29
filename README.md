# SecurityOps SOC Command Center

Ein eigenständiges Security Operations Center mit SIEM-/SOAR-Grundfunktionen, Incident-Workflow, Threat Intelligence, Network-/Endpoint-/Vulnerability-Ansichten, Analytics und Dark-Mode-Leitstellen-UI.

**Wichtig:** Dieses Projekt ist unabhängig von `SecurityOps-Platform`. Es gibt keine Verbindung zu dessen GitHub-Repository, Datenbank, Benutzern, Modulen oder APIs. Es wurden keine Produktivdienste (Mailserver, Nginx auf 80/443, `pi-monitor` auf 127.0.0.1:8080) verändert.

## Repository (Stand 2026-11-29)

- **GitHub:** <https://github.com/Xonni-star/soc-platform> (öffentlich)
- **Clone:** `git clone https://github.com/Xonni-star/soc-platform.git`
- **Default-Branch:** `main`; die 27 ursprünglichen Branches wurden am 2026-11-29
  gepusht. Am 2026-11-30 kamen die fünf Branches für P7–P10, P23, P28, P29 und
  die Integration hinzu.
- Alle Pull Requests #1–#8 sind gemergt. #4–#7 dokumentieren die einzelnen
  Phasen, #8 die Gesamtintegration. Keine Tags, keine Force-Pushes.
- `data/` und `.env` sind via `.gitignore` ausgeschlossen; Secrets, Tokens und
  `data/soc.sqlite3` wurden nicht veröffentlicht.
- Der GitHub-Remote dient ausschließlich der Quellcode-Verwaltung; er ist keine
  Verbindung zu `SecurityOps Platform` und kein Backup.
- Abschluss- und Integrationsdoku: `SOC_OPEN_PHASES_COMPLETION_REPORT.md`,
  `docs/P32_FINAL_REPORT.md`, `docs/P32_PRODUCTION_READINESS.md` und die
  weiteren `docs/P32_*.md`.

## 1. Funktionsumfang

- Echte SIEM-Pipeline: REST-Ingest, Syslog UDP/TCP/TLS, Validierung, unveränderte Rohspeicherung, Normalisierung auf ECS/OCSF, getrennte Anreicherung, Kategorisierung, Detection Rules, fünf Korrelationsszenarien, Alerts mit Dedup/Suppression/Eskalation und SOAR-Auswertung.
- SIEM Event Explorer mit Volltext, Filtern, Cursor-Pagination und getrennten Ansichten für Original, Normalisierung und Anreicherung; echte Kennzahlen inklusive fehlender Quellen.
- SQLite-Queue mit Retry, Dead Letter Queue, Idempotenz, Rückstauüberwachung und dokumentierten Zustellgrenzen.
- SQLite/WAL als lokale Datenbank; keine externe Datenbank erforderlich.
- Incident-Lebenszyklus mit Status, Zuweisung, Kommentaren, Beweisen, Aktionen, Eskalation und Abschlussbericht.
- SOAR mit Freigabepflicht für `block_ip`, `isolate_endpoint` und `change_firewall`. Freigaben werden auditiert; die Plattform führt keine destruktiven Aktionen aus.
- Rollbasiertes Zugriffsmodell mit acht Rollen (`admin`, `soc_admin`, `soc_manager`, `analyst_l1`–`l3`, `auditor`, `read_only`), MFA/TOTP, Argon2id-Passwort-Hashes (Legacy-PBKDF2 verifizierbar), JWT-Sessions, Audit-Log und verschlüsselten Secrets.
- Live-WebSocket `/ws/live` für Ereignisströmung und Benachrichtigungen.
- Echte Exporte: Lagebericht als PDF und CSV-Exporte für Events, Alerts, Incidents, IoCs, Assets, Vulnerabilities und Audit.
- Vanilla-JS-SPA ohne externe CDN-Abhängigkeiten; responsives Dark Theme.
- SOC Command Center mit acht KPIs, regelbasiertem Systemzustand, Live-Eventstream, Incident-/Threat-/Quellenübersichten und SOC-Aktivität.
- Phase-5-Live-Monitoring mit echten Events/s, Events/Minute/Stunde, Queue-, Latenz-, Fehler- und Quellenstatus, Live Event Stream mit Filtern/Drilldown/CSV-Export, zentraler Datenquellen-/Collector-/Agentenverwaltung und technischer Ingestion-Health getrennt von Security-Alerts.
- Wazuh-Connector für Manager-API (Agenten) und Indexer-Alerts, Firewall-Syslog-Normalisierung für pfSense/OPNsense/Fortinet/Sophos/Cisco/Palo Alto und sichere Collector-Ingestion mit kurzlebigen Tokens, Nonce-Replay-Schutz und Secret-Rotation. Externe Systeme bleiben standardmäßig deaktiviert und werden ohne echten Test nicht als verbunden ausgegeben.
- Berechtigungsbewusste globale Suche und Benachrichtigungszentrale mit Priorität, Verlauf, Referenz und per-User-Lesestatus.
- P23 Network Intelligence & Network Security Operations: 57 `/api/network-intelligence`-Operationen auf 36 Pfaden, 12 Views, 7 Rechte (`netintel.*`), 21 `p23_*`-Tabellen; lokale deterministische Erkennung, read-only SIEM/Incident-Referenzen, keine externen Scans/Feeds, keine automatische Firewall-Änderung.
- P28 Security Architecture Center: 55 `/api/security-architecture`-Pfadgruppen (59 Operationen), 24 Views, 21 Rechte (`archsec.*`), 43 `p28_*`-Tabellen, 11 Berichtstypen; dokumentierte Neuspezifikation, keine externen Feeds, keine externe KI, kein Live-Discovery und keine automatischen Änderungen.
- P29 Supply Chain Risk: 55 `/api/supply-chain-risk`-Pfadgruppen (59 Operationen), 24 Views, 21 Rechte (`supply.*`), 43 `p29_*`-Tabellen, 11 Berichtstypen; dokumentierte Neuspezifikation, SBOM/Provenance/Signaturprüfung und externe Feeds hart deaktiviert.
- P27 Vulnerability Remediation / Patch Operations: 55 Endpunkte, 21 Views und 43 `p27_*`-Tabellen; ohne echtes Deployment.
- P30 SOC Metrics, Performance & Executive Intelligence: 55 `/api/secmetrics`-Endpunkte, 24 Views, 13 Rechte, 43 `p30_*`-Tabellen; nur lesende Aggregation, lokale deterministische KI, keine HR-/Kosten-Feeds.
- P31 Global Threat Intelligence & Geopolitical Risk: 55 `/api/global-threat-intelligence`-Endpunkte, 24 Views, 21 Rechte, 43 `p31_*`-Tabellen; Connectoren `prepared_unverified`, keine Live-Feeds und keine automatische Attribution.
- P32 System Integration & Production Readiness: 15 Dokumente unter `docs/P32_*.md`; inventory, Audits, Tests, Betrieb und echte Statusbewertung. Keine neuen Fachfunktionen.

## 2. Schnellstart lokal

Voraussetzungen: Python 3.11, pip, optional Docker mit Compose v2.

```bash
cd /home/alexander1981/soc-platform
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

# Optional: eigenen Admin-Passwort setzen. Andernfalls wird ein Zufallspasswort erzeugt.
export SOC_ADMIN_PASSWORD='MeinSicheresPassw0rd!'

.venv/bin/python -m uvicorn soc.app:app --host 127.0.0.1 --port 8443
```

Danach:

- UI: <http://127.0.0.1:8443/>
- API-Doku: <http://127.0.0.1:8443/api/docs>
- Health: <http://127.0.0.1:8443/api/health>
- Ohne `SOC_ADMIN_PASSWORD`: Bootstrap-Zugang in `data/admin-bootstrap.txt` (Modus `0600`).
- Ingest-Token: `data/ingest-token.txt` (Modus `0600`) oder `SOC_INGEST_TOKEN`.
- JWT-Secret und Fernet-Key werden ebenfalls atomar mit `0600` unter `data/` angelegt, sofern nicht per Env gesetzt.

Der Dienst bindet standardmäßig ausschließlich an `127.0.0.1:8443`. Port 80, 443 und 8080 werden nicht belegt.

## 3. Demo-Daten

Demo-Daten sind **immer** gekennzeichnet (`is_demo=1`, Quelle `DEMO-FEED`, Anzeige `DEMODATEN`) und werden nie als Live-Daten ausgegeben.

```bash
TOKEN=$(curl -sS -X POST http://127.0.0.1:8443/api/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"MeinSicheresPassw0rd!"}' | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')

curl -sS -X POST http://127.0.0.1:8443/api/admin/demo/seed \
  -H "Authorization: Bearer $TOKEN"
curl -sS -X POST http://127.0.0.1:8443/api/admin/demo/clear \
  -H "Authorization: Bearer $TOKEN"
```

`demo/clear` entfernt ausschließlich Datensätze mit `is_demo=1`. Nicht konfigurierte Quellen werden als `not_configured` angezeigt; es werden keine Verbindungen oder Live-Daten vorgetäuscht. Die Event-Ansicht filtert standardmäßig auf Live-Daten (`demo=live`).

## 4. Architektur und Datenflüsse

```text
REST-Ingest / Token-Ingest / Syslog UDP/TCP/TLS / interne Quellen
Wazuh Manager/Indexer / Collector (JWT + Nonce)
                    |
          Annahme + Auth + Validierung + Ratenlimit + unveränderte Rohspeicherung
                    v
              raw_events (SQLite, WAL, Retry/DLQ, collector_id)
                    |
                    v
 zentraler Worker: Normalisierung (ECS/OCSF, Firewall-Vendors)
                    -> event_enrichments -> events
                    -> Detection Rules -> alerts -> Korrelation -> correlation_results
                    -> Incidents -> SOAR -> WebSocket-Bridge -> /ws/live -> SPA
                    |
                    +--> Explorer, Live-Metriken, Health, Audit, Exporte
```

Zentrale Module:

| Datei | Aufgabe |
| --- | --- |
| `soc/config.py` | Environment-Konfiguration, atomare Secret-Erzeugung (`0600`) |
| `soc/db.py` | Schema, Migrationen, Seeds, Audit, Admin-Bootstrap |
| `soc/security.py` | RBAC, JWT, PBKDF2, TOTP, Fernet-Helfer |
| `soc/worker.py` | Event-Pipeline, Syslog, Cleanup, Quellenstatus |
| `soc/normalization.py` | JSON, CEF, LEEF, RFC 5424/3164, Windows Event Log → ECS/OCSF |
| `soc/enrichment.py` | lokale und optional externe, zeitbegrenzte Anreicherung (getrennt gespeichert) |
| `soc/rules.py` | validierte Detection Rules und SIGMA-Teilmenge ohne Codeausführung |
| `soc/detection.py` | Rules-Auswertung, IoC/CIDR-Matches, Korrelation, Alert-Dedup, MITRE |
| `soc/siem_metrics.py` | echte SIEM-Kennzahlen inklusive fehlender Quellen |
| `soc/routers/siem.py` | Explorer, Korrelation, Queue/DLQ/Retry, Metriken, Ingestion-Admin |
| `soc/routers/rules.py` | Rule-CRUD, SIGMA Import/Export, Dry-Run, Historie |
| `soc/soar.py` | Regeln, Freigabepflicht, Benachrichtigungen |
| `soc/integrations.py` | Threat-Intel-Tests und Feed-Sync mit SSRF-Schutz, verschlüsselte Wazuh-Konfiguration |
| `soc/collectors.py` | Collector-Identitäten, HMAC-Secret-Hash, Token, Nonce-Schutz, Rotation |
| `soc/wazuh.py` | Wazuh-Manager-Agenten und Indexer-Alerts (nur mit gültiger Konfiguration) |
| `soc/ingestion_health.py` | Technische Ingestion-Warnungen getrennt von Security-Alerts |
| `soc/routers/live.py` | Live-Metriken, Infrastruktur, Health, Quellen, Collector, Agenten, Stream/Export |
| `soc/analytics.py` | Kennzahlen, Trends, benutzerbezogene Lesestatus |
| `soc/health.py` | Regelbasierter Systemzustand, getrennt von der Betriebsverfügbarkeit |
| `soc/notifications.py` | Priorisierte, referenzierte Benachrichtigungen und Lesestatus |
| `soc/routers/search.py` | Berechtigungsbewusste globale Suche |
| `soc/reports.py` | PDF-Lagebericht und CSV-Exporte |
| `soc/bridge.py` | Async-WebSocket-Brücke zum Worker-Thread |
| `static/js/ui.js` | Wiederverwendbares Designsystem (`window.SOCUI`) |
| `static/js/charts.js` | SVG-Charts mit Tooltips, Klickfiltern und Sparklines |
| `static/` | Dark-Mode-SPA, Shell und responsives Layout |

## 5. API-Übersicht

Alle Endpunkte außer `/api/health`, `/api/auth/login` und `/api/ingest/token` erfordern einen Bearer-Token. Die autogenerierte Dokumentation liegt unter `/api/docs`.

| Bereich | Endpunkte (Auszug) |
| --- | --- |
| Auth | `/api/auth/login`, `/me`, `/logout`, `/mfa/setup`, `/mfa/enable`, `/password`, `/permissions` |
| Events | `/api/events`, `/api/events/{id}`, `/api/events/{id}/ack`, `/api/ingest`, `/api/ingest/token` |
| Alerts | `/api/alerts`, `/api/alerts/{id}`, `/groups`, `/ack`, `/assign`, `/resolve`, `/suppress`, `/escalate`, `/false-positive` |
| SIEM Explorer | `/api/explorer/events`, `/api/explorer/events/{id}`, `/views` |
| Korrelation | `/api/correlation/results`, `/api/correlation/run` |
| Detection Rules | `/api/rules`, `/api/rules/sigma/import`, `/api/rules/{id}/sigma`, `/test`, `/status`, `/history` |
| Queue/Metriken | `/api/system/queue`, `/queue/dead-letter`, `/queue/{id}/retry`, `/queue/retry-all`, `/api/system/siem-metrics` |
| Ingestion-Admin | `/api/admin/ingest/endpoints`, `/ingest/tokens`, `/sources/{id}/credentials` |
| Incidents | `/api/incidents`, Detail, Status, Zuweisung, Kommentare, Beweise, Aktionen, Eskalation, Report |
| Intel | IoCs, Feeds, Sync, Akteure, MITRE-Mapping, Reputation, Statistik |
| Network | Geräte, Verbindungen, Topologie, Firewall-Regeln und Freigaben |
| Endpoints | Endpoint-Inventar, Status, Ereignisse |
| Vulnerabilities | Schwachstellen, Statistik, Patch-Status |
| SOAR | Regeln, Executions, Freigabe/Ablehnung, Statistik |
| Analytics/Reports | Overview, Detail, PDF, CSV, Audit, Benachrichtigungen, `/api/system/health` |
| Suche | `/api/search` mit berechtigungsbewussten Ergebnisgruppen; mindestens zwei Zeichen |
| Live-Monitoring | `/api/live/metrics`, `/infrastructure`, `/health`, `/connections`, `/sources`, `/collectors`, `/agents`, `/connectors/wazuh`, `/integration-logs`, `/stream`, `/stream/export` |
| Live-Admin | `/api/admin/live/sources`, `/collectors`, `/connectors/wazuh/config\|test\|sync`, `/api/live/health/check`, `/health/{id}/resolve` |
| Collector | `/api/collectors/token`, `/heartbeat`, `/events` (Token im Header, Nonce pro Anfrage) |
| Admin | Benutzer, Rollen, Quellen, Integrationen, Konfiguration, Demo, Status |

Das Dashboard nutzt ausschließlich diese Endpunkte. `status` beschreibt den Gesamtzustand inklusive offener kritischer Incidents und neuer Alarme; `availability` bewertet getrennt nur Datenbank, Event-Pipeline, WebSocket-Brücke, Datenquellen und Verarbeitungsfehler. Es wird kein erfundener Verfügbarkeits-Prozentwert ausgegeben.

### Ingestion per Token

```bash
curl -sS -X POST http://127.0.0.1:8443/api/ingest/token \
  -H 'Content-Type: application/json' \
  -H "X-Ingest-Token: $(cat data/ingest-token.txt)" \
  -d '{"payload":"2026-11-28T12:00:00Z host=firewall src=203.0.113.10 dst=192.168.0.10 action=deny","source":"field-firewall","format":"auto"}'
```

Der Aufruf quittiert nur `queued`; die Verarbeitung erfolgt asynchron im Worker und ist danach in `/api/events` und im SIEM Explorer sichtbar. Für eigene Quellen wird ein Token über `POST /api/admin/ingest/tokens` erzeugt (Klartext nur einmal in der Antwort, gespeichert wird ein HMAC-Hash). Unterstützt werden `json`, `cef`, `leef`, `syslog`, `windows-event` und `text` bzw. `auto`. Payload-Größe, Rate pro Quelle und Queue-Tiefe sind begrenzt; eine vollständige Anleitung steht in `docs/SIEM-PHASE4-AUDIT.md` Abschnitt 17.

### WebSocket

```text
ws://127.0.0.1:8443/ws/live
```

Der Token wird **nicht** in die URL geschrieben, sondern als erste Nachricht gesendet:

```json
{"type":"auth","token":"<JWT>"}
```

Danach liefert die Verbindung `hello`, Ereignisse, Metrik-, Health- und Collector-Nachrichten sowie `ping`-Keepalives. Die Verbindung erfordert `events.view`; `health`-Nachrichten benötigen zusätzlich `system.view`, `metrics` `analytics.view` und `collector` `sources.view`.

## 6. Rollen und Sicherheitsmodell

| Rolle | Schwerpunkt |
| --- | --- |
| `admin` | Alle Berechtigungen inkl. Konfiguration und Freigaben |
| `soc_manager` | Incident-/Teamsteuerung, Users und Quellen, Freigaben |
| `analyst_l3` | Erkennung, Eskalation, SOAR-Freigaben, Audit-Lesezugriff |
| `analyst_l2` | Triage, Alarme, Incidents, eingeschränkte Schreibrechte |
| `analyst_l1` | Event-/Alarm-Sichtung, Incident-Anlage und -Bearbeitung |
| `auditor` | Lesender Zugriff inkl. Audit und Exporte |
| `read_only` | Reiner Lesezugriff auf Fachansichten |

Passwörter werden mit Argon2id gehasht (bestehende PBKDF2-Hashes bleiben verifizierbar). TOTP-Secrets sind verschlüsselt. Nach Passwortwechsel werden alte Sessions widerrufen. Fehlgeschlagene Logins werden gezählt und temporal gesperrt. Audit-IPs stammen ausschließlich aus der direkten Verbindung; `X-Forwarded-For` wird nicht vertraut.

Kritische Aktionen bleiben in `pending_approval`, erzeugen eine Benachrichtigung an alle zuständigen Rollen und werden erst nach expliziter Freigabe als `approved_manual` dokumentiert. Es erfolgt keine automatische IPsperre, Endpoint-Isolierung oder Firewalländerung.

## 7. Tests

```bash
cd /home/alexander1981/soc-platform
.venv/bin/python -m py_compile $(find soc -name '*.py' -type f)
.venv/bin/python - <<'PY'
from pathlib import Path
import esprima
for path in sorted(Path('static/js').glob('*.js')):
    esprima.parseScript(path.read_text())
PY
.venv/bin/pytest -q
```

Die Tests verwenden ein temporäres `SOC_DATA_DIR` und greifen nicht auf `data/` zu. Finalverifikation 2026-11-30 nach Merge aller PRs und Fehlerfixes: **551 passed, 1 warning in 700,47 s** (Exit-Code 0), kein Skip. Die zuvor doppelten OpenAPI-Operation-IDs in `intelligence.py`/`governance.py` sind behoben (1251/1251 eindeutig). Verbleibend ist nur die umgebungsbedingte `StarletteDeprecationWarning` zu `httpx`/`starlette.testclient`; `httpx2` ist lokal nicht installiert und der `TestClient` wird wegen der WebSocket-Tests weiterhin benötigt. Details: `SOC_OPEN_PHASES_COMPLETION_REPORT.md` und `docs/P32_TEST_REPORT.md`. Ältere Browserprüfungen und Lastwerte stehen in `docs/PHASE2-BROWSER-TESTS.md`, `docs/SIEM-PHASE4-AUDIT.md` und `docs/PHASE5-LIVE-MONITORING.md`; die P27/P30/P31-Browserprüfungen in den jeweiligen `P*_TEST_REPORT.md`.

## 8. Docker / Compose

```bash
cp .env.example .env
# .env anpassen: insbesondere SOC_ADMIN_PASSWORD, SOC_JWT_SECRET, SOC_FERNET_KEY
docker compose up --build -d
docker compose logs -f soc
```

Compose veröffentlicht nur `127.0.0.1:8443`. Im Container läuft Uvicorn auf `0.0.0.0:8443`, damit der Port-Mapping funktioniert; außerhalb des Containers bleibt der Standard `127.0.0.1`. Daten liegen im benannten Volume `soc-data`. Die Bootstrap-Datei und Secrets können mit `docker compose exec soc sh -c 'cat $SOC_DATA_DIR/admin-bootstrap.txt'` gelesen werden, sofern kein Admin-Passwort per Env gesetzt wurde.

## 9. Betrieb

- Backups: `data/soc.sqlite3` im konsistenten Zustand sichern (WAL-Modus beachten), zusätzlich `jwt.secret`, `fernet.key` und `ingest-token.txt` separat schützen.
- Aufbewahrung: `SOC_RETENTION_DAYS` steuert die automatische Bereinigung; Sessions werden nach Ablauf entfernt.
- Syslog: `SOC_SYSLOG_ENABLED=1` aktiviert UDP `SOC_SYSLOG_HOST:SOC_SYSLOG_PORT` (Standard 127.0.0.1:5514). Optional TCP über `SOC_SYSLOG_TCP_ENABLED=1` (5515) und TLS über `SOC_SYSLOG_TLS_ENABLED=1` (6514, `SOC_SYSLOG_TLS_CERT`/`SOC_SYSLOG_TLS_KEY`). Bei Bindefehlern wird die Quelle als `error` markiert.
- Anreicherung: extern standardmäßig aus (`SOC_ENRICH_EXTERNAL=0`); bei Aktivierung nur HTTPS mit `SOC_ENRICH_HOSTS`-Allowlist, `SOC_ENRICH_TIMEOUT` und `SOC_ENRICH_MAX_BYTES`.
- Pipeline-Grenzen: `SOC_MAX_PAYLOAD_BYTES`, `SOC_BATCH_SIZE`, `SOC_MAX_QUEUE_DEPTH`, `SOC_MAX_ATTEMPTS`, `SOC_RETRY_DELAY_SECONDS`, `SOC_RATE_LIMIT_PER_MINUTE`, `SOC_CORRELATION_INTERVAL`.
- Integrationen: Externe Dienste werden erst nach erfolgreichem Test als `connected` markiert. Private Ziele benötigen explizit `SOC_INTEGRATION_ALLOW_PRIVATE=1`; Wazuh zusätzlich `SOC_WAZUH_ALLOW_PRIVATE=1`.
- Phase-5-Collector: Secret nur einmal bei Registrierung/Rotation ausgeben, Token im Header `X-Collector-Token`, Nonce pro Anfrage, `SOC_COLLECTOR_TOKEN_TTL`, `SOC_COLLECTOR_NONCE_WINDOW`, `SOC_COLLECTOR_RATE_LIMIT`.
- Phase-5-Wazuh: standardmäßig `SOC_WAZUH_ENABLED=0`, TLS-Verifizierung an, optional `SOC_WAZUH_CA_BUNDLE`. Ohne Indexer-URL und Indexer-Zugangsdaten werden keine Alerts behauptet.
- Phase-5-Health: Schwellen über `SOC_HEALTH_*`, `SOC_CERT_EXPIRY_WARN_DAYS` und `SOC_LIVE_METRICS_INTERVAL`; Warnungen liegen in `health_events`, nicht in `alerts`.
- Exporte: PDF und CSV enthalten eine DEMO-Kennzeichnung, sofern demodatenhaltige Zeilen vorhanden sind. Der Live-Stream-CSV-Export enthält zusätzlich Beschreibung und Rohdaten.
- Update: Dienst stoppen, Code aktualisieren, Tests ausführen, Dienst starten. Die Datenbank wird beim Start migriert.

## 10. Bekannte Grenzen

- Die Anwendung ist keine vollständige Enterprise-SIEM-Plattform; Erkennung und Korrelation sind regelbasiert und lokal. SIGMA wird als validierte Teilmenge unterstützt, nicht als beliebiger Query-Prozessor.
- SQLite erlaubt nur einen zentralen Writer; Queue-Tiefe, Batchgröße und Ratenlimit sind die dokumentierten Zustellgrenzen. Nach drei Fehlversuchen bleibt ein Ereignis in der Dead Letter Queue und wird nicht automatisch erneut zugestellt.
- Kein integrierter TLS-Terminierungsdienst: Die App hört auf Loopback; TLS muss bei Bedarf durch einen vorgeschalteten Reverse Proxy erfolgen.
- Externe Threat-Intel-Integrationen benötigen gültige Zugangsdaten und Netzwerkzugriff; ohne Test bleiben sie `not_configured`. Wazuh, Windows Event Forwarding, echte Firewalls und entfernte Collector wurden in Phase 5 **nicht gegen echte Zielsysteme verifiziert**; der HTTP-Transport von Wazuh wurde nur gemockt getestet.
- SOAR-Freigaben dokumentieren die manuelle Umsetzung; die Plattform greift nicht in Firewalls, IPs oder Endpoints ein.
- Die Phase-1-Browserprüfung nutzte eine 390px-Viewport-Emulation. In Phase 2 wurden die echten `@media`-Regeln im Browser angewendet und der Drawer geprüft; eine erneute Touch-Emulation steht noch aus.
- P23, P28 und P29 sind jetzt als lokale Module implementiert und haben jeweils eigene Testdateien. P28/P29 sind ausdrücklich dokumentierte Neuspezifikationen, keine Rekonstruktion historischer Inhalte. Externe Feeds, Verifikationen, Live-Discovery, externe KI und automatische Änderungen bleiben hart deaktiviert.
- P7–P10 haben jetzt eigene Testdateien (`tests/test_phase7.py`–`test_phase10.py`); P9 bleibt fachlich über P4/P5 abgedeckt, hat aber zusätzlich eigene echte Tests.
- Die Produktivdatenbank `data/soc.sqlite3` wurde während P30 versehentlich additiv von Schema 27 auf 28 migriert; der Original-Hash ist nicht wiederherstellbar und es wurde kein Backup gefunden. Aktuell `SCHEMA_VERSION = 29`. P23/P28/P29 fügen ausschließlich additive `p23_*`/`p28_*`/`p29_*`-Tabellen ohne Schema-Version-Bump hinzu. P31 hat die Produktivdatei nicht verändert; der Modus `0644` ist ein offener Befund.
- Aktuell **nicht produktionsreif**; mit Bedingungen für lokale Weiterentwicklung geeignet. Keine verifizierten Produktiv-Deployments, kein TLS-Reverse-Proxy, kein externes Backup, kein Produktiv-Benchmark und keine SLAs. Bewertung: `docs/P32_PRODUCTION_READINESS.md`.

## 11. Projektstruktur

```text
soc-platform/
├── soc/                 # FastAPI-App, Pipeline, Sicherheit, Router, Berichte
├── static/              # SPA, CSS, Charts
├── tests/               # Backend-, API-, Pipeline-, RBAC-, Phasen-2/3/4/5-Prüfungen
├── docs/                # ADRs, Phasenberichte, IAM/SIEM-Audits und P32_Abschlussdokumente
├── Dockerfile
├── docker-compose.yml
├── .env.example
├── requirements.txt
└── README.md
```
