# SecurityOps SOC Command Center

Ein eigenständiges Security Operations Center mit SIEM-/SOAR-Grundfunktionen, Incident-Workflow, Threat Intelligence, Network-/Endpoint-/Vulnerability-Ansichten, Analytics und Dark-Mode-Leitstellen-UI.

**Wichtig:** Dieses Projekt ist unabhängig von `SecurityOps-Platform`. Es gibt keine Verbindung zu dessen GitHub-Repository, Datenbank, Benutzern, Modulen oder APIs. Es wurden keine Produktivdienste (Mailserver, Nginx auf 80/443, `pi-monitor` auf 127.0.0.1:8080) verändert.

## 1. Funktionsumfang

- Echte Event-Pipeline: HTTP-Ingest, optionaler Syslog-UDP-Listener, interner Heartbeat, Normalisierung, regelbasierte Erkennung, Korrelation und SOAR-Auswertung.
- SQLite/WAL als lokale Datenbank; keine externe Datenbank erforderlich.
- Incident-Lebenszyklus mit Status, Zuweisung, Kommentaren, Beweisen, Aktionen, Eskalation und Abschlussbericht.
- SOAR mit Freigabepflicht für `block_ip`, `isolate_endpoint` und `change_firewall`. Freigaben werden auditiert; die Plattform führt keine destruktiven Aktionen aus.
- Rollbasiertes Zugriffsmodell mit sieben Rollen, MFA/TOTP, PBKDF2-Passwort-Hashes, JWT-Sessions, Audit-Log und verschlüsselten Secrets.
- Live-WebSocket `/ws/live` für Ereignisströmung und Benachrichtigungen.
- Echte Exporte: Lagebericht als PDF und CSV-Exporte für Events, Alerts, Incidents, IoCs, Assets, Vulnerabilities und Audit.
- Vanilla-JS-SPA ohne externe CDN-Abhängigkeiten; responsives Dark Theme.
- SOC Command Center mit acht KPIs, regelbasiertem Systemzustand, Live-Eventstream, Incident-/Threat-/Quellenübersichten und SOC-Aktivität.
- Berechtigungsbewusste globale Suche und Benachrichtigungszentrale mit Priorität, Verlauf, Referenz und per-User-Lesestatus.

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
HTTP-Ingest / Token-Ingest / Syslog-UDP / interner Heartbeat
                    |
                    v
              raw_events (SQLite, WAL)
                    |
                    v
 zentraler Worker-Thread: Normalisierung -> events -> Erkennung -> Incidents -> SOAR
                    |
                    +--> WebSocket-Bridge -> /ws/live -> SPA
                    +--> Audit-Log, Benachrichtigungen, Metriken, Exporte
```

Zentrale Module:

| Datei | Aufgabe |
| --- | --- |
| `soc/config.py` | Environment-Konfiguration, atomare Secret-Erzeugung (`0600`) |
| `soc/db.py` | Schema, Migrationen, Seeds, Audit, Admin-Bootstrap |
| `soc/security.py` | RBAC, JWT, PBKDF2, TOTP, Fernet-Helfer |
| `soc/worker.py` | Event-Pipeline, Syslog, Cleanup, Quellenstatus |
| `soc/normalization.py` | Normalisierung unterschiedlicher Payload-Formate in einheitliche Events |
| `soc/detection.py` | Regeln, IoC/CIDR-Matches, Korrelation, Incident-Erzeugung |
| `soc/soar.py` | Regeln, Freigabepflicht, Benachrichtigungen |
| `soc/integrations.py` | Threat-Intel-Tests und Feed-Sync mit SSRF-Schutz |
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
| Alerts | `/api/alerts`, `/api/alerts/{id}`, `/ack`, `/assign`, `/resolve` |
| Incidents | `/api/incidents`, Detail, Status, Zuweisung, Kommentare, Beweise, Aktionen, Eskalation, Report |
| Intel | IoCs, Feeds, Sync, Akteure, MITRE-Mapping, Reputation, Statistik |
| Network | Geräte, Verbindungen, Topologie, Firewall-Regeln und Freigaben |
| Endpoints | Endpoint-Inventar, Status, Ereignisse |
| Vulnerabilities | Schwachstellen, Statistik, Patch-Status |
| SOAR | Regeln, Executions, Freigabe/Ablehnung, Statistik |
| Analytics/Reports | Overview, Detail, PDF, CSV, Audit, Benachrichtigungen, `/api/system/health` |
| Suche | `/api/search` mit berechtigungsbewussten Ergebnisgruppen; mindestens zwei Zeichen |
| Admin | Benutzer, Rollen, Quellen, Integrationen, Konfiguration, Demo, Status |

Das Dashboard nutzt ausschließlich diese Endpunkte. `status` beschreibt den Gesamtzustand inklusive offener kritischer Incidents und neuer Alarme; `availability` bewertet getrennt nur Datenbank, Event-Pipeline, WebSocket-Brücke, Datenquellen und Verarbeitungsfehler. Es wird kein erfundener Verfügbarkeits-Prozentwert ausgegeben.

### Ingestion per Token

```bash
curl -sS -X POST http://127.0.0.1:8443/api/ingest/token \
  -H 'Content-Type: application/json' \
  -H "X-Ingest-Token: $(cat data/ingest-token.txt)" \
  -d '{"payload":"2026-11-28T12:00:00Z host=firewall src=203.0.113.10 dst=192.168.0.10 action=deny","source":"field-firewall","format":"auto"}'
```

Der Aufruf quittiert nur `queued`; die Verarbeitung erfolgt asynchron im Worker und ist danach in `/api/events` sichtbar.

### WebSocket

```text
ws://127.0.0.1:8443/ws/live?token=<JWT>
```

Nach `hello` werden Ereignisse und `ping`-Keepalives gesendet.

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

Passwörter werden mit PBKDF2-HMAC-SHA256 (260.000 Iterationen) gehasht. TOTP-Secrets sind verschlüsselt. Nach Passwortwechsel werden alte Sessions widerrufen. Fehlgeschlagene Logins werden gezählt und temporal gesperrt. Audit-IPs stammen ausschließlich aus der direkten Verbindung; `X-Forwarded-For` wird nicht vertraut.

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

Die Tests verwenden ein temporäres `SOC_DATA_DIR` und greifen nicht auf `data/` zu. Letzter Stand: **30 Tests bestanden** (Python-Syntax, JS-Syntax, API-/Pipeline-/RBAC-/Regressions- und Phase-2-Prüfungen). Die echte Browserprüfung der Shell ist in `docs/PHASE2-BROWSER-TESTS.md` dokumentiert.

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
- Syslog: `SOC_SYSLOG_ENABLED=1` aktiviert UDP `SOC_SYSLOG_HOST:SOC_SYSLOG_PORT` (Standard 127.0.0.1:5514). Bei Bindefehlern wird die Quelle als `error` markiert.
- Integrationen: Externe Dienste werden erst nach erfolgreichem Test als `connected` markiert. Private Ziele benötigen explizit `SOC_INTEGRATION_ALLOW_PRIVATE=1`.
- Exporte: PDF und CSV enthalten eine DEMO-Kennzeichnung, sofern demodatenhaltige Zeilen vorhanden sind.
- Update: Dienst stoppen, Code aktualisieren, Tests ausführen, Dienst starten. Die Datenbank wird beim Start migriert.

## 10. Bekannte Grenzen

- Die Anwendung ist keine vollständige Enterprise-SIEM-Plattform; Erkennung und Korrelation sind regelbasiert und lokal.
- Kein integrierter TLS-Terminierungsdienst: Die App hört auf Loopback; TLS muss bei Bedarf durch einen vorgeschalteten Reverse Proxy erfolgen.
- Externe Threat-Intel-Integrationen benötigen gültige Zugangsdaten und Netzwerkzugriff; ohne Test bleiben sie `not_configured`.
- SOAR-Freigaben dokumentieren die manuelle Umsetzung; die Plattform greift nicht in Firewalls, IPs oder Endpoints ein.
- Die Phase-1-Browserprüfung nutzte eine 390px-Viewport-Emulation. In Phase 2 wurden die echten `@media`-Regeln im Browser angewendet und der Drawer geprüft; eine erneute Touch-Emulation steht noch aus.

## 11. Projektstruktur

```text
soc-platform/
├── soc/                 # FastAPI-App, Pipeline, Sicherheit, Router, Berichte
├── static/              # SPA, CSS, Charts
├── tests/               # Backend-, API-, Pipeline-, Regressions- und Phase-2-Prüfungen
├── docs/                # ADRs, Abschlussbericht und Browser-Testprotokoll
├── Dockerfile
├── docker-compose.yml
├── .env.example
├── requirements.txt
└── README.md
```
