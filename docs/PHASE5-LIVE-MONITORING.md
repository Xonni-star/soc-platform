# Phase 5 – Live Monitoring & echte Datenquellen

Datum: 2026-11-29
Basis: `feature/soc-phase4-siem` (`530da7e`)
Review-Branch: `feature/soc-phase5-live-monitoring` (lokal, nicht gepusht)
Schema: SQLite v5

## 1. Ziel und Abgrenzung

Phase 5 ergänzt das eigenständige SOC um echte Live-Ingestion, zentrale Verwaltung von Datenquellen/Collectoren/Agenten, ein SOC Command Center mit realen Kennzahlen, einen filterbaren Event Stream und technische Ingestion-Health-Warnungen. Es gibt weiterhin **keine Verbindung zu `SecurityOps-Platform`**, dessen Repository, Datenbank, Benutzern, Modulen oder APIs. Mailserver, Nginx (80/443) und `pi-monitor` auf `127.0.0.1:8080` blieben unberührt. Der Dienst bindet standardmäßig nur an `127.0.0.1:8443`.

Es werden keine erfundenen Live-Zahlen, keine Demo-Verbindungen und keine simulierten Erfolgsmeldungen erzeugt. Fehlende Konfiguration, fehlende Empfänge und nicht getestete Integrationen werden als solche angezeigt. Alle neuen Daten durchlaufen **dieselbe Phase-4-SIEM-Pipeline**: Annahme → Validierung → unveränderte Rohspeicherung → Normalisierung/Zeitstempel/Herkunft → Enrichment → `events` → Detection Rules/Alerts → WebSocket → UI. Es existiert keine zweite, parallele Event-Pipeline.

## 2. Bestandsanalyse: wiederverwendet, erweitert, bewusst nicht neu gebaut

| Bereich | Status | Entscheidung |
| --- | --- | --- |
| FastAPI, SQLite/WAL, Worker mit Retry/DLQ/Idempotenz | vorhanden | unverändert wiederverwendet |
| SIEM-Pipeline, ECS/OCSF-Normalisierung, Enrichment, Detection, Korrelation | Phase 4 | unverändert wiederverwendet, nur um Vendor-Signaturen und `collector_id` erweitert |
| RBAC, MFA, Audit, JWT, Fernet | Phase 3 | wiederverwendet; neue Endpunkte nutzen `security.require(...)` |
| WebSocket `/ws/live` | Phase 2/4 | wiederverwendet; Auth als erste Nachricht,rollenbasierte Nachrichtenfilter |
| Datenquellenmodell `data_sources`, `ingest_endpoints`, `ingest_tokens` | Phase 4 | um Hersteller, Produkt, Host, Verbindungstyp, Konfigurationsstatus, Latenz, EPS, Fehler und Protokoll erweitert |
| Ingestion-REST mit API-Key | Phase 4 | unverändert als generischer REST-Ingest-Pfad genutzt |
| Syslog UDP/TCP/TLS | Phase 4 | unverändert als Transport für Linux/Firewall/Windows-Event-Forwarding genutzt |
| Threat-Intel-Integrationen | Phase 3 | SSRF-Prüfung für Wazuh-Ziele mit `SOC_WAZUH_ALLOW_PRIVATE` erweitert |
| Externer Message Broker | nicht vorhanden | bewusst nicht eingeführt; SQLite-Queue mit dokumentierten Grenzen bleibt ausreichend für die lokale Installation |

Risiken der gewählten Architektur: SQLite hat einen zentralen Writer; Queue-Tiefe, Batchgröße und Ratenlimit sind harte Zustellgrenzen. Ein entfernter Collector benötigt einen vorgeschalteten TLS-Reverse-Proxy; die Anwendung selbst beendet kein TLS. Wazuh und externe Geräte können ohne echte Zielsysteme/Zugangsdaten nicht verifiziert werden.

## 3. Architektur und Datenflüsse

```text
Wazuh Manager/Indexer ─┐
Syslog (Linux/Firewall)├─> Annahme + Auth/Nonce/Rate/Größe
REST-Ingest (API-Key)  ┤        |
Collector (JWT)        ─┘        v
                       raw_events (unverändert, collector_id, received_at)
                              |
                              v
        zentraler Worker: Normalisierung (vendor-aware) -> Enrichment
                        -> Detection Rules -> Alerts -> Korrelation
                        -> SOAR/Incidents -> /ws/live -> SPA
                              |
                              +--> /api/live/metrics, /infrastructure, /stream
                              +--> /api/live/health (technische Warnungen)
                              +--> connection_logs, audit_log
```

### Neue/erweiterte Module

| Datei | Aufgabe |
| --- | --- |
| `soc/collectors.py` | Collector-Registrierung, HMAC-Secret-Hash, kurzlebige Audience-JWTs, Nonce/Replay-Schutz, Heartbeat, Rotation, Ratenlimit |
| `soc/wazuh.py` | Wazuh-Manager-API (Token, Version, Agenten) und Indexer-Alert-Pull mit `search_after` |
| `soc/ingestion_health.py` | deduplizierte technische Warnungen, Benachrichtigungen, WebSocket-Hinweise, echte Schwellenprüfungen |
| `soc/routers/live.py` | Live-Metriken/Infrastruktur/Health/Stream/Export sowie Admin- und Collector-APIs |
| `soc/worker.py` | Collector-Kennzahlen, echte Statusupdates, periodische Health-/Wazuh-/Metrikläufe, Cleanup |
| `soc/siem_metrics.py` | echte Live-Kennzahlen, Pro-Quelle-Werte, fehlende Quellen, Pipeline-Status |
| `soc/normalization.py` | Firewall-/Netzwerkgeräte-Signaturen pfSense, OPNsense, Fortinet, Sophos, Cisco, Palo Alto |
| `soc/db.py` | Schema v5, Migrationen, Seeds, `log_connection()` |
| `soc/integrations.py` | verschlüsselte Konfigurations-Secrets, Wazuh-Konfigurationszugriff, SSRF-Prüfungserweiterung |
| `soc/app.py` | Router-Registrierung, versionsbasierte WS-Nachrichtenfilter, App-Version `1.1.0` |
| `static/index.html`, `static/js/app.js` | neue Live-Views mit echten API-Daten und rollenbasierter Navigation |

## 4. Schema v5

Die Migration ist idempotent und läuft beim Start. Bestehende Daten bleiben erhalten.

Neue Tabellen:

- `collectors`: ID, Name, Host, OS, Version, Status, `enabled`, `secret_hash`, `cred_version`, `config`, Kontakt-, Empfangs-, Fehler- und Bytezähler, Ersteller, Rotationszeit.
- `collector_nonces`: eindeutiger Nonce pro Collector und Zeitfenster (Replay-Schutz).
- `agents`: aus Wazuh synchronisierte Agenten mit ID, Hostname, OS, Version, Status, letztem Kontakt und Gruppen.
- `connection_logs`: Protokoll für Quellen, Collector, Integrationen und Health-Aktionen.
- `health_events`: technische Warnungen mit stabilem Fingerprint, Severity, Entität, Status und Auflösungszeit.

Neue Spalten:

- `raw_events.collector_id`, `events.collector_id`: Herkunft durch die gesamte Pipeline.
- `data_sources`: `vendor`, `product`, `connection_type`, `config_status`, `host`, `last_contact`, `error_count`, `eps`, `latency_ms`, `created_at`, `expected_interval_seconds`.
- `integrations`: `last_sync`, `version`, `source_id`, `cursor`, `sync_count`.

## 5. Unterstützte Datenquellen und Transportwege

### 5.1 Generischer REST-Ingest (API-Key)

Bestehender Phase-4-Pfad: `POST /api/ingest/token` mit `X-Ingest-Token` oder eigene Tokens über `POST /api/admin/ingest/tokens`. Token werden nur als HMAC-Hash gespeichert und nur einmal in der Antwort zurückgegeben. Payload-Größe, Ratenlimit und Queue-Tiefe sind begrenzt. Formate: `json`, `cef`, `leef`, `syslog`, `windows-event`, `text`, `auto`.

```bash
curl -sS -X POST http://127.0.0.1:8443/api/ingest/token \
  -H 'Content-Type: application/json' \
  -H "X-Ingest-Token: $(cat data/ingest-token.txt)" \
  -d '{"payload":"<134>1 2026-11-29T10:00:00Z host sshd[1]: Failed password for invalid user phase5-test from 198.51.100.10 port 22 ssh2","source":"linux-auth-test","format":"auto"}'
```

Der Aufruf quittiert nur `queued`; die Verarbeitung ist asynchron und danach in `/api/live/stream`, `/api/events` und im Explorer sichtbar.

### 5.2 Linux, Syslog, SSH und sudo

Linux-, SSH- und sudo-Ereignisse werden nicht durch einen eigenen Agenten der Plattform erzeugt, sondern aus echten Systemquellen empfangen:

- direkt über den Syslog-UDP/TCP/TLS-Listener (`SOC_SYSLOG_ENABLED`, `SOC_SYSLOG_TCP_ENABLED`, `SOC_SYSLOG_TLS_ENABLED`), oder
- über den Wazuh-Agenten, der `auth`, `sudo`, `sshd` und `syslog`-Regeln auswertet und an den Wazuh-Indexer liefert; Phase 5 holt diese Alerts über den Indexer ab.

Die Normalisierung erkennt RFC 5424/3164, JSON, CEF, LEEF und Klartext. `sshd`- und `sudo`-Meldungen behalten den Originaltext; Typerkennung undecs-Felder werden aus tatsächlich vorhandenen Feldern abgeleitet.

### 5.3 Windows Security Event Log

Windows Security Events werden über einen Wazuh-Agenten (Event Log Monitoring) oder über Windows Event Forwarding in ein Syslog-/REST-Ziel geliefert. Die Plattform installiert keine Windows-Agenten und behauptet keine Verbindung, solange keine Ereignisse angekommen sind. Windows Event JSON/XML wird bereits in Phase 4 normalisiert; Wazuh-Alerts mit `rule.groups`/`data.fields` werden über `soc/wazuh.py` in dieselbe Pipeline überführt.

### 5.4 Firewall-Syslog

Der Syslog-Listener akzeptiert Hersteller-Syslog. `soc/normalization.py` erkennt explizite Signaturen und übernimmt nur tatsächlich vorhandene Felder:

| Hersteller | Erkannte Signatur (Auszug) | `observer.type` |
| --- | --- | --- |
| pfSense | `pfSense`, `filterlog:` | `firewall` |
| OPNsense | `OPNsense` | `firewall` |
| Fortinet | `FortiGate`, `Fortinet`, `logid=`, `action=` | `firewall` |
| Sophos | `Sophos`, `SFW` | `firewall` |
| Cisco | `%ASA-`, `%FTD-`, `Cisco Adaptive Security` | `firewall` |
| Palo Alto | `PALO-ALTO`, `PAN-OS`, `PA-VM` | `firewall` |

Erkannte Felder: `src_ip`, `dst_ip`, `src_port`, `dst_port`, `protocol`, `rule_id`, `host`, `user`, `title`, `severity` und `event_type`. Unbekannte Geräte bleiben reguläre Syslog-Ereignisse; es werden keine IP-Adressen, Ports oder Aktionen erfunden.

### 5.5 Wazuh

Der Connector nutzt ausschließlich dokumentierte Endpunkte:

- `POST /security/user/authenticate` (Basic Auth) → `data.token`
- `GET /` → `data.api_version`
- `GET /agents` → Agentenstatus, `lastKeepAlive`, OS, Version, Gruppen
- `POST {indexer_url}/wazuh-alerts*/_search` → Alerts mit `search_after`-Cursor

Konfiguration über `PUT /api/admin/live/connectors/wazuh/config` mit `url`, optional `indexer_url`, `username`, `password`, `indexer_username`, `indexer_password`, `ca_bundle`, `verify_tls`, `lookback_minutes`, `max_events`. Secrets werden verschlüsselt in `integrations.config` gespeichert und nicht im Klartext ausgelesen. Ohne `indexer_url` und Indexer-Zugangsdaten werden **keine Alerts behauptet**; nur der Agenten-Sync ist möglich. Der automatische Sync läuft nur bei explizit gesetztem `SOC_WAZUH_ENABLED=1`.

HTTPS-Verifizierung ist Standard (`SOC_WAZUH_VERIFY_TLS=1`), ein CA-Bundle kann über `SOC_WAZUH_CA_BUNDLE` gesetzt werden. Private Ziele benötigen explizit `SOC_WAZUH_ALLOW_PRIVATE=1` (oder `SOC_INTEGRATION_ALLOW_PRIVATE=1`). Redirects sind nicht erlaubt.

## 6. Collector-Installation und -Betrieb

### 6.1 Registrierung

Nur Benutzer mit `sources.manage` registrieren einen Collector:

```bash
curl -sS -X POST http://127.0.0.1:8443/api/admin/live/collectors \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"id":"office-collector-01","name":"Office Collector","host":"office-host","os":"Linux","version":"1.0","config":{"site":"office"}}'
```

Die Antwort enthält `secret` genau einmal. Die Datenbank speichert nur einen HMAC-Hash mit dem JWT-Secret als Schlüssel. Das Secret darf nicht in Konfigurationsdateien, Logs oder Backups im Klartext liegen.

### 6.2 Token und Events

```bash
TOKEN=$(curl -sS -X POST http://127.0.0.1:8443/api/collectors/token \
  -H 'Content-Type: application/json' \
  -d '{"id":"office-collector-01","secret":"<einmaliges-secret>"}' | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')

NONCE=$(python3 -c 'import secrets;print(secrets.token_urlsafe(24))')
TS=$(date -u +%Y-%m-%dT%H:%M:%S+00:00)
curl -sS -X POST http://127.0.0.1:8443/api/collectors/events \
  -H "X-Collector-Token: $TOKEN" -H "X-Collector-Nonce: $NONCE" \
  -H "X-Collector-Timestamp: $TS" -H 'Content-Type: application/json' \
  -d "{\"timestamp\":\"$TS\",\"nonce\":\"$NONCE\",\"payload\":\"{\\\"message\\\":\\\"sshd failed password from 198.51.100.10\\\",\\\"event_type\\\":\\\"auth_failed\\\",\\\"severity\\\":\\\"high\\\"}\",\"format\":\"json\"}"
```

- Der Token ist kurzlebig (`SOC_COLLECTOR_TOKEN_TTL`, Standard 900 s) und audiencespezifisch (`soc-collector`).
- `X-Collector-Nonce` muss mindestens 12 Zeichen lang und innerhalb von `SOC_COLLECTOR_NONCE_WINDOW` (Standard 300 s) einmalig sein. Replays werden mit 400 abgelehnt.
- Der Token-Header heißt `X-Collector-Token`; der Token steht nie in der URL.
- Ein Collector darf nur für seine Standardquelle `collector:<id>` oder administrative, ihm zugeordnete Quellen einliefern. Fremde `source_id` werden mit 400 abgelehnt.
- `POST /api/collectors/heartbeat` aktualisiert Kontakt, Host, OS, Version und Status ohne Event-Pipeline.
- Rotation über `POST /api/admin/live/collectors/{id}/rotate` erhöht `cred_version` und invalidiert alle alten Tokens sofort. Deaktivierte Collector erhalten keinen Token mehr.
- Token-Anfragen sind pro Peer-IP begrenzt; Event-/Heartbeat-Raten sind pro Collector begrenzt (`SOC_COLLECTOR_RATE_LIMIT`, Standard 600/min).

Für entfernte Collector ist ein Reverse Proxy mit TLS zwingend; die Anwendung hört nur auf Loopback. Die Plattform Terminierung übernimmt der Proxy, nicht die App. Zertifikatsablauf wird für `SOC_SYSLOG_TLS_CERT` und `SOC_WAZUH_CA_BUNDLE` überwacht.

## 7. Live-Monitoring und UI

Neue Views im Dark-SOC-Design:

- **SOC Command Center** (`#command`): Events/s, /min, /h, verarbeitet, fehlerhaft, verworfen, wartend, erkannte Ereignisse, neue Alerts, kritische Meldungen, aktive Incidents, echte Verteilungen, Infrastrukturstatus, Datenquellen und Collector.
- **Live Monitoring** (`#monitoring`): Latenz, Fehlerrate, Backlog, letzter Empfang, Queue/Worker/WebSocket/Datenbank/offene technische Warnungen.
- **Datenquellen** (`#sources`): CRUD, Hersteller/Produkt/Host/IP/Verbindung/Konfigurationsstatus, Events, EPS, Fehler, Latenz, Erstellungsdatum, Test, Aktivieren/Pausieren/Deaktivieren, Protokoll und Ereignisdetails.
- **Collector** (`#collectors`): Registrierung, Bearbeitung, Status, Rotation, Deaktivierung, Protokoll; Secret nur einmal im Modal.
- **Agenten** (`#agents`): echte Wazuh-Agenten oder ehrlicher Leerzustand.
- **Event Stream** (`#stream`): Zeit, Quelle, Host, Typ, Benutzer, Src/Dst-IP, Severity, Beschreibung, Verarbeitungsstatus, Alerts; Filter für Suche, Severity, Typ, IP, Benutzer, Host, Quelle, Zeitraum und Status; Detail-Drilldown; CSV-Export mit Rohdaten; WebSocket-Ergänzung.
- **Ingestion Health** (`#health`): technische Warnungen getrennt von Security-Alerts; Prüfung und Auflösung nur mit `system.configure`.
- **Integrationsprotokolle** (`#integration-logs`): `connection_logs`, relevante Audit-Einträge und Wazuh-Status.

Alle Views nutzen einen zentralen 7-Sekunden-Auto-Refresh mit Sichtbarkeitsprüfung, Busy-Guard und Seq-Check. Navigation und Aktionen sind rechtsbasiert ausgeblendet.

Wichtige APIs:

| Methode | Pfad | Berechtigung |
| --- | --- | --- |
| GET | `/api/live/metrics` | `analytics.view` |
| GET | `/api/live/infrastructure` | `system.view` |
| GET | `/api/live/health`, `/connections`, `/sources`, `/collectors`, `/integration-logs`, `/connectors/wazuh` | jeweils `system.view` / `sources.view` |
| GET | `/api/live/agents`, `/stream`, `/stream/export` | `events.view` / `events.export` |
| POST | `/api/live/health/check`, `/health/{id}/resolve` | `system.configure` |
| POST/PUT/DELETE | `/api/admin/live/sources[/{id}…]` | `sources.manage` |
| POST/PUT | `/api/admin/live/collectors[/{id}…]` | `sources.manage` |
| PUT/POST | `/api/admin/live/connectors/wazuh/config\|test\|sync` | `integrations.manage` |
| POST | `/api/collectors/token`, `/heartbeat`, `/events` | Collector-Token / Nonce |

`/ws/live` verlangt weiterhin `events.view` und authentifiziert als erste Nachricht `{"type":"auth","token":"..."}` – niemals als URL-Parameter. Nachrichten der Art `health`, `metrics` und `collector` werden zusätzlich nach `system.view`, `analytics.view` und `sources.view` gefiltert.

## 8. Ingestion Health – technische Warnungen

`ingestion_health.run_checks()` prüft echte Signale:

- Worker-Thread und Heartbeat
- Queue-Auslastung (`SOC_HEALTH_QUEUE_PRESSURE`)
- mittlere Verarbeitungslatenz (`SOC_HEALTH_LATENCY_MS`)
- Fehlerrate der letzten Stunde (`SOC_HEALTH_ERROR_RATE`)
- Quellen ohne Erfolg innerhalb des erwarteten Intervalls
- Collector ohne Kontakt (`SOC_HEALTH_COLLECTOR_STALE`)
- Wazuh-Sync einer als `connected` markierten Integration
- abgelaufene oder nicht lesbare konfigurierte Zertifikate

Warnungen werden über einen stabilen Fingerprint dedupliziert, in `health_events` gespeichert, erzeugen eine priorisierte Benachrichtigung und werden per WebSocket gemeldet. Sie erscheinen **nicht** in `alerts` und nicht in der Alarmzentrale. Auflösen und manuelles Prüfen sind auditiert.

## 9. Sicherheit

- Alle Admin-Änderungen an Quellen, Collector, Wazuh und Health werden auditiert und in `connection_logs` protokolliert.
- Collector-Secrets werden nie im Klartext gespeichert oder geloggt; nur der HMAC-Hash liegt in der DB.
- Token sind signiert, audiencespezifisch, kurzlebig und rotationsabhängig; Nonce plus Zeitfenster verhindern Replay.
- Quell-IDs, Hosts, Formate und Konfigurationen sind validiert; dynamische SQL-Bezeichner werden nicht aus Benutzereingaben gebaut.
- Wazuh- und Integrations-URLs werden gegen SSRF geprüft; private Ziele nur mit expliziter Freigabe.
- CSV-Export und Stream sind berechtigungsgeprüft; Rohdaten sind nur für berechtigte Nutzer sichtbar.
- Systemquellen (`soc-internal`, `ingest-api`, `syslog`, `wazuh`) können nicht gelöscht werden; Quellen mit Ereignissen werden zur Nachvollziehbarkeit nicht gelöscht.

## 10. Tests und Verifikation

```bash
.venv/bin/python -m py_compile soc/*.py soc/routers/*.py tests/*.py
.venv/bin/python -c "import esprima; esprima.parseScript(open('static/js/app.js').read())"
.venv/bin/python -m pytest -q
```

Ergebnis: **66 bestanden**, 1 Starlette/httpx-Deprecation-Warning (Phase 4: 56 bestanden). `tests/test_phase5.py` enthält 10 isolierte Tests mit eindeutigen `PHASE5-…`-Markern und reservierten Dokumentations-IPs (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24):

- Schema-v5-Migration und Idempotenz
- Quellen-CRUD, Status, Protokoll, echte Pro-Quelle-Kennzahlen
- Collector-Registrierung, Token, Heartbeat, Nonce-Replay, Rotation, Deaktivierung, Single-Pipeline-Herkunft
- Schutz vor Source-ID-Spoofing
- Live-Metriken, Stream, CSV-Export, Infrastruktur
- technische Health-Warnungen getrennt von Security-Alerts
- Wazuh-Konfiguration, SSRF-Abwehr, gemockter API-Transport, Agenten-/Alert-Sync
- RBAC-Denials für schreibende Live-Endpunkte
- keine Klartext-Secrets in DB, Audit oder Verbindungsprotokoll
- kontrollierte Lastmessung

Letzte isolierte Lastmessung (lokaler TestClient, eindeutig markierte Daten): **100/100 Collector-Events angenommen, 33,9 req/s**, alle Events über den Worker verarbeitet und persistiert. In der Gesamtsuite schwankt die gemessene Rate je nach Hintergrundarbeit (beobachtet 16,0–38,2 req/s); deshalb prüft der Test hart nur Annahme und Persistenz und protokolliert die Rate. Die Phase-4-Baseline lag bei 68,1 REST-Requests/s; die Werte sind wegen Auth/Nonce/Rate-Prüfung nicht direkt vergleichbar.

Browser-Smoke: isoliertes `SOC_DATA_DIR`, Login als Admin, alle neuen Views (`command`, `monitoring`, `stream`, `health`, `collectors`, `agents`, `integration-logs`, `sources`) mit echten Werten aus sechs markierten Collector-Ereignissen geöffnet; Infrastruktur, Filter, Protokolle und Leerzustände geprüft. Keine App-Konsolenfehler durch die neuen Views.

### Explizit nicht gegen reale Systeme verifiziert

- Kein echtes Wazuh-Manager-/Indexer-Ziel und keine echten Zugangsdaten vorhanden. Der HTTP-Transport wurde in `tests/test_phase5.py` bewusst gemockt; die API-Logik ist implementiert und getestet, aber **nicht gegen ein reales Wazuh-System verifiziert**.
- Keine realen pfSense-/OPNsense-/Fortinet-/Sophos-/Cisco-/Palo-Alto-Geräte angeschlossen. Die Normalisierung wurde mit repräsentativen, eindeutig markierten Syslog-Zeilen getestet.
- Keine echte Windows-Event-Forwarding- oder Wazuh-Agent-Installation durchgeführt.
- Kein Docker-Image-Build möglich: Docker-Socket nicht erreichbar; `docker compose config` bleibt valide.
- TLS-Terminierung und Zertifikatsablauf wurden nicht gegen eine echte Produktions-PKI geprüft.

## 11. Betrieb und Fehlerbehebung

| Symptom | Prüfung |
| --- | --- |
| Collector erhält 401 | Secret/ID prüfen, Rotation beachten, `cred_version` und `enabled` in `collectors` prüfen |
| Collector erhält 400 „Nonce bereits verwendet“ | Client muss pro Anfrage eine neue Nonce erzeugen und UTC-Zeitstempel senden |
| Collector erhält 429 | `SOC_COLLECTOR_RATE_LIMIT` oder Queue-Rate prüfen |
| Quelle bleibt `no_data` | Empfang prüfen; Status wird erst nach tatsächlich verarbeitetem Event `connected` |
| Quelle `incomplete_config` | Host/Verbindungstyp/Token/Wazuh-Konfiguration prüfen |
| Wazuh `not_configured` | Konfiguration speichern und anschließend explizit „Testen“ ausführen |
| Wazuh-Alerts fehlen | `indexer_url` und Indexer-Zugangsdaten prüfen; ohne diese werden keine Alerts behauptet |
| Hohe Latenz / Backlog | `/api/live/infrastructure`, `/api/system/queue`, Worker-Heartbeat und Health-Warnungen prüfen |
| Zertifikatswarnung | `SOC_SYSLOG_TLS_CERT` / `SOC_WAZUH_CA_BUNDLE` auf Ablauf und Lesbarkeit prüfen |

Backups umfassen weiterhin `soc.sqlite3` sowie `jwt.secret`, `fernet.key` und `ingest-token.txt`. Collector-Secrets liegen ausschließlich als Hash in der Datenbank und müssen bei Verlust neu rotiert werden.
