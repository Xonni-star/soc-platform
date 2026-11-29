# P32 – Operations Manual (lokaler Betrieb)

Stand: 2026-11-29. Gilt für `SecurityOps SOC` `1.1.0` auf Branch `feature/p32-system-integration-production-readiness`. Der Betrieb ist auf `127.0.0.1:8443` und lokale Weiterentwicklung beschränkt; es gibt keine Produktiv-Deployments.

## 1. Normalbetrieb

Start und Konfiguration: siehe `P32_DEPLOYMENT_GUIDE.md`. Der Dienst läuft als Uvicorn-Prozess (`soc.app:app`), bindet standardmäßig nur auf Loopback und startet beim Lifecycle-Start Datenbank-Initialisierung/Migration, Secrets, WebSocket-Brücke und den zentralen Hintergrund-Worker. Beim Stopp wird der Worker sauber beendet.

Die Datenbank liegt unter `$SOC_DATA_DIR/soc.sqlite3` (`data/soc.sqlite3` im Standardfall), `SCHEMA_VERSION = 29`, 528 Tabellen. SQLite ist auf einen zentralen Writer ausgelegt; es gibt keinen externen Broker. `SOC_RETENTION_DAYS` (Default `365`) steuert die Bereinigung; abgelaufene Sessions werden entfernt. Aktuell hat `data/soc.sqlite3` Modus `0644`; `chmod 600` ist empfohlen. Externe Backups existieren nicht.

Kein DNS- und kein externes Netzwerkziel werden für den Normalbetrieb benötigt. Externe Integrationen sind standardmäßig deaktiviert; P30/P31 enthalten keine Netzwerk-Clients. Es besteht keine Verbindung zu `SecurityOps Platform`.

## 2. Health- und Statusendpunkte

| Endpunkt | Auth | Inhalt / Grenze |
|---|---|---|
| `GET /api/health` | öffentlich | Liveness: `{"status":"ok","version":"1.1.0"}`. Keine Aussage über Pipeline oder Datenqualität. |
| `GET /api/system/health` | `analytics.read` | Regelbasierter Systemzustand für die Leitstelle; kein erfundener Verfügbarkeits-Prozentwert. |
| `GET /api/admin/status` | `system.view` | Version, DB-Dateiname, Zähler (events, alerts, incidents, iocs, assets, vulnerabilities), `worker` laufend/gestoppt, `ingest_token_configured`. |
| `GET /api/live/infrastructure` | `system.view` | `database`, `pipeline`, Worker (`alive`, `last_seen`, `uptime_seconds`, `batch_seconds`), WebSocket (`clients`, `bound`), Queue/Backlog, Verarbeitungslatenz, Fehlerrate, Quellen, Collectoren, `missing_sources`. |
| `GET /api/live/metrics` | `analytics.view` | Echte SIEM-Kennzahlen inklusive fehlender Quellen. |
| `GET /api/live/health` | `system.view` | Technische Ingestion-Warnungen aus `health_events` (getrennt von Security-Alerts). |
| `POST /api/live/health/check` | `system.configure` | Führt Ingestion-Health-Prüfungen aus. |
| `GET /api/live/sources` | `sources.view` | Datenquellenstatus; nicht konfigurierte Quellen bleiben `not_configured`. |
| `GET /api/live/connections` | `sources.view` | Verbindungsprotokoll aus `connection_logs`. |

`status` in `/api/system/health` beschreibt den Gesamtzustand inklusive offener kritischer Incidents und neuer Alarme; `availability` bewertet getrennt Datenbank, Event-Pipeline, WebSocket-Brücke, Datenquellen und Verarbeitungsfehler. Es werden keine Verfügbarkeitszahlen erfunden.

## 3. Logs, Worker und Warteschlange

- Process-Logging: `logging.basicConfig(level=INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")`; Ausgabe auf stderr des Uvicorn-Prozesses. `soc.app` protokolliert Start (`Datenbank`, `UI`) und Stopp sowie unbehandelte Fehler mit Stacktrace. `soc.worker` protokolliert Batch-/Korrelationsfehler, Ingestion-Health, Syslog-Listenerfehler und Zyklusfehler. Es gibt keinen zentralen Log-Shipper und keine externe Log-Weiterleitung.
- Audit: `audit_log` in der SQLite-DB, lesbar über `GET /api/audit` mit `audit.read`. Technische Ereignisse liegen in `health_events` und `connection_logs`. Audit-IPs stammen ausschließlich aus der direkten Verbindung; `X-Forwarded-For` wird nicht vertraut.
- Worker: zentrale Verarbeitung aus `raw_events` (Normalisierung → Anreicherung → Detection → Korrelation → SOAR → WebSocket). Der Zustand steht in `worker_state` (`last_seen`, `status`, `processed_total`, `error_total`, `last_batch_at`, `last_batch_seconds`, `queue_depth`); `SOC_WORKER_INTERVAL` defaultet auf `1.0` Sekunde. Heartbeat, Korrelation, Ingestion-Health, SLA, Cleanup und Live-Metriken laufen im selben Worker.
- Grenzen: `SOC_MAX_PAYLOAD_BYTES=65536`, `SOC_BATCH_SIZE=200`, `SOC_MAX_QUEUE_DEPTH=20000`, `SOC_MAX_ATTEMPTS=3`, `SOC_RETRY_DELAY_SECONDS=30`, `SOC_RATE_LIMIT_PER_MINUTE=600`, `SOC_CORRELATION_INTERVAL=60`. Nach drei Fehlversuchen verbleibt ein Ereignis in der Dead Letter Queue (`status='dead'`), erzeugt eine Benachrichtigung und wird nicht automatisch erneut zugestellt.
- Syslog: `SOC_SYSLOG_ENABLED=1` aktiviert UDP auf `127.0.0.1:5514`; TCP (5515) und TLS (6514) sind optional und standardmäßig aus. Bei Bindefehlern wird die Quelle als `error` markiert und eine Benachrichtigung erzeugt.

## 4. Rollen und Freigaben

Es sind 288 Berechtigungen und acht Rollen vorhanden: `admin`, `soc_admin`, `soc_manager`, `analyst_l1`, `analyst_l2`, `analyst_l3`, `auditor`, `read_only`.

| Rolle | Schwerpunkt (aus README/RBAC-Katalog) |
|---|---|
| `admin` | Alle Berechtigungen inklusive Konfiguration und Freigaben |
| `soc_manager` | Incident-/Teamsteuerung, Benutzer und Quellen, Freigaben |
| `analyst_l3` | Erkennung, Eskalation, SOAR-Freigaben, Audit-Lesezugriff |
| `analyst_l2` | Triage, Alarme, Incidents, eingeschränkte Schreibrechte |
| `analyst_l1` | Event-/Alarm-Sichtung, Incident-Anlage und -Bearbeitung |
| `auditor` | Lesender Zugriff inklusive Audit und Exporte |
| `read_only` | Reiner Lesezugriff auf Fachansichten |
| `soc_admin` | Im Berechtigungskatalog vorhandene Admin-Rolle; keine weitergehende Beschreibung im README |

Berechtigungsgruppen (Auszug): `bc` 23, `awareness` 21, `patch` 21, `secmetrics` 13, `gtintel` 21, `cloud` 15, `data` 14, `incidents` 13, `quality` 11, `forensics` 9. Kritische Aktionen bleiben `pending_approval`, erzeugen Benachrichtigungen an zuständige Rollen und werden erst nach expliziter Freigabe als `approved_manual` dokumentiert. Es gibt keine automatische IPsperre, Endpoint-Isolierung oder Firewalländerung.

Passwörter werden mit Argon2id gehasht (bestehende PBKDF2-Hashes bleiben verifizierbar), TOTP-Secrets sind verschlüsselt, fehlgeschlagene Logins werden temporal gesperrt, alte Sessions werden nach Passwortwechsel widerrufen.

## 5. Demodaten

Demo-Daten sind immer gekennzeichnet: `is_demo=1`, Quelle `DEMO-FEED`, Anzeige `DEMODATEN`. Die Event-Ansicht filtert standardmäßig auf Live-Daten (`demo=live`). `SOC_DEMO_ALLOWED=1` ist der lokale Default; `0` deaktiviert Demo-Seed und Demo-Ingest.

```bash
TOKEN=$(curl -sS -X POST http://127.0.0.1:8443/api/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"<lokales Passwort>"}' | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')
curl -sS -X POST http://127.0.0.1:8443/api/admin/demo/seed -H "Authorization: Bearer $TOKEN"
curl -sS -X POST http://127.0.0.1:8443/api/admin/demo/clear -H "Authorization: Bearer $TOKEN"
```

Beide Endpunkte erfordern `system.configure`; `seed` ist bei `SOC_DEMO_ALLOWED=0` mit HTTP 403 gesperrt. `seed` antwortet mit Zählern und dem Hinweis „SYNTHETISCHE DEMODATEN – nicht als Live-Telemetrie interpretieren“. `clear` entfernt ausschließlich Datensätze mit `is_demo=1`. Beide Aktionen werden im `audit_log` dokumentiert (`demo_seed` mit Stufe `warning`, `demo_clear`). PDF- und CSV-Exporte tragen eine DEMO-Kennzeichnung, sofern demodatenhaltige Zeilen vorhanden sind.

## 6. Ingestion

Ingestion-Token: `data/ingest-token.txt` (Modus `0600`) oder `SOC_INGEST_TOKEN`. Für eigene Quellen wird ein Token über `POST /api/admin/ingest/tokens` erzeugt (Klartext nur einmal in der Antwort, gespeichert wird ein HMAC-Hash).

```bash
curl -sS -X POST http://127.0.0.1:8443/api/ingest/token \
  -H 'Content-Type: application/json' \
  -H "X-Ingest-Token: $(cat data/ingest-token.txt)" \
  -d '{"payload":"2026-11-28T12:00:00Z host=firewall src=203.0.113.10 dst=192.168.0.10 action=deny","source":"field-firewall","format":"auto"}'
```

Die Antwort quittiert nur `queued`; die Verarbeitung erfolgt asynchron im Worker und ist danach unter `/api/events` und im SIEM Explorer sichtbar. Unterstützte Formate: `json`, `cef`, `leef`, `syslog`, `windows-event`, `text` bzw. `auto`. Ungültige Nachrichten werden als `invalid` isoliert, ohne in die Event-Pipeline zu gelangen. Collector-Ingestion nutzt `X-Collector-Token` und eine Nonce pro Anfrage (`SOC_COLLECTOR_TOKEN_TTL=900`, `SOC_COLLECTOR_NONCE_WINDOW=300`, `SOC_COLLECTOR_RATE_LIMIT=600`). Externe Zielsysteme (Wazuh, Firewalls, echte Firewalls/Collector) wurden nicht gegen echte Systeme verifiziert.

## 7. Häufige Probleme

| Beobachtung | Ursache / Einordnung | Reaktion |
|---|---|---|
| `/api/health` ok, aber keine neuen Events | Liveness sagt nichts über Worker aus | `/api/live/infrastructure` prüfen (`worker.alive`, `last_seen`, `queue_depth`) |
| Queue wächst, `QueueFullError` | `SOC_MAX_QUEUE_DEPTH` erreicht, SQLite hat einen Writer | Batch/Ratenlimit prüfen, Worker-Logs prüfen; keine Produktionslast annehmen |
| Ereignis in DLQ (`status='dead'`) | Drei Fehlversuche (`SOC_MAX_ATTEMPTS=3`) | Benachrichtigung und `error`-Feld auswerten; kein automatischer Replay |
| Quelle `error` oder `not_configured` | Syslog-Bindefehler oder fehlende Konfiguration | `/api/live/sources`, `/api/live/health`, `connection_logs`; keine Live-Daten vortäuschen |
| Demodaten in Auswertungen | `is_demo=1`, Quelle `DEMO-FEED` | Filter `demo=live`, `POST /api/admin/demo/clear`, `SOC_DEMO_ALLOWED=0` |
| `StarletteDeprecationWarning` beim Import des `TestClient` | `httpx` ohne `httpx2`; WebSocket-Tests benötigen den `TestClient` | Umgebungsbedingt offen, nicht maskiert; keine Netzwerknachinstallation |
| Ehemalige Warnungen/Skips | Doppelte Operation-IDs und Demo-Readonly-Skip | 2026-11-30 behoben; Final `551 passed, 1 warning` |
| DB-Datei für alle lesbar | `data/soc.sqlite3` Modus `0644` | `chmod 600 data/soc.sqlite3` (lokal, manuell) |
| Compose-Start nicht verifiziert | Kein Docker-Socket; nur `docker compose config` mit Exit 0 geprüft | Kein Image-Build und kein Produktivbetrieb daraus ableiten |
| P23/P28/P29-Neue Module | Inzwischen implementiert; P28/P29 sind dokumentierte Neuspezifikationen ohne externe Verifikation | Nur lokale Funktionen und hart deaktivierte Flags als vorhanden ausgeben; siehe `P32_MODULE_STATUS.md` und `SOC_OPEN_PHASES_COMPLETION_REPORT.md` |
| Früherer DB-Zwischenfall nicht rückgängig | P30 migrierte Produktiv-DB versehentlich additiv 27→28; Original-Hash nicht wiederherstellbar, kein Backup gefunden | Kein Restore behaupten; nur lokale, additive Migration ab Schema 29 |
| Hinter Proxy falsche Audit-IP | `X-Forwarded-For` wird nicht vertraut | Audit-IP bleibt die direkte Verbindung; Proxy nicht als vertrauenswürdig behandeln |

## 8. Update und Grenzen

Update lokal: Dienst stoppen, Code aktualisieren, Tests ausführen, Dienst erneut starten; die Datenbank wird beim Start migriert (additiv, Schema 29). Es gibt keine automatischen Merges. Nachtrag 2026-11-30: alle PRs #1–#8 sind gemergt; #5–#7 als kontrollierte `ours`-Merges, weil ihre Inhalte bereits in #8 enthalten waren. Quellcode kann über `origin = https://github.com/Xonni-star/soc-platform.git` bezogen werden (Nachtrag 2026-11-29, siehe `P32_FINAL_REPORT.md`); `data/` bleibt lokal.

Bekannte Grenzen: regelbasierte, lokale Erkennung statt vollständigem Enterprise-SIEM; SIGMA nur als validierte Teilmenge; SQLite mit einem zentralen Writer; keine integrierte TLS-Terminierung; keine verifizierten externen Integrationen; keine externen Backups; keine produktive Wiederherstellung; keine externen Benachrichtigungen oder Deployments aus P25/P26/P27. Performance-Werte aus kleinen lokalen Messungen sind keine Produktiv-Benchmarks und keine SLAs.
