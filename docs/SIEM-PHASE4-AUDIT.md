# SIEM Phase 4 – Implementierungs- und Prüfbericht

Datum: 2026-11-29
Basis: `feature/soc-phase3-iam` (`75d8e29`)
Review-Branch: `feature/soc-phase4-siem` (lokal, nicht gepusht)
Schema: SQLite v4

## 1. Ziel und Abgrenzung

Phase 4 ergänzt das bestehende eigenständige SOC um ein echtes SIEM-Core: Ingestion → Validierung → Rohspeicherung → Normalisierung → Enrichment → Kategorisierung → Korrelation → Detection Rules → Alerts → Suche/Analyse. Alle Daten stammen aus tatsächlich empfangenen Ereignissen; es gibt keine Demo-Erkenntnisse, keine erfundenen Access-Logs und keine Verbindung zu `SecurityOps-Platform`, dessen Repo, Datenbank, Benutzern, Modulen oder APIs. Mailserver, Nginx (80/443) und `pi-monitor` (127.0.0.1:8080) blieben unberührt. Der Dienst bindet weiterhin ausschließlich auf `127.0.0.1:8443`.

## 2. Architektur und Pipeline

```text
Syslog UDP/TCP/TLS  ─┐
REST /api/ingest/*  ─┼─> Validierung (Token, Größe, Rate, Format)
interne Quellen     ─┘        |
                              v
                   raw_events (unverändert, WAL, Status/ attempts)
                              |
                              v
          zentraler Worker: Normalisierung → ECS/OCSF
                              → getrenntes Enrichment
                              → Detection Rules → Alerts
                              → Korrelation → Korrelationsergebnisse
                              → SOAR/Incidents → WebSocket → UI
```

Die SQLite-Queue aus früheren Phasen wird bewusst beibehalten: für eine lokale, zentrale Installation sind Batches, Indizes, Retry und Rückstauüberwachung ausreichend. Ein externer Broker würde ohne hier erkennbaren Nutzen zusätzliche Infrastruktur und Angriffsfläche bedeuten. Die Grenze dieser Entscheidung (ein zentraler Writer) ist in Abschnitt 15 dokumentiert.

Zentrale neue/erweiterte Module:

| Datei | Aufgabe |
| --- | --- |
| `soc/config.py` | SIEM-Grenzen, Syslog-TCP/TLS, externe Anreicherung, Korrelationsintervall |
| `soc/db.py` | Schema v4: Rohereignisse, Enrichment, Korrelation, Regeln/Historie, Tokens, Endpunkte, Credentials |
| `soc/normalization.py` | JSON, CEF, LEEF, RFC 5424/3164, Windows Event Log JSON/XML, Klartext |
| `soc/enrichment.py` | lokale und optional externe, zeitbegrenzte Anreicherung |
| `soc/rules.py` | validierte Detection Rules, SIGMA-Teilmenge, Historie, keine Codeausführung |
| `soc/detection.py` | Regelauswertung, fünf Korrelationsszenarien, Alert-Dedup, MITRE |
| `soc/worker.py` | Queue, Retry/DLQ, Syslog-Listener, Pipeline, Heartbeat |
| `soc/siem_metrics.py` | echte Kennzahlen inklusive fehlender Quellen |
| `soc/routers/siem.py` | Explorer, Korrelation, Queue/DLQ, Metriken, Ingestion-Administration |
| `soc/routers/rules.py` | Detection-Rule-CRUD, SIGMA Import/Export, Dry-Run, Status, Historie |
| `soc/routers/events.py` | gehärtete Ingestion, Token-Hashes, Dedup, Größen-/Ratenlimits |
| `soc/routers/alerts.py` | Dedup-Anzeige, Gruppierung, Suppression, False Positive, Eskalation |
| `soc/health.py` | echte Queue-, DLQ- und fehlende-Quellen-Signale |

## 3. Ingestion und Formate

- Formate: JSON (inkl. ECS/OCSF und Windows-Event-JSON), CEF, LEEF, Syslog RFC 5424, Syslog RFC 3164, Windows Event XML und Klartext. `format=auto` erkennt das Format; ein explizites Format ist möglich.
- Transport: HTTPS-REST über den vorgeschalteten Proxy bzw. direkter Loopback-HTTP für lokale Tests; Syslog UDP (Standard 127.0.0.1:5514), optional TCP (5515) und TLS (6514, Zertifikat/Key konfigurierbar).
- Authentifizierung: Ingest-Token als HMAC-Hash in `ingest_tokens`; Klartext wird nur einmal bei der Erzeugung zurückgegeben. Der legacy-Token aus `data/ingest-token.txt` bzw. `SOC_INGEST_TOKEN` bleibt als Fallback bestehen.
- Quellidentifikation: `source_id`/`source`, `ingest_endpoint_id` und die direkte Peer-IP werden pro Rohereignis gespeichert; `X-Forwarded-For` wird nicht vertraut.
- Validierung und Isolation: ungültige oder zu große Payloads werden als `invalid` im Rohspeicher abgelegt und erzeugen kein normalisiertes Event. Ein fehlerhaftes Ereignis stoppt den Batch nicht.
- Grenzen (konfigurierbar): `SOC_MAX_PAYLOAD_BYTES` 65536, `SOC_BATCH_SIZE` 200, `SOC_MAX_QUEUE_DEPTH` 20000, `SOC_MAX_ATTEMPTS` 3, `SOC_RETRY_DELAY_SECONDS` 30, `SOC_RATE_LIMIT_PER_MINUTE` 600.
- Jedes Rohereignis erhält eine eigene Empfangszeit (`received_at`), getrennt von der im Payload angegebenen Ereigniszeit (`ts`).

## 4. Normalisierung und Schema

`normalization.normalize()` liefert zwei Sichten: kompatible flache Felder für die `events`-Tabelle und ein verschachteltes ECS/OCSF-Objekt. Enthalten sind `event.id`, `event.category`, `event.type`, `event.action`, `event.outcome`, `event.severity`, `event.created`, `event.ingested`, `event.original`, `observer.name`, `observer.type`, `host.name`, `host.ip`, `source.ip`, `source.port`, `destination.ip`, `destination.port`, `user.name`, `process.name`, `process.pid`, `network.protocol`, `rule.id` und `related.ip`. Nicht vorhandene Felder bleiben leer; es werden keine Werte erfunden. Die unveränderte Nachricht bleibt in `raw` und `ecs.event.original`. Windows-Event-XML wird ohne DOCTYPE-/Entitätsauflösung verarbeitet.

Testabdeckung: JSON, CEF, LEEF, RFC 5424, RFC 3164, Windows Event JSON und XML, jeweils mit Prüfung auf unverändertes Original und gültige ECS-ID.

## 5. Enrichment

Standardmäßig nur lokale, nachvollziehbare Quellen (Assets, IoCs, MITRE-Katalog, Datenquellen). Externe Abfragen sind mit `SOC_ENRICH_EXTERNAL=0` deaktiviert und müssen explizit aktiviert werden: nur HTTPS, Allowlist `SOC_ENRICH_HOSTS`, Timeout `SOC_ENRICH_TIMEOUT` (Standard 2 s), maximale Antwortgröße `SOC_ENRICH_MAX_BYTES` (16384), keine Redirects, keine Shell-/Codeausführung, nur skalare erlaubte Felder. Ergebnisse liegen in `event_enrichments`, getrennt von `events` und `raw_events`.

## 6. Speicherung

SQLite/WAL, Schema v4, idempotente Migration. Neue Tabellen bzw. Spalten: `ingest_endpoints`, `ingest_tokens`, `source_credentials`, `raw_events`, `event_enrichments`, `correlation_results`, `detection_rules`, `detection_rule_history`, `rule_executions` sowie Alert-Felder für Dedup/Gruppierung/Suppression. Zeit-, Status-, Dedup- und Source-Indizes (`idx_raw_pending`, `idx_raw_dedup`, `idx_events_ts`, `idx_alerts_dedup`, …) beschleunigen Queue und Suche. Aufbewahrung über `SOC_RETENTION_DAYS`; Secrets liegen mit Modus `0600` unter `data/`, Backups umfassen `soc.sqlite3`, `jwt.secret`, `fernet.key` und `ingest-token.txt`. Zugriffe laufen über transaktionale Sessions und berechtigungsgeprüfte Router.

## 7. Event Explorer und Suche

`GET /api/explorer/events` unterstützt Volltext, Severity, Typ, IP, Benutzer, Host, Quelle, Zeitraum, Sortierung, Demo-Filter und Cursor-Pagination. `GET /api/explorer/events/{id}` liefert Normalisierung, Anreicherung, verwandte Events und Korrelationen; `/views` trennt Original, Normalisierung und Enrichment sichtbar. Verwandte Events sind echte AND/OR-Merkmalsübereinstimmungen (IP/User/Host), nicht einfach „alle anderen Events“. Die SPA zeigt einen SIEM-Explorer mit Filtern, Kennzahlen, Detailmodal und Tabellen. `VIEWS.explorer` ist ein Alias von `VIEWS.siem`.

## 8. Korrelation

| Szenario | Fenster | Schwelle | Severity | Grundlage |
| --- | --- | --- | --- | --- |
| `brute_force` | 600 s | 5 Fehlversuche | high (kritisch nach Erfolg) | gleiche Src-IP + User, anschließender Erfolg im Fenster |
| `suspicious_login` | 3600 s | 1 | medium | neue Quell-IP ohne früheren Erfolg oder Uhrzeit 00–05 Uhr UTC; Geodaten nur wenn verlässlich markiert |
| `port_scan` | 120 s | 12 verschiedene Zielports | medium | Scan-/Firewall-/Verbindungsereignisse je Src-IP |
| `lateral_movement` | 900 s | 3 interne Ziele (oder 2 Hosts + 2 User) | high | interne Authentifizierungs-/Prozess-/Netzwerkereignisse |
| `malware_activity` | 600 s | 2 Signale | critical | Malware/Exploit-Hinweis plus verwandte Events oder IoC-Treffer |

Ausnahmen, MITRE-Mapping, Severity und Gruppierung sind zentral in `detection.py` konfiguriert. `POST /api/correlation/run` ist auf `rules.manage` beschränkt, verarbeitet maximal 500 Events pro Lauf und schreibt auditierte Treffer in `correlation_results`; erneute Läufe erzeugen über `dedup_key` keine Doppelmeldung.

## 9. Detection Rules

Regeln enthalten ID, Name, Beschreibung, Kategorie, Severity, Aktion, Bedingungen, Schwellenwert, Zeitfenster, Gruppierung, Ausnahmen, MITRE, Status, Version und Historie. `soc/rules.py` validiert Typen, erlaubte Felder, Wertebereiche und Bezeichner; `eval`, `exec`, dynamische SQL-Bezeichner und beliebige Importe sind ausgeschlossen. SIGMA wird als bewusste Teilmenge unterstützt: `title`, `id`, `level`, `detection.selection` mit erlaubten Feldzuordnungen, `timeframe`, `condition: selection` und `tags` (MITRE). Import, Export, Dry-Run ohne Alarm-/Statusänderung, Statuswechsel und Historie sind über `/api/rules` erreichbar.

## 10. Alerts

Alerts tragen Alert-ID, Regel, Severity, Titel/Beschreibung, Zeitstempel, Systeme, Source/Destination, Event-IDs, MITRE, Begründung, Status, Priorität, Occurrences und Dedup-/Gruppierungsschlüssel. Dedup fasst Wiederholungen innerhalb des Regelzeitfensters zusammen; Gruppierung, Suppression mit Ablaufzeit, False-Positive-Kennzeichnung, Eskalation, Zuweisung und Statuswechsel sind über `/api/alerts` auditiert verfügbar. Die UI bietet die entsprechenden Aktionen direkt pro Alarm an.

## 11. Queue, Retry und Zustellgrenzen

`raw_events` speichert Status `new`, `retry`, `dead`, `invalid`, `error`, `processed` inklusive `attempts`, `next_attempt_at` und `last_error`. Der Worker verarbeitet Batches bis `SOC_BATCH_SIZE`; nach `SOC_MAX_ATTEMPTS` landet ein Ereignis in der Dead Letter Queue. `POST /api/system/queue/{id}/retry` und `/retry-all` setzen Einträge auditiert zurück. Idempotenz wird über `dedup_key` erreicht; Ratenlimitierung pro Quelle verhindert Überflutung. `GET /api/system/queue` meldet Pending/Retry/DLQ/Invalid/Processed, Worker-Heartbeat, Rückstau und maximale Tiefe. Zustellgrenzen: es gibt **keine** Garantie für Zustellung nach dreimaligem Fehlschlag oder nach Erreichen der maximalen Queue-Tiefe; solche Ereignisse bleiben in der DLQ und müssen manuell geprüft werden.

## 12. Dashboard-Kennzahlen und Health

`/api/system/siem-metrics` berechnet Events/s aus der letzten Minute (`n/60`, mit Basisangabe), Events heute/24 h, Severity-Verteilungen, Top-Typen/-IPs/-Feeds, Regeln mit Treffern, Verarbeitungslatenz, Queue-Auslastung, fehlgeschlagene Events und `missing_sources`. `data_available` ist false, solange keine Events und keine verarbeiteten Rohereignisse existieren; fehlende Quellen werden mit Grund ausgewiesen. `/api/system/health` ergänzt echte Queue- und Quellensignale. Es gibt keinen erfundenen Verfügbarkeits-Prozentwert.

## 13. Automatisierte Tests

```text
.venv/bin/python -m py_compile soc/*.py soc/routers/*.py tests/*.py   # erfolgreich
esprima.parseScript() für alle Dateien in static/js/                  # erfolgreich
.venv/bin/python -m pytest -q                                        # 56 passed, 1 Warning
```

`tests/test_phase4.py` deckt ab: Syslog-/REST-Ingestion inkl. Token-Hash und Fehlerisolation, JSON/CEF/LEEF/RFC-5424/RFC-3164/Windows-Formatierung mit unverändertem Original, Größen-/Ratenlimits und Idempotenz, Storage/Enrichment/Explorer-Filter/Cursor/Detailansichten/verwandte Events, Korrelation mit Dedup, Rules/SIGMA/Historie/Invalidierung ohne Codeausführung, Alert-Lifecycle und RBAC, Queue/DLQ/Retry/Metriken/Health sowie eine echte Lastmessung mit 120 Ereignissen. Alle Testdaten tragen eindeutige Marker und reservierte Test-IPs (`198.51.x.x`, `203.0.113.x`); Produktivdaten werden nicht berührt.

Zusätzlich wurde die SPA im echten Browser gegen ein isoliertes Datenverzeichnis geprüft: Login, Navigation, SIEM-Explorer mit Volltextfilter (3 Treffer), Event-Detailmodal mit Original/Normalisiert/Enrichment/verwandten Events, Korrelationslauf mit echtem Brute-Force-Treffer, Alarmzentrale mit Suppression (verifizierter `suppressed_until`), Rules-Trockenlauf (12 geprüfte Events, 6 Treffer, keine Alarme) und Event-Queue. Nach Reload traten keine App-Konsolenfehler auf.

## 14. Gemessene Last (keine Schätzwerte)

Umgebung: isoliertes `SOC_DATA_DIR`, Loopback, FastAPI-TestClient mit HTTPS-Basis, 300 REST-Ingest-Requests und 2000 direkte Pipeline-Ereignisse, Worker im selben Prozess. Rohwerte: `/tmp/opencode/phase4-load.txt`.

| Kennzahl | Gemessener Wert |
| --- | --- |
| REST-Ingest akzeptiert | 300/300 in 4,403 s → 68,1 Requests/s, 0 Fehler |
| Worker-Drain nach REST | 20 Events in 0,040 s → 495,8 Events/s (restliche Events wurden parallel vom Hintergrund-Worker verarbeitet) |
| Direktes Enqueue | 2000 in 14,591 s → 137,1 Events/s |
| Pipeline-Verarbeitung | 2000 in 2,024 s (11 Batches) → 988,3 Events/s |
| Rohstatus danach | 2300 `processed`, keine fehlerhaften Einträge |
| Fehlerrate | 0,000 % der 2300 gesendeten Ereignisse |
| Latenz Rohereignis → normalisiert | Ø 7449,98 ms, max. 15000,0 ms (enthält bewusst die Wartezeit in der Queue durch getrenntes Enqueue und Drain) |
| CPU-Zeit (Prozess) | +10,67 s |
| RSS-Spitze | 119600 KiB (Delta +29680 KiB) |
| Konfigurationsgrenzen | 65536 B Payload, Batch 200, Queue 20000, 3 Versuche, 600/min |

Die Zahlen sind Momentaufnahmen dieser Umgebung und keine Zusage für andere Hardware oder Dauerbetrieb. `events_per_second` im Dashboard ist bewusst ein 60-Sekunden-Fenster und ist daher in Lasttests nicht identisch mit der Spitzenrate.

## 15. Sicherheit

- RBAC mit kanonischen Permissions: `events.view`, `events.search`, `rules.view`, `rules.manage`, `sources.view`, `sources.manage`, `system.view`, `system.configure`, `analytics.view`, `alerts.update`. Schreibende Admin-Operationen auditieren Akteur und direkte IP.
- Passwörter mit Argon2id (Legacy-PBKDF2-Hashes weiterhin verifizierbar), TOTP-MFA, Recovery-Codes, Session-Management, HSTS/CSP/COOP/CORP.
- Ingest-Token werden als HMAC-Hash gespeichert; Klartext nur einmalig bei der Erzeugung. Quell-Credentials werden mit Fernet verschlüsselt und nie im Klartext zurückgegeben.
- Externe Anreicherung und Threat-Intel nutzen HTTPS, Allowlists, Timeouts und SSRF-Prüfung; keine Redirects, keine Codeausführung.
- Detection Rules und SIGMA sind validierte Daten, keine Skripte. Rohdaten bleiben unverändert; Anreicherung und Erkennung werden getrennt gespeichert.

## 16. Offene Punkte

- Kein Push, PR oder Merge: in dieser Umgebung existiert kein GitHub-Remote und kein `gh`-CLI. Änderungen liegen lokal auf `feature/soc-phase4-siem`.
- Docker-Image-Build nicht möglich (kein Zugriff auf den Docker-Socket); `docker compose config` bleibt valide.
- Syslog-TCP/TLS, externe Anreicherung und echte Threat-Intel-Feeds sind implementiert, aber ohne Konfiguration/Zugangsdaten nicht aktiv und werden nicht als verbunden ausgegeben.
- SQLite erlaubt nur einen zentralen Writer; für deutlich höhere Raten wäre ein anderes Speicher-/Broker-Modell nötig.
- Lastmessung und Browserprüfung erfolgten auf Loopback bzw. Desktop-Viewport; echte Touch-Emulation und Dauerlast unter Produktionsbedingungen stehen noch aus.
- Die Suppression über die UI nutzt einen Zahlen-Prompt; ungültige Eingaben werden jetzt vor dem API-Aufruf abgewiesen.

## 17. Erste echte Test-Datenquelle anlegen

1. Dienst mit eigenem Datenverzeichnis starten (kein Zugriff auf produktive `data/`):

   ```bash
   cd /home/alexander1981/soc-platform
   export SOC_DATA_DIR=/tmp/soc-testquelle
   export SOC_ADMIN_USER=admin SOC_ADMIN_PASSWORD='MeinSicheresPassw0rd!'
   export SOC_JWT_SECRET='mindestens-32-bytes-langer-testsecret'
   .venv/bin/python -m uvicorn soc.app:app --host 127.0.0.1 --port 8443
   ```

2. Admin-Token und Ingestion-Token erzeugen:

   ```bash
   TOKEN=$(curl -sS -X POST http://127.0.0.1:8443/api/auth/login \
     -H 'Content-Type: application/json' \
     -d '{"username":"admin","password":"MeinSicheresPassw0rd!"}' | \
     python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')
   curl -sS -X POST http://127.0.0.1:8443/api/admin/ingest/tokens \
     -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
     -d '{"source_id":"ingest-api","label":"mein-testfeed"}'
   ```

   Das `token`-Feld erscheint nur in dieser Antwort und muss sicher gespeichert werden.

3. Echtes Ereignis einspeisen (hier ein Testmuster; Quelle und IP bewusst als Test gekennzeichnet):

   ```bash
   curl -sS -X POST http://127.0.0.1:8443/api/ingest/token \
     -H 'Content-Type: application/json' -H "X-Ingest-Token: $INGEST_TOKEN" \
     -d '{"payload":"{\"message\":\"TESTQUELLE auth failed\",\"event_type\":\"auth_failed\",\"severity\":\"high\",\"user\":{\"name\":\"test-user\"},\"source\":{\"ip\":\"198.51.100.23\"}}","source":"mein-testfeed","format":"json"}'
   ```

4. Nach etwa einer Sekunde im Explorer prüfen:

   ```bash
   curl -sS -H "Authorization: Bearer $TOKEN" \
     'http://127.0.0.1:8443/api/explorer/events?q=TESTQUELLE&limit=20'
   ```

5. Optional Datenquelle und Zugangsdaten verwalten: `GET/PUT /api/admin/sources/{id}`, `POST /api/admin/sources/syslog/test`, `GET/POST /api/admin/sources/{id}/credentials`. Der Verbindungsstatus wird erst nach tatsächlichem Empfang auf `connected` gesetzt; ohne Empfang bleibt die Quelle explizit `not_configured` bzw. wird als fehlende Quelle gemeldet.

Für Syslog ist zusätzlich `SOC_SYSLOG_ENABLED=1` (UDP) und optional `SOC_SYSLOG_TCP_ENABLED=1` bzw. `SOC_SYSLOG_TLS_ENABLED=1` mit gültigem Zertifikat erforderlich. Ports 80, 443 und 8080 werden nicht belegt.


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
