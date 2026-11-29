# P32 – Systemarchitektur (Ist-Zustand)

Stand: 2026-11-29. Grundlage: `FACTS.md` und der tatsächliche Quellstand auf
`feature/p32-system-integration-production-readiness`. Beschrieben wird nur die
vorhandene Architektur; es werden keine zusätzlichen Dienste erfunden.

## 1. Gesamtsystem

Die Plattform ist eine eigenständige FastAPI-Anwendung mit dem Titel
`SecurityOps SOC`, Anwendungsversion `1.1.0`
(`FastAPI(title="SecurityOps SOC", version="1.1.0", docs_url="/api/docs", redoc_url=None)`).
Die installierten Bibliotheken sind FastAPI `0.165.0` und Uvicorn `0.55.0`
(`requirements.txt`, `.venv`). Alle Fachmodule laufen in **einem Prozess**;
P30 und P31 sind Router/Service-Module in diesem Prozess, keine eigenen Dienste.

Es gibt keine Datenbank-Links, keine API-Integration und keine Verbindung zu
`SecurityOps Platform`. Zum Erstellungszeitpunkt gab es kein Git-Remote;
**Nachtrag 2026-11-29:** `origin` zeigt auf
`https://github.com/Xonni-star/soc-platform.git` (reine Quellcode-Verwaltung,
keine Fachintegration). Es gibt keinen externen Broker, keinen zweiten
Datenbankserver und keinen separaten Worker-Prozess.

## 2. Start- und Prozessmodell

- `Dockerfile`: `python -m uvicorn soc.app:app --host ... --port ... --log-level info`,
  Basisimage `python:3.11-slim`, Benutzer `socuser`, Working Directory `/app`.
- `docker-compose.yml`: ein Service `soc`, Host-Port ausschließlich
  `127.0.0.1:8443`, Volume `soc-data` für `/app/data`, optionale `.env` Datei.
  `docker compose config` endete mit Exit 0; ein Image-Build wurde nicht
  verifiziert (kein Socket).
- Konfiguration über Env und Dateien in `SOC_DATA_DIR` (Standard: `data/` im
  Repo): `SOC_HOST`, `SOC_PORT`, `SOC_WORKER_INTERVAL`, Ingestion- und
  Phasen-Flags. Secrets kommen aus Env oder atomar erzeugten Dateien mit Modus
  `0600`: `admin-bootstrap.txt`, `emergency-recovery.txt`, `fernet.key`,
  `ingest-token.txt`, `jwt.secret`.
- `lifespan` in `soc/app.py`: `db.init_db()`, `config.jwt_secret()`,
  `config.fernet_key()`, `config.ingest_token()`, `bridge.bind(loop)`,
  `worker.start()`; beim Shutdown `worker.stop()`.

## 3. HTTP-Schicht

- Middleware setzt Security-Header (`X-Content-Type-Options`,
  `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`,
  `Strict-Transport-Security`, `Cross-Origin-Opener-Policy`,
  `Cross-Origin-Resource-Policy`, CSP). Ein globaler Exception-Handler liefert
  bei unhandled Errors HTTP 500 mit generischem Detail.
- `app.include_router(...)` bindet die Router aus `soc/routers/`: `auth`,
  `events`, SIEM (`explorer`, `correlation`, `system`, `admin`), `rules`,
  `alerts`, `incidents` und `incident_ops` (Center, Workflow, SLA,
  Benachrichtigungen, Reports), `intel`, `network`, `endpoints`,
  `vulnerabilities`, `soar`, `intelligence`, `governance`, `ai`, `command`,
  `quality`, `range`, `forensics`, `assets`, `identity`, `email`, `web`,
  `cloud`, `data_security`, `business_continuity`, `awareness`,
  `patch_operations`, `secmetrics`, `global_threat_intelligence`, `analytics`,
  `search`, `live` und `admin`.
- OpenAPI unter `/api/docs`, ReDoc deaktiviert. Der aktuelle Stand umfasst
  889 eindeutige Pfade (siehe `P32_API_INVENTORY.md`).
- Frontend: `app.mount("/static", StaticFiles(...))` und Catch-All
  `@app.get("/{path:path}", include_in_schema=False)` liefern
  `static/index.html` für die SPA. Die SPA ist Vanilla-JS (`static/js/app.js`,
  `ui.js`, `charts.js`), ohne externe CDN-Abhängigkeiten; 346 eindeutige
  `data-view`-Einträge in 24 Navigationsgruppen.

## 4. Identität, Rechte und Audit

- JWT-basierte Authentifizierung mit Session-Verwaltung, MFA, Rollen und
  Berechtigungen: 288 Berechtigungen, acht Rollen (`admin`, `soc_admin`,
  `soc_manager`, `analyst_l1`, `analyst_l2`, `analyst_l3`, `auditor`,
  `read_only`).
- Zentrales Audit über `db.audit()` in `audit_log` (Akteur, Aktion, Entität,
  Detail, IP, Severity). P30 ergänzt `p30_audit_events`, P31 `p31_audit`;
  Exporte werden zusätzlich in `p30_export_audit` bzw. `p31_export_audit`
  protokolliert.
- Von 64 booleschen Config-Flags sind 56 `False`. Die acht `True`-Flags sind
  funktionale/lokale Defaults: `DEMO_ALLOWED`, `INCIDENT_AUTO_CORRELATE`,
  `INCIDENT_AUTO_CREATE`, `RANGE_SIMULATED_ONLY`, `SLA_AUTO_ESCALATE`,
  `SMTP_STARTTLS`, `SMTP_USE_TLS`, `WAZUH_VERIFY_TLS`. Alle sechs P30-Flags
  und alle sechs P31-Flags sind `False`.

## 5. Persistenz

- SQLite, `SCHEMA_VERSION = 29`. Die Initialisierung führt die Schemata bis
  `SCHEMA29` aus; `SCHEMA28` und `SCHEMA29` sind additiv, frühere Schemata
  bleiben unverändert.
- 528 Tabellen ohne SQLite-interne Tabellen; Verteilung: `core` 133, `p16` 12,
  `p17` 13, `p18` 11, `p19` 10, `p20` 17, `p21` 17, `p22` 51, `p24` 41,
  `p25` 51, `p26` 43, `p27` 43, `p30` 43, `p31` 43.
- `soc/db.py` öffnet Verbindungen mit `timeout=30`, `check_same_thread=False`,
  `PRAGMA foreign_keys=ON`, `PRAGMA journal_mode=WAL` und
  `PRAGMA busy_timeout=30000`. `db.session(write=False/True)` steuert Commit
  und Rollback. SQLite ist auf einen zentralen Writer ausgelegt.
- Die Produktivdatei `data/soc.sqlite3` hat aktuell Modus `0644`
  (Empfehlung: `chmod 600`); sie wurde während P31 nicht verändert.

## 6. Worker und Ingestion-Pipeline

- `soc/worker.py` startet einen Daemon-Thread `soc-worker` im Prozess
  (`SOC_WORKER_INTERVAL`, Standard 1,0 s). Es gibt keine externe Queue.
- Pfad: Empfang/Validierung → SQLite-Queue `raw_events` (Dedup, Ratenlimit,
  Rückstau-/Größengrenzen) → Normalisierung → Anreicherung → Detection →
  Korrelation → SOAR → Suche/WebSocket. Fehler führen zu Retry oder DLQ
  (`status='dead'`).
- `process_batch()` verarbeitet begrenzte Batches (`SOC_BATCH_SIZE`, Standard
  200). Zusätzliche zyklische Aufgaben im selben Thread: Heartbeat,
  Korrelation, Ingestion-Health, optionaler Wazuh-Sync (nur wenn aktiv und
  Verbindung als `connected` markiert), Live-Metriken, SLA-Prüfung,
  Intelligence-Berechnung, Governance-Monitoring, KI-Wartung,
  Benachrichtigungszustellung und Retention-Cleanup.
- Optionale Syslog-Listener (UDP, TCP, TLS) werden im selben Prozess gestartet
  und sind über Flags deaktiviert bzw. konfigurierbar. TLS-Terminierung für
  HTTP ist nicht integriert; ein Reverse Proxy ist erforderlich.
  `X-Forwarded-For` wird nicht vertraut; Audit-IPs stammen aus der direkten
  Verbindung.

## 7. WebSocket und Live-Brücke

- Endpunkt `/ws/live`: der Token wird **nicht** in der URL übergeben, sondern
  als erste Nachricht; bei fehlender/berechtigungsfehlerhafter Authentifizierung
  wird mit 4401/4403 geschlossen. Alle 20 s wird der Token erneut geprüft und
  ein `ping` gesendet.
- `soc/bridge.py` verbindet den Worker-Thread mit dem asyncio-Event-Loop:
  `loop.call_soon_threadsafe`, Subscriber-Queues (`maxsize=100`), Ringpuffer
  (`deque(maxlen=80)`). Beim Abonnement werden die letzten 20 Nachrichten
  eingespielt; die `hello`-Nachricht enthält die letzten 10.
- `_ws_visible()` filtert Nachrichten pro `kind` anhand von Rechten (z. B.
  `health` → `system.view`, `alert` → `alerts.view`, `incident` →
  `incidents.view`, `intel` → `intel.read`). Die SPA nutzt zusätzlich REST-
  Endpunkte wie `/api/live/stream` und aktualisiert Ansichten aus WebSocket-
  Ereignissen.

## 8. Modulgrenzen im laufenden System

- P4/P5/P6 gehören zur Kernpipeline; P7 bleibt System of Record für IOCs,
  Feeds, Actors und MITRE; P8 bleibt Owner für Vulnerabilities, CVEs und
  Assets. P30 und P31 greifen nicht in diese Stammdaten ein.
- P30 aggregiert lokal vorhandene Daten und schreibt ausschließlich in
  `p30_*`-Tabellen sowie in die zentrale Audit-Logik. P31 speichert nur
  `p31_*`-Referenz-, Kontext- und abgeleitete Datensätze. Beide Module
  enthalten keine Netzwerk-Clients (`requests`, `httpx`, `urllib`, `socket`,
  `aiohttp`); ihre Connectoren bleiben `prepared_unverified`.
- P23, P28 und P29 sind inzwischen als lokale Module mit eigenen Routern,
  `p23_*`/`p28_*`/`p29_*`-Tabellen, Views und Tests ergänzt. Sie halten keine
  externen Dienste oder Ersatzimplementationen vor; P28/P29 bleiben
  dokumentierte Neuspezifikationen mit hart deaktivierten externen Funktionen.

## 9. Reale Betriebsgrenzen

- Ein Prozess, eine SQLite-Datei, ein zentraler Writer; keine verifizierte
  horizontale Skalierung.
- `origin` auf GitHub (siehe Nachtrag oben); Push aller 27 Branches am
  2026-11-29. Nachtrag 2026-11-30: PR #8 kontrolliert gemergt, `main` auf
  `97b9994`; PRs #4–#7 bleiben bewusst offen. Kein Force-Push.
- Kein Docker-Image-Build verifiziert; TLS-Terminierung nicht integriert;
  `X-Forwarded-For` nicht vertraut.
- Keine externen Feeds, keine externe KI, keine HR-/Kosten-Feeds, keine
  automatischen Personal-, Sanktions- oder Attributionsentscheidungen in
  P30/P31; keine echten Deployments in P27 und kein Produktiv-Restore in P25.
