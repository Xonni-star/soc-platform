# P32 – Deployment-Guide (lokaler Betrieb)

Stand: 2026-11-29. Branch: `feature/p32-system-integration-production-readiness` (Basis: P31-Commit `541ec9e`).

## 1. Geltungsbereich

Dieser Guide beschreibt ausschließlich den lokalen Start und die lokale Validierung der Anwendung `SecurityOps SOC` (Version `1.1.0`). Es gibt **kein verifiziertes Docker-Image-Build**, **keine Produktiv-Deployments**, **keine externen Integrationen** und **keine Verbindung zu `SecurityOps Platform`**. TLS-Terminierung ist nicht integriert; für einen nicht-lokalen Zugriff wäre ein Reverse Proxy erforderlich. `X-Forwarded-For` wird nicht vertraut, Audit-IPs stammen aus der direkten Verbindung.

Zum Erstellungszeitpunkt wurden keine Merges, PRs oder Versionssprünge durchgeführt und gab es kein Remote und kein `gh`. **Nachtrag 2026-11-29:** `gh 2.23.0` installiert; `origin = https://github.com/Xonni-star/soc-platform.git`; alle 27 Branches wurden gepusht. `data/` und `.env` bleiben via `.gitignore` lokal. **Nachtrag 2026-11-30:** alle PRs #1–#8 sind gemergt; #5–#7 als kontrollierte `ours`-Merges, weil ihre Inhalte bereits in #8 enthalten waren. Details: `P32_FINAL_REPORT.md`, Abschnitt 8.

## 2. Voraussetzungen und virtuelle Umgebung

Voraussetzungen: Python 3.11, pip; für den optionalen Compose-Pfad Docker mit Compose v2.

```bash
cd /home/alexander1981/soc-platform
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

`requirements.txt` enthält die tatsächlichen Abhängigkeiten (u. a. `fastapi==0.165.0`, `uvicorn[standard]==0.55.0`, `PyJWT==2.15.1`, `argon2-cffi`, `cryptography`, `pytest==9.2.0`). Das Verzeichnis `.venv` ist lokal vorhanden.

## 3. Konfiguration über Environment

Vorlage: `.env.example`. Kopie nach `.env` ist optional; `.env` muss lokal geschützt abgelegt werden. Die Anwendung liest Environment-Variablen beim Start; beim Start werden außerdem die Datenbank initialisiert/migriert sowie JWT-Secret, Fernet-Key und Ingestion-Token bereitgestellt.

| Variable | Default / Verhalten |
|---|---|
| `SOC_HOST` | `127.0.0.1` – Bind ausschließlich auf Loopback (in Docker: `0.0.0.0`, Host-Port bleibt Loopback) |
| `SOC_PORT` | `8443`; Ports 80, 443 und 8080 werden nicht belegt |
| `SOC_DATA_DIR` | `<Repo>/data`; enthält SQLite-DB, Secrets und Bootstrap-Dateien |
| `SOC_JWT_SECRET`, `SOC_FERNET_KEY` | Leer = atomare Erzeugung einer Datei mit Modus `0600` (`jwt.secret`, `fernet.key`) |
| `SOC_JWT_EXPIRE_MINUTES` | `480` |
| `SOC_ADMIN_USER`, `SOC_ADMIN_PASSWORD`, `SOC_ADMIN_EMAIL` | `admin`, leeres Passwort = Zufallspasswort in `data/admin-bootstrap.txt` (`0600`), `admin@soc.local` |
| `SOC_INGEST_TOKEN` | Leer = `data/ingest-token.txt` (`0600`) |
| `SOC_RETENTION_DAYS`, `SOC_WORKER_INTERVAL` | `365`, `1.0` |
| `SOC_DEMO_ALLOWED` | `1` – Demo-Seed und Demo-Ingest möglich, Demodaten sind immer gekennzeichnet; `0` deaktiviert beides |
| `SOC_SYSLOG_ENABLED`, `SOC_SYSLOG_HOST`, `SOC_SYSLOG_PORT` | `0`, `127.0.0.1`, `5514`; TCP/TLS-Listener standardmäßig aus |
| `SOC_WAZUH_ENABLED`, `SOC_WAZUH_VERIFY_TLS` | `0`, `1` – Connector ist deaktiviert, TLS-Verifizierung bleibt an |
| `SOC_HEALTH_*`, `SOC_COLLECTOR_*`, `SOC_LIVE_METRICS_INTERVAL` | Schwellen/Intervalle für Ingestion-Health, Collector-Zugang und Live-Metriken (siehe `.env.example`) |
| `SOC_MAX_PAYLOAD_BYTES`, `SOC_BATCH_SIZE`, `SOC_MAX_QUEUE_DEPTH`, `SOC_MAX_ATTEMPTS`, `SOC_RETRY_DELAY_SECONDS`, `SOC_RATE_LIMIT_PER_MINUTE` | Pipeline-Grenzen: `65536`, `200`, `20000`, `3`, `30`, `600` |

Es sind 64 boolesche Config-Flags vorhanden, davon 56 `False`. Die acht `True`-Flags sind lokale Funktionsdefaults: `DEMO_ALLOWED`, `INCIDENT_AUTO_CORRELATE`, `INCIDENT_AUTO_CREATE`, `RANGE_SIMULATED_ONLY`, `SLA_AUTO_ESCALATE`, `SMTP_STARTTLS`, `SMTP_USE_TLS`, `WAZUH_VERIFY_TLS`. Alle sechs P30-Flags (`SECMETRICS_*`) und alle sechs P31-Flags (`GTINTEL_*`) sind `False` und in `soc/config.py` hart deaktiviert; sie lassen sich nicht per Environment aktivieren. Weitere harte Abschaltungen betreffen u. a. externe KI, produktive Bereitstellung, externe Kommunikation und produktive Wiederherstellung.

## 4. Lokaler Start mit Uvicorn

```bash
export SOC_HOST=127.0.0.1
export SOC_PORT=8443
# Optional: export SOC_ADMIN_PASSWORD='<lokales Passwort>'
.venv/bin/python -m uvicorn soc.app:app --host 127.0.0.1 --port 8443
```

Erreichbar danach:

- UI: `http://127.0.0.1:8443/`
- API-Dokumentation: `http://127.0.0.1:8443/api/docs`
- Liveness: `http://127.0.0.1:8443/api/health` → `{"status":"ok","version":"1.1.0"}`

Beim Start (Lifespan) laufen `db.init_db()`, Bereitstellung von JWT/Fernet/Ingest-Token, Bindung der WebSocket-Brücke und Start des zentralen Workers. Beim Stopp wird der Worker beendet. Die Datenbank `data/soc.sqlite3` hat aktuell den Modus `0644`; für lokalen Betrieb ist `chmod 600 data/soc.sqlite3` empfohlen (vom Dokument nicht automatisch ausgeführt). Die Secrets `admin-bootstrap.txt`, `emergency-recovery.txt`, `fernet.key`, `ingest-token.txt` und `jwt.secret` haben bereits Modus `0600`.

`SCHEMA_VERSION = 29`. Zum P32-Erstellungsstand: 528 Tabellen ohne SQLite-interne Tabellen. **Nachtrag Integration:** 635 Tabellen, davon 21 `p23_*`, 43 `p28_*` und 43 `p29_*`; SCHEMA28/29 und die neuen additiven Schemata bleiben versionsneutral und überschreiben keine Bestandsdaten. Es existieren keine externen Backups; Wiederherstellung ist nur lokal möglich. Ein früherer P30-Zwischenfall und die fehlende Wiederherstellbarkeit des ursprünglichen DB-Hashes sind in `P32_KNOWN_ISSUES.md` und `P32_DATABASE_AUDIT.md` dokumentiert.

Der lokale Start benötigt keine DNS-Auflösung und keine externen Netzwerkziele. P30/P31 enthalten keine Netzwerk-Clients; Connectoren bleiben `prepared_unverified`. Es wurden keine Live-Feeds oder echten Zielsysteme verifiziert.

## 5. Optionale Docker-Compose-Prüfung

`docker compose config` wurde ausgeführt und endete mit Exit-Code `0`. `docker-compose.yml` veröffentlicht ausschließlich den Host-Loopback `127.0.0.1:8443:8443`; im Container hört Uvicorn auf `0.0.0.0:8443`, Daten liegen im benannten Volume `soc-data`. `Dockerfile` enthält einen HEALTHCHECK auf `/api/health`.

Es gibt **keinen verifizierten Image-Build**: In dieser Umgebung ist kein Docker-Socket verfügbar. `docker compose up --build -d` wurde nicht ausgeführt und nicht verifiziert. Die Compose-Datei ist damit nur konfigurations- und strukturgeprüft, nicht laufzeitgeprüft. Auch dieser Pfad ist nicht für Produktion freigegeben.

## 6. Verifikation der lokalen Installation

```bash
curl -fsS http://127.0.0.1:8443/api/health
```

Weitere Prüfungen erfordern einen Bearer-Token via `POST /api/auth/login`. Details zu Health-Endpunkten, Worker, Rollen und Ingestion stehen in `P32_OPERATIONS_MANUAL.md`.

```bash
# Tests mit isoliertem Datenverzeichnis; keine Berührung von data/
SOC_DATA_DIR=/tmp/opencode/p32-local-test .venv/bin/pytest -q
```

Historischer P32-Stand: `443 passed, 1 skipped, 3 warnings` (P31 `363.35s`, P32-Verifikation `305.58s`). Final 2026-11-30: `551 passed, 1 warning in 700.47s`, kein Skip; doppelte OpenAPI-IDs behoben, nur die `StarletteDeprecationWarning` bleibt. Die Tests verwenden ein temporäres `SOC_DATA_DIR`.

## 7. Nicht Bestandteil dieses Guides

- keine Produktiv-Installation, kein Rollout, kein Reverse-Proxy-Setup, kein TLS-Zertifikatsmanagement;
- keine externen Feeds, keine echten Collector-/Wazuh-/Cloud-Ziele, keine Kommunikation mit `SecurityOps Platform`;
- keine echte Wiederherstellung, keine externen Backups, keine SLAs oder Produktiv-Benchmarks;
- keine automatischen Versionsänderungen. Nachtrag 2026-11-30: PR #8 wurde
  alle PRs #1–#8 gemergt. Der Quellcode-Push aller Branches und die Merges sind
  im `P32_FINAL_REPORT.md` (Abschnitt 8) dokumentiert.
