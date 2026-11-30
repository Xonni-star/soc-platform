# P33 Baseline Report – Production Hardening & Enterprise Readiness

**Stand:** 2026-11-30
**Branch:** `feature/p33-production-hardening-enterprise-readiness`
**Basis:** `main` / Commit `54c1f12` (`fix: remove duplicate operation ids and demo test skip`)
**Arbeitsweise:** read-only Bestandsaufnahme vor jeder Änderung. Keine Produktivdatenbank wurde beschrieben; die Produktivdatenbank wurde für die Baseline nur im read-only-Modus begutachtet.

---

## 1. Auftrag und Abgrenzung

P33 soll die vorhandene Plattform nicht neu bauen, sondern technisch so härten, dass ein kontrollierter Produktivbetrieb **vorbereitet** und anhand konkreter Nachweise bewertet werden kann. Diese Baseline unterscheidet bewusst zwischen:

| Kategorie | Bedeutung | Im Repo tatsächlich vorhanden |
|---|---|---|
| Implementierung | ausführbarer Code mit Tests | P1–P31, P23, P28, P29 |
| Teilimplementierung | Code vorhanden, Betriebsfunktion fehlt | Backup/Restore (nur P25-Datensätze/Dry-Run), Healthcheck (nur statisch), Reverse Proxy (nur Doku) |
| Dokumentation | Bericht ohne ausführbare Funktion | P32, P33–P37 (vor diesem Branch nicht existent) |
| Bloße Vorbereitung | Konfiguration/Flag, aber keine verifizierte Wirkung | externe Connectoren, TLS-Hinweise, Docker Compose ohne Build |

Eine Phase gilt in dieser Arbeit erst als abgeschlossen, wenn Implementierung, Tests, Dokumentation und technische Nachweise gemeinsam vorliegen.

---

## 2. Phasenbestand P1–P37

| Phase | Status | Code/Beleg | Tests | Doku |
|---|---|---|---|---|
| P1 Plattformbasis | implementiert | `soc/app.py`, `soc/db.py`, `soc/worker.py`, `soc/config.py` | Basistests `tests/test_api.py` (8), `test_pipeline.py` (4), `test_regressions.py` (9), `test_security.py` (4) | `docs/adr/ADR-001..008`, `docs/ABSCHLUSSBERICHT.md` |
| P2 Frontend/Command-Center-Shell | implementiert | `static/index.html`, `static/js/app.js` | `tests/test_phase2.py` (6) | `docs/PHASE2-BROWSER-TESTS.md` |
| P3 IAM/RBAC/MFA | implementiert | `soc/iam.py`, `soc/security.py`, `soc/routers/auth.py` | `tests/test_phase3.py` (11) | `docs/IAM-AUDIT.md` |
| P4 SIEM Core | implementiert | `soc/normalization.py`, `soc/enrichment.py`, `soc/detection.py` | `tests/test_phase4.py` (7) | `docs/SIEM-PHASE4-AUDIT.md` |
| P5 Live-Monitoring | implementiert | `soc/routers/live.py`, `soc/ingestion_health.py` | `tests/test_phase5.py` (10), Marker `phase5` | `docs/PHASE5-LIVE-MONITORING.md` |
| P6 Alarmzentrale/Incident/SLA | implementiert | `soc/sla.py`, `soc/routers/incident_ops.py` | `tests/test_phase6.py` (13) | `docs/PHASE6-ALARMZENTRALE.md` |
| P7–P10 Threat Intel/Vuln/Logging/SOAR | implementiert | `soc/integrations.py`, `routers/vulnerabilities.py`, `soc/soar.py`, `soc/rules.py` | `tests/test_phase7.py`–`test_phase10.py` | `P7_P10_TEST_COMPLETION_REPORT.md` |
| P11–P22 Fachmodule | implementiert | je eigenes Modul + Router, in `soc/app.py:67–112` registriert | `tests/test_phase11.py`–`test_phase22.py` | `docs/PHASE11..13`, `P14_*`–`P22_*` |
| P23 Network Intelligence | implementiert | `soc/netintel.py`, `soc/routers/network_intelligence.py` | `tests/test_phase23.py` (13) | `P23_IMPLEMENTATION_REPORT.md`, `P23_SECURITY_AUDIT.md`, `P23_TEST_REPORT.md` |
| P24–P27 Fachmodule | implementiert | `soc/data_security.py`, `business_continuity.py`, `human_risk.py`, `patch_operations.py` | jeweilige Testdateien | `P24_*`–`P27_*` |
| P28 Security Architecture | implementiert (Neuspezifikation) | `soc/archsec.py`, `routers/security_architecture.py` | `tests/test_phase28.py` (20) | `P28_*`, ausdrücklich keine historische Rekonstruktion |
| P29 Supply Chain Risk | implementiert (Neuspezifikation) | `soc/supply.py`, `routers/supply_chain.py` | `tests/test_phase29.py` (22) | `P29_*`, ausdrücklich keine historische Rekonstruktion |
| P30 SOC Metrics | implementiert | `soc/secmetrics.py`, `routers/secmetrics.py` | `tests/test_phase30.py` (16) | `P30_*` |
| P31 Global Threat Intelligence | implementiert | `soc/gtintel.py`, `routers/global_threat_intelligence.py` | `tests/test_phase31.py` (16) | `P31_*` |
| P32 System Integration | Dokumentation/Readiness-Artefakt | kein eigenes Modul, kein eigener Test | keine `test_phase32.py` | 15 `docs/P32_*.md` |
| P33 Production Hardening | **vor diesem Branch nicht vorhanden** | keine P33-Dateien in `main` | keine | keine |
| P34 CI/CD | **nicht vorhanden** | kein `.github/`, keine Workflows | keine | keine |
| P35 Frontend E2E | **nicht vorhanden** | kein Playwright/Selenium/Cypress | keine | keine |
| P36 Performance/Monitoring | **nicht vorhanden** | keine Lasttests, kein Monitoring-Artefakt | keine | keine |
| P37 Final Security Audit | **nicht vorhanden** | keine P37-Artefakte | keine | keine |

Testinventar zum Baseline-Stand: **497 Testfunktionen in 34 Testdateien**; vollständige Suite `551 passed, 1 warning in 700.47s`, Exit 0, kein Skip. Die verbleibende Warnung ist `StarletteDeprecationWarning` zu `httpx`/`starlette.testclient`; `httpx2` ist lokal nicht installiert.

---

## 3. Datenbank-Härtung – Baseline

| Aspekt | Ist-Zustand | Beleg |
|---|---|---|
| Schema-Version im Code | `SCHEMA_VERSION = 29` | `soc/db.py:15` |
| Schema-Version in der Produktiv-DB | `3` | read-only `SELECT value FROM schema_meta WHERE key='version'` |
| Tabellen in der Produktiv-DB | 49 | read-only `SELECT COUNT(*) FROM sqlite_master WHERE type='table'` |
| Dokumentierte Tabellenzahl | 528 bzw. 635 | `docs/P32_DATABASE_AUDIT.md:11–13`, `docs/P32_FINAL_REPORT.md:42–45` |
| WAL | `journal_mode=WAL` bei jeder Verbindung | `soc/db.py:1215` |
| Weitere PRAGMAs | `foreign_keys=ON`, `busy_timeout=30000`; **kein** `synchronous`, `secure_delete`, Checkpoint, `journal_size_limit` | `soc/db.py:1211–1217` |
| Integritätsprüfung im Code | keine | Suche nach `integrity_check`/`foreign_key_check` im Code: 0 Treffer |
| Migrationen | alle Schemata bei jedem Start per `executescript`, ohne Versionsvergleich; `executescript` erzeugt implizite Commits | `soc/db.py:8176–8332` |
| Dateimodi | Produktiv-DB und WAL/SHM `0644`; Secrets werden bereits `0600` angelegt | `docs/P32_BACKUP_RECOVERY.md:12–21`, `soc/config.py:360–397` |
| Startup | `db.init_db()` im Lifespan ohne vorheriges Backup | `soc/app.py:26–33` |

Bewertung: Die Datenbank ist funktional und die read-only-Prüfung ergab `integrity_check=ok` sowie `foreign_key_check=0`. Es fehlen jedoch Migrationssperren, ein Backup vor Schemaänderungen, Integritätsprüfungen zur Laufzeit und restriktive Dateimodi für die Datenbankdatei. Der Drift zwischen Produktiv-DB und Code ist ein eigenes, ernstes Risiko; P33 darf ihn nicht durch einen ungesicherten Start verschlimmern.

---

## 4. Backup und Restore – Baseline

- Keine Backup- oder Restore-Skripte im Repo; keine `VACUUM INTO`, keine `sqlite3.Connection.backup()`, keine datierte DB-Kopie.
- `docs/P32_BACKUP_RECOVERY.md:5–6,25–38,52–86` dokumentiert ausdrücklich: kein Backup angelegt, kein Restore getestet, keine RPO/RTO-Messung, alle Empfehlungen nicht umgesetzt.
- P25 (`soc/business_continuity.py:1565–1582`, `soc/config.py:215–217`) erzwingt `dry_run=1`; die Endpunkte verwalten nur **Datensätze**, keine Dateien.
- Ein einfaches Kopieren der WAL-Datei während des Betriebs wäre nicht nachweislich konsistent; P33 muss die SQLite-Online-Backup-API verwenden.
- Der P30-Zwischenfall (`docs/P32_KNOWN_ISSUES.md:16–23`) ist nicht behoben: ein ursprünglicher Hash ist nicht wiederherstellbar.

---

## 5. Deployment – Baseline

| Aspekt | Ist-Zustand |
|---|---|
| Dockerfile | `python:3.11-slim` ohne Patch/Digest; `USER socuser` (UID 10001) vorhanden; `VOLUME /app/data`; Healthcheck auf statischem `/api/health` |
| docker-compose.yml | Loopback-Port `127.0.0.1:8443:8443`, Volume `soc-data`, `restart: unless-stopped` |
| Fehlt | `cap_drop`, `security_opt: no-new-privileges`, `read_only`, explizites `user:`, `init`, `tmpfs`, `pids_limit`, Ressourcenlimits, Logging-Limits, Secrets/Configs, eigener Healthcheck |
| TLS | keine Terminierung; HSTS wird über HTTP gesetzt (`soc/app.py:51`); Reverse Proxy nur dokumentiert |
| CSP | `connect-src` hart auf `ws://127.0.0.1:8443 wss://127.0.0.1:8443` (`soc/app.py:54–57`) – nicht portabel |
| Secrets | `.env.example` mit leeren Werten und File-Fallback; kein `.env` im Repo; keine Docker-Secrets |
| Demo-Default | `SOC_DEMO_ALLOWED=1` (`.env.example:33`, `soc/config.py:24`) |
| Build-Nachweis | keiner; `docker compose config --quiet` Exit 0; Docker-Daemon in der aktuellen Session nicht direkt erreichbar, über `sudo -n docker info` aber verfügbar |

---

## 6. CI/CD, Dependencies und Release – Baseline

- Kein `.github/`-Verzeichnis, keine Workflows, kein Dependabot/Renovate/Pre-Commit – auch historisch nicht (`git log --all -- .github` leer).
- `requirements.txt`: 9 exakte Pins, 6 untere Schranken ohne Obergrenze; keine Hashes, kein Lockfile, kein `pyproject.toml`.
- Keine SBOM, kein Lizenzinventar, kein `CHANGELOG`, keine Release-Notes, keine Tags.
- Versionen divergieren: `soc/__init__.py:3` = `1.0.0`, `soc/app.py:40,117` = `1.1.0`.
- Toolverfügbarkeiten: `mypy 1.0.1` global (nicht im `.venv`), `bandit`, `ruff`, `pip-audit`, `syft`, `gitleaks` fehlen. `gh 2.23.0` vorhanden.
- Docker-Client `29.10.1`, Compose `v5.8.1`, Buildx `v0.39.1`; Daemon-Zugriff ohne `sudo` verweigert.

---

## 7. Frontend und E2E – Baseline

- 407 eindeutige `data-view`-Werte in `static/index.html`; 407/407 Titel und Renderer vorhanden – die Oberfläche ist verdrahtet, aber nicht automatisiert browsergetestet.
- Kein Playwright/Selenium/Cypress/Puppeteer, kein `package.json`, kein E2E-Marker, keine Browser-Tests in `tests/`.
- Browser-Binaries vorhanden (Chromium 156, Chrome 158, Firefox 153 ESR), aber Node/npm und Python-Treiber fehlen.
- Konkrete, belegte P35-Lücken: P23-Breadcrumb-Gruppe fehlt (`app.js:17079`, `ui.js:101–105`), Runtimefehler `er(...)` statt `err(...)` im P23-Fehlerpfad (`app.js:17109`), 17 Core-Views ohne `VIEW_ACCESS`, veraltete Texte „vorbereitet“ (`index.html:502`) und „P23/P28/P29 nicht implementiert“ (`app.js:16461`).
- Responsive CSS vorhanden (`soc.css:350–401`), aber nur als Substring-Test geprüft; Touch-Emulation offen. Dark Mode hart verdrahtet, kein Toggle.
- WebSocket im Backend implementiert (`app.py:135–179`) und API-nah getestet (`tests/test_api.py:121–134`); kein Browser-Reconnect-/Tokenablauf-/Rollenfilter-E2E.

---

## 8. Monitoring, Performance, Logging – Baseline

- `/api/health` ist statisch (`app.py:115–117`); `/api/system/health` (`routers/analytics.py`, `soc/health.py`) liefert echte DB-/Worker-/Queue-/Quellenprüfungen, ist aber authentifiziert.
- Keine Liveness-/Readiness-Trennung, kein unauthentifizierter DB-Readiness-Endpunkt.
- Keine reproduzierbaren Lasttests, keine Baseline-Messung, keine Performance-Regressionstests.
- Audit-Log existiert in der Datenbank (`db.py:71–83`, `db.audit()` bei `db.py:1243`); strukturierte JSONL-Logs mit Rotation, Aufbewahrung und Redaktionsregeln für Backup-/Restore-/Proxy-Ereignisse fehlen.

---

## 9. Sicherheit – Baseline

**Vorhandene Sicherheitsbasis (belegt):**

| Thema | Befund | Beleg |
|---|---|---|
| Argon2id | `PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1, hash_len=32, salt_len=16)`; `needs_rehash()` vorhanden | `soc/security.py:40–83` |
| Login-Schutz | Throttling/Lockout, Dummy-Hash gegen User-Enumeration | `soc/routers/auth.py:15,141–156,173–201`; `soc/iam.py:22–55,256–290` |
| MFA | TOTP, Recovery-Codes, Replay-Schutz, Policy-MFA | `soc/routers/auth.py:80–127`; `soc/iam.py:153–165,310–331`; `soc/security.py:302–310` |
| Sessions | JWT mit `iss`/`aud`/`exp`/`sid`/`ver`, DB-Session, Revocation, Idle/Absolute Expiry, IAM-Version | `soc/security.py:126–215` |
| RBAC | zentraler Katalog, effektive Rechte, kritische Rechte, Rollenvalidierung | `soc/security.py:88–106`; `soc/iam.py:131–150,334–355`; `soc/routers/admin.py:88–108` |
| Cookies/CSRF | `httponly`, `secure`, `samesite=strict`; Hash-CSRF + Origin-Prüfung bei Cookie-Auth | `soc/security.py:115–123,218–253` |
| CORS | kein `CORSMiddleware`, keine `Access-Control-Allow-*` – restriktiver Default | Suche in `soc/app.py`: nur eine HTTP-Middleware |
| Secrets | Fernet-Verschlüsselung, Dateien mit `0600` | `soc/security.py:361–375`; `soc/config.py:354–387`; `soc/db.py:9131–9154` |
| Audit | `audit_log`-Tabelle, zentraler parametrisierter Schreiber, Auth-Logs, Lese-Endpoint mit `audit.read` | `soc/db.py:71–83,1243–1248`; `soc/iam.py:224–243`; `soc/routers/analytics.py:45–60` |
| XSS | zentrales Escaping in `static/js/app.js:9–10` und `static/js/ui.js:5–6`; CSP ohne Inline-Skripte | `static/js/ui.js:58–105`; `soc/app.py:54–57` |
| SSRF (teilweise) | Wazuh und Enrichment mit HTTPS-Zwang, Host-Allowlist, `allow_redirects=False` | `soc/wazuh.py:34–64`; `soc/enrichment.py:23,106–122` |

**Akute offene Befunde ( Nachweise für P37):**

| ID | Befund | Beleg |
|---|---|---|
| SEC-01 | SSRF über Redirect-Following und DNS-TOCTOU in `integrations.py`: Validierung vor dem Request, aber `requests` folgt Redirects ohne erneute Prüfung | `soc/integrations.py:18–45,142–159,202–212,236` |
| SEC-02 | identisches Muster bei AI-Providern | `soc/ai.py:177–199,326–327,393–394` |
| SEC-03 | WebSocket akzeptiert vor Auth und prüft keinen `Origin`; Token nicht in URL, Risiko begrenzt, Härtung fehlt | `soc/app.py:135–161` |
| SEC-04 | Notfall-Login ohne Throttle/Lockout | `soc/routers/auth.py:276–306` |
| SEC-05 | unauthentifizierter Password-Reset-Request ohne Rate-Limit, legt DB-Zeile an | `soc/routers/auth.py:589–604` |
| SEC-06 | CSRF-Origin-Vergleich nicht proxy-aware (`http://` hinter HTTPS-Terminierung) | `soc/security.py:247–253`; `soc/api_helpers.py:7–9` |
| SEC-07 | CSP `connect-src` hart auf `ws://127.0.0.1:8443`/`wss://127.0.0.1:8443`, Frontend nutzt `location.host` | `soc/app.py:54–57`; `static/js/app.js:631–634` |
| SEC-08 | HSTS wird auch über HTTP gesetzt; Header per `setdefault` durch Proxy überschreibbar | `soc/app.py:47–54` |
| SEC-09 | `require_any()` ohne Scope-Sperre (derzeit unbenutzt, latente Härtungslücke) | `soc/security.py:294–299` |
| SEC-10 | keine zentrale Redaktion in `db.audit()`; Freitexte unmaskiert | `soc/db.py:1243–1248`; `soc/routers/incident_ops.py:47–49,347–350` |
| SEC-11 | inkonsistentes HTML-Escaping bei ID-Attributen, derzeit durch CSP mitigiert | `static/js/app.js:1520,1901–1906,1963–1964,1973,2188–2192` |
| OPS-01 | `audit_log` unterliegt keiner Retention; `iam.prune_auth_logs()` löscht nur Auth-Tabellen | `soc/worker.py:250–268`; `soc/iam.py:358–365`; `soc/db.py:71–83` |
| OPS-02 | keine Log-Rotation, nur `logging.basicConfig()` auf stdout | `soc/app.py:21–22`; `Dockerfile:36`; `docker-compose.yml` |
| OPS-03 | kein Prometheus/OpenMetrics; JSON-Metriken sind auth-geschützt | `soc/routers/live.py:165–167`; `soc/siem_metrics.py:17–120` |
| OPS-04 | kein globales HTTP-Rate-Limiting, nur punktuelle Limits | `soc/app.py:44–58`; `soc/routers/auth.py:141–156`; `soc/worker.py:55–73` |

Diese Liste ist die Nachweisgrundlage für `P37_SECURITY_AUDIT.md` und `P37_RISK_REGISTER.md`. P33 adressiert davon unmittelbar die Punkte SEC-06 bis SEC-08 (Proxy-/CSP-/HSTS-Härtung), die DB-Dateimodi sowie die Backup-/Restore-Nachweise. SSRF, Throttling, Audit-Retention und Log-Rotation bleiben bis P36/P37 bewusst offen und werden dort mit eigenen Tests behandelt.

---

## 10. Bewertung der Ausgangslage

| Bereich | Bewertung (0–10) | Begründung |
|---|---:|---|
| Fachfunktionen | 8 | P1–P31 implementiert, 497 Testfunktionen, 551 bestandene Fälle |
| Backend-Architektur | 7 | klare Modul-/Router-Trennung; SQLite-Monolith mit Single-Writer-Grenze |
| Datenbank | 4 | WAL/FK vorhanden, aber Drift, keine Migration-Gates, keine Integritätsprüfung, DB `0644` |
| Backup/Restore | 1 | ausschließlich Dokumentation und Dry-Run-Datensätze |
| Deployment | 5 | Non-Root und Volume vorhanden; keine Capability-Härtung, kein TLS, kein Build-Nachweis |
| CI/CD & Supply Chain | 1 | keine Workflows, keine Lock-/SBOM-/Release-Artefakte |
| Frontend-E2E | 2 | verdrahtete UI, aber keine automatisierten Browser-/WebSocket-/Responsive-Tests |
| Monitoring/Performance | 3 | echter System-Health, aber keine Probes, keine Lasttests |
| Sicherheit | 6 | RBAC/MFA/Argon2id vorhanden; Audit-/Proxy-/Backup-Härtung offen (Details in P37) |
| Produktionsreife | 2 | P32 stuft „nicht produktionsreif“ ein; P33 schafft die Nachweisbasis, keine Freigabe |

**Fazit:** Die Plattform ist fachlich umfangreich und testtechnisch breit abgesichert, aber betrieblich nicht freigegeben. P33 setzt genau bei den Nachweisen an, die für eine spätere Freigabe fehlen: Datenbankintegrität und Migration, Backup/Restore, Container-Härtung, Proxy-/TLS-Vorbereitung und ehrliche Produktionskonfiguration.
