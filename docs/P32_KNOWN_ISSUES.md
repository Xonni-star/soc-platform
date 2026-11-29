# P32 – Known Issues und offene Punkte

Stand: 2026-11-29. Branch: `feature/p32-system-integration-production-readiness`. Alle Einträge stammen aus der erhobenen Faktenbasis (`/tmp/opencode/p32-staging/FACTS.md`), aus dem Repo bzw. aus dem GitHub-Nachtrag im `P32_FINAL_REPORT.md`. Zum Erstellungszeitpunkt wurden keine Merges, PRs oder Produktiv-Deployments durchgeführt. **Nachtrag 2026-11-30:** alle PRs #1–#8 sind gemergt; #5–#7 als kontrollierte `ours`-Merges, weil ihre Inhalte bereits in #8 enthalten waren. Produktiv-Deployments weiterhin nicht behauptet.

## 1. Nachtrag: ehemals offene Phasen und Testmarker

| Punkt | Befund | Status |
|---|---|---|
| P23 | `soc/netintel.py`, 57 Operationen, 21 `p23_*`-Tabellen, 12 Views, 7 Rechte, `tests/test_phase23.py`. | umgesetzt und getestet |
| P28 | `soc/archsec.py`, 55 Pfade, 43 `p28_*`-Tabellen, 24 Views, 21 Rechte, dokumentierte Neuspezifikation. | umgesetzt und getestet |
| P29 | `soc/supply.py`, 55 Pfade, 43 `p29_*`-Tabellen, 24 Views, 21 Rechte, dokumentierte Neuspezifikation. | umgesetzt und getestet |
| P7–P10 | Eigene Testdateien `tests/test_phase7.py` bis `test_phase10.py` mit 12/11/13/11 echten Tests. | umgesetzt und getestet |

Auswirkung: Die alten Zähler (889 Pfade, 346 Views, 528 Tabellen) beschreiben den P32-Stand und sind durch den Nachtrag in `P32_FINAL_REPORT.md` ergänzt. P28/P29 bleiben ausdrücklich Neuspezifikationen ohne historische Rekonstruktion.

## 2. Datenbank-Zwischenfall aus P30

- Während P30 wurde die Produktiv-DB `data/soc.sqlite3` versehentlich additiv von Schema 27 auf 28 migriert.
- Original-Hash `4595de21610c936d1cb74ba9ea099aa1a52b5be52f9854b397064b66d6e69154` ist **nicht wiederherstellbar**; es wurde kein Backup gefunden.
- Aktueller Stand: SHA-256 `3356c0d59acafe9eb1331e89af7b3433466ac09772b0d3392038f67c2b6a2af4`, 610304 Bytes, Modus `0644`. P31 hat die Datei nicht verändert.
- `SCHEMA_VERSION = 29`; SCHEMA28 und SCHEMA29 sind additiv, frühere Schemata bleiben unverändert. 528 Tabellen ohne SQLite-interne Tabellen.

Auswirkung: Kein verifizierbarer Restore auf den ursprünglichen Zustand, keine externen Backups. Wiederherstellung nur lokal. Siehe `P32_DATABASE_AUDIT.md` und `P32_BACKUP_RECOVERY.md`.

## 3. Remote und Publishing (ursprünglich fehlend, jetzt nachgeholt)

Zum Erstellungszeitpunkt waren `git remote -v` leer und `gh` nicht installiert. **Nachtrag 2026-11-29:** `gh 2.23.0` installiert und als `Xonni-star` angemeldet; `origin = https://github.com/Xonni-star/soc-platform.git`; alle 27 lokalen Branches gepusht. P32 blieb zunächst auf dem Branch `feature/p32-system-integration-production-readiness` mit Basis P31-Commit `541ec9e`; der Dokumentationscommit `33b6161` ist Teil des Pushes. Die Faktenbasis erfasste ursprünglich keine P32-Commit-Hash. **Nachtrag 2026-11-30:** PR #8 (`integration/open-phases-completion` → `main`) ist gemergt (`97b9994`); anschließend wurden auch #4–#7 gemergt. Kein Force-Push.

Auswirkung: Quellcode ist öffentlich auf GitHub verfügbar. Nachtrag 2026-11-30: die offenen Phasen sind über PR #8 in `main` integriert; alle PRs #1–#8 sind gemergt. Kein Release-Tag. Das Repo ist keine Fachintegration und kein Backup.

## 4. Optionale Test-Skips und Warnungen

- Vollständige Suite (P31-Stand): `443 passed, 1 skipped, 3 warnings in 363.35s`; Verifikation auf dem P32-Branch: `443 passed, 1 skipped, 3 warnings in 305.58s` (Exit-Code 0).
- Der damalige Skip war der optionale Demo-Readonly-Benutzer in `tests/test_phase30.py`; P30-Suite: `18 passed, 1 skipped`; P31-Suite: `19 passed`. Nachtrag 2026-11-30: Skip und doppelte OpenAPI-IDs behoben; Final `551 passed, 1 warning in 700.47s`.
- Es gibt 395 Testfunktionen (AST-Zählung), die parametrized `443` Fälle ergeben.
- Drei Warnungen: zwei `UserWarning`s zu doppelten Operation-IDs und eine `StarletteDeprecationWarning` zu `httpx`/`starlette.testclient`. Die P31-Faktenbasis benannte die dritte nicht; die P32-Verifikation attributiert sie aus dem Suite-Log.

Zwei während P30 behobene Flakiness-Ursachen (nicht mehr offen, aber dokumentiert): P27-Schemaassert `>= 27` statt `== 27`; Ingestion-Test prüft das sichtbare Event statt nur `process_batch()`.

## 5. Doppelte Operation-IDs

Zwei `UserWarning`s zu doppelten Operation-IDs in `soc/routers/intelligence.py` und `soc/routers/governance.py`. Funktional wurden keine 4xx/5xx-Antworten beobachtet; die Warnungen sind aber aufzuräumen. Sie betreffen die OpenAPI-Generierung, nicht die RBAC-Zählung von 288 Berechtigungen.

## 6. Dateiberechtigung der Produktiv-DB

`data/soc.sqlite3` hat Modus `0644` und ist damit für alle lokalen Benutzer lesbar. Die übrigen lokalen Secrets (`admin-bootstrap.txt`, `emergency-recovery.txt`, `fernet.key`, `ingest-token.txt`, `jwt.secret`) haben Modus `0600`. Empfehlung: `chmod 600 data/soc.sqlite3`. Die Anwendung setzt diesen Modus nicht automatisch.

## 7. Kein Docker-Socket, kein verifizierter Image-Build

`docker compose config` endet mit Exit-Code `0`; der Host-Port ist ausschließlich `127.0.0.1:8443`. Ein Docker-Image-Build wurde **nicht verifiziert**, weil in dieser Umgebung kein Docker-Socket verfügbar ist. `docker compose up --build -d` ist damit nicht geprüft; die Compose-Konfiguration ist kein Nachweis für einen lauffähigen Container oder ein Deployment.

## 8. SQLite single writer

SQLite ist auf einen zentralen Writer ausgelegt. Es gibt keinen externen Broker; Queue-Tiefe (`20000`), Batchgröße (`200`), Ratenlimit (`600/min`), Retry-Verzögerung (`30 s`) und drei Versuche vor der Dead Letter Queue sind die dokumentierten Grenzen. Bei Rückstau kann `QueueFullError` auftreten; nach drei Fehlversuchen verbleibt das Ereignis in der DLQ und wird nicht automatisch nachgestellt. Keine Produktionslastannahme oder Scalability-Zusage aus der lokalen Erprobung ableiten.

## 9. Keine externen Integrationen verifiziert

- Keine Verbindung zu `SecurityOps Platform`: keine DB-Links, keine API-Integration. Quelltextsuche in `*.py` ohne Treffer für `SecurityOps-Platform`/`securityops.platform`. Der GitHub-Remote aus Abschnitt 3 ist reine Quellcode-Verwaltung.
- P30 und P31 enthalten keine Netzwerk-Clients (`requests`, `httpx`, `urllib`, `socket`, `aiohttp`). P30: sechs harte Flags, lokale deterministische KI mit Injection-Audit, keine HR-/Kosten-Feeds, keine automatischen Personal-/Sanktionsentscheidungen. P31: sechs harte Flags, Connectoren `prepared_unverified`, keine Live-Feeds, keine externe KI, keine automatische Attribution, `credential_ref=[REDACTED]`.
- P25 (BC/DR) ohne Produktiv-Restore, P26 (Awareness) ohne externe Kommunikation, P27 (Patch Operations) ohne echtes Deployment; keine externen Backups.
- Keine integrierte TLS-Terminierung; Reverse Proxy erforderlich. `X-Forwarded-For` wird nicht vertraut; Audit-IPs stammen aus der direkten Verbindung.
- Die Browserprüfungen liefen isoliert auf Ports 8445/8448; P30/P31 jeweils 24/24 Views, 0 Konsolenfehler, 0 Anfragen mit 4xx/5xx. Das ist keine Produktivprüfung.

## 10. Leistungsaussagen sind begrenzt

Kleine lokale Messung (isoliertes `SOC_DATA_DIR`, FastAPI-TestClient, 100 sequenzielle GETs je Pfad, Admin-Login):

| Pfad | Fehler | req/s | Ø ms | p95 ms | max ms |
|---|---:|---:|---:|---:|---:|
| `/api/health` | 0 | 48,1 | 20,81 | 12,22 | 1241,18 |
| `/api/system/health` | 0 | 6,0 | 165,41 | 219,87 | 320,01 |
| `/api/global-threat-intelligence/overview` | 0 | 8,7 | 114,35 | 164,93 | 246,64 |

Der hohe `max`-Wert bei `/api/health` ist der Kaltstart der ersten Anfrage; p95 liegt bei 12,22 ms. Dies ist **kein Produktiv-Benchmark** und keine SLA-Grundlage. Historische Phase-4-Werte (300 REST-Requests → 68,1/s; 2000 Ereignisse eingereiht → 137,1/s, verarbeitet → 988,3/s) stehen in `docs/SIEM-PHASE4-AUDIT.md` und sind ebenfalls keine Zusage.

## 11. Bewertung

Diese Punkte sind die Grundlage für die Einstufung in `P32_PRODUCTION_READINESS.md`: **nicht produktionsreif**, mit Einschränkungen geeignet für lokale Weiterentwicklung. Es gibt keine erfundenen SLAs, keine bestätigten Deployment-Erfolge und keine behaupteten Integrationen.
