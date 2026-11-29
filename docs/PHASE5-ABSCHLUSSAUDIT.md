# Abschlussaudit Phase 5 – Live Monitoring & echte Datenquellen

Datum: 2026-11-29
Branch: `feature/soc-phase5-live-monitoring` (lokal, von `feature/soc-phase4-siem` / `530da7e`)
Status: implementiert, lokal getestet, nicht gepusht

## 1. Auftrag und Abgrenzung

Ziel war die vollständige Analyse, Implementierung, Verifikation und Dokumentation von Live-Monitoring und echten Datenquellen im eigenständigen SOC. Es wurde keine Verbindung zu `SecurityOps-Platform` oder fremden Systemen hergestellt. Produktivdaten unter `soc-platform/data/` wurden nicht verändert; alle Tests und Smokes nutzten isolierte `SOC_DATA_DIR`-Verzeichnisse und eindeutig markierte Testdaten.

## 2. Änderungen nach Komponenten

### Backend neu

- `soc/collectors.py`: HMAC-Hash-Secrets, kurzlebige Audience-JWTs, `cred_version`-Rotation, Nonce/Zeitfenster gegen Replay, Heartbeat, Fehlerzähler, Ratenlimit.
- `soc/wazuh.py`: Manager-Authentifizierung, API-Version, Agenten-Sync, Indexer-Alert-Pull mit `search_after`, dedup über die bestehende Pipeline, Status/Test/Sync.
- `soc/ingestion_health.py`: stabile Fingerprints, deduplizierte `health_events`, Benachrichtigungen, WS-Nachrichten, echte Prüfungen für Worker, Queue, Latenz, Fehlerrate, Quellen, Collector, Wazuh-Sync und Zertifikate.
- `soc/routers/live.py`: Live-Metriken, Infrastruktur, Health, Connections, Sources, Collectors, Agents, Wazuh, Integrationsprotokolle, Stream, CSV-Export sowie Admin- und Collector-Endpunkte.

### Backend erweitert

- `soc/config.py`: Phase-5-Umgebungsvariablen für Collector, Wazuh, Health und Live-Metriken.
- `soc/db.py`: Schema v5, neue Tabellen/Spalten/Indizes, Seeds, `log_connection()`.
- `soc/normalization.py`: Vendor-Signaturen und explicit-field parsing für pfSense, OPNsense, Fortinet, Sophos, Cisco und Palo Alto; `observer.vendor`/`observer.product`/`observer.type`.
- `soc/integrations.py`: verschlüsselte Konfigurations-Secrets, `get_config()`/`replace_config()`, SSRF-Freigabe für Wazuh.
- `soc/siem_metrics.py`: echte Events/Minute/Stunde, verarbeitet/fehlerhaft/verworfen/wartend, neue Alerts, kritische Alerts, aktive Incidents, Collector-/Agenten-/Pipeline-Status.
- `soc/worker.py`: `collector_id` durch Queue und Events, echte Quellen-/Collector-Statusupdates, periodische Health-, Wazuh- und Metrikläufe, Cleanup für neue Tabellen.
- `soc/app.py`: Live-Router registriert, Version `1.1.0`, WS-Auth unverändert als erste Nachricht, rollenbasierte Filter für `health`/`metrics`/`collector`.

### Frontend

- `static/index.html`: Navigation um Command Center, Live Monitoring, Event Stream, Ingestion Health, Collector, Agenten und Integrationsprotokolle ergänzt; alter Live-Einstieg als „Event-Livefeed“ erhalten.
- `static/js/app.js`: neue Views mit echten API-Daten, Admin-Aktionen, Collector-Secret nur einmal im Modal, Wazuh-Status/Konfiguration/Test/Sync, 7-Sekunden-Auto-Refresh mit Busy-Guard, Sichtbarkeitsprüfung und Seq-Check, WS-Nachrichtenfilter.

### Tests, Konfiguration und Doku

- `tests/test_phase5.py`: 10 neue isolierte Tests mit `PHASE5-…`-Markern und Dokumentations-IPs.
- `pytest.ini`: Marker `phase5` registriert.
- `.env.example`: Phase-5-Variablen und Syslog-TCP/TLS dokumentiert.
- `docs/PHASE5-LIVE-MONITORING.md`: Architektur, Quellen, Collector, Wazuh, Betrieb, Fehlerbehebung, nicht verifizierte Punkte.
- `docs/PHASE5-ABSCHLUSSAUDIT.md`: dieses Dokument.

## 3. Datenbankänderungen

SQLite-Schema v5, idempotent:

- neu: `collectors`, `collector_nonces`, `agents`, `connection_logs`, `health_events`
- `raw_events`/`events`: `collector_id` (mit Index); `raw_events.status` bleibt Grundlage für echte Verarbeitungszahlen
- `data_sources`: `vendor`, `product`, `connection_type`, `config_status`, `host`, `last_contact`, `error_count`, `eps`, `latency_ms`, `created_at`, `expected_interval_seconds`
- `integrations`: `last_sync`, `version`, `source_id`, `cursor`, `sync_count`
- Indizes: `idx_raw_collector`, `idx_events_collector`, `idx_health_open_fp`
- Seeds: Wazuh-Datenquelle, Wazuh-Manager-Endpoint; bestehende Seeds unverändert

## 4. Integrationen und tatsächlich geprüfte Verbindungen

| Integration | Implementiert | Gegen echtes System getestet | Bemerkung |
| --- | --- | --- | --- |
| Generischer REST-Ingest | ja (Phase 4, unverändert) | ja, lokal gegen Testinstanz | API-Key/HMAC, Payload-/Ratenlimits |
| Syslog UDP/TCP/TLS | ja (Phase 4, unverändert) | TLS/UDP nicht gegen reale Geräte getestet | Listener und Pfad in Phase 4 verifiziert |
| Collector API | ja | ja, isoliert gegen Testinstanz | Token/Heartbeat/Event/Rotation/Replay geprüft |
| Wazuh Manager API | ja | nein | HTTP-Transport gemockt, keine echten Zugangsdaten |
| Wazuh Indexer Alerts | ja | nein | `search_after`/Dedup gemockt geprüft |
| Linux/SSH/sudo | ja über Syslog/Wazuh | repräsentative Syslog-Zeile getestet | kein echter Host angebunden |
| Windows Security Event Log | ja über Wazuh/Event Forwarding | nein | kein echtes Windows-Ziel vorhanden |
| pfSense/OPNsense/Fortinet/Sophos/Cisco/Palo Alto | ja über Syslog-Signaturen | repräsentative Zeilen getestet | keine realen Firewalls vorhanden |
| Docker Build | Compose valide | nein | kein Zugriff auf Docker-Socket |

## 5. Testergebnisse

```text
.venv/bin/python -m py_compile soc/*.py soc/routers/*.py tests/test_phase5.py  # erfolgreich
.venv/bin/python -c "import esprima; esprima.parseScript(open('static/js/app.js').read())"  # SYNTAX OK
.venv/bin/python -m pytest -q                                                  # 66 passed, 1 Warning
```

Die 10 Phase-5-Tests decken Schema, CRUD/Status/Protokoll, Collector-Auth/Replay/Rotation/Spoofing, Live-Metriken/Stream/CSV/Infrastruktur, Health-Trennung, Wazuh-Logik mit gemocktem Transport, RBAC, Secret-Schutz und Last ab. Die Phase-4-Baseline (56 Tests) bleibt ohne Regression.

Browser-Smoke (isoliertes `SOC_DATA_DIR`, Loopback, Admin-Zugang): alle neuen Views mit echten Werten aus sechs markierten Collector-Ereignissen geöffnet; Infrastruktur, Health-Warnungen, Stream-Filter, Protokolle und ehrliche Leerzustände geprüft; keine App-Konsolenfehler durch die neuen Views.

## 6. Performance

- Phase-5-Collector-Last: 100/100 Events angenommen, 33,9 req/s in der letzten isolierten Messung im lokalen TestClient, alle Events durch den Worker verarbeitet und persistiert. In der Gesamtsuite wurden 16,0–38,2 req/s beobachtet; die Rate ist nicht stabil und wird nur protokolliert.
- Phase-4-Baseline: 300 REST-Requests 68,1/s, 2000 Events enqueued 137,1/s, verarbeitet 988,3/s.
- Die Werte sind nicht direkt vergleichbar: Phase 5 prüft zusätzlich Token, Nonce, Zeitfenster, Ratenlimit und Source-Binding. Die SQLite-Queue bleibt ein zentraler Writer mit dokumentierten Grenzen.

## 7. Sicherheitsfixes und Härtungen

- Nonce-Prüfung nutzt jetzt einen eindeutigen DB-Index; Replay liefert zuverlässig 400 statt stiller Akzeptanz.
- Collector darf keine fremde `source_id` spoofen; nur administrativ zugeordnete Quellen sind erlaubt.
- Secrets werden ausschließlich als HMAC-Hash gespeichert und erscheinen nicht in Audit/Connection Logs.
- Token-Rotation invalidiert alte Tokens sofort über `cred_version`; deaktivierte Collector erhalten keinen Token.
- Wazuh-Validierung nutzt weiterhin die zentrale SSRF-Prüfung; private Ziele nur mit expliziter Freigabe.
- Query-Parameter werden fest definiert und URL-kodiert; keine freien Query-Strings aus Benutzereingaben.
- Wazuh setzt `last_success` nur bei tatsächlich importierten Alerts; ohne Indexer wird kein Alert-Empfang behauptet.
- Live-Stream und CSV-Export sind berechtigungsgeprüft; der CSV-Export enthält nun auch Beschreibung und Rohdaten.
- WebSocket-Nachrichten werden nach `kind` und Berechtigung gefiltert; Token bleibt aus der URL.

## 8. Offene Punkte

- Keine echte Wazuh-, Windows-, Firewall- oder Collector-Installation gegen Produktionsziele verifiziert; Inbetriebnahme erfordert echte Zugangsdaten und einen kontrollierten Testzeitraum.
- Kein Docker-Image-Build in dieser Umgebung möglich.
- Kein Push, PR oder Merge ohne Review: kein GitHub-Remote und kein `gh`-CLI verfügbar.
- Externe TLS-Terminierung muss betriebsseitig über einen Reverse Proxy erfolgen.
- Zertifikatsüberwachung prüft nur explizit konfigurierte Pfade; ein Zertifikatsablauf wurde nicht gegen eine echte PKI simuliert.
- Die UI nutzt Inline-Styles; die CSP erlaubt weiterhin `style-src 'unsafe-inline'`, keine Inline-Skripte.

## 9. Abschluss

Phase 5 ist lokal vollständig implementiert, getestet und dokumentiert. Es bestehen keine offenen P0-/P1-Befunde aus der Phase-5-Prüfung. Nicht verifizierte externe Systeme sind in Abschnitt 4 und in `docs/PHASE5-LIVE-MONITORING.md` ausdrücklich gekennzeichnet. Der Branch bleibt zur Review lokal erhalten; es wurden keine destruktiven Änderungen an produktiven Daten vorgenommen.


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
