# PR: Phase 5 – Live Monitoring & echte Datenquellen

Basis: `feature/soc-phase4-siem` (`530da7e`)
Review-Branch: `feature/soc-phase5-live-monitoring` (lokal, nicht gepusht)
Datum: 2026-11-29

## Ziel

Vollständiges Live SOC Command Center mit echten Werten und echter Ingestion: Datenquellen-, Collector- und Agentenverwaltung, Wazuh-Connector, Firewall-/Linux-/Windows- und REST-Wege, Live Event Stream, technische Ingestion-Health und Auto-Refresh – ohne Demo-/Scheinverbindungen und ohne Verbindung zu `SecurityOps-Platform`. Alle Daten laufen durch die bestehende Phase-4-SIEM-Pipeline; es gibt keine zweite Verarbeitungskette.

## Änderungen

### Backend

- `soc/config.py`: Phase-5-Schwellen für Collector-Token/Nonce/Rate, Wazuh, Health und Live-Metriken.
- `soc/db.py`: Schema v5 mit `collectors`, `collector_nonces`, `agents`, `connection_logs`, `health_events`, `collector_id` in `raw_events`/`events`, erweiterten Quellen-/Integrationsspalten, Indizes, Seeds und `log_connection()`.
- `soc/collectors.py`: HMAC-Secret-Hash, kurzlebige audiencespezifische JWTs, Nonce/Zeitfenster gegen Replay, Heartbeat, Rotation, Deaktivierung und Ratenlimit.
- `soc/wazuh.py`: Manager-Authentifizierung, API-Version, Agenten-Sync, Indexer-Alert-Pull via `search_after`, TLS-Validierung, SSRF-Schutz und ehrlicher Status ohne Indexer-Zugangsdaten.
- `soc/ingestion_health.py`: deduplizierte technische Warnungen aus echten Signalen, Benachrichtigungen, WS-Hinweise und Auflösung – getrennt von `alerts`.
- `soc/routers/live.py`: `/api/live/*` für Metriken, Infrastruktur, Health, Connections, Sources, Collectors, Agents, Wazuh, Integration Logs, Stream und CSV-Export; `/api/admin/live/*` für Quellen/Collector/Wazuh; `/api/collectors/*` für Token/Heartbeat/Events.
- `soc/normalization.py`: pfSense, OPNsense, Fortinet, Sophos, Cisco und Palo Alto als Vendor-Signaturen mit expliziten Feldern, ohne erfundene Werte.
- `soc/worker.py`: Collector-Metriken und echte Statusupdates, periodische Health-/Wazuh-/Metrikläufe, Cleanup der neuen Tabellen.
- `soc/siem_metrics.py`: echte Events/s, /min, /h, verarbeitet/fehlerhaft/verworfen/wartend, neue/kritische Alerts, aktive Incidents,Collector-/Agenten-/Pipeline-Status.
- `soc/integrations.py`: verschlüsselte Konfigurations-Secrets und Wazuh-SSRF-Freigabe.
- `soc/app.py`: Live-Router, Version `1.1.0`, WS-Autorisierung als erste Nachricht und rollenbasierte Nachrichtenfilter.

### Frontend

- Neue Views: SOC Command Center, Live Monitoring, Event Stream, Ingestion Health, Collector, Agenten und Integrationsprotokolle; Datenquellen-View erweitert.
- Echte API-Daten, Filter, Detail-Drilldown, CSV-Export, Admin-Aktionen, Secret nur einmal im Modal, ehrliche Leerzustände.
- Zentraler 7-Sekunden-Auto-Refresh mit Sichtbarkeitsprüfung, Busy-Guard und Seq-Check; Navigation und Aktionen rechtsbasiert ausgeblendet.

### Tests und Doku

- `tests/test_phase5.py`: 10 isolierte Tests mit eindeutigen `PHASE5-…`-Markern und reservierten IPs für Schema, Quellen, Collector-Auth/Replay/Rotation, Source-Binding, Metriken/Stream/Export, Health, Wazuh (gemockt), RBAC, Secret-Schutz und Last.
- `docs/PHASE5-LIVE-MONITORING.md`: Architektur, Quellen, Collector-Installation, Wazuh, Betrieb, Fehlerbehebung und nicht verifizierte Integrationen.
- `docs/PHASE5-ABSCHLUSSAUDIT.md`, `docs/ABSCHLUSSBERICHT.md`, `README.md`, `.env.example`, `pytest.ini`: aktualisiert.

## Verifikation

- `.venv/bin/python -m py_compile soc/*.py soc/routers/*.py tests/*.py` – erfolgreich.
- `esprima.parseScript()` für `static/js/app.js` – erfolgreich.
- `.venv/bin/python -m pytest -q` – **66 bestanden**, 1 Starlette/httpx-Deprecation-Warning (Phase 4: 56).
- Browser-Smoke mit isoliertem `SOC_DATA_DIR`, Loopback und sechs eindeutig markierten Collector-Ereignissen: alle neuen Views mit echten Werten, Filter/Protokolle/Leerzustände geprüft, keine App-Konsolenfehler.
- Lastmessung: 100/100 Collector-Events angenommen, 33,9 req/s in der letzten isolierten Messung im lokalen TestClient, alle über den Worker verarbeitet und persistiert. In der Gesamtsuite schwankte die Rate zwischen 16,0 und 38,2 req/s; sie wird nur protokolliert.

## Review-Hinweise

- Kein erfundenes Live-Zahlwerk: alle Kennzahlen kommen aus `events`, `raw_events`, `worker_state`, `collectors` oder echten API-Antworten.
- Quellstatus `connected` entsteht nur aus echtem Empfang bzw. echter API-Authentifizierung; ohne Konfiguration bleibt `incomplete_config`/`no_data`.
- Collector-Secrets werden nie im Klartext gespeichert oder geloggt; Rotation invalidiert Tokens sofort.
- Wazuh ist standardmäßig deaktiviert; ohne Indexer-URL und Zugangsdaten werden keine Alerts behauptet. Der HTTP-Transport wurde nur gemockt geprüft.
- Technische Health-Warnungen liegen in `health_events` und bleiben getrennt von Security-Alerts.
- Kein Push, PR oder Merge ohne Review: kein Remote und kein `gh`-CLI in dieser Umgebung. Docker-Image-Build bleibt wegen fehlendem Socket-Zugriff ungeprüft.

## Status

Lokaler Review-Branch: `feature/soc-phase5-live-monitoring`, basierend auf `530da7e`. Es wurden kein Push, kein GitHub-PR und kein Merge durchgeführt; produktive Daten wurden nicht verändert.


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
