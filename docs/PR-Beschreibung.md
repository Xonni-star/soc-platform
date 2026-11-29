# PR: Phase 4 – Echtes SIEM-Core

Basis: `feature/soc-phase3-iam` (`75d8e29`)
Review-Branch: `feature/soc-phase4-siem` (lokal, nicht gepusht)
Datum: 2026-11-29

## Ziel

Vollständige SIEM-Verarbeitung echter Security Events: Ingestion → Validierung → Rohspeicherung → Normalisierung → Enrichment → Kategorisierung → Korrelation → Detection Rules → Alerts → Suche/Analyse. Keine Demo-Erkenntnisse, keine erfundenen Integrationen oder Kennzahlen, keine Verbindung zu `SecurityOps-Platform` oder anderen Produktivdiensten. Die bestehende SQLite-Architektur wird beibehalten; Retry, DLQ und Rückstau werden lokal umgesetzt.

## Änderungen

### Backend

- `soc/config.py`: konfigurierbare Payload-/Batch-/Queue-Grenzen, Ratenlimit, Syslog TCP/TLS, externe Anreicherung mit Timeout/Allowlist, Korrelationsintervall.
- `soc/db.py`: Schema v4 mit `ingest_endpoints`, `ingest_tokens`, `source_credentials`, `raw_events`, `event_enrichments`, `correlation_results`, `detection_rules`, `detection_rule_history`, `rule_executions` und erweiterten Alert-Spalten; idempotente Migration, Zeit-/Dedup-Indizes.
- `soc/normalization.py`: JSON, CEF, LEEF, RFC 5424, RFC 3164, Windows Event JSON/XML und Klartext → flache Felder plus ECS/OCSF; Original unverändert in `raw`/`event.original`.
- `soc/enrichment.py`: lokale Anreicherung standardmäßig, externe HTTPS-Abfragen nur mit Allowlist, Timeout, Größenlimit, ohne Redirect und ohne Codeausführung; getrennte Speicherung.
- `soc/rules.py`: strikte Validierung von Detection Rules als Daten, SIGMA-Teilmenge, Versionshistorie; kein `eval`/`exec` und keine dynamischen SQL-Bezeichner.
- `soc/detection.py`: Regelauswertung, fünf Korrelationsszenarien mit Fenstern/Schwellen/Ausnahmen/MITRE, Alert-Dedup und Priorisierung.
- `soc/worker.py`: SQLite-Queue mit Retry/DLQ/Idempotenz, Batchverarbeitung, Syslog UDP/TCP/TLS, Heartbeat und Pipeline-Ausführung.
- `soc/siem_metrics.py`: echte Events/s, Events heute, Severity-/Typ-/Quellenverteilungen, Latenz, Queue-Auslastung, fehlgeschlagene Events und fehlende Quellen.
- Neue Router: `soc/routers/siem.py` (Explorer, Korrelation, Queue/DLQ/Retry, Metriken, Ingestion-Admin) und `soc/routers/rules.py` (CRUD, SIGMA, Dry-Run, Status, Historie).
- Erweitert: `soc/routers/events.py` (Token-Hashes, Dedup, Größen-/Ratenlimit, Fehlerisolation), `soc/routers/alerts.py` (Gruppierung, Suppression, False Positive, Eskalation), `soc/health.py` (echte Queue-/Quellensignale), `soc/app.py` (Router-Registrierung).

### Frontend

- Neue Views `Korrelation` und `Event-Queue` in Navigation und SPA.
- SIEM Event Explorer mit Volltext, Severity/Typ/IP/User/Host/Quelle/Zeitraum, Sortierung, Demo-Filter und Cursor-Pagination.
- Event-Detailmodal mit Original, normalisierter ECS/OCSF-Sicht, Enrichment, verwandten Events und Korrelationen.
- Rules-Ansicht mit Detection-Rule-Tabelle, SIGMA-Import, Neu/Crud, Status, Dry-Run und Historie.
- Alarmzentrale mit Dedup-/Gruppierungsanzeige und Aktionen für Suppression, Eskalation und False Positive.
- Robuster API-Fehlertext und Validierung der Suppressions-Eingabe in `static/js/app.js`.

### Tests und Doku

- `tests/test_phase4.py`: Ingestion/Token/Validierung, Formate mit unverändertem Original, Storage/Explorer, Korrelation inkl. Dedup, Rules/SIGMA/Historie ohne Codeausführung, Alert-Lifecycle/RBAC, Queue/DLQ/Retry/Metriken/Health und echte Lastmessung. Testdaten sind eindeutig markiert.
- `docs/SIEM-PHASE4-AUDIT.md`: Architektur, Pipeline, Formate, Schema, Explorer, Korrelation, Rules, Alerts, Queue, Sicherheit, gemessene Last, offene Punkte und Anleitung für die erste Test-Datenquelle.
- `README.md`, `docs/ABSCHLUSSBERICHT.md`: aktualisiert um Phase 3/4, aktuelle Zahlen und Betriebskonfiguration.

## Verifikation

- `.venv/bin/python -m py_compile soc/*.py soc/routers/*.py tests/*.py` – erfolgreich.
- `esprima.parseScript()` für alle Dateien in `static/js/` – erfolgreich.
- `.venv/bin/python -m pytest -q` – **56 bestanden**, 1 Starlette/httpx-Deprecation-Warning.
- Browser-Smoke (isoliertes `SOC_DATA_DIR`, Loopback): Login, 29 Navigationseinträge inkl. `correlation`/`queue`, Explorer-Filter mit 3 Treffern, Event-Detailmodal mit drei getrennten Sichten, Korrelationslauf mit echtem Brute-Force-Treffer, Alarm-Suppression mit verifiziertem `suppressed_until`, Rule-Trockenlauf (12 geprüfte Events, 6 Treffer, keine Alarme), Queue-Ansicht; nach Reload keine App-Konsolenfehler.
- Gemessene Last: 300 REST-Ingest-Requests → 68,1/s, 0 Fehler; 2000 Ereignisse enqueued → 137,1/s, verarbeitet → 988,3/s; 2300 `processed`; Ø Latenz 7449,98 ms inkl. Queue-Wartezeit; CPU +10,67 s; RSS-Spitze 119600 KiB. Details im SIEM-Audit Abschnitt 14.

## Review-Hinweise

- Rohdaten werden nie verändert; Anreicherung, Normalisierung und Alerts liegen in getrennten Tabellen.
- Externe Anreicherung ist standardmäßig deaktiviert; HTTPS/Allowlist/Timeout sind verbindlich.
- Detection Rules und SIGMA sind Daten, keine Skripte; schreibende Aktionen sind berechtigungsgeprüft und auditiert.
- Ingest-Token werden nur als HMAC-Hash gespeichert; Quell-Credentials sind verschlüsselt und werden nie im Klartext ausgelesen.
- Die SQLite-Queue ist ein lokaler, zentraler Writer mit dokumentierten Zustellgrenzen (3 Versuche, DLQ, maximale Tiefe).
- Demo-Daten bleiben immer gekennzeichnet; Standardfilter zeigt Live-Daten.
- Kein Push, PR oder Merge ohne Review: kein Remote und kein `gh`-CLI in dieser Umgebung. Docker-Image-Build bleibt wegen fehlendem Socket-Zugriff ungeprüft; `docker compose config` ist valide.

## Status

Lokaler Review-Branch: `feature/soc-phase4-siem`, basierend auf `75d8e29`. Phase-4-Änderungen sind lokal vorbereitet; es wurden kein Push, kein GitHub-PR und kein Merge durchgeführt.
