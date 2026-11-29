# P15 – SOC Quality Assurance & Reliability: Architektur

## Ziel und Abgrenzung

P15 ergänzt das eigenständige SOC um ein operatives Qualitäts- und Zuverlässigkeitssystem. Es nutzt ausschließlich vorhandene SOC-Datenquellen (`health_events`, `ingestion_health`, `siem_metrics`, `worker_state`, `raw_events`, `events`, `alerts`, `incidents`, `sla_tracking`, `soar_executions`, `integrations`, `risk_*`, `compliance_*`, `ai_*`, `audit_log`) und speichert nur neue operative Qualitätsdaten in eigenen Tabellen. Es besteht keine Verbindung zur SecurityOps Platform.

## Schichten

1. **Datenbank (`soc/db.py`, Schema v15)** – 12 neue `quality_*`-Tabellen, Indizes, Fremdschlüssel, `schema_meta.version = 15`.
2. **Service (`soc/quality.py`)** – Dashboard, Modulbewertung, Test-Runner, Detection Reviews, Daten-/Integrations-/SOAR-/Performance-/Sicherheitsqualität, SLO, Issues, RCA, Improvements, Changes, Reports, Settings. Zentrale Audit-Funktion `audit_change()` schreibt Actor, Aktion, Zeitpunkt, Objekt, alt/neu und Begründung in `audit_log`.
3. **API (`soc/routers/quality.py`)** – FastAPI-Router `/api/quality`; Every endpoint uses `security.require(...)`; Pydantic-Modelle mit `extra="forbid"`; Fehlercodes über `fail(...)`.
4. **Frontend (`static/index.html`, `static/js/app.js`, `static/css/soc.css`)** – Hauptnavigation `SOC QUALITY ASSURANCE` mit 17 echten Views, zentraler Klick- und Submit-Delegation, Lade-/Fehler-/Leerzuständen.
5. **Tests (`tests/test_phase15.py`)** – isoliertes `SOC_DATA_DIR`, `PHASE15-*`-Marker, echte API-Aufrufe gegen die Test-DB, keine Produktivdatenmutation.

## Test-Runner-Sicherheit

- Feste serverseitige Profile: `phase15`, `regression`, `security`, `full`. Keine freien Shell-Befehle oder benutzerdefinierten Argumente.
- `subprocess.Popen([...])` ohne `shell=True`; festes Arbeitsverzeichnis; `start_new_session=True`.
- Temporäres `SOC_DATA_DIR`; KI und externe/private Providerhart abgeschaltet; keine Secrets der laufenden Instanz.
- Zeitlimit, Output-Limit, Abbruchflag, Audit bei Start/Abbruch/Abschluss, `PHASE15-TEST-TIMEOUT` / `PHASE15-TEST-ERROR` als Marker.
- Summary wird aus echter pytest-Ausgabe geparst; keine erfundenen Testergebnisse.

## Datenfluss

UI → API (RBAC) → Service → bestehende SOC-Tabellen bzw. `quality_*`-Tabellen → `audit_log` → WebSocket-Kanal `quality` (nur kurze Signale ohne sensible Inhalte).

## KI

KI-Empfehlungen sind optional, beratend und gekennzeichnet. `quality.ai.auto_apply` bleibt dauerhaft `0`; die API lehnt eine Aktivierung ab. Es gibt keine automatischen produktiven Änderungen durch KI.

## Bekannte Grenzen

Externe Provider, echte Mail-/Cloud-Systeme oder echte KI-Provider sind nicht verifiziert. Modulwerte mit fehlender Datenbasis bleiben explizit `unbekannt`.
