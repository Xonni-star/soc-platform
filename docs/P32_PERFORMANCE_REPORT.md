# P32 – Performance-Report

**Stand:** 2026-11-29 · **Branch:** `feature/p32-system-integration-production-readiness`
**Grundlage:** `/tmp/opencode/p32-staging/perf.json` und `FACTS.md`.

## 1. Einordnung der Messung

Die folgenden Werte stammen aus einer **eigenen, kleinen lokalen Messung** mit
isoliertem `SOC_DATA_DIR=/tmp/opencode/p32-perf`, FastAPI-TestClient und
erfolgreichem Admin-Login (HTTP 200). Je Pfad wurden **100 sequenzielle GETs**
ausgeführt. Es handelt sich um eine **TestClient-Messung im selben Prozess**,
nicht um einen Produktiv-Benchmark, nicht um eine Last- oder
Kapazitätsprüfung und nicht um eine SLA-Zusage. Die Zahlen dürfen nicht auf
Produktivbetrieb, mehrere Writer oder echte Netzwerkclients übertragen werden.

## 2. Messergebnisse (TestClient, 100 Anfragen je Pfad)

| Pfad | Fehler | req/s | Ø ms | p95 ms | max ms |
|---|---:|---:|---:|---:|---:|
| `/api/health` | 0 | 48,1 | 20,81 | 12,22 | 1241,18 |
| `/api/system/health` | 0 | 6,0 | 165,41 | 219,87 | 320,01 |
| `/api/global-threat-intelligence/overview` | 0 | 8,7 | 114,35 | 164,93 | 246,64 |

**Kaltstart-Hinweis:** Der Maximalwert von 1241,18 ms bei `/api/health` stammt
aus der ersten Anfrage (Kaltstart); der p95-Wert liegt bei 12,22 ms. Der
Mittelwert liegt hier über dem p95-Wert, weil der Ausreißer in den Mittelwert
eingeht. Dieser Ausreißer ist nicht als Dauerlaufzeit zu lesen.

Bei `/api/system/health` und `/api/global-threat-intelligence/overview` traten
ebenfalls 0 Fehler auf; ihre Werte liegen bei 6,0 req/s bzw. 8,7 req/s und
p95 219,87 ms bzw. 164,93 ms.

## 3. Historische Phase-4-Lastmessung (getrennt ausgewiesen)

Die folgende Messung gehört zu **P4**, nicht zur P32-Messung, und verwendet
einen anderen Aufbau (isoliertes `SOC_DATA_DIR`, Loopback, FastAPI-TestClient
mit HTTPS-Basis, Worker im selben Prozess). Quelle:
`docs/SIEM-PHASE4-AUDIT.md`, Rohwerte `/tmp/opencode/phase4-load.txt`.

| Vorgang | Ergebnis |
|---|---|
| REST-Ingest | 300/300 akzeptiert, 68,1 Requests/s, 0 Fehler (4,403 s) |
| Direktes Enqueue | 2000 Ereignisse, 137,1 Events/s (14,591 s) |
| Pipeline-Verarbeitung | 2000 Ereignisse, 988,3 Events/s (2,024 s, 11 Batches) |

Die P4-Werte und die P32-TestClient-Werte sind wegen unterschiedlicher
Pfade, Szenarien und Messpunkte **nicht direkt vergleichbar**.

## 4. Grenzen

- Es gibt keine Produktivmessung, keinen gemessenen Durchsatz unter
  Parallelität und keine belegten Antwortzeitziele.
- SQLite ist auf einen zentralen Writer ausgelegt; die Messung erfolgte ohne
  konkurrierende Schreiber.
- Die geringe Stichprobe von 100 Anfragen je Pfad erlaubt keine Ableitung von
  Spitzenlastverhalten oder Betriebsreserven.
