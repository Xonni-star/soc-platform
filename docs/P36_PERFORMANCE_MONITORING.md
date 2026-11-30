# P36 – Performance- und Monitoring-Dokumentation

## 1. Ziel und Abgrenzung

P36 ergänzt eine **reproduzierbare, ehrliche Laufzeitmessung** und eine
SLO-Bewertung auf Basis real verarbeiteter Requests. Es wird bewusst **kein**
neuer paralleler Monitoring-Stack eingeführt: bestehende Module
(`health.snapshot()`, `worker.status()`, `siem_metrics.metrics()`) bleiben die
Quelle für Systemzustand, Queue und Pipeline.

Es gibt keine Produktions-SLA-Zusage, keinen verteilten Trace, keine
Persistenz von Messwerten und keinen Prometheus-Export.

## 2. Aufbau

### 2.1 `soc/performance_monitoring.py`

- Thread-sicherer Ringpuffer, prozesslokal, begrenzt auf
  `SOC_PERF_SAMPLE_LIMIT` (Standard 2000) Samples.
- `record(method, path, status, duration_ms)` wird von einer FastAPI-Middleware
  in `soc/app.py` nach jedem tatsächlich bearbeiteten HTTP-Request aufgerufen.
  Bei einer Ausnahme wird Status 500 mit der bis dahin gemessenen Dauer
  erfasst, danach wird die Ausnahme unverändert weitergegeben.
- `normalize_path()` entfernt Query-Parameter und ersetzt numerische IDs sowie
  UUIDs durch `:id`. Damit landen keine Token, Suchbegriffe oder
  Benutzerdaten in den Metriken.
- `summary(window_seconds=300)` liefert Anzahl, echtes Zeitfenster,
  p50/p95/p99 (linear interpoliert, Methode im Ergebnis benannt), min/max/mean,
  4xx/5xx-Raten, Requests pro Minute (mit Angabe der Berechnungsbasis) und
  Aggregation je Endpunkt. Leere Fenster haben `data_available: false` und
  eine ausdrückliche Meldung – keine erfundenen Nullwerte.
- `slo_status()` bewertet fünf Ziele:

  | Ziel | Schwelle | Datenquelle |
  |---|---|---|
  | `api_p95_latency_ms` | ≤ 500 ms | gemessene Request-Dauer |
  | `api_5xx_rate_percent` | ≤ 1 % | gemessene Statuscodes |
  | `database_connected` | `connected` | `health.snapshot()` |
  | `worker_alive` | `alive` | `health.snapshot()` |
  | `queue_utilization_percent` | ≤ 80 % | `worker.status()` via health |

  Requestsbasierte Ziele benötigen mindestens 20 Samples; darunter bleibt der
  Status `insufficient_data` statt fälschlich `met`.

### 2.2 API

| Route | Berechtigung | Inhalt |
|---|---|---|
| `GET /api/monitoring/performance` | `analytics.view` | Request-Metriken der letzten 300 s |
| `GET /api/monitoring/slo` | `system.view` | fünf SLO-Prüfungen mit Status und Basis |
| `GET /api/monitoring/snapshot` | `system.view` | Metriken + SLO + Health + Worker + Grenzen |

Die Antworten enthalten `scope`/`limits`-Felder, die den Geltungsbereich
explizit machen.

## 3. Reproduzierbare Messung

`tools/performance_probe.py` startet einen isolierten `SOC_DATA_DIR`, loggt
einen lokalen Admin ein und ruft vier reale Endpunkte je N-mal auf:

```bash
PYTHONPATH=. python tools/performance_probe.py --requests 200
```

Das Ergebnis wird nach `docs/P36_PERFORMANCE_RESULTS.json` geschrieben. Es
enthält Python-/Plattform-Metadaten, Zeitfenster, Durchsatz, Perzentile,
Fehlerzahl und die SLO-Auswertung dieses konkreten Laufs. Es werden keine
Tokens gespeichert.

## 4. Tests

`tests/test_p36_performance_monitoring.py` (Marker `phase36`) prüft gegen die
echte App:

- echte HTTP-Requests werden mit Dauer > 0 und korrektem Status erfasst;
- Perzentile auf bekannten Werten (p50 20,0 / p95 29,0 / p99 29,8 ms);
- Pfadnormalisierung entfernt Query-Parameter und IDs;
- der Puffer bleibt bei `SAMPLE_LIMIT` stehen;
- leere Stichproben sind `insufficient_data`, keine Erfolgsmeldung;
- gemessene langsame 5xx-Requests führen zu `violated`;
- die drei API-Routen spiegeln echte Werte und erzwingen Auth/RBAC.

Es gibt keine Skip-/xfail-Markierungen und keine gemockten Messwerte.

## 5. Grenzen

- In-Process, eine Instanz, begrenzter Ringpuffer; kein verteilter Trace.
- Kein Prometheus/OpenMetrics-Export, keine Alert-Benachrichtigung in P36.
- Die Werte gelten nur für die jeweilige Umgebung (hier: Linux/aarch64,
  Python 3.11.2, TestClient); kein Produktions-Benchmark.
- SLO-Schwellen sind lokale Ziele, keine vertraglichen SLAs.
- Keine externen Feeds, keine Produktivdatenbank, kein Deployment.
