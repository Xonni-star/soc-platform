# P36 – Performance und Monitoring: Bericht

**Stand:** 2026-11-30 · **Branch:** `feature/p36-performance-monitoring`
**Basis:** `main` / `8da53b7` (P35 / PR #15)

## 1. Ziel und Umsetzung

P36 liefert echte Laufzeitmessungen und eine SLO-Bewertung, ohne den
bestehenden Health-/Monitoring-Stack zu duplizieren. Neu sind:

- `soc/performance_monitoring.py` – thread-sicherer, begrenzter Ringpuffer,
  Pfadnormalisierung, Perzentile, SLO-Auswertung;
- eine FastAPI-Middleware in `soc/app.py` – misst Status und Dauer jedes
  tatsächlich bearbeiteten Requests;
- `soc/routers/monitoring.py` – drei geschützte API-Routen;
- `tests/test_p36_performance_monitoring.py` – acht Tests mit Marker `phase36`;
- `tools/performance_probe.py` + `docs/P36_PERFORMANCE_RESULTS.json` – eine
  reproduzierbare echte Messung mit Metadaten;
- `docs/P36_PERFORMANCE_MONITORING.md` – Aufbau und Grenzen.

Kein bestehendes Modul wurde entfernt; `health.snapshot()`, `worker.status()`
und `siem_metrics.metrics()` bleiben unverändert die Datenquellen für
Systemzustand, Queue und Pipeline.

## 2. Echte Messung (nicht erfunden)

Befehl:

```
PYTHONPATH=. python tools/performance_probe.py --requests 200
```

Ergebnis aus `docs/P36_PERFORMANCE_RESULTS.json`:

| Kennzahl | Wert |
|---|---|
| Zeitpunkt (UTC) | 2026-11-30T03:14:13+00:00 |
| Umgebung | Python 3.11.2, Linux 6.12.115+rpt-rpi-2712-aarch64, `aarch64` |
| Version | 1.1.0 |
| Endpunkte | `/api/health/live`, `/api/system/health`, `/api/live/metrics`, `/api/analytics/overview` |
| Requests | 200 je Endpunkt, 800 insgesamt, 0 Fehler |
| Wandzeit | 185,301 s |
| Durchsatz | 4,32 Requests/s |
| p50 | 241,419 ms |
| p95 | 448,623 ms |
| p99 | 604,060 ms |
| Min / Max | aus der JSON-Datei (dort exakt dokumentiert) |
| SLO in diesem Lauf | 5 `met`, 0 `violated`, 0 `insufficient_data` |

Ausdrücklich: das ist ein **In-Process-TestClient auf einem aarch64-Rechner**,
kein Produktions-Benchmark und keine SLA-Garantie. Der p95 von 448,623 ms liegt
in diesem Lauf unter dem lokalen Ziel von 500 ms; daraus wird kein
Produktivwert abgeleitet.

## 3. SLO-Definitionen

| Ziel | Schwelle | Status bei < 20 Requests |
|---|---|---|
| `api_p95_latency_ms` | ≤ 500 ms | `insufficient_data` |
| `api_5xx_rate_percent` | ≤ 1 % | `insufficient_data` |
| `database_connected` | `connected` | sofort bewertbar (health) |
| `worker_alive` | `alive` | sofort bewertbar (health) |
| `queue_utilization_percent` | ≤ 80 % | sofort bewertbar (health) |

Jede Prüfung enthält `target`, `observed`, `status` und `basis`; die
Basis nennt die tatsächlich verwendete Datenquelle. Es gibt keine
stillschweigenden Default-Erfolge.

## 4. Testergebnisse

```
PYTHONPATH=. SOC_DATA_DIR=/tmp/opencode/p36-tests3 python -m pytest -q \
  tests/test_p36_performance_monitoring.py
8 passed, 1 warning in 8.86s
```

Die einzige Warnung ist die bekannte Starlette-/httpx-Deprecation. Keine
Skips, keine xfails, keine gemockten Messwerte.

| Test | Ergebnis | Nachweis |
|---|---|---|
| Echte HTTP-Requests gemessen | passed | 3 Requests → 3 Samples, Dauer > 0, Status 2xx |
| Perzentile/Normalisierung | passed | p50 20,0 / p95 29,0 / p99 29,8 ms, Query entfernt |
| Puffer begrenzt | passed | nach `SAMPLE_LIMIT + 50` genau `SAMPLE_LIMIT` Samples |
| Leeres Fenster | passed | `data_available: false`, `percentile([]) is None` |
| SLO ohne Samples | passed | 2 × `insufficient_data`, Health-Ziele `met` |
| SLO-Verletzung | passed | 25 langsame 5xx → p95 und 5xx-Rate `violated` |
| API-Routen + RBAC | passed | 200 mit Admin, 401 ohne gültige Credentials |
| Read-only-Berechtigung | passed | Performance 200, SLO/Snapshot 403 |

### Zwischenbefund zum ersten Gesamtlauf

Der erste vollständige Lauf mit demselben isolierten `SOC_DATA_DIR` zeigte
einen echten Fehler in `tests/test_phase11.py::test_rbac_denies_write_without_permission`:
`httpx.CookieConflict: Multiple cookies exist with name=soc_session`.

Ursache war **nicht** die Messlogik, sondern ein neuer P36-Test, der über den
session-weiten `TestClient` einen zweiten `read_only`-Benutzer anmeldete und
damit ein zusätzliches `soc_session`-Cookie im gemeinsamen Jar hinterließ.
Der bestehende Phase-11-Test konvertiert dieses Jar mit `dict(client.cookies)`
und bricht bei mehreren gleichnamigen Cookies ab.

Korrektur: Die beiden P36-Tests mit Login/Aufruf verwenden jetzt einen eigenen
`TestClient` (`with TestClient(app, base_url="https://testserver")`), sodass das
gemeinsame Cookie-Jar unverändert bleibt. Danach:

```
PYTHONPATH=. SOC_DATA_DIR=/tmp/opencode/p36-fix1 python -m pytest -q tests/test_p36_performance_monitoring.py
8 passed, 1 warning in 13.19s
```

```
PYTHONPATH=. SOC_DATA_DIR=/tmp/opencode/p36-fix2 python -m pytest -q <erste 82 Node-IDs>
82 passed, 1 warning in 99.15s
```

Keine Produktivdatenbank, kein Skip/xfail und keine Abschwächung einer
Sicherheitsprüfung; der Fehler wurde in der Testisolierung behoben.

### Zweiter Zwischenbefund zum korrigierten Gesamtlauf

Der nächste Gesamtlauf (`/tmp/opencode/p36-final2.log`) erreichte 595 passed,
scheiterte aber in `tests/test_phase5.py::test_live_metrics_stream_and_export_use_real_events`
an `infra["worker"]["alive"] is True`.

Ursache: die neuen P36-Tests hatten für die Cookie-Isolierung einen
`TestClient(app)` als Kontextmanager verwendet. Dessen Lifespan-Shutdown ruft
`worker.stop()` auf und beendete den globalen Worker-Thread, der vom
session-weiten Client beim Start der Suite gestartet worden war. Spätere
Phasentests sahen daher einen toten Worker.

Korrektur: die isolierten Clients werden ohne `with` erzeugt und nur mit
`close()` aufgeräumt. Damit wird kein Lifespan-Shutdown und kein `worker.stop()`
ausgelöst. Nachweis:

```
PYTHONPATH=. SOC_DATA_DIR=/tmp/opencode/p36-fix3 python -m pytest -q \
  tests/test_p36_performance_monitoring.py \
  tests/test_phase5.py::test_live_metrics_stream_and_export_use_real_events
9 passed, 1 warning in 10.55s
```

Auch hier wurde keine Sicherheitsprüfung abgeschwächt; die Tests sind weiterhin
echt und ohne Skip/xfail.

Vollständige Suite nach beiden Korrekturen mit isoliertem `SOC_DATA_DIR`:

```
PYTHONPATH=. SOC_DATA_DIR=/tmp/opencode/p36-final3 python -m pytest -q
596 passed, 1 warning in 698.83s (0:11:38)
SUITE_EXIT=0
```

Das sind 588 bestehende Tests plus die acht neuen P36-Tests. Die einzige
Warnung bleibt die umgebungsbedingte Starlette-Deprecation.

Der GitHub-Run dieses Branches (`46349771984`, `feature/p36-performance-monitoring`)
lief real und endete mit **`conclusion: success`**. Alle vier Jobs waren
`success`: `Statische Prüfungen`, `Vorhandene Supply-Chain-Artefakte prüfen`,
`Tests mit isoliertem SOC_DATA_DIR`, `Compose-Konfiguration und lokaler
Image-Build`. Weitere Runs oder Security-Scans werden nicht behauptet.

## 5. Ehrliche Grenzen

- Prozesslokaler Ringpuffer (Standard 2000), keine Persistenz, kein
  verteilter Trace, kein Prometheus-Export, kein Alerting in P36.
- Nur der lokale TestClient wurde gemessen; kein Lasttest gegen einen
  produktionsnahen Deployment-Stack.
- Perzentile sind linear interpoliert; die Methode steht in jedem Ergebnis.
- Keine Produktivdatenbank, keine externen Feeds, kein Deployment, keine
  Registry, keine Signaturprüfung.
- Security-Scans und Release-Freigabe folgen erst in P37.
