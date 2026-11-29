# P15 – Qualitätsmetriken und Berechnungsgrundlage

Alle Werte werden aus vorhandenen SOC-Tabellen berechnet. Fehlt eine Datenquelle, ist der Wert `None`/`unbekannt` und wird mit einer Begründung versehen. Es gibt keine erfundenen Kennzahlen.

| Bereich | Kennzahl | Quelle / Berechnung |
|---|---|---|
| Dashboard | Systemstatus, Verfügbarkeit | `health_events`, Health-Service |
| Pipeline | Events 24 h, Latenz, Queue-Auslastung | `siem_metrics`, `worker_state`, `raw_events` |
| Detection | Evals, Hits, Hit-Rate, False-Positive-Rate | `rule_executions`, `detection_rules`, `alerts.false_positive`, `quality_detection_reviews` |
| Daten | Events, unnormalisiert, unenrichiert, ungültige Events % | `raw_events`, `events`, Zeitfenster |
| Integrationen | Verfügbarkeit %, letzter Test, Alter, Fehler | `integrations`, `integration_health` |
| SOAR | Ausführungen, Status, kritisch ausstehend | `soar_executions` |
| Performance | Events/s, Events/h, Latenz, WebSocket-Clients | `siem_metrics`, Worker-/Bridge-Status |
| SLO | Beobachtung vs. Ziel, `met`, `data_available` | vorhandene Metriken im Fenster |
| Sicherheit | Audit-/Auth-Ereignisse, fehlgeschlagene Logins, MFA, kritische Rechte, KI-Injektionen | `audit_log`, Auth-Tabellen, `iam_catalog`, `ai_*` |
| Tests | Läufe, Status, Dauer, Aussage aus echter pytest-Ausgabe | `quality_test_runs` |

## Warnhinweise

- `hit_count` allein ist kein Beweis für Detection-Qualität; Reviews und FP-Flags werden einbezogen.
- `risk_engine.mitre_coverage()` kann `last_detected` bei Aktualisierung setzen; P15 verwendet es nicht als Detectionszeitpunkt.
- Weaponized Automation wird nicht zur Erzeugung von Erfolgsmeldungen verwendet.
