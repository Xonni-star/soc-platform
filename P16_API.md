# P16 – API

Alle Endpunkte liegen unter `/api/range` und benötigen einen gültigen JWT.
Lesezugriffe verlangen `range.view`, schreibende Zugriffe eine eigene
Berechtigung. Alle Eingabemodelle verwenden `extra="forbid"`. Fehler werden als
`404` (nicht gefunden) oder `400` (ungültige/isolation verletzt) zurückgegeben.

| Methode | Pfad | Berechtigung | Funktion |
|---|---|---|---|
| GET | `/overview` | `range.view` | Kennzahlen, Isolation, Zeitfenster |
| GET | `/scenarios` | `range.view` | freigegebene Szenarien |
| GET | `/rules` | `range.view` | Simulationsregeln |
| GET | `/rules/history` | `range.view` | Regeländerungen |
| PATCH | `/rules/{rule_id}` | `range.rule.manage` | Regel aktivieren/deaktivieren (mit Begründung) |
| GET | `/runs` | `range.view` | Läufe filtern nach Status/Szenario |
| POST | `/runs` | `range.simulate` | autorisierten Lauf starten |
| GET | `/runs/{run_uid}` | `range.view` | Lauf mit Events, Ground Truth, Detections, Validierung, Metriken |
| POST | `/runs/{run_uid}/cancel` | `range.cancel` | Abbruch anfordern und auditieren |
| GET | `/runs/{run_uid}/events` | `range.view` | generierte synthetische Events |
| GET | `/runs/{run_uid}/timeline` | `range.view` | Chronologie Events/Detections |
| POST | `/runs/{run_uid}/replay` | `range.view` | schrittweise Wiedergabe gespeicherter Daten |
| GET | `/validation` | `range.view` | TP/FP/FN-Ergebnisse, optional pro Lauf |
| GET | `/metrics` | `range.view` | berechnete Kennzahlen je Lauf |
| GET | `/mitre/matrix` | `range.view` | Techniken, Erwartungen, Treffer, Lücken |
| GET | `/audit` | `range.view` | range-spezifische Auditkette |
| GET | `/reports` | `range.report.manage` | Validierungsbericht (json/csv-Formatkennzeichnung) |
| GET | `/settings` | `range.view` | Grenzwerte und Isolationsstatus |
| POST | `/settings` | `range.settings.manage` | nur `range.max_events_per_run`, `range.max_parallel_runs`, `range.retention_days` |

Beispiel Start:

```json
POST /api/range/runs
{"scenario_uid": "P16-SC-AUTH", "reason": "PHASE16-Validierung der Brute-Force-Regel"}
```

Die Antwort enthält `run_uid`, `namespace`, `seed`, `status` und die aus der
Datenbank berechnete `summary`. Es gibt bewusst **keinen** Endpunkt für echte
Angriffe, Egress, Payload-Ausführung oder SOAR-Aktivierung.

Der WebSocket-Kanal `range` wird ebenfalls gegen `range.view` geprüft.
