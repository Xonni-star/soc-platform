# P16 – Detection-Validation und Kennzahlen

## Ground Truth

Vor jedem Lauf werden erwartete Detections in `p16_expected_detections`
geschrieben: Regel-ID, MITRE-Technik, Severity, Zeitfenster und Begründung.
Die Erwartungen stammen aus serverseitig definierten Szenarien und nicht aus
den späteren Ergebnissen. Damit ist verhindert, dass Metriken aus bereits
bekannten Treffern „rückwärts" konstruiert werden.

Bewusst **nicht** als Ground Truth verwendet werden `hit_count`,
`analytics.detection_rate`, `detection_coverage` oder `last_detected` aus
`risk_engine.mitre_coverage()`; letzteres wird bei einem Refresh auch ohne
echten Detectionszeitpunkt gesetzt.

## Ergebniszuordnung

| Ergebnis | Bedeutung |
|---|---|
| `true_positive` | erwartete Regel hat im Lauf tatsächlich getroffen |
| `false_negative` | erwartete Regel hat nicht getroffen (mit oder ohne deaktivierte Regel) |
| `false_positive` | Rule hat getroffen, obwohl keine Erwartung für diese Regel deklariert war |
| `true_negative` | harmloses Event ohne Erwartung und ohne Detection |

## Formeln

```
precision = TP / (TP + FP)      (null, wenn Nenner 0)
recall    = TP / (TP + FN)      (null, wenn Nenner 0)
f1        = 2 * P * R / (P + R) (null, wenn nicht berechenbar)
coverage  = TP / Anzahl erwarteter Detections
latency   = Mittelwert der gemessenen Auswertungszeit in ms
alert_success = Alerts mit alert_generated=1 / Anzahl Detections (1.0 bei 0 Detections)
```

Die Latenz wird mit `time.perf_counter()` direkt um die Auswertung der
bestehenden Bedingungslogik gemessen. Sie ist kein aus `ts` und
`detected_at` abgeleiteter Ersatzwert und liegt daher nicht künstlich bei 0.

## MITRE-Matrix und Gaps

`p16_mitre_techniques` verknüpft erwartete Detections mit Taktiken. Die Matrix
zeigt je Technik `expected`, `detected` und `missed`. Als Gap gilt eine Technik
mit mindestens einer Erwartung und ohne echten Treffer. Gaps entstehen aus
tatsächlichen `false_negative`-Ergebnissen, nicht aus erfundenen Bewertungen.

## Timeline und Replay

Die Timeline sortiert generierte Events und tatsächliche Detections nach
Zeitstempel. Der Replay nummeriert dieselben persistierten Schritte; er führt
keine Simulation erneut aus und erzeugt keine neuen Events oder Alerts.

## Grenzen der Aussagekraft

Die Kennzahlen bewerten ausschließlich die simulierten Szenarien. Sie sind
kein Nachweis für die Qualität der Detection Engine gegen reale Angreifer.
Aktuell enthalten die Szenarien keine Eventtypen ohne Erwartung, deshalb ist
`true_negative = 0`; dies wird in UI und Dokumentation nicht als Erfolg
interpretiert.
