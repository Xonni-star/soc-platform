# P15 – Betriebs- und Benutzerhandbuch

## Navigation

`SOC QUALITY ASSURANCE` enthält 17 Bereiche: Dashboard, Modulqualität, Test Management, Test Runner, Detection Quality, Data Quality, Integration Reliability, SOAR Quality, Performance, SLA & SLO, Quality Issues, RCA, Continuous Improvement, Regression & Change, Security Quality, Quality Reports und Einstellungen.

## Typischer Ablauf

1. **Dashboard:** aktuelle Qualitätslage prüfen; `unbekannt` bedeutet fehlende Datenbasis, nicht „gesund“.
2. **Test Runner:** nur freigegebene Profile starten. Start, Abbruch und Abschluss werden auditiert. Läufe verwenden ein temporäres `SOC_DATA_DIR`.
3. **Detection Quality:** echte Alerts bewerten; Reviews verändern keine Produktivregeln.
4. **Issue → RCA → Improvement → Change:** Befund erfassen, Ursache dokumentieren, Maßnahme mit Erfolgskriterium versehen, Änderung verifizieren. Jede Stufe verlangt eine Begründung.
5. **SLO:** Ziel aus serverseitig vorgegebenen Metriken anlegen und auswerten; ohne Messwerte bleibt `data_available = 0`.
6. **Reports:** Typ, Format und Zeitraum wählen; gespeicherte Berichte sind exakt downloadbar.

## Sicherheitsregeln

- Keine freien Shell-Befehle im Runner.
- Keine KI mit produktiven Schreibrechten; `quality.ai.auto_apply` ist gesperrt.
- Read-only-Benutzer sehen Daten, können aber nichts ändern.
- Kritische Aktionen sind zusätzlich im Rollenkatalog abgesichert.

## Fehlerbehebung

| Symptom | Prüfung |
|---|---|
| Lauf status `error` | `stderr` im Detaildialog; Marker `PHASE15-TEST-ERROR` |
| Lauf status `timeout` | Marker `PHASE15-TEST-TIMEOUT`, Profil-Timeout in Einstellungen |
| Metric `unbekannt` | Datenquelle tatsächlich prüfen; nicht als OK interpretieren |
| 403 | Rolle und `quality.*`-Berechtigung prüfen |
| Download leer | Bericht erneut erzeugen; BLOB in `quality_reports` prüfen |

## Wartung

Temporäre Runner-Verzeichnisse werden nach Abschluss entfernt. Audit-Einträge bleiben zentral in `audit_log`. Die Produktivdatenbank sollte vor Schema-Updates gesichert werden.
