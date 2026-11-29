# P14 – Betriebsanleitung

## Voraussetzungen

- Bestehendes SOC mit Schema v14 (`db.init_db()` läuft beim Start).
- Konfiguration optional via Umgebungsvariablen:

  | Variable | Default | Bedeutung |
  | --- | --- | --- |
  | `SOC_COMMAND_WALL_MAX_ITEMS` | 500 | Obergrenze Wall-Zeilen |
  | `SOC_COMMAND_WALL_DEFAULT_LIMIT` | 50 | Standardseite |
  | `SOC_COMMAND_WALL_STREAM_LIMIT` | 100 | Max. gebündelte Stream-Einträge |
  | `SOC_COMMAND_SNAPSHOT_CACHE` | 3 | Sekunden Cache für Health/Integrationen |
  | `SOC_COMMAND_ANALYTICS_MAX_DAYS` | 90 | Max. Analysezeitraum |
  | `SOC_COMMAND_SHIFT_PLAN_MAX_DAYS` | 90 | Max. Schichtplanungsvorlauf |

- Rechte werden wie bisher über Rollen vergeben; P14-Rechte sind in
  `soc/iam_catalog.py` definiert.

## Tägliche Nutzung

1. **Command Dashboard**: aktuelle Lage, echte Kennzahlen und Hinweise auf
   fehlende Daten. „Lage setzen“ benötigt `command_center.manage` und eine
   Begründung.
2. **Live Operations Wall**: Filter nach Typ, Schwere und Text; „Weiter“/
   „Zurück“ blättern serverseitig. „Vollbild“ nutzt den Browser-Vollbildmodus;
   falls nicht verfügbar, bleibt die kompakte Seitenansicht aktiv. Bei
   getrenntem WebSocket zeigt die Wall den Reconnect-Status und lädt nach
   Wiederverbindung automatisch neu.
3. **Analysten & Teams**: Status/Verfügbarkeit nur für aktive SOC-Benutzer
   pflegen; Auslastung kommt aus echten Incidents und Aufgaben.
4. **Einsatzplanung**: Aufgaben mit Abhängigkeiten anlegen; eine Aufgabe lässt
   sich erst abschließen, wenn alle Voraussetzungen erledigt sind. Schichten
   und Übergaben werden mit Zeitfenster und Besetzung erfasst.
5. **Incident Coordination**: für einen bestehenden Incident Kommandorollen
   besetzen; freie Rollen werden angezeigt.
6. **Eskalationsmanagement**: neue Regeln zuerst „Regel prüfen“ (Simulation
   speichert nichts), dann anlegen. Zyklische Ketten und doppelte
   Zielkombinationen werden abgelehnt.
7. **Infrastrukturübersicht**: zeigt Health-Befunde und nur verifizierte
   Integrationen. Nicht verbundene Systeme erscheinen als unbekannt.
8. **Operations Analytics**: MTTD/MTTA/MTTR/MTR werden nur berechnet, wenn
   belastbare Zeitpunkte vorhanden sind; sonst „unbekannt“ mit Grund.
9. **Benachrichtigungen**: Rollenrouten konfigurieren oder gezielt an einen
   Benutzer senden. Kanäle sind `in_app` und `email`.
10. **Einstellungen**: nur die vier freigegebenen Schwellenwerte ändern; jede
    Änderung landet im Audit.

## Wartung und Fehleranalyse

- Audit: alle Aktionen im zentralen `audit_log` prüfen
  (`action LIKE 'command_%'`, `escalation_rule_%`, `shift_%`, `operation_task_%`).
- Wall veraltet: `stale=true` bedeutet, dass innerhalb von fünf Minuten kein
  Signal eingegangen ist – die angezeigten Daten sind weiterhin echt, aber
  nicht mehr aktuell.
- WS getrennt: `/ws/live` wird automatisch erneut verbunden; die Achse
  „Live verbunden / Wiederverbindung läuft“ in der Wall zeigt den Status.
- Keine Daten: Nullwerte sind echte Werte. Es gibt keine Demo-Seeds für P14.
- Fehler in einer Ansicht: Lade-/Fehlerzustand bleibt auf die jeweilige
  Ansicht begrenzt; andere Module bleiben bedienbar.

## Nicht erlaubt

- Keine Daten oder Konfiguration aus `SecurityOps-Platform` übernehmen.
- Keine erfundenen Live-Zahlen, KI-Ergebnisse, Provider oder Integrationen.
- Keine Mutationsaktionen ohne RBAC-Prüfung und Audit.
- Keine destruktiven Aktionen auf produktiven Systemen ohne Review.
