# ADR-005: Demo-Daten immer explizit kennzeichnen

- Datum: 2026-11-28
- Status: Akzeptiert

## Kontext

Zur Funktionsprüfung werden Beispieldaten benötigt. Diese dürfen nie mit echter Telemetrie verwechselt werden.

## Entscheidung

Demo-Daten werden ausschließlich über `POST /api/admin/demo/seed` erzeugt, tragen `is_demo=1` und die Quelle `DEMO-FEED`. Die Kennzeichnung wird durch die gesamte Pipeline in `raw_events`, `events`, Alarme, Incidents, Assets, Vulnerabilities und Exporte getragen. Die Standardansicht filtert auf Live-Daten (`demo=live`). `POST /api/admin/demo/clear` entfernt nur Datensätze mit `is_demo=1`.

## Konsequenzen

- Keine erfundenen Live-Daten; nicht konfigurierte Quellen bleiben `not_configured`.
- Exporte und UI zeigen `DEMODATEN` explizit an.
- Das Entfernen von Demodaten gefährdet keine echten Ereignisse.
