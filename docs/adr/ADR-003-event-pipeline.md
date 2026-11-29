# ADR-003: Event-Pipeline mit zentralem Worker

- Datum: 2026-11-28
- Status: Akzeptiert

## Kontext

Ereignisse kommen aus HTTP-Ingest, optionalem Syslog-UDP und internen Heartbeats. Sie müssen normalisiert, erkannt, korreliert und live an die UI übertragen werden.

## Entscheidung

Eingehende Rohdaten werden in `raw_events` geschrieben. Ein zentraler Worker-Thread verarbeitet Batches, normalisiert sie in `events`, führt Regel-erkennung und Korrelation aus, erzeugt Alarme/Incidents, wertet SOAR-Regeln aus und veröffentlicht Live-Nachrichten über eine Async-WebSocket-Brücke.

## Konsequenzen

- Nachvollziehbare Verarbeitung mit Status `new`, `processed` und `error`.
- Quellen werden erst nach erfolgreicher Verarbeitung als `connected` markiert.
- Fehlerhafte Payloads werden einzeln isoliert, statt den gesamten Batch abzubrechen.
- Die WebSocket-Schicht bleibt von der Datenbank-/Worker-Logik entkoppelt.
