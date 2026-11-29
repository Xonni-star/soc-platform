# ADR-008: Loopback-Bind und Docker-Port-Mapping

- Datum: 2026-11-28
- Status: Akzeptiert

## Kontext

Auf dem Host sind bereits Nginx (80/443) und `pi-monitor` (127.0.0.1:8080) aktiv. Das SOC darf diese Dienste nicht stören.

## Entscheidung

Der Standard-Bind ist `127.0.0.1:8443`. Für Docker wird intern `SOC_HOST=0.0.0.0` gesetzt, der Composedienst veröffentlicht aber ausschließlich `127.0.0.1:8443:8443`. TLS-Terminierung bleibt einem bewusst konfigurierten Reverse Proxy überlassen.

## Konsequenzen

- Keine Kollision mit bestehenden Ports.
- Kein unbeabsichtigtes öffentliches Exposure des SOC.
- Externer Zugriff erfordert eine explizite, dokumentierte Proxy-Konfiguration.
