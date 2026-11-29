# ADR-007: SSRF-Schutz für externe Integrationen

- Datum: 2026-11-28
- Status: Akzeptiert

## Kontext

Threat-Intel-Integrationen akzeptieren vom Benutzer konfigurierte URLs. Ohne Prüfung könnten Anfragen an lokale Dienste, Metadata-Endpunkte oder private Netze gestellt werden.

## Entscheidung

`soc/integrations.py` validiert URLs vor jedem Request: nur HTTP(S), keine eingebetteten Zugangsdaten, keine lokalen/Metadata-Hosts, keine unzulässigen Adressklassen. Private Ziele sind nur mit explizit gesetztem `SOC_INTEGRATION_ALLOW_PRIVATE=1` erlaubt. Die Prüfung gilt für Testverbindungen und Feed-Syncs.

## Konsequenzen

- SSRF gegen Loopback, Link-Local und Cloud-Metadata wird verhindert.
- Interne Labore können bewusst und dokumentiert freigeschaltet werden.
- DNS-Auflösung ist Teil der Validierung; Hostnamen müssen erreichbar sein.
