# P18 – EASM-Grenzen und Datenvertrauen

- Ausgehende Scans sind dauerhaft deaktiviert (`ASSET_OUTBOUND_ALLOWED = False`).
- Quellen sind vorbereitete Metadaten ohne aktive Verbindung; `verified=0`, `enabled=0`.
- Importierte Funde sind nicht vertrauenswürdig und bleiben `verified=0`, auch nach Übernahme in die CMDB.
- Aus vorhandenen SOC-Tabellen synchronisierte Assets sind `verified=1`, weil ihre Herkunft lokal und prüfbar ist.
- Exposures tragen ihre echte Quelle: vulnerabilities, network_connections, events oder untrusted_import.
- Fehlende IP, Owner, Umgebung, Relationen oder Risikoprofile werden als Coverage Gaps ausgewiesen.
- Es werden keine externen IPs gescannt, keine DNS-Anfragen ausgelöst und keine Ports geprüft.
