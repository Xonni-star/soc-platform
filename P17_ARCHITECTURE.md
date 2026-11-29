# P17 – Architektur

```
UI (20 Views, data-frn)
   ↓ JWT
Router /api/forensics (security.require, Pydantic strict)
   ↓
Service soc/forensics.py
   ↓ nutzt
db.py Schema 17 · events/alerts/incidents/audit_log · p16_generated_events
config.FORENSICS_DIR · zentrales audit_log · bridge
```

## Wiederverwendung
- Keine neuen Eventquellen und keine zweite Incident-Verwaltung.
- Keine KI-Entscheidungen: alle Analysen sind deterministische, nachvollziehbare Regeln.
- Dateien werden nie ausgeführt; MIME-Typ wird aus Magic Bytes und Endung bestimmt.
- Pfad-Traversal wird durch Path(...).name und generierte UID-Namen verhindert.
- Kein Zugriff außerhalb von config.FORENSICS_DIR; _load_bytes verifiziert den Pfad.

## Grenzen
- Keine Disk-Imaging-, Memory- oder Live-Response-Funktionen; keine externen Forensik-Tools.
- Keine Schadprogramm-Ausführung und kein Reverse Engineering.
- Externe Aufbewahrungssysteme sind nicht angebunden; Verfügbarkeit hängt an SOC_DATA_DIR.
