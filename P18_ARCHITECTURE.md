# P18 – Architektur

```
UI (20 Views, data-ass)
   ↓ JWT
Router /api/assets (security.require, Pydantic strict)
   ↓
Service soc/asset_intel.py
   ↓ nutzt
db.py Schema 18 · assets/vulnerabilities/network_connections/events/asset_risk_profiles
p18_* CMDB/EASM-Tabellen · zentrales audit_log
```

## Wiederverwendung und Grenzen
- Keine zweiten Asset-, Schwachstellen- oder Risikomodelle; bestehende P4/P8/P11-Tabellen werden gelesen.
- Keine KI-Entscheidungen und keine automatischen produktiven Änderungen.
- Kein ausgehender Netzwerkzugriff: `ASSET_OUTBOUND_ALLOWED = False`.
- Externe Connectoren sind nur vorbereitet (`enabled=0`, `verified=0`) und nicht angebunden.
- Importe sind nicht vertrauenswürdig: Schema-Validierung, IP-Prüfung, Mengenbegrenzung,
  keine Codeausführung, keine Pfadübernahme.
- Unbekannte Werte werden explizit als `unbekannt`/`unverified` angezeigt.
