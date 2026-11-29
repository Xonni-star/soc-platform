# P16 – Betriebsanleitung

## Voraussetzungen

- funktionierendes SOC mit Schema ≥ 16 (`init_db()` migriert additiv);
- Benutzer mit `range.view`; für Läufe zusätzlich `range.simulate`;
- keine externen Provider und keine KI erforderlich.

## Ablauf

1. Navigation `SOC CYBER RANGE` öffnen. Der Dashboard zeigt Isolation
   (Egress aus, destruktive Aktionen aus, simulated_only) und echte Zähler.
2. Unter `Simulation Scenarios` ein freigegebenes Szenario auswählen.
3. `Simulation starten` öffnet ein Formular; Begründung ist Pflicht.
4. Ergebnis unter `Simulation Runs`, `Ground Truth`, `Actual Detections`,
   `Validation Results`, `Detection Metrics`, `MITRE ATT&CK Matrix` und
   `Detection Gaps` prüfen.
5. `Timeline` und `Replay` dienen der schrittweisen Nachvollziehung.
6. `Range Reports` erzeugt einen Bericht aus den echten P16-Tabellen.
7. `Range Audit` zeigt die range-spezifische Kette; der zentrale
   `security_log` enthält dieselben Aktionen mit `range_*`.

## Sicherheitsregeln

- Szenarien niemals mit echten IPs, Hostnamen, Konten oder Payloads erweitern.
- Regeln dürfen nur strukturierte, von `detection._condition_matches()`
  unterstützte Bedingungen enthalten; kein Code, keine Shell-Ausdrücke.
- Isolationseinstellungen in `soc/config.py` nicht auf `True` setzen.
- Über `/api/range/settings` sind nur Zählergrenzwerte änderbar; alle
  Änderungen werden auditiert.
- Erzeugte Alerts tragen `is_demo=1` und den Namespace in `reason` und
  `correlation_id`. Sie dürfen nicht in echte Incident- oder SOAR-Workflows
  übernommen werden.
- Bei Abbruch bleibt der Teillauf mit `status=cancelled` und auditiertem
  Summary sichtbar; er wird nicht als erfolgreiche Validierung gezählt.

## Fehlerbilder

| Meldung | Ursache / Reaktion |
|---|---|
| `Range verweigert Start: egress muss deaktiviert sein` | Isolation verletzt; Konfiguration/Datenbank prüfen |
| `Simulationsszenario nicht verfügbar` | Szenario unbekannt oder deaktiviert |
| `Maximale Anzahl paralleler Simulationen erreicht` | laufende Läufe abwarten oder Grenzwert mit RBAC ändern |
| `Range-Lauf nicht gefunden` | falsche `run_uid`; keine Erfindung eines Ergebnisses |
