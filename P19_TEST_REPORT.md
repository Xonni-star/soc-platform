# P19 – Testbericht

Ausgeführt mit `.venv/bin/python` in isoliertem `SOC_DATA_DIR`:
- py_compile: erfolgreich
- `esprima.parseScript(static/js/app.js)`: js ok
- `pytest -m phase19`: 19 passed
- pytest Gesamtsuite: 222 passed

Abgedeckt: Schema 19 und Idempotenz, OpenAPI ohne P3-Verwaltungsendpunkte,
Authentifizierung aller Endpunkte, read_only-Deny, Lesezugriff auf echte P3-
Identitäten/Rollen/Berechtigungen, direkte Deny-Regeln, maskierte Sessions und
redigierte Login-/Auth-Ereignisse, Systemlinks aus lokalen IPs, unverifizierte
manuelle Links, Abhängigkeiten inkl. CMDB-Kanten und Duplikat-/Selbstschutz,
risikobasierte Findings mit Idempotenz, nachvollziehbare Snapshots, Access Reviews
ohne P3-Mutation, Empfehlungen, Metadaten-Secrets, Dormant-Auswertung, echte
Berichte/Downloads, sichere Grenzwerte, strikte Modelle, 404/400-Fehler, zentrale
und P19-Auditkette, 20 Frontend-Views.

Nicht verifiziert: externe Identity Provider, SCIM/LDAP, produktive Account-Systeme.
Diese Integrationen sind nicht Bestandteil von P19 und werden nicht vorgetäuscht.
