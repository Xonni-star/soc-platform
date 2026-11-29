# P17 – Testbericht

Ausgeführt mit .venv/bin/python in isoliertem SOC_DATA_DIR:
- py_compile: erfolgreich
- esprima.parseScript(static/js/app.js): js ok
- pytest -m phase17: 18 passed
- pytest Gesamtsuite: 186 passed

Abgedeckt: Schema/Idempotenz, OpenAPI, Auth, read_only-Deny, Fälle mit Incident, kanonischer Hash, Incident-Sicherung, sicherer Upload mit Pfad-Sanitizing, verified/mismatch/verify-all, alle sechs Analysetypen, echte Korrelation, Timeline, Custody, Siegel, Legal Holds, verknüpfte Alerts/Incidents, Suche, Berichte/Exporte mit Download, Settings-Grenzen, strikte Modelle, Auditketten, 20 Frontend-Views.

Nicht verifiziert: echte externe Forensik-Tools, Disk-Images, Memory-Dumps, produktive Aufbewahrungssysteme. Bewusst nicht Bestandteil von P17.
