# P18 – Testbericht

Ausgeführt mit .venv/bin/python in isoliertem SOC_DATA_DIR:
- py_compile: erfolgreich
- esprima.parseScript(static/js/app.js): js ok
- pytest -m phase18: 17 passed
- pytest Gesamtsuite: 203 passed

Abgedeckt: Schema/Idempotenz, OpenAPI, Auth, read_only-Deny, Asset-Sync mit echten
assets-Datensätzen, CI-CRUD mit Attributhistorie, Relationen inkl. Zyklus- und
Selbstabhängigkeitsschutz, Service Map, sichere Importvalidierung, Exposures aus
vulnerabilities/events/network_connections/untrusted_import, Abgleich und Lücken,
unverifizierte Übernahme, Korrelation mit P8/P11-Daten, Änderungs- und Auditkette,
echte Downloads, Settings-Grenzen, Outbound-Sperre, strikte Modelle, 20 Frontend-Views.

Nicht verifiziert: echte externe Cloud-/Asset-APIs, DNS- oder Portscans, produktive
CMDB-Systeme. Bewusst nicht Bestandteil von P18.
