# PR: Eigenständiges SOC Command Center

## Ziel

Ein vollständig unabhängiges SOC mit SIEM-/SOAR-Grundfunktionen, Incident-Workflow, Threat Intelligence, Network-/Endpoint-/Vulnerability-Ansichten, Analytics, Exporten und Dark-Mode-SPA. Keine Verbindung zu `SecurityOps-Platform` oder anderen Produktivdiensten.

## Änderungen

- Backend: FastAPI mit SQLite/WAL, RBAC, MFA/TOTP, PBKDF2, JWT-Sessions, Audit-Log und verschlüsselten Secrets.
- Pipeline: HTTP-/Token-Ingest, optionaler Syslog-UDP-Listener, Normalisierung, Erkennung, Korrelation, Incidents und SOAR-Freigabepflicht.
- APIs: Auth, Events, Alerts, Incidents, Intel, Network, Endpoints, Vulnerabilities, SOAR, Analytics, Reports, Admin.
- UI: responsive Vanilla-JS-SPA ohne CDN-Abhängigkeiten, Live-WebSocket, Filter, Modale, Charts, PDF/CSV-Downloads.
- Tests: Backend-, API-, RBAC-, Pipeline- und Regressionsprüfungen mit isoliertem `SOC_DATA_DIR`.
- Betrieb: Dockerfile, Compose (nur `127.0.0.1:8443`), `.env.example`, README und ADRs.

## Verifikation

- `.venv/bin/python -m py_compile $(find soc -name '*.py' -type f)` – erfolgreich.
- `esprima.parseScript()` für `static/js/app.js` und `static/js/charts.js` – erfolgreich.
- `.venv/bin/pytest -q` – 24 bestanden.
- API-Smoke-Test: Login, alle Kern-GET-Endpunkte, CSV/PDF-Exporte, WebSocket-Verbindung – erfolgreich.
- Browser-Smoke-Test: alle Views, Filter, Modale, Downloads, Konsole ohne App-Fehler – erfolgreich.
- Responsive-Prüfung mit 390px-Viewport: kein horizontaler Überlauf, Sidebar ausgeblendet, Menü-Button funktionsfähig.
- Finales Read-only-Audit: keine offenen P0/P1; drei Befunde (Demo-Rohdaten-Clear, per-User-Lesestatus, 404 bei unbekannten Quellen) behoben und regressiv getestet.

## Review-Hinweise

- Kritische SOAR-Aktionen bleiben `pending_approval` und führen zu keiner destruktiven Aktion.
- Demo-Daten sind immer `is_demo=1` / `DEMO-FEED`; Standardfilter zeigt nur Live-Daten.
- Nicht konfigurierte Quellen werden als `not_configured` ausgewiesen.
- Secrets und Laufzeitdaten sind via `.gitignore` und `.dockerignore` ausgeschlossen.

## Status

Lokaler Feature-Branch: `feature/soc-platform`. Ein Remote und `gh` sind in dieser Umgebung nicht verfügbar; daher wurde kein GitHub-PR angelegt. Diese Datei dient als PR-Vorlage und Review-Grundlage. Kein Merge ohne Review.
