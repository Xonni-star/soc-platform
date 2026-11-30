# P35 – Frontend-E2E-Dokumentation

## 1. Warum E2E statt DOM-Stub

Die vorhandenen pytest-Tests prüfen die API und einzelne Frontend-Hilfsfunktionen,
aber nicht, ob der echte Browser die Oberfläche korrekt aufbaut. P35 startet
deshalb einen echten Chromium-Prozess und die echte FastAPI-Anwendung in
getrennten Prozessen. Alle Prüfungen lesen den Zustand des Browsers über das
Chrome DevTools Protocol (CDP).

## 2. Umgebung und Ersatz für Playwright

| Komponente | Feststellung |
|---|---|
| Playwright / Selenium | nicht installiert |
| Node / npm | nicht vorhanden |
| Python `websockets` | 17.4 – als CDP-Client verwendet |
| Chromium | `/usr/bin/chromium`, 156.0.8078.108 |
| Google Chrome | `/usr/bin/google-chrome`, 158.0.8127.88 (alternativ nutzbar) |
| Firefox | 153.8.0esr (nicht Gegenstand dieser Phase) |

`tests/e2e_cdp.py` ist damit ein **CDP-Harness als gleichwertiger Ersatz** für
Playwright, kein Playwright-Test. Das wird in Berichten ausdrücklich benannt;
es wird kein Playwright-Ergebnis behauptet.

Die Reihenfolge der Browser-Suche ist `SOC_E2E_BROWSER`, `google-chrome`,
`chromium`, `chromium-browser`, `chrome`. Fehlt ein Browser, bricht der Test
mit einer klaren Fehlermeldung ab – es gibt bewusst keinen Skip und kein xfail.

## 3. Isolierung

- Der uvicorn-Prozess läuft mit `SOC_DATA_DIR=<temp>/soc-p35-e2e-*/data`,
  eigenem Admin-Passwort, eigenem JWT-Secret und deaktivierten externen
  KI-/Syslog-Pfaden. Die Produktivdatenbank wird nicht berührt.
- Der Browser läuft mit einem eigenen `--user-data-dir` im selben temporären
  Verzeichnis; `--headless=new`, `--no-sandbox`, `--disable-dev-shm-usage`.
- Vor jedem Test wird `localStorage` gelöscht und die Seite neu geladen, damit
  kein Test den nächsten über ein altes Token automatisch anmeldet.
- Alle Logs und Screenshots liegen unter `/tmp/opencode/p35-evidence` bzw. im
  temporären Datenverzeichnis, nicht im Repository.

## 4. CDP-Befehle und Belege

Verwendet werden `Page.enable`, `Runtime.enable`, `Network.enable`,
`Page.navigate`, `Runtime.evaluate`, `Network.webSocketCreated`,
`Network.webSocketFrameSent`, `Emulation.setDeviceMetricsOverride` und
`Page.captureScreenshot`. Der WebSocket-Test legt damit real nach, dass die
Oberfläche `ws://127.0.0.1:<port>/ws/live` öffnet und als erste Nachricht
`{"type":"auth","token":…}` sendet; der Token muss mit dem aus `localStorage`
identisch sein.

## 5. Testfälle (`tests/test_p35_frontend_e2e.py`)

| Test | Was geprüft wird |
|---|---|
| `test_login_screen_is_real_and_rejects_wrong_password` | Login-Sichtbarkeit, falsches Passwort erzeugt Fehlermeldung, kein Token, keine Shell |
| `test_login_creates_session_in_real_browser` | echtes `requestSubmit()`, Token in `localStorage`, Benutzername gesetzt, Shell sichtbar |
| `test_navigation_changes_view_breadcrumb_and_active_link` | Klick auf `nav a[data-view="alarms"]`, Hash, Titel, aktiver Link, gerendertes `#main` |
| `test_dashboard_renders_data_from_the_api` | Dashboard-Inhalt aus der echten API (`SOC Lagebild`, KPIs, Quellenstatus) |
| `test_live_websocket_connects_and_authenticates` | CDP-Netzwerk-Event für `/ws/live`, Auth-Frame mit dem echten Token, DOM-Indikator „verbunden“ |
| `test_logout_clears_token_and_returns_to_login` | `#logout-btn`, Token gelöscht, Login sichtbar, Passwortfeld leer |
| `test_layout_has_no_horizontal_overflow_on_desktop_and_mobile` | 390×844 und 1280×800 ohne horizontalen Überlauf, echte Screenshots |

Verwendete stabile Selektoren: `#login-screen`, `#login-form`, `#login-user`,
`#login-pass`, `#login-mfa`, `#login-recovery`, `#login-error`, `#app-shell`,
`nav a[data-view]`, `#main`, `#user-name`, `#live-socket-text`, `#logout-btn`.

## 6. CI-Einbindung

`.github/workflows/ci.yml` prüft im `tests`-Job vor pytest explizit, dass ein
Chrome/Chromium vorhanden ist, und bricht ohne Browser ab. Es gibt keine
Marker-basierte Ausblendung der E2E-Tests: `@pytest.mark.e2e` dient nur der
gezielten Ausführung (`pytest -m e2e`) und ist in `pytest.ini` registriert.

## 7. Grenzen

- Es gibt keine visuelle Regression gegen Referenzbilder; Screenshots sind
  Belege der tatsächlich gerenderten Seite, keine Bildvergleichsbasis.
- Nur Chromium wird geprüft; Firefox und WebKit bleiben ungeprüft.
- Keine externen Live-Feeds, Signaturen, MFA-Geräte oder Produktivkonten.
- Kein Accessibility-Audit, keine Performance-Messung (P36) und kein
  Security-Scan (P37) in dieser Phase.
- Die E2E-Suite nutzt Demo-/Testdaten im isolierten Verzeichnis; Aussagen über
  Produktivdaten oder ein Deployment werden nicht getroffen.
