# P35 – Frontend-E2E: Bericht

**Stand:** 2026-11-30 · **Branch:** `feature/p35-frontend-e2e`
**Basis:** `main` / `465c7e4` (P34-Follow-up / PR #14, GitHub-Run `46341754938` erfolgreich)

## 1. Ziel

Nachweis, dass die SOC-Oberfläche im **echten Browser** gegen die **echte API**
funktioniert: Anmeldung, Shell-Aufbau, Navigation, Dashboard-Daten,
Live-WebSocket-Authentifizierung, Abmeldung und Layout bei Desktop-/Mobilbreite.
Es wird ausdrücklich kein DOM-Stub und kein Frontend-Unit-Test als E2E-Beleg
ausgegeben.

## 2. Was tatsächlich umgesetzt wurde

| Artefakt | Inhalt |
|---|---|
| `tests/e2e_cdp.py` | CDP-Harness: uvicorn-Prozess mit isoliertem `SOC_DATA_DIR`, Chromium mit Remote-Debugging, `websockets`-basierter CDP-Client, Event-Puffer, `Runtime.evaluate`, Screenshots, Cleanup |
| `tests/test_p35_frontend_e2e.py` | sieben E2E-Tests gegen den realen Browser (siehe Tabelle unten) |
| `pytest.ini` | Registrierung des Markers `e2e` (keine Ausblendung, kein Skip/Xfail) |
| `.github/workflows/ci.yml` | `tests`-Job prüft vor pytest explizit die Existenz eines Chrome/Chromium und bricht sonst ab |
| `docs/P35_FRONTEND_E2E.md` | Aufbau, Selektoren, Grenzen, Reproduktionsbefehle |

Zusätzlich wurden die P34-Dokumente um den **realen, erfolgreichen**
GitHub-Follow-up-Run `46341754938` ergänzt (vier von vier Jobs `success`).
Der vorherige Run `46339224686` war fehlgeschlagen; die Korrekturen sind
in PR #14 dokumentiert.

## 3. Umgebung (tatsächlich festgestellt)

- Chromium `/usr/bin/chromium` 156.0.8078.108; Google Chrome 158.0.8127.88
  als Alternative; Firefox 153.8.0esr (nicht geprüft).
- `websockets` 17.4 als CDP-Client; kein Playwright, kein Selenium, kein Node.
- Der Browser wird mit `--headless=new --no-sandbox --disable-dev-shm-usage`
  und eigenem `--user-data-dir` gestartet.
- Die App läuft mit `SOC_DATA_DIR=/tmp/soc-p35-e2e-*/data`, eigenem
  Admin-Passwort und eigenem JWT-Secret; keine Produktivdatenbank, keine
  externen Feeds, keine Deployments.

## 4. Testergebnisse

### 4.1 Fokussierte E2E-Suite (finale Fassung des Harness)

```
PYTHONPATH=. SOC_DATA_DIR=/tmp/opencode/p35-e2e-tests2 python -m pytest -q \
  tests/test_p35_frontend_e2e.py
7 passed, 1 warning in 44.48s
```

Die einzige Warnung ist die bereits bekannte umgebungsbedingte
`StarletteDeprecationWarning` (httpx/httpx2). Es gibt **keine Skips und keine
xfails**. Eine frühere Version des Harness erzeugte zusätzlich eine
`websockets`-Deprecation-Warnung; diese wurde durch `legacy=True` behoben und
ist im finalen Lauf nicht mehr enthalten.

| Test | Ergebnis | Beleg |
|---|---|---|
| Login-Screen und falsches Passwort | passed | Fehlermeldung im echten `#login-error`, kein Token |
| Erfolgreicher Login | passed | Token in `localStorage`, `#user-name` = „SOC Administrator“, Shell sichtbar |
| Navigation | passed | `location.hash=#alarms`, Titel „Alarmzentrale · SecurityOps SOC“, aktiver Nav-Link |
| Dashboard-Daten | passed | `#main` enthält „SOC Lagebild“, „AKTIVE DATENQUELLEN“, „SYSTEMVERFÜGBARKEIT“ (> 500 Zeichen) |
| Live-WebSocket | passed | CDP `Network.webSocketCreated` für `/ws/live`, `Network.webSocketFrameSent` mit `type=auth`, Token identisch mit `localStorage`, DOM „WebSocket verbunden“ |
| Logout | passed | `localStorage`-Token `null`, Login-Screen sichtbar, Passwortfeld leer |
| Responsives Layout | passed | 390×844 und 1280×800 ohne horizontalen Überlauf |

### 4.2 Echte Screenshots

Unter `/tmp/opencode/p35-evidence/` wurden echte `Page.captureScreenshot`-Bilder
abgelegt (keine erfundenen Artefakte):

| Datei | Größe | Inhalt |
|---|---|---|
| `01-login-shell.png` | 64K | Shell nach erfolgreichem Login |
| `02-alarms-view.png` | 98K | Alarmzentrale nach echtem Nav-Klick |
| `03-mobile-login.png` | 65K | Login bei 390×844 |
| `04-mobile-shell.png` | 36K | Shell bei 390×844 |

### 4.3 Vollständige Suite mit isoliertem `SOC_DATA_DIR`

`PYTHONPATH=. SOC_DATA_DIR=/tmp/opencode/p35-final python -m pytest -q` →
**`588 passed, 1 warning in 766.82s (0:12:46)`, `SUITE_EXIT=0`**.
Das sind 581 bestehende Tests plus die sieben neuen E2E-Tests. Die einzige
Warnung bleibt die umgebungsbedingte Starlette-Deprecation.

### 4.4 GitHub Actions

Der GitHub-Run dieses Branches (`46343851345`, `feature/p35-frontend-e2e`)
lief real und endete mit **`conclusion: success`**. Alle vier Jobs waren
`success`: `Statische Prüfungen`, `Vorhandene Supply-Chain-Artefakte prüfen`,
`Tests mit isoliertem SOC_DATA_DIR`, `Compose-Konfiguration und lokaler
Image-Build`. Weitere Runs oder Security-Scans werden nicht behauptet.

## 5. Ehrliche Grenzen

- Playwright/Selenium sind nicht installiert; das CDP-Harness ist ein
  **eigener, gleichwertiger Ersatz**. Es wird kein Playwright-Lauf behauptet.
- Nur Chromium wurde geprüft; Firefox/WebKit sind ungeprüft.
- Screenshots sind Belege, keine visuelle Regressionsbasis; es gibt keinen
  Bildvergleich gegen Referenzen.
- Kein Accessibility-Audit, kein Security-Scan, keine Performance-Messung
  (P36), kein Deployment, keine Registry, keine Produktivdatenbank.
- Externe Integrationen bleiben deaktiviert bzw. `prepared_unverified`.
- Die geprüften Daten sind Demo-/Testdaten im temporären Verzeichnis.
