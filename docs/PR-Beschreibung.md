# PR: Phase 2 – SOC Command Center und Designsystem

Basis: `feature/soc-platform` (`9fd6d85`)
Review-Branch: `feature/soc-phase2-frontend`
Datum: 2026-11-28

## Ziel

Vollständige Leitstellen-Oberfläche auf dem bestehenden, unabhängigen SOC-Backend. Die Phase-1-Datenpipeline bleibt erhalten. Die UI zeigt ausschließlich echte, nachvollziehbare Daten; nicht konfigurierte Quellen, fehlende Berechtigungen und DEMODATEN werden explizit gekennzeichnet. Keine Verbindung zu `SecurityOps-Platform` oder anderen Produktivdiensten.

## Änderungen

### Backend

- Neuer Router `soc/routers/search.py`: `GET /api/search` mit berechtigungsbewussten Gruppen für Events, Alarme, Incidents, IoCs, Akteure, Assets, Quellen und Benutzer. Unter zwei Zeichen werden keine Treffer ausgegeben.
- Neues Modul `soc/health.py`: `GET /api/system/health` mit regelbasiertem Gesamtstatus und getrennter Betriebsverfügbarkeit. Keine erfundenen Prozentwerte.
- Neues Modul `soc/notifications.py`: zentrale Benachrichtigungen mit Priorität, `ref_type`/`ref_id` und per-User-Lesestatus. Erweiterte Filter in `GET /api/notifications`.
- SQLite-Schema v2 ergänzt `notifications.priority`; bestehende Datenbanken werden migriert.
- Kopfzeilenzähler werden aus echten Analytics-/Health-Werten gespeist; Incidents, Alarme und SOAR-Freigaben aktualisieren die Anzeige ohne Reload.

### Frontend und Designsystem

- Neue Shell: einklappbare Sidebar mit `COMMAND CENTER`, `SECURITY OPERATIONS`, `AUTOMATION`, `ANALYSE` und `ADMINISTRATION`; Topbar mit globaler Suche, Alarm-/SOAR-Zählern, Benachrichtigungen, Systemstatus, Quellenstatus, Profil, Einstellungen und kritischen Quicklinks.
- `static/js/ui.js` exportiert `window.SOCUI` mit KPIs, Panels, Tabellen, Toolbars, Status-/Prioritäts-Badges, Breadcrumbs, Tabs, Modalen, Lade-/Fehler-/Leerezuständen und Hilfsfunktionen.
- `static/js/charts.js` liefert SVG-Charts mit Tooltips, klickbaren Filterelementen und Sparklines.
- `static/css/soc.css` enthält das dunkle Anthrazit-Designsystem mit Sidebar, Karten, Blau/Cyan-Akzenten, Severity-Farben und Responsive-Regeln.
- `static/js/app.js` verdrahtet alle 21 Views, Hash-Routing, Breadcrumbs, Suche, Benachrichtigungen, Detailmodale, Filter, Downloads, WebSocket-Livefeed und mobile Drawer-Navigation.
- Command Center mit acht KPI-Karten, `Security Health Overview`, `Live Event Stream`, `Incident Overview`, `Threat Activity`, `Data Source Health` und `SOC Activity`.

### Tests und Doku

- `tests/test_phase2.py` prüft Suche inklusive RBAC und Mindestlänge, Health-Status/Verfügbarkeit, Benachrichtigungspriorität/-verlauf/-referenz, den Shell-Vertrag und JavaScript-Syntax.
- `esprima==4.0.1` als Entwicklungsabhängigkeit ergänzt, da in dieser Umgebung kein `node` verfügbar ist.
- `docs/PHASE2-BROWSER-TESTS.md` dokumentiert die echten Browserfunktionstests und behobene Befunde.
- `docs/ABSCHLUSSBERICHT.md` und `README.md` um Phase 2 ergänzt.

## Verifikation

- `.venv/bin/python -m py_compile $(find soc -name '*.py' -type f)` – erfolgreich.
- `esprima.parseScript()` für alle Dateien in `static/js/` – erfolgreich.
- `.venv/bin/pytest -q` – **30 bestanden**, 1 Starlette/httpx-Deprecation-Warning.
- Browser: alle 21 Views ohne Laufzeitfehler und ohne horizontalen Überlauf bei Desktopbreite.
- Browser: globale Suche, Trefferfilter im Event Explorer, Event-Detailmodal, Benachrichtigungserzeugung/-öffnen/-lesen, Profil-/Einstellungsmodal, Sidebar-Toggle und mobile CSS-Regeln erfolgreich geprüft; keine App-Konsolenfehler.
- Live-Dienst auf `127.0.0.1:8443` neu gestartet; `/api/health` antwortet `{"status":"ok","version":"1.0.0"}`.

## Review-Hinweise

- Kritische SOAR-Aktionen bleiben `pending_approval` und führen zu keiner destruktiven Aktion.
- Demo-Daten sind immer `is_demo=1` / `DEMO-FEED`; Standardfilter zeigt nur Live-Daten.
- Nicht konfigurierte oder fehlerhafte Quellen werden nicht als verbunden dargestellt.
- `status` und `availability` haben bewusst unterschiedliche Bedeutungen; die UI weist darauf hin.
- Secrets und Laufzeitdaten sind via `.gitignore` und `.dockerignore` ausgeschlossen.

## Status

Lokaler Review-Branch: `feature/soc-phase2-frontend`. Ein Remote und `gh` sind in dieser Umgebung nicht verfügbar; daher wurde kein GitHub-PR angelegt. Diese Datei dient als PR-Vorlage und Review-Grundlage. Kein Push, PR oder Merge ohne Review.
