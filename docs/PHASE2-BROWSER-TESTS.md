# Phase 2 – echte Browser-Funktionstests

Datum: 2026-11-28
Ziel: Verifikation der neuen Shell, des Command Centers und der Interaktionen im echten Chromium der OpenCode-Browserumgebung gegen `http://127.0.0.1:8443`.

## Vorgehen

Der lokale Dienst wurde nach den Backend-Änderungen neu gestartet:

```bash
.venv/bin/python -m uvicorn soc.app:app --host 127.0.0.1 --port 8443
```

Die Prüfungen erfolgten über Browser-Navigation, Snapshots, Klicks, Formulareingaben und DOM-Auswertung im Tab der Anwendung. Es wurden keine Daten aus `SecurityOps-Platform` oder anderen Produktivdiensten verwendet.

## Ergebnisse

| Prüfung | Ergebnis |
| --- | --- |
| Reload mit gültiger Session, Dashboard | `"SOC Lagebild"` geladen, 8 KPI-Karten, 9 Panels, keine App-Konsolenfehler |
| KPI-Werte | Aktive Bedrohungen, kritische/offene Incidents, Alarme, Events, Systeme, Quellen und Verfügbarkeit aus `/api/analytics/overview` bzw. `/api/system/health` |
| Systemstatus vs. Verfügbarkeit | Topbar zeigt `SOC-STATUS KRITISCH` wegen offener kritischer Incidents; KPI zeigt `Verfügbarkeit Warnung` aus Betriebsprüfungen (nicht aus Alarm-/Incidentlast) |
| Health-Befunde | Datenbank/Worker/WebSocket/Quellen als echte Prüfungen; Befunde zu kritischen Incidents, inaktiver Quelle und neuen Alarmen |
| Alle Navigationspunkte | 21 Views geladen: `dashboard`, `live`, `alarms`, `incidents`, `siem`, `intel`, `network`, `endpoints`, `vulnerabilities`, `soar`, `rules`, `playbooks`, `explorer`, `analytics`, `reports`, `audit`, `users`, `roles`, `sources`, `integrations`, `config`; Breadcrumb und Titel korrekt; keine `errorState`, kein horizontaler Überlauf |
| Live Event Stream | 60 Zeilen aus echten Events, WebSocket verbunden, Filterleiste mit Suche/Schwere/Zeitraum/Sortierung/Datenmodus |
| Globale Suche | Eingabe `heartbeat` → Gruppe `SECURITY EVENTS · 8`; Klick auf Treffer → `#explorer` mit `q=<event_uid>`, genau ein Treffer |
| Event-Detail | Modal `EREIGNIS …` mit 10 Detailfeldern, Rohdaten, Detail-/Alarm-/Incidentbereichen und Bestätigungsaktion (berechtigungsabhängig) |
| Benachrichtigungen | Panel öffnet und bleibt offen; Anlage eines kritischen Incidents über die UI erzeugt `CRITICAL`-Benachrichtigung mit `INC-…`; `Öffnen` filtert Incidents auf die UID; `Gelesen` setzt Zähler auf 0 und entfernt den Eintrag aus „Ungelesen“ |
| Profil | Modal `BENUTZERPROFIL` mit 6 Detailfeldern, 32 Berechtigungs-Badges und Aktionen für Passwort/MFA |
| Einstellungen | Modal `EINSTELLUNGEN` mit Darstellung, Sicherheit und regelbasierter Systemprüfung |
| Sidebar | Einklappen ändert Breite auf 68 px und speichert `soc-collapsed=1`; der Zustand wird beim Laden wiederhergestellt |
| Mobile Regeln | Da das Browser-Tool den Viewport nicht direkt resize konnte, wurden die `@media (max-width: …)`-Regeln der geladenen Stylesheet-Datei per Browser-Skript als normales Stylesheet injiziert: Menü-Button sichtbar, Sidebar initially ausgeblendet, Status-Pill und Einstellungen ausgeblendet, Klick öffnet den Drawer, kein horizontaler Überlauf. Die geprüften Regeln stammen aus `static/css/soc.css`. |
| Konsole | Keine uncaught errors oder App-Konsolenfehler während der gesamten Prüfung |

## Behobene Befunde während der Browserprüfung

1. `window.SOCUI` wurde nicht exponiert → Dashboard endete in `U.kpiCard is not a function`.
2. Benachrichtigungs-Panel wurde durch den globalen Document-Click sofort wieder geschlossen.
3. Kopfzeilen-Zähler (`#nav-alerts`, `#nav-soar`, `#critical-count`) blieben bei 0, obwohl Daten vorlagen.
4. Neue Incidents aktualisierten den Benachrichtigungszähler nicht, bis die Seite neu geladen wurde.
5. `Systemverfügbarkeit` war mit der Incident-/Alarm-Last gleichgesetzt; jetzt getrennte regelbasierte Verfügbarkeit.
6. Datenquellen-Leerzustand hatte Vorrang vor vorhandenen Tabellenzeilen (Operator-Fehler im Ausdruck).
7. Ein überflüssiger, fehlerhafter WebSocket-Konstruktionsausdruck und ein fehlendes `)` im JS wurden entfernt.

## Bekannte Einschränkung der Prüfung

Die mobile Prüfung nutzte die echten CSS-Regeln, jedoch keine echte Viewport-Änderung durch das Browser-Tool. Eine echte 390px-Emulation war bereits in Phase 1 dokumentiert; für Phase 2 wurde zusätzlich die Regelanwendung im Browser verifiziert. Ein echter Touch-Emulationstest bleibt offen.
