# P14 – Implementierung

## Geänderte und neue Dateien

| Datei | Änderung |
| --- | --- |
| `soc/command_center.py` | Neu: P14-Service mit Overview, Status, Settings, Wall, Analysten, Teams, Tasks, Abhängigkeiten, Incident-Rollen, Eskalation, Infrastruktur, Analytics, Routen, Schichten, Übergaben, Audit und WS-Signalen |
| `soc/routers/command.py` | Neu: `/api/command/*` mit `security.require()` und einheitlichem `_run()` |
| `soc/app.py` | Router-Registrierung; WS-Zuordnung `kind: "command"` → `command_center.view` |
| `soc/db.py` | Schema v14, neue Tabellen/Indizes, Migration der Eskalationsspalten |
| `soc/iam_catalog.py` | 15 neue Rechte, drei Rollenbündel, kritische Rechte |
| `soc/config.py` | Sechs begrenzte P14-Konfigurationswerte |
| `pytest.ini` | Marker `phase14` |
| `static/index.html` | Navgruppe `MISSION CONTROL` mit 11 Views |
| `static/js/app.js` | State, Filter-Aliase, RBAC-Sichtbarkeit, 11 Views, 33 `data-cmd`-Aktionen, Modaldialoge, WS-Bündelung, Vollbild, Debounce |
| `static/css/soc.css` | Statusbanner, Wall-Metadaten, Vollbildmodus, responsive Ergänzungen |
| `tests/test_phase14.py` | 14 isolierte P14-Tests mit `PHASE14-*`-Markern |
| `soc/security.py`, `soc/routers/auth.py` | Härtung der TOTP-Replay-Prüfung (bestätigter Zeitschritt statt Uhrzeit), damit ein Code am Fensterwechsel nicht erneut akzeptiert wird |

## Ansichten und echte Funktionen

1. `cmd-dashboard` – Kennzahlen, Lagebanner, Datenbasis, Regelprüfung, Schwellenwerte.
2. `cmd-wall` – Live-Feed mit Typ-/Schwere-/Textfiltern, Pagination, Frischeanzeige, Vollbild, WS-Reconnect-Anzeige.
3. `cmd-situation` – regelbasierte Lagebewertung und auditierter Manual-Status.
4. `cmd-analysts` – Analystenstatus, Verfügbarkeit, Teams und Mitgliedschaften.
5. `cmd-planning` – Aufgaben, Abhängigkeiten, Schichten, Übergaben.
6. `cmd-incident` – besetzbare Kommandorollen pro bestehendem Incident.
7. `cmd-escalation` – Regeln, Simulation, Zyklus-/Doppel-/Cooldownschutz, Ereignisse.
8. `cmd-infrastructure` – Health, verifizierte Integrationen, Komponenten.
9. `cmd-analytics` – MTTD/MTTA/MTTR/MTR nur mit belegten Zeitpunkten, Tagesverlauf.
10. `cmd-notifications` – Nachrichten, Rollenrouten, Versand.
11. `cmd-settings` – vier explizit freigegebene Schwellenwerte.

Alle Buttons verwenden reale Endpunkte; es gibt keine Demo-, Platzhalter-
oder Blindaktionen. Nur freigegebene Felder akzeptiert der Server
(Whitelist pro Operation).

## Sicherheit und Robustheit

- Serverseitiges RBAC vor jeder Lese- und Schreiboperation.
- Keine versteckte_admin-Umgehung: `read_only` darf lesen, aber nicht ändern.
- Analystenstatus/Verfügbarkeit nur für aktive SOC-Rollen (`_analyst_user`).
- Abhängigkeiten nur innerhalb desselben Incidents; Zyklen und Selbstreferenzen werden abgelehnt.
- Eskalationsketten werden vor dem Speichern auf Schleifen geprüft.
- Schichtübergaben dürfen nur von zugeordneten Personen bestätigt werden.
- Audit mit Actor, IP, Aktion, Objekt, `old`, `new`, Begründung und Zeitpunkt.
- WS-Signale enthalten keine Titel, Texte, Benutzerdaten oder Secrets.

## Performance

- Pagination für Wall, Tasks, Benachrichtigungen, Eskalationsereignisse und Schichten.
- Indizes auf Zeitstempeln, Zuordnungen und Statusfeldern.
- Snapshot-Cache für Health/Integrationen (3 Sekunden).
- 300-ms-Debounce für Filter, 1200-ms-Bündelung für WS-Signale.
- Fehlerzustände pro View, Ladezustände und automatische WS-Wiederverbindung.
- Modulfehler bleiben lokal; ein fehlgeschlagener Request setzt nicht die gesamte Ansicht zurück.
