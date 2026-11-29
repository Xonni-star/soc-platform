# P17 – Digitales Forensiksystem: Implementierung

## Ziel
Ein vollständiges forensisches System, das Fälle, Beweismittel, Integrität, Beweiskette, Analysen, Artefakte, Timeline, Aufbewahrung und Berichte aus echten SOC-Daten nachvollziehbar macht – keine einfache Dateiablage mit ein paar Hashwerten.

## Umgesetzte Dateien
| Datei | Inhalt |
|---|---|
| soc/db.py | SCHEMA_VERSION 17, SCHEMA17 mit 13 Tabellen, _seed_forensics() |
| soc/config.py | FORENSICS_DIR, Upload-Grenzen, feste sha-256, erlaubte Dateitypen |
| soc/iam_catalog.py | 9 forensics.*-Berechtigungen, Rollenbundle, kritische Rechte |
| soc/forensics.py | Service: Fälle, Erhebung, Verifikation, Custody, 6 Analysetypen, Holds, Reports, Exports, Audit |
| soc/routers/forensics.py | API /api/forensics/*, strikte Modelle, RBAC, Fehlercodes |
| soc/app.py | Router und WebSocket-Kanal forensics |
| static/index.html | Hauptnavigation SOC DIGITAL FORENSICS mit 20 Bereichen |
| static/js/app.js | 20 Views, data-frn-Aktionen, Modal-Formulare, Delegation |
| static/css/soc.css | Statusfarben und Einstellungsfelder |
| tests/test_phase17.py | 18 isolierte PHASE17-Tests |
| pytest.ini | Marker phase17 |

## Funktionsweise
1. Ein autorisierter Benutzer eröffnet einen Fall, optional verknüpft mit einem echten Incident.
2. Beweismittel stammen aus realen Datensätzen (events, alerts, incidents, audit_log, p16_generated_events) oder aus einer Datei, die mit sicherem generiertem Namen unter FORENSICS_DIR abgelegt wird. Benutzerpfade werden auf den Dateinamen reduziert.
3. Vor der Speicherung wird ein kanonischer SHA-256 über den unveränderten Datensatz bzw. die exakten Bytes berechnet und mit Zeitpunkt, Actor und Erhebungsart gespeichert.
4. Jede Erhebung, Prüfung, Übergabe, Siegelung, Analyse und Verfügung erzeugt ein Beweiskettenereignis mit Actor, Actor-ID, IP, alt/neu, Grund und Hash vor/nach.
5. Analysen sind regelbasiert: Metadaten, Indikatoren (IP/Domain/Email), Strings, Shannon-Entropie, Timeline-Zeitstempel und Korrelation über echte Artefakte.
6. Abweichungen zwischen erhobenem und aktuellem Hash werden als mismatch/missing angezeigt; es gibt keine stillschweigende Korrektur.
7. Aufbewahrungsverfügungen können nur mit Begründung erlassen und aufgehoben werden; ein gesiegeltes Beweismittel unter Verfügung bleibt gesiegelt.
8. Berichte und Exporte werden aus echten Tabellen erzeugt und sind herunterladbar.
9. Alle Aktionen landen zusätzlich im zentralen audit_log.
