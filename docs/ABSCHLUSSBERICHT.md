# Abschlussbericht – SecurityOps SOC Command Center

Datum: 2026-11-29
Stand: Phase 5 (App-Version `1.1.0`)
Review-Branches: `feature/soc-platform`, `feature/soc-phase2-frontend`, `feature/soc-phase3-iam`, `feature/soc-phase4-siem`, `feature/soc-phase5-live-monitoring` (letzter Branch lokal, kein Push)

## 1. Ziel und Scope

Ziel war ein eigenständiges, professionelles SOC mit echten Datenflüssen, Dark-Mode-Leitstellen-UI, Tests und Dokumentation. Die Plattform darf keine Verbindung zu `SecurityOps-Platform`, dessen Repository, Datenbank, Benutzern, Modulen oder APIs haben. Bestehende Produktivdienste (Mailserver, Nginx auf Port 80/443, `pi-monitor` auf 127.0.0.1:8080) durften nicht gestört werden.

Umgesetzt wurde ein unabhängiges Projekt unter `/home/alexander1981/soc-platform` mit eigenem Datenmodell, eigener Authentifizierung, eigener Konfiguration und eigenem Git-Verlauf. Der Standard-Bind ist ausschließlich `127.0.0.1:8443`.

## 2. Umsetzungsumfang

- Backend: FastAPI, Uvicorn, SQLite/WAL, zentraler Worker-Thread.
- SIEM: HTTP-Ingest, Token-Ingest, optionaler Syslog-UDP-Listener, interner Heartbeat, Normalisierung, regelbasierte Erkennung, IoC-/CIDR-Matching und Korrelation.
- SOAR: Regeln, Benachrichtigungen und Freigabepflicht für kritische Aktionen.
- Incident-Management: Anlage, Status, Zuweisung, Kommentare, Beweise, Aktionen, Eskalation und Abschlussbericht.
- Threat Intelligence: IoCs, Feeds, Akteure, MITRE-Mapping und Reputation mit SSRF-geschützten Integrationen.
- Network/Endpoint/Vulnerability: Inventare, Firewallvorschläge, Endpoint-Status und Patchverfolgung.
- Analytics/Reports: Kennzahlen, Trends, Audit-Log, PDF-Lagebericht und sieben CSV-Exporte.
- UI: responsive Vanilla-JS-SPA mit WebSocket-Livefeed, Filtern, Modalen und eigener Chart-Implementierung.

## 3. Architektur und Datenflüsse

Eingehende Payloads werden in `raw_events` geschrieben. Der Worker normalisiert sie in `events`, führt Erkennung und Korrelation aus, erzeugt Alarme und Incidents, bewertet SOAR-Regeln und veröffentlicht Ereignisse über eine asynchrone Brücke an `/ws/live`. Alle Write-Zugriffe laufen über einen zentralen Worker bzw. transaktionale DB-Sessions, wodurch SQLite-WAL konsistent bleibt.

Nicht konfigurierte Quellen bleiben explizit `not_configured`. Nach erfolgreich verarbeitetem Event wird eine Quelle auf `connected` gesetzt. Im laufenden System waren nach dem Ingestion-Smoke-Test `ingest-api` und `soc-internal` verbunden, `syslog` korrekt als `not_configured` gekennzeichnet und `demo-feed` als `demo` markiert.

## 4. Sicherheit und RBAC

- Sieben Rollen: `admin`, `soc_manager`, `analyst_l1`, `analyst_l2`, `analyst_l3`, `auditor`, `read_only`.
- Feingranulare Berechtigungen werden zentral über `security.require(...)` pro Endpoint geprüft.
- PBKDF2-HMAC-SHA256 mit 260.000 Iterationen, TOTP-MFA, JWT mit `jti` und Session-Tabelle.
- TOTP-Secrets sind verschlüsselt; Passwortwechsel widerruft alte Sessions.
- Fehlgeschlagene Logins werden gezählt und zeitlich gesperrt.
- Secrets werden aus Environment oder atomar erzeugten Dateien mit Modus `0600` gelesen.
- Audit-IPs stammen nur aus der direkten Verbindung; `X-Forwarded-For` wird nicht vertraut.
- Externe Integrations-URLs werden gegen SSRF-Ziele geprüft.
- Kritische SOAR-Aktionen bleiben `pending_approval`; Freigaben werden auditiert und führen zu keiner destruktiven Aktion.

## 5. Funktionsprüfung

- Backend/DB: Schema, Migrationen, Seeds, FK-sicheres Demo-Clear und UTC-Cleanup geprüft.
- APIs: Login, alle Kern-GET-Endpunkte, POST-/PUT-Operationen, 404-Guards, CSV- und PDF-Exporte geprüft.
- Berechtigungen: Rollenmatrix, MFA-Setup, Passwortwechsel und Lockout geprüft.
- SIEM: Ingest über `X-Ingest-Token`, asynchrone Verarbeitung, Erkennung und Live-Publish geprüft. Ein testweise eingespeistes Firewall-Ereignis wurde mit `is_demo=0` in `/api/events` gefunden.
- WebSocket: Verbindung mit JWT und `hello`/Live-Nachrichten im Browser bestätigt.
- Browser: Alle Navigationspunkte geladen, Filter, Modale, Incident-Details, User-Rollenauswahl und Downloads geprüft; keine App-Konsolenfehler.
- Responsive: Chromium mit 390px-Viewport emulation: kein horizontaler Überlauf, Sidebar ausgeblendet, Menü-Button sichtbar und Sidebar-Toggle funktionsfähig.

## 6. Tests und Ergebnisse

Ausgeführt:

```text
.venv/bin/python -m py_compile $(find soc -name '*.py' -type f)   # erfolgreich
esprima.parseScript() für static/js/app.js und charts.js          # erfolgreich
.venv/bin/pytest -q                                              # 24 passed, 1 Deprecation-Warning
```

Die Tests nutzen ein temporäres `SOC_DATA_DIR` und schreiben nicht in produktive Laufzeitdaten. Ergänzende Regressionsprüfungen decken Demo-Kennzeichnung, Alert-Statusvokabular, Incident-404-Guards, Vulnerability-`closed_at`, per-User-Lesestatus, Lockout-Persistenz, SSRF-Abwehr und Demo-Clear ab.

## 7. Audit und behobene Befunde

Ein Backend-Audit und ein abschließendes Read-only-Audit wurden durchgeführt. Die zuvor identifizierten P0-/P1-Befunde wurden behoben, darunter:

- 5-Tuple-SOAR-Seed, `source_type`/`is_demo`-Migrationen, `notification_reads`.
- Ingest-Quellenstatus erst nach erfolgreicher Verarbeitung.
- FK-sicheres Demo-Clear und durchgehende DEMO-Kennzeichnung inkl. Exporte.
- Lockout-Transaktion, UTC-Zeitfenster, MFA-Verschlüsselung und Session-Widerruf.
- Per-User-Benachrichtigungslesestatus, Severity-Aggregation und Alert-Statusvokabular.
- Incident-Existenzprüfungen, `closed_at`-Konsistenz und Reopen-Verhalten.
- SOAR-UTC-Cutoffs, Freigabe-Benachrichtigungen und boolesche Regel-Validierung.
- `X-Forwarded-For`-Vertrauen, Admin-Tests und „Letzter Administrator“-Prüfung.
- SSRF-Validierung für Threat-Intel-URLs und Feed-Syncs.
- CSP-Anpassung für Inline-Styles der SPA.

Zusätzlich wurden die Befunde des finalen Read-only-Audits behoben:

- P1: `clear_demo()` entfernt nun auch alle DEMO-`raw_events` (`is_demo=1`, `DEMO-FEED`, `source_type='demo'`).
- P2: Benachrichtigungen liefern mit `read_by_user` einen echten per-User-Lesestatus; `unread_only` filtert ebenfalls per User; die UI zeigt diesen Status an.
- P2: `PUT /api/admin/sources/{source_id}` gibt bei unbekannter Quelle jetzt 404 statt eines stillen No-op.

Es bleiben keine offenen P0-/P1-Befunde. Nicht realisierte Enterprise-Funktionen sind bewusst als Grenzen in Abschnitt 9 dokumentiert.

## 8. Betrieb und Deployment

- Lokal: `uvicorn soc.app:app --host 127.0.0.1 --port 8443`.
- Docker: Container-intern `SOC_HOST=0.0.0.0`, Host-Port ausschließlich `127.0.0.1:8443`.
- `docker compose config` erfolgreich validiert. Ein Image-Build konnte in dieser Umgebung nicht ausgeführt werden, weil kein Zugriff auf den Docker-Socket besteht.
- `.env.example`, `.gitignore` und `.dockerignore` verhindern das Versionieren von Secrets und Laufzeitdaten.
- Backups umfassen `soc.sqlite3`, `jwt.secret`, `fernet.key` und `ingest-token.txt`.
- Aufbewahrung, Syslog, Integrationen und Demo-Modus sind über Environment-Variablen steuerbar.

## 9. Bekannte Grenzen und Risiken

- Regelbasierte Erkennung ist keine vollständige Enterprise-SIEM-Korrelationsengine.
- Kein integrierter TLS-Terminierungsdienst; TLS erfordert einen bewusst konfigurierten Reverse Proxy.
- Externe Threat-Intel-Dienste benötigen gültige Zugangsdaten und Netzwerkzugriff.
- SOAR dokumentiert manuelle Freigaben; die Plattform verändert keine externen Systeme.
- SQLite ist für einen zentralen Writer ausgelegt; bei Bedarf wäre für größere Deployments eine andere Datenbank nötig.
- Die UI nutzt Inline-Styles; die CSP erlaubt daher `style-src 'unsafe-inline'`, nicht aber Inline-Skripte.

## 10. Phase 2 – Command Center und Designsystem

Phase 2 liefert die vollständige Leitstellen-Oberfläche auf dem Review-Branch `feature/soc-phase2-frontend`. Die Phase-1-Backends bleiben erhalten; neue Lesefunktionen sind klar getrennt.

### 10.1 Neue Backend-Bausteine

- `soc/routers/search.py`: `GET /api/search` mit berechtigungsbewussten Gruppen für Events, Alarme, Incidents, IoCs, Akteure, Assets, Quellen und Benutzer. Unter zwei Zeichen liefert die API nur einen Hinweis, keine Treffer. Gruppen ohne Treffer werden nicht als funktionierende Quelle ausgegeben.
- `soc/health.py`: `GET /api/system/health` mit regelbasiertem `status` und getrenntem `availability`. Der Gesamtstatus berücksichtigt auch offene kritische Incidents und neue Alarme; die Verfügbarkeit bewertet ausschließlich Datenbank, Worker, WebSocket-Brücke, Datenquellen und Verarbeitungsfehler. Es gibt keinen erfundenen Prozentwert.
- `soc/notifications.py`: zentrale Erzeugung mit Priorität und Referenz (`ref_type`, `ref_id`). `GET /api/notifications` unterstützt `limit`, `offset`, `from_date`, `ref_type` und `unread_only` und liefert `total` sowie den per-User-Lesestatus.
- Schema v2 ergänzt `notifications.priority`. Bestehende Datenbanken werden beim Start migriert.

### 10.2 Shell und Designsystem

- Neue Shell in `static/index.html`: einklappbare Sidebar mit den Gruppen `COMMAND CENTER`, `SECURITY OPERATIONS`, `AUTOMATION`, `ANALYSE`, `ADMINISTRATION`; Topbar mit globaler Suche, Alarm-/SOAR-Zählern, Benachrichtigungen, Systemstatus, Quellenstatus, Profil, Einstellungen und Schnellzugriff auf kritische Incidents.
- `static/js/ui.js` exponiert `window.SOCUI` mit wiederverwendbaren Bausteinen für KPIs, Panels, Tabellen, Toolbars, Status, Priorität, Breadcrumbs, Modale, Tabs, Lade-/Fehler-/Leerezustände und Hilfsfunktionen.
- `static/js/charts.js` liefert SVG-Charts mit Tooltips, klickbaren Filterelementen und `sparkline`.
- `static/css/soc.css` enthält das dunkle Anthrazit-Designsystem mit sehr dunkler Sidebar, leicht helleren Karten, akzentuiertem Blau/Cyan und den geforderten Severity-Farben inklusive Responsive-Regeln.
- `static/js/app.js` verdrahtet alle 21 Views, Breadcrumbs, Hash-Routing, mobile Drawer-Navigation, Sidebar-Persistenz, globale Suche, Benachrichtigungszentrale, Profile/Einstellungen, Detailmodale, Filter, Downloads und WebSocket-Livefeed.

### 10.3 Command Center

Das Dashboard zeigt acht KPI-Karten, `Security Health Overview`, `Live Event Stream`, `Incident Overview`, `Threat Activity`, `Data Source Health` und `SOC Activity`. Alle Werte stammen aus den vorhandenen Endpunkten. Nicht verbundene Quellen, DEMODATEN, fehlende Berechtigungen und leere Resultate werden explizit gekennzeichnet. Der WebSocket-Status wird nur als Live-Indikator ausgegeben, nicht als Systemverfügbarkeit.

### 10.4 Tests und Browserprüfung

```text
.venv/bin/python -m py_compile $(find soc -name '*.py' -type f)   # erfolgreich
esprima.parseScript() für app.js, charts.js und ui.js             # erfolgreich
.venv/bin/pytest -q                                              # 30 passed, 1 Deprecation-Warning
```

Neue automatisierte Prüfungen in `tests/test_phase2.py` decken globale Suche inklusive RBAC, Mindestlänge, Health-Status/Verfügbarkeit, Benachrichtigungspriorität/-verlauf/-referenz und den statischen Shell-Vertrag ab. `esprima` wurde als Testabhängigkeit ergänzt.

Die echte Browserprüfung ist in `docs/PHASE2-BROWSER-TESTS.md` dokumentiert. Geprüft wurden alle 21 Views, Breadcrumbs, KPIs, Health-Befunde, Eventstream, globale Suche mit Trefferfilter, Event-Detailmodal, Benachrichtigungserzeugung/-verknüpfung/-lesestatus, Profil-/Einstellungsmodal, Sidebar-Toggle und mobile CSS-Regeln. Es traten keine App-Konsolenfehler auf.

### 10.5 Während Phase 2 behobene Fehler

- `window.SOCUI` war nicht global verfügbar; das Dashboard brach mit `U.kpiCard is not a function` ab.
- Das Benachrichtigungs-Panel wurde durch den globalen Document-Click sofort wieder geschlossen.
- Kopfzeilen- und Quick-Critical-Zähler blieben trotz vorhandener Daten bei 0.
- Neue Incidents aktualisierten den Benachrichtigungszähler nicht ohne Reload.
- Die Systemverfügbarkeit wurde fälschlich aus Alarm-/Incidentlast abgeleitet; jetzt getrennt vom Gesamtstatus.
- Der Leerzustand der Datenquellen hatte Vorrang vor vorhandenen Tabellenzeilen.
- Ein fehlerhafter WebSocket-Konstruktionsausdruck und ein fehlendes `)` in `app.js` wurden entfernt.

### 10.6 Offene Punkte aus Phase 2

- Kein GitHub-PR und kein Merge: kein Remote und kein `gh`-CLI in dieser Umgebung.
- Docker-Image-Build weiterhin nicht möglich (kein Zugriff auf den Docker-Socket); `docker compose config` bleibt valide.
- Die mobile Prüfung nutzte die echten CSS-Media-Regeln im Browser, aber keine echte Touch-/Viewport-Emulation durch das Browser-Tool.
- Externe Threat-Intel- und Syslog-Quellen bleiben ohne Konfiguration bzw. erreichbaren Dienst ausdrücklich nicht verbunden.

## 11. Phase 3 – IAM, RBAC und gehärtete Sessions

Phase 3 wurde als `feat(phase3): add IAM, RBAC, MFA and hardened session management` auf `feature/soc-phase3-iam` committet (`75d8e29`), basierend auf `0c6845b`. Details stehen in `docs/IAM-AUDIT.md`.

- Zentraler Berechtigungskatalog, rollenbasierte Policies und adminverwaltete Rollen/User/Policies.
- Argon2id-Passwort-Hashes (Legacy-PBKDF2 weiter verifizierbar), TOTP-MFA, Recovery-Codes und Notfallzugang.
- Sessionverwaltung mit `jti`, CSRF-Schutz, Audit-Ereignissen, HSTS/CSP/COOP/CORP und Widerruf bei Passwortwechsel.
- Admin-APIs für Benutzer, Rollen, Berechtigungen, Policies, Sitzungen, Anmeldehistorie und Sicherheitsprotokoll.
- Verifikation: `py_compile` erfolgreich, `pytest -q` → 49 bestanden; Live-Smoke-Test mit isoliertem Datenverzeichnis (Login, Profil, Berechtigungen, Sessions, IAM-Listen, Events, Analytics, Health, Suche) ohne Konsolenfehler.
- Bootstrap-Zugang und Notfall-Recovery liegen mit Modus `0600` im Laufzeitverzeichnis; keine Demo-Authentifizierung.

## 12. Phase 4 – Echtes SIEM-Core

Phase 4 baut auf derselben SQLite-Architektur auf und wurde lokal als `530da7e` auf `feature/soc-phase4-siem` committet. Der vollständige Implementierungs- und Prüfbericht steht in `docs/SIEM-PHASE4-AUDIT.md`.

- Ingestion: REST/Token, Syslog UDP/TCP/TLS, JSON, CEF, LEEF, RFC 5424/3164 und Windows Event Log (JSON/XML); Token-Hashes, Raten-/Größenlimits, Fehlerisolierung und eigene Empfangszeit je Rohereignis.
- Normalisierung: ECS/OCSF mit `event.*`, `observer.*`, `host.*`, `source.*`, `destination.*`, `user.*`, `process.*`, `network.protocol`, `rule.id` und `related.ip`; Original bleibt unverändert in `raw`/`event.original`.
- Enrichment getrennt gespeichert, extern standardmäßig deaktiviert und nur mit HTTPS, Allowlist, Timeout und ohne Codeausführung.
- Schema v4 mit Rohereignissen, Enrichment, Korrelation, Detection-Rule-Historie, Ingestion-Tokens/-Endpunkten und verschlüsselten Quell-Credentials; Zeit- und Dedup-Indizes, Retention und definierte Zustellgrenzen.
- Explorer mit Volltext, Filtern, Cursor-Pagination und getrennten Ansichten für Rohdaten, Normalisierung und Anreicherung; echte Metriken inklusive fehlender Quellen.
- Korrelation für Brute Force, Suspicious Login, Port Scanning, Lateral Movement und Malware Activity mit Zeitfenstern, Schwellenwerten, Ausnahmen, MITRE und Dedup.
- Detection Rules als validierte Daten mit ID, Bedingungen, Schwellenwert, Fenster, Ausnahmen, Status, Version, Historie und SIGMA-Teilmenge – ohne `eval`/`exec`.
- Alerts mit Dedup, Gruppierung, Priorisierung, Suppression, False Positive, Eskalation und Zuweisung.
- Queue mit Retry, DLQ, Idempotenz, Rückstau und Worker-Heartbeat; nach drei Fehlversuchen keine automatische Zustellung.
- Verifikation: `py_compile` und `esprima.parseScript()` erfolgreich, `pytest -q` → **56 bestanden**, 1 Deprecation-Warning. Browser-Smoke im isolierten Verzeichnis: Explorer-Filter, Event-Details, Korrelationstreffer, Alarm-Suppression (verifiziert), Rule-Dry-Run (12 Events/6 Treffer, keine Alarme) und Queue ohne App-Konsolenfehler.
- Echte Lastmessung (isoliertes Verzeichnis, Loopback): 300 REST-Requests → 68,1/s ohne Fehler; 2000 Ereignisse direkt eingereiht → 137,1/s, verarbeitet → 988,3/s; Rohstatus 2300 `processed`; Ø Latenz 7449,98 ms inkl. Queue-Wartezeit; CPU +10,67 s; RSS-Spitze 119600 KiB. Rohwerte in `/tmp/opencode/phase4-load.txt`, Auswertung in Abschnitt 14 des SIEM-Berichts.

## 13. Phase 5 – Live Monitoring & echte Datenquellen

Phase 5 basiert auf `feature/soc-phase4-siem` (`530da7e`) und liegt als Review-Branch `feature/soc-phase5-live-monitoring` lokal vor. Der vollständige Bericht steht in `docs/PHASE5-LIVE-MONITORING.md`, das Abschlussaudit in `docs/PHASE5-ABSCHLUSSAUDIT.md`.

- Schema v5: `collectors`, `collector_nonces`, `agents`, `connection_logs`, `health_events`; `collector_id` in Roh- und Normalisierungsereignissen; erweiterte Quellen-/Integrationsfelder; idempotente Migration.
- Collector-Sicherheit: HMAC-Secret-Hash, kurzlebige Audience-JWTs, Nonce/Zeitfenster gegen Replay, Rotation über `cred_version`, Source-Binding, Ratenlimit, Heartbeat und Audit/Connection-Log.
- Neue Live-APIs und Views: Command Center, Live Monitoring, Datenquellen, Collector, Agenten, Event Stream mit Filtern/Drilldown/CSV-Export, Ingestion Health und Integrationsprotokolle; 7-Sekunden-Auto-Refresh und rollenbasierte WS-Nachrichtenfilter.
- Wazuh-Connector: Manager-Authentifizierung, Agenten-Sync, Indexer-Alert-Pull mit `search_after`, TLS-Verifizierung und SSRF-Schutz. Ohne Indexer-Zugangsdaten werden keine Alerts behauptet.
- Ingestion-Health: echte technische Warnungen (Worker, Queue, Latenz, Fehlerrate, Quellen, Collector, Wazuh, Zertifikate), dedupliziert und getrennt von Security-Alerts.
- Vendor-Normalisierung für pfSense, OPNsense, Fortinet, Sophos, Cisco und Palo Alto ohne erfundene Felder.
- Verifikation: `py_compile` und `esprima.parseScript()` erfolgreich, `pytest -q` → **66 bestanden**, 1 Deprecation-Warning. Browser-Smoke im isolierten Verzeichnis: alle neuen Views mit echten Werten aus markierten Collector-Ereignissen, keine App-Konsolenfehler.
- Lastmessung: 100/100 Collector-Events angenommen, 33,9 req/s in der letzten isolierten Messung im lokalen TestClient, alle über die bestehende Pipeline verarbeitet. Die Gesamtsuite zeigte schwankende 16,0–38,2 req/s; Annahme und Persistenz sind die harten Prüfkriterien.
- Nicht real verifiziert: Wazuh (HTTP gemockt), Windows Event Forwarding, echte Firewalls, entfernte Collector und Docker-Image-Build.

## 14. Fazit und nächste Schritte

Die Plattform erfüllt den Kernauftrag: eigenständiges SOC mit echten Datenflüssen, nachvollziehbaren Ereignissen und Incidents, sicherer Rollen-/MFA-Trennung, auditierten Freigaben, funktionierender Live-UI und automatisierten Tests. Phase 2 ergänzt die Command-Center-Shell, Phase 3 IAM/RBAC/MFA und gehärtete Sessions, Phase 4 das SIEM-Core von Ingestion bis Alarm, Phase 5 Live-Ingestion, Verwaltung und technische Health-Überwachung. Der Dienst läuft auf `127.0.0.1:8443`, ohne bestehende Dienste zu beeinflussen.

Nächste Schritte nach Review:

1. Die Review-Branches in Reihenfolge reviewed und bewusst mergen; Phase 5 liegt als lokaler Commit auf dem neuen Branch.
2. Produktions-Secrets über einen Secrets-Manager setzen und Bootstrap-Passwort rotieren.
3. Wazuh, Syslog-TCP/TLS, externe Anreicherung und echte Threat-Intel-Zugangsdaten erst nach Bewertung der Netzwerkfreigaben und mit echten Zielsystemen aktivieren.
4. Reverse Proxy mit TLS vor die Loopback-Anwendung schalten, falls externer Zugriff oder entfernte Collector gewünscht sind.
5. Detection Rules, Korrelationsausnahmen, IoCs, Health-Schwellen und Retention an die operative Umgebung anpassen; erste Datenquelle nach `docs/SIEM-PHASE4-AUDIT.md` Abschnitt 17 bzw. `docs/PHASE5-LIVE-MONITORING.md` anlegen.
6. Eine echte Touch-/Viewport-Emulation der Mobilansicht, einen Dauerlasttest und die verifizierte Inbetriebnahme von Wazuh/Firewalls/Windows nachholen.
7. Docker-Image-Build nach Verfügbarkeit des Docker-Sockets erneut prüfen.

Ein GitHub-PR konnte nicht angelegt werden, da in dieser Umgebung kein Remote und kein `gh`-CLI verfügbar sind. Die PR-Vorlage liegt unter `docs/PR-Beschreibung.md`; es erfolgen kein Push und kein Merge ohne Review.


---

## Nachtrag 2026-11-29 – GitHub-Veröffentlichung

Zum Zeitpunkt des ursprünglichen Berichts gab es in dieser Umgebung kein
Git-Remote und kein `gh`-CLI; Push und Pull Request waren nicht möglich.
Inzwischen ist GitHub CLI `2.23.0` installiert und als `Xonni-star` angemeldet;
`origin = https://github.com/Xonni-star/soc-platform.git`. Alle 27 lokalen
Branches wurden am 2026-11-29 dorthin gepusht. Es wurden **keine** Pull
Requests erstellt und **keine** Branches gemergt. `data/` und `.env` sind via
`.gitignore` ausgeschlossen; keine Secrets oder Datenbankdateien wurden
übertragen.

Der GitHub-Remote ist ausschließlich Quellcode-Verwaltung und keine
Fachintegration mit `SecurityOps Platform`. Details: `docs/P32_FINAL_REPORT.md`,
Abschnitt 8.
