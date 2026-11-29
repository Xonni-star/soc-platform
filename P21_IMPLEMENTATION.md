# P21 – Implementierung: SOC Web Security & Application Protection Center

## Geänderte und neue Dateien
- `soc/db.py`: `SCHEMA_VERSION = 21`, `SCHEMA21` mit 17 `p21_*`-Tabellen, `_ensure_columns`
  für `p21_endpoints.host` und `_seed_web()` mit sicheren Defaults und der P4-Regel
  `p21-web-high`.
- `soc/web_intel.py`: lokaler, nicht ausführender OpenAPI-Parser, Redaction, Finding- und
  Risikobewertung, Korrelation mit P4/P7/P8/P10/P11/P18/P19, Dry-Run-Response mit
  Vier-Augen-Prinzip, Berichte und Audit.
- `soc/routers/web.py`: 27 API-Pfade mit strikten Pydantic-Modellen (`extra="forbid"`),
  Begründungspflicht und `security.require(...)`.
- `soc/app.py`: Router-Registrierung und WebSocket-Berechtigung `web.view`.
- `soc/config.py`: Limits und fix deaktivierte externe Zugriffe.
- `soc/iam_catalog.py`: sieben Berechtigungen, Rollenbündel, kritische Rechte.
- `static/index.html`, `static/js/app.js`, `static/css/soc.css`: eigene Hauptnavigation mit
  genau 16 funktionsfähigen Views, Aktions-Formularen und Statusfarben.
- `pytest.ini`: Marker `phase21`.
- `tests/test_phase21.py`: 13 isolierte Tests.

## Analyse
Ein importiertes OpenAPI-Dokument wird kanonisiert, gehasht und als nicht vertrauenswürdige
Eingabe behandelt. Erfasst werden Pfade, Methoden, Operationen, Parameter, Security Schemes,
dokumentierte Header, Cookies und `x-cors`-Angaben. Geheimnisartige Namen und Werte werden
redigiert; nur `[REDACTED]` und ein 16-Zeichen-Fingerprint werden gespeichert. Externe `$ref`
werden nicht aufgelöst, sondern als Finding dokumentiert.

Der Risikoscore ist die Summe nachvollziehbarer Faktoren: fehlende Authentifizierung bei
zustandsändernden Methoden, Geheimnisse in Parametern oder Headern, fehlende
Cookie-Sicherheitsattribute, CORS-Platzhalter mit Credentials, sensible Pfade, externe `$ref`,
sowie echte Treffer aus P7/P8/P18/P19. Die Stufen sind `low`, `medium`, `high`, `critical`
und `unbekannt`.

## Korrelation
- P4/P10: Bei `high` oder `critical` wird ein normales `events`-Ereignis mit
  `source = PHASE21-WEB` angelegt und von `detection.evaluate_event()` und `soar.evaluate()`
  ausgewertet; die P21-Regel `p21-web-high` erzeugt Alerts und ggf. Incidents.
- P7: aktive IOCs werden über Hostnamen und Pfadbestandteile gematcht.
- P8/P11: offene Schwachstellen mit passender Asset-ID oder CVE im Pfad werden verknüpft und
  um den vorhandenen P11-Risikokontext ergänzt.
- P18: CIs werden über IP oder Namen gematcht; unverifizierte Treffer bleiben gekennzeichnet.
- P19: bei authentifizierten Endpunkten werden Benutzer- und Systemverknüpfungen inklusive
  vorhandenem P19-Risiko-Snapshot angezeigt.

## Response
Response-Aktionen sind ausschließlich lokale Dry-Runs (`waf_rule_request`,
`rate_limit_request`, `cookie_hardening_request`, `credential_rotation_request`,
`awareness_followup`). `dry_run=false` wird mit HTTP 400 abgelehnt. Kritische Aktionen
benötigen `web.response.approve`, zwei unterschiedliche Genehmiger und dürfen nicht vom
Antragsteller selbst freigegeben werden. Der Endzustand `approved_manual` dokumentiert, dass
die Umsetzung manuell außerhalb des SOC erfolgt.

## Audit
`audit_change()` schreibt den zentralen `audit_log` und zusätzlich `p21_audit_events` mit
Akteur, Aktion, Objekt, Zeitpunkt, alt/neu und Begründung. Import, Analyse-Lauf,
Finding-Entscheidungen, Response-Anträge und Freigaben, Berichte sowie Einstellungsänderungen
sind vollständig erfasst; Geheimniswerte werden vor der Protokollierung maskiert.
