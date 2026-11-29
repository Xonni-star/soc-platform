# P22 – Implementierung: SOC Cloud Security & Cloud Infrastructure Protection Center

## Geänderte und neue Dateien
- `soc/db.py`: `SCHEMA_VERSION = 22`, `SCHEMA22` mit 22 `p22_*`-Tabellen, Indizes,
  Unique-Constraints und Foreign Keys; `_seed_cloud()` mit gesperrten Defaults und der
  P4-Regel `p22-cloud-high`.
- `soc/cloud_intel.py`: lokaler Inventarparser ohne Netzwerkzugriff, Redaction,
  Connector-Vorbereitung, Finding-/Risikobewertung, Korrelation mit P4/P6/P7/P8/P10/P11/P12/
  P18/P19, Dry-Run-Response mit Vier-Augen-Prinzip, Berichte und Audit.
- `soc/routers/cloud.py`: 28 API-Pfade mit strikten Pydantic-Modellen, Begründungspflicht
  und `security.require(...)`.
- `soc/app.py`: Router-Registrierung und WebSocket-Berechtigung `cloud`.
- `soc/config.py`: Limits, gesperrte externe Zugriffe.
- `soc/iam_catalog.py`: acht Berechtigungen, vier Rollenbündel und fünf kritische Rechte.
- `static/index.html`, `static/js/app.js`, `static/css/soc.css`: 21 Views, Navigation,
  Formulare, Statusfarben und strikte ID-Guards für Submit-Listener.
- `pytest.ini`: Marker `phase22`.
- `tests/test_phase22.py`: 15 isolierte Tests.

## Analyse
Ein Inventar wird kanonisiert, gehasht und als nicht vertrauenswürdige Eingabe behandelt.
Erfasst werden Ressourcen mit Provider, Account, Region, Typ, Attributen und Tags, Dienste,
Cloud-Principals und Berechtigungen, Netzwerkbereiche, Storage, Verschlüsselungsstatus,
Geheimnisartikel, Konfigurationen und Compliance-Tags. Geheimnisartige Namen und erkannte
Werte werden redigiert; nur `[REDACTED]` und ein 16-Zeichen-Fingerprint werden gespeichert.

Der Risikoscore ist die Summe nachvollziehbarer Faktoren: öffentliche Exposition, fehlende
Verschlüsselung, privilegierte Principals, weitreichende Berechtigungen, offene Netzwerke,
öffentlicher Storage, Geheimnisse in Attributen/Konfigurationen, unbekannte Provider sowie
echte Treffer aus P7/P8. Die Stufen sind `low`, `medium`, `high`, `critical` und `unbekannt`.

## Korrelation
- P4/P10: Bei `high` oder `critical` wird ein normales `events`-Ereignis mit
  `source = PHASE22-CLOUD` angelegt und von `detection.evaluate_event()` und `soar.evaluate()`
  ausgewertet; die P22-Regel `p22-cloud-high` erzeugt Alerts und ggf. Incidents.
- P6: Verknüpfte Incidents werden über `incident_events` aus den eigenen Ereignissen abgeleitet.
- P7: Aktive IOCs werden über IP, Name, Account, Region, Attribute und Tags gematcht.
- P8/P11: Offene Schwachstellen werden über Asset-ID oder CVE gematcht; der P11-Risikokontext
  wird über die verknüpfte P18-CI ergänzt.
- P12: Compliance-Tags werden nur bei vorhandenem Control-Code oder vorhandener Control-ID
  verknüpft; der aktuelle Assessment-Status wird angezeigt.
- P18: CIs werden über IP oder Namen gematcht; unverifizierte Treffer bleiben gekennzeichnet.
- P19: Benutzer- und Systemverknüpfungen werden über Principal-Referenz und Ressourcenmerkmale
  gematcht; vorhandene P19-Risiko-Snapshots werden angezeigt.

## Response
Response-Aktionen sind ausschließlich lokale Dry-Runs (`network_policy_request`,
`storage_acl_request`, `credential_rotation_request`, `permission_review_request`,
`incident_followup`). `dry_run=false` wird mit HTTP 400 abgelehnt. Kritische Aktionen benötigen
`cloud.response.approve`, zwei unterschiedliche Genehmiger und dürfen nicht vom Antragsteller
selbst freigegeben werden. Der Endzustand `approved_manual` dokumentiert, dass die Umsetzung
manuell außerhalb des SOC erfolgt.

## Audit
`audit_change()` schreibt den zentralen `audit_log` und zusätzlich `p22_audit_events` mit
Akteur, Aktion, Objekt, Zeitpunkt, alt/neu und Begründung. Import, Analyse-Lauf,
Connector-Vorbereitung, Finding-Entscheidungen, Response-Anträge und Freigaben, Berichte sowie
Einstellungsänderungen sind vollständig erfasst; Geheimniswerte werden vor der Protokollierung
maskiert.
