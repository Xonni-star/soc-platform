# P20 – Implementierung

## Geänderte und neue Dateien
- `soc/db.py`: `SCHEMA_VERSION = 20`, `SCHEMA20` mit 17 Tabellen, `_seed_email()` mit
  sicheren Defaults und der P4-Regel `p20-phishing-high`.
- `soc/email_intel.py`: Parser, Redaction, URL-Risiko, Injection-Schutz, Scoring, Korrelation,
  Kampagnen, Findings, Response, Berichte und Audit.
- `soc/routers/email.py`: 29 API-Pfade mit strikten Modellen und `security.require(...)`.
- `soc/app.py`: Router-Registrierung und WebSocket-Berechtigung `email.view`.
- `soc/config.py`: Limits und fix deaktivierte externe Zugriffe.
- `soc/iam_catalog.py`: sieben Berechtigungen, Rollenbündel, kritische Rechte.
- `static/index.html`, `static/js/app.js`, `static/css/soc.css`: eigene Hauptnavigation mit
  22 funktionsfähigen Views, Aktions-Formularen und Statusfarben.
- `pytest.ini`: Marker `phase20`.
- `tests/test_phase20.py`: 14 isolierte Tests.

## Risikofaktoren
Authentifizierungsfehler, gespoofter Displayname, abweichende Reply-To-Domain,
Zugangsdaten-/Dringlichkeitsformulierungen, auffällige URLs, verdächtige Anhänge,
entfernte Prompt-Injections und bekannte IOCs fließen in einen nachvollziehbaren Score ein.
Die Stufen sind `low`, `medium`, `high`, `critical`; die Klassifikation ist
`no_obvious_indicator`, `needs_review`, `phishing_suspected` oder `unbekannt`.

## Korrelation
- P7: `detection.ioc_matches()` auf dem erzeugten Ereignis, Treffer in `p20_threat_matches`.
- P4/P10: `detection.evaluate_event()` und `soar.evaluate()` für Ereignisse ab `high`.
- P3/P19: Empfänger- und Absenderadressen werden mit `users` und `p19_identities` gematcht.
- Aktivität: `events`, `login_history` und `auth_events` im Zeitfenster −1 Tag bis +7 Tage.
- Kampagnen: Gruppierung nach Absenderdomäne plus URL-Host oder normalisiertem Betreff.

## Audit
`audit_change()` schreibt `audit_log` und `p20_audit_events` mit Akteur, Aktion, Objekt,
Zeitpunkt, alt/neu und Begründung. Berichte, Finding-Entscheidungen, Kampagnenstatus,
Response-Freigaben und Einstellungsänderungen sind vollständig erfasst.
