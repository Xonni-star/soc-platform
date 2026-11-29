# P28 – Security Audit / Sicherheitsprüfung

## 1. Bedrohungsmodell

P28 verarbeitet Architekturbeschreibungen, UIDs fremder Module, Review- und
Evidenzreferenzen sowie Begründungen. Als nicht vertrauenswürdig gelten alle
API-Eingaben, importierten JSON-Dokumente und vom Browser übermittelten Filter.
Zu schützen sind:

- Integrität der Dokumentation (keine erfundenen Fakten, keine stillen
  Änderungen);
- Vertraulichkeit (keine Secrets, E-Mails, Telefonnummern oder Tokens in
  Reports/Audits);
- Ownership-Grenzen (keine Schreibzugriffe auf P18/P19/P22/P24/P11/P12/P8);
- Produktivwirkung (keine Netzwerkverbindung, kein Scanning, keine
  automatische Architekturänderung, keine Sanktion).

## 2. Harte Integrationsgrenzen

| Flag | Wert | Wirkung |
|---|---|---|
| `ARCHSEC_EXTERNAL_FEED_ENABLED` | konstant `False` | keine externen Architektur-Feeds |
| `ARCHSEC_CONNECTOR_VERIFICATION_ENABLED` | konstant `False` | keine Anbieter-/Connectoren-Verifikation |
| `ARCHSEC_EXTERNAL_AI_ENABLED` | konstant `False` | keine externe KI-Analyse |
| `ARCHSEC_LIVE_DISCOVERY_ENABLED` | konstant `False` | kein Live-Scanning/Discovery |
| `ARCHSEC_AUTO_CHANGE_ENABLED` | konstant `False` | keine automatische Architekturänderung |
| `ARCHSEC_AUTO_SANCTION_ENABLED` | konstant `False` | keine automatischen Sanktionen |

Die Flags sind Modulkonstanten in `soc/config.py`, keine Environment-Variablen
und keine API-Settings. `p28_flag_state` speichert sie mit `locked=1` und
`value_text='False'`. Ein Updateversuch wird mit HTTP 400 abgelehnt.

## 3. Eingabevalidierung und Redaction

- Alle Request-Modelle erben `StrictModel` mit `extra='forbid'`.
- `reason` ist überall auf 1–500 Zeichen begrenzt und darf nicht nur Leerraum
  sein.
- `redact()` entfernt Steuerzeichen und maskiert Bearer-/API-/Session-Tokens,
  Passwort-Zuweisungen, E-Mail-Adressen und Telefonnummern.
- `_redact_document()` begrenzt Tiefe (4), Listenlänge (200) und Textlänge
  (2000 Zeichen) und wendet dieselbe Redaction auf importierte JSON-Dokumente
  an.
- `_check_injection()` nutzt `ai.check_injection()`. Bei Treffern wird
  `ai.record_injection(...)` mit `block` geschrieben, das Transaktions-Commit
  erfolgt vor der Exception, und die Anfrage wird mit HTTP 400 abgelehnt.
- UID-/Titel-Felder werden auf sichere Zeichen reduziert; `limit` liegt
  serverseitig zwischen 1 und 500.

Der Test `test_local_import_redacts_secrets` verifiziert, dass ein importiertes
`password=...` in keiner `p28_*`-Textspalte im Klartext landet.

## 4. Connector- und Importsicherheit

- `POST /connectors` erzeugt ausschließlich `status='prepared_unverified'`,
  `enabled=0`, `verified=0`, `network_calls=0` und
  `credential_ref='[REDACTED]'`.
- `POST /connectors/{uid}/test` und `/retry` erzeugen lokale
  `p28_connector_tests` mit `result='not_verified'`, `checked=0`,
  `network_calls=0`; es wird keine URL geöffnet.
- `POST /sources/import` akzeptiert nur ein lokales JSON-Objekt mit Injection-
  Prüfung, Redaction und Begründung. Externe Feeds sind nicht implementiert.
- Es gibt keine Endpunkte für Fetch, Proxy, Live-Collection, Deployment oder
  Sanktion.

## 5. Datenintegrität und Ownership

- P28 referenziert P18/P19/P22/P24/P11/P12/P8 ausschließlich über UID-Strings
  in `p28_references` und fachlichen Feldern. Es übernimmt keine Ownership und
  schreibt keine fremden Tabellen.
- Der statische Test erlaubt im Service nur `p28_*`-Schreiboperationen sowie
  zentrale Tabellen (`audit_log`, `schema_meta`, `ai_injection_events`).
- Reviews und Evidenzen entstehen nur durch explizite lokale Dokumentation;
  lesende Endpunkte erzeugen keine Einträge. Der Test
  `test_reads_do_not_invent_reviews_or_evidence` prüft unveränderte Zähler.
- Fehlende Daten bleiben immer `value=None`, `value_kind='missing'`,
  `data_available=0`. Eine leere Datenbank wird nicht als gute Posture
  interpretiert.
- Freigaben ändern nichts automatisch (`automatic_change=false`); doppelte
  Freigaben werden abgelehnt.

## 6. Auditierbarkeit

Jede Mutation schreibt:

1. einen zentralen Eintrag via `db.audit(...)` mit Actor, IP, Entity, IDs und
   JSON-Detail inklusive Reason;
2. einen P28-Eintrag in `p28_audit` mit altem und neuem Wert.

Exporte schreiben zusätzlich `p28_reports` und `p28_export_audit` mit
`X-Report-Uid`, Format, Zeilen-, Byte-Zahl und Actor. Posture-Bewertungen
schreiben `p28_posture_scores` und `p28_posture_history`; Neuberechnungen
schreiben versionierte `p28_data_points` und `p28_snapshots`.

## 7. Frontend-Sicherheit

- Alle Daten kommen von der eigenen API; es gibt keine externen Skripte,
  CDNs oder direkten fremden Fetch-Aufrufe.
- Alle Ausgaben laufen über `esc(...)`; Details werden als Text in `<pre>`
  dargestellt, nicht als HTML interpretiert.
- Buttons prüfen `can(...)`, die Durchsetzung erfolgt jedoch serverseitig.
- Es gibt keine Fake-Diagramme, keine automatischen Aktionen und keine toten
  Buttons; jede Aktion hat einen echten Handler.
- Lade-, Leer- und Fehlerzustände verhindern still verdeckte Fehler.

## 8. Prüfergebnisse

- Keine Netzwerkmarker (`requests.get`, `requests.post`, `urllib.request`,
  `socket.socket`, `httpx.Client`, `aiohttp.ClientSession`) in Service, Router
  oder Frontend.
- Keine Schreibzugriffe auf fremde Fachtabellen im Service.
- `extra='forbid'`, `archsec.view`, Reason- und Audit-Pflicht sind per Test
  erzwungen.
- `py_compile`, ESPrima-Parse und `git diff --check` ohne Findings.
- Siehe `P28_TEST_REPORT.md` für Testzahlen und Warnungen.

## 9. Bewusste Nicht-Implementierung

Folgendes ist **nicht implementiert** und wird nicht simuliert: externe
Feeds, Connectoren-Verifikation, externe KI, Live-Discovery, automatische
Architekturänderung, automatische Sanktionen, echte Deployment-Aktion,
SBOM/Provenance/Attestation als historische P28-Artefakte. Die lokale
Analyse ist deterministisch und wird als `local_deterministic` ausgewiesen,
nicht als externer KI-Service.
