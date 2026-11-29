# P20 – Datenmodell (additives Schema 20)

`SCHEMA_VERSION = 20`. Die 17 `p20_*`-Tabellen werden idempotent über `CREATE TABLE IF NOT EXISTS`
angelegt; bestehende Daten werden nicht migriert oder überschrieben.

| Tabelle | Zweck |
|---|---|
| `p20_messages` | Normalisierte Nachricht, Hash, Risiko, Klasse, Kampagne, Event-Link |
| `p20_headers` | Einzelne Header mit Verdachtsmarkierung und Redaction |
| `p20_attachments` | Dateiname, Typ, Größe, SHA-256, flags – keine Bytes auf Platte |
| `p20_urls` | Normalisierte URL, Host, Schema, Port, Pfad-Hash, SSRF-Flags |
| `p20_senders` | Absender-/Domänenstatistik und lokale Reputation |
| `p20_recipients` | Empfängerstatistik und P3/P19-Zuordnung |
| `p20_identity_links` | Nachricht zu Benutzer, Rolle, Konfidenz und P19-Risiko |
| `p20_activity` | Korrelierte Events, Logins und Auth-Ereignisse |
| `p20_campaigns` | Gemusterte Kampagnen mit Zeitfenster und Konfidenz |
| `p20_campaign_messages` | Zuordnung Nachricht zu Kampagne |
| `p20_findings` | Begründete Befunde mit Status und Owner |
| `p20_iocs` | Beobachtete Domain-/Hash-Werte aus der Analyse |
| `p20_threat_matches` | Echte Treffer mit vorhandenen P7-IOCs |
| `p20_injection_events` | Entfernte Prompt-Injection-Muster inkl. Ausschnitt |
| `p20_response_actions` | Dry-Run, lokale Markierung und Freigabe-Status |
| `p20_settings` | Grenzwerte; externe Zugriffe sind gesperrt |
| `p20_audit_events` | Eigene Audit-Kette zusätzlich zum zentralen `audit_log` |

## Integrität und Dedup
- `p20_messages(source, body_hash)` ist eindeutig; identische Nachrichten werden abgelehnt.
- `body_hash` ist ein SHA-256 über die kanonisierte Nachricht, `p20_attachments.sha256` über die
  unveränderten Anhangsbytes.
- UID-Schemata: `PHASE20-MSG-*`, `PHASE20-ATT-*`, `PHASE20-URL-*`, `PHASE20-FND-*`,
  `PHASE20-CAMP-*`, `PHASE20-IOC-*`, `PHASE20-MATCH-*`, `PHASE20-INJ-*`, `PHASE20-ACT-*`,
  `PHASE20-RESP-*`, `PHASE20-EVT-*`.
- Foreign Keys verhindern verwaiste Header, URLs, Anhänge, Findings und Response-Aktionen.

## Gesperrte Einstellungen
`email.url.fetch_enabled`, `email.external.ingest_enabled` und
`email.attachment.execution_enabled` sind fix `0` und können nicht über die API geändert werden.
Änderbare Grenzwerte sind bedarfsbasiert auf 1..100000 begrenzt und auditiert.
