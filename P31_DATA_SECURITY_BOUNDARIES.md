# P31 – Datensicherheits- und Integrationsgrenzen

## 1. Harte Flags (immer `False`)

Die folgenden 6 Flags sind hart deaktiviert, nicht über API, Settings oder Environment umschaltbar und im Audit/Health sichtbar:

| Flag | Bedeutung | Erlaubt |
|---|---|---|
| `GTINTEL_EXTERNAL_FEED_ENABLED` | Externe Threat-Feeds | Nein, immer `False` |
| `GTINTEL_CONNECTOR_VERIFICATION_ENABLED` | Verifizierte Connector-Verbindungen | Nein, immer `False` |
| `GTINTEL_EXTERNAL_AI_ENABLED` | Externe KI-Provider | Nein, immer `False` |
| `GTINTEL_EXTERNAL_NOTIFICATIONS_ENABLED` | Externe Benachrichtigungen | Nein, immer `False` |
| `GTINTEL_LIVE_COLLECTION_ENABLED` | Live-Sammlung/Abfragen | Nein, immer `False` |
| `GTINTEL_AUTO_ATTRIBUTION_ENABLED` | Automatische Attribution | Nein, immer `False` |

## 2. Connectors-Verhalten

Alle P31-Connectoren sind ausschließlich `prepared_unverified`.

- Anlage/Update dokumentiert nur Metadaten: Name, Typ, Zweck, erwartete Datenklasse, Owner, Notiz.
- Pflichtzustand: `enabled = 0`, `verified = 0`, `health = "nicht abgefragt"`, `quota = "nicht abgefragt"`, `rate = "nicht abgefragt"`, `permissions = "unbekannt"`.
- Endpunkte, Token-Referenzen und Secrets werden maskiert/redigiert gespeichert; keine Klartext-Credentials.
- `/connectors/{connector_uid}/test` und `/retry` erzeugen nur lokale Status-/Audit-Einträge ohne Netzwerkzugriff, ohne DNS, ohne HTTP, ohne Sockets.
- Keine Live-Feeds, keine Feed-Synchronisierung, keine automatische Abholung, keine externen Webhooks.

## 3. Datenquellen und Vertrauen

- Nur lokale SQLite-Tabellen der SOC-Plattform und explizit importierte lokale Referenzdokumente sind Quellen.
- P7 bleibt Owner von IOCs, Feeds, Actors, MITRE-Techniken; P8 bleibt Owner von Vulnerabilities und Assets. P31 speichert nur Referenzen und abgeleitete `p31_*`-Datensätze.
- Keine externen Netzwerkaufrufe, keine Fetch-/Proxy-Endpunkte, keine SMTP-/Webhook-Zustellung.
- Keine HR-/Kosten-Feeds. Keine externen Sanktions-, Personen- oder Zahlungsdatenquellen.
- Importe nicht vertrauenswürdiger lokaler JSON-Dokumente erfordern `reason`, Größen-/Anzahlgrenzen, Schemaprüfung (`extra="forbid"`), Redaction und Audit.

## 4. Datenqualität und Entscheidungsgrenzen

- Pflichtfelder je Bewertung/Metric: `value_kind`, `data_available`, `data_quality`, `sources`, `limitations`, `model_version`.
- `missing` ⇒ `value = null`, `data_available = 0`; niemals `0`, niemals „grün“, niemals gute Performance.
- `measured`, `estimated`, `forecast`, `missing` dürfen nicht vermischt oder stillschweigend umgewandelt werden.
- Keine erfundenen Actors, Campaigns oder Attributionen. Ein einzelner Indikator, Alert oder Medienhinweis erzeugt keine bestätigte Attribution, keine bestätigte Kampagne und keine automatische Sanktion/Personalmaßnahme.
- P23/P28/P29- oder externe Kontexte werden nur als `unavailable`/`missing` referenziert, wenn nicht lokal vorhanden.

## 5. KI-Grenzen

- Nur lokal-deterministische Analyse. `GTINTEL_EXTERNAL_AI_ENABLED` bleibt `False`.
- Jeder Prompt/Import/Analyseinput läuft durch P13-Injection-Guard; Treffer werden mit `ai.record_injection()` auditierbar protokolliert.
- KI-Ausgaben sind Vorschläge mit Quellen, Unsicherheiten, Limitierungen und `model_version`; keine automatischen Attributions-, Sanktions-, Exportkontroll- oder Personalentscheidungen.
- Keine `eval`/`exec`, keine dynamischen Codepfade aus Nutzereingaben.

## 6. RBAC, Audit und Export

- Alle Endpunkte authentifiziert; GETs mindestens `gtintel.view`.
- Mutationen erfordern spezifisches Recht, nicht leeres `reason`, serverseitige Prüfung und Audit-Eintrag.
- Exporte (`json`, `csv`, `xlsx`, `pdf`) enthalten `X-Report-Uid` und `Content-Disposition: attachment`.
- Jeder Export wird in `p31_export_audit` und im zentralen Audit protokolliert (Akteur, Zeit, Typ, Format, Filter, Zeilen, Bytes, IP/Context).
- Secrets, Tokens, E-Mail-Adressen, Telefonnummern und Credential-Referenzen werden in API, UI, Logs und Exporten maskiert.
