# P31 – API-Vertrag (`/api/global-threat-intelligence`)

Exakt 55 eindeutige Pfade unter `/api/global-threat-intelligence`. Alle Endpunkte erfordern Authentifizierung. GET-Endpunkte benötigen mindestens `gtintel.view`; Mutationen benötigen das genannte Recht, ein nicht leeres `reason` und erzeugen Audit-Einträge. Request-Modelle verwenden `extra="forbid"`. Es gibt keine Netzwerk-, Fetch-, Proxy-, Live-Feed- oder destruktiven Massen-Endpunkte.

| # | Pfad | Methoden | Recht (Mutation) |
|---:|---|---|---|
| 1 | `/overview` | GET | – |
| 2 | `/settings` | GET, POST | `gtintel.policy.manage` |
| 3 | `/settings/hard-boundaries` | GET | – |
| 4 | `/audit` | GET | – |
| 5 | `/health` | GET | – |
| 6 | `/sources` | GET, POST | `gtintel.source.manage` |
| 7 | `/sources/import` | POST | `gtintel.source.manage` |
| 8 | `/connectors` | GET, POST | `gtintel.connector.manage` |
| 9 | `/connector-tests` | GET | – |
| 10 | `/connector-tests/{test_uid}` | GET | – |
| 11 | `/connectors/{connector_uid}/test` | POST | `gtintel.connector.manage` |
| 12 | `/connectors/{connector_uid}/retry` | POST | `gtintel.connector.manage` |
| 13 | `/entities/{table}` | GET, POST | je Tabelle: `gtintel.source.manage`, `gtintel.connector.manage`, `gtintel.indicator.manage`, `gtintel.feed.manage`, `gtintel.actor.manage`, `gtintel.campaign.manage`, `gtintel.observation.manage`, `gtintel.signal.manage`, `gtintel.correlation.manage`, `gtintel.score.manage`, `gtintel.mitre.manage`, `gtintel.exposure.manage`, `gtintel.remediation.manage`, `gtintel.risk.manage`, `gtintel.watchlist.manage`, `gtintel.hunt.manage`, `gtintel.policy.manage` oder `gtintel.report.manage` |
| 14 | `/correlations` | GET | – |
| 15 | `/catalog` | GET | – |
| 16 | `/indicators` | GET, POST | `gtintel.indicator.manage` |
| 17 | `/indicators/{indicator_uid}/sightings` | GET, POST | `gtintel.indicator.manage` |
| 18 | `/feeds` | GET, POST | `gtintel.feed.manage` |
| 19 | `/feeds/ingest` | POST | `gtintel.feed.manage` |
| 20 | `/actors` | GET, POST | `gtintel.actor.manage` |
| 21 | `/actors/{actor_uid}/profile` | GET | – |
| 22 | `/campaigns` | GET, POST | `gtintel.campaign.manage` |
| 23 | `/campaigns/{campaign_uid}/timeline` | GET | – |
| 24 | `/observations` | GET, POST | `gtintel.observation.manage` |
| 25 | `/signals` | GET, POST | `gtintel.signal.manage` |
| 26 | `/signals/{signal_uid}/correlate` | POST | `gtintel.correlation.manage` |
| 27 | `/scores` | GET | – |
| 28 | `/scores/history` | GET | – |
| 29 | `/mitre` | GET | – |
| 30 | `/mitre/coverage` | GET | – |
| 31 | `/exposure` | GET | – |
| 32 | `/exposure/assess` | POST | `gtintel.exposure.manage` |
| 33 | `/vulnerabilities` | GET | – |
| 34 | `/assets` | GET | – |
| 35 | `/remediation` | GET, POST | `gtintel.remediation.manage` |
| 36 | `/risks` | GET | – |
| 37 | `/risk/score` | POST | `gtintel.risk.manage` |
| 38 | `/geopolitics` | GET | – |
| 39 | `/watchlist` | GET, POST | `gtintel.watchlist.manage` |
| 40 | `/hunt-queue` | GET, POST | `gtintel.hunt.manage` |
| 41 | `/metrics` | GET | – |
| 42 | `/ai-analyses` | GET, POST | `gtintel.ai.analyze` |
| 43 | `/reports/catalog` | GET | – |
| 44 | `/reports` | GET | – |
| 45 | `/reports/generate` | POST | `gtintel.export` |
| 46 | `/notifications` | GET | – |
| 47 | `/export-audit` | GET | – |
| 48 | `/recalculate` | POST | `gtintel.score.manage` |
| 49 | `/baseline` | GET | – |
| 50 | `/data-points` | GET | – |
| 51 | `/snapshots` | GET | – |
| 52 | `/snapshot-series` | GET | – |
| 53 | `/approvals` | GET, POST | `gtintel.policy.manage` |
| 54 | `/objectives` | GET, POST | `gtintel.policy.manage` |
| 55 | `/initiatives` | GET, POST | `gtintel.policy.manage` |

## Berichtstypen (11)

`daily_threat_brief`, `weekly_threat_brief`, `monthly_threat_brief`, `geopolitical_risk`, `actor_profile`, `campaign_tracking`, `indicator_trends`, `exposure_assessment`, `mitre_coverage`, `remediation_priorities`, `executive_threat_brief`.

## Exportformate

Formate: `json`, `csv`, `xlsx`, `pdf`. Jeder Export liefert `X-Report-Uid` und `Content-Disposition: attachment`. Unbekannte Typen/Formate werden mit Validierungsfehler abgelehnt. Jeder Export erzeugt einen Eintrag in `p31_export_audit`.

## Connectors und Ingest-Grenzen

- `/connectors/{connector_uid}/test` und `/retry` führen **keine** Netzwerkverbindung aus. Sie schreiben nur lokale Status-/Audit-Einträge im Zustand `prepared_unverified`.
- `/feeds/ingest` akzeptiert nur lokal bereitgestellte, geprüfte Referenzdaten; keine Live-Feed-Abholung, kein externer Abruf.
- `/sources/import` akzeptiert nur lokale JSON-Referenzen mit `reason`, Schema-Prüfung, Größenlimit und Redaction.

## Antwortprinzip

Aggregationen liefern `period`, `items`, `value_kind`, `data_available`, `data_quality`, `sources`, `limitations`, `model_version` und `generated_at`. Fehlende Quellen ergeben `value = null`, `value_kind = "missing"`, `data_available = 0`. Schätzungen/Prognosen werden nie als gemessen markiert.
