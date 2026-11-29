# P21 – Datenmodell (additives Schema 21)

`SCHEMA_VERSION = 21`. Die 17 `p21_*`-Tabellen werden idempotent angelegt; bestehende Daten
werden nicht migriert oder überschrieben. `p21_endpoints.host` wird zusätzlich über
`_ensure_columns` nachgezogen.

| Tabelle | Zweck |
|---|---|
| `p21_specs` | Hash, Name, Version, Quelle, Pfad-/Endpunktzahl – kein Originaldokument |
| `p21_endpoints` | normalisierte Methode, Pfad, Host, Auth-Status, Score und Risikostufe |
| `p21_parameters` | Name, Ort, Typ, redigiertes Beispiel, Geheimnismerkmal |
| `p21_secrets` | Art, Ort, `[REDACTED]` und Fingerprint – niemals Klartext |
| `p21_auth_schemes` | dokumentierte Security Schemes, Status immer `unbekannt` |
| `p21_headers` | auffällige Header mit redigiertem Wert |
| `p21_cookies` | vorhandene und fehlende Sicherheitsattribute, Risikoscore |
| `p21_cors` | dokumentierte Origin, Credentials, Methoden und Score |
| `p21_findings` | begründete Befunde mit Status und Owner |
| `p21_vuln_links` | echte Treffer in vorhandenen P8-Schwachstellen |
| `p21_ioc_links` | echte Treffer in aktiven P7-IOCs |
| `p21_asset_links` | P18-CI-Zuordnung inklusive Verifikationsstatus |
| `p21_events` | Link von Endpunkt zu echten `events` inklusive Alert-/Incident-Folge |
| `p21_response_actions` | Dry-Run, Antragsteller, Status, Freigaben und Begründung |
| `p21_approvals` | einzelne Freigaben mit Genehmiger, Entscheidung und Begründung |
| `p21_settings` | Grenzwerte; externe Zugriffe sind fix gesperrt |
| `p21_audit_events` | eigene Audit-Kette zusätzlich zum zentralen `audit_log` |

## Integrität und Dedup
- `p21_specs(source, spec_hash)` ist eindeutig; identische Dokumente werden abgelehnt.
- `spec_hash` ist ein SHA-256 über die kanonisierte Spezifikation; Endpunkt-, Parameter-,
  Geheimnis-, Cookie-, Header-, CORS-, Finding- und Link-UIDs sind deterministisch.
- UID-Schemata: `PHASE21-SPEC-*`, `PHASE21-EPT-*`, `PHASE21-PRM-*`, `PHASE21-SEC-*`,
  `PHASE21-SCH-*`, `PHASE21-HDR-*`, `PHASE21-COK-*`, `PHASE21-CRS-*`, `PHASE21-FND-*`,
  `PHASE21-VUL-*`, `PHASE21-IOC-*`, `PHASE21-AST-*`, `PHASE21-EVT-*`, `PHASE21-ACT-*`,
  `PHASE21-APR-*`.
- Foreign Keys verhindern verwaiste Endpunkte, Parameter, Geheimnisse und Response-Aktionen.

## Gesperrte Einstellungen
`web.url.fetch_enabled`, `web.active.scan_enabled`, `web.response.production_enabled` und
`web.approvals.required` sind fix vorgegeben und können nicht über die API geändert werden.
Änderbare Grenzwerte sind auf 1..100000 begrenzt und werden auditiert.
