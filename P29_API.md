# P29 Supply Chain Risk – API-Referenz

**Status:** implementiert und getestet. Basis: `soc/routers/supply_chain.py:21`,
registriert in `soc/app.py:104`. Exakt **55** eindeutige Pfade unter
`/api/supply-chain-risk` (verifiziert durch `tests/test_phase29.py::test_openapi_exact_55_paths`).

## 1. Autorisierung und Fehler

- Alle Pfade benötigen einen gültigen JWT.
- Lesende Pfade: `supply.view`.
- Schreibende Pfade: zusätzlich das in der Tabelle genannte `supply.*`-Recht.
- Alle Schreibkörper nutzen `extra='forbid'`; unbekannte Felder → HTTP 422.
- Begründungen sind 1–500 Zeichen; leere Begründung → HTTP 400.
- Nicht gefundene Entitäten → HTTP 404; ungültige Werte/Entitäten → HTTP 400.

## 2. Pfade

Die Tabelle listet 59 Methoden/Pfad-Kombinationen auf **55 eindeutigen Pfaden**
(vier Pfade werden mit GET und POST registriert).

| Methode | Pfad (Suffix zu `/api/supply-chain-risk`) | Recht (zusätzlich zu `supply.view`) |
|---|---|---|
| GET | `/overview` | – |
| GET | `/settings` | – |
| POST | `/settings` | `supply.settings.manage` |
| GET | `/settings/hard-boundaries` | – |
| GET | `/audit` | – |
| GET | `/health` | – |
| GET | `/sources` | – |
| POST | `/sources/import` | `supply.source.manage` |
| GET | `/connectors` | – |
| POST | `/connectors` | `supply.connector.manage` |
| GET | `/connector-tests` | – |
| GET | `/connector-tests/{test_uid}` | – |
| POST | `/connectors/{connector_uid}/test` | `supply.connector.manage` |
| GET | `/entities/{table}` | – |
| POST | `/entities/{table}` | passendes `supply.*`-Recht |
| POST | `/entities/{table}/{uid}` | passendes `supply.*`-Recht |
| GET | `/suppliers` | – |
| GET | `/suppliers/{supplier_uid}/assessments` | – |
| GET | `/products` | – |
| GET | `/components` | – |
| GET | `/dependencies` | – |
| GET | `/artifacts` | – |
| GET | `/artifacts/{artifact_uid}/hashes` | – |
| GET | `/declarations` | – |
| GET | `/declarations/{declaration_uid}/items` | – |
| GET | `/access-references` | – |
| GET | `/references` | – |
| GET | `/search` | – |
| GET | `/risks` | – |
| GET | `/risks/{risk_uid}/treatments` | – |
| GET | `/incidents` | – |
| GET | `/incidents/{incident_uid}/impacts` | – |
| GET | `/reviews` | – |
| GET | `/reviews/{review_uid}/findings` | – |
| GET | `/exceptions` | – |
| GET | `/exceptions/{exception_uid}/conditions` | – |
| GET | `/posture` | – |
| POST | `/posture/assess` | `supply.posture.manage` |
| GET | `/posture/history` | – |
| GET | `/evidence` | – |
| GET | `/evidence/links` | – |
| GET | `/changes` | – |
| GET | `/changes/{change_uid}/impacts` | – |
| GET | `/gaps` | – |
| GET | `/initiatives` | – |
| GET | `/metrics` | – |
| GET | `/data-points` | – |
| GET | `/snapshots` | – |
| GET | `/baseline` | – |
| GET | `/analysis` | – |
| POST | `/analysis` | `supply.posture.manage` |
| GET | `/notifications` | – |
| GET | `/approvals` | – |
| POST | `/approvals/{approval_uid}/decide` | `supply.settings.manage` |
| POST | `/recalculate` | `supply.posture.manage` |
| GET | `/reports/catalog` | – |
| GET | `/reports` | – |
| POST | `/reports/generate` | `supply.export` |
| GET | `/export-audit` | – |

## 3. request/response-Beispiele

### Entität anlegen

```
POST /api/supply-chain-risk/entities/p29_suppliers
Authorization: Bearer <token>
Content-Type: application/json

{"data": {"title": "Lieferant A", "country": "DE", "tier": "1"},
 "reason": "Lieferant lokal dokumentiert"}
```

Antwort: `{"uid": "SUPPLY-SUPPLIER-...", "table": "p29_suppliers"}`.
Die UID wird aus lokalem Inhalt und Zufallsanteil deterministisch-formatierte
gebildet; es werden keine externen IDs erfragt.

### Risikoposture bewerten

```
POST /api/supply-chain-risk/posture/assess
{"reason": "Lokale Bewertung nach Dokumentation"}
```

Antwort enthält `value`, `value_kind`, `data_available`, `method` und die
verwendeten `inputs`. Ohne dokumentierte Fakten bleibt `value=None` und
`value_kind='missing'`.

### Bericht exportieren

```
POST /api/supply-chain-risk/reports/generate
{"report_type": "supplier_register", "format": "csv", "reason": "Monatsbericht"}
```

Antwort: echte CSV-Bytes mit `Content-Disposition` und `X-Report-Uid`.
Unterstützte Formate: `json`, `csv`, `pdf`.

## 4. Harte Grenzen

`GET /settings/hard-boundaries` liefert die sechs deaktivierten Flags und
`all_disabled=true`, `network_access=false`, `external_feed=false`,
`signature_verification=false`, `provenance_verification=false`,
`auto_sanction=false`, `auto_patch_recommendation=false`. Details:
`P29_SECURITY_AUDIT.md`.
