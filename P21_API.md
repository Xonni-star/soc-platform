# P21 – API (`/api/web`)

Die API hat 27 Pfade. Lesezugriffe benötigen `web.view`. Jede schreibende Operation verlangt
eine nicht leere Begründung (`reason`) und wird zentral auditiert. Strikte Pydantic-Modelle
verbieten unbekannte Felder (`extra="forbid"`).

## Leseendpunkte
| Pfad | Inhalt |
|---|---|
| `/overview` | Kennzahlen und Grenzen der lokalen Analyse |
| `/specs` | importierte Spezifikationen |
| `/specs/{spec_uid}` | Spezifikation mit Endpunktliste |
| `/endpoints` | Endpunkte mit Risiko- und Auth-Filter |
| `/endpoints/{endpoint_uid}` | Endpunkt inkl. Parametern, Findings, P7/P8/P18/P19-Korrelation, Events und Response |
| `/parameters`, `/secrets` | Parameter und redigierte Geheimnisse |
| `/auth`, `/headers`, `/cookies`, `/cors` | Auth-Schemes, auffällige Header, Cookie-Flags, CORS |
| `/vulnerabilities` | P8-Schwachstellen mit P11-Risikokontext |
| `/threat-intel` | lokale IOC-Treffer und vorhandene Feeds |
| `/assets` | P18-CI-Zuordnungen inklusive Verifikationsstatus |
| `/events`, `/detection` | P4-Regelausführungen, Alerts, SOAR und verknüpfte Events |
| `/findings` | Befunde mit Status- und Schwerefilter |
| `/response-actions`, `/audit`, `/settings` | Dry-Runs, Audit-Kette und Grenzwerte |

## Schreibend
| Methode | Pfad | Berechtigung |
|---|---|---|
| POST | `/specs` | `web.spec.import` |
| POST | `/refresh` | `web.analyze` |
| PATCH | `/findings/{finding_uid}` | `web.analyze` |
| POST | `/response-actions` | `web.response.manage` |
| POST | `/response-actions/{action_uid}/approve` | `web.response.approve` |
| POST | `/endpoints/{endpoint_uid}/report` | `web.export` |
| POST | `/settings` | `web.settings.manage` |

## Fehlerverhalten
- `404` für unbekannte UIDs, `400` für ungültige Werte oder fehlende Vorbedingungen.
- `422` bei fehlender Begründung oder unbekannten Feldern.
- `403` bei fehlender Berechtigung; `401` ohne gültige Session.
- `dry_run=false` wird mit `400` abgelehnt: P21 führt keine produktiven Response-Aktionen aus.

## Beispiel
```json
POST /api/web/specs
{
  "source": "manual",
  "source_ref": "openapi.json",
  "document": {
    "openapi": "3.0.0",
    "info": {"title": "Beispiel API", "version": "1.0"},
    "servers": [{"url": "https://api.example.test"}],
    "paths": {
      "/admin/config": {
        "post": {
          "parameters": [{"name": "api_token", "in": "query", "example": "supersecrettoken123"}],
          "responses": {"200": {"description": "OK"}}
        }
      }
    }
  },
  "reason": "PHASE21-Manual: lokale OpenAPI-Analyse"
}
```

Das Beispiel erzeugt einen `missing_auth`-Finding, einen `secret_in_query`-Finding und
speichert den Beispielwert ausschließlich als `[REDACTED]` mit Fingerprint.
