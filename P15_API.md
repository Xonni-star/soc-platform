# P15 – API-Dokumentation

Basis: `/api/quality`. Alle Endpunkte erfordern ein gültiges Session-/Bearer-Token und eine serverseitige Berechtigungsprüfung.

| Methode | Pfad | Berechtigung | Zweck |
|---|---|---|---|
| GET | `/overview` | `quality.view` | Aggregate aus realen SOC-Tabellen plus Qualitätszähler |
| GET | `/modules` | `quality.view` | Modulbewertungen mit `value`, `status`, `reason` |
| GET | `/detection` | `quality.view` | Regelqualität und Analysten-Reviews |
| POST | `/detection/reviews` | `quality.review` | Review zu realem Alert mit Begründung |
| GET | `/data` | `quality.view` | Rohereignis-, Normalisierungs- und Quellenqualität |
| GET | `/integrations` | `quality.view` | Verbindungsstatus und Alter letzter Tests |
| GET | `/soar` | `quality.view` | Echte SOAR-Ausführungen und Freigabestatus |
| GET | `/performance` | `quality.view` | SIEM-Metriken, Worker-Status, Queue |
| GET | `/slo` | `quality.view` | Ziele und Auswertungen |
| POST | `/slo/targets` | `quality.slo.manage` | SLO-Ziel anlegen |
| POST | `/slo/evaluate` | `quality.slo.manage` | Ziele aus verfügbaren Metriken auswerten |
| GET | `/security` | `quality.view` | Audit-, Auth- und KI-Sicherheitskennzahlen |
| GET | `/ai/recommendations` | `quality.view` | Optionale, gekennzeichnete Empfehlungen |
| GET | `/test/profiles` | `quality.view` | Serverseitige Allowlist |
| GET | `/test/cases` | `quality.view` | Erkannte Testdateien und Marker |
| GET | `/test/runs` | `quality.view` | Testlaufhistorie mit Filtern |
| POST | `/test/runs` | `quality.test.run` | Isolierten Lauf starten |
| GET | `/test/runs/{run_uid}` | `quality.view` | Laufdetails inkl. echter stdout/stderr |
| POST | `/test/runs/{run_uid}/cancel` | `quality.test.cancel` | Abbruch anfordern und auditieren |
| GET/POST/PATCH | `/issues`, `/issues/{uid}`, `/issues/{uid}/comments` | `quality.view` / `quality.issue.manage` | Issue-Lebenszyklus |
| GET/POST/PATCH | `/rcas`, `/rcas/{uid}` | `quality.view` / `quality.rca.manage` | Root-Cause-Analysen |
| GET/POST/PATCH | `/improvements`, `/improvements/{uid}` | `quality.view` / `quality.improvement.manage` | Maßnahmen und Wirkung |
| GET/POST/PATCH | `/changes`, `/changes/{uid}` | `quality.view` / `quality.change.manage` | Änderungen und Verifikation |
| GET/POST | `/reports`, `/reports/{uid}/download` | `quality.view` / `quality.report.manage` | Berichte erzeugen und exakt herunterladen |
| GET/POST | `/settings` | `quality.view` / `quality.settings.manage` | Einstellungen; `quality.ai.auto_apply` gesperrt |

## Konventionen

- Pagination über `limit` / `offset`, Filter über `status`, `profile`, `severity`, `q`; strikte Obergrenzen aus `soc/config.py`.
- Alle Mutationen verlangen `reason` (außer dort, wo der Service eine Standardbegründung setzt) und schreiben `audit_log`.
- Unbekannte Ressourcen liefern 404, fehlende Berechtigung 403, ungültige Eingabe 400.
- OpenAPI wird automatisch von FastAPI aus den Routern erzeugt (`/openapi.json`).
