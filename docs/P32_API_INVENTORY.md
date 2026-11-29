# P32 – API-Inventar (OpenAPI-Ist-Zustand)

Stand: 2026-11-29. Grundlage: `FACTS.md` und die dort referenzierten Rohdaten
`/tmp/opencode/p32-staging/facts.json`. Die Zählung erfolgte mit isoliertem
`SOC_DATA_DIR` (`/tmp/opencode/p32-inventory`) aus dem generierten OpenAPI-Schema.
Gezählt werden **eindeutige Pfade**, nicht Operationen oder Methoden.

**Gesamt: 889 eindeutige OpenAPI-Pfade** in 46 Pfadgruppen (erstes Segment
nach `/api/`). Die Summe der Gruppenzählungen ergibt 889.

## Gruppenzählungen

| Pfadgruppe (`/api/<gruppe>/…`) | Eindeutige Pfade |
|---|---:|
| cloud | 64 |
| business-continuity | 58 |
| awareness | 55 |
| data-security | 55 |
| global-threat-intelligence | 55 |
| patch-operations | 55 |
| secmetrics | 55 |
| admin | 47 |
| command | 35 |
| forensics | 32 |
| identity | 32 |
| quality | 31 |
| intelligence | 30 |
| email | 29 |
| assets | 24 |
| web | 24 |
| governance | 22 |
| auth | 18 |
| ai | 17 |
| range | 17 |
| incident-workflow | 15 |
| live | 13 |
| center | 10 |
| incidents | 10 |
| alerts | 9 |
| intel | 8 |
| rules | 8 |
| sla | 8 |
| soar | 6 |
| system | 6 |
| network | 5 |
| notification-center | 5 |
| collectors | 3 |
| endpoints | 3 |
| events | 3 |
| explorer | 3 |
| incident-reports | 3 |
| vulnerabilities | 3 |
| analytics | 2 |
| correlation | 2 |
| ingest | 2 |
| notifications | 2 |
| reports | 2 |
| audit | 1 |
| health | 1 |
| search | 1 |

`FACTS.md` nennt daraus insbesondere `business-continuity` 58, `cloud` 64,
`awareness`, `data-security`, `global-threat-intelligence`, `patch-operations`
und `secmetrics` je 55, `admin` 47, `command` 35, `forensics`/`identity` je 32,
`quality` 31, `intelligence` 30, `email` 29, `web`/`assets` je 24,
`governance` 22, `auth` 18, `ai`/`range` je 17, `incident-workflow` 15 und
`live` 13. Die vollständige Verteilung steht in `facts.json` und ist oben
unverändert übernommen.

## P30 und P31

| Modul | Präfix | Pfade laut FACTS.md | Rechte | Tabellen |
|---|---|---:|---:|---:|
| P30 | `/api/secmetrics` | exakt 55 | 13 `secmetrics.*` | 43 `p30_*` |
| P31 | `/api/global-threat-intelligence` | exakt 55 | 21 `gtintel.*` | 43 `p31_*` |

Die 55 P30-Pfade stimmen exakt mit `P30_API.md` überein; die 55 P31-Pfade
wurden ebenfalls gegen die Moduldokumentation abgeglichen. Die Browserprüfung
zählte für P30 108 `/api/secmetrics`-Anfragen und für P31 59 P31-API-Anfragen,
jeweils ohne HTTP 4xx/5xx.

## Bekannte OpenAPI-Warnungen

Beim Schemaaufbau treten zwei `UserWarning`s zu doppelten Operation-IDs auf:

- `soc/routers/intelligence.py`
- `soc/routers/governance.py`

Nach `FACTS.md` sind die Endpunkte funktional und liefern keine 4xx/5xx;
die doppelten Operation-IDs sollten jedoch bereinigt werden. Die Warnungen
verändern weder die Pfadanzahl 889 noch die obigen Gruppenzählungen.

## Abgrenzung

- Dokumentation der API unter `/api/docs`; `redoc_url=None`.
- P23, P28 und P29 haben keine API-Pfade; für sie werden keine Endpunkte
  erfunden.
- Die Zahlen stammen aus dem lokalen OpenAPI-Schema auf dem P31-Stand. Es
  werden keine externen, nicht im Schema vorhandenen Schnittstellen behauptet.
