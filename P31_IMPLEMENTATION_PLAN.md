# P31 – Global Threat Intelligence & Geopolitical Risk – Implementierungsplan

Stand: 2026-11-29. Branch: `feature/p31-global-threat-intelligence-geopolitical-risk` (abgeleitet vom finalen P30-Commit `b2ff1eb`).

## 1. Ziel und Grenze

P31 ist eine **aggregierende, nicht operative** Ebene für globale Bedrohungslage und geopolitisches Risiko. Es bewertet lokale Beobachtungen, referenzierte Threat-Intelligence-Objekte und manuell gepflegte Risikosignale, ohne fremde Fach-Ownership zu übernehmen.

- P31 besitzt ausschließlich `p31_*`-Tabellen.
- P7 bleibt Owner von IOCs, Feeds, Actors und MITRE-Techniken. P31 referenziert diese Objekte nur per UID/Referenz und erzeugt keine eigenen kanonischen P7-Datensätze.
- P8 bleibt Owner von Vulnerabilities und Assets. P31 referenziert nur und erzeugt keine Schwachstellen-, Asset- oder Patch-Stammdaten.
- Keine erfundenen Actors, Campaigns oder Attributionen. Fehlende Attribution bleibt `missing`/`unattributed`; ein einzelnes Signal erzeugt keine bestätigte Zuordnung.
- Keine Live-Feeds, keine Netzwerkzugriffe, keine externe KI, keine HR-/Kosten-Feeds.
- Connectoren sind ausschließlich `prepared_unverified`: keine verifizierten Verbindungen, keine Live-Abfragen, keine externen Credentials im Klartext.
- Fehlende Daten sind immer `missing`, nie `0` und nie gute Performance. `measured`, `estimated`, `forecast` und `missing` werden strikt getrennt.
- Lokale deterministische KI nur mit Injection-Audit. Keine automatischen Personal-, Sanktions- oder Attributionsentscheidungen.
- Exporte: `json`, `csv`, `xlsx`, `pdf` mit `X-Report-Uid` und `Content-Disposition: attachment`.

## 2. Zähler (verbindlich)

| Größe | Wert |
|---|---:|
| Views | 24 |
| Tabellen (`p31_*`) | 43 |
| Rechte (`gtintel.*`) | 21 |
| API-Pfade (`/api/global-threat-intelligence`) | 55 |
| Berichtstypen | 11 |
| Harte Flags | 6 |

## 3. Bestandsgrenzen und Referenzen

| Bereich | Owner | P31-Verhalten |
|---|---|---|
| IOCs, Feeds, Actors, MITRE | P7 | nur UID-Referenzen, keine Duplikate, keine erfundenen Objekte |
| Vulnerabilities, Assets | P8 | nur Kontextreferenzen, keine Ownership-Übernahme |
| Incidents, Alerts, Cases | P4/P6 | nur lokale Beobachtungs-/Korrelationsreferenzen |
| Risiken/Compliance | P11/P12 | nur Referenzen und abgeleitete P31-Risikoeinschätzungen |
| Externe Quellen/Feeds | – | nicht live; nur lokale, manuell geprüfte oder vorbereitete Referenzen |

Nicht implementierte oder nicht verfügbare externe Kontexte werden als `unavailable`/`missing` ausgewiesen, nicht simuliert.

## 4. Datenqualitätsmodell

Jede Kennzahl, Korrelation, Bewertung und jeder Export trägt nachvollziehbare Metadaten:

- `value_kind`: `measured | estimated | forecast | missing`
- `data_available`: `0|1`
- `data_quality`: `unknown | low | medium | high | confirmed`
- `sources`: JSON-Array mit `module`, `table`, `ref_uid`, `observed_at`
- `limitations`: JSON-Array
- `model_version`, `generated_at`/`created_at`, `created_by`

Regeln:
- `missing` ⇒ `value = null`, `data_available = 0`.
- Keine Nullmessung als Ersatz für fehlende Quellen.
- Schätzungen/Prognosen brauchen Methode, Basis und Limitation.
- Ein einzelner Feed, Alert oder Medienhinweis erzeugt keine bestätigte globale Lage, keine bestätigte Attribution und keine gute Performance.

## 5. Schema und Migration

- Additives Schema `SCHEMA29`, `SCHEMA_VERSION = 29`.
- `SCHEMA28` bleibt unverändert und läuft vor `SCHEMA29`.
- Genau 43 `p31_*`-Tabellen; idempotenter Seed für Settings, Kataloge und harte Flags.
- Keine fremden Tabellenänderungen. Keine Destruktivmigrationen.

## 6. API und Frontend

- Genau 55 eindeutige Pfade unter `/api/global-threat-intelligence`.
- Alle Endpunkte authentifiziert. GETs benötigen `gtintel.view`; Mutationen benötigen spezifisches Recht, nicht leeres `reason` und Audit-Eintrag.
- Request-Modelle mit `extra="forbid"`. Keine Fetch-/Proxy-/Netzwerk-Endpunkte.
- 24 Views im Bereich `GLOBAL THREAT INTELLIGENCE & GEOPOLITICAL RISK`, alle mit realen API-Daten, Datenstand, Quellen, Datenqualität und Limitierungen.

## 7. Berichte und Exporte

11 Berichtstypen:

`daily_threat_brief`, `weekly_threat_brief`, `monthly_threat_brief`, `geopolitical_risk`, `actor_profile`, `campaign_tracking`, `indicator_trends`, `exposure_assessment`, `mitre_coverage`, `remediation_priorities`, `executive_threat_brief`.

Formate: `json`, `csv`, `xlsx`, `pdf`. Jeder Export enthält `X-Report-Uid` und `Content-Disposition: attachment`; Export-Audit ist verpflichtend.

## 8. KI, Connectors und Sicherheit

- 6 harte Flags, alle dauerhaft `False` und nicht über API/Settings/Env umschaltbar.
- Connectoren nur `prepared_unverified`, `enabled=0`, `verified=0`, keine Test-Netzwerkaufrufe.
- Lokale deterministische KI: P13-Injection-Guard vor und nach Verarbeitung, Injection-Audit, keine externen Provider.
- Keine automatischen Personal-, Sanktions-, Exportkontroll- oder Attributionsentscheidungen. Vorschläge sind erklärbar, auditierbar und human-reviewed.

## 9. Tests und Abnahme

- Isoliertes `SOC_DATA_DIR`; produktive DB bleibt unverändert.
- `pytest -m phase31`, Gesamtsuite, `py_compile`, JS-Parse, `git diff --check`.
- OpenAPI-Pfad-/View-/Tabellen-/Rechte-/Flag-/Report-Zähler prüfen.
- Keine echten externen Integrationen, keine Live-Feeds, keine externen KI-Aufrufe.
