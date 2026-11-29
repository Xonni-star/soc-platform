# P31-Testbericht – Global Threat Intelligence & Geopolitical Risk

## Umfang

Getestet wurde der Branch
`feature/p31-global-threat-intelligence-geopolitical-risk` auf Basis des
P30-Commits `b2ff1eb`. Alle Tests laufen im isolierten `SOC_DATA_DIR` aus
`tests/conftest.py`. Die Produktivdatenbank wird von den Tests nicht benötigt.

## Verbindliche Zähler

| Prüfung | Ergebnis |
|---|---:|
| `SCHEMA_VERSION` | 29 |
| `p31_*`-Tabellen | 43 |
| `gtintel.*`-Rechte | 21 |
| Pfade unter `/api/global-threat-intelligence` in OpenAPI | 55 |
| Views in Navigation und `P31_SPECS` | 24 |
| Berichtstypen | 11 |
| Hart deaktivierte Flags | 6 |

## Phasensuite

`pytest -m phase31 -q`: **19 passed**.

Abgedeckt sind damit unter anderem:

- exaktes Schema mit 43 Tabellen und 24 Views,
- 21 Rechte inklusive Read-Only-Grenze,
- exakt 55 OpenAPI-Pfade,
- 11 Berichtstypen und vier Exportformate mit `X-Report-Uid` und
  `Content-Disposition: attachment`,
- strikte Request-Modelle (`extra="forbid"`) und Begründungspflicht,
- `prepared_unverified`-Connectoren ohne Netzwerkzugriff,
- lokale Redaction bei `sources/import`,
- lokal deterministische KI mit Injection-Block und Audit,
- versionierte Snapshots und rein lesende Korrelationen,
- leere Actor-/Campaign-Tabellen und `missing`-Kennzahlen ohne erfundene Werte,
- keine externen Integrationsmarker und keine Schreibzugriffe auf fremde Tabellen.

## Browserprüfung

Isolierte Instanz unter `/tmp/opencode/p31-browser`, Uvicorn auf Port `8448`,
Admin `admin` / `TestAdminPassw0rd!`, `ignoreCache`-Reload nach dem Login.

- **24/24 Views** gerendert (jeweils Titel, Inhalt und mindestens ein Panel).
- **0 Konsolenfehler**.
- **59 `/api/global-threat-intelligence`-Anfragen**, davon **0 mit HTTP 4xx/5xx**.

Beim ersten automatisierten Durchlauf zeigte die Startseite kurz den Ladezustand,
weil der Prüfer zu früh nach dem Hash-Wechsel gemessen hatte. Eine erneute
gezielte Prüfung nach vollständigem Rendern lieferte 2283 Zeichen und vier
Panels ohne Fehler. Die obige Endzahl stammt aus diesem vollständigen Lauf.

## Vollständige Suite

`pytest -q`: **443 passed, 1 skipped, 3 warnings in 363.35s (0:06:03)**.

Der damalige Skip war der optionale Demo-Readonly-Benutzer aus `tests/test_phase30.py`.
**Nachtrag 2026-11-30:** Skip und doppelte OpenAPI-IDs behoben; Final `551 passed, 1 warning in 700.47s`, kein Skip. Die Suite lief ausschließlich gegen die isolierte Testdatenbank.
