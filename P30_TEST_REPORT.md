# P30 – Testbericht

## Umgebung

- Branch: `feature/p30-soc-metrics-performance-executive-intelligence`
- Ausgangspunkt: P27-Finalcommit `3b81f8f`
- Isolierte Testdatenbank: `SOC_DATA_DIR` aus `tests/conftest.py`
- Keine Produktivdatenbank, keine Netzwerkzugriffe, keine externen Dienste,
  keine echten Kosten-, HR-, KI- oder Feed-Integrationen.

## Befehle

```bash
.venv/bin/python -m pytest -m phase30 -q
.venv/bin/python -m pytest -q
.venv/bin/python -m py_compile soc/app.py soc/config.py soc/db.py soc/iam_catalog.py \
  soc/secmetrics.py soc/routers/secmetrics.py
.venv/bin/python -c "import esprima; esprima.parseScript(open('static/js/app.js',encoding='utf-8').read())"
git diff --check
```

## P30-Suite

`pytest -m phase30 -q`: **18 passed, 1 skipped, 406 deselected**.

Der einzige Skip betrifft den optionalen Demo-Benutzer `demo_readonly`, der in dieser
Installation nicht aktiv ist. Die statische RBAC-Prüfung (`read_only` besitzt
`secmetrics.view`, aber keine Schreibrechte) ist stattdessen Teil der Suite und
bestanden. **Nachtrag 2026-11-30:** Der Test legt den Benutzer bei Bedarf über
`/api/admin/users` an und entfernt ihn danach; die P30-Suite läuft ohne Skip.

Abgedeckte Prüfungen:

- 43 `p30_*`-Tabellen, identisch in `SCHEMA28`, Service-Konstante und Datenbank.
- 55 eindeutige Pfade unter `/api/secmetrics` im OpenAPI-Schema.
- 24 Frontend-Views, 24 Titel, 24 Navigationseinträge, eine P30-Gruppe.
- 13 `secmetrics.*`-Rechte, Rollenbundle `admin`, eingeschränkte `read_only`-Rolle.
- Sechs hart deaktivierte Integrationsflags.
- 16 Berichtstypen und vier Formate (`json`, `csv`, `xlsx`, `pdf`).
- `X-Report-Uid` und `Content-Disposition: attachment` bei allen Exporten.
- Ablehnung unbekannter Berichtstypen/Formate und zusätzlicher Felder (`extra="forbid"`).
- Fehlende Werte als `value_kind="missing"`, `value=None`, `data_available=0`.
- P23/P28/P29/P31-Referenzen als `unavailable` bzw. `missing` ohne erfundene Daten.
- Getrennte Wertarten `measured`, `estimated`, `forecast`, `missing`.
- Rein lesende Korrelationen: kein Eintrag in `p30_event_links`/`p30_incident_links`
  durch einen GET-Aufruf.
- Connectoren ausschließlich `prepared_unverified`, `enabled=0`, `verified=0`,
  `network_calls=0`, Credentials redigiert.
- Lokaler Import redigiert Secrets und kennzeichnet Quellen als `local_untrusted`.
- Lokale deterministische KI mit `ai.check_injection()` / `ai.record_injection()`;
  Prompt-Injection wird blockiert und auditiert.
- Neuberechnung erzeugt versionierte Snapshots und Datensätze in `p30_*`.
- Statische Grenzprüfung: keine externen HTTP-/Socket-Clients, keine
  `SecurityOps Platform`-Referenz, keine Schreibzugriffe auf fremde Tabellen.

## Browserprüfung

Isolierte Instanz unter `http://127.0.0.1:8445`, eigenes `SOC_DATA_DIR`
`/tmp/opencode/p30-browser`, Admin `admin` / `TestAdminPassw0rd!`.

- 24/24 P30-Views geöffnet und vollständig gerendert.
- 0 Konsolenfehler.
- 108 `/api/secmetrics`-Anfragen, davon 0 mit HTTP 4xx oder 5xx.
- Navigationstitel und Panelinhalte stimmen mit den View-IDs überein.

## Vollständige Suite

`pytest -q`: **424 passed, 1 skipped, 3 warnings in 245.45s**.

Der einzige Skip ist der optionale Demo-Readonly-Benutzer. Zwei während der
P30-Entwicklung sichtbar gewordene, vorbestehende Testinstabilitäten wurden
gehärtet: Der P27-Schematest akzeptiert jetzt höhere additive Schema-Versionen
(`>= 27`), und der Ingestion-Test prüft primär das tatsächlich sichtbare Event,
da der Hintergrund-Worker den Batch bereits verarbeitet haben kann.

## Bekannte Nichtfunktion

- `demo_readonly` ist nicht in allen Installationen vorhanden; der Lauf skippt
  den entsprechenden HTTP-RBAC-Test, prüft die Rechteverteilung aber statisch.
- Externe Feeds, echte KI-Provider, Kosten-/HR-Systeme und P23/P28/P29 bleiben
  bewusst nicht implementiert. Das ist kein Testfehler, sondern die P30-Grenze.
