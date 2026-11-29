# P30 – Datensicherheits- und Integrationsgrenzen

## Hart deaktivierte Flags

```
SECMETRICS_EXTERNAL_FEED_ENABLED = False
SECMETRICS_EXTERNAL_AI_ENABLED = False
SECMETRICS_EXTERNAL_COST_FEED_ENABLED = False
SECMETRICS_HR_FEED_ENABLED = False
SECMETRICS_AUTO_PUBLISH_ENABLED = False
SECMETRICS_EXTERNAL_NOTIFICATIONS_ENABLED = False
```

Diese Konstanten sind nicht über API, Settings oder Environment umschaltbar.

## Connectors

Alle P30-Connectoren werden ausschließlich als `prepared_unverified` angelegt:
`enabled = 0`, `verified = 0`, `health = "nicht abgefragt"`, `quota = "nicht abgefragt"`,
`rate = "nicht abgefragt"`, `permissions = "unbekannt"`, Endpunkt und
Credential-Referenz maskiert. `test`/`retry` schreiben nur einen Statuseintrag ohne
Verbindungsversuch.

## Datenquellen und Vertrauen

- Nur lokale SQLite-Tabellen der SOC-Plattform sind Messquellen. Externe Inhalte werden
  nicht abgerufen. Importe nicht vertrauenswürdiger lokaler JSON-Dokumente sind explizit
  zu begründen, Größen-/Anzahlgrenzen unterliegen und werden redigiert gespeichert.
- Secrets, E-Mail-Adressen und Telefonnummern werden in allen P30-Speichern und Exporten
  maskiert.
- Keine `eval`/`exec`, keine Subprocess-, Socket-, HTTP- oder SMTP-Aufrufe im P30-Service.
- P23, P28 und P29 sind nicht implementiert und werden als `unavailable` dokumentiert;
  es werden keine Network-, Architecture- oder Supplier-Metriken erfunden.

## Datenqualität

`data_available`, `value_kind`, `data_quality`, `sources`, `limitations` und `model_version`
sind Pflichtfelder jeder Kennzahl. Fehlende Zeitstempel erzeugen `missing`, niemals eine
Nullmessung. Schätzungen und Prognosen tragen `estimated`/`forecast` und eine Methoden-
referenz. Ein Medienbericht, ein einzelner Alert oder ein fehlender Feed darf nie als
bestätigte globale Lage oder als guter Wert interpretiert werden.
