# P30 – RBAC und Datenschutz

## Berechtigungen (13)

| Recht | Zweck | kritisch |
|---|---|---|
| `secmetrics.view` | Lesen aller P30-Ansichten und Kennzahlen | nein |
| `secmetrics.source.manage` | lokale Quellendokumentation | ja |
| `secmetrics.definition.manage` | KPI-Definitionen und Versionen | ja |
| `secmetrics.snapshot.manage` | Neuberechnung/Snapshots | ja |
| `secmetrics.alert.manage` | KPI-Alarmstatus | ja |
| `secmetrics.cost.manage` | Kostenbuchungen (vertraulich) | ja |
| `secmetrics.strategy.manage` | Ziele und Initiativen | ja |
| `secmetrics.policy.manage` | Settings/Connectoren | ja |
| `secmetrics.connector.manage` | Connector-Dokumentation | ja |
| `secmetrics.approval.manage` | Freigabeanträge | ja |
| `secmetrics.report.manage` | Berichtsvorlagen | ja |
| `secmetrics.export` | Exporte inkl. Finanzdaten | nein |
| `secmetrics.ai.analyze` | lokal-deterministische Analyse | nein |

Rollen: `admin` erhält alle Rechte; `soc_admin` erhält Verwaltungsrechte ohne
`secmetrics.cost.manage` (nur mit `admin`); `soc_manager` erhält Definition-, Snapshot-,
Alert- und Strategierechte; `analyst_l2`/`analyst_l3` erhalten `view`, `ai.analyze`,
`export`; `auditor` erhält `view` und `export`; `read_only` ausschließlich `view`.

## Schutzziele

- Alle Mutationen: serverseitige Rechteprüfung, Pflichtbegründung, Audit-Eintrag in
  `p30_audit_events` und im zentralen Audit.
- Vier-Augen-Prinzip für Veröffentlichung von Zielwerten und Strategie; Antragsteller ist
  ausgeschlossen, zwei verschiedene Freigaber erforderlich.
- Keine namensgebundenen Leistungsbewertungen. `p30_analyst_metrics` speichert nur
  aggregierte Team-/Schichtwerte und keine Bewertung, Warnung oder Sanktion.
- Keine automatisierten Personal-, Disziplinar- oder Zahlungsentscheidungen.
- Finanzwerte benötigen `secmetrics.cost.manage` zum Schreiben und `secmetrics.export` für
  den Export; ohne Kostendaten erscheint `missing`, nie `0,00 €`.
- Keine Frontend-only-Sicherheit: das Ausblenden von Buttons ersetzt nie die API-Prüfung.
- Keine externen KI-Provider; P13-Injection-Guard wird genutzt und protokolliert.
