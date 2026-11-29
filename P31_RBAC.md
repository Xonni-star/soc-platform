# P31 – RBAC und Datenschutz

## Berechtigungen (21)

| # | Recht | Zweck | Kritisch |
|---:|---|---|---|
| 1 | `gtintel.view` | Lesen aller P31-Ansichten, Kennzahlen und Berichte | nein |
| 2 | `gtintel.source.manage` | Lokale Quellen/Referenzen pflegen/importieren | ja |
| 3 | `gtintel.connector.manage` | Connector-Metadaten vorbereiten, Test/Retry protokollieren | ja |
| 4 | `gtintel.indicator.manage` | Indikatorreferenzen und Sichtungen pflegen | ja |
| 5 | `gtintel.feed.manage` | Feed-Referenzen und lokale Ingest-Daten pflegen | ja |
| 6 | `gtintel.actor.manage` | Actor-Referenzprofile pflegen | ja |
| 7 | `gtintel.campaign.manage` | Kampagnenreferenzen pflegen | ja |
| 8 | `gtintel.observation.manage` | Beobachtungen erfassen/pflegen | ja |
| 9 | `gtintel.signal.manage` | Signale erfassen/pflegen | ja |
| 10 | `gtintel.correlation.manage` | Korrelationen erzeugen/pflegen | ja |
| 11 | `gtintel.score.manage` | Scores, Recalculate, Baseline-nahe Bewertungen | ja |
| 12 | `gtintel.mitre.manage` | MITRE-Mappings pflegen | ja |
| 13 | `gtintel.exposure.manage` | Exposure-Bewertungen pflegen | ja |
| 14 | `gtintel.remediation.manage` | Remediation-Maßnahmen pflegen | ja |
| 15 | `gtintel.risk.manage` | Risikoobjekte und Risikoscores pflegen | ja |
| 16 | `gtintel.watchlist.manage` | Watchlists pflegen | ja |
| 17 | `gtintel.hunt.manage` | Hunt-Queue und Hunt-Tasks pflegen | ja |
| 18 | `gtintel.policy.manage` | Settings, Approvals, Objectives, Initiatives, Baseline | ja |
| 19 | `gtintel.report.manage` | Berichtsvorlagen/Metadaten pflegen | ja |
| 20 | `gtintel.export` | Exporte JSON/CSV/XLSX/PDF erzeugen | nein |
| 21 | `gtintel.ai.analyze` | Lokal-deterministische KI-Analyse ausführen | nein |

## Rollenabbildung

| Rolle | Rechte |
|---|---|
| `admin` | alle 21 Rechte |
| `soc_admin` | alle außer keinen zwingenden Ausschluss; operativ alle 21 oder gemäß Policy ohne Sonderfreigabe, standardmäßig: alle 21 |
| `soc_manager` | `gtintel.view`, `gtintel.source.manage`, `gtintel.indicator.manage`, `gtintel.feed.manage`, `gtintel.actor.manage`, `gtintel.campaign.manage`, `gtintel.observation.manage`, `gtintel.signal.manage`, `gtintel.correlation.manage`, `gtintel.score.manage`, `gtintel.mitre.manage`, `gtintel.exposure.manage`, `gtintel.remediation.manage`, `gtintel.risk.manage`, `gtintel.watchlist.manage`, `gtintel.hunt.manage`, `gtintel.report.manage`, `gtintel.export`, `gtintel.ai.analyze` |
| `analyst_l3` | `gtintel.view`, `gtintel.indicator.manage`, `gtintel.feed.manage`, `gtintel.actor.manage`, `gtintel.campaign.manage`, `gtintel.observation.manage`, `gtintel.signal.manage`, `gtintel.correlation.manage`, `gtintel.mitre.manage`, `gtintel.exposure.manage`, `gtintel.remediation.manage`, `gtintel.risk.manage`, `gtintel.watchlist.manage`, `gtintel.hunt.manage`, `gtintel.export`, `gtintel.ai.analyze` |
| `analyst_l2` | `gtintel.view`, `gtintel.observation.manage`, `gtintel.signal.manage`, `gtintel.watchlist.manage`, `gtintel.hunt.manage`, `gtintel.export`, `gtintel.ai.analyze` |
| `analyst_l1` | `gtintel.view`, `gtintel.observation.manage`, `gtintel.watchlist.manage` |
| `auditor` | `gtintel.view`, `gtintel.export` |
| `read_only` | `gtintel.view` |

*Hinweis:* Die effektive Zuordnung erfolgt serverseitig über die zentrale RBAC-Policy. Die Tabelle beschreibt die beabsichtigte Mindest-/Standardzuordnung; restriktivere Tenant-Policies sind zulässig.

## Datenschutz- und Sicherheitsregeln

- Alle Mutationen: serverseitige Rechteprüfung, nicht leeres `reason`, Audit-Eintrag in `p31_audit` und zentralem Audit.
- Vier-Augen-Prinzip für sensible Freigaben/Veröffentlichungen über `p31_approvals`; Antragsteller nicht gleich Freigabeperson.
- Keine automatischen Personal-, Sanktions-, Exportkontroll- oder Attributionsentscheidungen. KI und Scoring liefern nur erklärbare Vorschläge.
- Keine Frontend-only-Sicherheit; UI blendet nur aus, API erzwingt.
- Exporte sind RBAC-geschützt (`gtintel.export`) und werden in `p31_export_audit` protokolliert.
- Secrets/Credentials/PII werden in API, UI, Logs und Exporten maskiert. Keine HR-/Kosten-Feeds.
