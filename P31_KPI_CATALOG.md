# P31 – KPI-Katalog

Jede P31-Kennzahl ist nachvollziehbar definiert und trägt `metric_uid`, `name`, `category`, `definition`, `formula`, `unit`, `source`, `measurement_period`, `aggregation`, `data_quality`, `value_kind`, `version`, `owner`, `limitations`, `audit_ref`. Fehlende Daten sind `missing` (`value = null`, `data_available = 0`), niemals `0` oder gute Performance.

## A. Threat Intelligence Coverage

| KPI | Definition | Formel | Quelle | value_kind |
|---|---|---|---|---|
| `gtintel.indicators.total` | Anzahl referenzierter Indikatoren | `COUNT(p31_indicators)` | `p31_indicators` | measured/missing |
| `gtintel.indicators.active` | Aktive, nicht abgelaufene Indikatoren | `COUNT(p31_indicators WHERE status='active')` | `p31_indicators` | measured/missing |
| `gtintel.indicator.sightings` | Sichtungen im Zeitraum | `COUNT(p31_indicator_sightings WHERE observed_at in period)` | `p31_indicator_sightings` | measured/missing |
| `gtintel.feed.coverage` | Anteil aktiver Feed-Referenzen mit aktuellem Import | `active_current / active_total` | `p31_feeds`, `p31_feed_items` | measured/missing |
| `gtintel.feed.staleness_hours` | Alter des letzten lokalen Feed-Imports | `now - MAX(p31_feed_items.imported_at)` | `p31_feed_items` | measured/missing |

## B. Actor / Campaign Intelligence

| KPI | Definition | Formel | Quelle | value_kind |
|---|---|---|---|---|
| `gtintel.actors.referenced` | Referenzierte Actor-Profile | `COUNT(p31_actors)` | `p31_actors`; P7-UID-Referenz | measured/missing |
| `gtintel.campaigns.active` | Aktive Kampagnenreferenzen | `COUNT(p31_campaigns WHERE status='active')` | `p31_campaigns` | measured/missing |
| `gtintel.campaign.links` | Verknüpfungen Kampagne↔Evidence | `COUNT(p31_campaign_links)` | `p31_campaign_links` | measured/missing |
| `gtintel.attribution.confidence` | Verteilung der Attributionskonfidenz | `GROUP BY confidence_class` | `p31_correlations`, `p31_signals` | measured/estimated/missing |

Keine erfundenen Actors/Campaigns. `attribution` ohne belastbare Quelle bleibt `unattributed`/`missing`; `GTINTEL_AUTO_ATTRIBUTION_ENABLED=False`.

## C. Signals / Correlations

| KPI | Definition | Formel | Quelle | value_kind |
|---|---|---|---|---|
| `gtintel.signals.open` | Offene Signale | `COUNT(p31_signals WHERE status='open')` | `p31_signals` | measured/missing |
| `gtintel.signals.correlated` | Signale mit mindestens einer Korrelation | `COUNT(DISTINCT signal_uid FROM p31_signal_correlations)` | `p31_signal_correlations` | measured/missing |
| `gtintel.correlations.active` | Aktive Korrelationsfälle | `COUNT(p31_correlations WHERE status='active')` | `p31_correlations` | measured/missing |
| `gtintel.correlation.confidence_avg` | Mittlere Korrelationskonfidenz | `AVG(confidence)` nur bei `data_available=1` | `p31_correlations` | measured/estimated/missing |

## D. Exposure / Vulnerability / Asset Context

| KPI | Definition | Formel | Quelle | value_kind |
|---|---|---|---|---|
| `gtintel.exposure.score` | Aggregierter Exposure-Score | `weighted_avg(p31_risk_scores.score)` | `p31_exposures`, `p31_risk_scores` | measured/estimated/missing |
| `gtintel.assets.exposed` | Assets mit aktiver Exposure-Referenz | `COUNT(DISTINCT asset_ref FROM p31_asset_exposures)` | `p31_asset_exposures`; P8 Asset-UID | measured/missing |
| `gtintel.vulns.contextualized` | P8-Vulnerabilities mit P31-Kontext | `COUNT(DISTINCT vuln_ref FROM p31_vulnerabilities)` | `p31_vulnerabilities`; P8 Vuln-UID | measured/missing |
| `gtintel.remediation.open` | Offene Remediation-Aktionen | `COUNT(p31_remediation_actions WHERE status IN open_states)` | `p31_remediation_actions` | measured/missing |

P8 bleibt Owner von Vulnerabilities/Assets. P31 zählt nur referenzierten Kontext.

## E. Geopolitical / Risk

| KPI | Definition | Formel | Quelle | value_kind |
|---|---|---|---|---|
| `gtintel.geopolitical.risk_index` | Aggregierter geopolitischer Risikoindex | `weighted_avg(p31_risk_scores.score WHERE domain='geopolitical')` | `p31_risk_scores`, `p31_geopolitical_events` | measured/estimated/missing |
| `gtintel.geopolitical.events.active` | Aktive geopolitische Ereignisse | `COUNT(p31_geopolitical_events WHERE status='active')` | `p31_geopolitical_events` | measured/missing |
| `gtintel.watchlist.items` | Watchlist-Einträge | `COUNT(p31_watchlist_items)` | `p31_watchlist_items` | measured/missing |
| `gtintel.hunt.queue.open` | Offene Hunt-Aufgaben | `COUNT(p31_hunt_tasks WHERE status='open')` | `p31_hunt_tasks` | measured/missing |

## F. Reporting / Data Quality

| KPI | Definition | Formel | Quelle | value_kind |
|---|---|---|---|---|
| `gtintel.data.missing_ratio` | Anteil fehlender Datenpunkte | `missing_points / total_points` | `p31_data_points` | measured |
| `gtintel.data.quality.avg` | Durchschnittliche Datenqualität | `AVG(data_quality_score)` | `p31_data_points`, `p31_metrics` | measured/missing |
| `gtintel.reports.generated` | Erzeugte Berichte im Zeitraum | `COUNT(p31_reports WHERE created_at in period)` | `p31_reports` | measured |
| `gtintel.exports.total` | Exporte im Zeitraum | `COUNT(p31_export_audit WHERE created_at in period)` | `p31_export_audit` | measured |

## Berichtstypen (11)

Die KPI-Auswertung und das Reporting decken folgende Berichtstypen ab:

`daily_threat_brief`, `weekly_threat_brief`, `monthly_threat_brief`, `geopolitical_risk`, `actor_profile`, `campaign_tracking`, `indicator_trends`, `exposure_assessment`, `mitre_coverage`, `remediation_priorities`, `executive_threat_brief`.

## Wertstatus-Regeln

- `measured`: direkt aus lokalen `p31_*`/referenzierten lokalen Quellen berechnet.
- `estimated`: dokumentierte Schätzung mit Methode, Basisquellen und Limitations.
- `forecast`: dokumentierte Prognose; nie als Messwert ausgeben.
- `missing`: Quelle fehlt, Zeitstempel fehlt oder Nachweis unzureichend; `value=null`, `data_available=0`.

Keine KPI darf fehlende Daten als `0`, „kein Risiko“ oder gute Performance darstellen.
