# P31 – Datenmodell (Schema 29)

Alle Tabellen sind additiv und beginnen mit `p31_`. `SCHEMA28` bleibt unverändert und wird vor `SCHEMA29` ausgeführt. Ownership liegt ausschließlich bei P31; fremde Tabellen werden nicht beschrieben oder dupliziert.

## Tabellen (43)

| # | Tabelle | Zweck | Ownership / Grenze |
|---:|---|---|---|
| 1 | `p31_settings` | Modulkonfiguration, harte Grenzen, Datenqualitäts-Defaults | P31; Flags nicht umschaltbar |
| 2 | `p31_audit` | P31-Auditspiegel (Akteur, Aktion, Grund, Ziel, Zeit) | P31; ergänzt zentrales Audit |
| 3 | `p31_sources` | Lokale, nicht vertrauenswürdige Quellen-/Referenzdokumente | P31; keine Live-Feeds |
| 4 | `p31_connectors` | Connector-Metadaten, ausschließlich `prepared_unverified` | P31; keine verifizierten Verbindungen |
| 5 | `p31_connector_tests` | Lokale Test-/Retry-Protokolle ohne Netzwerkzugriff | P31; kein Verbindungsversuch |
| 6 | `p31_approvals` | Vier-Augen-Freigaben für sensible Veröffentlichungen | P31; keine Auto-Entscheidung |
| 7 | `p31_indicators` | P31-Indikatorreferenzen und lokale Bewertungen | P31; referenziert P7-IOCs per UID, keine P7-Duplikate |
| 8 | `p31_indicator_sightings` | Lokale Sichtungen/Beobachtungen zu Indikatoren | P31; lokale Evidence-Referenzen |
| 9 | `p31_feeds` | Lokale Feed-Referenzen/Metadaten | P31; keine Live-Feed-Abholung |
| 10 | `p31_feed_items` | Lokal importierte Feed-Einträge | P31; Herkunft und Vertrauensstufe pflicht |
| 11 | `p31_actors` | Lokale Actor-Referenzprofile | P31; P7 bleibt Actor-Owner, keine erfundenen Actors |
| 12 | `p31_actor_aliases` | Alias-Mapping für Actor-Referenzen | P31; nur dokumentierte Aliase |
| 13 | `p31_campaigns` | Lokale Kampagnenreferenzen | P31; keine erfundenen Kampagnen |
| 14 | `p31_campaign_links` | Links Kampagne ↔ Indikator/Signal/Observation | P31; nur referenzielle Verknüpfung |
| 15 | `p31_observations` | Lokale Beobachtungen aus SOC-Daten | P31; referenziert P4/P6/P7/P8 per UID |
| 16 | `p31_signals` | Normalisierte Risiko-/Threat-Signale | P31; `value_kind`/`data_quality` pflicht |
| 17 | `p31_signal_correlations` | Signal-zu-Signal-Korrelationen | P31; erklärbar, auditierbar |
| 18 | `p31_correlations` | Korrelationsfälle/Graph-Knoten | P31; keine automatische Attribution |
| 19 | `p31_scores` | Aktuelle Bedrohungs-/Risikoscores | P31; measured/estimated/forecast/missing |
| 20 | `p31_score_history` | Score-Verlauf | P31; unveränderliche Historie |
| 21 | `p31_mitre_techniques` | Lokale MITRE-Referenzzuordnung | P31-Referenz; P7 bleibt kanonischer Owner |
| 22 | `p31_mitre_mappings` | Mapping Signal/Observation/Indicator ↔ MITRE | P31; nur referenzielle Zuordnung |
| 23 | `p31_exposures` | Exposure-Bewertungen | P31; referenziert P8 Assets/Vulns |
| 24 | `p31_exposure_factors` | Faktoren/Begründungen für Exposure | P31; nachvollziehbar |
| 25 | `p31_vulnerabilities` | Vulnerability-Kontextreferenzen | P31; P8 bleibt Owner, keine Vuln-Stammdaten |
| 26 | `p31_assets` | Asset-Kontextreferenzen | P31; P8 bleibt Owner, keine Asset-Stammdaten |
| 27 | `p31_asset_exposures` | Zuordnung Asset ↔ Exposure | P31; nur Referenzen |
| 28 | `p31_remediation_actions` | Priorisierte Maßnahmenvorschläge | P31; keine automatische Umsetzung |
| 29 | `p31_remediation_history` | Verlauf von Maßnahmenstatus | P31; Audit/Begründung |
| 30 | `p31_risks` | Geopolitische/Threat-Risikoobjekte | P31; keine Sanktions-/Personalentscheidung |
| 31 | `p31_risk_scores` | Risiko-Score-Berechnungen | P31; missing nie als 0 |
| 32 | `p31_geopolitical_events` | Lokal dokumentierte geopolitische Ereignisse | P31; Quelle/Limitation pflicht |
| 33 | `p31_geopolitical_indicators` | Indikatoren für geopolitische Lage | P31; keine Live-Erhebung |
| 34 | `p31_watchlist` | Watchlists | P31; human-reviewed |
| 35 | `p31_watchlist_items` | Watchlist-Einträge | P31; Referenzen auf Actor/Indicator/Campaign/Region |
| 36 | `p31_hunt_queue` | Hunt-Warteschlange | P31; keine automatische Aktion außerhalb Plattform |
| 37 | `p31_hunt_tasks` | Hunt-Aufgaben | P31; Begründung und Status |
| 38 | `p31_metrics` | Metrikdefinitionen und aktuelle Werte | P31; value_kind/data_quality pflicht |
| 39 | `p31_data_points` | Zeitreihen-/Messpunkte | P31; missing => value null |
| 40 | `p31_snapshots` | Momentaufnahmen | P31; reproduzierbar |
| 41 | `p31_ai_analyses` | Lokal-deterministische KI-Analysen | P31; Injection-Audit, keine externe KI |
| 42 | `p31_reports` | Berichtsmetadaten | P31; 11 Berichtstypen |
| 43 | `p31_export_audit` | Exportprotokoll | P31; X-Report-Uid, Format, Zeilen, Bytes |

## Ownership-Grenzen

- **P7 Ownership**: IOCs, Feeds, Actors, MITRE-Techniken. P31-Tabellen `p31_indicators`, `p31_feeds`, `p31_feed_items`, `p31_actors`, `p31_actor_aliases`, `p31_mitre_techniques`, `p31_mitre_mappings` enthalten nur Referenzen, lokale Kontextdaten oder abgeleitete Zuordnungen; keine kanonische Übernahme.
- **P8 Ownership**: Vulnerabilities, Assets. `p31_vulnerabilities`, `p31_assets`, `p31_asset_exposures`, `p31_exposures` speichern nur Kontext/Referenzen/Bewertungen.
- **Keine Fremdtabellen**: keine `p31_iocs`, `p31_mitre_canonical`, `p31_vuln_master`, `p31_asset_master`, keine HR-/Kosten-Tabellen.

## Datenqualitätsfelder

Messwertnahe Tabellen enthalten, wo anwendbar: `data_available`, `data_quality`, `value_kind`, `sources_json`, `limitations_json`, `model_version`, `observed_at`, `created_at`, `created_by`. `value_kind=missing` erzwingt `value=NULL`.
