# P30 – SOC Metrics, Performance & Executive Intelligence – Implementierungsplan

Stand: 2026-11-29. Branch: `feature/p30-soc-metrics-performance-executive-intelligence` (abgeleitet vom finalen P27-Commit).

## 1. Ziel und Grenze

P30 ist eine **aggregierende, nicht operative** Ebene. Es misst und berichtet, was in P4–P29
tatsächlich passiert, ohne deren Fachownership zu übernehmen.

- P30 besitzt ausschließlich `p30_*`-Tabellen.
- Alle Fachdaten aus anderen Modulen werden **lesend** (`SELECT`) referenziert; es gibt keine
  Kopien von Events, Alerts, Incidents, IOCs, Assets, Schwachstellen, Findings, Rollen oder Audit-Logeinträgen.
- Fehlende Quellen werden als `data_available = 0`, `value = null` und
  `limitations = ["Quelle nicht verfügbar"]` ausgewiesen. Fehlende Daten sind **nie** ein
  positiver Wert und nie eine Zero-KPI, die als Erfolg interpretiert werden kann.
- Messwerte, Schätzwerte, Prognosen und fehlende Daten sind getrennte Felder
  (`value_kind = measured | estimated | forecast | missing`).
- Keine externen Netzwerkaufrufe, keine echten Integrationen, keine erfundenen Kosten,
  keine personenbezogenen Sanktionierungen, keine automatischen Personalentscheidungen.
- P23 Network Intelligence, P28 Security Architecture und P29 Supply Chain sind in dieser
  Installation **nicht implementiert** und werden als `unavailable` markiert, nicht simuliert.
- Externe KI-Provider sind hart deaktiviert; die lokale deterministische Analyse nutzt
  ausschließlich `ai.check_injection()` / `ai.record_injection()`.

## 2. Bestandsanalyse (relevant)

| Ebene | Tatsächlich vorhanden | P30-Zugriff |
|---|---|---|
| Events | `raw_events`, `events`, `event_enrichments`, `rule_executions`, `worker_state` | lesend, Durchsatz/Latenz/Queue |
| Alerts | `alerts`, `alert_status_history`, `alert_priority_history`, `detection_rules`, `rule_executions` | lesend, MTTA/Alertqualität |
| Incidents | `incidents`, `incident_status_history`, `incident_tasks`, `sla_tracking`, `sla_policies` | lesend, MTTD/MTTR/SLA |
| SOAR | `soar_rules`, `soar_executions` | lesend; Playbook-Entitäten existieren **nicht** |
| Threat Intel | `iocs`, `threat_feeds`, `threat_actors`, `intelligence_feed`, `intelligence_correlations` | lesend, keine eigenen IOCs |
| Vulnerabilities | `vulnerabilities`, `p27_findings`, `p27_tasks`, `p22_cspm_results` | lesend, P8/P27 bleiben Owners |
| Risk/Compliance | `security_score_snapshots`, `risk_assessments`, `control_assessments`, `audit_findings` | lesend |
| Quality | `quality_snapshots`, `quality_test_runs`, `quality_slo_evaluations`, `quality_issues` | lesend |
| Assets/Identities | `assets`, `p18_ci`, `users`, `teams`, `analyst_availability`, `shifts` | lesend, aggregiert ohne Personenbewertung |
| Kosten | **keine Quelle vorhanden** | nur manuell dokumentierte `p30_cost_entries`, sonst `missing` |

## 3. KPI-Katalog (Auszug, vollständig in `P30_KPI_CATALOG.md`)

Jede Kennzahl besitzt: `metric_uid`, `name`, `category`, `definition`, `formula`, `unit`,
`source` (Modul/Tabelle/Feld), `measurement_period`, `aggregation`, `dimensions`,
`data_quality_status`, `value_kind`, `version`, `owner`, `limitations`, `audit_ref`.

- **MTTD** = durchschnittlich(`first_response_at` − `detected_at`) über nachweislich
  erfasste Incidents; ohne Zeitstempel ⇒ `missing`, nicht `0`.
- **MTTA** = durchschnittlich(`acknowledged_at` − `ts`) über Quittierungen in `alerts`/
  `alert_status_history`.
- **MTTR** = durchschnittlich(`resolved_at` − `detected_at`) über abgeschlossene Incidents.
- **SLA-Erfüllung** = Anzahl fristgerechter `sla_tracking`-Einträge / Anzahl Einträge mit
  vorhandenem `*_due`- und `*_at`-Wert; fehlende Werte werden separat gezählt.
- **Detection Coverage** = Anzahl abgedeckter MITRE-Techniken / Anzahl bekannter Techniken
  aus `mitre_techniques` und `detection_coverage`.
- **Alert-False-Positive-Rate** = `false_positive = 1` / Alerts mit Bewertung; ohne
  Bewertung ⇒ `missing`.
- **SOAR-Automatisierungsrate** = erfolgreiche `soar_executions` / alle `soar_executions`.
- **Vulnerability Backlog** = offene Einträge aus `vulnerabilities` (P8) plus referenzierte
  P27-Workitems; keine Doppelzählung durch UID-Deduplizierung.
- **Compliance** = bestandene `control_assessments` / ausgewertete Kontrollen.
- **Kosten pro Alert** = Summe dokumentierter `p30_cost_entries` / Anzahl Alerts; ohne
  Kostenbuchungen ⇒ `missing`, niemals `0,00 €`.

Schätzwerte und Prognosen sind ausschließlich explizit erzeugte Szenarien mit
`method = "linear_trend"` und `basis = <Messreihe>`; sie werden nie als Messwert markiert.

## 4. Datenschutz und RBAC

- 13 Berechtigungen: `secmetrics.view`, `secmetrics.source.manage`,
  `secmetrics.definition.manage`, `secmetrics.snapshot.manage`, `secmetrics.alert.manage`,
  `secmetrics.cost.manage`, `secmetrics.strategy.manage`, `secmetrics.policy.manage`,
  `secmetrics.connector.manage`, `secmetrics.approval.manage`, `secmetrics.report.manage`,
  `secmetrics.export`, `secmetrics.ai.analyze`.
- Nur `view`, `export`, `ai.analyze` sind nicht-kritisch. `read_only` erhält ausschließlich
  `secmetrics.view`. Alle Mutationen benötigen `reason` und erzeugen Audit-Einträge.
- Analystenmetriken sind **aggregiert** (Team/Schicht/Status), enthalten keine
  namensgebundenen Leistungsbewertungen und keine automatischen Sanktionen.
- Finanzdaten sind RBAC-geschützt (`secmetrics.cost.manage`) und werden in Exporten
  redigiert, wenn der Empfänger nur `view` besitzt.

## 5. Schema und API

- Additives `SCHEMA28`, `SCHEMA_VERSION = 28`, `SCHEMA27` bleibt unverändert und läuft zuerst.
- Exakt 43 `p30_*`-Tabellen (siehe `P30_DATA_MODEL.md`), idempotenter Seed.
- Exakt 55 eindeutige Pfade unter `/api/secmetrics` (siehe `P30_API.md`), alle authentifiziert,
  GETs mit `secmetrics.view`, Mutationen mit spezifischem Recht und Begründung.
- Berichte: 16 Typen, Exportformate JSON, CSV, XLSX, PDF mit `X-Report-Uid` und
  `Content-Disposition: attachment`.

## 6. Frontend

Hauptbereich `SOC METRICS, PERFORMANCE & EXECUTIVE INTELLIGENCE` mit exakt 24 Ansichten
(`secmetrics-*`), jede über reale API-Endpunkte, keine Platzhalter. Alle Ansichten zeigen
Datenstand, Quelle, Datenqualität und Limitierungen.

## 7. Tests und Abnahme

- Isoliertes `SOC_DATA_DIR`; produktive DB bleibt per SHA-256 unverändert.
- `pytest -m phase30`, Gesamtsuite, `py_compile`, ESPrima-JS-Parse, `git diff --check`,
  OpenAPI-Pfad-/View-/Tabellenzähler, Browser-Konsole und Netzwerkstatus.
- Keine echten externen Integrationen, keine echten Kosten Feed, kein HR-Feed.
