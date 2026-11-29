# P32 – Modul-Integrationsmatrix (realer Stand)

Stand: 2026-11-29. Grundlage: `FACTS.md`, der Quellstand von
`soc/secmetrics.py`, `soc/gtintel.py` und den zugehörigen Routern sowie die
im Repo vorhandenen P30/P31-Datenmodell- und Grenzdokumente.

Lesart: „lesend“ bedeutet `SELECT` auf fremde Tabellen; „auditierend“ bedeutet
Einträge im zentralen `audit_log` und in den eigenen Audit-Tabellen. Es werden
nur Beziehungen aufgeführt, die im Code oder in den vorhandenen Moduldokumenten
belegt sind.

## 1. Ownership der Fachdaten

| Phase | Kanonische Daten | Ownership-Aussage |
|---|---|---|
| P4 | `events`, `alerts`, `raw_events`, `detection_rules`, `detection_coverage`, `worker_state`, `data_sources` | SIEM-Core, Ingestion, Detection; kein zweites SIEM |
| P6 | `incidents`, `incident_tasks`, `sla_tracking`, `sla_pauses`, `sla_escalations` | Alarmzentrale, Incident-Workflow, SLA |
| P7 | `iocs`, `threat_feeds`, `threat_actors`, `mitre_techniques` | **System of Record** für IOCs, Feeds, Actors, MITRE |
| P8 | `vulnerabilities`, `assets` (CVE-Kontext) | **Owner** für Vulnerabilities und Assets |
| P11 | `intelligence_correlations`, `security_score_snapshots`, `posture_assessments`, `risk_assessments`, `risk_cases` | Intelligence & Risk Center |
| P27 | `p27_findings`, `p27_tasks`, `p27_sla_tracking` | Remediation/Patch-Workflows ohne Deployment |
| P30 | 43 `p30_*`-Tabellen | nur eigene Metrik-, Snapshot-, Berichts- und Audit-Daten |
| P31 | 43 `p31_*`-Tabellen | nur Referenz-, Kontext- und abgeleitete Bewertungsdaten |

P7 und P8 bleiben auch nach P30/P31 die kanonischen Owner. P31 enthält
ausdrücklich keine `p31_iocs`, `p31_mitre_canonical`, `p31_vuln_master` oder
`p31_asset_master`.

## 2. Matrix P30/P31 → P4/P6/P7/P8/P11/P27

| Zielphase | P30 (secmetrics) | P31 (gtintel) | Gemeinsame Grenze |
|---|---|---|---|
| P4 | Lesende `SELECT`s auf `events` (Latenz/p95, Aktionslatenz, Korrelationskandidaten), `raw_events` (Duplikate, Queue), `alerts` (False-Positive, Quittierung, Escalation, Dedup), `detection_rules`, `detection_coverage`, `data_sources`, `collectors`, `worker_state` | Keine direkte SQL-Lesebeziehung auf P4-Tabellen; laut `P31_DATA_MODEL.md` referenziert `p31_observations` P4-Objekte per UID | Keine Schreibzugriffe auf fremde Tabellen |
| P6 | Lesende `SELECT`s auf `incidents` (MTTD/MTTA/MTTR/MTR, Status, Severity, Eskalation), `incident_tasks`, `sla_tracking`, `sla_pauses`, `sla_escalations` | Keine direkte SQL-Lesebeziehung; laut `P31_IMPLEMENTATION_PLAN.md` nur lokale Beobachtungs-/Korrelationsreferenzen zu Incidents/Alerts/Cases | Keine Änderung an Incidents, Tasks oder SLA |
| P7 | Lesende Zählung/Frischeprüfung auf `iocs`, `threat_feeds`, `threat_actors`, `mitre_techniques` und `detection_coverage` | `p31_indicators`, `p31_feeds`, `p31_actors`, `p31_mitre_techniques`, `p31_mitre_mappings` tragen `source_module="P7"` und UID-Referenzen; P7 bleibt System of Record | Keine kanonischen IOC-/Feed-/Actor-/MITRE-Duplikate, keine erfundenen Objekte |
| P8 | Lesende `SELECT`s auf `vulnerabilities` (MTTR, kritisch, überfällig, gesamt) | `p31_vulnerabilities`, `p31_assets`, `p31_asset_exposures`, `p31_exposures` tragen `source_module="P8"`; P8 bleibt Owner; keine eigenen Vulnerability-/Asset-Stammdaten | Keine zweite Schwachstellen- oder Asset-Datenbank |
| P11 | Lesende `SELECT`s auf `intelligence_correlations`, `security_score_snapshots`, `posture_assessments`, `risk_assessments`, `risk_cases` | Keine direkte SQL-Lesebeziehung; laut `P31_IMPLEMENTATION_PLAN.md` nur Referenzen und abgeleitete P31-Risikoeinschätzungen | Keine automatische Risiko-, Sanktions- oder Personalentscheidung |
| P27 | Lesende Zählung auf `p27_findings`, `p27_tasks`, `p27_sla_tracking` für Patch-Compliance und Patch-SLA | Keine dokumentierte direkte Beziehung zu `p27_*`; `p31_remediation_actions`/`p31_remediation_history` sind lokale Vorschläge ohne Umsetzung | Kein Deployment, keine Patch-Ausführung durch P30/P31 |

Die Zuordnungen in Spalte „P30“ sind im Code über `source_module`/Tabellennamen
belegt (z. B. `_metric(..., "P4", "events", ...)`, `"P7", "iocs"`,
`"P8", "vulnerabilities"`, `"P11", "security_score_snapshots"`,
`"P27", "p27_findings,p27_tasks"`). Die P31-Zuordnungen zu P7/P8 sind zusätzlich
im Modulcode als `source_module` und in den P31-Grenzdokumenten festgehalten.

## 3. Auditierende Zusammenhänge

- Beide Module schreiben ausschließlich in eigene Tabellen sowie in das
  zentrale `audit_log` (`db.audit`). P30 spiegelt zusätzlich nach
  `p30_audit_events`, P31 nach `p31_audit`.
- Exporte werden in `p30_export_audit` bzw. `p31_export_audit` protokolliert;
  Antworten enthalten `X-Report-Uid` und `Content-Disposition: attachment`.
- Lesezugriffe, auch die Korrelationsansichten, erzeugen keine Einträge in
  `p30_event_links`/`p30_incident_links` und verändern keine fremden Daten.
- Mutationen benötigen eine Begründung (`reason`); P30 nutzt `secmetrics.*`,
  P31 `gtintel.*`. Lokale KI-Analysen beider Module nutzen
  `ai.check_injection()`/`ai.record_injection()`.
- Secrets, Tokens, Credential-Referenzen, E-Mail-Adressen und Telefonnummern
  werden in API, UI, Logs und Exporten maskiert.

## 4. P30 ↔ P31 und ergänzte Phasen

- P30 und P31 laufen im selben Prozess, haben aber getrennte Tabellenränder
  (`p30_*` bzw. `p31_*`) und keine aktive gegenseitige Kopplung. In P30 wird
  P31 nur als mögliche spätere Referenz geführt; P31-Referenzen werden ohne
  erfundene Bedrohungslage als `unavailable`/`missing` ausgewiesen.
- P23, P28 und P29 sind jetzt als lokale Module mit eigenen Routern, Tabellen
  (`p23_*`, `p28_*`, `p29_*`), Views und Tests vorhanden. P30 referenziert
  lokale Posture-/Detections-Tabellen; ohne lokale Daten bleibt der Wert
  `missing`, nicht `unavailable`. Es gibt keine externen Feeds oder aktiven
  gegenseitigen Schreibzugriff zwischen den Phasen.

## 5. Abwesenheit externer Verbindungen

- Keine Datenbank-Links, keine API-Integration und keine Verbindung zu
  `SecurityOps Platform`. Eine Quelltextsuche in `*.py` liefert keine Treffer
  für `SecurityOps-Platform` oder `securityops.platform`. Der GitHub-Remote
  `origin` (Nachtrag 2026-11-29, siehe `P32_FINAL_REPORT.md`) ist ausschließlich
  Quellcode-Verwaltung, keine Fachintegration.
- P30/P31 enthalten keine Netzwerk-Clients (`requests`, `httpx`, `urllib`,
  `socket`, `aiohttp`). Connectoren sind ausschließlich
  `prepared_unverified` mit `network_calls=0` und
  `credential_ref=[REDACTED]`; `test`/`retry` erzeugen nur lokale Status- und
  Audit-Einträge.
- Keine Live-Feeds, keine externe KI, keine HR-/Kosten-Feeds, keine externen
  Benachrichtigungen und keine automatische Attribution.
