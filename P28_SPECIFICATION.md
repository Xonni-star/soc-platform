# P28 Security Architecture – Spezifikation (Neuspezifikation)

> **Status dieser Datei:** Verbindliche, neu erstellte Spezifikation für den Branch
> `feature/p28-original-phase-implementation` (Basis-Commit `5846b0d`). Sie ist
> **keine** Rekonstruktion einer historischen Planung. Eine ursprüngliche
> P28-Planung existiert nachweislich nicht; die folgenden Abschnitte 2–11 sind
> ein ausdrücklich begründeter, neuer Vorschlag im Stil von P30/P31.
>
> **Nachtrag 2026-11-30:** Die Statusintegration ist erfolgt. P28 ist in
> `integration/open-phases-completion` enthalten; die damaligen
> `unavailable`-Aussagen in P30/P31/P32 beschreiben den Stand vor dieser Integration.

---

## 1. Ursprünglicher Projektzweck

Eine vollständige Historienprüfung des Repositories (alle Branches, alle
Commits, gelöschte Dateien, Tags und Dokumente) hat ergeben:

- Es gibt **keine** historische P28-Implementierung, **keinen** P28-Branch,
  **keine** P28-Datei, **keine** gelöschten P28-Dateien und **keine**
  P28-Spezifikation. Der Name `SCHEMA28` in `soc/db.py:5254` gehört zu **P30**
  und enthält ausschließlich `p30_*`-Tabellen; es gibt keine `p28_*`-Tabellen,
  keine P28-API-Pfade, keine P28-Rechte, keine P28-Views und keine P28-Marker.
- Belegt ist allein der Name **„P28 Security Architecture“** mit dem Status
  `unavailable`. P30 seedet die Quelle `("p28-architecture", "P28",
  "unavailable", "nicht implementiert", "unavailable")` in `soc/db.py:8552`;
  die Metrik `architecture_context` wird hart mit `value=None`,
  `value_kind='missing'`, `data_available=0` ausgewiesen
  (`soc/secmetrics.py:863–864`). Auch `P30_FINAL_AUDIT.md:44`,
  `P31_FINAL_AUDIT.md:64`, `README.md:257` und `docs/P32_MODULE_STATUS.md:42`
  führen P28 als nicht implementiert.
- Die einzige Aussage zu einer „Folgeplanung“ steht in
  `P27_IMPLEMENTATION_PLAN.md:167`: „P28 folgt danach auf eigenem Branch.“
  Diese Aussage ist durch `P27_FINAL_AUDIT.md:115–123` überholt: dort wird
  ausdrücklich **P30 → P31 → Integrationsphase** als weitere Reihenfolge
  festgelegt; danach ist keine weitere große Fachmodul-Entwicklung vorgesehen.
- SBOM, Provenance und Attestation kommen im Repo **niemals** vor und sind für
  P28 nicht belegbar; sie werden deshalb nicht als ursprünglicher Zweck
  behauptet.

**Konsequenz:** Der ursprüngliche Fachinhalt von P28 ist nicht rekonstruierbar.
Diese Spezifikation ist eine bewusste Neuspezifikation. Die nachfolgenden
Zielzahlen sind **jetzt neu festgelegt** und als Phasenmuster zu verstehen,
nicht als historische Planung: **43 `p28_*`-Tabellen, 24 Frontend-Views, 55
API-Pfade unter `/api/security-architecture`, 21 `archsec.*`-Rechte, 11
Berichtstypen, sechs hart deaktivierte Flags**. Alle Zahlen werden im Code,
in den Tests und in den Reports verifiziert.

---

## 2. Fachlicher Funktionsumfang – neuer, begründeter Vorschlag

P28 wird als **lokales Security-Architecture-Center** definiert. Es ergänzt die
bestehende Plattform um strukturierte, auditierbare Dokumentation der
Architektur, ohne fremde Systeme zu übernehmen oder produktiv zu verändern.
Begründung: Die Plattform besitzt bereits Asset-, Identitäts-, Cloud-,
Datenklassifikations-, Risiko-, Control- und Schwachstellenmodule (P18, P19,
P22, P24, P11, P12, P8), aber keine überprüfbare Verbindung dieser Fakten zu
Trust-Zonen, Datenflüssen, Designentscheidungen und Reviews. P28 schließt
diese Lücke rein dokumentierend.

Fachinhalt:

- **Architektur-Inventar:** Komponenten, ihre Beziehungen und Referenzen auf
  vorhandene UID-Fakten anderer Module.
- **Trust-Zonen und -Grenzen:** Zonen, Grenzen und die an Grenzen dokumentierten
  Controls; keine automatische Ableitung aus Netzwerkdaten.
- **Datenflüsse:** Quelle/Ziel, Klassifikationsreferenz, Zweck, Grenzen und
  Einzelschritte; rein dokumentiert.
- **Controls und Designentscheidungen (ADR):** Kontrollreferenzen auf P12,
  Entscheidungen mit Optionen, Status und Begründung.
- **Reviews und Ausnahmen:** Reviewtermin, Feststellungen, Ausnahmen mit
  Bedingungen und Ablaufdatum; keine erfundenen Review-Ergebnisse.
- **Architekturrisiken und Posture:** Risiken, Behandlungen und eine
  deterministische, lokale Posture-Bewertung aus dokumentierten Fakten.
- **Evidenzreferenzen, Änderungshistorie und Freigaben:** Evidenz wird nur als
  Referenz geführt; Änderungen werden begründet und auditiert.
- **Berichte:** 11 Typen mit echtem JSON-, CSV-, XLSX- und PDF-Export.

Harte Grenzen: kein Netzwerkzugriff, kein Live-Scanning, keine externen
Provider, keine automatischen Architekturänderungen, keine erfundenen Reviews
oder Evidenzen, keine automatischen Sanktionen. Externe Dinge bleiben
ausschließlich `prepared_unverified`. Fehlende Daten sind immer
`value=None`, `value_kind='missing'`, `data_available=0`.

---

## 3. Technische Architektur

- Service: `soc/archsec.py` (Dateiinhalte, Redaktion, lokale Bewertung,
  Exporte, Audit) nach dem Muster von `soc/secmetrics.py` und `soc/gtintel.py`.
- API: `soc/routers/security_architecture.py`, registriert in `soc/app.py`
  als `APIRouter(prefix='/api/security-architecture', tags=['archsec'])`.
  Alle Endpunkte erfordern Authentifizierung; Lesen erfordert
  `archsec.view`, Mutationen das jeweils passende `archsec.*`-Recht.
- Persistenz: ausschließlich neue, additive `p28_*`-Tabellen in `soc/db.py`
  mit `CREATE TABLE IF NOT EXISTS`, Indizes und FKs. `SCHEMA_VERSION` bleibt
  **29**; es gibt keine destruktiven Migrationen und keine Resets.
- Einstellungen: auditierbare `p28_settings`; sechs hart deaktivierte Flags in
  `soc/config.py` (konstant `False`, nicht zur Laufzeit umschaltbar).
- Mutationen: Pydantic-Modelle mit `extra='forbid'`, Pflichtbegründung
  (1–500 Zeichen), `db.audit(...)` und `actor()`-Identität.
- Posture/Risiko: deterministische lokale Bewertung aus P28-Dokumentation;
  keine externe KI, keine Prognose, keine automatisierten Folgemaßnahmen.
- Frontend: 24 Views in `static/index.html` und `static/js/app.js` mit
  `VIEW_ACCESS`, echten API-Aufrufen, Filtern, Detailansichten, Lade-/Leer-/
  Fehlerzuständen und Exportbuttons; Dark Theme und responsives Layout werden
  von der bestehenden UI übernommen.

---

## 4. Abhängigkeiten zu bestehenden SOC-Modulen

P28 referenziert andere Module **nur über UID-Zeichenketten** und übernimmt
keine Ownership oder Schreibrechte:

| Modul | Referenzierte UID-Fakten | Rolle |
|---|---|---|
| P18 Assets | `p18_ci` usw. | Asset-Inventar bleibt bei P18 |
| P19 Identitäten | `p19_identities` usw. | Identitäten und Rollen bleiben bei P19 |
| P22 Cloud | Cloud-Assets/Accounts | Cloud-Bestand bleibt bei P22 |
| P24 Datenklassifikation | Klassifikations-UIDs | Einstufung bleibt bei P24 |
| P11 Risiken | `risk_assessments`, `security_score_snapshots` | Risikobewertung bleibt bei P11 |
| P12 Controls | `control_assessments`, `compliance_controls` | Kontrollbewertung bleibt bei P12 |
| P8 Vulnerabilities | `vulnerabilities`, `assets` | Schwachstellen bleiben bei P8 |

Diese Referenzen werden in `p28_references` dokumentiert; P28 schreibt nie in
Tabellen anderer Phasen. Fehlt eine Referenz, bleibt der Wert `missing`.

---

## 5. Neue Datenbankstrukturen (`p28_*`, additiv, `SCHEMA_VERSION` bleibt 29)

Es werden exakt **43** Tabellen angelegt, u. a. `p28_settings`, `p28_audit`,
`p28_sources`, `p28_connectors`, `p28_connector_tests`, `p28_approvals`,
`p28_references`, `p28_components`, `p28_component_links`, `p28_trust_zones`,
`p28_zone_boundaries`, `p28_boundary_controls`, `p28_data_flows`,
`p28_flow_steps`, `p28_controls`, `p28_control_mappings`, `p28_decisions`,
`p28_decision_options`, `p28_reviews`, `p28_review_findings`,
`p28_exceptions`, `p28_exception_conditions`, `p28_architecture_risks`,
`p28_risk_treatments`, `p28_posture_scores`, `p28_posture_history`,
`p28_evidence_refs`, `p28_evidence_links`, `p28_changes`, `p28_change_impacts`,
`p28_gaps`, `p28_objectives`, `p28_initiatives`, `p28_metrics`,
`p28_data_points`, `p28_snapshots`, `p28_baselines`, `p28_analysis`,
`p28_notifications`, `p28_reports`, `p28_export_audit` (vollständige Liste im
Code und in `P28_DATA_MODEL.md`). Jede Tabelle besitzt eine stabile `*_uid`,
Zeitstempel und – wo sinnvoll – FKs auf übergeordnete P28-Tabellen. Initial
werden keine Fachdaten erfunden; nur Settings, Quellstatus (mit P28 als
`unavailable`) und Metrikdefinitionen (`missing`) werden idempotent geseidet.

---

## 6. API-Endpunkte

Exakt **55** eindeutige Pfade unter `/api/security-architecture` für Overview,
Health, Sources, Connectoren, Entitäten, Referenzen, Inventar, Zonen,
Grenzen, Datenflüsse, Controls, ADRs, Reviews, Ausnahmen, Risiken, Posture,
Evidenz, Änderungen, Gaps, Ziele, Metriken, Snapshots, Baseline, Analyse,
Benachrichtigungen, Freigaben, Berichtskatalog, Berichte, Exporte und
Neuberechnung. Lesende Pfade nutzen `archsec.view`; schreibende Pfade prüfen
ein spezifisches `archsec.*`-Recht und eine Begründung. Die vollständige
Liste steht in `P28_API.md`.

---

## 7. RBAC-Berechtigungen

Exakt **21** Rechte: `archsec.view`, `archsec.source.manage`,
`archsec.connector.manage`, `archsec.inventory.manage`, `archsec.zone.manage`,
`archsec.boundary.manage`, `archsec.flow.manage`, `archsec.control.manage`,
`archsec.decision.manage`, `archsec.review.manage`, `archsec.exception.manage`,
`archsec.risk.manage`, `archsec.posture.manage`, `archsec.evidence.manage`,
`archsec.change.manage`, `archsec.reference.manage`, `archsec.policy.manage`,
`archsec.report.manage`, `archsec.export`, `archsec.analysis.run`,
`archsec.approval.manage`. `read_only` erhält ausschließlich `archsec.view`;
Admin erhält alle Rechte. Details in `P28_RBAC.md`.

---

## 8. Frontend-Ansichten

Exakt **24** Views mit `archsec.*`-IDs in einer eigenen Navigationsgruppe
„SECURITY ARCHITECTURE CENTER“. Jede View hat echte API-Calls, Lade-, Leer-
und Fehlerzustände, Filtermöglichkeiten, Detailansichten und – wo relevant –
Exportbuttons. Es gibt keine toten Buttons und keine Fake-Diagramme: Beziehungen
werden als Tabellen mit echten UID-Werten dargestellt.

---

## 9. Sicherheitsanforderungen

- Keine Netzwerkzugriffe, keine Live-Collection, keine externen Provider,
  keine externe KI, keine echten Deployments oder Sanktionen.
- Sechs hart deaktivierte Flags: `ARCHSEC_EXTERNAL_FEED_ENABLED`,
  `ARCHSEC_CONNECTOR_VERIFICATION_ENABLED`, `ARCHSEC_EXTERNAL_AI_ENABLED`,
  `ARCHSEC_LIVE_DISCOVERY_ENABLED`, `ARCHSEC_AUTO_CHANGE_ENABLED`,
  `ARCHSEC_AUTO_SANCTION_ENABLED`.
- Alle Eingaben sind nicht vertrauenswürdig: Redaktion von Steuerzeichen,
  E-Mail-/Telefon-/Secret-Maskierung, `extra='forbid'`, Längenbegrenzungen,
  Begründungspflicht, Auditierung mit Actor und IP.
- Connectoren sind grundsätzlich `prepared_unverified`, `enabled=0`,
  `verified=0`, `network_calls=0`.
- Reviews und Evidenzen entstehen ausschließlich aus expliziter lokaler
  Dokumentation; fehlende Daten bleiben `missing`.
- Schreibzugriffe auf fremde Module sind ausgeschlossen (Test prüft, dass der
  Service nur `p28_*` plus zentrale Audit-Tabellen schreibt).

---

## 10. Testkonzept

`tests/test_phase28.py` mit Marker `phase28` im isolierten `SOC_DATA_DIR` prüft:

- exakt 43 Tabellen, 55 OpenAPI-Pfade, 24 Views, 21 Rechte, 11 Berichtstypen,
  sechs deaktivierte Flags;
- Erfolgsfälle (Entitäten, Posture-Assessment, Audit, Freigabe),
  Fehlerfälle (404/400/422), ungültige Eingaben und RBAC (403 für `read_only`);
- DB-Idempotenz, Audit-Einträge, API-Vertrag, Frontend-Integration,
  Sicherheitsgrenzen (keine Netzwerkmarker, keine Fremdschreibzugriffe),
  CSV-/PDF-Export mit echten Bytes und `X-Report-Uid`,
  deterministische Posture-Logik und `missing`-Semantik.

Gezielter Lauf (`-m phase28`) und vollständige Suite werden dokumentiert.

---

## 11. Abnahmekriterien

- Alle sechs Zahlen sind aus Code/DB/OpenAPI/Frontend verifizierbar.
- Gezielte Tests und vollständige Suite laufen ohne neue Fehler oder
  unterdrückte Warnungen durch.
- Keine Veränderung an `soc/secmetrics.py`, `tests/test_phase30.py`,
  `README.md`, `docs/P32_*.md` oder `docs/PR-Beschreibung.md`.
- Kein Push, kein Merge, keine PR; ein Commit
  `feat(p28): implement security architecture center` auf dem P28-Branch.
- Dokumentation trennt klar: implementiert / getestet / simuliert /
  vorbereitet / nicht implementiert. Insbesondere bleibt die P30-Aussage
  „P28 unavailable“ bis zur zentralen Integrationsphase bewusst unverändert;
  diese Spezifikation behauptet keine historische P28-Planung.
