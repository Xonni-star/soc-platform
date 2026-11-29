# P29 Supply Chain Risk – Spezifikation (ausdrückliche Neuspezifikation)

> **Status:** Diese Datei ist die verbindliche, neu erstellte Spezifikation für den Branch
> `feature/p29-original-phase-implementation` (Basis-Commit `6612375`, P28-Stand). Sie ist
> **keine** Rekonstruktion einer historischen Planung. Die Historienanalyse hat für P29
> ausschließlich den Namen, den Status `unavailable`, zwei P30-Seed-Zeilen und die Metrik
> `supply_chain_context` ergeben. Alle Abschnitte ab 2 sind daher ausdrücklich als
> **Entwurf / Neuspezifikation im Stil von P28/P30/P31** gekennzeichnet.
>
> **Nachtrag 2026-11-30:** Die Statusintegration ist erfolgt. P29 ist in
> `integration/open-phases-completion` enthalten; die damaligen
> `unavailable`-Aussagen in P30/P31/P32 beschreiben den Stand vor dieser Integration.

---

## 1. Ursprünglicher Projektzweck

Belegte Fakten (keine Regelungen, keine implementierten Funktionen):

| Beleg | Inhalt |
|---|---|
| `P30_IMPLEMENTATION_PLAN.md:20-21` | „P23 Network Intelligence, P28 Security Architecture und P29 Supply Chain sind in dieser Installation **nicht implementiert** und werden als `unavailable` markiert, nicht simuliert.“ |
| `P30_FINAL_AUDIT.md:129-130` | „P23 Network Intelligence, P28 Security Architecture, P29 Supply Chain Risk sind nicht implementiert.“ |
| `soc/secmetrics.py:865-866` | Metrik `supply_chain_context` mit `value=None`, `value_kind='missing'`, `data_available=0` und dem Namen `P29 Supply Chain Risk`. |
| `soc/db.py:8680` | P30-Seed-Zeile `("p29-supply-chain", "P29", "unavailable", "nicht implementiert", "unavailable")`. |

Es gibt **keine** historische P29-Spezifikation, keine `p29_*`-Tabelle, keinen P29-API-Pfad,
kein P29-Recht, keine P29-Views und keine gelöschten P29-Artefakte. Die Begriffe **SBOM**,
**Provenance** und **Attestation** kamen im Ausgangsstand (Basis-Commit `6612375`) im
Repository nicht vor; sie werden hier nicht als ursprünglicher Zweck behauptet. Konsequenz:
Ein ursprünglicher P29-Funktionsumfang ist nicht rekonstruierbar. Der nachfolgende
Funktionsumfang ist ein bewusster Neuentwurf.

---

## 2. Fachlicher Funktionsumfang – **Neuspezifikation / Entwurf**

P29 wird als **lokales Supply-Chain-Risk-Center** definiert. Es dokumentiert Lieferketten-Fakten
auditierbar, ohne fremde Systeme zu übernehmen, zu verifizieren oder produktiv zu verändern.

**Neuspezifikation / Entwurf** – Fachinhalt:

- Lieferanten-, Produkt- und Komponenteninventar inklusive Lieferantenbewertungen.
- Lokale Abhängigkeitsrelationen und Artefakt-Hash-Referenzen (nur lokal deklariert, nie
  extern verifiziert).
- Lokal deklarierte Komponentenlisten als **nicht verifizierte SBOM-Äquivalente**; der Begriff
  SBOM wird bewusst vermieden und es wird keine Echtheit behauptet.
- Third-Party-Zugriffsreferenzen als reine Referenzen auf P19-Identitäten/Zugänge.
- Lieferanten-/Komponentenrisiken, Incidents, Reviews, Ausnahmen, Posture, Evidenzreferenzen,
  Änderungshistorie, Connectoren, Einstellungen, Audit und Berichte.
- Deterministische lokale Risikobewertung aus dokumentierten Fakten; keine externe KI, keine
  Prognosen und keine automatischen Folgemaßnahmen.

Harte Grenzen: kein Netzwerkzugriff, keine externen Feeds, keine Signaturprüfung, keine
Provenance-Verifikation, keine automatischen Sanktionen, keine automatische Patch-Empfehlung,
keine Ownership-Übernahme, keine Duplikate von P8 oder P17. Externe Artefakte bleiben
ausschließlich `prepared_unverified`. Fehlende Daten sind immer `value=None`,
`value_kind='missing'`, `data_available=0`.

---

## 3. Technische Architektur – **Neuspezifikation / Entwurf**

**Neuspezifikation / Entwurf:**

- Service: `soc/supply.py` (Redaktion, lokale Bewertung, Berichte, Audit) nach dem Muster des
  fertigen P28-Moduls `soc/archsec.py`.
- API: `soc/routers/supply_chain.py`, registriert in `soc/app.py` mit
  `APIRouter(prefix='/api/supply-chain-risk', tags=['supply'])`. Lesen erfordert
  `supply.view`; Mutationen benötigen ein passendes `supply.*`-Recht und eine Begründung.
- Persistenz: ausschließlich additive `p29_*`-Tabellen in `soc/db.py` mit
  `CREATE TABLE IF NOT EXISTS`, Indizes und FKs. `SCHEMA_VERSION` bleibt **29**; bestehende
  Tabellen werden weder migriert noch gelöscht.
- Einstellungen: auditierbare `p29_settings`; sechs hart deaktivierte Flags in `soc/config.py`
  als konstante `False` (auch per Environment nicht umschaltbar).
- Mutationen: Pydantic-Modelle mit `extra='forbid'`, Begründung 1–500 Zeichen, `db.audit(...)`
  und `actor()`-Identität mit Client-IP.
- Frontend: 24 Views in `static/index.html` und `static/js/app.js` mit `VIEW_ACCESS`, echten
  API-Aufrufen, Filtern, Detailansichten, Lade-/Leer-/Fehlerzuständen und Exportbuttons.
  Dark Theme und responsives Layout werden von der bestehenden SPA übernommen; die
  P28-Navigation bleibt unverändert erhalten.

---

## 4. Abhängigkeiten – **Neuspezifikation / Entwurf**

**Neuspezifikation / Entwurf:** P29 referenziert andere Module nur über UID-Zeichenketten und
übernimmt keine Ownership oder Schreibrechte.

| Modul | Referenzierte UID-Fakten (Entwurf) | Rolle |
|---|---|---|
| P18 Assets/CMDB | `p18_ci` usw. | Asset-Inventar bleibt bei P18 |
| P19 Identitäten/Zugänge | `p19_identities` usw. | Identitäten und Zugriffe bleiben bei P19 |
| P25 Supplier Continuity | `bc_supplier_continuity`-Referenzen | Lieferantenkontinuität bleibt bei P25 |
| P27 Patch-/Finding-Referenzen | Patch- und Finding-UIDs | remediation bleibt bei P27 |
| P17 Beweisketten/Hashes | Forensik-UIDs | Chain of Custody bleibt bei P17 |
| P11 Risiken | `risk_assessments` | Bewertung bleibt bei P11 |
| P12 Controls | `control_assessments` | Kontrollbewertung bleibt bei P12 |

Diese Referenzen werden in `p29_references` dokumentiert; P29 schreibt nie in Tabellen anderer
Phasen. P8-CVEs und P17-Artefakte werden nicht dupliziert. Fehlt eine Referenz, bleibt der
Wert `missing`.

---

## 5. Neue Datenbankstrukturen – **Neuspezifikation / Entwurf**

**Neuspezifikation / Entwurf:** exakt **43** neue, additive `p29_*`-Tabellen mit stabilen
`*_uid`-Spalten, Zeitstempeln, Indizes und – wo sinnvoll – FKs. Schwerpunkte:

`p29_settings`, `p29_audit`, `p29_sources`, `p29_connectors`, `p29_connector_tests`,
`p29_approvals`, `p29_references`, `p29_suppliers`, `p29_supplier_assessments`,
`p29_products`, `p29_components`, `p29_dependencies`, `p29_artifacts`, `p29_artifact_hashes`,
`p29_declarations`, `p29_declaration_items`, `p29_access_refs`, `p29_risks`,
`p29_risk_treatments`, `p29_incidents`, `p29_incident_impacts`, `p29_reviews`,
`p29_review_findings`, `p29_exceptions`, `p29_exception_conditions`, `p29_posture_scores`,
`p29_posture_history`, `p29_evidence_refs`, `p29_evidence_links`, `p29_changes`,
`p29_change_impacts`, `p29_gaps`, `p29_objectives`, `p29_initiatives`, `p29_metrics`,
`p29_data_points`, `p29_snapshots`, `p29_baselines`, `p29_analysis`, `p29_flag_state`,
`p29_notifications`, `p29_reports`, `p29_export_audit` (vollständige Liste im Code und in
`P29_DATA_MODEL.md`).

Initial werden keine Lieferketten-Fakten erfunden: nur Settings, Quellstatus (P29
`unavailable`), sechs Flag-Zustände und `missing`-Metriken (inklusive
`supply_chain_context`) werden idempotent geseidet.

---

## 6. API-Endpunkte – **Neuspezifikation / Entwurf**

**Neuspezifikation / Entwurf:** exakt **55** eindeutige Pfade unter `/api/supply-chain-risk`
für Overview, Health, Settings, harte Grenzen, Audit, Quellen/Import, Connectoren und Status,
generische Entitäten, Inventar (Lieferanten, Produkte, Komponenten), Abhängigkeiten,
Artefakte und Hashes, Deklarationen und Items, Zugriffsreferenzen, UID-Referenzen, Suche,
Risiken, Incidents, Reviews, Ausnahmen, Posture, Evidenz, Änderungen, Gaps, Ziele,
Metriken, Datenpunkte, Snapshots, Baseline, lokale Analyse, Benachrichtigungen, Freigaben,
Neuberechnung, Berichtskatalog, Berichte, Exporte und Export-Audit. Lesende Pfade nutzen
`supply.view`; schreibende Pfade prüfen ein spezifisches `supply.*`-Recht und eine
Begründung. Die vollständige Liste steht in `P29_API.md`.

---

## 7. RBAC-Berechtigungen – **Neuspezifikation / Entwurf**

**Neuspezifikation / Entwurf:** exakt **21** Rechte: `supply.view`,
`supply.source.manage`, `supply.connector.manage`, `supply.supplier.manage`,
`supply.product.manage`, `supply.component.manage`, `supply.dependency.manage`,
`supply.artifact.manage`, `supply.declaration.manage`, `supply.access.manage`,
`supply.risk.manage`, `supply.incident.manage`, `supply.review.manage`,
`supply.exception.manage`, `supply.posture.manage`, `supply.evidence.manage`,
`supply.change.manage`, `supply.reference.manage`, `supply.settings.manage`,
`supply.report.manage`, `supply.export`.

`read_only` erhält ausschließlich `supply.view`; Admin/SOC-Admin erhalten alle Rechte,
`auditor` erhält `supply.view` und `supply.export`. Details in `P29_RBAC.md`.

---

## 8. Frontend-Ansichten – **Neuspezifikation / Entwurf**

**Neuspezifikation / Entwurf:** exakt **24** Views in einer eigenen Navigationsgruppe
„SUPPLY CHAIN RISK CENTER“, u. a. Dashboard, Lieferanten, Produkte, Komponenten,
Abhängigkeiten, Artefakte, Deklarationen, Zugriffsreferenzen, Risiken, Incidents, Reviews,
Ausnahmen, Posture, Evidenz, Änderungen, Suche, Berichte, Audit, Connectoren und Einstellungen.
Jede View hat echte API-Calls, Lade-/Leer-/Fehlerzustände, Filter, Detailansichten und –
wo relevant – Exportbuttons. Es gibt keine toten Buttons, keine Fake-Diagramme und keine
Veränderung an den P28-Views.

---

## 9. Sicherheitsanforderungen – **Neuspezifikation / Entwurf**

**Neuspezifikation / Entwurf:**

- Sechs hart deaktivierte Flags: `SUPPLY_EXTERNAL_FEED_ENABLED`,
  `SUPPLY_SIGNATURE_VERIFICATION_ENABLED`, `SUPPLY_PROVENANCE_VERIFICATION_ENABLED`,
  `SUPPLY_AUTO_SANCTION_ENABLED`, `SUPPLY_AUTO_PATCH_RECOMMENDATION_ENABLED`,
  `SUPPLY_OUTBOUND_NETWORK_ENABLED`.
- Externe Artefakte und Connectoren sind ausschließlich `prepared_unverified`,
  `enabled=0`, `verified=0`, `network_calls=0`; niemals `verified`/`connected` ohne Nachweis.
- Keine Klartext-Credentials, keine automatischen destruktiven Aktionen, keine externen
  Provider und keine externe KI. Eingaben werden von Steuerzeichen, E-Mail-/Telefon- und
  Secret-Mustern bereinigt; `extra='forbid'` und Längenbegrenzungen gelten überall.
- Fehlende Daten: `value=None`, `value_kind='missing'`, `data_available=0`.
- Deterministische lokale Risikobewertung; alle Mutationen auditiert mit Actor, IP, Reason
  und Entity (`db.audit` plus `p29_audit`).
- Schreibzugriffe auf fremde Module sind ausgeschlossen (Test prüft, dass der Service nur
  `p29_*` plus zentrale Audit-Tabellen schreibt).

---

## 10. Testkonzept – **Neuspezifikation / Entwurf**

**Neuspezifikation / Entwurf:** `tests/test_phase29.py` mit Marker `phase29` im isolierten
`SOC_DATA_DIR` prüft:

- exakt 43 `p29_*`-Tabellen, 55 OpenAPI-Pfade, 24 Views, 21 Rechte, 11 Berichtstypen,
  sechs deaktivierte Flags und DB-Idempotenz;
- Erfolgsfälle (Entitäten, Risikobewertung, Freigabe, Audit), Fehlerfälle (400/404/422),
  ungültige Eingaben und RBAC (403 für `read_only`);
- echte API-Verträge, Frontend-Integration, Sicherheitsgrenzen, CSV-/PDF-Export mit echten
  Bytes und `X-Report-Uid`, deterministische Risikobewertung und `missing`-Semantik.

Gezielter Lauf (`-m phase29`) und vollständige Suite werden dokumentiert. Es gibt keine
reinen Datei-Existenz- oder 200-only-Checks.

---

## 11. Abnahmekriterien – **Neuspezifikation / Entwurf**

**Neuspezifikation / Entwurf:**

- Alle sechs Zahlen (43 Tabellen, 24 Views, 55 Pfade, 21 Rechte, 11 Berichtstypen, sechs
  harte Flags) sind aus Code/DB/OpenAPI/Frontend verifizierbar.
- Gezielte Tests und vollständige Suite laufen ohne Regressionen und ohne kaschierte
  Warnungen durch; Baseline nach P28: `466 passed, 1 skipped, 3 warnings in 550.85s`.
  Ist (`P29_TEST_REPORT.md`): gezielt `24 passed, 467 deselected, 3 warnings in 30.14s`,
  vollständig `490 passed, 1 skipped, 3 warnings in 582.16s (0:09:42)`.
- Unverändert bleiben `soc/secmetrics.py`, `tests/test_phase30.py`, `README.md` und
  `docs/P32_*.md`. P28-Dateien werden nur ergänzt, nicht überschrieben.
- Kein Push, kein Merge, keine PR; genau ein Commit
  `feat(p29): implement supply chain risk` auf dem P29-Branch.
- Dokumentation trennt klar: implementiert / getestet / simuliert / vorbereitet /
  nicht implementiert. Insbesondere bleibt die P30-Aussage „P29 unavailable“ bis zur
  zentralen Integrationsphase unverändert; diese Spezifikation behauptet keine historische
  P29-Planung.
