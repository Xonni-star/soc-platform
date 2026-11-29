# P28-Implementierungsbericht – Security Architecture Center

## 1. Status und Historie

P28 ist auf dem Branch `feature/p28-original-phase-implementation` (Basis
`5846b0d`) als **Neuspezifikation** implementiert. Die Historienprüfung ergab
ausschließlich:

- den Namen „P28 Security Architecture“ mit Status `unavailable`
  (`soc/db.py:8552`, `soc/secmetrics.py:863–864`);
- die überholte Aussage `P27_IMPLEMENTATION_PLAN.md:167` „P28 folgt danach auf
  eigenem Branch“, die durch `P27_FINAL_AUDIT.md:115–123` (P30 → P31 →
  Integrationsphase) ersetzt wurde;
- **keine** historische P28-Implementierung, keinen P28-Branch, keine
  P28-Dateien, keine gelöschten P28-Dateien und keine historische
  P28-Spezifikation;
- **keine** historischen SBOM-, Provenance- oder Attestation-Artefakte. Diese
  Begriffe kommen im Repo nicht vor und sind nicht als ursprünglicher P28-Zweck
  behauptbar.

Die verbindliche neue Spezifikation steht in `P28_SPECIFICATION.md` mit exakt
11 Abschnitten. P30-Dokumente und P31/P32-Dokumente bleiben bewusst unverändert;
die Statusintegration erfolgt später auf einem Integrationsbranch.

## 2. Umgesetzter Funktionsumfang

| Größe | Soll | Ist |
|---|---:|---:|
| `p28_*`-Tabellen | 43 | 43 |
| Frontend-Views | 24 | 24 |
| API-Pfade unter `/api/security-architecture` | 55 | 55 |
| `archsec.*`-Berechtigungen | 21 | 21 |
| Berichtstypen | 11 | 11 |
| Hart deaktivierte Flags | 6 | 6 |
| `SCHEMA_VERSION` | 29 | 29 |

P28 dokumentiert Architektur lokal und auditierbar: Inventar, Komponenten,
Trust-Zonen, Grenzen, Grenzsteuerungen, Datenflüsse, Flussschritte, Controls,
ADRs, Reviews, Ausnahmen, Architekturrisiken, Posture, Evidenzreferenzen,
Änderungen, Gaps, Ziele, Initiativen, Metriken, Datenpunkte, Snapshots,
Baselines, Analysen, Benachrichtigungen, Freigaben und Berichte.

## 3. Geänderte und neue Dateien

| Datei | Änderung |
|---|---|
| `soc/archsec.py` | neu: Service, Redaction, UID-Referenzen, lokale Bewertung, 11 Berichte, JSON/CSV/XLSX/PDF |
| `soc/routers/security_architecture.py` | neu: 55 Pfade, strikte Pydantic-Modelle, RBAC, Response-Header |
| `soc/app.py` | Router-Import und `app.include_router(...)` |
| `soc/db.py` | 43 additive `CREATE TABLE IF NOT EXISTS`-Tabellen, Indizes, FKs, idempotenter Seed |
| `soc/config.py` | sechs konstante `False`-Flags und nicht sensible Limits/Kinds |
| `soc/iam_catalog.py` | 21 Rechte, Rollenzuordnung, CRITICAL_PERMISSIONS |
| `pytest.ini` | Marker `phase28` |
| `tests/test_phase28.py` | 23 echte Tests |
| `static/index.html` | Navigationsgruppe mit 24 Views |
| `static/js/app.js` | 24 View-Handler, Filter, Details, Modale, Export, Lade-/Fehlerzustände |
| `P28_*.md` | Spezifikation und sieben weitere Reports/Dokumente |

Nicht verändert: `soc/secmetrics.py`, `tests/test_phase30.py`, `README.md`,
`docs/P32_*.md`, `docs/PR-Beschreibung.md`.

## 4. Architektur und Datenfluss

- Der Service `soc/archsec.py` schreibt ausschließlich in `p28_*`-Tabellen und
  zusätzlich über `db.audit(...)` in die zentrale `audit_log`. Er schreibt nie
  in Tabellen von P18, P19, P22, P24, P11, P12 oder P8.
- Fremde Module werden nur als UID-Zeichenketten referenziert; P28 übernimmt
  keine Ownership, keine Synchronisation und keine Löschung.
- Alle Mutationen verwenden `actor()`/IP, eine Begründung (1–500 Zeichen),
  `extra='forbid'` und einen Audit-Eintrag in `p28_audit` plus `audit_log`.
- Lesende Endpunkte benötigen `archsec.view`; schreibende Endpunkte das jeweils
  passende `archsec.*`-Recht.
- Fehlende Daten werden nie positiv interpretiert: `value=None`,
  `value_kind='missing'`, `data_available=0`.
- Posture und Analyse sind lokal und deterministisch (`local_deterministic_v1`).
  Es gibt keine externe KI und keine Prognose.

## 5. Harte Grenzen

`ARCHSEC_EXTERNAL_FEED_ENABLED`, `ARCHSEC_CONNECTOR_VERIFICATION_ENABLED`,
`ARCHSEC_EXTERNAL_AI_ENABLED`, `ARCHSEC_LIVE_DISCOVERY_ENABLED`,
`ARCHSEC_AUTO_CHANGE_ENABLED` und `ARCHSEC_AUTO_SANCTION_ENABLED` sind in
`soc/config.py` konstant `False` und nicht per Environment oder API umschaltbar.
Connectoren bleiben `prepared_unverified`, `enabled=0`, `verified=0`,
`network_calls=0`, `credential_ref=[REDACTED]`; Test und Retry schreiben nur
lokale Status- und Audit-Einträge.

Es gibt keinen Netzwerkzugriff, kein Live-Scanning, keine externen Provider,
keine automatischen Architekturänderungen, keine erfundenen Reviews/Evidenzen
und keine automatischen Sanktionen.

## 6. Frontend

Die 24 Views liegen in einer eigenen Navigationsgruppe
„SECURITY ARCHITECTURE CENTER“. Jede View nutzt echte API-Aufrufe, besitzt
Lade-, Leer- und Fehlerzustände, einen Filter, Detailansichten und – soweit
relevant – Exportbuttons. Beziehungen werden als Tabellen mit echten UIDs
dargestellt; es gibt keine Fake-Diagramme und keine toten Buttons.

## 7. Verifikation

- `pytest -m phase28 -q`: 23 passed, 444 deselected, 3 warnings in 31.64s.
- Vollständige Suite: siehe `P28_TEST_REPORT.md`.
- `py_compile` für alle geänderten Python-Dateien: ohne Findings.
- ESPrima-Parse von `static/js/app.js`: erfolgreich.
- `git diff --check`: ohne Findings.

## 8. Bekannte Limitierungen

- Externe Architekturkontexte, Feeds, Verifikation und externe KI sind **nicht
  implementiert** und bleiben bewusst deaktiviert.
- Posture ist eine lokale Dokumentationsbewertung, kein penetrationsbasiertes
  Sicherheitsurteil.
- Freigaben erzeugen keine automatische Änderung; sie sind reine Dokumentation.
- P30-Aussagen „P28 unavailable“ bleiben bis zur Integrationsphase korrekt.
- Es wurde kein Push, Merge oder Pull Request erstellt; der Commit bleibt lokal.
