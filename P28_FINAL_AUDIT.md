# P28-Abschlussaudit – Security Architecture Center

## 1. Ergebnis

P28 ist als ausdrückliche **Neuspezifikation** implementiert, getestet und
dokumentiert. Der lokale Commit auf
`feature/p28-original-phase-implementation` lautet
`feat(p28): implement security architecture center`. Es wurden **kein Push,
kein Merge und kein Pull Request** erstellt.

## 2. Verbindliche Zähler

| Größe | Soll | Ist |
|---|---:|---:|
| Branch | P28-Branch | erfüllt |
| Basis-Commit | `5846b0d` | erfüllt |
| Schema | 29 | 29 |
| `p28_*`-Tabellen | 43 | 43 |
| `archsec.*`-Rechte | 21 | 21 |
| API-Pfade `/api/security-architecture` | 55 | 55 |
| Views | 24 | 24 |
| Berichtstypen | 11 | 11 |
| Harte Flags | 6, alle `False` | erfüllt |
| Exportformate | json, csv, xlsx, pdf | erfüllt |

## 3. Historische Einordnung

Die Historienprüfung ergab ausschließlich den Namen „P28 Security
Architecture“ mit Status `unavailable` (`soc/db.py:8552`,
`soc/secmetrics.py:863–864`) und die überholte Aussage in
`P27_IMPLEMENTATION_PLAN.md:167`. `P27_FINAL_AUDIT.md:115–123` legt danach
P30 → P31 → Integrationsphase fest. Es gibt **keine** historische
P28-Implementierung, keinen P28-Branch, keine P28-Dateien, keine gelöschten
P28-Dateien und keine historische P28-Spezifikation. SBOM, Provenance und
Attestation kommen im Repo niemals vor und sind nicht als historischer Zweck
behauptbar.

Diese Abgrenzung ist bewusst: `soc/secmetrics.py`, `tests/test_phase30.py`,
`README.md`, `docs/P32_*.md` und `docs/PR-Beschreibung.md` wurden nicht
verändert. Die Aussage „P28 unavailable“ in P30-Dokumenten bleibt bis zur
späteren Integration korrekt.

## 4. Abgrenzung zu anderen Modulen

- P18, P19, P22, P24, P11, P12 und P8 bleiben Owner ihrer Fachdaten. P28
  speichert nur lokale UID-Referenzen und eigene Dokumentation in `p28_*`.
- Es gibt keinen zweiten Bestand, keine Synchronisation, keine Löschung und
  keine Ownership-Übernahme.
- Connectoren bleiben `prepared_unverified`, `enabled=0`, `verified=0`,
  `network_calls=0`, `credential_ref=[REDACTED]`.
- Kein Netzwerkzugriff, kein Live-Scanning, keine externen Provider, keine
  externe KI, keine automatischen Architekturänderungen, keine erfundenen
  Reviews/Evidenzen und keine automatischen Sanktionen.
- Die sechs Flags `ARCHSEC_EXTERNAL_FEED_ENABLED`,
  `ARCHSEC_CONNECTOR_VERIFICATION_ENABLED`, `ARCHSEC_EXTERNAL_AI_ENABLED`,
  `ARCHSEC_LIVE_DISCOVERY_ENABLED`, `ARCHSEC_AUTO_CHANGE_ENABLED` und
  `ARCHSEC_AUTO_SANCTION_ENABLED` sind konstant `False` und hart gesperrt.

## 5. Datenintegrität und Missing-Semantik

Fehlende Daten werden immer als `value=None`, `value_kind='missing'` und
`data_available=0` ausgewiesen. Die leere Datenbank wird nicht als gute
Sicherheitslage interpretiert. Reviews und Evidenzen entstehen nur aus
expliziter Dokumentation; lesende Endpunkte erzeugen keine Einträge. Freigaben
sind dokumentierend und haben `automatic_change=false`. Posture und Analyse
sind lokal und deterministisch (`local_deterministic_v1`).

Alle Mutationen benötigen `archsec.*`-Recht, `actor()`/IP, eine Begründung
(1–500 Zeichen), `extra='forbid'`, `db.audit(...)` und einen `p28_audit`-
Eintrag. Exporte werden zusätzlich in `p28_reports` und `p28_export_audit`
protokolliert.

## 6. Tests und statische Prüfung

- `pytest -m phase28 -q`: 23 passed, 444 deselected, 3 warnings in 31.64s.
- `pytest -q`: 466 passed, 1 skipped, 3 warnings in 550.85s (0:09:10).
- Einziger Skip: optionaler Demo-Readonly-Benutzer in `tests/test_phase30.py`.
- Drei Warnungen stammen aus bestehendem Framework-/Router-Code
  (Starlette/httpx-Deprecation und zwei doppelte Operation IDs in
  `intelligence.py`/`governance.py`); P28 erzeugt keine eigenen Warnungen.
- `py_compile`, ESPrima-Parse und `git diff --check` ohne Findings.
- OpenAPI, Datenbank, RBAC, Frontend-Views und Berichtskatalog wurden gegen
  die dokumentierten Zahlen abgeglichen.

## 7. Statusklassifikation

| Status | Umfang |
|---|---|
| **Implementiert** | 43 Tabellen, 55 API-Pfade, 21 Rechte, 24 Views, 11 Berichte, lokale Posture, Audit, Redaction |
| **Getestet** | 23 P28-Tests, vollständige Suite, statische Prüfungen |
| **Dokumentiert** | Spezifikation, Implementierungsbericht, API, Datenmodell, RBAC, Security Audit, Testbericht, Final Audit |
| **Vorbereitet/unverifiziert** | Connectoren und externe Hinweise (`prepared_unverified`) |
| **Nicht implementiert** | externe Feeds, Connectoren-Verifikation, externe KI, Live-Discovery, automatische Änderungen, automatische Sanktionen, SBOM/Provenance/Attestation als Historie |

## 8. Offene Punkte

- Externe Architekturkontexte bleiben bewusst deaktiviert; P28 liefert keinen
  externen Wahrheitsanspruch.
- Die Statusintegration in P30/P31/P32-Dokumenten erfolgt auf einem eigenen
  Integrationsbranch, nicht auf diesem Branch.
- Push und Pull Request sind nicht Teil dieses Arbeitsschritts.

## 9. Abnahme

Die sechs Zielzahlen sind aus Code, Datenbank, OpenAPI, RBAC-Katalog und
Frontend verifizierbar. Die vollständige Suite ist ohne neue Fehler
durchgelaufen. Der Branch enthält einen lokalen Commit mit der geforderten
Nachricht und keine Merge-, Push- oder PR-Operation.
