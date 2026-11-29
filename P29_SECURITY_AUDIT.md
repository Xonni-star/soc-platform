# P29 Supply Chain Risk – Security Audit

**Status:** geprüft. Quellen: `soc/supply.py`, `soc/routers/supply_chain.py`,
`soc/config.py:319` ff., `soc/db.py:7729-7796`, `tests/test_phase29.py`.
P29 ist eine ausdrückliche Neuspezifikation ohne historische Planung.

## 1. Prüfumfang

| Prüfung | Ergebnis | Nachweis |
|---|---|---|
| Kein Netzwerkzugriff | bestanden | `tests/test_phase29.py::test_no_external_integration_or_foreign_writes` |
| Kein externer Feed | bestanden | `SUPPLY_EXTERNAL_FEED_ENABLED = False` (`soc/config.py:319`) |
| Keine Signaturprüfung | bestanden | `SUPPLY_SIGNATURE_VERIFICATION_ENABLED = False` |
| Keine Provenance-Verifikation | bestanden | `SUPPLY_PROVENANCE_VERIFICATION_ENABLED = False` |
| Keine automatische Sanktion | bestanden | `SUPPLY_AUTO_SANCTION_ENABLED = False` |
| Keine automatische Patch-Empfehlung | bestanden | `SUPPLY_AUTO_PATCH_RECOMMENDATION_ENABLED = False` |
| Kein ausgehender Netzwerkzugriff | bestanden | `SUPPLY_OUTBOUND_NETWORK_ENABLED = False` |
| Keine externe KI | bestanden | `_check_injection()` blockt und auditiert (`soc/supply.py:253`) |
| Keine Klartext-Zugangsdaten | bestanden | `redact()` (`soc/supply.py:169`), Test `test_local_import_redacts_secrets` |
| Keine fremden Tabellen beschrieben | bestanden | Regex-Audit der SQL-Anweisungen im Test |
| Alle Mutationen auditiert | bestanden | `audit_change()` (`soc/supply.py:315`) |
| Begründung 1–500 Zeichen | bestanden | `_require_reason()` (`soc/supply.py:246`), Router-Validierung |
| `extra='forbid'` | bestanden | `StrictModel` (`soc/routers/supply_chain.py:24`) |
| Missing-Semantik | bestanden | `supply_chain_context` = `None`/`missing`/`0` |

## 2. Harte Grenzen

Sechs Flags sind hart `False` (`soc/config.py:319` ff.) und zusätzlich in
`p29_flag_state` mit `locked=1`, `value_text='False'` und `status='enforced'`
gespeichert. Ein Ändern über `POST /settings` wird mit HTTP 400 abgelehnt;
`getattr(config, name, False)` in `_flags()` (`soc/supply.py:238-243`) ist die
einzige Auslesestelle. `hard_boundaries()` (`soc/supply.py:363`) meldet
`all_disabled=true` sowie `network_access=false`, `external_feed=false`,
`signature_verification=false`, `provenance_verification=false`,
`auto_sanction=false`, `auto_patch_recommendation=false`, `external_ai=false`.

Connectoren bleiben grundsätzlich `prepared_unverified`, `enabled=0`,
`verified=0`, `network_calls=0` und redaktieren `credential_ref` zu
`[REDACTED]`. Der Test der Connectoren dokumentiert nur einen lokalen Status
(`checked=false`, `result='not_verified'`). Komponentenlisten bleiben
`declared_unverified`. Artefakte sind Hashreferenzen, keine verifizierten
Signaturen oder Provenancen.

## 3. Datenschutz und Redaktion

`redact()` (`soc/supply.py:169-175`) entfernt Steuerzeichen, erkennt gängige
Token-/Key-Formate und Zuweisungen wie `password=...`, `authorization=...`,
`secret=...` und ersetzt sie durch `[REDACTED]`. E-Mail-Adressen und
Telefonnummern werden ebenfalls maskiert. `_redact_document()`
(`soc/supply.py:193-204`) begrenzt Verschachtelungstiefe (4), listenlänge (200)
und Zeichen pro Wert (2000). `test_local_import_redacts_secrets` durchsucht
nach einem Import **alle** P29-Tabellen in den Textspalten und verifiziert,
dass kein Klartextsecret gespeichert wurde.

## 4. Prompt-Injection und lokale Analyse

`_check_injection()` (`soc/supply.py:253-263`) nutzt die zentrale
`ai.check_injection()` und `ai.record_injection()` Guardrails. Bei Treffern
wird die Anfrage abgelehnt (HTTP 400), ein `ai_injection_events`-Eintrag und
ein Audit-Eintrag erzeugt. `analysis()` (`soc/supply.py:945`) antwortet
ausschließlich aus lokalen P29-Daten mit `mode='local_deterministic'` und
`provider_status='no_external_provider'`. Es gibt keine externe KI, keine
Ausführung von Anweisungen aus Dokumenten und keine Prompt-Weiterleitung.

## 5. Audit-Kette

Jede Mutation ruft `audit_change()` (`soc/supply.py:315-330`) auf. Diese
schreibt sowohl in die zentrale `audit_log` (`db.audit` mit Actor, IP und
Severity) als auch in `p29_audit` mit altem/neuem Zustand und Begründung.
`actor()` und Client-IP stammen aus der authentifizierten Anfrage, nicht aus
dem Body. Exporte erzeugen zusätzlich `p29_reports` und `p29_export_audit`
mit `X-Report-Uid`. Freigaben dokumentieren eine Entscheidung
(`automatic_change=false`, `automatic_sanction=false`), sie bewirken keine
destruktive oder externe Aktion.

## 6. Fremdmodule und Ownership

P29 referenziert P18/P19/P25/P27/P17/P11/P12 ausschließlich über UID-Zeichenketten.
`test_foreign_uid_references_do_not_write_foreign_tables` prüft, dass
`assets`, `identities`, `risk_assessments` und `control_assessments` nach
P29-Schreibvorgängen unverändert bleiben. Es werden keine P8-Schwachstellen
oder P17-Artefakte dupliziert. Alle SQL-Schreibzugriffe im Service betreffen
entweder `p29_*`-Tabellen oder die zentralen Tabellen `audit_log`,
`ai_injection_events` und `schema_meta`.

## 7. Bekannte, nicht geschlossene Punkte

- P29 ersetzt keine echte Lieferketten-Signatur-, Provenance- oder
  SBOM-Verifikation. Diese Funktionen sind **nicht implementiert** und bleiben
  bewusst deaktiviert.
- `soc/secmetrics.py:865-866` und `P30_FINAL_AUDIT.md:129-130` enthalten die
  historisch korrekte Aussage „P29 unavailable“. Sie wurde nicht verändert;
  die lokale Neuspezifikation ist keine historische P29-Planung.
- Die beiden FastAPI-Warnungen zu doppelten Operation-IDs in
  `intelligence.py`/`governance.py` sind vorbestehend und wurden nicht
  maskiert.
