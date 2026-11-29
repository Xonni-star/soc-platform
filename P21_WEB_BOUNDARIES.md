# P21 – sichere Verarbeitungsgrenzen

## Nicht vertrauenswürdige Eingaben
OpenAPI-JSON wird ausschließlich als lokales Dokument über die API entgegengenommen. Es gibt
keinen Pfad, auf dem eine URL abgerufen, ein externes `$ref` aufgelöst oder ein
Schemaausdruck ausgeführt wird. Die Originaldatei wird nicht gespeichert; nur normalisierte,
redigierte Daten bleiben im SOC.

## Parser
- nur JSON-Objekte mit einer `paths`-Map werden akzeptiert;
- `WEB_MAX_SPEC_BYTES`, `WEB_MAX_PATHS`, `WEB_MAX_ENDPOINTS`, `WEB_MAX_PARAMS` und
  `WEB_MAX_SECRETS` begrenzen die Verarbeitung;
- nur bekannte HTTP-Methoden und bekannte Felder werden übernommen;
- Steuerzeichen werden entfernt, Strings gekürzt und alle Ausgaben in API und UI escaped;
- externe `$ref`-Werte werden gefunden, aber nicht aufgelöst und als Finding dokumentiert.

## Redaction
`redact()` und `_candidate_secret()` erkennen Namen und Werte von Passwort, Passphrase,
Secret, Token, API-Key, Authorization, Cookie, Session, Credential, Private Key, OTP und PIN
sowie typische Token-Präfixe. Gespeichert werden nur `[REDACTED]` und ein 16-Zeichen-
SHA-256-Fingerprint. Auch Audit-Details und Berichte werden vor der Ausgabe redigiert.

## Korrelation
Treffer mit IOCs, Schwachstellen und CIs entstehen nur über konservative Übereinstimmungen
von Hostnamen, Pfadbestandteilen, IP-Adressen oder CVEs. Unverifizierte P18-Zuordnungen
bleiben als `verified = 0` gekennzeichnet; nicht vorhandene Daten erscheinen als `unbekannt`.

## Response
`create_response` erlaubt ausschließlich `dry_run=true`. Erlaubte Arten sind
`waf_rule_request`, `rate_limit_request`, `cookie_hardening_request`,
`credential_rotation_request` und `awareness_followup`. Zwei unterschiedliche Genehmiger mit
`web.response.approve` müssen freigeben; der Antragsteller ist ausgeschlossen. Der Endzustand
`approved_manual` ändert nichts an WAF, Firewall, DNS, Identität oder Anwendung – die
Umsetzung bleibt eine manuelle Aufgabe berechtigter Operatoren außerhalb des SOC.
