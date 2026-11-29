# P22 – Cloud-Sicherheitsgrenzen

## Provider und Connectoren

- Erlaubt sind nur `aws`, `azure` und `gcp`.
- Ein Connector wird ausschließlich vorbereitet: `status=prepared_unverified`,
  `enabled=0`, `verified=0`, `config_status=incomplete`.
- Es findet kein OAuth-, IAM-, STS-, API-Key- oder sonstiger Verbindungsaufbau statt.
- `credential_ref` wird als `[REDACTED]` gespeichert; nur ein 16-Zeichen-Fingerprint bleibt
  zur Wiedererkennung. Endpunkt-Hinweise werden redigiert.
- Inventare können einen Connector-Verweis registrieren; auch dieser bleibt
  `prepared_unverified`, inaktiv und unverifiziert.
- Der lokale Connection-Test prüft nur Konfigurationsmerkmale. Er meldet ausdrücklich
  „kein API-Aufruf“ und kann einen Connector nicht verifizieren.
- Retry wird ausschließlich als Sync-Eintrag `retry_requested` dokumentiert; es findet kein
  Cloud-API-Aufruf statt.
- Syncs und Health erfassen `error_count`, `permission_errors`, `quota_remaining` und
  `rate_limit_status`. Ohne echte Provider-APIs bleibt Quota `nicht abgefragt` und
  Berechtigungsstatus `unbekannt`.

## Inventare

- Nur lokale JSON-Dokumente werden akzeptiert; die API hat keinen Fetch- oder Proxy-Pfad.
- Keine externen `$ref`, keine URL-Auflösung, keine Ausführung von Skripten oder Befehlen.
- Das Originaldokument wird nicht gespeichert; der kanonische SHA-256-Hash dient als
  Deduplizierungsmerkmal.
- Limits für Bytes, Ressourcen, Identitäten, Berechtigungen, Geheimnisse, Container,
  Kubernetes, Aktivitäten, TI-Indikatoren und Berichtszeilen werden aus `p22_settings` und
  `soc/config.py` erzwungen.

## Geheimnisse

- Erkannte Tokens, Passwörter, API-Keys, Cookies, Session-Werte und Geheimnisnamen werden
  vor der Speicherung und vor der Protokollierung durch `[REDACTED]` ersetzt.
- `p22_secrets` und `p22_configs` enthalten ausschließlich Ort/Schlüssel, Art, `[REDACTED]`
  und Fingerprint.
- Berichte, Logs, Audit-Details und KI-Zitate enthalten keine Klartextwerte.
- `safe_data()` wird zusätzlich bei der Ausgabe angewendet.

## Analyse

- Es gibt keine zweite Detection-Engine. P22 erzeugt normale `events`, die von
  `detection.evaluate_event()` und `soar.evaluate()` verarbeitet werden.
- Es gibt kein aktives Scannen und keine Cloud-API-Abfrage. Alle Treffer basieren auf dem
  lokalen Inventar oder auf bereits vorhandenen SOC-Daten.
- Unbekannte Provider, fehlende Integrationen und unsichere Zuordnungen werden als
  `unbekannt` oder „kein Treffer“ gekennzeichnet.
- CSPM-Regeln werden nur gegen lokale Fakten ausgewertet; ein ``fail`` ist ein Inventarbefund,
  keine verifizierte Cloud-Konfigurationsaussage.
- Ausnahmen benötigen Owner, Frist und Begründung; Widerrufe werden auditiert.

## KI und Threat Intelligence

- Der Cloud Analyst nutzt ausschließlich lokale, deterministische Auswertung über
  P13-Muster. Es werden keine Daten an externe KI-Provider gesendet.
- Antworten sind als Empfehlung gekennzeichnet, enthalten Quellen und führen keine Änderung aus.
- Prompt-Injection wird blockiert; das Ereignis wird trotz HTTP-Ablehnung persistiert und
  auditiert.
- STIX-2-Bundles werden lokal importiert. Jede Anreicherung trägt Quelle, Zeitpunkt und
  Konfidenz. Es gibt keinen TAXII-Abruf und keine erfundene Konfidenz.

## Response und Remediation

- Nur Dry-Runs. `dry_run=false` wird abgelehnt; `cloud.response.production_enabled` ist hart
  deaktiviert und nicht änderbar.
- Zwei unterschiedliche Genehmiger sind erforderlich; der Antragsteller ist ausgeschlossen.
- Der Endzustand `approved_manual` bedeutet ausdrücklich: keine Änderung durch das SOC,
  Umsetzung nur durch berechtigte Operatoren außerhalb des Systems.
- Remediation speichert Nachweise und Retest-Ergebnisse; Verifikation ist ein documented
  Zustand und keine ausgeführte Cloud-Änderung.

## Gesperrte Einstellungen

`cloud.api.fetch_enabled`, `cloud.active.scan_enabled`,
`cloud.response.production_enabled` und `cloud.approvals.required` können nicht über die API
geändert werden. Jeder entsprechende Aufruf wird mit HTTP 400 abgelehnt und auditiert.
