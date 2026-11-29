# P22 – Cloud-Sicherheitsgrenzen

## Connectoren
- Erlaubt sind nur `aws`, `azure` und `gcp`.
- Ein Connector wird ausschließlich vorbereitet: `status=prepared_unverified`,
  `enabled=0`, `verified=0`, `config_status=incomplete`.
- Es findet kein OAuth-, IAM-, STS-, API-Key- oder sonstiger Verbindungsaufbau statt.
- `credential_ref` wird als `[REDACTED]` gespeichert; nur ein 16-Zeichen-Fingerprint bleibt
  zur Wiedererkennung. Endpunkt-Hinweise werden redigiert.

## Inventare
- Nur lokale JSON-Dokumente werden akzeptiert; die API hat keinen Fetch- oder Proxy-Pfad.
- Keine externen `$ref`, keine URL-Auflösung, keine Ausführung von Skripten oder Befehlen.
- Das Originaldokument wird nicht gespeichert; der kanonische SHA-256-Hash dient als
  Deduplizierungsmerkmal.
- Limits für Bytes, Ressourcen, Identitäten, Berechtigungen und Geheimnisse werden aus
  `p22_settings` und `soc/config.py` erzwungen.

## Geheimnisse
- Erkannte Tokens, Passwörter, API-Keys, Cookies, Session-Werte und Geheimnisnamen werden
  vor der Speicherung und vor der Protokollierung durch `[REDACTED]` ersetzt.
- `p22_secrets` enthält ausschließlich Ort, Art, `[REDACTED]` und Fingerprint.
- Berichte und Audit-Details enthalten keine Klartextwerte.

## Analyse
- Es gibt keine zweite Detection-Engine. P22 erzeugt normale `events`, die von
  `detection.evaluate_event()` und `soar.evaluate()` verarbeitet werden.
- Es gibt kein aktives Scannen und keine Cloud-API-Abfrage. Alle Treffer basieren auf dem
  lokalen Inventar oder auf bereits vorhandenen SOC-Daten.
- Unbekannte Provider, fehlende Integrationen und unsichere Zuordnungen werden als
  `unbekannt` oder „kein Treffer“ gekennzeichnet.

## Response
- Nur Dry-Runs. `dry_run=false` wird abgelehnt; `cloud.response.production_enabled` ist hart
  deaktiviert und nicht änderbar.
- Zwei unterschiedliche Genehmiger sind erforderlich; der Antragsteller ist ausgeschlossen.
- Der Endzustand `approved_manual` bedeutet ausdrücklich: keine Änderung durch das SOC,
  Umsetzung nur durch berechtigte Operatoren außerhalb des Systems.

## Gesperrte Einstellungen
`cloud.api.fetch_enabled`, `cloud.active.scan_enabled`,
`cloud.response.production_enabled` und `cloud.approvals.required` können nicht über die API
geändert werden. Jeder entsprechende Aufruf wird mit HTTP 400 abgelehnt und auditiert.
