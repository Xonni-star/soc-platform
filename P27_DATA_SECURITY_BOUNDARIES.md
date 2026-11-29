# P27 – Datensicherheits- und Systemgrenzen

## Datenminimierung

P27 speichert keine Klarnamen, Kontaktdaten, Zugangsdaten, Token oder Secrets.
Systeme werden über pseudonyme Referenzen (`asset_ref`, `finding_ref`,
`vulnerability_ref`, `cve_ref`) beschrieben. Echte CVE- und Inventardaten
verbleiben bei P8 und werden nicht kopiert.

## Hart deaktivierte Funktionen

| Flag | Wert |
|---|---|
| `PATCH_EXTERNAL_TICKET_ENABLED` | `False` |
| `PATCH_DEPLOYMENT_EXECUTION_ENABLED` | `False` |
| `PATCH_EXTERNAL_NOTIFICATIONS_ENABLED` | `False` |
| `PATCH_EXTERNAL_AI_ENABLED` | `False` |
| `PATCH_AUTO_SCHEDULE_ENABLED` | `False` |
| `PATCH_ASSET_INVENTORY_SYNC_ENABLED` | `False` |

Diese Werte sind Konstanten im Code und können nicht über die API umgeschaltet
werden. Die Einstellungsansicht zeigt sie als hart deaktiviert an.

## Connectoren

Alle Connectoren bleiben `prepared_unverified`, `enabled=0`, `verified=0`.
Quota- und Rate-Status sind `nicht abgefragt`, Berechtigungen `unbekannt`.
Endpunkte und Credential-Referenzen werden maskiert; nur ein Fingerabdruck wird
gespeichert. `test` und `retry` ändern ausschließlich einen lokalen
Dokumentationsstatus und führen keine Netzwerk-, SMTP-, HTTP- oder
Subprocess-Aufrufe aus.

## Deployment-Grenze

`start` führt einen dokumentierten lokalen Dry-Run aus: Statusänderungen,
Audit-Einträge und optionale SOC-interne Ereignis-Links. Es werden keine
Pakete installiert, keine Systeme verändert, keine Ticket-Systeme aktualisiert
und keine Benachrichtigungen versendet. Ohne zwei gültige Freigaben ist der Start
abgelehnt.

## KI-Grenze

Die KI-Analyse ist lokal und deterministisch (P13). Sie nutzt ausschließlich
`ai.check_injection()` und `ai.record_injection()`. Externe Provider werden
nicht kontaktiert. Prompt-Injection wird blockiert und auditiert. Die Antwort
enthält Quellen und Unsicherheiten und ist eine Empfehlung, keine Entscheidung.

## Berichte und Exporte

Berichte enthalten nur pseudonyme Referenzen und lokale Statuswerte. JSON-, CSV-
und PDF-Downloads setzen `Content-Disposition: attachment` und `X-Report-Uid`.
Jeder Export wird in `p27_export_audit` und im zentralen Audit protokolliert.

## Codegrenzen

Der Service `soc/patch_operations.py` enthält keine Netzwerk-, Subprocess-,
`eval`- oder `exec`-Pfade. Vorhandene Engines werden über lokale Funktionen
reused. P23 Network Intelligence ist nicht implementiert und wird nicht
simuliert.
