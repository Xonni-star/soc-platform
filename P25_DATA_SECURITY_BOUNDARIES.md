# P25 – Daten- und Sicherheitsgrenzen

Stand: 2026-11-29

## 1. Datenherkunft

P25 verarbeitet ausschließlich:

- Daten aus der lokalen SOC-Datenbank,
- explizit über die API übermittelte, nicht vertrauenswürdige lokale JSON-Dokumente,
- Metadaten aus bereits vorhandenen SOC-Modulen, sofern passende lokale Treffer existieren.

Es gibt keinen Netzwerkzugriff, keinen Fetch, kein aktives Scannen und keine
Verbindung zur `SecurityOps Platform`. Fehlende Daten werden als `unbekannt`
gekennzeichnet, nicht als bestätigter Sachverhalt.

## 2. hart deaktivierte Funktionen

| Flag | Wert | Bedeutung |
|---|---|---|
| `BC_DISCOVERY_FETCH_ENABLED` | `False` | kein Abruf externer Inventare |
| `BC_RESTORE_PRODUCTION_ENABLED` | `False` | keine produktive Wiederherstellung |
| `BC_BACKUP_MUTATION_ENABLED` | `False` | keine Änderung oder Löschung von Backups |
| `BC_COMMUNICATION_EXTERNAL_ENABLED` | `False` | keine externe Kommunikation |
| `BC_AI_EXTERNAL_ENABLED` | `False` | keine externe KI |

Die Flags sind in `soc/config.py` hart gesperrt und in `p25_settings` gespiegelt.
`update_settings` lehnt Änderungen an gesperrten und unbekannten Schlüsseln ab.

## 3. Redaction

Alle Freitextfelder werden von Steuerzeichen befreit und auf konfigurierte Längen
begrenzt. Muster für Bearer-Tokens, API-Keys, Passwörter, Cookies und Sessionwerte
werden durch `[REDACTED]` ersetzt. Connector-Zugangsdaten werden nie gespeichert;
nur ein SHA-256-Fingerabdruck wird abgelegt. Endpoint-Hinweise werden maskiert.
Auch Audit-Details und Berichte durchlaufen die Redaction.

## 4. Freigaben

Kritische Wiederherstellungsaktionen und Restore-Tests sind Dry-Runs und benötigen
zwei verschiedene Freigaben (`BC_REQUIRED_APPROVALS = 2`). Der Antragsteller ist
ausgeschlossen; eine erneute Freigabe durch denselben Benutzer wird abgelehnt.
Jede Freigabe wird in `p25_approvals` und im zentralen Audit-Log gespeichert.
Eine Freigabe bedeutet ausschließlich die Dokumentation einer kontrollierten
Übung, nicht die Ausführung einer produktiven Änderung.

## 5. Kommunikation

P25 bereitet ausschließlich interne Meldungen vor. `delivery_status` bleibt
`nicht versendet`, `status` bleibt `prepared`, und `external` wird immer auf 0
gesetzt. Ein Request mit `external=1` wird mit HTTP 400 abgelehnt. Es gibt keine
E-Mail-, SMS-, Teams-, Slack- oder Webhook-Ausführung. Empfänger werden maskiert.

## 6. Künstliche Intelligenz

Die KI ist lokal, deterministisch und recommending-only. Sie nutzt
`ai.check_injection()` und `ai.record_injection()` aus P13. Bei Prompt-Injection
wird die Analyse abgelehnt und auditiert. Antworten enthalten Quellen,
Unsicherheiten und den Hinweis, dass keine produktive Aktion ausgeführt wird.
Es werden keine externen Provider kontaktiert.

## 7. Audit und Nachvollziehbarkeit

Jede Mutation erfordert eine Begründung. `audit_change()` schreibt in das
zentrale `audit_log` und in `p25_audit_events`. Statusänderungen von Aufgaben,
Krisen, Plänen, Freigaben und Beweisen erzeugen zusätzlich Timeline-Ereignisse.
Berichte enthalten Erstellungszeitpunkt, Zeitraum, Datenstand, Methode und
Quellen.

## 8. Integrationen

Optionale Adapter zu P6, P7, P11, P12, P17, P18, P22 und P24 erzeugen nur dann
Verknüpfungen, wenn echte lokale Treffer vorhanden sind. P10 SOAR wird über den
bestehenden Evaluator angestoßen; P23 bleibt nicht implementiert. Fehlende
Module oder Datensätze führen zu leeren Korrelationen, nicht zu Fehlern oder
erfundenen Werten.

## 9. Bekannte Einschränkungen

- Keine echten Backup-, Restore-, E-Mail- oder Cloud-Operationen.
- Keine Live-Telemetrie und keine automatische Krisenerkennung aus externen Quellen.
- Keine mandantenfähige Trennung; die bestehende SOC-Architektur kennt keine Mandanten.
- Die KI erklärt lokale Daten, ersetzt aber keine menschliche Krisenentscheidung.
