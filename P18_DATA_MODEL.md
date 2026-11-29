# P18 – Datenmodell (Schema 18, additiv)

| Tabelle | Zweck |
|---|---|
| p18_ci | Configuration Items mit Herkunft, Verifikation, Owner, Kritikalität, Status |
| p18_relations | gerichtete Abhängigkeiten mit Typ, Kritikalität, Zyklusverhinderung |
| p18_changes | CMDB-Änderungen mit alt/neu, Actor, Grund, Zeit |
| p18_attribute_history | historisierte CI-Attribute |
| p18_sources | vorbereitete Discovery-Quellen, deaktiviert und unverifiziert |
| p18_discovered | importierte Funde mit Beleg, Ports, Zeit, verified=0 |
| p18_exposures | abgeleitete Exposures aus echten SOC-Tabellen und Importen |
| p18_reconciliation | Treffer-/Fehlschlag-Ergebnis je Fund |
| p18_scans | Importläufe, Berichte und Exporte als nachvollziehbare Einträge |
| p18_settings | max_ci, max_import_records, retention_days, allow_outbound=0 |
| p18_audit_events | asset-spezifische Kette zusätzlich zum zentralen audit_log |

Alle Tabellen sind additiv, idempotent und mit FKs/Indizes versehen.
