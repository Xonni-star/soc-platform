# P19 – Datenmodell (Schema 19, additiv)

| Tabelle | Zweck |
|---|---|
| p19_identities | nachvollziehbare Identity-Snapshots mit Risiko, Faktoren und Datenqualität |
| p19_links | Verknüpfungen von Identitäten zu Assets/CIs mit Quelle, Beleg und Verifikationsstatus |
| p19_dependencies | eigene Zugriffsabhängigkeiten; CMDB-Kanten werden zusätzlich gelesen |
| p19_findings | regelbasierte Findings aus echten P3/P4-Daten mit Status und Auflösung |
| p19_reviews | Access Reviews mit Scope, Owner, Fälligkeit und Abschluss |
| p19_review_items | Entscheidungen je Identität inklusive Prüfer, Grund und Zeit |
| p19_recommendations | Empfehlungen wie `propose_revoke` – ausdrücklich ohne Ausführung |
| p19_risk_snapshots | historische Risikowerte mit Faktoren und Erzeuger |
| p19_settings | dormant_days, secret_stale_days, review_days, risk_high, allow_account_changes=0 |
| p19_audit_events | identity-spezifische Kette zusätzlich zum zentralen audit_log |

Alle Tabellen sind additiv, idempotent und mit passenden Indizes, Unique-Constraints
und einer FK von `p19_review_items` auf `p19_reviews` versehen. Es werden keine
P3-Tabellen verändert und keine Benutzerdaten dupliziert.
