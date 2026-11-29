# P19 – RBAC

| Berechtigung | Zweck |
|---|---|
| identity.view | Dashboard, Identitäten, Rollen, Rechte, Sessions, Logins, Risiken und Audit lesen |
| identity.review.manage | Systemlinks, Abhängigkeiten, Findings, Reviews und Empfehlungen bearbeiten |
| identity.export | Identity-Berichte als echte Downloads erstellen |
| identity.settings.manage | Analyse-Grenzwerte ändern |

admin: alle Rechte. soc_admin, soc_manager, analyst_l3: Identity-Admin-Bundle.
analyst_l2: view + review.manage + export. analyst_l1, auditor, read_only: identity.view.

`identity.review.manage` und `identity.settings.manage` sind kritische Berechtigungen.
Die UI blendet Aktionen nur aus; die API prüft serverseitig über
`security.require(...)`. Alle schreibenden Endpunkte verlangen eine Begründung und
schreiben in das zentrale `audit_log` sowie die P19-Auditkette.
