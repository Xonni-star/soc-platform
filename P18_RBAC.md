# P18 – RBAC

| Berechtigung | Zweck |
|---|---|
| assets.view | CMDB, Relationen, Funde, Exposures, Korrelationen lesen |
| assets.ci.manage | CIs anlegen und ändern, lokale Assets synchronisieren |
| assets.relation.manage | Abhängigkeiten pflegen und löschen |
| assets.discovery.manage | Quellen vorbereiten und Importe ausführen |
| assets.reconcile | Abgleich, Exposures, Übernahme unverifizierter Funde |
| assets.export | Berichte und Exporte erstellen |
| assets.settings.manage | Grenzwerte ändern |

admin/soc_admin: alle. soc_manager/incident_commander: Asset-Admin-Bundle.
analyst_l2, auditor, read_only: assets.view. analyst_l1: keine Rechte.
ci.manage, relation.manage, discovery.manage, reconcile und settings.manage sind kritische
Berechtigungen. Die UI blendet nur aus; die API prüft serverseitig.
