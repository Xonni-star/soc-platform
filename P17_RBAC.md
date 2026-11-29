# P17 – RBAC

| Berechtigung | Zweck |
|---|---|
| forensics.view | Fälle, Beweismittel, Prüfungen, Custody, Analysen lesen |
| forensics.case.manage | Fälle eröffnen und aktualisieren |
| forensics.evidence.collect | Datensätze und Dateien zu Beweismitteln machen |
| forensics.evidence.verify | Integrität prüfen |
| forensics.custody.manage | Übergaben und Siegel |
| forensics.analysis.manage | Analysen ausführen |
| forensics.legal_hold.manage | Aufbewahrungsverfügungen |
| forensics.report.manage | Berichte und Exporte |
| forensics.settings.manage | Grenzwerte |

admin/soc_admin: alle. soc_manager/incident_commander/analyst_l3: forensics.admin-Bundle. analyst_l2: view. auditor/read_only: view. analyst_l1: keine Rechte. collect/custody/legal_hold/settings zählen zu CRITICAL_PERMISSIONS. Jeder Router prüft serverseitig; die UI blendet nur aus.
