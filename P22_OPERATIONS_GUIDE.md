# P22 – Betriebsanleitung

## Navigation

Die Hauptnavigation `SOC CLOUD SECURITY` enthält genau die 21 angeforderten Bereiche:

1. Cloud Security Dashboard
2. Cloud Provider Management
3. Cloud Account Management
4. Cloud Asset Inventory
5. CSPM
6. Cloud Threat Detection
7. Cloud Identity Security
8. Cloud Network Security
9. Cloud Storage Security
10. Container Security
11. Kubernetes Security
12. Cloud Workload Protection
13. Cloud Vulnerability Management
14. Cloud Compliance
15. Cloud Threat Intelligence
16. Cloud Risk Center
17. Cloud Incidents
18. Investigations
19. Connectors &amp; Integrations
20. Reports
21. Settings

Jede Ansicht lädt echte Daten aus der lokalen Datenbank; fehlende Daten werden als
`unbekannt` oder „kein Treffer“ angezeigt. Es gibt keine Platzhalterflächen.

## Provider und Connector vorbereiten

1. `Cloud Provider Management` zeigt die drei vorbereiteten Provider AWS, Azure und GCP.
2. In `Connectors &amp; Integrations` wird ein Connector vorbereitet
   (Recht `cloud.connector.prepare`): Provider, Account-/Subscription-/Projektreferenz,
   Auth-Modus, optional Credential-Referenz und Endpunkt-Hinweis.
3. Die Credential-Referenz wird sofort redigiert und nur als Fingerprint gespeichert.
4. Der Connector bleibt danach `prepared_unverified`, `enabled=0`, `verified=0`.
5. `Test` führt eine lokale Konfigurationsprüfung durch; `Retry` dokumentiert einen
   Wiederholungswunsch. Beides ruft keine Cloud-API auf.
6. Health, Syncs und Tests zeigen Fehler, Quota- und Rate-Limit-Status als `nicht abgefragt`
   bzw. `unbekannt`, solange keine echten Provider angebunden sind.

## Inventar importieren

1. `Cloud Asset Inventory` oder Dashboard öffnen (Recht `cloud.inventory.import`).
2. Ein lokales JSON-Dokument einfügen und Quelle, Referenz sowie Begründung angeben.
3. Das Dokument wird kanonisiert und gehasht; ein identischer Import wird abgelehnt.
4. Ressourcen, Kontenstruktur, Container/Kubernetes/Workloads, CSPM-Ergebnisse, Findings und
   echte P4-Ereignisse/P6-Incidents sind danach in den passenden Ansichten sichtbar.
5. Ein Inventar mit `connector_uid` registriert einen unverifizierten Connector und einen
   lokalen Sync-Eintrag; es wird keine Verbindung aufgebaut.

### Minimales Inventarformat

```json
{
  "name": "Beispielinventar",
  "provider": "aws",
  "account_ref": "123456789012",
  "resources": [{
    "id": "i-0123456789abcdef0",
    "name": "web-01",
    "type": "vm",
    "region": "eu-central-1",
    "public": true,
    "encryption": "none",
    "tags": ["CIS-PHASE22-11"],
    "attributes": {"ip": "192.0.2.10", "owner": "platform"},
    "services": [{"name": "ssh", "exposure": "public"}],
    "identities": [{
      "principal_ref": "arn:aws:iam::123456789012:user/admin",
      "type": "user",
      "access_level": "admin",
      "permissions": [{"name": "*", "scope": "*", "effect": "allow"}]
    }],
    "networks": [{"cidr": "0.0.0.0/0", "ports": "22"}],
    "storage": [{"name": "web-assets", "encryption": "none", "public": true}],
    "configs": [{"key": "api_token", "value": "eyJhbGciOiJIUzI1NiJ9.abcdefghijkl"}],
    "containers": [{"name": "app", "privileged": true, "user": "root"}],
    "clusters": [{"name": "prod", "api_exposure": "public"}],
    "kubernetes": [{"name": "pod", "namespace": "default", "host_path": true}],
    "workloads": [{"name": "worker", "process_anomaly": true}],
    "activity": [{"action": "ConsoleLogin", "principal": "root"}],
    "ti": [{"indicator": "example.invalid", "type": "domain"}]
  }]
}
```

## CSPM, Findings und Remediation

1. In `CSPM` sind 22 Regeln mit Version, Severity und Aktivierungsstatus sichtbar.
2. Regeln können mit `cloud.cspm.manage` deaktiviert, reaktiviert oder getestet werden; jede
   Änderung erzeugt Historie und Audit.
3. Ausnahmen benötigen Regel, Ressource, Owner, Frist und Begründung und können widerrufen
   werden.
4. Aus Findings werden Remediations mit Owner und Frist angelegt. Status, Nachweis und
   Retest werden dokumentiert; `verified` bedeutet Nachweisprüfung, keine Cloud-Änderung.
5. In `Investigations` werden Belege erfasst und echte P6-Incidents verknüpft.

## Threat Intelligence und KI

- In `Cloud Threat Intelligence` werden lokale IOC-Treffer und importierte STIX-Bundles mit
  Quelle, Zeitpunkt und Konfidenz angezeigt. Es gibt keinen TAXII-Abruf.
- Der Cloud Analyst in `Cloud Threat Intelligence` oder `Cloud Risk Center` erzeugt eine
  lokale Empfehlung mit Quellen. Prompt-Injection wird blockiert und auditiert.

## Response-Dry-Run mit Vier-Augen-Prinzip

1. `Cloud Incident` oder `Cloud Risk Center` → `Dry-Run vorbereiten`
   (Recht `cloud.response.manage`).
2. Ressource, Aktionstyp, optional Ziel und Begründung angeben.
3. Der Antrag bleibt `pending_approval`; es wird keine Cloud-Änderung ausgeführt.
4. Zwei unterschiedliche Genehmiger mit `cloud.response.approve` geben den Antrag frei.
5. Nach der zweiten Freigabe ist der Status `approved_manual`. Die Umsetzung erfolgt
   ausschließlich manuell durch berechtigte Operatoren außerhalb des SOC.

## Rekorrelation

`Cloud Security Dashboard` → `Aktualisieren` (Recht `cloud.analyze`) wertet vorhandene
Ressourcen gegen die aktuellen P6/P7/P8/P11/P12/P18/P19-Daten neu aus. Es werden keine
Cloud-Systeme abgefragt.

## Berichte und Einstellungen

- `Reports` bietet 15 benannte Berichtstypen als JSON, CSV oder PDF. Jede Datei enthält
  Erstellungszeit, Zeitraum, Methode und Quellen; Geheimniswerte sind redigiert.
- In `Settings` dürfen nur whitelistbare Grenzwerte geändert werden. Versuche, externe
  Zugriffe oder Freigaben zu ändern, werden abgelehnt und auditiert.

## Hinweis zu echten Daten

In dieser Installation sind **keine echten Cloud-Konten** und keine verifizierten
AWS-, Azure- oder GCP-Zugangsdaten vorhanden. Dashboardzahlen beziehen sich ausschließlich auf
lokale Importe und bereits vorhandene SOC-Daten. Es gibt keine Live-Verbindung, kein aktives
Scannen und keine erfundenen Erfolgsmeldungen.
