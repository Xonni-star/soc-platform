# P22 – Betriebsanleitung

## Navigation
Die Hauptnavigation `SOC CLOUD SECURITY` enthält genau 21 Bereiche: Dashboard, Connectors,
Inventories, Resources, Services, Identities, Permissions, Networks, Storage, Encryption,
Secrets, Configurations, Compliance, Vulnerabilities, Threat Intel, Asset Links, Risk Context,
Events, Findings, Response und Audit & Settings. Jede Ansicht lädt echte Daten aus der lokalen
Datenbank; fehlende Daten werden als unbekannt oder „keine Einträge“ angezeigt.

## Connector vorbereiten
1. Ansicht `Cloud Connectors` öffnen (Recht `cloud.connector.prepare`).
2. `Connector vorbereiten` wählen und Provider (`aws`, `azure`, `gcp`), Account-/Subscription-
   oder Projektreferenz und Auth-Modus angeben.
3. Eine Credential-Referenz optional eintragen; sie wird sofort redigiert und nur als
   Fingerprint gespeichert.
4. Begründung angeben. Der Connector bleibt danach `prepared_unverified`, nicht aktiviert
   und nicht verifiziert. Es wird keine Verbindung aufgebaut.

## Inventar importieren
1. Ansicht `Cloud Inventories` oder Dashboard öffnen (Recht `cloud.inventory.import`).
2. `Inventar importieren` wählen und ein lokales JSON-Dokument einfügen.
3. Quelle, Referenz und Begründung angeben.
4. Das Dokument wird kanonisiert und gehasht; ein identischer Import wird abgelehnt.
5. Ressourcen, Findings, Korrelationen und ggf. echte P4-Ereignisse/P6-Incidents sind danach
   in den entsprechenden Ansichten sichtbar.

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
    "tags": ["CIS-1.1"],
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
    "configs": [{"key": "api_token", "value": "eyJhbGciOiJIUzI1NiJ9.abcdefghijkl"}]
  }]
}
```

## Rekorrelation
`Cloud Dashboard` → `Aktualisieren` (Recht `cloud.analyze`) wertet vorhandene Ressourcen
gegen die aktuellen P7/P8/P11/P12/P18/P19-Daten neu aus. Es werden keine Cloud-Systeme
abgefragt.

## Findings entscheiden
In `Cloud Findings` kann ein Finding mit Status `acknowledged`, `in_progress`, `closed` oder
`false_positive` versehen werden. Eine Begründung ist zwingend; jede Änderung landet im
zentralen `audit_log` und in `p22_audit_events`.

## Response-Dry-Run mit Vier-Augen-Prinzip
1. `Cloud Response` → `Dry-Run vorbereiten` (Recht `cloud.response.manage`).
2. Ressource, Aktionstyp, optional Ziel und Begründung angeben.
3. Der Antrag bleibt `pending_approval`; es wird keine Cloud-Änderung ausgeführt.
4. Zwei unterschiedliche Genehmiger mit `cloud.response.approve` geben den Antrag frei.
5. Nach der zweiten Freigabe ist der Status `approved_manual`. Die eigentliche Umsetzung
   erfolgt ausschließlich manuell durch berechtigte Operatoren außerhalb des SOC.

## Berichte und Einstellungen
- `Cloud Audit & Settings` → `Bericht erstellen` erzeugt einen echten JSON- oder CSV-Download.
  Geheimniswerte sind redigiert.
- Einstellungen dürfen nur die whitelistbaren Grenzwerte betreffen. Versuche, externe
  Zugriffe oder Freigaben zu ändern, werden abgelehnt und auditiert.

## Hinweis zu echten Daten
In dieser Installation sind keine verifizierten AWS-, Azure- oder GCP-Zugangsdaten
vorhanden. Dashboardzahlen beziehen sich ausschließlich auf lokale Importe und bereits
vorhandene SOC-Daten. Es gibt keine Live-Verbindung und keine erfundenen Erfolgsmeldungen.
