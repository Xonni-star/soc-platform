# ADR-006: SOAR mit Freigabepflicht statt destruktiver Automatismen

- Datum: 2026-11-28
- Status: Akzeptiert

## Kontext

SOAR-Regeln können Aktionen wie IPsperren, Endpoint-Isolierung oder Firewalländerungen auslösen. Solche Aktionen dürfen nicht ohne explizite Freigabe erfolgen und keine ungewollten Nebenwirkungen auf produktive Systeme haben.

## Entscheidung

`block_ip`, `isolate_endpoint` und `change_firewall` werden als `pending_approval` gespeichert, erzeugen eine Benachrichtigung und benötigen eine explizite Freigabe durch eine berechtigte Rolle. Nach Freigabe wird der Status `approved_manual` gesetzt; die tatsächliche Umsetzung erfolgt außerhalb der Plattform durch einen Operator. Alle Schritte werden auditiert. Firewallregeln werden nur vorgemerkt und nicht auf externen Geräten angewendet.

## Konsequenzen

- Keine automatischen destruktiven Eingriffe.
- Vollständige Nachvollziehbarkeit von Vorschlag, Freigabe und Ablehnung.
- SOAR bleibt als Decision-Support und Audit-Instanz nutzbar.
