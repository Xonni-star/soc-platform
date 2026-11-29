# P19 – SOC Identity Intelligence & Access Security Center: Implementierung

## Ziel
Ein vollständiges Identity-Intelligence-System, das Identitäten, Berechtigungen,
Anmeldungen, Sessions, Systeme, Abhängigkeiten und Risiken aus vorhandenen SOC-Daten
korreliert. Die Benutzer- und Authentifizierungsverwaltung aus Phase 3 bleibt die
einzige verwaltende Instanz. P19 liest, bewertet, empfiehlt und auditiert; es ändert
keine Konten, Passwörter, MFA-Einstellungen oder Rechte.

## Umgesetzte Dateien
| Datei | Inhalt |
|---|---|
| soc/db.py | SCHEMA_VERSION 19, SCHEMA19 mit 10 additiven Tabellen, _seed_identity() |
| soc/config.py | IDENTITY_ALLOW_ACCOUNT_CHANGES = False, IDENTITY_MAX_REVIEW_ITEMS |
| soc/iam_catalog.py | 4 identity.*-Berechtigungen, Rollenbundle, kritische Rechte |
| soc/identity_intel.py | Korrelation, Risikobewertung, Systemlinks, Abhängigkeiten, Reviews, Empfehlungen, Berichte, Audit |
| soc/routers/identity.py | API /api/identity/* mit RBAC, strikten Modellen und 400/404-Fehlercodes |
| soc/app.py | Router und WebSocket-Kanal identity |
| static/index.html | Hauptnavigation SOC IDENTITY INTELLIGENCE mit 20 Bereichen |
| static/js/app.js | 20 echte Views, data-idn-Aktionen, Formulare, Delegation |
| static/css/soc.css | Statusfarben für Risiko-, MFA- und Review-Zustände |
| tests/test_phase19.py | 19 isolierte PHASE19-Tests |
| pytest.ini | Marker phase19 |

## Funktionsweise
1. Identitäten, Rollen, direkte Rechte, Sessions, Login- und Auth-Ereignisse werden
   ausschließlich aus den P3-Tabellen gelesen. Es gibt keine zweite Benutzertabelle.
2. Wirksame Berechtigungen werden aus Primärrolle, zusätzlichen Rollen, rollenbasierten
   Rechten und direkten Allow/Deny-Regeln berechnet. Deny-Regeln werden berücksichtigt.
3. Risikowerte ergeben sich nachvollziehbar aus echten Faktoren: privilegierte Rollen,
   kritische Rechte, MFA-Lücken, fehlgeschlagene Anmeldungen, inaktive Konten, viele
   aktive Sessions, offene Findings und veraltete Geheimnis-Metadaten.
4. Systemverknüpfungen werden aus Anmeldungs-IPs und Sessions gegen vorhandene Assets
   und P18-CIs abgeglichen. Nur lokale Treffer werden als verifiziert markiert;
   manuelle Verknüpfungen bleiben unverifiziert.
5. Access Reviews erzeugen Entscheidungen und Empfehlungen. `propose_revoke` ist
   ausschließlich ein Vorschlag; es wird keine P3-Änderung ausgeführt.
6. Secrets werden nur als Metadaten dargestellt. Werte, Hashes und Salze erscheinen
   nie im Klartext; Sessions werden mit maskiertem JTI ausgegeben.
7. Jede Mutation verlangt eine Begründung und schreibt sowohl in das zentrale
   `audit_log` als auch in die P19-Auditkette mit alt/neu, Actor, Objekt und Zeit.

## Grenzen
- Keine KI-gestützte oder automatische Änderung an Konten, MFA, Passwörtern oder Rechten.
- Keine Verbindung zu externen Identity Providern; es gibt keine vorgetäuschten Connectoren.
- Keine Session-Widerrufe, Password-Resets oder Rollenänderungen unter /api/identity/*.
- Unbekannte Zeitpunkte und fehlende Quellen werden explizit als `unbekannt` ausgewiesen.
