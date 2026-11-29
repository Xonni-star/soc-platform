# P19 – Identity-Grenzen und Datenvertrauen

- `IDENTITY_ALLOW_ACCOUNT_CHANGES = False` ist fest in `config.py` und nicht über
  Einstellungen oder die API änderbar.
- Es gibt keine P19-Tabelle für Benutzer, Passwörter, MFA oder Sessions. P3 bleibt
  die einzige Quelle und verwaltende Instanz.
- Rollen und Berechtigungen werden aus dem zentralen `iam_catalog` gelesen, nicht
  kopiert. Direkte Allow/Deny-Regeln aus `user_permissions` werden bei der
  wirksamen Berechtigung berücksichtigt.
- Session-JTIs werden maskiert; Geheimniswerte, Hashes, Salze und MFA-Secrets
  erscheinen nie im Klartext und werden nicht verarbeitet.
- Systemverknüpfungen aus IP-Treffern gegen lokale Assets/CIs sind verifiziert;
  manuell erfasste Verknüpfungen bleiben `verified=0`.
- Externe Identity Provider, SCIM- oder LDAP-Connectoren sind nicht angebunden.
  Es werden keine entsprechenden Integrationen vorgetäuscht.
- `propose_revoke`, `escalate` und `accepted` erzeugen Empfehlungen und Audit-
  einträge, aber keine Änderung an Konten, Rollen oder MFA.
- Fehlende Zeitpunkte, unbekannte Quellen und nicht zuordenbare IPs werden
  ausdrücklich als `unbekannt` bzw. `unverified` ausgewiesen.
