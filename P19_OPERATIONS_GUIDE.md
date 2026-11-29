# P19 – Betriebsanleitung

1. SOC IDENTITY INTELLIGENCE öffnen und im Dashboard Identitäten, Rollen,
   Berechtigungen, MFA-Lücken, Sessions, Systeme und offene Findings prüfen.
2. Unter Identity Inventory und Effective Access einzelne Konten und ihre wirksamen
   Rechte inklusive direkter Deny-Regeln untersuchen.
3. Unter MFA Posture und Session Monitor den Status prüfen – ohne Secret- oder
   Session-Tokenwerte einzusehen.
4. Unter Login Activity und Auth Events Anmeldungen und Authentifizierungsereignisse
   korrelieren; vertrauliche Begründungen erscheinen redigiert.
5. Unter Identity Systems lokale Systemverknüpfungen aus echten Anmeldungs-IPs
   ableiten oder manuell mit Beleg anlegen. Manuelle Links bleiben unverifiziert.
6. Unter Access Dependencies eigene Abhängigkeiten pflegen und CMDB-Kanten aus P18
   berücksichtigen.
7. Unter Secrets Inventory und Secret Rotation nur Metadaten auswerten; P19 rotiert
   keine Geheimnisse.
8. Unter Risk Scoring und Identity Findings die Analyse aktualisieren. Findings werden
   mit Begründung acknowledged oder closed.
9. Unter Access Reviews einen Review starten, Einträge mit `keep`, `escalate` oder
   `propose_revoke` entscheiden und anschließend mit Begründung abschließen.
10. Empfehlungen annehmen oder ablehnen – dies dokumentiert nur die Entscheidung, es
    werden keine Rechte entzogen.
11. Berichte im JSON- oder CSV-Format erstellen und Identity Audit mit dem zentralen
    Audit Trail vergleichen.
12. Unter Identity Settings nur die zulässigen Grenzwerte ändern; Kontenänderungen
    bleiben dauerhaft deaktiviert.

Sicherheitsregeln: keine P3-Mutation, keine Klartext-Secrets, keine KI-Entscheidungen,
keine vorgetäuschten Provider und keine stillen Platzhalter.
