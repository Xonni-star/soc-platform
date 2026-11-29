# P27 – Betriebsanleitung: Patch Operations

## Ziel

P27 ergänzt P8 um operative Schritte von der Priorisierung über Wartungsfenster
und Freigaben bis zur lokalen Verifikation. P8 bleibt Eigentümer von CVEs,
Schwachstellen und Asset-Inventar. P27 verarbeitet ausschließlich Referenzen
darauf.

## Typischer Ablauf

1. **Finding referenzieren**: Ein lokales Import-Dokument oder eine manuelle
   Erfassung verknüpft eine P8-Schwachstelle als `vulnerability_ref`. Es wird
   kein neuer CVE-Datensatz angelegt.
2. **Priorisieren**:score und Begründung werden in `p27_prioritizations`
   festgehalten. Die Begründung ist Pflicht.
3. **Ausnahme oder Aufgabe**: Entweder eine Risikoakzeptanz mit zwei Freigaben
   oder eine Remediation-Aufgabe mit Abhängigkeiten.
4. **Patch und Gruppe**:Ein lokaler Patch-Katalogeintrag wird einer Patch-Gruppe
   zugeordnet, deren Mitglieder P8-Assets referenzieren.
5. **Planung**: Wartungsfenster, Change-Dokumentation, Deployment-Plan und
   Rollback-Plan werden vorbereitet. Es findet keine automatische Terminierung
   statt.
6. **Freigabe**: Zwei verschiedene Freigaber bestätigen den Deployment-Lauf; der
   Antragsteller ist ausgeschlossen.
7. **Dry-Run**: `start` setzt nur lokale Statuswerte und erzeugt Audit/
   Ereignis-Links. Es wird nichts installiert und nichts versendet.
8. **Verifikation**: Testergebnisse und Nachweise werden dokumentiert; die
   Verifikation ist eine menschliche Entscheidung.
9. **Bericht**: Einer der elf Berichtstypen wird als JSON, CSV oder PDF
   erzeugt. Der Export wird auditiert.

## Wartung und Betrieb

- Die Produktivdatenbank wird durch Tests und Browserprüfungen nicht verändert.
- Für Prüfungen wird ein isoliertes `SOC_DATA_DIR` verwendet.
- Connectoren bleiben dauerhaft `prepared_unverified`; eine Verifizierung
  erfordert eine separate, autorisierte Implementierung außerhalb von P27.
- Die Detection-Regel `p27-patch-risk-high` erzeugt nur lokale SOC-Artefakte.
- Berichte spiegeln den lokalen Datenstand zum Erstellungszeitpunkt.

## Bekannte Grenzen

Keine echte Patch-Bereitstellung, kein Ticketversand, keine automatische
Zeitplanung, keine externe KI und keine P23-Korrelation. P27 ersetzt keine
Change-Prozesse außerhalb der Plattform und trifft keine autonomen
Sicherheitsentscheidungen.
