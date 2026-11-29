# P20 – Betriebsanleitung

## Nachricht aufnehmen
1. Ansicht `SOC EMAIL SECURITY → Message Inbox` öffnen.
2. `Nachricht aufnehmen` wählen.
3. Entweder EML-Rohdaten einfügen oder Betreff, Absender, Empfänger und Text/HTML angeben.
4. Begründung angeben und speichern. Die API antwortet mit `message_uid`, Risiko und Klasse.

## Analyse aktualisieren
Mit `email.analyze` kann die Analyse der zuletzt 500 Nachrichten erneut ausgeführt werden.
Bestehende Findings werden dedupliziert; neue Findings und Kampagnen werden angelegt.
Jeder Lauf erzeugt einen Audit-Eintrag mit Anzahl der Nachrichten und neuen Findings.

## Findings bearbeiten
`Phishing Findings` → `Entscheiden` → Status (`acknowledged`, `in_progress`, `closed`,
`false_positive`) und Begründung. Der Status wird im zentralen Audit dokumentiert.

## Kampagnen
`Campaign Clustering` zeigt Gruppen aus Absenderdomäne, URL-Host und normalisiertem Betreff.
Über die UID lassen sich die zugehörigen Nachrichten öffnen. `Status` setzt den Bearbeitungsstand;
die Zuordnung bleibt nachvollziehbar.

## Response-Dry-Run
`Response Actions` → `Dry-Run vorbereiten`. Es werden nur lokale Empfehlungen erzeugt.
Eine Freigabe dokumentiert die Entscheidung, ändert aber nichts an Postfach, Firewall, DNS oder
externen Systemen. `dry_run=false` wird von der API abgelehnt.

## Berichte
`Email Reports` → `Bericht erstellen` → Nachricht und Format (`json` oder `csv`) wählen.
Der Download enthält Nachricht, Header, Findings, Korrelationen und Audit-konforme Metadaten.

## Grenzwerte
`Email Settings` erlaubt die Anpassung von Nachrichtengröße, Textlänge, URL-/Anzahl- und
Anhangslimits sowie des Hochrisiko-Schwellenwerts. Externe Zugriffe sind gesperrt und können
nicht aktiviert werden.

## Hinweis zu echten Daten
Ohne angebundenes Postfach oder importierte EML-Dateien zeigt das System leere Listen und
`unbekannt`. Es werden keine externen Mails, Kampagnen oder Provider vorgetäuscht.
