# P21 – Betriebsanleitung

## OpenAPI importieren
1. Ansicht `SOC WEB SECURITY → OpenAPI Specs` öffnen.
2. `OpenAPI importieren` wählen.
3. Quelle, Referenz/Dateiname und das lokale JSON-Dokument angeben.
4. Begründung angeben und speichern. Die API antwortet mit `spec_uid`, Endpunkten und
   Risikostufen. Externe `$ref` werden nicht abgerufen, sondern als Finding dokumentiert.

## Endpunkte prüfen
`Endpoint Inventory` zeigt Methode, Pfad, Auth-Status und Risiko. Über die UID öffnet sich
die Detailansicht mit Parametern, redigierten Geheimnissen, Findings, echten P7/P8/P18/P19-
Treffern, P4-Ereignissen und Response-Aktionen.

## Analyse aktualisieren
Mit `web.analyze` kann die Analyse der zuletzt konfigurierten Anzahl Endpunkte erneut gegen
die aktuellen P7/P8/P18/P19-Daten ausgeführt werden. Jeder Lauf erzeugt einen Audit-Eintrag
mit Anzahl der Endpunkte und neuen Ereignissen.

## Findings bearbeiten
`Web Findings` → `Entscheiden` → Status (`acknowledged`, `in_progress`, `closed`,
`false_positive`) und Begründung. Der Status wird im zentralen Audit dokumentiert.

## Response-Dry-Run
`Response Approvals` → `Dry-Run vorbereiten`. Es werden nur lokale Empfehlungen erzeugt.
Zwei verschiedene Genehmiger mit `web.response.approve` müssen freigeben; der Antragsteller
ist ausgeschlossen. Der Endzustand `approved_manual` ändert nichts an WAF, Firewall, DNS oder
Anwendung. `dry_run=false` wird von der API abgelehnt.

## Berichte
`Web Audit & Settings` → `Bericht erstellen` → Endpunkt und Format (`json` oder `csv`) wählen.
Der Download enthält Endpunkt, Findings, Korrelationen, Events und Audit-Metadaten;
Geheimniswerte bleiben redigiert.

## Grenzwerte
`Web Audit & Settings` erlaubt die Anpassung von Speichergröße, Pfad-/Endpunkt-/Parameter-
und Geheimnisgrenzen sowie des Hochrisiko-Schwellenwerts. Externe Zugriffe und die Anzahl der
Freigaben sind gesperrt und können nicht aktiviert werden.

## Hinweis zu echten Daten
Ohne importierte Spezifikationen zeigt das System leere Listen und `unbekannt`. Es werden
keine externen Specs, WAF-Regeln, Cloud-Connectoren oder erfolgreiche Scans vorgetäuscht.
