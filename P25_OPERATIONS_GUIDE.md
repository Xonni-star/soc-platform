# P25 – Operations Guide: Business Continuity & Crisis Management

Stand: 2026-11-29

## 1. Anmeldung und Navigation

Nach der Anmeldung erscheint im SOC-Hauptmenü der Bereich
`BUSINESS CONTINUITY & CRISIS MANAGEMENT` mit exakt 20 Ansichten. Leser sehen
nur `bc.view`; operative Rollen erhalten zusätzliche `bc.*`-Rechte. Alle Ansichten
laden ausschließlich Daten aus `/api/business-continuity`.

## 2. Tägliche Routine

1. **Command Center**: offene Krisen, RTO/RPO-Verletzungen, Backup-Risiken,
   überfällige Aufgaben und Freigaben prüfen.
2. **Business Impact Analysis / Processes**: Kritikalität und Impact Scores
   pflegen; Änderungen benötigen eine Begründung.
3. **RTO/RPO Management**: Zielwerte und gemessene Ist-Werte erfassen. Die
   Ableitung markiert Verletzungen und Warnbereiche transparent.
4. **Backup Monitoring**: Systeme und Jobs aus lokalen Metadaten prüfen. P25
   verändert keine Backups.
5. **Emergency Tasks**: Status und Nachweise fortschreiben; jede Statusänderung
   landet in der Historie und in der Krisen-Timeline.

## 3. Lokales Inventar importieren

Ein JSON-Dokument wird unter `POST /sources/import` mit `source`,
`source_ref`, `document` und `reason` übermittelt. Erlaubte Schlüssel sind
unter anderem `processes`, `impact_assessments`, `dependencies`, `objectives`,
`plans`, `backup_systems`, `backup_jobs`, `snapshots`, `restore_points`,
`infrastructure`, `suppliers`, `crises`, `teams`, `members`, `tasks`,
`communications`, `exercises`, `exercise_results`, `contacts`, `timeline`
und `decisions`. Der Import ist idempotent: identische `source_ref` und
Dokument-Hash werden abgelehnt. Secrets werden maskiert.

## 4. Krisenablauf

1. Krise anlegen (`POST /crises`).
2. Krise aktivieren (`POST /crises/{uid}/activate`).
3. Stufe anhand dokumentierter Eskalationsregeln erhöhen
   (`POST /crises/{uid}/escalate`).
4. Krisenstab und Aufgaben zuordnen.
5. Interne Meldungen vorbereiten und bestätigen; es erfolgt kein Versand.
6. Entscheidungen und Timeline-Ereignisse dokumentieren.
7. Krise mit Abschlussbericht schließen (`POST /crises/{uid}/close`).

## 5. Wiederherstellung und Freigaben

`POST /recovery-operations` erzeugt ausschließlich einen Dry-Run mit Status
`pending_approval`. Zwei verschiedene Freigaber mit `bc.restore.approve`
müssen den Antrag freigeben; der Antragsteller darf nicht selbst freigeben.
Auch Restore-Tests benötigen diese zwei Freigaben, bevor ein Ergebnis erfasst
werden darf. Eine produktive Wiederherstellung existiert in P25 nicht.

## 6. Ransomware-Recovery

Ein Ransomware-Fall erzeugt eine feste, nachvollziehbare Checkliste. Jeder
Schritt wird einzeln aktualisiert. Backup-Integrität und Isolierung bleiben
technische Hinweise für menschliche Entscheider. Es gibt keine automatische
Isolierung und keine Löschung.

## 7. KI-Assistent

Der Assistent wird mit einer Frage zu einer vorhandenen Krise aufgerufen. Er
nutzt lokale Fakten (Krisenstatus, offene Aufgaben, RTO/RPO-Verletzungen,
Backup-Risiken) und zeigt Quellen und Unsicherheiten. Prompts mit
Injection-Mustern werden blockiert und auditiert.

## 8. Berichte

Elf Berichtstypen sind als JSON, CSV oder PDF verfügbar:
`business_continuity_status`, `disaster_recovery_readiness`, `backup_health`,
`rto_rpo_compliance`, `ransomware_recovery`, `crisis_management`,
`business_impact_analysis`, `critical_infrastructure`, `recovery_test`,
`supplier_continuity`, `lessons_learned`. Jeder Download benötigt `bc.export`
und eine Begründung.

## 9. Connectoren

Connectoren werden nur vorbereitet. Der Status bleibt
`prepared_unverified`, `enabled=0`, `verified=0`. Tests und Retries
dokumentieren diesen Status; sie bauen keine Verbindung auf. Zugangsdaten
werden nicht gespeichert.

## 10. troubleshooting

- **401/403**: JWT prüfen; Rolle besitzt nicht die benötigte `bc.*`-Berechtigung.
- **400 „Begründung ist erforderlich“**: Mutationen benötigen `reason`.
- **400 „Vier-Augen-Prinzip“**: Antragsteller oder doppelte Freigabe.
- **404**: UID existiert nicht oder wurde in einem anderen isolierten Test-DB-Kontext erzeugt.
- **Leere Korrelationen**: keine echten lokalen Treffer in den anderen Modulen.
