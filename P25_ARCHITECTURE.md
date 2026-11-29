# P25 – Architektur: SOC Business Continuity, Disaster Recovery & Crisis Management Center

Stand: 2026-11-29

## Ziel

P25 stellt ein eigenständiges, SOC-internes Command Center für Geschäftskontinuität,
Disaster Recovery und Krisenmanagement bereit. Es verwaltet Geschäftsprozesse,
Auswirkungsanalysen, Wiederherstellungsziele, DR-Pläne, Backup- und Restore-Status,
Ransomware-Recovery, Krisen, Krisenstäbe, Aufgaben, Kommunikation, Infrastruktur,
Übungen, Lieferanten, Timeline, Entscheidungen, Freigaben und Berichte.

Das Modul ist vollständig unabhängig von der `SecurityOps Platform`. Es gibt keine
Verbindung, Datenbank, API oder Abhängigkeit zu diesem anderen Projekt.

## Schichten

1. **UI**: `static/index.html`, `static/js/app.js`, `static/css/soc.css`
   mit exakt 20 Views unter `BUSINESS CONTINUITY & CRISIS MANAGEMENT`.
2. **API**: `soc/routers/business_continuity.py`, Präfix `/api/business-continuity`,
   strikte Pydantic-Modelle, `security.require(...)` auf jedem Pfad.
3. **Service**: `soc/business_continuity.py` mit Parser, Redaction, Audit,
   Kritikalitäts-/RTO-/RPO-Berechnung, Krisen-, Aufgaben-, Freigabe- und
   Berichtslogik.
4. **Schema**: `soc/db.py`, `SCHEMA_VERSION = 25`, additiver `SCHEMA25`.
5. **RBAC/Audit**: bestehendes P3-Rechtemodell, zentrale `audit_log` und
   zusätzliche `p25_audit_events`.

## Datenfluss

```text
lokales, nicht vertrauenswürdiges JSON (oder vorhandene SOC-Datensätze)
  -> strikte Validierung und Größenbegrenzung
  -> serverseitiges RBAC und Begründungspflicht
  -> Normalisierung, Redaction, Klassifizierung
  -> BIA, RTO/RPO-Soll-Ist, Backup- und Krisenlage
  -> optionale Korrelation mit P6/P7/P11/P12/P17/P18/P22/P24
  -> menschliche Entscheidungen, Dry-Run-Freigaben, Timeline, Audit
  -> Berichte in JSON/CSV/PDF
```

## Sicherheitsprinzipien

- Kein Fetch, kein aktives Scannen, keine externen Provideraufrufe.
- Keine automatische Änderung oder Löschung von Backups.
- Keine produktive Wiederherstellung ohne Berechtigung und zwei Freigaben.
- Kommunikationskanäle sind nur vorbereitet und nie automatisch aktiv.
- KI ist lokal, deterministisch, empfehlend und mit P13-Injectionsschutz.
- Geheimnisse werden maskiert oder nur als Fingerprint gespeichert.
- Jede Mutation erzeugt zentrale und spezifische Audit-Einträge.

## Wiederverwendung

P25 nutzt P3 RBAC, P4 Detection, P6 Incidents, P7 TI, P10 SOAR, P11 Risk,
P12 Governance, P13 AI-Guardrails, P14 Lagebild, P17 Forensics, P18 CMDB,
P22 Cloud und P24 Data Security. Es werden keine zweiten Engines eingeführt.
P23 ist implementiert und wird nur lesend/optional referenziert; P25 simuliert keine P23-Daten.

## Integrationsstatus

Alle P25-Connectoren bleiben `prepared_unverified`, `enabled=0`, `verified=0`.
Quota, Rate-Limit und Berechtigungen echter Systeme sind `nicht abgefragt`
beziehungsweise `unbekannt`. Externe Korrelationen entstehen nur bei echten
lokalen Treffern in den vorhandenen SOC-Tabellen.
