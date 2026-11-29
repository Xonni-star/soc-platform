# P17 – Datenmodell (Schema 17, additiv)

| Tabelle | Zweck |
|---|---|
| p17_cases | Fälle mit Status, Priorität, Incident-Link, legal_hold, Summary |
| p17_evidence | Beweismittel mit Quelle, Hash, Größe, MIME, Pfad, Siegel, Hashstatus |
| p17_custody_events | Beweiskette: Aktion, Actor, Actor-ID, IP, holder_from/to, Hash vor/nach, Grund |
| p17_verifications | erwarteter/actual Hash, outcome (verified/mismatch/missing), Actor, Grund |
| p17_analyses | Analysetyp, Parameter, Ergebnis, Actor |
| p17_findings | regelbasierte Befunde mit Severity |
| p17_artifacts | IPs, Domains, E-Mails, Strings mit Herkunftsbeweis |
| p17_timeline | chronologische Fallereignisse und extrahierte Zeitstempel |
| p17_legal_holds | Verfügungen mit Grund, Actor, Aufhebung |
| p17_reports / p17_exports | Berichte/Exporte als BLOB mit Dateiname |
| p17_settings | maximale Uploadgröße, Beweismittel pro Fall, Aufbewahrungstage |
| p17_audit_events | forensikspezifische Kette zusätzlich zum zentralen audit_log |

Alle Tabellen sind additiv; FKs sind CASCADE/SET NULL; Schema ist idempotent.
