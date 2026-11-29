# P24 – Architektur: SOC Data Security, DLP & Information Protection Center

Stand: 2026-11-29

## Ziel

P24 ist ein eigenständiges SOC-Data-Security-Center ohne Verbindung, Datenbankzugriff,
API-Aufruf oder Abhängigkeit zur `SecurityOps Platform`. Es verarbeitet ausschließlich
lokale, explizit autorisierte und nicht vertrauenswürdige JSON-Inventare und -Ereignisse.
Es gibt keinen Fetch, kein aktives Scannen, keine Inhaltsüberwachung, keine externe KI
und keine produktive Blockierung.

## Aufbau

1. **UI (`static/index.html`, `static/js/app.js`)**: exakt 20 angeforderte Views in der
   Navigation `SOC DATA SECURITY & INFORMATION PROTECTION`.
2. **API (`soc/routers/data_security.py`)**: Router `/api/data-security` mit 55 Pfaden.
   Reads benötigen `data.view`, Mutationen das jeweils passende `data.*`-Recht.
3. **Service (`soc/data_security.py`)**: Parser, Redaction, Klassifizierung, Risiko,
   DLP-Policies, Exfiltrations- und Insider-Hinweise, Korrelationen, Reviews,
   Untersuchungen, Beweise, Dry-Run-Response, lokale KI, Retention und Berichte.
4. **Schema (`soc/db.py`)**: additives Schema 24 mit 41 `p24_*`-Tabellen. Bestehende
   Tabellen werden nicht umgeschrieben.
5. **RBAC/Audit**: zentrale `security.require(...)`-Prüfung, `audit_log` und
   `p24_audit_events` mit Actor, Action, Timestamp, Object, Old/New und Reason.

## Datenfluss

```text
lokales, nicht vertrauenswürdiges JSON
  -> strikte Pydantic-Modelle (extra="forbid")
  -> serverseitiges RBAC
  -> Größen- und Feldbegrenzung, Normalisierung, Redaction
  -> regelbasierte Klassifizierung und lokales Risiko
  -> P4 Detection / P10 SOAR / P6 Incident nur bei echten Treffern
  -> Korrelation mit P7 TI, P11 Risk, P12 Governance, P17 Forensics,
     P18 CMDB, P19 Identities, P20 Email, P21 Web, P22 Cloud
  -> menschliche Reviews, lokale KI-Empfehlung, Berichte, Audit
```

## Grenzen

- Keine Netzwerk-, Cloud-, E-Mail-, Web-, Datenbank- oder Endpoint-API-Aufrufe.
- Kein aktives Scannen und keine Dateiinhaltserfassung.
- Connectoren bleiben `prepared_unverified`, `enabled=0`, `verified=0`.
- Geheimnisse werden nur als `[REDACTED]` und als SHA-256-Fingerprint gespeichert.
- Response-Aktionen sind Dry-Runs mit zwei verschiedenen Freigaben; die Umsetzung
  erfolgt manuell durch berechtigte Operatoren.
- KI ist lokal, deterministisch und eine Empfehlung; Prompt-Injection wird blockiert
  und auditiert.
- P23 Network Intelligence ist in dieser Installation nicht implementiert. P24
  behauptet keine P23-Integration und faked keine P23-Daten.

## Re-use statt neuer Engines

P24 nutzt vorhandene SOC-Funktionen: P3 RBAC, P4 Detection, P6 Incidents, P7 TI,
P10 SOAR, P11 Risk, P12 Governance, P13 AI-Guardrails, P17 Forensics, P18 CMDB,
P19 Identities, P20 Email, P21 Web und P22 Cloud. Es wird keine zweite Incident-,
SOAR-, Risk- oder AI-Engine eingeführt.
