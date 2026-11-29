# P32 – Security-Audit

**Stand:** 2026-11-29 · **Branch:** `feature/p32-system-integration-production-readiness`
**Grundlage:** `FACTS.md`/`facts.json`, Quelltextsuche in `soc/*.py`, Dateiattribute
unter `data/`. Es handelt sich um eine statische Bestandsaufnahme mit lokalen
Prüfungen – nicht um einen Penetrationstest und nicht um eine Produktivbewertung.

## 1. RBAC

- **288 Berechtigungen** insgesamt, **8 Rollen**: `admin`, `soc_admin`,
  `soc_manager`, `analyst_l1`, `analyst_l2`, `analyst_l3`, `auditor`,
  `read_only`.
- Größte Gruppen: `bc` 23, `awareness` 21, `patch` 21, `gtintel` 21,
  `cloud` 15, `data` 14, `incidents` 13, `secmetrics` 13, `quality` 11,
  `forensics` 9.
- P30: 13 `secmetrics.*`-Berechtigungen. P31: 21 `gtintel.*`-Berechtigungen.
- Genannt ist die Anzahl deklarierter Berechtigungen; eine vollständige
  Rollen-zu-Rechte-Wirksamkeitsmatrix wurde in diesem Audit nicht neu
  verifiziert und wird daher nicht behauptet.

## 2. Konfigurations-Flags

- **64 boolesche Flags**, davon **56 `false`**.
- Die acht `true`-Flags sind funktionale bzw. lokale Defaults:
  `DEMO_ALLOWED`, `INCIDENT_AUTO_CORRELATE`, `INCIDENT_AUTO_CREATE`,
  `RANGE_SIMULATED_ONLY`, `SLA_AUTO_ESCALATE`, `SMTP_STARTTLS`,
  `SMTP_USE_TLS`, `WAZUH_VERIFY_TLS`.
- **Alle sechs P30-Flags sind `false`:** `SECMETRICS_AUTO_PUBLISH_ENABLED`,
  `SECMETRICS_EXTERNAL_AI_ENABLED`, `SECMETRICS_EXTERNAL_COST_FEED_ENABLED`,
  `SECMETRICS_EXTERNAL_FEED_ENABLED`,
  `SECMETRICS_EXTERNAL_NOTIFICATIONS_ENABLED`, `SECMETRICS_HR_FEED_ENABLED`.
- **Alle sechs P31-Flags sind `false`:** `GTINTEL_AUTO_ATTRIBUTION_ENABLED`,
  `GTINTEL_CONNECTOR_VERIFICATION_ENABLED`, `GTINTEL_EXTERNAL_AI_ENABLED`,
  `GTINTEL_EXTERNAL_FEED_ENABLED`,
  `GTINTEL_EXTERNAL_NOTIFICATIONS_ENABLED`, `GTINTEL_LIVE_COLLECTION_ENABLED`.
- Damit sind externe Feeds, externe KI, HR-/Kosten-Feeds und automatisierte
  Veröffentlichung bzw. Attribution in diesen beiden Modulen
  konfigurativ ausgeschaltet.

## 3. Netzwerkgrenzen und Integration

- Die P30- und P31-Module enthalten **keine Netzwerk-Clients**: keine Treffer
  für `requests`, `httpx`, `urllib`, `socket` oder `aiohttp`.
- Connectors werden als `prepared_unverified` geführt; `verified = 0`,
  `network_calls = 0`, `endpoint = "[REDACTED]"`,
  `credential_ref = "[REDACTED]"`. Es gibt keine Live-Feeds, keine externe KI
  und keine automatische Attribution.
- P30 nutzt eine **lokale deterministische KI** mit Injection-Audit; keine
  HR-/Kosten-Feeds, keine automatischen Personal- oder Sanktionsentscheidungen.
- **Keine Verbindung zu `SecurityOps Platform`:** keine DB-Links, keine
  API-Integration. Eine Quelltextsuche in `*.py` ergab keine Treffer für
  `SecurityOps-Platform` bzw. `securityops.platform`. Der App-Titel
  `SecurityOps SOC` ist lediglich eine Bezeichnung und keine Integration. Der
  GitHub-Remote `origin` (Nachtrag 2026-11-29) dient ausschließlich der
  Quellcode-Verwaltung und ist keine Verbindung zu `SecurityOps Platform`.

## 4. Injection-Audit und Redaction

- P30 prüft Eingaben über `ai.check_injection()` und protokolliert blockierte
  Fälle über `ai.record_injection()` (`secmetrics_ai_analyst`,
  `injection_blocked`).
- P31 nutzt `_check_injection()` mit `ai.check_injection()`/
  `ai.record_injection()` für Dokumente, Berichte und KI-Analysen
  (`gtintel_ai_analyst`); die Metrik `injection_blocks` wird aus
  `p31_ai_analyses` gezählt.
- `redact()` in `soc/secmetrics.py` und `soc/gtintel.py` maskiert
  Secret-Muster und Zuweisungen als `[REDACTED]`, E-Mails als
  `[EMAIL_REDACTED]`, Telefonnummern als `[PHONE_REDACTED]`. In P31 werden
  Dokumente vor der Injection-Prüfung zusätzlich rekursiv redigiert
  (`_redact_document`).
- Ein vollständiger Schutz vor prompt-injektiven Inhalten ist damit nicht
  bewiesen; dokumentiert ist das Vorhandensein der Prüf- und
  Protokollmechanismen.

## 5. Secrets, Dateimodi und Netzwerkgrenze

- Secrets werden aus der Umgebung oder aus atomar erzeugten Dateien mit Modus
  `0600` gelesen: `admin-bootstrap.txt`, `emergency-recovery.txt`,
  `fernet.key`, `ingest-token.txt`, `jwt.secret` (alle `0600`).
- **Befund:** `data/soc.sqlite3` hat Modus `0644`. Empfehlung: `chmod 600`.
  Die Änderung wurde in P32 nicht vorgenommen.
- `X-Forwarded-For` wird **nicht vertraut**: `client_ip()` in
  `soc/api_helpers.py` verwendet ausschließlich `request.client.host`;
  auch `soc/security.py` protokolliert die direkte Peer-Adresse. Hinter einem
  Reverse Proxy ist die protokollierte Audit-IP die der Proxy-Verbindung,
  nicht die des ursprünglichen Clients.
- **TLS-Grenze:** Die TLS-Terminierung ist nicht integriert; ein Reverse Proxy
  ist erforderlich. `docker compose config` endet mit Exit 0, der Host-Port ist
  ausschließlich `127.0.0.1:8443`. Ein Docker-Image-Build wurde nicht
  verifiziert (kein Socket). Es wird keine funktionierende TLS-Implementierung
  im Produktivbetrieb behauptet.

## 6. Fazit

Die geprüften Standardkonfigurationen schließen externe Datenflüsse in P30/P31
aus, und Redaction/Injection-Prüfungen sind vorhanden. Offene Sicherheitsbefunde
sind der Datenbankdateimodus `0644`, die fehlende integrierte TLS-Terminierung
und die nicht vertrauenswürdige Client-IP hinter Proxys. Es liegen keine
Erkenntnisse zu einer externen SecurityOps-Anbindung vor.
