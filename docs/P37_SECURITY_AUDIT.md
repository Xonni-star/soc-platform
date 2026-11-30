# P37 – Security-Audit

**Stand:** 2026-11-30 · **Branch:** `feature/p37-security-audit-release-readiness`
**Grundlage:** Quelltext, CI-Artefakte, P32-Audit, P33/P34/P35/P36-Berichte und
echte GitHub-Runs. Es handelt sich um eine statische Prüfung mit lokalen
Nachweisen – **keinen Penetrationstest, keine Produktivbewertung und keine
Freigabe**.

## 1. Authentifizierung und Autorisierung

- `soc/security.py`: Argon2id plus PBKDF2-Legacy-Verifikation, JWT mit
  Issuer/Audience, Session-Tabelle mit JTI, Widerruf und CSRF-Prüfung für
  Cookie-Schreibzugriffe.
- `soc/iam_catalog.py`: deklarierte Berechtigungen und Rollen (`admin`,
  `soc_admin`, `soc_manager`, `analyst_l1..l3`, `auditor`, `read_only`).
- P35 prüft echte Browser-Logins inklusive Fehllogin, Token im `localStorage`,
  WebSocket-Auth-Frame und Logout. P36 prüft RBAC an den Monitoring-Routen
  (Performance `analytics.view`, SLO/Snapshot `system.view`).
- **Grenze:** eine vollständige Rollen-zu-Rechte-Wirksamkeitsmatrix wurde nicht
  neu verifiziert; die Anzahl deklarierter Rechte ist kein Wirksamkeitsbeweis.

## 2. Transport, Cookies und Proxy

- `soc/proxy.py`: Trusted-Proxy-Liste leer standardmäßig, HTTPS-/HSTS- und
  CSP-Härtung, Secure-/HttpOnly-/SameSite-Cookies.
- `deploy/nginx.conf`: TLS-Terminierung erfolgt im Reverse Proxy, nicht im
  Image. `docker-compose.yml` veröffentlicht nur `127.0.0.1:8443`.
- **Grenze:** es wurde kein produktives TLS-Zertifikat, kein externer Reverse
  Proxy und keine echte Client-to-Proxy-TLS-Verbindung geprüft.

## 3. Datenbank, Dateimodi und Migrationen

- P32 meldete `0755` für das Datenverzeichnis und `0644` für DB/Secrets.
- P33 behebt das in `soc/db_hardening.py`: `DATA_DIR_MODE = 0o700`,
  `FILE_MODE = 0o600`, rekursive Korrektur beim Start plus PRAGMA- und
  Integritätsprüfung. Mutations-Migrationen zur Laufzeit sind gesperrt.
- Backups nutzen SQLite-Online-Backup, SHA-256-Manifeste und ggf.
  Verschlüsselung; Restore in Produktion benötigt einen expliziten Schalter
  und ein Approval-Token.
- **Grenze:** SQLite bleibt ein Single-Writer-System; es gibt keinen Beleg für
  horizontale Skalierung oder ein produktives Restore.

## 4. Supply Chain

- `requirements.lock.txt`: 45 Pin-Zeilen, 1269 SHA-256-Hashes; PyPI- und
  piwheels-Digests sind für `anyio` beide enthalten (Regression aus PR #14).
- `docs/P34_SBOM.json`: CycloneDX 1.5, sortierte Komponenten.
- `docs/P34_LICENSES.md`: Lizenzinventar mit expliziten `unknown`-Einträgen.
- `.github/workflows/security.yml` und Dependabot sind vorbereitet.
- **Grenze:** Bandit, pip-audit, Syft und Gitleaks wurden **nicht ausgeführt**;
  es gibt keine Signaturen, keine Provenance und keinen Registry-Push. Der
  Status ist `prepared_unverified`, nicht `pass`.

## 5. CI und Nachweise

- `ci.yml`: statische Prüfungen, Tests mit isoliertem `SOC_DATA_DIR`, lokaler
  Docker-Build; kein Deployment und kein Registry-Push.
- Reale Läufe: `46341754938` (P34-Follow-up) und `46343851345` (P35),
  jeweils `conclusion: success`, alle vier Jobs `success`.
- P36-Gesamtsuite und GitHub-Lauf werden im jeweiligen Bericht nachgetragen.
- **Grenze:** GitHub-Runs sind Umgebungsnachweise, keine Produktivüberwachung.

## 6. Externe Systeme

- Syslog, Wazuh, AI-Anbieter, E-Mail, Firewalls und Threat-Intel-Feeds sind
  über Config-Flags deaktiviert oder `prepared_unverified`.
- P28 (Security Architecture) und P29 (Supply Chain Risk) bleiben
  Neuspezifikationen ohne verifizierte externe Integration.
- Es wurden keine Live-Feeds, keine Firewalls und keine Produktivdatenbank
  berührt.

## 7. Fazit

Die statisch prüfbaren Grundlagen sind vorhanden und teilweise durch echte
Tests und GitHub-Runs belegt. Die Freigabe scheitert nicht an einer einzelnen
Funktion, sondern an fehlenden Produktivnachweisen: keine ausgeführten
Security-Scanner, keine Signatur/Provenance, kein Deployment, keine
TLS-Prüfung, keine Produktiv-DB- und Restore-Übung. Die maschinelle Bewertung
in `RELEASE_READINESS.json` lautet daher **`release_ready: false`**.
