# IAM-Audit und Abschlussbericht – Phase 3

Version: 1.0 (Phase 3)
Review-Branch: `feature/soc-phase3-iam`
Basis: `feature/soc-phase2-frontend` (`0c6845b`)
Datum: 2026-11-29

## 1. Ziel und Scope

Phase 3 ergänzt die eigenständige SOC-Plattform um ein vollständiges Authentifizierungs-, Autorisierungs- und Sitzungsverwaltungssystem. Es gibt weiterhin **keine Verbindung** zu `SecurityOps-Platform`, dessen Repo, Datenbank, Benutzern, Modulen oder APIs. Mailserver, Nginx (80/443) und `pi-monitor` (`127.0.0.1:8080`) bleiben unberührt; die Anwendung bindet ausschließlich an `127.0.0.1:8443`.

Leitprinzipien:

- Keine Demo-Authentifizierung, keine vorgetäuschten Rechte, keine festen Standardpasswörter.
- Serverseitige Autorisierung bei jedem Endpunkt; das Frontend zeigt nur Rechte, die die API tatsächlich ausgibt.
- Klartext-Passwörter, TOTP-Secrets, Recovery-Codes und Session-Token werden weder in der Datenbank noch in Logs gespeichert.
- Destruktive oder selbst-erhöhende Operationen sind entweder verboten oder erfordern einen Super Admin.

## 2. Implementierte Bausteine

| Datei | Aufgabe |
| --- | --- |
| `soc/iam_catalog.py` | Kanonische Berechtigungen (Dot-Notation), acht Rollen, Rollen-Permissions, kritische Rechte, Legacy-Aliase |
| `soc/iam.py` | Policies, effektive Rechte, Login-Schutz, Auth-Events, Login-Historie, Throttling, Recovery-Code-Hashes, Session-Widerruf |
| `soc/security.py` | Argon2id-Hashes, PBKDF2-Rehash-on-Login, JWT mit `sid`/`ver`/`iss`/`aud`, Cookie/CSRF, Session-Timeout, TOTP/QR nach RFC 6238 |
| `soc/db.py` | Schema v3, Migrationen, Seeds für Rollen/Policies, Bootstrap-Admin und einmaligen Notfallcode |
| `soc/routers/auth.py` | Login, MFA, Recovery, Notfallzugang, Passwortwechsel/-reset, Profil, Sitzungen, Historie, Sicherheitslog |
| `soc/routers/admin.py` | Benutzer-, Rollen-, Berechtigungs-, Policy-, Session-, Login-Historien- und Sicherheitslog-Verwaltung |
| `soc/app.py` | Security Header, WebSocket-Auth ohne Token in der URL |
| `soc/worker.py` | Periodische Bereinigung abgelaufener Sitzungen und alter Auth-Logs |

## 3. Rollen

| Rollen-Key | Label | Schwerpunkt |
| --- | --- | --- |
| `admin` | SUPER ADMIN | Alle Rechte, Rollen/Policies/Integrationen, Notfallcode-Ausstellung |
| `soc_admin` | SOC ADMINISTRATOR | SOC-Konfiguration, Quellen, Regeln, Benutzerverwaltung ohne Super-Admin-Rollen |
| `soc_manager` | SOC MANAGER | Incident-/Teamsteuerung, Freigaben, Reports, Systemstatus |
| `analyst_l1` | SECURITY ANALYST L1 | Event-/Alarm-Sichtung, erste Incident-Triage |
| `analyst_l2` | SECURITY ANALYST L2 | Erweiterte Analyse, Threat Intel, Korrelation |
| `analyst_l3` | SECURITY ANALYST L3 | Komplexe Fälle, Eskalation, SOAR-Freigaben, Audit-Lesezugriff |
| `auditor` | SOC AUDITOR | Lesender Zugriff auf Audit, Reports und Sicherheitsaktivitäten |
| `read_only` | READ ONLY | Reiner Lesezugriff auf ausdrücklich freigegebene Fachansichten |

Mehrere Rollen pro Benutzer werden über `user_roles` unterstützt. Die primäre Rolle bleibt für Anzeige und Kompatibilität erhalten, die effektiven Rechte ergeben sich aus der Vereinigung aller Rollen und direkter Grants abzüglich direkter Denies. Ein Benutzer kann sich nicht selbst administrative Attribute oder Rechte geben; `PATCH /api/admin/users/{id}` lehnt Änderungen am eigenen Konto in sensitiven Feldern ab. Der letzte aktive Super Admin kann nicht degradiert oder deaktiviert werden.

## 4. Berechtigungsmodell

- 61 kanonische Berechtigungen in `soc/iam_catalog.py`, z. B. `users.create`, `roles.manage`, `policies.manage`, `sessions.revoke`, `incidents.escalate`, `security_log.view`.
- Alte Namen wie `admin.users`, `analytics.read`, `events.read`, `audit.read` bleiben als Aliase erhalten. Bestehende Tokens und Clients brechen dadurch nicht; nach außen werden bevorzugt kanonische Namen ausgegeben.
- Kritische Rechte (`users.delete`, `roles.manage`, `permissions.manage`, `system.configure`, `integrations.manage`, `soar.execute`, `sessions.revoke`) darf nur ein Super Admin vergeben.
- `security.require(...)` prüft die effektiven Rechte serverseitig bei jedem Aufruf. Rollen- oder Payload-Manipulation durch den Client hat keine Wirkung.
- Tokens mit eingeschränktem Scope (`mfa_enrollment`, `password_reset`) dürfen nur die Abschluss-Endpunkte nutzen; Fach- und Admin-APIs sind gesperrt.
- Das Frontend nutzt ausschließlich die vom Server gelieferten `permissions` inklusive Alias-Map; es gibt keine clientseitige Rechterzeugung.

## 5. Datenbankänderungen (Schema v3)

Neue Tabellen: `roles`, `role_permissions`, `user_roles`, `user_permissions`, `security_policies`, `auth_events`, `login_history`, `auth_throttle`, `mfa_recovery_codes`, `password_history`, `password_reset_requests`.

Erweiterte Tabellen: `users` (MFA, Status, Sperren, IAM-Version, Notfallcode-Hash, Zeitstempel), `sessions` (`sid`, `last_seen_at`, `absolute_expires_at`, `csrf_hash`, `version`, `scope`, Widerrufsinfo).

Die Migration ist idempotent. Während der realen Migration wurde ein Fehler gefunden und behoben: `idx_users_status` wurde beim Ausführen des Schemas erzeugt, bevor die Spalte `users.status` per `_ensure_columns()` ergänzt wurde. Der Index wird jetzt nach der Spaltenmigration angelegt. Eine Kopie der produktiven Entwicklungsdatenbank wurde erfolgreich auf Version 3 migriert.

## 6. APIs

### Authentifizierung und Selbstbedienung (`/api/auth`)

`login`, `emergency`, `me`, `profile` (PATCH), `logout`, `session/rotate`, `session/refresh`, `sessions`, `sessions/{sid}`, `sessions` (DELETE), `login-history`, `security-log`, `mfa/setup`, `mfa/enable`, `mfa/recovery-codes` (GET/POST), `mfa/disable`, `password`, `password-reset/request`, `permissions`.

`POST /api/auth/login` akzeptiert Benutzername **oder** E-Mail sowie `mfa_code` oder `recovery_code`. Die Antwort enthält `token`, `sid`/`jti`, `csrf_token`, `scope`, `must_change_password`, `mfa_enrollment_required`, Benutzerprofil und effektive Rechte. Zusätzlich wird ein `HttpOnly`-, `Secure`-, `SameSite=strict`-Cookie gesetzt.

### Administration (`/api/admin`)

`users` (GET/POST), `users/{id}` (PUT), `users/{id}/password-reset`, `users/{id}/mfa-reset`, `users/{id}/emergency-code`, `users/{id}/login-history`, `users/{id}/sessions` (GET/DELETE), `roles` (GET/POST/PATCH), `permissions`, `users/{id}/permissions` (GET/POST/DELETE), `policies` (GET/PUT), `sessions`, `login-history`, `security-log`, `password-reset-requests` sowie die bestehenden Quellen-, Integrations-, Konfigurations-, Demo- und Statusendpunkte.

Benutzer werden nicht unkontrolliert gelöscht, sondern deaktiviert oder archiviert. Temporäre Passwörter und Notfallcodes erscheinen genau einmal in der Antwort bzw. in einer `0600`-Datei und werden nur gehasst gespeichert.

## 7. MFA

- TOTP nach RFC 6238 über `pyotp`; QR-Code als lokales SVG ohne externe Ressource.
- MFA ist für `admin` konfigurierbar (`mfa_required_for_admins`) und über `mfa_required_roles` pro Rolle erzwingbar.
- Einrichtung ausschließlich mit erneuter Passwortprüfung; bereits aktivierte MFA verlangt zusätzlich einen gültigen Code oder Recovery-Code.
- Deaktivierung verlangt Passwort plus TOTP/Recovery-Code, widerruft alle Sitzungen und löscht alle Recovery-Codes.
- Zehn einmalige Recovery-Codes werden als Argon2id-Hashes gespeichert und nach Verwendung ungültig.
- TOTP-Codes sind gegen Replay innerhalb eines Zeitfensters geschützt. Bei Re-Authentifizierung im Profil wird der Verbrauch bewusst unterdrückt, damit die Einrichtung nicht an einer 30-Sekundengrenze scheitert; Anmeldungen verbrauchen den Code.
- Fünf Fehlversuche sperren MFA vorübergehend; Ereignisse landen im Sicherheitslog.

## 8. Sitzungen, Cookies und CSRF

- JWT mit `iss`, `aud`, `iat`/`nbf`, absolutem Ablauf und `idle_exp`; Signatur mit HS256.
- Jede Sitzung hat `sid`, `csrf_hash`, Gerät/IP, letzte Aktivität, absoluten Ablauf und `iam_version`.
- Inaktivitäts- und absoluter Timeout kommen aus Richtlinien; alle 20 Sekunden wird die Token-Gültigkeit erneut geprüft.
- Rotation und Refresh erzeugen neue `sid`/CSRF-Werte und widerrufen die alte Sitzung; Session-Fixation ist damit ausgeschlossen.
- Cookie-Auth verlangt bei schreibenden Methoden einen CSRF-Header und prüft den Origin. Bearer-Clients bleiben für die API nutzbar.
- Passwortwechsel, MFA-Deaktivierung/-Reset, Admin-Passwort-Reset, Rollen-/Rechteänderungen, Deaktivierung und Notfallcode-Ausstellung widerrufen Sitzungen bzw. erhöhen `iam_version`.
- WebSocket `/ws/live` nimmt den Token als erste JSON-Nachricht (`{"type":"auth","token":...}`) entgegen; kein Token mehr in der URL.

## 9. Passwörter, Sperren und Reset

- Argon2id über `argon2-cffi`; vorhandene PBKDF2-Hashes werden bei erfolgreicher Anmeldung automatisch auf Argon2id migriert.
- Richtlinien steuern Mindest-/Maximallänge, Wiederverwendungs historie, Fehlversuche, Sperrdauer, MFA-Pflicht, Session-Timeouts, Inaktivität und Benachrichtigungen. Es gibt keinen pauschalen erzwungenen Passwortwechsel ohne Anlass.
- Fehlversuche werden pro Benutzer und IP gezählt; unbekannte Benutzer durchlaufen einen konstanten Argon2-Verifikationspfad gegen User-Enumeration per Timing.
- Passwort-Reset-Anfragen sind immer `202` und allowen keine Rückschlüsse auf die Existenz eines Kontos. Ein Super Admin bearbeitet die Anfrage und gibt ein einmaliges temporäres Passwort aus; der Token hat danach Scope `password_reset`.
- Notfallzugang nur für Super-Admins mit einmaligem, gehasstem Code; nach Verwendung ist ein Passwortwechsel Pflicht.

## 10. Audit und Benachrichtigungen

`soc/iam.py` schreibt(strukturierte Ereignisse in `auth_events` (Zeitstempel, Benutzer, Ereignistyp, IP, User-Agent, Ergebnis, Beschreibung, Korrelations-ID, Session-ID, Schweregrad) und `login_history` (Ergebnis, Methode, Grund, IP, Gerät, Korrelation). Normale Benutzer sehen nur ihre eigenen Einträge und können das Protokoll nicht verändern; Admin-Endpunkte sind RBAC-geschützt. Sicherheitsbenachrichtigungen werden für Sperren, ungewöhnliche Anmeldungen, Resets und Notfallzugriff erzeugt. Die Aufbewahrung wird durch `audit_retention_days` begrenzt.

## 11. Tests und Verifikation

```text
.venv/bin/python -m py_compile soc/*.py soc/routers/*.py   # erfolgreich
.venv/bin/pytest -q                                      # 49 bestanden, 1 Deprecation-Warning
git diff --check                                         # leer
```

`tests/test_phase3.py` prüft Argon2id und PBKDF2-Migration, Passwortrichtlinie und Wiederverwendung, alle acht Rollen separat inklusive manipulierter Escalation-Requests, MFA/TOTP/Replay/Recovery/Deaktivierung, MFA-Sperre, Cookies/CSRF/Rotation/Widerruf, Reset-Scope, Notfallzugang, Policies, direkte Grants/Denies und Auditfelder. Bestehende Test-Fixtures nutzen ein isoliertes `SOC_DATA_DIR`.

Zusätzlich wurde ein isolierter Live-Smoke-Test auf `127.0.0.1:8443` mit temporärem Datenverzeichnis durchgeführt: Login, Profil, Berechtigungen, Sitzungen, alle IAM-Admin-Listen, Events, Analytics, Health und Suche lieferten HTTP 200. Security Header inklusive HSTS, CSP mit Same-Origin-`connect-src`, COOP und CORP sind gesetzt. Der reguläre Dienst wurde anschließend mit dem bestehenden Datenverzeichnis wiederhergestellt.

## 12. Gefundene und behobene Schwachstellen

- `soc_manager` konnte über die Benutzerverwaltung Admin-Konten anlegen; jetzt greift `iam.assert_assignable()` mit kritischen Rollen/Rechten.
- Bootstrap-Passwort blieb nach einem Passwortwechsel auf der Platte; `/api/auth/password` löscht `data/admin-bootstrap.txt`.
- Feste statische Mindestpasswortlänge in Pydantic hat die konfigurierbare Policy außer Kraft gesetzt; die VIP-Prüfung liegt jetzt in `iam.validate_password()`.
- User-Enumeration per Antwortzeit bei unbekannten Benutzern; konstanter Argon2-Dummy-Pfad eingeführt.
- MFA-Einrichtung/-Deaktivierung konnte an TOTP-Replay-Schutz und Zeitfenstern scheitern; Re-Auth ohne Code-Verbrauch.
- WebSocket-Token stand in der URL; Auth erfolgt jetzt als erste Nachricht inklusive Scope-Prüfung und sicherer Trennungsbehandlung.
- Migration bestehender Datenbanken scheiterte an einem Index vor der Spaltenergänzung; Index wird jetzt nach `_ensure_columns()` erzeugt.
- IP-Throttle-Schwelle war für normale Test-/Betriebslast zu niedrig; auf 50Fehlversuche angehoben.
- Auth-Log-Bereinigung erfasste nur `auth_events`; jetzt auch `login_history` und abgelaufene Throttles.

## 13. Offene Punkte

- Kein GitHub-Remote und kein `gh`-CLI: kein Push, PR oder Merge ohne Review; `docs/PR-Beschreibung.md` dient als Vorlage.
- Docker-Image-Build bleibt wegen fehlendem Docker-Socket nicht ausführbar; `docker compose config` ist valide.
- Kein E-Mail-Versand konfiguriert: Passwort-Reset-Anfragen werden im Admin-Bereich bearbeitet.
- Kein SAML/LDAP/SSO und keine Hardware-Schlüssel (FIDO2/WebAuthn); TOTP und Recovery-Codes sind die aktuellen zweiten Faktoren.
- SQLite ist auf einen zentralen Writer ausgelegt; für stark verteilte Deployments wäre eine andere Datenbank nötig.
- Die vollständige Browserprüfung der neuen IAM-Views sollte vor dem Merge nachgeholt werden, sofern UI-Änderungen noch nicht im Browser verifiziert wurden.

## 14. Erste Administration und Notfallzugang

### 14.1 Ersten Admin einrichten

Beim ersten Start ohne `SOC_ADMIN_PASSWORD` erzeugt die Anwendung einen zufälligen Admin und schreibt ihn mit Modus `0600` nach `data/admin-bootstrap.txt`:

```text
Benutzer: admin
Passwort: <zufällig>
```

Nach dem Start:

```bash
cd /home/alexander1981/soc-platform
ADMIN=$(sed -n 's/^Benutzer: //p' data/admin-bootstrap.txt)
PASS=$(sed -n 's/^Passwort: //p' data/admin-bootstrap.txt)
TOKEN=$(curl -sS -X POST http://127.0.0.1:8443/api/auth/login \
  -H 'Content-Type: application/json' \
  -d "{\"username\":\"$ADMIN\",\"password\":\"$PASS\"}" \
  | .venv/bin/python -c 'import json,sys;print(json.load(sys.stdin)["token"])')

curl -sS -X POST http://127.0.0.1:8443/api/auth/password \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d "{\"old_password\":\"$PASS\",\"new_password\":\"NEUES_SICHERES_PASSWORT\"}"
```

Der Passwortwechsel löscht die Bootstrap-Datei und widerruft alle alten Sitzungen. Danach MFA im Profil aktivieren und die Recovery-Codes sicher außerhalb der Anwendung verwahren. Wurde `SOC_ADMIN_PASSWORD` bereits vor dem ersten Start gesetzt, gibt es keine Bootstrap-Datei; das Passwort muss dennoch nach der ersten Anmeldung rotiert werden.

### 14.2 Einmaliger Notfallzugang

Beim ersten Start wird zusätzlich `data/emergency-recovery.txt` (`0600`) mit einem einmaligen Code für den Super Admin angelegt. Nach normalem Login und MFA-Einrichtung sollte diese Datei gelöscht werden. Falls der Admin-Zugang verloren ist:

```bash
CODE=$(sed -n 's/^Code: //p' data/emergency-recovery.txt)
curl -sS -X POST http://127.0.0.1:8443/api/auth/emergency \
  -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"recovery_code\":\"$CODE\"}"
```

Die Antwort enthält einen Token mit Scope `password_reset`. Damit ist ausschließlich `/api/auth/password` erreichbar; nach dem Passwortwechsel ist eine normale Anmeldung nötig. Der Code ist danach ungültig, der Vorgang wird als `emergency_access_used` mit Schweregrad `critical` protokolliert. Einen neuen Notfallcode stellt nur ein Super Admin über `POST /api/admin/users/{id}/emergency-code` aus; die Antwort wird einmal angezeigt und nicht in der Datei gespeichert.


---

## Nachtrag 2026-11-29 – GitHub-Veröffentlichung

Zum Zeitpunkt des ursprünglichen Berichts gab es in dieser Umgebung kein
Git-Remote und kein `gh`-CLI; Push und Pull Request waren nicht möglich.
Inzwischen ist GitHub CLI `2.23.0` installiert und als `Xonni-star` angemeldet;
`origin = https://github.com/Xonni-star/soc-platform.git`. Alle 27 lokalen
Branches wurden am 2026-11-29 dorthin gepusht. Es wurden **keine** Pull
Requests erstellt und **keine** Branches gemergt. `data/` und `.env` sind via
`.gitignore` ausgeschlossen; keine Secrets oder Datenbankdateien wurden
übertragen.

Der GitHub-Remote ist ausschließlich Quellcode-Verwaltung und keine
Fachintegration mit `SecurityOps Platform`. Details: `docs/P32_FINAL_REPORT.md`,
Abschnitt 8.
