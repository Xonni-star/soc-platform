# ADR-004: RBAC, MFA und sichere Secrets

- Datum: 2026-11-28
- Status: Akzeptiert

## Kontext

Ein SOC verarbeitet sensible Daten. Es werden sieben Rollen, MFA, Auditierbarkeit und sichere lokale Secret-Ablage benötigt.

## Entscheidung

- Sieben Rollen mit expliziten Berechtigungsmengen und zentraler `require(...)`-Prüfung pro Endpoint.
- Passwörter: PBKDF2-HMAC-SHA256 mit 260.000 Iterationen und Salt.
- TOTP nach RFC 6238; Secrets werden mit Fernet verschlüsselt.
- JWTs mit `jti`, Session-Tabelle und Widerruf nach Passwortwechsel/Logout.
- Secrets aus Environment oder atomar erzeugten Dateien mit Modus `0600`.
- Audit-IPs stammen nur aus der direkten Verbindung, nicht aus `X-Forwarded-For`.

## Konsequenzen

- Rollenrechte sind zentral pflegbar und in Tests prüfbar.
- Kompromittierte Token können über `jti` widerrufen werden.
- Ein Reverse Proxy muss korrekt konfiguriert werden; Client-IP-Spoofing ist bewusst unterbunden.
