# P33 – Production Readiness: Einstufung

**Stand:** 2026-11-30 · **Branch:** `feature/p33-production-hardening-enterprise-readiness`
**Basis:** `main` / `54c1f12`

## Einstufung: **nicht produktionsreif**

Die in dieser Phase erstellten Dateien verbessern die statische
Deployment-Härtung und wurden teilweise real verifiziert (Compose-Rendering,
echter Image-Build, integrierte Proxy-Middleware, vollständige Test-Suite).
Sie sind **kein** Nachweis für einen lauffähigen, abgesicherten
Produktivbetrieb. Es gibt keine Produktivfreigabe.

## Nachweise für die Einstufung

| Bereich | Tatsache | Nachweis / Grenze |
|---|---|---|
| Image | Echter Build und Container-Start ausgeführt | `sudo -n docker build ...` → `BUILD_EXIT=0`, Manifest `sha256:176083e3…`; Container mit `SOC_DATA_DIR=/app/data` gestartet und wieder entfernt; Image nur lokal, nicht gepusht |
| Basis-Image | `python:3.11-slim-bookworm` im Build aufgelöst | `@sha256:ef56ae98…` aus dem Build-Log; keine externe Signatur-/Provenance-Prüfung |
| pip-Pin | `pip==24.0` im Build bestätigt | Log: `Requirement already satisfied: pip==24.0 in /opt/venv/...`; Requirements erfolgreich installiert |
| Healthcheck | `/api/health/ready` in Dockerfile und Compose, im Code implementiert | Im gestarteten Container `{"status":"ready","integrity":"ok"}` und `healthy` verifiziert; kein Dauerbetrieb, keine Lastprüfung |
| TLS | Keine TLS-Terminierung im Image | `deploy/nginx.conf` ist ein nicht aktiviertes Beispiel, keine echten Zertifikate |
| Reverse Proxy | Kein nginx installiert, geladen oder getestet | Kein Laufzeitnachweis für Header, WebSocket-Upgrade oder Redirect |
| Proxy-Härtung | `soc/proxy.py` ist zentral in `soc/app.py` eingebunden | Statische CSP/HSTS mit `127.0.0.1`-Festverdrahtung entfernt; Verhalten per `test_p33_deployment.py` und Gesamtsuite geprüft, nicht gegen echten Proxy |
| CSRF hinter Proxy | `soc/proxy.py` stellt Scheme/Host nur bei vertrauenswürdigem Client um | `SOC_TRUSTED_PROXY_HOSTS` muss im Betrieb auf die echte Proxy-IP gesetzt werden; nicht gegen echten Proxy getestet |
| Prozessrechte | Compose deklariert `user`, `cap_drop`, `read_only`, `tmpfs`, Limits; Image erzeugt UID 10001 | Deklaration und Image-Inhalt geprüft; kein Container gestartet, keine Laufzeitverifikation |
| Demo-Modus | `SOC_DEMO_ALLOWED=0` in `.env.example` | Nur Beispieldatei; tatsächliche `.env` eines Deployments nicht geprüft |
| Secrets | Leere Variablen mit Datei-/Secrets-Manager-Hinweis | Kein Secrets-Manager angebunden; keine Produktivwerte geprüft |
| Backup | `SOC_BACKUP_*` im Beispiel deaktiviert bzw. leer; Modul und Tests vorhanden | Isolierte Backup-/Restore-Tests bestanden; kein Offsite-Ziel, keine RPO/RTO-Messung im Betrieb |
| Produktivdatenbank | Nicht verändert | Kein Schreibzugriff, kein Restore, keine Migration durch diese Phase |
| Deployment | Kein Deployment, kein Push in Produktion | Feature-Branch lokal; PR/Commit-Management außerhalb dieser Einstufung |

## Was tatsächlich geprüft wurde

- `docker compose config --quiet` → Exit 0, keine Ausgabe.
- `sudo -n docker build --progress=plain -t securityops-soc:p33 .` → Exit 0;
  Basis-Image-Digest, pip-Pin und finaler Manifest-Digest im Log
  (`/tmp/opencode/p33-docker-build-final.log`).
- Echter Container-Start: `/api/health/live` → `{"status":"ok"}`,
  `/api/health/ready` → `{"status":"ready","integrity":"ok"}`,
  `docker inspect` → `running healthy 10001:10001`, HSTS über HTTP nicht
  gesetzt, CSP ohne `127.0.0.1`-Festverdrahtung.
- Gezielte P33-Tests: Backup `7 passed`, Datenbank `7 passed`, Deployment
  `8 passed` (jeweils 1 umgebungsbedingte Starlette-Warnung, keine Skips/xfails).
- Vollständige Suite mit isoliertem `SOC_DATA_DIR`: exaktes Ergebnis siehe
  `P33_FINAL_REPORT.md`.
- Der einzige Warning ist eine Deprecation-Warnung des installierten
  Starlette-Testclient (`httpx` statt `httpx2`) und kein Fehlschlag.

Diese Resultate belegen Syntax, deklarierte Härtungswerte, Image-Erzeugung und
das Verhalten der integrierten Middleware im TestClient. Sie belegen
**keinen** Produktivbetrieb.

## Nächste Schritte (nicht in dieser Phase ausgeführt)

1. Basis-Image-Digest gegen eine vertrauenswürdige Signatur-/Provenance-Quelle
   prüfen und das Image nach Freigabe in eine Registry pushen.
2. Ressourcenlimits unter Last messen (`768M`, `1.0` CPU, `pids_limit 256`
   sind weiterhin nur Deklarationen); Dauerbetrieb und Neustartverhalten
   prüfen.
3. TLS-Zertifikat und nginx-Konfiguration auf einem Testsystem bereitstellen;
   `nginx -t`, HTTPS-Redirect, HSTS, WebSocket und Forwarded-Header prüfen.
   `SOC_TRUSTED_PROXY_HOSTS` auf die tatsächliche Proxy-IP setzen.
4. Backups und Restore in einer isolierten Umgebung üben, danach
   `SOC_BACKUP_ENABLED` bewusst setzen und RPO/RTO nur mit Messwerten
   dokumentieren.
5. Erst nach 1–4 und einem dokumentierten Freigabeprozess über eine
   Produktivfreigabe entscheiden.
