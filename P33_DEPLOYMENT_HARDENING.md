# P33 – Deployment-Härtung (Befund und Änderungen)

**Stand:** 2026-11-30 · **Branch:** `feature/p33-production-hardening-enterprise-readiness`
**Basis:** `main` / `54c1f12` · **Sprache:** Deutsch

## 1. Baseline (vor dieser Arbeitsrunde)

| Datei | Baseline |
|---|---|
| `Dockerfile` | `python:3.11-slim`, `USER socuser`, `VOLUME /app/data`, statischer Healthcheck auf `/api/health` |
| `docker-compose.yml` | `restart`, optionales `env_file`, Loopback-Port `127.0.0.1:8443:8443`, Volume `soc-data`; keine caps/security_opt/read_only/user/init/tmpfs/pids_limit/limits/logging/secrets |
| `.env.example` | `SOC_DEMO_ALLOWED=1`, Entwicklerpfad `/home/alexander1981/soc-platform/data` |
| `soc/app.py` | HSTS und CSP hart gesetzt, CSP `connect-src` mit `ws://127.0.0.1:8443 wss://127.0.0.1:8443` |

Diese Baseline wurde vor den Änderungen gelesen. Die zentrale Integration der
Proxy-Härtung in `soc/app.py` erfolgte im Anschluss an die Erstellung dieses
Dokuments durch den Hauptagenten (siehe Abschnitt 7).

## 2. Tatsächlich geänderte/neu angelegte Dateien

- `Dockerfile` (geändert)
- `docker-compose.yml` (geändert)
- `.env.example` (geändert)
- `deploy/nginx.conf` (neu)
- `deploy/README.md` (neu)
- `soc/proxy.py` (neu)
- `tests/test_p33_deployment.py` (neu)
- `P33_DEPLOYMENT_HARDENING.md`, `P33_PRODUCTION_READINESS.md` (neu)

Keine Änderung einer Produktivdatenbank, keine Secrets im Quellcode, keine
Skip/xfail-Markierungen. Der Docker-Build und die Einbindung in `app.py` wurden
im Anschluss ausgeführt und sind in den Abschnitten 7 und 8 dokumentiert.

## 3. Dockerfile im Detail

- Basis `python:3.11-slim-bookworm`. Der tatsächliche Build hat den Tag zum
  Zeitpunkt der Ausführung aufgelöst in
  `@sha256:ef56ae98435cc40d8a27020b0b32a9941515acd5840f0fba34858bb34dd362d1`
  (siehe Abschnitt 8). **Der Digest wurde nachträglich aus dem Build-Log
  übernommen, nicht gegen eine externe Signaturen-/Provenance-Quelle
  verifiziert.**
- `PIP_NO_CACHE_DIR=1`, `PYTHONDONTWRITEBYTECODE=1`, `PYTHONUNBUFFERED=1`.
- Eigener Schritt `python -m pip install --no-cache-dir --upgrade pip==24.0`
  gefolgt von den Requirements. Der Pin wurde im echten Build ausgeführt;
  das Log meldet `Requirement already satisfied: pip==24.0 in
  /opt/venv/lib/python3.11/site-packages (24.0)`. Die anschließende
  Installation aller Requirements endete mit `Successfully installed ...`
  und Exit 0 des Builds.
- apt nur `curl` und `ca-certificates` (Healthcheck/TLS), danach
  `rm -rf /var/lib/apt/lists/*`.
- `groupadd`/`useradd` mit UID/GID 10001, `/app/data` (0700), `/tmp` (1777)
  und `/run` (0755) gehören 10001:10001; `USER 10001:10001` zur Laufzeit.
- `HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3`
  auf `http://127.0.0.1:${SOC_PORT}/api/health/ready`.
- `CMD` in Exec-Form ohne Shell-Wrapper mit festem `--host 0.0.0.0 --port 8443`.
  Ein Portwechsel erfordert eine CMD-Änderung; `SOC_PORT` steuert aktuell den
  Healthcheck.

## 4. docker-compose.yml im Detail

`docker compose config --quiet` wurde ausgeführt: **Exit 0, keine Ausgabe**.
Die gerenderte Konfiguration enthält u. a.:

| Schlüssel | Wert |
|---|---|
| `user` | `10001:10001` |
| `cap_drop` | `ALL` |
| `security_opt` | `no-new-privileges:true` |
| `read_only` | `true` |
| `init` | `true` |
| `tmpfs` | `/tmp:rw,noexec,nosuid,size=64m`, `/run:rw,noexec,nosuid,size=16m` |
| `pids_limit` | `256` |
| `mem_limit` / `cpus` | `768M` / `1.0` |
| `logging` | `json-file`, `max-size=10m`, `max-file=5` |
| `healthcheck` | `curl -fsS http://127.0.0.1:8443/api/health/ready`, 30s/5s/20s/3 |
| `restart` | `unless-stopped` |
| `ports` | `127.0.0.1:8443:8443` (unverändert) |
| `volumes` | `soc-data:/app/data` (unverändert) |
| `env_file` | `.env`, `required: false` (unverändert, optional) |

Es wurden keine externen Dienste, Deployments oder Klartext-Secrets ergänzt.

## 5. .env.example

Wesentliche Werte: `SOC_DEMO_ALLOWED=0`, `SOC_DATA_DIR=/app/data` (portabel),
`SOC_HOST=0.0.0.0` nur als Beispiel mit Hinweis „nur hinter Reverse Proxy“,
`SOC_TRUSTED_PROXY_HOSTS=`, `SOC_PUBLIC_ORIGIN=`, `SOC_FORCE_HTTPS=0`,
`SOC_SECURE_COOKIES=auto`, `SOC_CSP_CONNECT_SOURCES=`.

Secrets bleiben leer: `SOC_JWT_SECRET`, `SOC_FERNET_KEY`,
`SOC_ADMIN_PASSWORD`, `SOC_INGEST_TOKEN`,
`SOC_BACKUP_RESTORE_APPROVAL_TOKEN`. Bei Leerwerten erzeugt die Anwendung
Dateien mit Modus 0600 unter `SOC_DATA_DIR`; Alternative ist ein
Secrets-Manager. Es gibt keinen Standardpasswort-Wert in der Datei.

Backup-Variablen (von `soc/backup.py` tatsächlich gelesen):
`SOC_BACKUP_ENABLED=0`, `SOC_BACKUP_DIR=/app/data/backups`,
`SOC_BACKUP_RETENTION_DAYS=30`, `SOC_BACKUP_ENCRYPTION=1`,
`SOC_BACKUP_OFFSITE_DIR=`, `SOC_BACKUP_AUDIT_LOG=`,
`SOC_BACKUP_RESTORE_PRODUCTION_ENABLED=0`,
`SOC_BACKUP_RESTORE_APPROVAL_TOKEN=`. Die Beispielwerte sind **kein**
Nachweis für angelegte Backups, ein Offsite-Ziel oder einen geübten Restore.

## 6. Reverse Proxy (nur Beispiel)

`deploy/nginx.conf`: HTTP 80 → 301 HTTPS, TLS auf 443, HSTS nur in der
HTTPS-Sektion, `server_name _;`, Platzhalter-Zertifikatspfade ohne echte
Zertifikate, `proxy_pass http://soc_backend;` mit `upstream` lokal als
`127.0.0.1:8443` (nur README/Beispiel, konfigurierbar), Forwarded-Header,
`map`-basiertes WebSocket-Upgrade, `proxy_read_timeout 3600`,
`client_max_body_size 1m`. Die clientseitigen `X-Forwarded-*`-Werte werden
nicht durchgereicht, sondern vom Proxy gesetzt. `deploy/README.md` hält
fest: nicht automatisch aktiviert, keine TLS-Terminierung im Image, kein
Produktiv-Deployment nachgewiesen.

## 7. soc/proxy.py (zentral in app.py eingebunden)

`install_proxy_hardening(app)` ist eine Factory für HTTP-Middleware;
`is_trusted(request, trusted_hosts)` ist exportiert. Das Modul liest env erst
zur Laufzeit und ist ohne env importierbar. Es loggt keine Secrets (gar keine
Log-Ausgaben).

- Vertrauen nur für `request.client.host`, wenn es in
  `SOC_TRUSTED_PROXY_HOSTS` (IPs/CIDRs, kommasepariert; leer = kein Vertrauen)
  enthalten ist. `X-Forwarded-Proto/For/Host` werden sonst verworfen.
- `SOC_FORCE_HTTPS=1`: 307 für GET/HEAD auf HTTPS; für POST und andere
  Methoden 403 ohne Redirect (kein Datenverlust durch Umleitung).
- HSTS nur bei erkanntem HTTPS; über HTTP wird ein vorhandener HSTS-Header
  entfernt.
- CSP behält die Basispolicy von `app.py`, ersetzt aber `connect-src`
  dynamisch mit `'self'` plus `ws://`/`wss://` der Origin und optionalen
  `SOC_CSP_CONNECT_SOURCES`. Keine 127.0.0.1-Verdrahtung.
- `SOC_SECURE_COOKIES=auto/1/0`: vorhandene `Set-Cookie`-Header werden nicht
  neu erzeugt oder überschrieben; bei Bedarf wird nur `; Secure` angehängt.
- `SOC_PUBLIC_ORIGIN` liefert optional den kanonischen Host für Redirect
  und CSP.

**Integrationsstand:** `soc/app.py` importiert jetzt `proxy` und ruft
`proxy.install_proxy_hardening(app)` nach der App-Erzeugung auf. Die bisherige
statische `security_headers`-Middleware mit `ws://127.0.0.1:8443` und
unbedingt gesetztem HSTS wurde entfernt. Damit sind HSTS nur bei HTTPS,
dynamische CSP und `Secure`-Cookies im echten App-Prozess wirksam. Der
Endpunkt `/api/health/ready` stammt aus dem Datenbank-Härtungspaket und ist
inzwischen Teil dieses Arbeitsbaums.

## 8. Tatsächlich ausgeführte Prüfungen

Befehl:

```
PYTHONPATH=. SOC_DATA_DIR=/tmp/opencode/p33-deploy-tests python -m pytest -q tests/test_p33_deployment.py
```

Exaktes Ergebnis der letzten Ausführung:

```
........                                                                 [100%]
=============================== warnings summary ===============================
../.local/lib/python3.11/site-packages/fastapi/testclient.py:1
  /home/alexander1981/.local/lib/python3.11/site-packages/fastapi/testclient.py:1: StarletteDeprecationWarning: Using `httpx` with `starlette.testclient` is deprecated; install `httpx2` instead.
    from starlette.testclient import TestClient as TestClient  # noqa
-- Docs: https://docs.pytest.org/en/stable/how-to/capture-warnings.html
8 passed, 1 warning in 0.42s
```

Die 8 Tests prüfen: Compose-Quiet-Exit und gerenderte Härtungswerte,
Dockerfile-USER/PIP/Healthcheck/Exec-CMD per Regex, Demo-Aus und fehlende
Standard-Secrets in `.env.example`, Import ohne env, vertrauenswürdige
Proxy-Header inkl. HSTS/CSP/Secure-Cookie, ignoriierte Header bei
unvertrauenswürdigem Client, 307/403-Verhalten bei erzwungenem HTTPS sowie
WebSocket-/TLS-/Forwarding-Merkmale in `nginx.conf`.

Zusätzlich: `docker compose config --quiet` → **Exit 0**, keine Ausgabe.

### 8.1 Echter Docker-Build (ausgeführt)

Der Docker-Daemon war ohne `sudo` nicht erreichbar
(`permission denied ... unix:///var/run/docker.sock`), über `sudo -n` jedoch
verfügbar (`docker info`: Client/Buildx keine Fehlermeldung, Buildx `v0.39.1`).
Ausgeführt wurde:

```
sudo -n docker build --progress=plain -t securityops-soc:p33 . > /tmp/opencode/p33-docker-build-final.log 2>&1; echo "BUILD_EXIT=$?"
```

Exakte Nachweise aus dem Log:

| Nachweis | Wert |
|---|---|
| Build-Ergebnis | `BUILD_EXIT=0`, `naming to docker.io/library/securityops-soc:p33 done` (zweiter, finaler Build nach der CSP-Korrektur) |
| Basis-Image (aufgelöst) | `python:3.11-slim-bookworm@sha256:ef56ae98435cc40d8a27020b0b32a9941515acd5840f0fba34858bb34dd362d1` |
| pip-Pin | `Requirement already satisfied: pip==24.0 in /opt/venv/lib/python3.11/site-packages (24.0)` |
| Requirements | `Successfully installed ... fastapi-0.165.0 ... uvicorn-0.55.0 ...` (Schritt `#9 DONE 45.1s`) |
| Laufzeituser | Schritt `#12`: `groupadd --gid 10001 socuser`, `useradd --uid 10001 ...`, `chmod 0700 /app/data` |
| Finaler Image-Manifest-Digest | `sha256:176083e397fd9a79ad796ce73ef16c92141a9db71a2daaabdee8959c8245c2c9` (der erste Build vor der CSP-Korrektur hatte `sha256:c034571d…`) |
| Image | `securityops-soc:p33` (lokal, nicht gepusht) |

Der Build belegt Syntax, Abhängigkeitsinstallation und Image-Erzeugung.

### 8.2 Echter Container-Start (ausgeführt)

Das final gebaute Image wurde mit isoliertem Datenverzeichnis gestartet:

```
sudo -n docker run -d --name soc-p33-smoke -p 127.0.0.1:18443:8443 \
  -e SOC_DATA_DIR=/app/data -e SOC_DEMO_ALLOWED=0 securityops-soc:p33
```

Nachweise:

| Prüfung | Ergebnis |
|---|---|
| `GET /api/health/live` | `{"status":"ok"}` |
| `GET /api/health/ready` | `{"status":"ready","integrity":"ok"}` |
| Docker-Healthcheck | `running healthy 10001:10001` (`docker inspect`) |
| CSP über HTTP | `connect-src 'self' ws://127.0.0.1:18443 wss://127.0.0.1:18443; font-src ...` – aus der angefragten Origin abgeleitet, kein festes `8443`, kein Doppel-Semikolon |
| HSTS über HTTP | nicht gesetzt |
| Basis-Security-Header | `x-content-type-options: nosniff`, `x-frame-options: DENY` |

Der Container wurde nach der Prüfung entfernt (`docker rm -f soc-p33-smoke`).
Damit sind Health-Probe, Laufzeituser und Header-Verhalten im echten Container
verifiziert. **Nicht** verifiziert sind TLS, nginx und ein Deployment.

## 9. Offene Punkte

- Basis-Image-Digest stammt aus dem Build-Log; keine externe Signatur- oder
  Provenance-Prüfung.
- Kein TLS-Zertifikat und keine nginx-Aktivierung; keine Laufzeitprüfung
  gegen einen echten Proxy.
- Kein Deployment, keine Produktivdatenbank-Berührung, keine Produktivfreigabe.
- `soc/proxy.py` ist in `app.py` eingebunden; Header und Health-Probes wurden
  im echten Container geprüft, aber nicht gegen einen echten Reverse Proxy mit
  `X-Forwarded-*`-Headern und TLS.
- Ressourcenlimits und Backup-Konfiguration sind nicht unter Last oder im
  Betrieb validiert.
