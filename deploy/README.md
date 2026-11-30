# P33 – Reverse Proxy (nginx), Beispiel und Grenzen

**Stand:** 2026-11-30 · **Branch:** `feature/p33-production-hardening-enterprise-readiness`

## Was diese Dateien leisten

`nginx.conf` ist ein **Beispiel**. Es terminiert TLS auf Port 443, leitet HTTP
auf Port 80 mit 301 auf HTTPS um, setzt HSTS nur in der HTTPS-Sektion und
reicht `Host`, `X-Real-IP`, `X-Forwarded-For`, `X-Forwarded-Proto` sowie
`X-Forwarded-Host` an die Anwendung weiter. Ein `map` auf `$http_upgrade`
ermöglicht WebSocket-Upgrades; `proxy_read_timeout`/`proxy_send_timeout`
stehen auf 3600 Sekunden. `client_max_body_size` ist auf 1 MiB begrenzt.

Der Upstream heißt `soc_backend` und ist in der Datei mit
`127.0.0.1:8443` **nur als lokales Beispiel** definiert. Für externe
Deployments ist dieser `server`-Eintrag auf die tatsächliche Adresse
anzupassen; `proxy_pass http://soc_backend;` bleibt unverändert.
`server_name _;` ist ebenfalls ein Platzhalter.

## Was ausdrücklich NICHT passiert ist

- Die Konfiguration ist **nicht automatisch aktiviert** und wurde nicht in
  einen nginx-Prozess geladen. Dieses Repo installiert keinen nginx.
- Das Image führt **keine TLS-Terminierung** durch. Container-intern läuft
  Uvicorn auf HTTP; TLS endet im Proxy.
- Es liegen **keine echten Zertifikate** vor. Die Pfade
  `/etc/nginx/tls/server.crt` und `/etc/nginx/tls/server.key` sind Beispiele.
- Es wurde **kein Produktiv-Deployment** und keine Laufzeitprüfung gegen
  einen echten Proxy durchgeführt; damit ist keine Produktivfreigabe
  verbunden.

## Manuelle Schritte für eine spätere, nicht hier ausgeführte Aktivierung

1. `nginx.conf` auf den Zielhost kopieren, `server_name` und den
   `upstream`-Server anpassen.
2. Zertifikat und Schlüssel separat bereitstellen und die beiden
   `ssl_*`-Pfade setzen.
3. In der Umgebung des SOC `SOC_TRUSTED_PROXY_HOSTS` auf die IP des nginx
   setzen (beim lokalen Beispiel `127.0.0.1`). Ohne Eintrag ignoriert
   `soc/proxy.py` alle Forwarded-Header.
4. `SOC_FORCE_HTTPS=1` und `SOC_SECURE_COOKIES=auto` setzen; optional
   `SOC_PUBLIC_ORIGIN` und `SOC_CSP_CONNECT_SOURCES` befüllen.
5. Konfiguration mit `nginx -t` prüfen und erst danach bewusst laden.

`SOC_DEMO_ALLOWED` bleibt in `.env.example` auf `0`. Secrets werden dort
leer gelassen und bei Bedarf aus Dateien unter `SOC_DATA_DIR` oder einem
Secrets-Manager bezogen; nginx speichert keine Zugangsdaten.
