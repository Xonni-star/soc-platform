"""Proxy-Härtung für SecurityOps SOC (P33).

Die Funktionen lesen env-Variablen erst zur Laufzeit; das Modul ist daher
auch ohne gesetzte Variablen importierbar. Es werden keine Secrets geloggt.

WICHTIG: Dieses Modul wird später zentral in ``soc/app.py`` eingebunden.
Solange das nicht geschehen ist, sind die statischen Header dort weiterhin
aktiv (insbesondere die 127.0.0.1-Verdrahtung in ``connect-src``).
"""
from __future__ import annotations

import ipaddress
import os
import re
from collections.abc import Iterable
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from fastapi import FastAPI, Request
from starlette.responses import JSONResponse, RedirectResponse, Response

HSTS_HEADER = "max-age=31536000; includeSubDomains"

_BASE_HEADERS: dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}

_CSP_TAIL = "; font-src 'self'; frame-ancestors 'none'; base-uri 'self'"
_SECURE_ATTR_RE = re.compile(r"(?:^|;)\s*secure(?:\s*=|\s*;|$)", re.IGNORECASE)
_CSP_SOURCE_RE = re.compile(
    r"^(?:https?|wss?)://[A-Za-z0-9._~:/\[\]-]+$"
)


def _env_list(name: str) -> list[str]:
    return [item.strip() for item in os.getenv(name, "").split(",") if item.strip()]


def _networks(hosts: Iterable[str]) -> list[ipaddress._BaseNetwork]:  # type: ignore[name-defined]
    result: list[ipaddress._BaseNetwork] = []  # type: ignore[name-defined]
    for token in hosts:
        try:
            result.append(ipaddress.ip_network(token, strict=False))
        except ValueError:
            # Hostnamen oder ungueltige Angaben werden bewusst nicht vertraut.
            continue
    return result


def _client_ip(request: Request) -> ipaddress._BaseAddress | None:  # type: ignore[name-defined]
    client = request.client
    if client is None or not client.host:
        return None
    try:
        address = ipaddress.ip_address(client.host)
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def is_trusted(request: Request, trusted_hosts: Iterable[str] | str) -> bool:
    """Prüft ``request.client.host`` gegen IPs/CIDRs (keine DNS-Namen)."""
    if isinstance(trusted_hosts, str):
        trusted_hosts = (trusted_hosts,)
    address = _client_ip(request)
    networks = _networks(list(trusted_hosts))
    if address is None or not networks:
        return False
    return any(address in network for network in networks)


def _safe_host(value: str) -> str:
    token = value.strip()
    if not token or len(token) > 255:
        return ""
    if any(char in token for char in " \t\r\n,;/'\"\\@(){}<>"):
        return ""
    return token


def _first_header(request: Request, name: str) -> str:
    return request.headers.get(name, "").split(",", 1)[0].strip()


def _detected_scheme(request: Request, trusted: bool) -> str:
    if trusted:
        forwarded = _first_header(request, "x-forwarded-proto").lower()
        if forwarded in {"http", "https"}:
            return forwarded
    return request.url.scheme.lower() or "http"


def _public_origin_host() -> str:
    """Optional kanonischer Host aus SOC_PUBLIC_ORIGIN (z. B. https://soc.example.test)."""
    raw = os.getenv("SOC_PUBLIC_ORIGIN", "").strip()
    if not raw:
        return ""
    parts = urlsplit(raw)
    if parts.scheme not in {"http", "https"}:
        return ""
    return _safe_host(parts.netloc)


def _detected_host(request: Request, trusted: bool) -> str:
    public = _public_origin_host()
    if public:
        return public
    if trusted:
        forwarded = _safe_host(_first_header(request, "x-forwarded-host"))
        if forwarded:
            return forwarded
    return _safe_host(request.url.netloc)


def _csp_connect_sources(host: str, configured: str) -> list[str]:
    sources: list[str] = ["'self'"]
    if host:
        # Same-Origin-WebSockets, ohne fest verdrahtete Loopback-Adresse.
        sources.extend((f"ws://{host}", f"wss://{host}"))
    for raw in configured.split(","):
        source = raw.strip()
        if not source or source in sources:
            continue
        if source == "'self'":
            continue
        if len(source) <= 255 and _CSP_SOURCE_RE.fullmatch(source):
            sources.append(source)
    return sources


def _build_csp(host: str, configured: str) -> str:
    connect = " ".join(_csp_connect_sources(host, configured))
    return (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline';"
        f" img-src 'self' data: blob:; connect-src {connect}{_CSP_TAIL}"
    )


def _apply_security_headers(response: Response, scheme: str, csp: str) -> None:
    for name, value in _BASE_HEADERS.items():
        response.headers.setdefault(name, value)
    # Überschreiben bewusst: die statische app.py-Policy enthält eine
    # 127.0.0.1-Verdrahtung, die hier nicht gelten soll.
    response.headers["Content-Security-Policy"] = csp
    if scheme == "https":
        response.headers["Strict-Transport-Security"] = HSTS_HEADER
    elif "strict-transport-security" in response.headers:
        # Kein HSTS über HTTP – sonst würde ein Client HTTP dauerhaft auf
        # TLS zwingen, obwohl die Antwort unverschlüsselt war.
        del response.headers["strict-transport-security"]


def _secure_cookies_enabled(scheme: str) -> bool:
    mode = os.getenv("SOC_SECURE_COOKIES", "auto").strip().lower()
    if mode == "1":
        return True
    if mode == "0":
        return False
    return scheme == "https"


def _harden_cookies(response: Response) -> None:
    """Setzt nur das Secure-Attribut vorhandener Set-Cookie-Header."""
    changed = False
    headers: list[tuple[bytes, bytes]] = []
    for key, value in response.raw_headers:
        if key.lower() == b"set-cookie" and not _SECURE_ATTR_RE.search(value.decode("latin-1")):
            headers.append((key, value + b"; Secure"))
            changed = True
        else:
            headers.append((key, value))
    if changed:
        response.raw_headers = headers


def _https_location(request: Request, host: str) -> str:
    parts = urlsplit(str(request.url))
    return urlunsplit(("https", host or parts.netloc, parts.path, parts.query, ""))


def install_proxy_hardening(app: FastAPI) -> FastAPI:
    """Installiert Proxy-Vertrauen, HTTPS-Erzwingung und dynamische Header."""

    @app.middleware("http")
    async def proxy_hardening(request: Request, call_next: Any) -> Response:
        trusted = is_trusted(request, _env_list("SOC_TRUSTED_PROXY_HOSTS"))
        scheme = _detected_scheme(request, trusted)
        host = _detected_host(request, trusted)

        if os.getenv("SOC_FORCE_HTTPS", "0").strip() == "1" and scheme == "http":
            if request.method in {"GET", "HEAD"}:
                response: Response = RedirectResponse(
                    _https_location(request, host), status_code=307)
            else:
                # Kein Redirect für z. B. POST – sonst können Daten verloren
                # gehen oder an die umgeleitete URL gelangen.
                response = JSONResponse(
                    {"detail": "HTTPS erforderlich"}, status_code=403)
        else:
            response = await call_next(request)

        csp = _build_csp(host, os.getenv("SOC_CSP_CONNECT_SOURCES", ""))
        _apply_security_headers(response, scheme, csp)
        if _secure_cookies_enabled(scheme):
            _harden_cookies(response)
        return response

    return app
