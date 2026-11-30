"""P33 – echte Prüfungen für Deployment-Härtung und Proxy-Grenze.

Keine Datei-Existenz- oder HTTP-200-Alleinprüfungen, keine Skips, kein
Netzwerkzugriff und kein Image-Build. Isolierte env-Werte via monkeypatch.
"""
from __future__ import annotations

import importlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from starlette.responses import JSONResponse

import soc.proxy as proxy_module
from soc.proxy import install_proxy_hardening, is_trusted

ROOT = Path(__file__).resolve().parents[1]
PROXY_ENV_KEYS = (
    "SOC_TRUSTED_PROXY_HOSTS",
    "SOC_FORCE_HTTPS",
    "SOC_SECURE_COOKIES",
    "SOC_CSP_CONNECT_SOURCES",
    "SOC_PUBLIC_ORIGIN",
)


@pytest.fixture
def proxy_app(monkeypatch: pytest.MonkeyPatch) -> FastAPI:
    for key in PROXY_ENV_KEYS:
        monkeypatch.delenv(key, raising=False)

    app = FastAPI()

    @app.get("/api/data")
    async def data(request: Request) -> JSONResponse:
        return JSONResponse({
            "scheme": request.url.scheme,
            "client": request.client.host if request.client else "",
        })

    @app.post("/api/data")
    async def post_data() -> JSONResponse:
        return JSONResponse({"written": True})

    @app.get("/api/trust")
    async def trust(request: Request) -> JSONResponse:
        return JSONResponse({
            "trusted": is_trusted(request, os.getenv("SOC_TRUSTED_PROXY_HOSTS", "")),
        })

    @app.get("/api/cookie")
    async def cookie() -> JSONResponse:
        response = JSONResponse({"ok": True})
        response.set_cookie("soc_session", "testvalue", httponly=True, samesite="strict", path="/")
        return response

    @app.get("/api/secure-cookie")
    async def secure_cookie() -> JSONResponse:
        response = JSONResponse({"ok": True})
        response.set_cookie("soc_session", "testvalue", httponly=True, secure=True,
                            samesite="strict", path="/")
        return response

    install_proxy_hardening(app)
    return app


def _compose(*args: str) -> subprocess.CompletedProcess[str]:
    assert shutil.which("docker"), "docker CLI nicht verfügbar – Compose-Prüfung nicht möglich"
    return subprocess.run(
        ["docker", "compose", *args],
        cwd=ROOT, capture_output=True, text=True, timeout=60, check=False,
    )


def test_docker_compose_config_quiet_and_rendered_hardening() -> None:
    quiet = _compose("config", "--quiet")
    assert quiet.returncode == 0, f"stderr={quiet.stderr!r} stdout={quiet.stdout!r}"

    rendered = _compose("config", "--format", "json")
    assert rendered.returncode == 0, f"stderr={rendered.stderr!r}"
    service = json.loads(rendered.stdout)["services"]["soc"]

    assert service["user"] == "10001:10001"
    assert "ALL" in service["cap_drop"]
    assert any("no-new-privileges" in item for item in service["security_opt"])
    assert service["read_only"] is True
    assert service["init"] is True
    assert any(str(item).startswith("/tmp") for item in service["tmpfs"])
    assert any(str(item).startswith("/run") for item in service["tmpfs"])
    assert service["pids_limit"] == 256
    assert "mem_limit" in service and "cpus" in service
    assert service["restart"] == "unless-stopped"
    assert service["logging"]["options"]["max-size"]
    assert service["logging"]["options"]["max-file"]
    assert "/api/health/ready" in str(service["healthcheck"]["test"])
    published = service["ports"][0]
    assert published["host_ip"] == "127.0.0.1"
    assert str(published["published"]) == "8443"
    assert service["volumes"][0]["target"] == "/app/data"


def test_dockerfile_uses_nonroot_user_and_ready_healthcheck() -> None:
    text = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert re.search(r"(?m)^FROM\s+python:3\.11-slim-bookworm\s*$", text)
    assert re.search(r"(?m)^USER\s+10001:10001\s*$", text)
    assert "PIP_NO_CACHE_DIR=1" in text
    assert "PYTHONDONTWRITEBYTECODE=1" in text
    assert re.search(r"pip install[^\n]*pip==24\.0", text)
    assert "rm -rf /var/lib/apt/lists/*" in text
    healthcheck = re.search(r"(?ms)^HEALTHCHECK\b[\s\S]*?api/health/ready", text)
    assert healthcheck is not None
    assert r"${SOC_PORT}/api/health/ready" in healthcheck.group(0)
    assert re.search(r'(?m)^CMD\s+\[', text)
    assert not re.search(r"(?m)^CMD\s+[^\n\[]", text)


def test_env_example_disables_demo_and_contains_no_default_secrets() -> None:
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    values: dict[str, str] = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        values[key.strip()] = value.strip()

    assert values.get("SOC_DEMO_ALLOWED") == "0"
    assert values.get("SOC_DATA_DIR") == "/app/data"
    assert values.get("SOC_FORCE_HTTPS") == "0"
    assert values.get("SOC_SECURE_COOKIES") == "auto"
    assert values.get("SOC_TRUSTED_PROXY_HOSTS") == ""
    assert values.get("SOC_PUBLIC_ORIGIN") == ""
    assert values.get("SOC_CSP_CONNECT_SOURCES") == ""
    assert any(key.startswith("SOC_BACKUP_") for key in values)

    for key in ("SOC_JWT_SECRET", "SOC_FERNET_KEY", "SOC_ADMIN_PASSWORD", "SOC_INGEST_TOKEN",
                "SOC_BACKUP_RESTORE_APPROVAL_TOKEN"):
        assert values.get(key) == "", f"{key} darf keinen Beispielwert enthalten"
    lowered = text.lower()
    for token in ("admin123", "password123", "changeme", "testadminpassw0rd!"):
        assert token not in lowered, f"Standardpasswort gefunden: {token}"


def test_proxy_module_imports_without_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in PROXY_ENV_KEYS:
        monkeypatch.delenv(key, raising=False)
    module = importlib.reload(proxy_module)
    assert callable(module.install_proxy_hardening)
    assert callable(module.is_trusted)


def test_trusted_proxy_sets_https_csp_hsts_and_secure_cookie(
    proxy_app: FastAPI, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SOC_TRUSTED_PROXY_HOSTS", "127.0.0.1")
    monkeypatch.setenv("SOC_FORCE_HTTPS", "0")
    monkeypatch.setenv("SOC_SECURE_COOKIES", "auto")
    monkeypatch.setenv("SOC_CSP_CONNECT_SOURCES", "wss://siem.example.test")
    headers = {
        "X-Forwarded-Proto": "https",
        "X-Forwarded-Host": "soc.example.test",
        "X-Forwarded-For": "203.0.113.9",
    }

    with TestClient(proxy_app, base_url="http://backend.internal",
                    client=("127.0.0.1", 50000), follow_redirects=False) as client:
        response = client.get("/api/data", headers=headers)
        assert response.json()["client"] == "127.0.0.1"
        assert response.headers["strict-transport-security"] == "max-age=31536000; includeSubDomains"
        csp = response.headers["content-security-policy"]
        assert "connect-src 'self' ws://soc.example.test wss://soc.example.test wss://siem.example.test;" in csp
        assert "127.0.0.1:8443" not in csp
        assert client.get("/api/trust", headers=headers).json()["trusted"] is True

        cookie_response = client.get("/api/cookie", headers=headers)
        cookie_header = cookie_response.headers["set-cookie"].lower()
        assert "soc_session=testvalue" in cookie_header
        assert "httponly" in cookie_header and "secure" in cookie_header

        existing = client.get("/api/secure-cookie", headers=headers).headers["set-cookie"]
        assert len(re.findall(r"(?:^|;)\s*secure(?:\s*;|$)", existing, re.IGNORECASE)) == 1


def test_untrusted_proxy_headers_are_ignored(
    proxy_app: FastAPI, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SOC_TRUSTED_PROXY_HOSTS", "10.0.0.0/8")
    monkeypatch.setenv("SOC_FORCE_HTTPS", "0")
    monkeypatch.setenv("SOC_SECURE_COOKIES", "auto")
    monkeypatch.setenv("SOC_CSP_CONNECT_SOURCES", "wss://siem.example.test")
    spoofed = {
        "X-Forwarded-Proto": "https",
        "X-Forwarded-Host": "soc.example.test",
        "X-Forwarded-For": "203.0.113.9",
    }

    with TestClient(proxy_app, base_url="http://backend.internal",
                    follow_redirects=False) as client:
        response = client.get("/api/data", headers=spoofed)
        assert response.status_code == 200
        assert response.json()["scheme"] == "http"
        assert "strict-transport-security" not in response.headers
        csp = response.headers["content-security-policy"]
        assert "soc.example.test" not in csp
        assert "ws://backend.internal" in csp
        assert "wss://siem.example.test" in csp
        assert client.get("/api/trust", headers=spoofed).json()["trusted"] is False
        assert "secure" not in client.get("/api/cookie", headers=spoofed).headers["set-cookie"].lower()


def test_force_https_redirects_get_and_head_but_not_post(
    proxy_app: FastAPI, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SOC_TRUSTED_PROXY_HOSTS", "127.0.0.1")
    monkeypatch.setenv("SOC_FORCE_HTTPS", "1")
    monkeypatch.setenv("SOC_SECURE_COOKIES", "0")
    monkeypatch.setenv("SOC_CSP_CONNECT_SOURCES", "")
    monkeypatch.setenv("SOC_PUBLIC_ORIGIN", "https://soc.example.test")

    with TestClient(proxy_app, base_url="http://backend.internal",
                    client=("127.0.0.1", 50000), follow_redirects=False) as client:
        get_response = client.get("/api/data?x=1")
        assert get_response.status_code == 307
        assert get_response.headers["location"] == "https://soc.example.test/api/data?x=1"
        assert "strict-transport-security" not in get_response.headers
        assert "connect-src 'self' ws://soc.example.test wss://soc.example.test;" in \
            get_response.headers["content-security-policy"]

        assert client.head("/api/data").status_code == 307
        post_response = client.post("/api/data", json={"value": 1})
        assert post_response.status_code == 403
        assert "location" not in post_response.headers


def test_nginx_conf_contains_tls_forwarding_and_websocket_upgrade() -> None:
    text = (ROOT / "deploy" / "nginx.conf").read_text(encoding="utf-8")
    assert re.search(r"(?m)^\s*listen\s+443\s+ssl\s*;", text)
    assert "return 301 https://$host$request_uri" in text
    assert re.search(r"(?m)^\s*server_name\s+_\s*;", text)
    assert "Strict-Transport-Security" in text
    for header in ("Host $host", "X-Real-IP $remote_addr", "X-Forwarded-For $remote_addr",
                   "X-Forwarded-Proto https"):
        assert header in text
    assert re.search(r"(?m)^\s*proxy_pass\s+http://soc_backend\s*;", text)
    assert not re.search(r"proxy_pass[^\n;]*127\.0\.0\.1", text)
    assert "map $http_upgrade $soc_connection_upgrade" in text
    assert re.search(r"(?m)^\s*proxy_set_header\s+Upgrade\s+\$http_upgrade\s*;", text)
    assert re.search(r"(?m)^\s*proxy_set_header\s+Connection\s+\$soc_connection_upgrade\s*;", text)
    assert re.search(r"(?m)^\s*proxy_read_timeout\s+3600\s*;", text)
    assert re.search(r"(?m)^\s*client_max_body_size\s+", text)
