"""Isolierte Testumgebung: eigene Datenbank, eigene Secrets, kein Produktivdaten-Zugriff."""
from __future__ import annotations

import os
import tempfile
from pathlib import Path

import pytest

DATA_DIR = Path(tempfile.mkdtemp(prefix="soc-pytest-"))
os.environ["SOC_DATA_DIR"] = str(DATA_DIR)
os.environ["SOC_ADMIN_USER"] = "admin"
os.environ["SOC_ADMIN_PASSWORD"] = "TestAdminPassw0rd!"
os.environ["SOC_JWT_SECRET"] = "pytest-jwt-secret-not-for-production"
os.environ["SOC_DEMO_ALLOWED"] = "1"
os.environ["SOC_SYSLOG_ENABLED"] = "0"
# Phase 13: Tests dürfen niemals stillschweigend externe KI aufrufen.
os.environ.setdefault("SOC_AI_ENABLED", "0")
os.environ.setdefault("SOC_AI_ALLOW_EXTERNAL", "0")
os.environ.setdefault("SOC_AI_ALLOW_PRIVATE", "0")

from fastapi.testclient import TestClient  # noqa: E402

from soc.app import app  # noqa: E402


@pytest.fixture(scope="session")
def client():
    # HTTPS-Basis, damit Secure-Cookies wie im Betrieb mitgesendet werden.
    with TestClient(app, base_url="https://testserver") as test_client:
        yield test_client


@pytest.fixture(scope="session")
def admin_token(client):
    response = client.post("/api/auth/login", json={
        "username": "admin", "password": "TestAdminPassw0rd!"})
    assert response.status_code == 200, response.text
    return response.json()["token"]


@pytest.fixture(scope="session")
def admin_headers(admin_token):
    return {"Authorization": "Bearer " + admin_token}
