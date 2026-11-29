"""Zentrale Konfiguration. Alle Geheimnisse kommen aus Environment oder lokalen Dateien."""
from __future__ import annotations

import os
import secrets
import tempfile
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.getenv("SOC_DATA_DIR", str(BASE_DIR / "data"))).resolve()
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = DATA_DIR / "soc.sqlite3"
SECRET_PATH = DATA_DIR / "jwt.secret"
FERNET_PATH = DATA_DIR / "fernet.key"

HOST = os.getenv("SOC_HOST", "127.0.0.1")
PORT = int(os.getenv("SOC_PORT", "8443"))
JWT_EXPIRE_MINUTES = int(os.getenv("SOC_JWT_EXPIRE_MINUTES", "480"))
RETENTION_DAYS = int(os.getenv("SOC_RETENTION_DAYS", "365"))
SYSLOG_ENABLED = os.getenv("SOC_SYSLOG_ENABLED", "0") == "1"
SYSLOG_HOST = os.getenv("SOC_SYSLOG_HOST", "127.0.0.1")
SYSLOG_PORT = int(os.getenv("SOC_SYSLOG_PORT", "5514"))
WORKER_INTERVAL = float(os.getenv("SOC_WORKER_INTERVAL", "1.0"))
DEMO_ALLOWED = os.getenv("SOC_DEMO_ALLOWED", "1") == "1"

# Phase 4: SIEM-Pipeline-Grenzen. Alle Werte sind bewusst konfigurierbar,
# damit Ingestion und Worker bei Last nicht unbegrenzt Ressourcen verbrauchen.
MAX_PAYLOAD_BYTES = int(os.getenv("SOC_MAX_PAYLOAD_BYTES", "65536"))
MAX_BATCH_SIZE = int(os.getenv("SOC_BATCH_SIZE", "200"))
MAX_QUEUE_DEPTH = int(os.getenv("SOC_MAX_QUEUE_DEPTH", "20000"))
MAX_ATTEMPTS = int(os.getenv("SOC_MAX_ATTEMPTS", "3"))
RETRY_DELAY_SECONDS = int(os.getenv("SOC_RETRY_DELAY_SECONDS", "30"))
RATE_LIMIT_PER_MINUTE = int(os.getenv("SOC_RATE_LIMIT_PER_MINUTE", "600"))
SYSLOG_TCP_ENABLED = os.getenv("SOC_SYSLOG_TCP_ENABLED", "0") == "1"
SYSLOG_TCP_PORT = int(os.getenv("SOC_SYSLOG_TCP_PORT", "5515"))
SYSLOG_TLS_ENABLED = os.getenv("SOC_SYSLOG_TLS_ENABLED", "0") == "1"
SYSLOG_TLS_PORT = int(os.getenv("SOC_SYSLOG_TLS_PORT", "6514"))
SYSLOG_TLS_CERT = os.getenv("SOC_SYSLOG_TLS_CERT", "")
SYSLOG_TLS_KEY = os.getenv("SOC_SYSLOG_TLS_KEY", "")
ENRICHMENT_EXTERNAL_ENABLED = os.getenv("SOC_ENRICH_EXTERNAL", "0") == "1"
ENRICHMENT_TIMEOUT_SECONDS = float(os.getenv("SOC_ENRICH_TIMEOUT", "2.0"))
ENRICHMENT_ALLOWED_HOSTS = tuple(
    host.strip().lower() for host in os.getenv("SOC_ENRICH_HOSTS", "").split(",") if host.strip())
ENRICHMENT_MAX_BYTES = int(os.getenv("SOC_ENRICH_MAX_BYTES", "16384"))
CORRELATION_INTERVAL_SECONDS = int(os.getenv("SOC_CORRELATION_INTERVAL", "60"))

# Phase 5: Live-Ingestion, Collector-Zugangsdaten und externe Datenquellen.
COLLECTOR_TOKEN_TTL_SECONDS = int(os.getenv("SOC_COLLECTOR_TOKEN_TTL", "900"))
COLLECTOR_NONCE_WINDOW_SECONDS = int(os.getenv("SOC_COLLECTOR_NONCE_WINDOW", "300"))
COLLECTOR_RATE_LIMIT_PER_MINUTE = int(os.getenv("SOC_COLLECTOR_RATE_LIMIT", "600"))
WAZUH_ENABLED = os.getenv("SOC_WAZUH_ENABLED", "0") == "1"
WAZUH_SYNC_INTERVAL_SECONDS = int(os.getenv("SOC_WAZUH_SYNC_INTERVAL", "300"))
WAZUH_MAX_EVENTS = int(os.getenv("SOC_WAZUH_MAX_EVENTS", "500"))
WAZUH_TIMEOUT_SECONDS = float(os.getenv("SOC_WAZUH_TIMEOUT", "10.0"))
WAZUH_VERIFY_TLS = os.getenv("SOC_WAZUH_VERIFY_TLS", "1") == "1"
WAZUH_CA_BUNDLE = os.getenv("SOC_WAZUH_CA_BUNDLE", "")
WAZUH_ALLOW_PRIVATE = os.getenv("SOC_WAZUH_ALLOW_PRIVATE", "0") == "1"
HEALTH_CHECK_INTERVAL_SECONDS = int(os.getenv("SOC_HEALTH_CHECK_INTERVAL", "60"))
HEALTH_SOURCE_STALE_SECONDS = int(os.getenv("SOC_HEALTH_SOURCE_STALE", "900"))
HEALTH_COLLECTOR_STALE_SECONDS = int(os.getenv("SOC_HEALTH_COLLECTOR_STALE", "900"))
HEALTH_QUEUE_PRESSURE_PERCENT = float(os.getenv("SOC_HEALTH_QUEUE_PRESSURE", "80"))
HEALTH_LATENCY_MS = float(os.getenv("SOC_HEALTH_LATENCY_MS", "15000"))
HEALTH_ERROR_RATE_PERCENT = float(os.getenv("SOC_HEALTH_ERROR_RATE", "10"))
CERT_EXPIRY_WARN_DAYS = int(os.getenv("SOC_CERT_EXPIRY_WARN_DAYS", "30"))
LIVE_METRICS_PUBLISH_SECONDS = int(os.getenv("SOC_LIVE_METRICS_INTERVAL", "5"))


def _load_or_create(path: Path, factory) -> str:
    if path.exists():
        value = path.read_text().strip()
        if value:
            return value
    value = factory()
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w") as handle:
            handle.write(value)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return value


def jwt_secret() -> str:
    configured = os.getenv("SOC_JWT_SECRET")
    if configured:
        return configured
    return _load_or_create(SECRET_PATH, lambda: secrets.token_urlsafe(48))


def fernet_key() -> str:
    configured = os.getenv("SOC_FERNET_KEY")
    if configured:
        return configured
    from cryptography.fernet import Fernet
    return _load_or_create(FERNET_PATH, lambda: Fernet.generate_key().decode())


INGEST_TOKEN_ENV = "SOC_INGEST_TOKEN"
INGEST_TOKEN_PATH = DATA_DIR / "ingest-token.txt"


def ingest_token() -> str:
    """Gibt das lokale Ingestion-Token zurück und legt es bei Bedarf mit 0600 an."""
    configured = os.getenv(INGEST_TOKEN_ENV, "")
    return configured or _load_or_create(INGEST_TOKEN_PATH, lambda: secrets.token_urlsafe(32))


ADMIN_USER_ENV = "SOC_ADMIN_USER"
ADMIN_PASSWORD_ENV = "SOC_ADMIN_PASSWORD"
ADMIN_EMAIL_ENV = "SOC_ADMIN_EMAIL"
