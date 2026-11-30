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

# Phase 6: Priorisierung, automatische Incidents, Korrelation, SLA und Benachrichtigungen.
INCIDENT_AUTO_CREATE = os.getenv("SOC_INCIDENT_AUTO_CREATE", "1") == "1"
INCIDENT_AUTO_CORRELATE = os.getenv("SOC_INCIDENT_AUTO_CORRELATE", "1") == "1"
INCIDENT_CORRELATION_WINDOW_SECONDS = int(os.getenv("SOC_INCIDENT_CORRELATION_WINDOW", "3600"))
INCIDENT_CORRELATION_MIN_SCORE = float(os.getenv("SOC_INCIDENT_CORRELATION_MIN_SCORE", "60"))
INCIDENT_CORRELATION_MAX_ALERTS = int(os.getenv("SOC_INCIDENT_CORRELATION_MAX_ALERTS", "200"))
INCIDENT_CREATION_COOLDOWN_MINUTES = int(os.getenv("SOC_INCIDENT_CREATION_COOLDOWN", "15"))
PRIORITY_P1_MIN = float(os.getenv("SOC_PRIORITY_P1_MIN", "80"))
PRIORITY_P2_MIN = float(os.getenv("SOC_PRIORITY_P2_MIN", "60"))
PRIORITY_P3_MIN = float(os.getenv("SOC_PRIORITY_P3_MIN", "35"))
# Ein kritisches Asset darf nicht allein wegen niedriger Severity auf P4 fallen.
PRIORITY_CRITICAL_ASSET_FLOOR = float(os.getenv("SOC_PRIORITY_CRITICAL_ASSET_FLOOR", "25"))
SLA_CHECK_INTERVAL_SECONDS = int(os.getenv("SOC_SLA_CHECK_INTERVAL", "60"))
INTELLIGENCE_INTERVAL_SECONDS = int(os.getenv("SOC_INTELLIGENCE_INTERVAL", "900"))
GOVERNANCE_INTERVAL_SECONDS = int(os.getenv("SOC_GOVERNANCE_INTERVAL", "3600"))

# Phase 13: KI ist standardmäßig aus. Beide Schalter (Prozess und Provider)
# müssen aktiv sein, bevor überhaupt eine Anfrage an einen externen Dienst
# gestellt wird. Ohne KI bleibt das SOC vollständig funktionsfähig.
AI_ENABLED = os.getenv("SOC_AI_ENABLED", "0") == "1"
AI_ALLOW_EXTERNAL = os.getenv("SOC_AI_ALLOW_EXTERNAL", "0") == "1"
AI_ALLOW_PRIVATE_HOSTS = os.getenv("SOC_AI_ALLOW_PRIVATE", "0") == "1"
AI_PROVIDER_TIMEOUT_SECONDS = float(os.getenv("SOC_AI_TIMEOUT", "10"))
AI_MAX_TOKENS = int(os.getenv("SOC_AI_MAX_TOKENS", "1024"))
AI_MAX_CONTEXT_CHARS = int(os.getenv("SOC_AI_CONTEXT_CHARS", "12000"))
AI_MAX_RESPONSE_CHARS = int(os.getenv("SOC_AI_RESPONSE_CHARS", "8000"))
AI_TEMPERATURE = float(os.getenv("SOC_AI_TEMPERATURE", "0.2"))
AI_APPROVAL_TTL_MINUTES = int(os.getenv("SOC_AI_APPROVAL_TTL", "30"))
AI_MAX_KNOWLEDGE_CHARS = int(os.getenv("SOC_AI_KNOWLEDGE_CHARS", "20000"))
AI_MAINTENANCE_INTERVAL_SECONDS = int(os.getenv("SOC_AI_MAINTENANCE_INTERVAL", "300"))
SLA_AUTO_ESCALATE = os.getenv("SOC_SLA_AUTO_ESCALATE", "1") == "1"
NOTIFICATION_EMAIL_ENABLED = os.getenv("SOC_NOTIFICATION_EMAIL_ENABLED", "0") == "1"
SMTP_HOST = os.getenv("SOC_SMTP_HOST", "127.0.0.1")
SMTP_PORT = int(os.getenv("SOC_SMTP_PORT", "587"))
SMTP_USER = os.getenv("SOC_SMTP_USER", "")
SMTP_PASSWORD = os.getenv("SOC_SMTP_PASSWORD", "")
SMTP_FROM = os.getenv("SOC_SMTP_FROM", "soc@localhost")
SMTP_USE_TLS = os.getenv("SOC_SMTP_USE_TLS", "1") == "1"
SMTP_STARTTLS = os.getenv("SOC_SMTP_STARTTLS", "1") == "1"
SMTP_TIMEOUT_SECONDS = float(os.getenv("SOC_SMTP_TIMEOUT", "10.0"))
NOTIFICATION_DEDUP_WINDOW_SECONDS = int(os.getenv("SOC_NOTIFICATION_DEDUP_WINDOW", "300"))
NOTIFICATION_MAX_PER_INCIDENT_PER_HOUR = int(os.getenv("SOC_NOTIFICATION_MAX_PER_INCIDENT", "30"))
INCIDENT_REPORT_MAX_ROWS = int(os.getenv("SOC_INCIDENT_REPORT_MAX_ROWS", "5000"))
INCIDENT_TIMELINE_LIMIT = int(os.getenv("SOC_INCIDENT_TIMELINE_LIMIT", "1000"))
SAVED_FILTERS_MAX_PER_VIEW = int(os.getenv("SOC_SAVED_FILTERS_MAX", "20"))

# Phase 14: Command Center und operative Mission-Control-Funktionen.
# Alle Limits begrenzen Antwortgrößen und Live-Streams; es werden keine
# zusätzlichen Hintergrunddienste oder zweiten Datenquellen gestartet.
COMMAND_WALL_MAX_ITEMS = int(os.getenv("SOC_COMMAND_WALL_MAX_ITEMS", "500"))
COMMAND_WALL_DEFAULT_LIMIT = int(os.getenv("SOC_COMMAND_WALL_DEFAULT_LIMIT", "50"))
COMMAND_WALL_STREAM_LIMIT = int(os.getenv("SOC_COMMAND_WALL_STREAM_LIMIT", "100"))
COMMAND_SNAPSHOT_CACHE_SECONDS = int(os.getenv("SOC_COMMAND_SNAPSHOT_CACHE", "3"))
COMMAND_ANALYTICS_MAX_DAYS = int(os.getenv("SOC_COMMAND_ANALYTICS_MAX_DAYS", "90"))
COMMAND_SHIFT_PLAN_MAX_DAYS = int(os.getenv("SOC_COMMAND_SHIFT_PLAN_MAX_DAYS", "90"))

# Phase 15: Quality Assurance, Reliability und Continuous Improvement.
# Der Test Runner führt ausschließlich serverseitig definierte Profile in einem
# temporären SOC_DATA_DIR aus; es gibt keine Freiform-Befehle aus der UI.
QUALITY_SNAPSHOT_CACHE_SECONDS = int(os.getenv("SOC_QUALITY_SNAPSHOT_CACHE", "5"))
QUALITY_ANALYTICS_MAX_DAYS = int(os.getenv("SOC_QUALITY_ANALYTICS_MAX_DAYS", "90"))
QUALITY_DEFAULT_LIMIT = int(os.getenv("SOC_QUALITY_DEFAULT_LIMIT", "100"))
QUALITY_MAX_LIMIT = int(os.getenv("SOC_QUALITY_MAX_LIMIT", "500"))
QUALITY_REPORT_MAX_ROWS = int(os.getenv("SOC_QUALITY_REPORT_MAX_ROWS", "5000"))
QUALITY_TEST_TIMEOUT_SECONDS = int(os.getenv("SOC_QUALITY_TEST_TIMEOUT", "180"))
QUALITY_TEST_MAX_OUTPUT_BYTES = int(os.getenv("SOC_QUALITY_TEST_MAX_OUTPUT", "200000"))
QUALITY_TEST_MAX_PARALLEL = int(os.getenv("SOC_QUALITY_TEST_MAX_PARALLEL", "1"))
QUALITY_TEST_HISTORY_LIMIT = int(os.getenv("SOC_QUALITY_TEST_HISTORY", "100"))

# Phase 20: E-Mail- und Phishing-Analyse arbeitet ausschließlich lokal. Es gibt
# keinen Postfachzugriff, keinen URL-Abruf und keine Ausführung von Anhängen.
EMAIL_MAX_MESSAGE_BYTES = int(os.getenv("SOC_EMAIL_MAX_MESSAGE_BYTES", "262144"))
EMAIL_MAX_BODY_CHARS = int(os.getenv("SOC_EMAIL_MAX_BODY_CHARS", "20000"))
EMAIL_MAX_URLS = int(os.getenv("SOC_EMAIL_MAX_URLS", "100"))
EMAIL_MAX_ATTACHMENTS = int(os.getenv("SOC_EMAIL_MAX_ATTACHMENTS", "50"))
EMAIL_MAX_HEADERS = int(os.getenv("SOC_EMAIL_MAX_HEADERS", "200"))
EMAIL_MAX_REVIEW_ITEMS = int(os.getenv("SOC_EMAIL_MAX_REVIEW", "500"))
EMAIL_MAX_REPORT_ROWS = int(os.getenv("SOC_EMAIL_REPORT_MAX_ROWS", "5000"))
EMAIL_RISK_HIGH = int(os.getenv("SOC_EMAIL_RISK_HIGH", "70"))
EMAIL_URL_FETCH_ENABLED = False
EMAIL_EXTERNAL_INGEST_ENABLED = False
EMAIL_ATTACHMENT_EXECUTION_ENABLED = False

# Phase 21: OpenAPI-Importe sind nicht vertrauenswürdige Daten. Es gibt keinen
# externen Spec-Abruf, keine Ausführung und keine produktive Response-Umsetzung.
WEB_MAX_SPEC_BYTES = int(os.getenv("SOC_WEB_MAX_SPEC_BYTES", "524288"))
WEB_MAX_PATHS = int(os.getenv("SOC_WEB_MAX_PATHS", "500"))
WEB_MAX_ENDPOINTS = int(os.getenv("SOC_WEB_MAX_ENDPOINTS", "1000"))
WEB_MAX_PARAMS = int(os.getenv("SOC_WEB_MAX_PARAMS", "5000"))
WEB_MAX_SECRETS = int(os.getenv("SOC_WEB_MAX_SECRETS", "500"))
WEB_MAX_REVIEW_ITEMS = int(os.getenv("SOC_WEB_MAX_REVIEW", "500"))
WEB_MAX_REPORT_ROWS = int(os.getenv("SOC_WEB_REPORT_MAX_ROWS", "5000"))
WEB_RISK_HIGH = int(os.getenv("SOC_WEB_RISK_HIGH", "70"))
WEB_REQUIRED_APPROVALS = 2
WEB_URL_FETCH_ENABLED = False
WEB_ACTIVE_SCANNING_ENABLED = False
WEB_PRODUCTIVE_RESPONSE_ENABLED = False

# Phase 22: Cloud-Inventare sind nicht vertrauenswürdige lokale Importe. Connectoren
# werden nur vorbereitet und bleiben unverifiziert; es gibt keine Cloud-API-Aufrufe.
CLOUD_MAX_DOC_BYTES = int(os.getenv("SOC_CLOUD_MAX_DOC_BYTES", "524288"))
CLOUD_MAX_RESOURCES = int(os.getenv("SOC_CLOUD_MAX_RESOURCES", "1000"))
CLOUD_MAX_IDENTITIES = int(os.getenv("SOC_CLOUD_MAX_IDENTITIES", "500"))
CLOUD_MAX_PERMISSIONS = int(os.getenv("SOC_CLOUD_MAX_PERMISSIONS", "2000"))
CLOUD_MAX_SECRETS = int(os.getenv("SOC_CLOUD_MAX_SECRETS", "500"))
CLOUD_MAX_REVIEW_ITEMS = int(os.getenv("SOC_CLOUD_MAX_REVIEW", "500"))
CLOUD_MAX_REPORT_ROWS = int(os.getenv("SOC_CLOUD_REPORT_MAX_ROWS", "5000"))
CLOUD_RISK_HIGH = int(os.getenv("SOC_CLOUD_RISK_HIGH", "70"))
CLOUD_MAX_CONTAINERS = int(os.getenv("SOC_CLOUD_MAX_CONTAINERS", "2000"))
CLOUD_MAX_K8S_RESOURCES = int(os.getenv("SOC_CLOUD_MAX_K8S_RESOURCES", "2000"))
CLOUD_MAX_ACTIVITY = int(os.getenv("SOC_CLOUD_MAX_ACTIVITY", "2000"))
CLOUD_MAX_TI_INDICATORS = int(os.getenv("SOC_CLOUD_MAX_TI_INDICATORS", "500"))
CLOUD_REQUIRED_APPROVALS = 2
CLOUD_API_FETCH_ENABLED = False
CLOUD_ACTIVE_SCAN_ENABLED = False
CLOUD_PRODUCTIVE_RESPONSE_ENABLED = False
CLOUD_PROVIDERS = ("aws", "azure", "gcp")

# Phase 24: Data Security / DLP. Auch hier sind Importe ausschließlich lokale,
# nicht vertrauenswürdige Dokumente. Es gibt keinen Fetch, kein aktives Scannen,
# keine Inhaltsüberwachung und keine produktive Blockierung.
DATA_MAX_DOC_BYTES = int(os.getenv("SOC_DATA_MAX_DOC_BYTES", "524288"))
DATA_MAX_ASSETS = int(os.getenv("SOC_DATA_MAX_ASSETS", "1000"))
DATA_MAX_ACCESS_EVENTS = int(os.getenv("SOC_DATA_MAX_ACCESS_EVENTS", "2000"))
DATA_MAX_TRANSFER_EVENTS = int(os.getenv("SOC_DATA_MAX_TRANSFER_EVENTS", "2000"))
DATA_MAX_FINDINGS = int(os.getenv("SOC_DATA_MAX_FINDINGS", "2000"))
DATA_MAX_REPORT_ROWS = int(os.getenv("SOC_DATA_REPORT_MAX_ROWS", "5000"))
DATA_MAX_INLINE_CHARS = int(os.getenv("SOC_DATA_INLINE_CHARS", "512"))
DATA_RISK_HIGH = int(os.getenv("SOC_DATA_RISK_HIGH", "70"))
DATA_REQUIRED_APPROVALS = 2
DATA_DISCOVERY_FETCH_ENABLED = False
DATA_DISCOVERY_SCAN_ENABLED = False
DATA_RESPONSE_PRODUCTION_ENABLED = False
DATA_AI_EXTERNAL_ENABLED = False
DATA_CONNECTOR_KINDS = ("endpoint", "filesystem", "email", "cloud_storage", "database", "web", "network")

# Phase 25: Business Continuity / Disaster Recovery / Krisenmanagement.
# Alle Eingaben sind lokale, nicht vertrauenswürdige Dokumente. Es gibt keinen
# Fetch, keine produktive Wiederherstellung, keine Backup-Mutation, keine externe
# Kommunikation und keine externe KI.
BC_MAX_DOC_BYTES = int(os.getenv("SOC_BC_MAX_DOC_BYTES", "524288"))
BC_MAX_PROCESSES = int(os.getenv("SOC_BC_MAX_PROCESSES", "500"))
BC_MAX_DEPENDENCIES = int(os.getenv("SOC_BC_MAX_DEPENDENCIES", "2000"))
BC_MAX_TASKS = int(os.getenv("SOC_BC_MAX_TASKS", "2000"))
BC_MAX_REPORT_ROWS = int(os.getenv("SOC_BC_REPORT_MAX_ROWS", "5000"))
BC_MAX_INLINE_CHARS = int(os.getenv("SOC_BC_INLINE_CHARS", "512"))
BC_RTO_WARN_RATIO = float(os.getenv("SOC_BC_RTO_WARN_RATIO", "0.8"))
BC_REQUIRED_APPROVALS = 2
BC_DISCOVERY_FETCH_ENABLED = False
BC_RESTORE_PRODUCTION_ENABLED = False
BC_BACKUP_MUTATION_ENABLED = False
BC_COMMUNICATION_EXTERNAL_ENABLED = False
BC_AI_EXTERNAL_ENABLED = False
BC_CONNECTOR_KINDS = ("backup", "email", "sms", "teams", "slack", "webhook",
                      "cloud", "identity", "network")

# Phase 26: Security Awareness & Human Risk. Keine externen Provider, keine
# produktiven Aktionen, keine echten Zugangsdaten, keine externe Kommunikation.
AWARENESS_EXTERNAL_COMMS_ENABLED = False
AWARENESS_PHISHING_SEND_ENABLED = False
AWARENESS_REAL_CREDENTIAL_COLLECTION_ENABLED = False
AWARENESS_EXTERNAL_AI_ENABLED = False
AWARENESS_HR_FEED_ENABLED = False
AWARENESS_AUTO_ENROLL_ENABLED = False
AWARENESS_REQUIRED_APPROVALS = 2
AWARENESS_MAX_DOC_BYTES = int(os.getenv("SOC_AWARENESS_MAX_DOC_BYTES", "524288"))
AWARENESS_MAX_EMPLOYEES = int(os.getenv("SOC_AWARENESS_MAX_EMPLOYEES", "5000"))
AWARENESS_MAX_CAMPAIGNS = int(os.getenv("SOC_AWARENESS_MAX_CAMPAIGNS", "500"))
AWARENESS_MAX_REPORT_ROWS = int(os.getenv("SOC_AWARENESS_REPORT_MAX_ROWS", "5000"))
AWARENESS_MAX_INLINE_CHARS = int(os.getenv("SOC_AWARENESS_INLINE_CHARS", "512"))
AWARENESS_RISK_WARN_RATIO = float(os.getenv("SOC_AWARENESS_RISK_WARN_RATIO", "0.8"))
AWARENESS_CONNECTOR_KINDS = ("hr", "lms", "mail", "phishing", "identity", "ai")

# Phase 27: Vulnerability Remediation & Patch Operations. Keine externen Tickets,
# keine echte Bereitstellung, keine externe Kommunikation, keine externe KI,
# keine automatische Terminierung und keine Asset-Inventar-Synchronisation.
PATCH_EXTERNAL_TICKET_ENABLED = False
PATCH_DEPLOYMENT_EXECUTION_ENABLED = False
PATCH_EXTERNAL_NOTIFICATIONS_ENABLED = False
PATCH_EXTERNAL_AI_ENABLED = False
PATCH_AUTO_SCHEDULE_ENABLED = False
PATCH_ASSET_INVENTORY_SYNC_ENABLED = False
PATCH_REQUIRED_APPROVALS = 2
PATCH_MAX_DOC_BYTES = int(os.getenv("SOC_PATCH_MAX_DOC_BYTES", "524288"))
PATCH_MAX_FINDINGS = int(os.getenv("SOC_PATCH_MAX_FINDINGS", "2000"))
PATCH_MAX_RUNS = int(os.getenv("SOC_PATCH_MAX_RUNS", "500"))
PATCH_MAX_REPORT_ROWS = int(os.getenv("SOC_PATCH_REPORT_MAX_ROWS", "5000"))
PATCH_MAX_INLINE_CHARS = int(os.getenv("SOC_PATCH_INLINE_CHARS", "512"))
PATCH_RISK_WARN_RATIO = float(os.getenv("SOC_PATCH_RISK_WARN_RATIO", "0.8"))
PATCH_CONNECTOR_KINDS = ("ticketing", "asset", "patch_source", "identity",
                         "notification", "ai")

# Phase 30: SOC Metrics, Performance & Executive Intelligence. P30 aggregiert nur
# lokal vorhandene SOC-Daten. Externe Feeds, KI, Kosten-, HR-Feeds, automatische
# Veröffentlichung und externer Versand sind hart deaktiviert.
SECMETRICS_EXTERNAL_FEED_ENABLED = False
SECMETRICS_EXTERNAL_AI_ENABLED = False
SECMETRICS_EXTERNAL_COST_FEED_ENABLED = False
SECMETRICS_HR_FEED_ENABLED = False
SECMETRICS_AUTO_PUBLISH_ENABLED = False
SECMETRICS_EXTERNAL_NOTIFICATIONS_ENABLED = False
SECMETRICS_REQUIRED_APPROVALS = 2
SECMETRICS_MAX_DOC_BYTES = int(os.getenv("SOC_SECMETRICS_MAX_DOC_BYTES", "524288"))
SECMETRICS_MAX_ITEMS = int(os.getenv("SOC_SECMETRICS_MAX_ITEMS", "500"))
SECMETRICS_MAX_REPORT_ROWS = int(os.getenv("SOC_SECMETRICS_REPORT_MAX_ROWS", "5000"))
SECMETRICS_MAX_INLINE_CHARS = int(os.getenv("SOC_SECMETRICS_INLINE_CHARS", "512"))
SECMETRICS_TREND_WINDOW_DAYS = int(os.getenv("SOC_SECMETRICS_TREND_WINDOW_DAYS", "30"))
SECMETRICS_FORECAST_DAYS = int(os.getenv("SOC_SECMETRICS_FORECAST_DAYS", "30"))
SECMETRICS_CONNECTOR_KINDS = ("source", "cost", "hr", "ai", "notification", "executive")

# Phase 31: Global Threat Intelligence & Geopolitical Risk. P31 referenziert
# ausschließlich lokal vorhandene Daten aus P7 (System of Record für IOCs,
# Actors, Campaigns, MITRE und Feeds) und P8 (Owner von Vulnerabilities/Assets).
# Externe Feeds, Live-Collection, externe KI, externe Benachrichtigungen und
# automatische Attribution sind hart deaktiviert – auch per Environment.
GTINTEL_EXTERNAL_FEED_ENABLED = False
GTINTEL_CONNECTOR_VERIFICATION_ENABLED = False
GTINTEL_EXTERNAL_AI_ENABLED = False
GTINTEL_EXTERNAL_NOTIFICATIONS_ENABLED = False
GTINTEL_LIVE_COLLECTION_ENABLED = False
GTINTEL_AUTO_ATTRIBUTION_ENABLED = False
GTINTEL_REQUIRED_APPROVALS = 2
GTINTEL_MAX_DOC_BYTES = int(os.getenv("SOC_GTINTEL_MAX_DOC_BYTES", "524288"))
GTINTEL_MAX_ITEMS = int(os.getenv("SOC_GTINTEL_MAX_ITEMS", "500"))
GTINTEL_MAX_REPORT_ROWS = int(os.getenv("SOC_GTINTEL_REPORT_MAX_ROWS", "5000"))
GTINTEL_MAX_INLINE_CHARS = int(os.getenv("SOC_GTINTEL_INLINE_CHARS", "512"))
GTINTEL_TREND_WINDOW_DAYS = int(os.getenv("SOC_GTINTEL_TREND_WINDOW_DAYS", "30"))
GTINTEL_CONNECTOR_KINDS = ("source", "feed", "ti", "actor", "campaign", "geo",
                           "ai", "notification", "executive")

# P28: Security Architecture Center. P28 referenziert bestehende Module nur
# über UIDs. Externe Feeds, Connectoren-Verifikation, externe KI, Live-
# Discovery, automatische Architekturänderungen und automatische Sanktionen
# sind hart deaktiviert – auch per Environment nicht aktivierbar.
ARCHSEC_EXTERNAL_FEED_ENABLED = False
ARCHSEC_CONNECTOR_VERIFICATION_ENABLED = False
ARCHSEC_EXTERNAL_AI_ENABLED = False
ARCHSEC_LIVE_DISCOVERY_ENABLED = False
ARCHSEC_AUTO_CHANGE_ENABLED = False
ARCHSEC_AUTO_SANCTION_ENABLED = False
ARCHSEC_MAX_DOC_BYTES = int(os.getenv("SOC_ARCHSEC_MAX_DOC_BYTES", "524288"))
ARCHSEC_MAX_ITEMS = int(os.getenv("SOC_ARCHSEC_MAX_ITEMS", "500"))
ARCHSEC_MAX_REPORT_ROWS = int(os.getenv("SOC_ARCHSEC_REPORT_MAX_ROWS", "5000"))
ARCHSEC_MAX_INLINE_CHARS = int(os.getenv("SOC_ARCHSEC_INLINE_CHARS", "512"))
ARCHSEC_TREND_WINDOW_DAYS = int(os.getenv("SOC_ARCHSEC_TREND_WINDOW_DAYS", "30"))
ARCHSEC_CONNECTOR_KINDS = ("source", "reference", "document", "review", "evidence",
                           "notification", "executive")
# Phase 23: Network Intelligence & Network Security Operations. Lokale,
# deterministische Auswertung. Keine externen Scans/Feeds, keine automatische
# Firewall-Änderung, keine externe KI, keine externen Benachrichtigungen.
NETINTEL_EXTERNAL_SCAN_ENABLED = False
NETINTEL_EXTERNAL_FEED_ENABLED = False
NETINTEL_EXTERNAL_AI_ENABLED = False
NETINTEL_AUTO_FIREWALL_APPLY_ENABLED = False
NETINTEL_EXTERNAL_NOTIFICATIONS_ENABLED = False
NETINTEL_AUTO_RESPONSE_ENABLED = False
NETINTEL_REQUIRED_APPROVALS = 2
NETINTEL_MAX_DOC_BYTES = int(os.getenv("SOC_NETINTEL_MAX_DOC_BYTES", "524288"))
NETINTEL_MAX_ITEMS = int(os.getenv("SOC_NETINTEL_MAX_ITEMS", "500"))
NETINTEL_MAX_REPORT_ROWS = int(os.getenv("SOC_NETINTEL_REPORT_MAX_ROWS", "5000"))
NETINTEL_MAX_INLINE_CHARS = int(os.getenv("SOC_NETINTEL_INLINE_CHARS", "512"))
NETINTEL_SCAN_WINDOW_MINUTES = int(os.getenv("SOC_NETINTEL_SCAN_WINDOW_MINUTES", "10"))
NETINTEL_BRUTEFORCE_THRESHOLD = int(os.getenv("SOC_NETINTEL_BRUTEFORCE_THRESHOLD", "5"))
NETINTEL_DNS_TUNNEL_ENTROPY = float(os.getenv("SOC_NETINTEL_DNS_TUNNEL_ENTROPY", "3.5"))
NETINTEL_DATAFLOW_BYTES_THRESHOLD = int(os.getenv("SOC_NETINTEL_DATAFLOW_BYTES_THRESHOLD", "1000000"))
NETINTEL_LATERAL_THRESHOLD = int(os.getenv("SOC_NETINTEL_LATERAL_THRESHOLD", "8"))
NETINTEL_CONNECTOR_KINDS = ("nms", "firewall", "dns", "proxy", "netflow", "siem", "ticket")

# P29: Supply Chain Risk Center. P29 referenziert fremde Module nur über UIDs.
# Externe Feeds, Signaturprüfung, Provenance-Verifikation, automatische
# Sanktionen, automatische Patch-Empfehlung und ausgehender Netzwerkzugriff
# sind hart deaktiviert – auch per Environment nicht aktivierbar.
SUPPLY_EXTERNAL_FEED_ENABLED = False
SUPPLY_SIGNATURE_VERIFICATION_ENABLED = False
SUPPLY_PROVENANCE_VERIFICATION_ENABLED = False
SUPPLY_AUTO_SANCTION_ENABLED = False
SUPPLY_AUTO_PATCH_RECOMMENDATION_ENABLED = False
SUPPLY_OUTBOUND_NETWORK_ENABLED = False
SUPPLY_MAX_DOC_BYTES = int(os.getenv("SOC_SUPPLY_MAX_DOC_BYTES", "524288"))
SUPPLY_MAX_ITEMS = int(os.getenv("SOC_SUPPLY_MAX_ITEMS", "500"))
SUPPLY_MAX_REPORT_ROWS = int(os.getenv("SOC_SUPPLY_REPORT_MAX_ROWS", "5000"))
SUPPLY_MAX_INLINE_CHARS = int(os.getenv("SOC_SUPPLY_INLINE_CHARS", "512"))
SUPPLY_TREND_WINDOW_DAYS = int(os.getenv("SOC_SUPPLY_TREND_WINDOW_DAYS", "30"))
SUPPLY_CONNECTOR_KINDS = ("reference", "document", "supplier", "artifact", "declaration",
                          "notification", "executive")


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

# Phase 16: Cyber Range – harmlose, reproduzierbare Simulationen.
RANGE_EGRESS_ALLOWED = False
RANGE_DESTRUCTIVE_ACTIONS_ALLOWED = False
RANGE_SIMULATED_ONLY = True
RANGE_MAX_EVENTS_PER_RUN = int(os.getenv("SOC_RANGE_MAX_EVENTS", "200"))
RANGE_MAX_PARALLEL_RUNS = int(os.getenv("SOC_RANGE_MAX_PARALLEL", "2"))
RANGE_RETENTION_DAYS = int(os.getenv("SOC_RANGE_RETENTION_DAYS", "30"))
RANGE_NAMESPACE_PREFIX = "PHASE16-RANGE"
RANGE_TEST_NETWORKS = ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")

# Phase 17: Digital Forensics – keine Dateiablage ohne Nachvollziehbarkeit.
FORENSICS_DIR = DATA_DIR / "forensics"
FORENSICS_DIR.mkdir(parents=True, exist_ok=True)
FORENSICS_MAX_UPLOAD_BYTES = int(os.getenv("SOC_FORENSICS_MAX_UPLOAD_BYTES", str(5 * 1024 * 1024)))
FORENSICS_MAX_EVIDENCE_PER_CASE = int(os.getenv("SOC_FORENSICS_MAX_EVIDENCE", "500"))
FORENSICS_HASH_ALGORITHM = "sha-256"
FORENSICS_ALLOWED_EXTENSIONS = (".txt", ".log", ".json", ".csv", ".xml", ".eml", ".pdf",
                               ".png", ".jpg", ".jpeg", ".zip", ".bin")

# Phase 18: Asset Intelligence / CMDB / EASM – keine ausgehenden Scans.
ASSET_OUTBOUND_ALLOWED = False
ASSET_MAX_IMPORT_RECORDS = int(os.getenv("SOC_ASSET_MAX_IMPORT", "500"))
ASSET_MAX_CI = int(os.getenv("SOC_ASSET_MAX_CI", "10000"))

# Phase 19: Identity Intelligence – keine Änderungen an Konten, MFA oder Rechten.
IDENTITY_ALLOW_ACCOUNT_CHANGES = False
IDENTITY_MAX_REVIEW_ITEMS = int(os.getenv("SOC_IDENTITY_MAX_REVIEW", "500"))

# P33: Datenbank-Härtung. Default 1 = Migrationen erlaubt, vor init_db()
# vorhandene Datenbanken sichern und bei fehlgeschlagener Integritätsprüfung
# den Start verweigern.
DB_MIGRATION_ENABLED = os.getenv("SOC_DB_MIGRATION_ENABLED", "1") == "1"
DB_BACKUP_BEFORE_INIT = os.getenv("SOC_DB_BACKUP_BEFORE_INIT", "1") == "1"
DB_REQUIRE_INTEGRITY = os.getenv("SOC_DB_REQUIRE_INTEGRITY", "1") == "1"
