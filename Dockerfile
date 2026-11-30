# SecurityOps SOC – Laufzeit-Image (P33)
# Hinweis: In dieser Arbeitsrunde wurde KEIN Image-Build ausgeführt und kein
# Basis-Image-Digest verifiziert. `python:3.11-slim-bookworm` ist als Tag
# angegeben; für eine spätere Produktivfreigabe muss der Digest zentral
# geprüft und das Image gebaut/integritätsgeprüft werden.
FROM python:3.11-slim-bookworm

# Kein Pip-Cache im Image, keine __pycache__-Artefakte, ungepufferte Logs.
# SOC_PORT wird nur vom HEALTHCHECK genutzt; der CMD unten nutzt bewusst
# feste Werte in Exec-Form (kein Shell-Wrapper).
ENV PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SOC_DATA_DIR=/app/data \
    SOC_HOST=0.0.0.0 \
    SOC_PORT=8443

WORKDIR /app

# Nur die für Healthcheck (curl) und die virtuelle Umgebung nötigen Pakete.
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && python -m venv /opt/venv

ENV PATH="/opt/venv/bin:$PATH"

COPY requirements.txt ./
# pip 24.0 unterstützt Python 3.11; die Installation wurde hier NICHT
# ausgeführt (kein Netzwerkzugriff, kein Build). Falls die zentrale
# Installation scheitert, ist die Pinning-Version zu entfernen und der
# Befund zu dokumentieren.
RUN python -m pip install --no-cache-dir --upgrade pip==24.0 \
    && python -m pip install --no-cache-dir -r requirements.txt

COPY soc ./soc
COPY static ./static

# Fester, nicht interaktiver Benutzer; keine Root-Rechte zur Laufzeit.
RUN groupadd --gid 10001 socuser \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin socuser \
    && mkdir -p /app/data /tmp /run \
    && chown -R 10001:10001 /app/data /tmp /run \
    && chmod 0700 /app/data \
    && chmod 1777 /tmp \
    && chmod 0755 /run

USER 10001:10001
VOLUME ["/app/data"]
EXPOSE 8443

# Der Readiness-Endpunkt wird von einer anderen Arbeitsrunde ergänzt; dieser
# Healthcheck ist daher erst nach Integration dieses Endpunkts aussagekräftig.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -fsS "http://127.0.0.1:${SOC_PORT}/api/health/ready" || exit 1

CMD ["python", "-m", "uvicorn", "soc.app:app", "--host", "0.0.0.0", "--port", "8443", "--log-level", "info"]
