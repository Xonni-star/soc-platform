FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SOC_DATA_DIR=/app/data \
    SOC_HOST=127.0.0.1 \
    SOC_PORT=8443

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/* \
    && python -m venv /opt/venv

ENV PATH="/opt/venv/bin:$PATH"

COPY requirements.txt ./
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

COPY soc ./soc
COPY static ./static

RUN useradd --create-home --uid 10001 socuser \
    && mkdir -p /app/data \
    && chown -R socuser:socuser /app

USER socuser
VOLUME ["/app/data"]
EXPOSE 8443

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:${SOC_PORT}/api/health || exit 1

CMD sh -c 'exec python -m uvicorn soc.app:app --host "${SOC_HOST:-127.0.0.1}" --port "${SOC_PORT:-8443}" --log-level info'
