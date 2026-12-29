FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PORT=8080

WORKDIR /app

# Create non-root user for Cloud Run security hygiene
RUN groupadd --system appuser && useradd --system --gid appuser appuser

COPY pyproject.toml README.md ./
COPY waf_migration_agent ./waf_migration_agent

RUN pip install --upgrade pip && pip install .

USER appuser

EXPOSE 8080

# Launch ADK API server pointing at the root agent package
CMD ["sh", "-c", "adk api_server --host 0.0.0.0 --port ${PORT} ."]
