FROM python:3.12-slim

WORKDIR /app

COPY pyproject.toml README.md ./
COPY guardrail_proxy ./guardrail_proxy
COPY policies ./policies

RUN pip install --no-cache-dir .

ENV GUARDRAIL_DB_PATH=/app/data/guardrail.sqlite3 \
    GUARDRAIL_POLICIES_DIR=/app/policies \
    GUARDRAIL_UPSTREAM=mock \
    PYTHONUNBUFFERED=1

RUN mkdir -p /app/data

EXPOSE 8080

CMD ["guardrail-proxy", "serve", "--host", "0.0.0.0", "--port", "8080"]
