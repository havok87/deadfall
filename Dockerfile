FROM node:22.23.4-slim AS frontend

WORKDIR /frontend
COPY web/package.json web/package-lock.json* ./
RUN npm ci --ignore-scripts
COPY web/ .
RUN npm run build:static

FROM python:3.12-slim AS base

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl git jq \
    && rm -rf /var/lib/apt/lists/*

COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /bin/

WORKDIR /app

COPY pyproject.toml uv.lock hatch_build.py ./
RUN uv sync --frozen --no-dev --extra otel --no-install-project

COPY deadfall/ deadfall/
COPY skills/ skills/
COPY wordlists/ wordlists/
COPY scripts/poc/ scripts/poc/
COPY --from=frontend /frontend/out web/out/
RUN uv sync --frozen --no-dev --extra otel --no-editable

FROM base AS runtime

ENV DEADFALL_WORDLISTS_DIR=/app/wordlists

RUN adduser --disabled-password --gecos "" deadfall \
    && mkdir -p /app/data \
    && chown -R deadfall:deadfall /app/data /app/skills /app/wordlists
USER deadfall

EXPOSE 8787 8788

ENTRYPOINT ["/app/.venv/bin/python", "-m", "deadfall", "--addr", "0.0.0.0:8787"]
