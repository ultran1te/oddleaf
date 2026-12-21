# Stage 1: Build Oddleaf Console (Vite + React + locally bundled @fontsource .woff2 fonts)
# Zero Node.js or Vite ever ships in the production runtime image.
FROM node:22-alpine AS console-builder

WORKDIR /console
COPY console/package.json console/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY console/ ./
ARG CONSOLE_MODE=production
RUN npm run build -- --mode "$CONSOLE_MODE"

# Stage 2: Lean ARM64/AMD64-friendly Python 3.13 + uv non-root runtime
FROM ghcr.io/astral-sh/uv:python3.13-bookworm-slim AS runtime

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    ODDLEAF_ALERT_LOG_PATH=/data/alerts.ndjson \
    ODDLEAF_DB_PATH=/data/oddleaf_state.db \
    ODDLEAF_CONSOLE_DIST=/app/console_dist

RUN groupadd -g 65532 oddleaf \
    && useradd -u 65532 -g 65532 -M -s /usr/sbin/nologin oddleaf

WORKDIR /app

# Install Python runtime dependencies first for optimal Docker layer caching
COPY engine/pyproject.toml engine/uv.lock* ./
RUN uv sync --frozen --no-dev --no-install-project

# Copy engine source + pre-built static console bundle (ZERO Node.js in final image)
COPY engine/src ./src
COPY --from=console-builder /console/dist /app/console_dist
RUN uv sync --frozen --no-dev \
    && mkdir -p /data \
    && chown -R 65532:65532 /app /data

USER 65532:65532

EXPOSE 8000

CMD ["/app/.venv/bin/uvicorn", "oddleaf_engine.api:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1", "--no-proxy-headers", "--no-access-log"]
