# SentinelOS backend image (FastAPI API + ARQ worker share this image).
# Build from the repository root:
#   docker build -f backend/Dockerfile -t sentinelos-api .
# Runs as non-root UID/GID 10001. The virtualenv lives at /app/backend/.venv
# and is on PATH for both the API and worker start commands.

FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PROJECT_ENVIRONMENT=/app/backend/.venv

COPY --from=ghcr.io/astral-sh/uv:0.13.10 /uv /uvx /bin/

WORKDIR /app/backend

# Install pinned production dependencies (including the Daytona cloud sandbox
# SDK extra) first for Docker layer caching.
COPY backend/pyproject.toml backend/uv.lock ./
RUN uv sync --locked --no-dev --extra daytona --no-install-project

FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/app/backend/.venv/bin:${PATH}" \
    PYTHONPATH="/app/backend"

RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd --system --gid 10001 sentinelos \
    && useradd --system --uid 10001 --gid sentinelos --create-home --home-dir /home/sentinelos sentinelos

WORKDIR /app/backend

COPY --from=builder --chown=10001:10001 /app/backend/.venv /app/backend/.venv
COPY --chown=10001:10001 backend/app ./app
COPY --chown=10001:10001 backend/alembic ./alembic
COPY --chown=10001:10001 backend/alembic.ini ./alembic.ini
COPY --chown=10001:10001 backend/pyproject.toml ./pyproject.toml

USER 10001:10001

EXPOSE 8000

# Default API command; railway.toml overrides with Railway's $PORT.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
