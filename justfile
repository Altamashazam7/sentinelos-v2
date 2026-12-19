# SentinelOS developer recipes.
# Works from the repository root on Linux, WSL2, macOS and Windows.
# Uses `uv --directory backend` instead of `cd` so recipes stay shell-agnostic.

set shell := ["bash", "-euo", "pipefail", "-c"]
set windows-shell := ["powershell.exe", "-NoLogo", "-NoProfile", "-Command"]

# One-time (and repeatable) install of backend + dev dependencies.
install:
    uv sync --directory backend --all-extras

# FastAPI dev server with autoreload (http://localhost:8000).
dev:
    uv run --directory backend uvicorn app.main:app --reload --host 0.0.0.0 --port 8000

# ARQ worker + 60s stuck-queued reconciliation sweep.
worker:
    uv run --directory backend arq app.worker.WorkerSettings

# Backend test suite.
test:
    uv run --directory backend pytest -q

# Ruff lint + format check for the backend.
lint:
    uv run --directory backend ruff check .
    uv run --directory backend ruff format --check .

# Auto-fix lint issues and format the backend.
format:
    uv run --directory backend ruff check --fix .
    uv run --directory backend ruff format .

# Build the hardened local sandbox image (Phase 5).
sandbox:
    docker build -f backend/Dockerfile.sandbox -t sentinel-os-sandbox:latest backend

# Benchmark harness (Phase 10): writes eval/results_<timestamp>.json.
bench:
    uv run --project backend python eval/run_bench.py

# Vite dev server for the dashboard (Phase 8).
frontend:
    npm --prefix frontend install
    npm --prefix frontend run dev

# List available recipes.
default:
    @just --list
