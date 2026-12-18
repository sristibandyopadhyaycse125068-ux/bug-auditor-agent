#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

if [ ! -f ".env" ] && [ -f ".env.example" ]; then
  cp .env.example .env
  echo "[start.sh] Created .env from .env.example — remember to set GOOGLE_API_KEY."
fi

if [ ! -d ".venv" ]; then
  echo "[start.sh] Creating Python virtual environment..."
  python3 -m venv .venv
  .venv/bin/python -m pip install --upgrade pip
  .venv/bin/python -m pip install -r requirements.txt
fi

if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  if ! docker image inspect bug-auditor-sandbox:latest >/dev/null 2>&1; then
    echo "[start.sh] Building bug-auditor-sandbox:latest Docker image..."
    docker build -f docker/Sandbox.Dockerfile -t bug-auditor-sandbox:latest docker
  fi
else
  echo "[start.sh] Warning: Docker daemon is not running. Start Docker before running audits."
fi

if [ ! -d "frontend/node_modules" ]; then
  echo "[start.sh] Installing frontend dependencies..."
  (cd frontend && npm install)
fi

cleanup() {
  echo "[start.sh] Shutting down services..."
  kill "${API_PID:-}" "${UI_PID:-}" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

echo "[start.sh] Starting FastAPI backend on http://127.0.0.1:8000 ..."
.venv/bin/python -m uvicorn src.api.server:app --host 0.0.0.0 --port 8000 &
API_PID=$!

echo "[start.sh] Starting React + Vite dashboard on http://localhost:5173 ..."
(cd frontend && npm run dev) &
UI_PID=$!

wait
