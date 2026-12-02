#!/usr/bin/env bash
# Run the whole SOC analyst locally without Docker (Linux / macOS / WSL).
#   Needs: uv (https://docs.astral.sh/uv/) and bun (https://bun.sh) or Node 22 + npm.
#   API on http://127.0.0.1:8000, dashboard on http://localhost:3000. No API keys are needed: agents run deterministically.
#   Optional LLM agents: put LLM_API_KEY and LLM_API_URL in locals/.env (see .env.example).
set -euo pipefail
cd "$(dirname "$0")/.."

command -v uv >/dev/null || { echo "Install uv first: https://docs.astral.sh/uv/getting-started/installation/"; exit 1; }
if command -v bun >/dev/null; then PM=bun; elif command -v npm >/dev/null; then PM=npm; else echo "Install bun (https://bun.sh) or Node 22 + npm"; exit 1; fi

echo "==> Installing backend dependencies"
uv sync

echo "==> Installing dashboard dependencies ($PM)"
(cd dashboard && if [ "$PM" = bun ]; then bun install --frozen-lockfile; else npm install; fi)

echo "==> Starting API on :8000"
uv run uvicorn backend.main:app --host 127.0.0.1 --port 8000 &
API_PID=$!
trap 'kill $API_PID 2>/dev/null || true' EXIT

echo "==> Starting dashboard on :3000 (Ctrl+C stops both)"
cd dashboard
if [ "$PM" = bun ]; then bun run dev; else npm run dev; fi
