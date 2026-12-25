#!/usr/bin/env bash
set -euo pipefail

if [ "${1:-}" = "--docker" ]; then
  docker compose up --build
  exit 0
fi

if [ ! -f ".env" ]; then
  cp .env.example .env
fi

PY_BIN="python3"
if [ -x ".venv-mac/bin/python" ]; then
  PY_BIN=".venv-mac/bin/python"
elif [ -x ".venv/bin/python" ]; then
  PY_BIN=".venv/bin/python"
fi

echo "[MausamShield] Running pre-deploy security gate..."
"$PY_BIN" scripts/security_scan.py

echo "[MausamShield] Starting all services with $PY_BIN..."
"$PY_BIN" scripts/run_all.py
