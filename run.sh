#!/usr/bin/env bash
# MantleAudit — one-command boot (demo mode, no keys required)
set -euo pipefail

cd "$(dirname "$0")"

if [ ! -d ".venv" ]; then
    echo "[mantleaudit] creating virtual env..."
    python3 -m venv .venv
fi

# shellcheck disable=SC1091
source .venv/bin/activate

echo "[mantleaudit] installing dependencies..."
pip install --quiet --upgrade pip
pip install --quiet -r requirements.txt

export MANTLEAUDIT_MODE="${MANTLEAUDIT_MODE:-demo}"
export PYTHONPATH="$(pwd)"

echo ""
echo "============================================================"
echo " MantleAudit running on http://localhost:8000"
echo " Mode: $MANTLEAUDIT_MODE  (set MANTLEAUDIT_MODE=live for live LLM)"
echo " Press Ctrl+C to stop."
echo "============================================================"
echo ""

exec python -m uvicorn backend.app.main:app --host 0.0.0.0 --port 8000
