#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENV="$ROOT/backend/.venv"

if [ ! -x "$VENV/bin/python" ]; then
    echo "Creating Python virtual environment..."
    python3 -m venv "$VENV"
fi

echo "Installing backend dependencies..."
"$VENV/bin/python" -m pip install --upgrade pip
"$VENV/bin/python" -m pip install -r "$ROOT/backend/requirements.txt"
echo "Backend setup complete."
