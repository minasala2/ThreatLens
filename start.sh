#!/usr/bin/env bash
# Threatifier - one-command start for macOS / Linux.
# First run: creates the Python virtual environment and installs packages.
# Every run: starts backend (port 8000) and frontend (port 5173), opens the browser.
# Press Ctrl+C in this terminal to stop both.
set -euo pipefail
cd "$(dirname "$0")"

echo
echo " === Threatifier ==="
echo

# ---- 1. Python 3.11+ ---------------------------------------------------------
echo "[1/5] Checking Python 3.11+ ..."
PYTHON=""
for candidate in python3.11 python3.12 python3; do
  if command -v "$candidate" >/dev/null 2>&1 &&
     "$candidate" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null; then
    PYTHON="$candidate"
    break
  fi
done
if [ -z "$PYTHON" ]; then
  echo "  ERROR: Python 3.11 or newer was not found. Install it from https://www.python.org/"
  exit 1
fi
echo "  Found $("$PYTHON" --version)"

# ---- 2. Node.js 20+ ----------------------------------------------------------
echo "[2/5] Checking Node.js 20+ ..."
if ! command -v node >/dev/null 2>&1; then
  echo "  ERROR: Node.js was not found. Install Node.js 20 LTS or newer from https://nodejs.org/"
  exit 1
fi
NODE_MAJOR="$(node --version | sed 's/^v//' | cut -d. -f1)"
if [ "$NODE_MAJOR" -lt 20 ]; then
  echo "  ERROR: Node.js 20 or newer is required (found $(node --version))."
  exit 1
fi
echo "  Found Node.js $(node --version)"

# ---- 3. Backend --------------------------------------------------------------
echo "[3/5] Preparing the backend ..."
VENV_PY="backend/.venv/bin/python"
if [ ! -x "$VENV_PY" ]; then
  echo "  Creating the virtual environment ..."
  "$PYTHON" -m venv backend/.venv
fi
# Install packages only when requirements.txt changed since the last install.
if ! cmp -s backend/requirements.txt backend/.venv/requirements.installed; then
  echo "  Installing Python packages - the first time this takes a few minutes ..."
  "$VENV_PY" -m pip install --upgrade pip --quiet
  "$VENV_PY" -m pip install -r backend/requirements.txt
  cp backend/requirements.txt backend/.venv/requirements.installed
else
  echo "  Python packages are up to date."
fi
[ -f backend/.env ] || cp backend/.env.example backend/.env

# ---- 4. Frontend -------------------------------------------------------------
echo "[4/5] Preparing the frontend ..."
if [ ! -d frontend/node_modules ]; then
  echo "  Installing frontend packages - the first time this takes a few minutes ..."
  (cd frontend && npm install --no-fund --no-audit)
else
  echo "  Frontend packages are installed."
fi

# ---- 5. Start ----------------------------------------------------------------
echo "[5/5] Starting Threatifier ..."
PIDS=()
cleanup() {
  echo
  echo "Stopping Threatifier ..."
  for pid in "${PIDS[@]}"; do kill "$pid" 2>/dev/null || true; done
}
trap cleanup EXIT INT TERM

(cd backend && exec .venv/bin/python -m uvicorn app.main:app --reload --reload-dir app --port 8000) &
PIDS+=($!)
(cd frontend && exec npm run dev) &
PIDS+=($!)

wait_for() {
  for _ in $(seq 1 60); do
    if curl -sf -o /dev/null "$1"; then return 0; fi
    sleep 1
  done
  echo "  WARNING: $1 did not answer after 60 seconds. Check the output above."
}
wait_for http://localhost:8000/api/health
wait_for http://localhost:5173

URL="http://localhost:5173"
if command -v open >/dev/null 2>&1; then open "$URL"
elif command -v xdg-open >/dev/null 2>&1; then xdg-open "$URL" >/dev/null 2>&1 || true
fi

echo
echo " Threatifier is running at $URL   (API docs: http://localhost:8000/docs)"
echo " Press Ctrl+C to stop."
wait
