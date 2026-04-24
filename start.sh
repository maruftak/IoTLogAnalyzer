#!/bin/bash
# IOTlogAnalyze — Start Script
set -e

cd "$(dirname "$0")"

echo ""
echo "╔══════════════════════════════════════════════════╗"
echo "║         IOTlogAnalyze  v1.0                      ║"
echo "║    Honeypot Intelligence Platform                 ║"
echo "╚══════════════════════════════════════════════════╝"
echo ""

PYTHON="$(pwd)/venv/bin/python3"
PIP="$(pwd)/venv/bin/pip"

# Create venv if not present
if [ ! -f "$PYTHON" ]; then
  echo "[*] Creating Python virtual environment..."
  python3 -m venv venv
fi

# Install dependencies using the venv pip directly
echo "[*] Installing / verifying dependencies..."
$PIP install -q fastapi "uvicorn[standard]" aiofiles python-multipart pandas

echo "[*] Starting FastAPI server..."
echo ""
echo "  Dashboard: http://localhost:8000"
echo "  API Docs:  http://localhost:8000/api/docs"
echo ""
echo "  To import your existing honeyPot database:"
echo "  Click 'Import Logs' → 'Local Path' tab"
echo "  Paste: /Users/mdalmarufmia/Documents/logs/1/honeypot_logs.db"
echo ""

cd backend
"$(pwd)/../venv/bin/uvicorn" main:app \
  --host 0.0.0.0 \
  --port 8000 \
  --timeout-keep-alive 7200 \
  --workers 1 \
  --reload
