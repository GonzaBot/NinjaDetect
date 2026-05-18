#!/bin/bash
# NinjaDetect — One-click launcher
# Double-click this file (or run ./start.sh) to launch the web dashboard.
# It auto-opens your browser at http://127.0.0.1:5000

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

if [ ! -d "venv" ]; then
    echo ""
    echo "  [!] First-time setup needed."
    echo "  Running setup.sh..."
    echo ""
    bash setup.sh
fi

if [ ! -d "venv" ]; then
    echo "[!] Setup failed. Please run ./setup.sh manually."
    read -p "Press Enter to close..." x
    exit 1
fi

echo ""
echo "  Starting NinjaDetect Dashboard..."
echo "  Your browser will open automatically."
echo "  Press Ctrl+C in this terminal to stop the server."
echo ""

./venv/bin/python ninjadetect_web.py