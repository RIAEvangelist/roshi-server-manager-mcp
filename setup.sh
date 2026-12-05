#!/usr/bin/env bash
# macOS / Linux setup script for Roshi's Server Manager MCP
set -euo pipefail
cd "$(dirname "$0")"

if [ ! -d ".venv" ]; then
  python3 -m venv .venv
fi

.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -e ".[dev]"

echo ""
echo "Roshi's Server Manager MCP installed!"
echo "  Start daemon & open dashboard: .venv/bin/roshi-servers dashboard"
echo "  Run tests:                     .venv/bin/pytest"
