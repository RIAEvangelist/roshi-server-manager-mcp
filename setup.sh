#!/usr/bin/env bash
# macOS / Linux setup script for Roshi's Server Manager MCP
set -euo pipefail
cd "$(dirname "$0")"

SKIP_TRUST=0
NO_ELEVATE=0
AUTOSTART=0
for arg in "$@"; do
  case "$arg" in
    --skip-trust) SKIP_TRUST=1 ;;
    --no-elevate) NO_ELEVATE=1 ;;
    --autostart)  AUTOSTART=1 ;;
  esac
done

if [ ! -d ".venv" ]; then
  python3 -m venv .venv
fi

.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -e ".[dev]"

if [ "$SKIP_TRUST" -eq 0 ]; then
  echo ""
  echo "Configuring Shared Roshi Local HTTPS CA & roshi.*.local hostnames..."
  SETUP_ARGS=("setup")
  [ "$NO_ELEVATE" -eq 1 ] && SETUP_ARGS+=("--no-elevate")
  [ "$AUTOSTART" -eq 1 ] && SETUP_ARGS+=("--autostart")
  .venv/bin/roshi-servers "${SETUP_ARGS[@]}" || true
fi

echo ""
echo "Roshi's Server Manager MCP installed!"
echo "  Shared HTTPS dashboard:        https://roshi.servers.local/  (or https://roshi.servers.localhost/)"
echo "  Start daemon & open dashboard: .venv/bin/roshi-servers dashboard"
echo "  Re-run HTTPS/hosts setup:      .venv/bin/roshi-servers setup"
echo "  Run tests:                     .venv/bin/pytest"
