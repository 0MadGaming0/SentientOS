#!/usr/bin/env bash
# run.sh - Launch SentientOS JARVIS daemon/CLI runtime
# Usage: bash run.sh [cli args...]

set -e
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

export PATH="$HOME/.local/bin:$PATH"

if [ -f ".venv/bin/activate" ]; then
    source .venv/bin/activate
fi

exec python3 -m sentientos.cli "$@"
