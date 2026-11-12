#!/usr/bin/env bash
set -euo pipefail
command -v uv >/dev/null 2>&1 || { echo "installing uv..."; curl -LsSf https://astral.sh/uv/install.sh | sh; }
uv sync
echo "DEADFALL installed. Run ./scripts/dev.sh to start."
