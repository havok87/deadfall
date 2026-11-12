#!/usr/bin/env bash
set -euo pipefail
exec uv run python -m deadfall --addr 0.0.0.0:8787 "$@"
