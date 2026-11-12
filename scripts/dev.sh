#!/usr/bin/env bash
set -euo pipefail
exec uv run python -m deadfall --addr 127.0.0.1:8787 "$@"
