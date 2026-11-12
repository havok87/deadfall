#!/usr/bin/env bash
set -euo pipefail
git pull
uv sync
echo "DEADFALL updated."
