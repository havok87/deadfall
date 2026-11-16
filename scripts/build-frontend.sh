#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WEB="$ROOT/web"

command -v node >/dev/null 2>&1 || { echo "error: node not found"; exit 1; }
command -v npm  >/dev/null 2>&1 || { echo "error: npm not found";  exit 1; }

[ -f "$WEB/package-lock.json" ] || { echo "error: tracked web source/lockfile missing"; exit 1; }

cd "$WEB"
npm ci --ignore-scripts
npm run build:static

echo "frontend built: $(find "$WEB/out" -type f | wc -l | tr -d ' ') files in web/out/"
