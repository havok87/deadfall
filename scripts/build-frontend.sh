#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WEB="$ROOT/web"
REPO_URL="https://github.com/BaaRai/ARTEX.git"

command -v node >/dev/null 2>&1 || { echo "error: node not found"; exit 1; }
command -v npm  >/dev/null 2>&1 || { echo "error: npm not found";  exit 1; }

if [ ! -f "$WEB/package.json" ]; then
    TMPDIR="$(mktemp -d)"
    trap 'rm -rf "$TMPDIR"' EXIT
    git clone --depth 1 --filter=blob:none --sparse "$REPO_URL" "$TMPDIR/deadfall"
    cd "$TMPDIR/deadfall"
    git sparse-checkout set web
    cp -a "$TMPDIR/deadfall/web/." "$WEB/"
    cd "$ROOT"
fi

if ! grep -q '"output".*"export"' "$WEB/next.config.mjs" 2>/dev/null && \
   ! grep -q "'output'.*'export'" "$WEB/next.config.mjs" 2>/dev/null; then
    if [ -f "$WEB/next.config.mjs" ]; then
        # Inject output: 'export' into the existing config object
        sed -i.bak 's/const nextConfig = {/const nextConfig = {\n  output: "export",/' "$WEB/next.config.mjs"
        rm -f "$WEB/next.config.mjs.bak"
    else
        cat > "$WEB/next.config.mjs" <<'CONF'
/** @type {import('next').NextConfig} */
const nextConfig = {
  output: "export",
};

export default nextConfig;
CONF
    fi
fi

cd "$WEB"
npm install
npm run build

echo "frontend built: $(find "$WEB/out" -type f | wc -l | tr -d ' ') files in web/out/"
