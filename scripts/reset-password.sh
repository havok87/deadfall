#!/usr/bin/env bash
set -euo pipefail
read -sp "New password: " PW; echo
uv run python -c "
from deadfall.server.auth import hash_password
import asyncio, asyncpg, os
async def main():
    dsn = os.environ.get('DEADFALL_PG_DSN', '')
    if not dsn:
        from deadfall.config.config import postgres_dsn
        dsn, _ = postgres_dsn()
    conn = await asyncpg.connect(dsn)
    h = hash_password('$PW')
    await conn.execute(\"UPDATE settings SET value = \\\$1 WHERE key = 'password_hash'\", h)
    await conn.close()
    print('Password reset.')
asyncio.run(main())
"
