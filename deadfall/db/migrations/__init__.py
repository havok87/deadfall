"""Append-only, checksummed PostgreSQL migrations.

The replayable base schema is deliberately not recorded as migration history.
Startup must hold ``schema_lock`` on the same connection while applying its
base schema and calling ``apply_migrations``. Each migration commits separately.
"""

from __future__ import annotations

import re
from contextlib import asynccontextmanager
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

SCHEMA_LOCK_ID = 0x4445414446414C4C
MIGRATION_DIR = Path(__file__).parent
_NAME = re.compile(r"^([0-9]{4})_[a-z0-9_]+\.sql$")
_JOURNAL = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    checksum TEXT NOT NULL,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
)
"""


class MigrationError(RuntimeError):
    pass


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    sql: str
    checksum: str


def load_migrations(directory: Path | str = MIGRATION_DIR) -> list[Migration]:
    result = {}
    for path in sorted(Path(directory).iterdir()):
        if not path.is_file() or path.suffix != ".sql":
            continue
        match = _NAME.fullmatch(path.name)
        if not match or int(match[1]) == 0:
            raise MigrationError(f"migration file {path.name}: expected NNNN_slug.sql with version > 0")
        version = int(match[1])
        if version in result:
            raise MigrationError(f"duplicate migration version {version:04d}: {result[version].name}, {path.name}")
        content = path.read_bytes()
        result[version] = Migration(version, path.name, content.decode("utf-8"), sha256(content).hexdigest())
    return [result[v] for v in sorted(result)]


@asynccontextmanager
async def schema_lock(connection):
    """Session lock survives each migration's commit and is always released."""
    await connection.execute("SELECT pg_advisory_lock($1::bigint)", SCHEMA_LOCK_ID)
    try:
        yield connection
    finally:
        await connection.execute("SELECT pg_advisory_unlock($1::bigint)", SCHEMA_LOCK_ID)


async def validate_migrations(connection, directory: Path | str = MIGRATION_DIR):
    """Read-only history validation, safe before replaying the base schema."""
    migrations = load_migrations(directory)
    exists = await connection.fetchval("SELECT to_regclass('schema_migrations') IS NOT NULL")
    applied = (
        {
            r["version"]: r
            for r in await connection.fetch("SELECT version,name,checksum FROM schema_migrations ORDER BY version")
        }
        if exists
        else {}
    )
    by_version = {m.version: m for m in migrations}
    for version, row in applied.items():
        current = by_version.get(version)
        if current is None:
            raise MigrationError(f"migration {version:04d} ({row['name']}) is applied but missing from this binary")
        if current.name != row["name"]:
            raise MigrationError(f"migration {version:04d}: recorded {row['name']}, shipped {current.name}")
        if current.checksum != row["checksum"]:
            raise MigrationError(f"migration {version:04d} ({current.name}): checksum changed; append, never edit")
    newest = max(applied, default=0)
    for migration in migrations:
        if migration.version not in applied and migration.version < newest:
            raise MigrationError(f"migration {migration.name} is older than applied {newest:04d}; append, never insert")
    return migrations, applied


async def apply_migrations(connection, directory: Path | str = MIGRATION_DIR) -> list[str]:
    """Caller holds schema_lock; validate the entire history before applying."""
    migrations, applied = await validate_migrations(connection, directory)
    await connection.execute(_JOURNAL)
    completed = []
    for migration in migrations:
        if migration.version in applied:
            continue
        try:
            async with connection.transaction():
                await connection.execute(migration.sql)
                await connection.execute(
                    "INSERT INTO schema_migrations(version,name,checksum) VALUES($1,$2,$3)",
                    migration.version,
                    migration.name,
                    migration.checksum,
                )
        except Exception as exc:
            raise MigrationError(f"migration {migration.version:04d} ({migration.name}) failed: {exc}") from exc
        completed.append(migration.name)
    return completed
