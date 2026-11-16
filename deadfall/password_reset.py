"""Password-reset entry point. Passwords travel on stdin, never through SQL or argv."""
from __future__ import annotations

import argparse
import asyncio
import getpass
import sys

from deadfall.server.auth import reset_password, validate_password


async def reset(dsn: str, password: str) -> None:
    from deadfall.db.connection import init_pool, close_pool

    validate_password(password)
    await init_pool(dsn)
    try:
        await reset_password(password)
    finally:
        await close_pool()


def main(argv=None) -> int:
    from deadfall.config.config import postgres_dsn

    parser = argparse.ArgumentParser(description="Reset the DEADFALL login password")
    parser.add_argument("--dsn", help="database connection (defaults to configured database)")
    parser.add_argument("--password-stdin", action="store_true", help="read one UTF-8 password line from stdin")
    args = parser.parse_args(argv)
    try:
        password = sys.stdin.readline().removesuffix("\n").removesuffix("\r") if args.password_stdin else getpass.getpass("New password: ")
        validate_password(password)
        asyncio.run(reset(args.dsn or postgres_dsn()[0], password))
    except (Exception, KeyboardInterrupt) as exc:
        # Never echo DSNs, SQL arguments, or passwords on a failed connection.
        print("Password reset failed: " + (str(exc) if isinstance(exc, ValueError) else type(exc).__name__), file=sys.stderr)
        return 1
    print("Password reset successfully.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
