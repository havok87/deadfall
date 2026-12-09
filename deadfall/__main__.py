from __future__ import annotations

import argparse
import asyncio
import logging
import platform
import signal
import sys
from pathlib import Path

from deadfall import __version__
from deadfall.config import config


BANNER = r"""
    _    ____ _____ _____  __
   / \  |  _ \_   _| ____\ \/ /
  / _ \ | |_) || | |  _|  \  /
 / ___ \|  _ < | | | |___ /  \
/_/   \_\_| \_\|_| |_____/_/\_\
"""


def print_banner(addr: str) -> None:
    print(BANNER)
    print("  AI autonomous penetration testing system")
    print(
        f"  version {__version__} · {sys.platform}/{platform.machine()} · python {platform.python_version()} · listening on {addr}"
    )
    print()


def main() -> None:
    if len(sys.argv) > 1 and sys.argv[1] in ("password-reset", "reset-password"):
        from deadfall.password_reset import main as reset_password
        raise SystemExit(reset_password(sys.argv[2:]))
    if len(sys.argv) > 1 and sys.argv[1] == "verify-evidence":
        from deadfall.report.verifier import main as verify_evidence
        raise SystemExit(verify_evidence(sys.argv[2:]))
    parser = argparse.ArgumentParser(description="DEADFALL backend")
    parser.add_argument("--addr", default="127.0.0.1:8787", help="HTTP listen address")
    parser.add_argument("--data", default=str(config.base_dir() / "data"), help="data directory")
    parser.add_argument("--proxy", default="127.0.0.1:8788", help="traffic recording proxy address (empty to disable)")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(name)s] %(message)s",
        datefmt="%H:%M:%S",
    )
    log = logging.getLogger("deadfall")

    print_banner(args.addr)

    cfg_path = config.config_path()
    if cfg_path.exists():
        log.info("[config] config file: %s", cfg_path.resolve())
    else:
        log.info("[config] config file: %s (not found — will only try DEADFALL_PG_DSN)", cfg_path)

    try:
        dsn, source = config.postgres_dsn()
    except RuntimeError as e:
        log.error("%s", e)
        sys.exit(1)
    log.info("[config] database: %s", source)

    skill_d = config.skill_dir()
    log.info("[config] skill directory: %s", skill_d)

    host, _, port_str = args.addr.rpartition(":")
    host = host or "127.0.0.1"
    port = int(port_str) if port_str else 8787

    asyncio.run(_serve(host, port, dsn, args.data, args.proxy, skill_d))


async def _serve(host: str, port: int, dsn: str, data_dir: str, proxy_addr: str, skill_dir: Path) -> None:
    import uvicorn

    from deadfall.db.connection import close_pool, init_pool
    from deadfall.db.schema import ensure_schema
    from deadfall.server.app import create_app

    await init_pool(dsn)
    await ensure_schema()

    app = create_app(data_dir=data_dir, proxy_addr=proxy_addr, skill_dir=str(skill_dir))

    config = uvicorn.Config(app, host=host, port=port, log_level="info")
    server = uvicorn.Server(config)

    loop = asyncio.get_running_loop()
    stop_event = asyncio.Event()

    def _signal_handler() -> None:
        stop_event.set()
        server.should_exit = True

    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, _signal_handler)

    try:
        await server.serve()
    finally:
        await close_pool()


if __name__ == "__main__":
    main()
