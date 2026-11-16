#!/usr/bin/env python3
"""Source/Compose installation and supervised launch without changing stored settings."""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(command, **kwargs):
    return subprocess.run(command, cwd=ROOT, check=True, **kwargs)


def build():
    run(["uv", "sync", "--frozen"])
    run(["npm", "--prefix", "web", "ci", "--ignore-scripts"])
    env = {**os.environ, "NEXT_EXPORT": "1"}
    run(["npm", "--prefix", "web", "run", "build:static"], env=env)


def update(ref, mode):
    if not ref or ref.startswith("-"):
        raise ValueError("update needs a non-option commit/tag/branch reference")
    if run(["git", "status", "--porcelain"], capture_output=True, text=True).stdout.strip():
        raise ValueError("commit or preserve local changes before updating")
    run(["git", "fetch", "--tags", "origin"])
    target = run(
        ["git", "rev-parse", "--verify", "--end-of-options", ref + "^{commit}"], capture_output=True, text=True
    ).stdout.strip()
    current = run(["git", "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    if current == target:
        raise ValueError("requested version is already installed")
    run(["git", "merge-base", "--is-ancestor", current, target])
    run(["git", "merge", "--ff-only", target])
    if mode == "compose":
        run(["docker", "compose", "build"])
        run(["docker", "compose", "up", "-d", "--wait"])
    else:
        build()


def supervise(commands, *, restart=False, pidfile=None):
    """Forward termination, reap both services, cap crashes; never orphan the frontend."""
    processes = []
    stopping = False

    def stop(_signum=None, _frame=None):
        nonlocal stopping
        stopping = True
        for process in processes:
            if process.poll() is None:
                if os.name == "nt":
                    process.send_signal(signal.CTRL_BREAK_EVENT)
                else:
                    os.killpg(process.pid, signal.SIGTERM)

    previous = {}
    for sig in (signal.SIGINT, signal.SIGTERM):
        previous[sig] = signal.signal(sig, stop)
    if os.name == "nt":
        previous[signal.SIGBREAK] = signal.signal(signal.SIGBREAK, stop)
    try:
        if pidfile:
            pidfile.parent.mkdir(parents=True, exist_ok=True)
            with pidfile.open("x") as stream:
                json.dump({"pid": os.getpid(), "launcher": str(Path(__file__).resolve())}, stream)
        crashes = 0
        while not stopping:
            processes.clear()
            for command in commands:
                processes.append(
                    subprocess.Popen(
                        command,
                        cwd=ROOT,
                        start_new_session=os.name != "nt",
                        creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0,
                    )
                )
            while not stopping and all(p.poll() is None for p in processes):
                time.sleep(0.1)
            code = next((p.returncode for p in processes if p.poll() is not None), 0)
            was_stopped = stopping
            stop()
            for process in processes:
                try:
                    process.wait(timeout=60)
                except subprocess.TimeoutExpired:
                    if os.name == "nt":
                        run(["taskkill", "/PID", str(process.pid), "/T", "/F"])
                    else:
                        os.killpg(process.pid, signal.SIGKILL)
                    process.wait()
            if was_stopped or not restart or code == 0 or crashes >= 4:
                return 0 if was_stopped else code
            crashes += 1
            stopping = False
            time.sleep(min(2**crashes, 16))
    finally:
        stop()
        for process in processes:
            try:
                process.wait(timeout=60)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        for sig, handler in previous.items():
            signal.signal(sig, handler)
        if pidfile and pidfile.exists():
            # Only remove this supervisor's record.
            try:
                if json.loads(pidfile.read_text()).get("pid") == os.getpid():
                    pidfile.unlink()
            except (ValueError, OSError):
                pass


def stop_source(pidfile):
    record = json.loads(pidfile.read_text())
    pid = int(record["pid"])
    expected = str(Path(__file__).resolve())
    if record.get("launcher") != expected or pid <= 1:
        raise ValueError("invalid launcher record")
    if os.name == "nt":
        result = run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                f"(Get-CimInstance Win32_Process -Filter 'ProcessId = {pid}').CommandLine",
            ],
            capture_output=True,
            text=True,
        )
    else:
        result = run(["ps", "-p", str(pid), "-o", "command="], capture_output=True, text=True)
    if expected not in result.stdout or not any(action in result.stdout for action in (" start", " dev")):
        raise ValueError("stale PID file: process is not this DEADFALL launcher")
    os.kill(pid, signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGTERM)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("install", "update", "start", "stop", "dev"))
    parser.add_argument("--mode", choices=("source", "compose"), default="source")
    parser.add_argument("--ref", help="explicit fast-forward update target")
    parser.add_argument("--data", default=str(ROOT / "data"))
    parser.add_argument("--addr", default="127.0.0.1:8787")
    parser.add_argument("--proxy", default="127.0.0.1:8788")
    parser.add_argument("--restart", action="store_true", help="restart crashed source processes at most four times")
    parser.add_argument(
        "--compose-db", action="store_true", help="start only the source development PostgreSQL service"
    )
    args = parser.parse_args(argv)
    try:
        if args.action == "update":
            update(args.ref, args.mode)
        elif args.mode == "compose":
            if args.action == "install":
                run(["docker", "compose", "build"])
            elif args.action in ("start", "dev"):
                run(["docker", "compose", "up", "-d", "--wait"])
            else:
                run(["docker", "compose", "stop"])
        elif args.action == "install":
            if args.compose_db:
                run(["docker", "compose", "-f", "deploy/compose.source.yml", "up", "-d", "--wait"])
                config = ROOT / "config.json"
                if not config.exists():
                    with config.open("x") as stream:
                        json.dump(
                            {
                                "database": {
                                    "host": "127.0.0.1",
                                    "port": int(os.getenv("DEADFALL_SOURCE_PG_PORT", "55432")),
                                    "user": "deadfall",
                                    "password": "deadfall",
                                    "dbname": "deadfall",
                                }
                            },
                            stream,
                            indent=2,
                        )
            build()
        else:
            pidfile = Path(args.data) / "launcher.json"
            if args.action == "stop":
                stop_source(pidfile)
            else:
                if args.action == "start" and not (ROOT / "web/out/index.html").is_file():
                    raise ValueError("compiled frontend missing; run install first")
                commands = [
                    [
                        "uv",
                        "run",
                        "--frozen",
                        "python",
                        "-m",
                        "deadfall",
                        "--addr",
                        args.addr,
                        "--data",
                        args.data,
                        "--proxy",
                        args.proxy,
                    ]
                ]
                if args.action == "dev":
                    commands.append(["npm", "--prefix", "web", "run", "dev"])
                return supervise(commands, restart=args.restart, pidfile=pidfile)
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
