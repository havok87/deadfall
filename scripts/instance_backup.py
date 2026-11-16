#!/usr/bin/env python3
"""Consistent whole-instance backup/restore. Stop DEADFALL before either operation."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
import uuid
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit


def digest(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def pg_environment(dsn):
    parsed = urlsplit(dsn)
    if parsed.scheme not in ("postgres", "postgresql"):
        raise ValueError("backup requires a PostgreSQL URL DSN")
    values = {
        "PGHOST": parsed.hostname or "",
        "PGPORT": str(parsed.port or 5432),
        "PGDATABASE": unquote(parsed.path.lstrip("/")),
        "PGUSER": unquote(parsed.username or ""),
        "PGPASSWORD": unquote(parsed.password or ""),
    }
    options = {
        "sslmode": "PGSSLMODE",
        "sslcert": "PGSSLCERT",
        "sslkey": "PGSSLKEY",
        "sslrootcert": "PGSSLROOTCERT",
        "sslcrl": "PGSSLCRL",
        "connect_timeout": "PGCONNECT_TIMEOUT",
        "application_name": "PGAPPNAME",
        "options": "PGOPTIONS",
        "target_session_attrs": "PGTARGETSESSIONATTRS",
    }
    for key, value in parse_qsl(parsed.query):
        if key not in options:
            raise ValueError(f"unsupported backup DSN option: {key}")
        values[options[key]] = value
    return values


def pg(command, dsn, **kwargs):
    # Credentials stay out of argv, printed commands and error messages.
    result = subprocess.run(command, env={**os.environ, **pg_environment(dsn)}, stderr=subprocess.PIPE, **kwargs)
    if result.returncode:
        raise RuntimeError(f"{command[0]} failed (exit {result.returncode}); no completed backup/restore published")
    return result


def copy_tree(source, destination):
    source = Path(source)
    if source.is_symlink() or not source.is_dir():
        raise ValueError(f"expected a real directory: {source}")
    for path in source.rglob("*"):
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            raise ValueError(f"unsupported filesystem entry: {path}")
    shutil.copytree(source, destination)


def backup(dsn, output, components, keep=0, name=None):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    if keep < 0:
        raise ValueError("retention must be non-negative")
    name = name or f"deadfall-{datetime.now(UTC):%Y%m%dT%H%M%SZ}-{uuid.uuid4().hex[:8]}.tar.gz"
    if Path(name).name != name or not name.startswith("deadfall-") or not name.endswith(".tar.gz"):
        raise ValueError("backup name must be deadfall-*.tar.gz without directories")
    final = output / name
    if final.exists():
        raise FileExistsError(final)
    with tempfile.TemporaryDirectory(prefix=".deadfall-backup-", dir=output) as temporary:
        root = Path(temporary)
        payload = root / "payload"
        payload.mkdir(mode=0o700)
        for key, path in components.items():
            if key not in ("data", "skills", "keys", "config"):
                raise ValueError("unsupported backup component")
            source = Path(path).resolve()
            if output == source or source in output.parents:
                raise ValueError("backup output must be outside the source directories")
            copy_tree(path, payload / key)
        with (payload / "database.dump").open("wb") as stream:
            pg(["pg_dump", "--format=custom", "--no-owner", "--no-acl"], dsn, stdout=stream)
        manifest = {
            "format": 1,
            "created_at": datetime.now(UTC).isoformat(),
            "components": sorted(components),
            "files": {
                str(p.relative_to(payload)): {"sha256": digest(p), "size": p.stat().st_size}
                for p in sorted(payload.rglob("*"))
                if p.is_file()
            },
        }
        (payload / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
        archive = root / "complete.tar.gz"
        with tarfile.open(archive, "w:gz") as bundle:
            for path in sorted(payload.rglob("*")):
                bundle.add(path, arcname=str(path.relative_to(payload)), recursive=False)
        os.chmod(archive, 0o600)
        os.link(archive, final)  # exclusive publication: collision cannot overwrite an existing backup
    if keep:
        candidates = sorted(output.glob("deadfall-*.tar.gz"), key=lambda p: p.stat().st_mtime, reverse=True)
        for path in candidates[keep:]:
            # Retention only removes recognizable completed DEADFALL archives.
            try:
                with tarfile.open(path) as bundle:
                    manifest = json.load(bundle.extractfile("manifest.json"))
                    valid = manifest.get("format") == 1 and "database.dump" in manifest.get("files", {})
                if valid and not path.is_symlink():
                    path.unlink()
            except (OSError, ValueError, KeyError, tarfile.TarError):
                continue
    return final


def unpack_verified(archive, destination):
    with tarfile.open(archive) as bundle:
        members = bundle.getmembers()
        names = set()
        for member in members:
            path = Path(member.name)
            if (
                path.is_absolute()
                or ".." in path.parts
                or member.name in names
                or not (member.isfile() or member.isdir())
            ):
                raise ValueError("unsafe or duplicate backup entry")
            names.add(member.name)
        bundle.extractall(destination, members=members, filter="data")
    root = Path(destination)
    manifest = json.loads((root / "manifest.json").read_text())
    if manifest.get("format") != 1 or not isinstance(manifest.get("files"), dict):
        raise ValueError("unsupported backup manifest")
    actual = {str(p.relative_to(root)) for p in root.rglob("*") if p.is_file()} - {"manifest.json"}
    if actual != set(manifest["files"]) or "database.dump" not in actual:
        raise ValueError("backup file inventory mismatch")
    for relative, expected in manifest["files"].items():
        path = root / relative
        if path.stat().st_size != expected["size"] or digest(path) != expected["sha256"]:
            raise ValueError(f"backup checksum mismatch: {relative}")
    return manifest


def restore(dsn, archive, destination):
    destination = Path(destination).resolve()
    if destination.exists():
        raise FileExistsError("restore destination must not exist; use a new directory")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".deadfall-restore-", dir=destination.parent) as temporary:
        payload = Path(temporary) / "payload"
        payload.mkdir(mode=0o700)
        manifest = unpack_verified(archive, payload)
        result = pg(
            [
                "psql",
                "-X",
                "-A",
                "-t",
                "-v",
                "ON_ERROR_STOP=1",
                "-c",
                "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace "
                "WHERE n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg_toast%' "
                "AND c.relkind IN ('r','p','v','m','S','f')",
            ],
            dsn,
            stdout=subprocess.PIPE,
        )
        if result.stdout.strip() != b"0":
            raise ValueError("restore database must be empty; existing data is never overwritten")
        pg(
            [
                "pg_restore",
                "--dbname=",
                "--single-transaction",
                "--exit-on-error",
                "--no-owner",
                "--no-acl",
                str(payload / "database.dump"),
            ],
            dsn,
            stdout=subprocess.DEVNULL,
        )
        # Keep the manifest/dump with the restored files for reproducibility.
        payload.rename(destination)
    return manifest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dsn-env", default="DEADFALL_PG_DSN", help="environment variable containing PostgreSQL DSN")
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("backup")
    create.add_argument("--output", required=True)
    create.add_argument("--data", required=True)
    create.add_argument("--skills", required=True)
    create.add_argument("--keys")
    create.add_argument("--config", help="directory containing config.json and/or environment configuration")
    create.add_argument("--keep", type=int, default=0, help="completed backups retained; 0 keeps all")
    recover = commands.add_parser("restore")
    recover.add_argument("archive")
    recover.add_argument("--destination", required=True)
    args = parser.parse_args(argv)
    try:
        dsn = os.environ[args.dsn_env]
        if args.command == "backup":
            components = {key: getattr(args, key) for key in ("data", "skills", "keys", "config") if getattr(args, key)}
            print(backup(dsn, args.output, components, args.keep))
        else:
            restore(dsn, args.archive, args.destination)
            print(f"Restored to {args.destination}. Configure paths and restart DEADFALL.")
    except (OSError, ValueError, RuntimeError, KeyError, tarfile.TarError) as exc:
        parser.exit(1, f"error: {exc}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
