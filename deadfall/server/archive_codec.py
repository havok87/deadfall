"""Portable DEADFALL task packages, compatible with the Go v1–v3 format."""

from __future__ import annotations

import base64
import contextlib
import gzip
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import tarfile
import tempfile

import zstandard

VERSION = 3
LLM_RECORDS = "database/llm_records.ndjson"
MAX_FILES = 1_000_000
MAX_BYTES = 1 << 47


def json_default(value):
    if hasattr(value, "isoformat"):
        return value.isoformat()
    return str(value)


def safe_path(root: Path, name: str) -> Path:
    path = PurePosixPath(name)
    if not name or path.is_absolute() or ".." in path.parts or "\\" in name or path == PurePosixPath("."):
        raise ValueError(f"unsafe archive path: {name!r}")
    target = root.joinpath(*path.parts)
    if root.resolve() not in target.resolve().parents:
        raise ValueError(f"unsafe archive path: {name!r}")
    return target


def evidence_path(root: Path, digest: str) -> Path:
    if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
        raise ValueError("invalid archive evidence hash")
    return root / "blobs" / digest[:2] / (digest + ".bin")


def write_package(path: Path, payload: Path, manifest: dict) -> tuple[int, int, str]:
    """Stream the package to disk, sync it, then atomically publish it."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    (payload / "manifest.json").write_text(json.dumps(manifest, default=json_default) + "\n")
    temporary = path.with_name(path.name + ".partial")
    original = 0
    try:
        with temporary.open("wb") as output:
            os.chmod(temporary, 0o600)
            with zstandard.ZstdCompressor(level=10, write_checksum=True).stream_writer(output, closefd=False) as encoder:
                with tarfile.open(fileobj=encoder, mode="w|", format=tarfile.PAX_FORMAT) as tar:
                    for file in sorted(payload.rglob("*")):
                        if file.is_symlink() or not (file.is_file() or file.is_dir()):
                            continue
                        # Never traverse a symlinked ancestor.
                        if any((payload / p).is_symlink() for p in file.relative_to(payload).parents if str(p) != "."):
                            continue
                        tar.add(file, arcname=file.relative_to(payload).as_posix(), recursive=False)
                        if file.is_file():
                            original += file.stat().st_size
            output.flush()
            os.fsync(output.fileno())
        temporary.replace(path)
        with path.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        return original, path.stat().st_size, digest
    finally:
        temporary.unlink(missing_ok=True)


def _extract(path: Path, root: Path) -> None:
    total, count = 0, 0
    with path.open("rb") as source, zstandard.ZstdDecompressor().stream_reader(source) as decoder:
        with tarfile.open(fileobj=decoder, mode="r|") as tar:
            for member in tar:
                count += 1
                total += member.size
                if count > MAX_FILES or member.size < 0 or total > MAX_BYTES:
                    raise ValueError("archive exceeds extraction limits")
                target = safe_path(root, member.name)
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True, mode=0o700)
                elif member.isfile():
                    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                    source_file = tar.extractfile(member)
                    if source_file is None:
                        raise ValueError("archive file payload is missing")
                    with source_file, target.open("xb") as output:
                        shutil.copyfileobj(source_file, output)
                    os.chmod(target, member.mode & 0o777)
                else:
                    raise ValueError("unsupported archive entry type")


@contextlib.contextmanager
def read_package(path: Path):
    """Yield a native manifest and isolated payload, including legacy Python input."""
    with tempfile.TemporaryDirectory(prefix="deadfall-restore-") as directory:
        payload = Path(directory)
        with path.open("rb") as stream:
            magic = stream.read(4)
        if magic[:2] == b"\x1f\x8b":
            with gzip.open(path, "rb") as stream:
                legacy = json.load(stream)
            if legacy.get("format_version") != 2 or not isinstance(legacy.get("tables"), dict):
                raise ValueError("unsupported legacy archive")
            task, exploration = legacy["task"], legacy["exploration"]
            tables = legacy["tables"]
            tables["tasks"], tables["explorations"] = [task], [exploration]
            manifest = {
                "format_version": 2, "task_id": int(task["id"]), "exploration_id": int(exploration["id"]),
                "tables": tables, "data_counts": {name: len(rows) for name, rows in tables.items()},
            }
            for name, encoded in legacy.get("files", {}).items():
                destination = safe_path(payload / "files" / "tasks" / str(task["id"]), name)
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(base64.b64decode(encoded, validate=True))
            for digest, encoded in legacy.get("evidence", {}).items():
                destination = evidence_path(payload / "evidence", digest)
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(base64.b64decode(encoded, validate=True))
        elif magic == b"\x28\xb5\x2f\xfd":
            _extract(path, payload)
            manifest = json.loads((payload / "manifest.json").read_text())
        else:
            raise ValueError("unsupported archive encoding")
        if manifest.get("format_version") not in (1, 2, 3) or not isinstance(manifest.get("tables"), dict):
            raise ValueError("unsupported archive format")
        tables = manifest["tables"]
        for name in ("tasks", "explorations"):
            if not isinstance(tables.get(name), list) or len(tables[name]) != 1:
                raise ValueError(f"archive must contain exactly one {name} row")
        if tables["tasks"][0]["id"] != manifest["task_id"] or tables["explorations"][0]["id"] != manifest["exploration_id"]:
            raise ValueError("archive manifest identity mismatch")
        streams = manifest.get("streamed_tables") or {}
        if streams and (manifest["format_version"] < 2 or streams != {"llm_records": LLM_RECORDS}):
            raise ValueError("unsupported archive streamed table")
        if streams and not (payload / LLM_RECORDS).is_file():
            raise ValueError("archive streamed LLM records are missing")
        for table, rows in tables.items():
            if not isinstance(rows, list):
                raise ValueError(f"invalid archive rows: {table}")
            if table not in streams and table in manifest.get("data_counts", {}):
                if len(rows) != manifest["data_counts"][table]:
                    raise ValueError(f"archive row count mismatch: {table}")
        yield manifest, payload
