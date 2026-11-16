"""Bounded, cached finding statistics for archives created before dimension snapshots."""

from __future__ import annotations

import asyncio
import gzip
import hashlib
import json
import logging
import re
import stat
import tarfile
import time
from collections import Counter
from pathlib import Path, PurePosixPath

import zstandard

from deadfall.db.connection import pool
from deadfall.db.records import decoded
from deadfall.server.task_file_operations import managed, task_guard

log = logging.getLogger("deadfall.archives.statistics")
DIMENSIONS = ("findings", "finding_statuses", "finding_verifications", "finding_vulnclasses")
MAX_ARCHIVE_BYTES = 512 << 20
MAX_MANIFEST_BYTES = 32 << 20
MAX_SCAN_BYTES = 512 << 20
MAX_WINDOW_BYTES = 64 << 20
MAX_MEMBERS = 100_000
MAX_FINDINGS = 100_000
BACKFILL_SECONDS = 10


def _time_left(deadline):
    if time.monotonic() >= deadline:
        raise ValueError("legacy statistics backfill time budget reached; retry to continue")


class _BoundedReader:
    def __init__(self, source, limit, deadline):
        self.source, self.remaining, self.deadline = source, limit, deadline

    def read(self, size=-1):
        _time_left(self.deadline)
        size = self.remaining + 1 if size < 0 else min(size, self.remaining + 1)
        data = self.source.read(size)
        self.remaining -= len(data)
        if self.remaining < 0:
            raise ValueError("legacy archive statistics read limit exceeded")
        return data


def _managed_archive(root, value):
    root = Path(root).resolve()
    path = Path(value)
    try:
        relative = path.relative_to(root)
    except ValueError as exc:
        raise ValueError("archive path is outside the data directory") from exc
    if not relative.parts or relative.parts[0] != "archives":
        raise ValueError("archive path is outside the archive directory")
    return managed(root, relative)


def _manifest(source, deadline):
    magic = source.read(4)
    source.seek(0)
    if magic[:2] == b"\x1f\x8b":
        # Legacy Python v2 embeds files in its JSON. Bound that JSON, but never
        # decode its base64 bodies or create extracted files for statistics.
        with gzip.GzipFile(fileobj=source) as decoder:
            legacy = json.loads(_BoundedReader(decoder, MAX_MANIFEST_BYTES, deadline).read())
        if not isinstance(legacy, dict) or legacy.get("format_version") != 2:
            raise ValueError("unsupported legacy archive format")
        task, exploration, tables = legacy.get("task"), legacy.get("exploration"), legacy.get("tables")
        if not isinstance(task, dict) or not isinstance(exploration, dict) or not isinstance(tables, dict):
            raise ValueError("invalid legacy archive identity")
        return {
            "format_version": 2,
            "task_id": task.get("id"),
            "exploration_id": exploration.get("id"),
            "tables": {**tables, "tasks": [task], "explorations": [exploration]},
        }
    if magic != b"\x28\xb5\x2f\xfd":
        raise ValueError("unsupported archive encoding")
    if zstandard.get_frame_parameters(source.read(18)).window_size > MAX_WINDOW_BYTES:
        raise ValueError("archive decompression window exceeds statistics read limit")
    source.seek(0)
    with zstandard.ZstdDecompressor(max_window_size=MAX_WINDOW_BYTES).stream_reader(source, closefd=False) as decoder:
        limited = _BoundedReader(decoder, MAX_SCAN_BYTES, deadline)
        with tarfile.open(fileobj=limited, mode="r|") as archive:
            for number, member in enumerate(archive, 1):
                if number > MAX_MEMBERS:
                    raise ValueError("archive contains too many entries for statistics backfill")
                name = PurePosixPath(member.name)
                if name.is_absolute() or ".." in name.parts or "\\" in member.name:
                    raise ValueError("unsafe archive member")
                if not (member.isfile() or member.isdir()) or member.size < 0:
                    raise ValueError("unsupported archive member")
                if name.as_posix() != "manifest.json":
                    continue
                if not member.isfile() or member.size > MAX_MANIFEST_BYTES:
                    raise ValueError("archive manifest exceeds statistics read limit")
                stream = archive.extractfile(member)
                if stream is None:
                    raise ValueError("archive manifest is missing")
                with stream:
                    return json.loads(stream.read(MAX_MANIFEST_BYTES + 1))
    raise ValueError("archive manifest is missing")


def read_statistics(row, data_dir, deadline):
    """Read one validated package without extracting traffic, evidence or task files."""
    _time_left(deadline)
    path = _managed_archive(data_dir, row["archive_path"])
    expected = row.get("sha256") or ""
    if not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise ValueError("archive checksum is unavailable")
    with path.open("rb") as source:
        import os

        before = os.fstat(source.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_ARCHIVE_BYTES:
            raise ValueError("archive exceeds statistics read limit or is not a regular file")
        digest = hashlib.sha256()
        while chunk := source.read(1 << 20):
            _time_left(deadline)
            digest.update(chunk)
        if digest.hexdigest() != expected:
            raise ValueError("archive integrity check failed")
        source.seek(0)
        manifest = _manifest(source, deadline)
        after = os.fstat(source.fileno())
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        ):
            raise ValueError("archive changed while statistics were read")
    if not isinstance(manifest, dict) or manifest.get("format_version") not in (1, 2, 3):
        raise ValueError("unsupported archive manifest")
    tables = manifest.get("tables")
    if not isinstance(tables, dict):
        raise ValueError("invalid archive tables")
    for table, expected_id in (("tasks", row["task_id"]), ("explorations", row["expected_exploration_id"])):
        records = tables.get(table)
        if not isinstance(records, list) or len(records) != 1 or not isinstance(records[0], dict):
            raise ValueError("invalid archive identity")
        key = "task_id" if table == "tasks" else "exploration_id"
        if records[0].get("id") != expected_id or manifest.get(key) != expected_id:
            raise ValueError("archive manifest identity mismatch")
    if tables["tasks"][0].get("exploration_id") != row["expected_exploration_id"]:
        raise ValueError("archive task exploration identity mismatch")
    findings = tables.get("findings")
    if not isinstance(findings, list) or len(findings) > MAX_FINDINGS:
        raise ValueError("archive findings are unavailable or exceed statistics limit")
    counts = manifest.get("data_counts", {})
    if not isinstance(counts, dict) or ("findings" in counts and counts["findings"] != len(findings)):
        raise ValueError("archive finding count mismatch")
    severity, statuses, verifications, classes = Counter(), Counter(), Counter(), set()
    for index, finding in enumerate(findings):
        if index % 1024 == 0:
            _time_left(deadline)
        if not isinstance(finding, dict) or finding.get("task_id", row["task_id"]) != row["task_id"]:
            raise ValueError("archive finding ownership mismatch")
        values = [finding.get(key) for key in ("severity", "status", "verification_status", "vulnclass")]
        if any(value is not None and not isinstance(value, str) for value in values):
            raise ValueError("invalid archive finding dimension")
        severity[values[0] or "info"] += 1
        statuses[values[1] or "pending"] += 1
        verifications[values[2] or "unverified"] += 1
        if values[3]:
            classes.add(values[3])
    return {
        "findings": dict(severity),
        "finding_statuses": dict(statuses),
        "finding_verifications": dict(verifications),
        "finding_vulnclasses": sorted(classes),
    }


async def supplement(row, data_dir, deadline):
    """Fill missing dimensions once, preserving newer aggregates and unknown keys."""
    aggregate = row.get("aggregate_stats") or {}
    if all(key in aggregate for key in DIMENSIONS):
        return aggregate, None
    warning = None
    async with task_guard(row["task_id"]), pool().acquire() as conn, conn.transaction():
        task = await conn.fetchrow("SELECT * FROM tasks WHERE id=$1 FOR SHARE", row["task_id"])
        current = await conn.fetchrow("SELECT * FROM task_archives WHERE id=$1 FOR UPDATE", row["id"])
        if not task or not task["archived_at"] or not current:
            return {}, None
        current = decoded(current)
        aggregate = current.get("aggregate_stats") or {}
        missing = [key for key in DIMENSIONS if key not in aggregate]
        if not missing:
            return aggregate, None
        current["expected_exploration_id"] = task["exploration_id"]
        try:
            dimensions = await asyncio.to_thread(read_statistics, current, data_dir, deadline)
        except (OSError, ValueError, EOFError, tarfile.TarError, zstandard.ZstdError) as exc:
            warning = {
                "archive_id": row["id"],
                "task_id": row["task_id"],
                "missing_dimensions": missing,
                "error": "Legacy archive statistics unavailable: " + str(exc),
            }
            log.warning("Archive %s statistics backfill failed: %s", row["id"], exc)
        else:
            aggregate = {**aggregate, **{key: dimensions[key] for key in missing}}
            await conn.execute(
                "UPDATE task_archives SET aggregate_stats=$2::jsonb WHERE id=$1", row["id"], json.dumps(aggregate)
            )
    return aggregate, warning
