"""Offline, lossless ARTEX traffic migration; source files are never mutated.

Run: python -m deadfall.traffic.migrate_legacy SOURCE_TRAFFIC_DIR DEADFALL_DATA_DIR
Stop both recorders first. Recover any Go archive deletion journals in ARTEX first.
"""

from __future__ import annotations
import argparse
import asyncio
import base64
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import tempfile
from deadfall.traffic.importer import install


def within(root, path):
    path = path.resolve()
    if not path.is_relative_to(root.resolve()):
        raise ValueError("legacy path escapes traffic root")
    return path


def read_blob(root, digest):
    if not re.fullmatch("[0-9a-f]{64}", digest):
        raise ValueError("invalid legacy blob digest")
    for bucket in ((digest[:2],), (digest[:2], digest[2:4])):
        path = within(root, root / "_blobs" / "sha256" / Path(*bucket) / (digest + ".bin"))
        if path.is_file():
            raw = path.read_bytes()
            if hashlib.sha256(raw).hexdigest() != digest:
                raise ValueError("legacy blob checksum mismatch")
            return raw
    raise ValueError("legacy blob missing: " + digest)


def read_http(root, relative, side):
    path = within(root, root / relative / ("request.http" if side == "req" else "response.http"))
    raw = path.read_bytes()
    separator = b"\r\n\r\n" if b"\r\n\r\n" in raw else b"\n\n"
    head, sep, body = raw.partition(separator)
    if not sep:
        raise ValueError("legacy HTTP exchange has no header/body boundary")
    match = re.search(rb"@blob sha256:([0-9a-f]{64})", body)
    if match:
        body = read_blob(root, match[1].decode())
    return head.decode("utf-8", "replace"), body


def export(root, destination):
    if (root / "_delete_staging").exists() and any((root / "_delete_staging").iterdir()):
        raise ValueError("recover ARTEX deletion staging journals in the original application before migration")
    dbpath = within(root, root / "_index" / "index.sqlite")
    if not dbpath.is_file():
        raise ValueError("ARTEX _index/index.sqlite not found")
    connection = sqlite3.connect(dbpath.as_uri() + "?mode=ro", uri=True)
    connection.row_factory = sqlite3.Row
    connection.execute("BEGIN")
    rows = []
    blobs = {}
    try:
        tables = {r[0] for r in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        for record in connection.execute("SELECT * FROM exchanges ORDER BY id"):
            item = dict(record)
            result = {k: item.get(k) for k in ("id", "host", "url", "method", "status", "content_type", "ts")}
            bodyrow = (
                connection.execute("SELECT * FROM exchange_bodies WHERE id=?", (item["id"],)).fetchone()
                if "exchange_bodies" in tables
                else None
            )
            bodyrow = dict(bodyrow) if bodyrow else None
            for side in ("req", "resp"):
                if bodyrow:
                    head = bodyrow.get(side + "_head") or ""
                    raw = bodyrow.get(side + "_body") or b""
                    if isinstance(raw, str):
                        raw = raw.encode()
                    if bodyrow.get(side + "_blob"):
                        raw = read_blob(root, bodyrow[side + "_blob"])
                elif item.get("path"):
                    head, raw = read_http(root, item["path"], side)
                else:
                    raise ValueError("legacy exchange body missing: " + item["id"])
                if item.get(side + "_len") is not None and len(raw) != item[side + "_len"]:
                    raise ValueError("legacy body length mismatch")
                result[side + "_head"] = head
                result[side + "_len"] = len(raw)
                if len(raw) > 256 * 1024:
                    digest = hashlib.sha256(raw).hexdigest()
                    blobs[digest] = raw
                    result[side + "_blob"] = digest
                else:
                    result[side + "_body"] = base64.b64encode(raw).decode()
            rows.append(result)
    finally:
        connection.close()
    (destination / "blobs").mkdir()
    for digest, raw in blobs.items():
        (destination / "blobs" / (digest + ".bin")).write_bytes(raw)
    source = destination / "traffic.json"
    source.write_text(json.dumps({"version": 1, "exchanges": rows, "blobs": list(blobs)}))
    return source, len(rows)


async def migrate(source, destination):
    source, destination = Path(source).resolve(), Path(destination).resolve()
    if source == destination or destination.is_relative_to(source):
        raise ValueError("destination must be separate from source")
    with tempfile.TemporaryDirectory(prefix="deadfall-traffic-migration-") as temporary:
        manifest, count = export(source, Path(temporary))
        await install(destination, manifest)
    return count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source")
    parser.add_argument("destination")
    args = parser.parse_args()
    print(json.dumps({"validated_exchanges": asyncio.run(migrate(args.source, args.destination))}))


if __name__ == "__main__":
    main()
