from __future__ import annotations

import hashlib
import logging
import asyncio
import os
import re
import uuid
from pathlib import Path

import aiofiles
import aiofiles.os

log = logging.getLogger("deadfall.evidence.store")


class EvidenceStore:
    def __init__(self, data_dir: str | Path) -> None:
        self._root = Path(data_dir) / "evidence"

    def _blob_path(self, h: str) -> Path:
        if not re.fullmatch(r"[0-9a-f]{64}", h):
            raise ValueError("invalid evidence hash")
        return self._root / h

    async def store_blob(self, content: bytes) -> str:
        h = hashlib.sha256(content).hexdigest()
        dest = self._blob_path(h)
        if await aiofiles.os.path.exists(dest):
            await self.get_blob(h, limit=0)
            return h
        await aiofiles.os.makedirs(self._root, exist_ok=True)
        tmp = dest.with_suffix("." + uuid.uuid4().hex + ".tmp")
        def publish():
            try:
                with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
                    f.write(content)
                    f.flush()
                    os.fsync(f.fileno())
                try:
                    # Publish without replacing a blob another writer just created.
                    os.link(tmp, dest)
                except FileExistsError:
                    self._read_verified(dest, h, 0)
            finally:
                tmp.unlink(missing_ok=True)
        await asyncio.to_thread(publish)
        return h

    async def get_blob(self, h: str, *, limit: int = -1) -> bytes | None:
        p = self._blob_path(h)
        try:
            return await asyncio.to_thread(self._read_verified, p, h, limit)
        except FileNotFoundError:
            return None

    @staticmethod
    def _read_verified(path: Path, expected: str, limit: int) -> bytes:
        digest = hashlib.sha256()
        parts, kept = [], 0
        # Hash the entire file even when only a prefix is requested. A damaged
        # tail must not make its prefix usable as immutable verified evidence.
        with path.open("rb") as f:
            while chunk := f.read(1 << 20):
                digest.update(chunk)
                selected = chunk if limit < 0 else chunk[:max(0, limit - kept)]
                if selected:
                    parts.append(selected)
                    kept += len(selected)
        if digest.hexdigest() != expected:
            raise ValueError("evidence integrity check failed")
        return b"".join(parts)

    async def delete_blob(self, h: str) -> bool:
        p = self._blob_path(h)
        if not await aiofiles.os.path.exists(p):
            return False
        await aiofiles.os.remove(p)
        return True

    async def gc(self, referenced_hashes: set[str]) -> int:
        if not await aiofiles.os.path.exists(self._root):
            return 0
        removed = 0
        for name in await aiofiles.os.listdir(self._root):
            if name.endswith(".tmp"):
                continue
            if name not in referenced_hashes:
                await aiofiles.os.remove(self._root / name)
                removed += 1
        if removed:
            log.info("gc removed %d unreferenced blobs", removed)
        return removed
