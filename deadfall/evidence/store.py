from __future__ import annotations

import hashlib
import logging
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
            return h
        await aiofiles.os.makedirs(self._root, exist_ok=True)
        tmp = dest.with_suffix("." + uuid.uuid4().hex + ".tmp")
        async with aiofiles.open(tmp, "wb") as f:
            await f.write(content)
        await aiofiles.os.rename(tmp, dest)
        return h

    async def get_blob(self, h: str, *, limit: int = -1) -> bytes | None:
        p = self._blob_path(h)
        if not await aiofiles.os.path.exists(p):
            return None
        async with aiofiles.open(p, "rb") as f:
            return await f.read(limit)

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
