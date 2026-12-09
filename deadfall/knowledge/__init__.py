"""Versioned, attributed security taxonomy pack (MITRE ATT&CK, OWASP WSTG, MITRE CWE) (PARITY-015)."""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_DATA_DIR = Path(__file__).resolve().parent / "data"
_SOURCES = ("attack", "wstg", "cwe")


@dataclass(frozen=True)
class SourceInfo:
    source: str
    title: str
    license: str
    license_url: str
    source_url: str
    retrieved_at: str
    entries: int


@dataclass
class _Source:
    info: SourceInfo
    entries: list[dict[str, Any]]
    by_id: dict[str, int]


class KnowledgePack:
    def __init__(self, sources: dict[str, _Source]) -> None:
        self._sources = sources
        self._names = sorted(sources.keys())

    def source_names(self) -> list[str]:
        return list(self._names)

    def source_info(self, name: str) -> SourceInfo | None:
        src = self._sources.get(str(name or "").strip().lower())
        return src.info if src else None

    def search(self, source: str, query: str, limit: int = 5) -> tuple[list[dict[str, Any]], int]:
        key = str(source or "").strip().lower()
        src = self._sources.get(key)
        if src is None:
            raise ValueError(f"unknown knowledge source {source!r} (valid: {', '.join(self._names)})")
        q = str(query or "").strip()
        if not q:
            raise ValueError("query is required")
        exact_idx = src.by_id.get(q.upper())
        if exact_idx is not None:
            return [src.entries[exact_idx]], 1
        lower_q = q.lower()
        tokens = lower_q.split()
        if not tokens:
            raise ValueError("query is required")

        hits: list[tuple[int, str, dict[str, Any]]] = []
        for entry in src.entries:
            eid = str(entry.get("id", ""))
            name = str(entry.get("name", ""))
            cats = " ".join(str(c) for c in (entry.get("category") or []))
            hay = f"{eid} {name} {cats} {entry.get('status', '')} {entry.get('description', '')}".lower()
            if not all(tok in hay for tok in tokens):
                continue
            score = 1
            lname = name.lower()
            lid = eid.lower()
            if lname.startswith(lower_q):
                score += 4
            elif lower_q in lname:
                score += 3
            if lid.startswith(lower_q):
                score += 2
            hits.append((score, eid, entry))

        hits.sort(key=lambda item: (-item[0], item[1]))
        total = len(hits)
        capped = max(1, min(int(limit or 5), 20))
        return [item[2] for item in hits[:capped]], total


_lock = threading.Lock()
_default_pack: KnowledgePack | None = None


def load(data_dir: Path | str = _DATA_DIR) -> KnowledgePack:
    root = Path(data_dir)
    loaded: dict[str, _Source] = {}
    for name in _SOURCES:
        path = root / f"{name}.json"
        raw = json.loads(path.read_text(encoding="utf-8"))
        if raw.get("source") != name:
            raise ValueError(f"knowledge: {name}.json declares source {raw.get('source')!r}")
        entries = raw.get("entries") or []
        if not entries:
            raise ValueError(f"knowledge: {name} has no entries")
        by_id: dict[str, int] = {}
        for idx, entry in enumerate(entries):
            eid = str(entry.get("id") or "").strip().upper()
            ename = str(entry.get("name") or "").strip()
            if not eid or not ename:
                raise ValueError(f"knowledge: {name} has an entry without id or name")
            if eid in by_id:
                raise ValueError(f"knowledge: {name} has duplicate id {eid}")
            by_id[eid] = idx
        info = SourceInfo(
            source=name,
            title=str(raw.get("title") or ""),
            license=str(raw.get("license") or ""),
            license_url=str(raw.get("license_url") or ""),
            source_url=str(raw.get("source_url") or ""),
            retrieved_at=str(raw.get("retrieved_at") or ""),
            entries=len(entries),
        )
        loaded[name] = _Source(info=info, entries=entries, by_id=by_id)
    return KnowledgePack(loaded)


def default() -> KnowledgePack:
    global _default_pack
    if _default_pack is None:
        with _lock:
            if _default_pack is None:
                _default_pack = load()
    return _default_pack
