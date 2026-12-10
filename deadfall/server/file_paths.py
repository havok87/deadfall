from pathlib import Path

from fastapi import HTTPException

from deadfall.guard.hardening import safe_resolve_within


def within(root: Path, relative: str, *, allow_root=True) -> Path:
    try:
        return safe_resolve_within(root, relative, allow_root=allow_root)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


def entries(root, target, recursive=False):
    result = []
    for path in target.rglob("*") if recursive else target.iterdir():
        if path.is_symlink():
            continue
        stat = path.stat()
        result.append(
            {
                "name": path.name,
                "path": path.relative_to(root).as_posix(),
                "dir": path.is_dir(),
                "size": stat.st_size,
                "mtime": int(stat.st_mtime * 1000),
            }
        )
    return sorted(result, key=lambda r: (not r["dir"], r["name"].lower()))
