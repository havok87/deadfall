from pathlib import Path

from fastapi import HTTPException


def within(root: Path, relative: str, *, allow_root=True) -> Path:
    root = root.resolve()
    if "\x00" in relative or Path(relative).is_absolute():
        raise HTTPException(400, "invalid path")
    path = (root / relative).resolve()
    if root not in path.parents and path != root:
        raise HTTPException(400, "path escapes root")
    if path == root and not allow_root:
        raise HTTPException(400, "operation on root directory is not permitted")
    return path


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
