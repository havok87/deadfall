from __future__ import annotations

import shutil
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import FileResponse

from deadfall.server.auth import require_auth
from deadfall.server.file_paths import entries, within

router = APIRouter(prefix="/api/workspace", tags=["workspace"], dependencies=[Depends(require_auth)])


def root(request):
    path = Path(request.app.state.data_dir) / "workspace"
    path.mkdir(parents=True, exist_ok=True)
    return path.resolve()


@router.get("/list")
async def list_files(request: Request, path: str = ""):
    base = root(request)
    target = within(base, path)
    if not target.is_dir():
        raise HTTPException(404, "directory not found")
    return {"path": path, "entries": entries(base, target)}


@router.get("/read")
async def read_file(request: Request, path: str):
    target = within(root(request), path)
    if not target.is_file():
        raise HTTPException(404, "file not found")
    size = target.stat().st_size
    if size > 2 * 1024 * 1024:
        return {"path": path, "size": size, "binary": True, "too_large": True}
    data = target.read_bytes()
    try:
        text = data.decode("utf-8")
        if "\x00" in text:
            raise UnicodeError()
        return {"path": path, "size": size, "binary": False, "content": text}
    except UnicodeError:
        return {"path": path, "size": size, "binary": True}


@router.post("/write")
async def write_file(request: Request, body: dict):
    target = within(root(request), body.get("path", ""), allow_root=False)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(body.get("content", ""))
    return {"ok": True, "path": body["path"]}


@router.post("/mkdir")
async def mkdir(request: Request, body: dict):
    target = within(root(request), body.get("path", ""), allow_root=False)
    target.mkdir(parents=True, exist_ok=True)
    return {"ok": True, "path": body["path"]}


@router.delete("/delete")
async def delete_file(request: Request, path: str):
    target = within(root(request), path, allow_root=False)
    if not target.exists():
        raise HTTPException(404, "path not found")
    if target.is_dir():
        shutil.rmtree(target)
    else:
        target.unlink()
    return {"ok": True}


@router.get("/download")
async def download(request: Request, path: str):
    target = within(root(request), path, allow_root=False)
    if not target.is_file():
        raise HTTPException(404, "file not found")
    return FileResponse(target, filename=target.name)


@router.post("/upload")
async def upload(request: Request, path: str = ""):
    base = root(request)
    directory = within(base, path)
    directory.mkdir(parents=True, exist_ok=True)
    saved, total = [], 0
    async with request.form(max_part_size=512 * 1024 * 1024) as form:
        for _, file in form.multi_items():
            if not hasattr(file, "filename"):
                continue
            name = Path(file.filename or "upload").name
            target = within(base, str(Path(path) / name), allow_root=False)
            with target.open("wb") as stream:
                while chunk := await file.read(1024 * 1024):
                    total += len(chunk)
                    if total > 512 * 1024 * 1024:
                        raise HTTPException(413, "upload too large")
                    stream.write(chunk)
            saved.append({"name": name, "path": target.relative_to(base).as_posix(), "size": target.stat().st_size})
    return {"uploaded": saved}
