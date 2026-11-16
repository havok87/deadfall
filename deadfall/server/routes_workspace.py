from __future__ import annotations

import shutil
from contextlib import asynccontextmanager, AsyncExitStack
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import FileResponse

from deadfall.server.auth import require_auth
from deadfall.server.file_paths import entries, within as _within

router = APIRouter(prefix="/api/workspace", tags=["workspace"], dependencies=[Depends(require_auth)])


VISIBLE_ROOTS = frozenset(("workspace", "tasks", "conversations"))


def root(request):
    path = Path(request.app.state.data_dir).resolve()
    for name in VISIBLE_ROOTS:
        (path / name).mkdir(parents=True, exist_ok=True)
    return path


def within(base, relative, *, allow_root=True):
    # Keep the historical workspace mount available while exposing actual run artifacts.
    parts = Path(relative).parts
    if not parts:
        if not allow_root:
            raise HTTPException(400, "operation on root directory is not permitted")
        return base
    if parts[0] not in VISIBLE_ROOTS:
        relative = str(Path("workspace") / relative)
    target = _within(base, relative, allow_root=allow_root)
    if not any(target == base/name or base/name in target.parents for name in VISIBLE_ROOTS):
        raise HTTPException(400, "path is outside visible workspace roots")
    from deadfall.server.auth import _key_dir
    keys = _key_dir().resolve()
    if target == keys or keys in target.parents:
        raise HTTPException(400, "signing keys are outside the workspace")
    return target


@asynccontextmanager
async def mutation(request, path):
    from deadfall.db.connection import pool
    from deadfall.db.lifecycle import lock_task, LifecycleConflict
    from deadfall.server.auth import _key_dir
    base = root(request)
    target = within(base,path,allow_root=False)
    if target in _key_dir().resolve().parents:
        raise HTTPException(400,"operation would modify a signing key directory")
    parts = target.relative_to(base).parts
    if len(parts)<2 and parts[0] in ("tasks","conversations"):
        raise HTTPException(400,"operation on a run mount is not permitted")
    async with AsyncExitStack() as stack:
        if parts[0] in ("tasks","conversations"):
            if not parts[1].isdigit():
                raise HTTPException(400,"invalid run directory")
            conn=await stack.enter_async_context(pool().acquire())
            await stack.enter_async_context(conn.transaction())
            if parts[0]=="tasks":
                try:
                    await lock_task(conn,int(parts[1]),shared=True)
                except LifecycleConflict as exc:
                    raise HTTPException(409,str(exc)) from exc
            elif not await conn.fetchval("SELECT id FROM conversations WHERE id=$1 FOR SHARE",int(parts[1])):
                raise HTTPException(404,"conversation not found")
        yield base,target


@router.get("/list")
async def list_files(request: Request, path: str = ""):
    base = root(request)
    target = within(base, path)
    if not target.is_dir():
        raise HTTPException(404, "directory not found")
    listing = entries(base, target)
    if target == base:
        listing = [item for item in listing if item["name"] in VISIBLE_ROOTS]
    from deadfall.server.auth import _key_dir
    keys = _key_dir().resolve()
    listing = [item for item in listing if (base/item["path"]).resolve() != keys and keys not in (base/item["path"]).resolve().parents]
    return {"path": path, "entries": listing}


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
    async with mutation(request,body.get("path", "")) as (_,target):
        target.parent.mkdir(parents=True,exist_ok=True)
        target.write_text(body.get("content", ""))
    return {"ok":True,"path":body["path"]}


@router.post("/mkdir")
async def mkdir(request: Request, body: dict):
    async with mutation(request,body.get("path", "")) as (_,target):
        target.mkdir(parents=True,exist_ok=True)
    return {"ok":True,"path":body["path"]}


@router.delete("/delete")
async def delete_file(request: Request, path: str):
    async with mutation(request,path) as (_,target):
        if not target.exists():
            raise HTTPException(404,"path not found")
        if target.is_dir():
            shutil.rmtree(target)
        else:
            target.unlink()
    return {"ok":True}


@router.get("/download")
async def download(request: Request, path: str):
    target = within(root(request), path, allow_root=False)
    if not target.is_file():
        raise HTTPException(404, "file not found")
    return FileResponse(target, filename=target.name)


@router.post("/upload")
async def upload(request: Request, path: str = ""):
    path=path or "workspace"
    async with mutation(request,path) as (base,directory):
        directory.mkdir(parents=True,exist_ok=True)
        saved,total=[],0
        async with request.form(max_part_size=512*1024*1024) as form:
            for _,file in form.multi_items():
                if not hasattr(file,"filename"):
                    continue
                name=Path(file.filename or "upload").name
                target=within(base,str(directory.relative_to(base)/name),allow_root=False)
                with target.open("wb") as stream:
                    while chunk:=await file.read(1024*1024):
                        total+=len(chunk)
                        if total>512*1024*1024:
                            raise HTTPException(413,"upload too large")
                        stream.write(chunk)
                saved.append({"name":name,"path":target.relative_to(base).as_posix(),"size":target.stat().st_size})
        return {"uploaded":saved}
