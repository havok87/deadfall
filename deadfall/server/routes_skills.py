from __future__ import annotations

import io
import re
import shutil
import stat
import tempfile
import os
import uuid
import zipfile
from pathlib import Path

import yaml
from fastapi import APIRouter, Depends, HTTPException, Request, UploadFile

from deadfall.config.config import skill_dir
from deadfall.db.connection import pool
from deadfall.db.skill_stats import stats
from deadfall.server.auth import require_auth
from deadfall.server.file_paths import entries, within
from deadfall.skills.loader import _parse_frontmatter

router = APIRouter(prefix="/api/skills", tags=["skills"], dependencies=[Depends(require_auth)])


def root(request):
    base = Path(request.app.state.skill_dir or skill_dir()).resolve()
    base.mkdir(parents=True, exist_ok=True)
    return base


def name_path(request, name):
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", name) or name in (".", ".."):
        raise HTTPException(400, "invalid skill name")
    return within(root(request), name, allow_root=False)


def skill_file(request, name, file):
    directory = name_path(request, name)
    if not directory.is_dir():
        raise HTTPException(404, "skill not found")
    return within(directory, file, allow_root=False)


def document(meta, body):
    return "---\n" + yaml.safe_dump(meta, sort_keys=False, allow_unicode=True).strip() + "\n---\n\n" + body


@router.get("")
async def list_skills(request: Request):
    usage = {s["skill"]: s for s in await stats()}
    result = []
    for directory in sorted(root(request).iterdir()):
        if not directory.is_dir() or directory.is_symlink() or directory.name.startswith("."):
            continue
        meta = {}
        manifest = directory / "SKILL.md"
        if manifest.is_file() and not manifest.is_symlink():
            try:
                meta, _ = _parse_frontmatter(manifest.read_text())
            except (OSError, UnicodeError):
                pass
        stat = usage.get(directory.name, {})
        item = {
            **{k: meta[k] for k in ("description", "license", "compatibility") if isinstance(meta.get(k), str)},
            "mcps": [m for m in meta.get("mcps", []) if isinstance(m, str)] if isinstance(meta.get("mcps"), list) else [],
            "name": directory.name,
            "files": file_names(directory),
            "calls": stat.get("calls", 0),
            "tasks": stat.get("tasks", 0),
            "usage_agents": stat.get("agents", []),
        }
        if stat.get("last_used"):
            item["last_used"] = stat["last_used"]
        result.append(item)
    return {"skills": result}


def file_names(directory):
    return sorted(r["path"] + ("/" if r["dir"] else "") for r in entries(directory, directory, recursive=True))


@router.get("/missing")
async def missing(limit: int = 20):
    rows = await stats(found=False)
    return {"missing": rows[:limit if 0 < limit <= 200 else 20]}


@router.post("", status_code=201)
async def create_skill(body: dict, request: Request):
    name = body.get("name", "")
    path = name_path(request, name)
    if path.exists():
        raise HTTPException(409, "skill already exists")
    if not body.get("description") and not body.get("content"):
        raise HTTPException(400, "description required")
    meta = {k: body[k] for k in ("name", "description", "license", "compatibility", "mcps") if k in body}
    content = body.get("content") or document(meta, body.get("instructions") or "# " + name + "\n")
    path.mkdir()
    (path / "SKILL.md").write_text(content)
    return {"name": name}


@router.post("/upload", status_code=201)
async def upload_skill(request: Request, file: UploadFile, overwrite: bool = False):
    data = await file.read(64 * 1024 * 1024 + 1)
    if len(data) > 64 * 1024 * 1024:
        raise HTTPException(413, "skill archive too large")
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise HTTPException(400, "a ZIP archive is required") from exc
    with archive:
        manifest = [info for info in archive.infolist() if not info.filename.startswith("__MACOSX/")]
        if sum(info.file_size for info in manifest) > 128 * 1024 * 1024 or len(manifest) > 5000:
            raise HTTPException(413, "expanded archive too large")
        from deadfall.server.skill_archive import filename, read as read_member
        try:
            names = {id(info):filename(info) for info in manifest}
        except (ValueError, UnicodeError) as exc:
            raise HTTPException(400, str(exc)) from exc
        candidates = [Path(names[id(info)]) for info in manifest if Path(names[id(info)]).name == "SKILL.md"]
        if not candidates:
            raise HTTPException(400, "archive must contain SKILL.md")
        shallow = min(len(path.parts) for path in candidates)
        candidates = [path for path in candidates if len(path.parts)==shallow]
        if len(candidates) != 1:
            raise HTTPException(400, "archive contains ambiguous skill roots")
        prefix = candidates[0].parent
        with tempfile.TemporaryDirectory(dir=root(request), prefix=".upload-") as temp:
            stage = Path(temp)
            files = []
            for info in manifest:
                if stat.S_ISLNK(info.external_attr >> 16):
                    raise HTTPException(400, "symlinks are not allowed in skill archives")
                raw = Path(names[id(info)])
                if ".." in raw.parts or raw.is_absolute() or "\\" in info.filename:
                    raise HTTPException(400, "invalid archive path")
                if prefix != Path(".") and not raw.is_relative_to(prefix):
                    continue
                relative = raw.relative_to(prefix).as_posix()
                target = within(stage, relative)
                if info.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    try:
                        target.write_bytes(read_member(archive, info))
                    except (ValueError, RuntimeError, NotImplementedError, zipfile.BadZipFile) as exc:
                        raise HTTPException(400, "invalid skill archive: " + str(exc)) from exc
                    files.append(relative)
            try:
                meta, _ = _parse_frontmatter((stage / "SKILL.md").read_text())
            except (UnicodeError, yaml.YAMLError) as exc:
                raise HTTPException(400, "SKILL.md must be valid UTF-8 with valid metadata") from exc
            name = meta.get("name") or (prefix.name if prefix != Path(".") else Path(file.filename or "skill.zip").stem)
            destination = name_path(request, name)
            if destination.exists() and not overwrite:
                raise HTTPException(409, "skill already exists")
            backup = destination.with_name(".backup-" + uuid.uuid4().hex)
            replaced = destination.exists()
            if replaced:
                os.replace(destination, backup)
            try:
                os.replace(stage, destination)
            except BaseException:
                if replaced:
                    os.replace(backup, destination)
                raise
            if replaced:
                shutil.rmtree(backup)
    return {"name": name, "files": len(files)}


@router.delete("/{name}")
async def delete_skill(name: str, request: Request):
    path = name_path(request, name)
    if not path.exists():
        raise HTTPException(404, "skill not found")
    shutil.rmtree(path)
    await pool().execute("DELETE FROM agent_skill_visibility WHERE skill_name=$1", name)
    return {"deleted": name}


@router.get("/{name}/usage")
async def usage(name: str, limit: int = 50):
    rows = await pool().fetch(
        """SELECT ts,coalesce(agent_key,'') AS agent_key,coalesce(task_id,0) AS task_id,
        coalesce(session_id,'') AS session_id,args_len FROM skill_usage
        WHERE skill=$1 AND found ORDER BY ts DESC,id DESC LIMIT $2""",
        name, limit if 0 < limit <= 200 else 50,
    )
    return {"calls": [dict(r) for r in rows]}


@router.put("/{name}/meta")
async def metadata(name: str, body: dict, request: Request):
    path = skill_file(request, name, "SKILL.md")
    meta, content = _parse_frontmatter(path.read_text())
    meta.update({k: body[k] for k in ("description", "license", "compatibility", "mcps") if k in body})
    path.write_text(document(meta, content))
    return {"ok": True}


@router.post("/{name}/dirs", status_code=201)
async def mkdir(name: str, body: dict, request: Request):
    path = skill_file(request, name, body.get("path", ""))
    path.mkdir(parents=True, exist_ok=True)
    return {"dir": body["path"]}


@router.get("/{name}/files")
async def files(name: str, request: Request):
    base = name_path(request, name)
    if not base.is_dir():
        raise HTTPException(404, "skill not found")
    return {"files": file_names(base)}


@router.get("/{name}/files/{file:path}")
async def read_file(name: str, file: str, request: Request):
    path = skill_file(request, name, file)
    if not path.is_file():
        raise HTTPException(404, "file not found")
    if path.stat().st_size > 4 * 1024 * 1024:
        raise HTTPException(413, "file too large")
    try:
        return {"file": file, "content": path.read_text()}
    except UnicodeError as exc:
        raise HTTPException(400, "binary file") from exc


@router.put("/{name}/files/{file:path}")
async def write_file(name: str, file: str, body: dict, request: Request):
    path = skill_file(request, name, file)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body.get("content", ""))
    return {"ok": True}


@router.delete("/{name}/files/{file:path}")
async def delete_file(name: str, file: str, request: Request):
    path = skill_file(request, name, file)
    if file == "SKILL.md":
        raise HTTPException(400, "delete the skill to remove SKILL.md")
    if not path.exists():
        raise HTTPException(404, "file not found")
    shutil.rmtree(path) if path.is_dir() else path.unlink()
    return {"deleted": file}
