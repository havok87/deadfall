from __future__ import annotations

import json
import shutil
import tempfile
from datetime import datetime, timezone, timedelta
from pathlib import Path
from urllib.parse import urlsplit

from deadfall.db.connection import pool
from deadfall.db.records import decoded
from deadfall.server.archive_codec import VERSION, LLM_RECORDS, read_package, write_package
from deadfall.server.archive_payload import export_evidence, export_traffic, install_evidence, install_traffic

# The order is also the restore dependency order. Shared assets and evidence
# blobs stay independent of task deletion; only owned rows are removed.
OWNED = {
    "assets": ("id", "assets"),
    "conversations": ("id", "conversations"),
    "conversation_activities": ("conversation_id", "conversations"),
    "traffic_evidence_snapshots": ("id", "snapshots"),
    "task_llm_profiles": ("task_id", "task"),
    "task_relations": ("task_id", "task"),
    "llm_records": ("task_id", "text_task"),
    "llm_usage": ("task_id", "text_task"),
    "intercept_pending": ("task_id", "text_task"),
    "target_pins": ("task_id", "task"),
    "tool_usage": ("task_id", "task"),
    "skill_usage": ("task_id", "task"),
    "exploration_nodes": ("exploration_id", "exp"),
    "task_asset_links": ("task_id", "task"),
    "exploration_edges": ("exploration_id", "exp"),
    "exploration_anchors": ("node_id", "nodes"),
    "task_constraints": ("exploration_id", "exp"),
    "task_scope": ("task_id", "task"),
    "coverage_ledger": ("task_id", "task"),
    "coverage_ledger_history": ("task_id", "task"),
    "task_credentials": ("task_id", "task"),
    "task_intercept_rules": ("task_id", "task"),
    "findings": ("task_id", "task"),
    "finding_retests": ("finding_id", "findings"),
    "finding_traffic_bindings": ("finding_id", "findings"),
    "activity": ("exploration_id", "exp"),
    "side_question_sessions": ("task_id", "task"),
    "side_question_requests": ("session_key", "sessions"),
}


def default(value):
    if hasattr(value, "isoformat"):
        return value.isoformat()
    return str(value)


async def create_archive(task_id: int, data_dir: str) -> str:
    from deadfall.server.task_file_operations import task_guard

    async with task_guard(task_id):
        return await _create_guarded(task_id, data_dir)


async def _create_guarded(task_id: int, data_dir: str) -> str:
    from deadfall.server.task_file_operations import settle_pending
    from deadfall.server.conversation_runtime import get_runtime
    from deadfall.server.routes_side_questions import drain_task

    await settle_pending(task_id, Path(data_dir).resolve().parent)
    task = await pool().fetchrow("SELECT status,queued FROM tasks WHERE id=$1", task_id)
    if not task:
        raise ValueError("task not found")
    if task["status"] == "running" or task["queued"]:
        raise ValueError("pause the task before archiving")
    try:
        runtime = get_runtime()
    except RuntimeError:
        runtime = None
    if runtime is not None:
        await runtime.block_task(task_id)
    try:
        await drain_task(task_id)
        with tempfile.TemporaryDirectory(prefix="deadfall-archive-") as temporary:
            return await _create_archive(task_id, data_dir, Path(temporary))
    finally:
        if runtime is not None:
            await runtime.unblock_task(task_id)


async def _create_archive(task_id: int, data_dir: str, payload: Path) -> str:
    from deadfall.server import task_file_operations as files
    from deadfall.evidence.collector import EVIDENCE_LOCK_KEY

    root = Path(data_dir).resolve()
    root.mkdir(parents=True, exist_ok=True)
    path = root / f"task_{task_id}.tar.zst"
    async with pool().acquire() as conn, conn.transaction(isolation="repeatable_read"):
        await conn.execute("SELECT pg_advisory_xact_lock($1)", EVIDENCE_LOCK_KEY)
        task = await conn.fetchrow("SELECT * FROM tasks WHERE id=$1 FOR UPDATE", task_id)
        if not task:
            raise ValueError("task not found")
        if task["status"] == "running" or task["queued"]:
            raise ValueError("pause the task before archiving")
        if task["deleting_at"] or (task["deleted_at"] and not task["archived_at"]):
            raise ValueError("task is being deleted")
        if task["archived_at"]:
            saved = await conn.fetchval("SELECT archive_path FROM task_archives WHERE task_id=$1", task_id)
            if saved:
                return saved
        if await conn.fetchval(
            "SELECT r.task_id FROM task_relations r JOIN tasks t ON t.id=r.task_id WHERE r.source_task_id=$1 AND t.deleted_at IS NULL AND t.archived_at IS NULL LIMIT 1",
            task_id,
        ):
            raise ValueError("task is a source of an unarchived task")
        eid = task["exploration_id"]
        package = {
            "format_version": VERSION,
            "task": decoded(task),
            "exploration": decoded(await conn.fetchrow("SELECT * FROM explorations WHERE id=$1", eid)),
            "tables": {},
        }
        counts = {}
        for table, (column, scope) in OWNED.items():
            if table == "llm_records":
                output = payload / LLM_RECORDS
                output.parent.mkdir(parents=True, exist_ok=True)
                count = 0
                with output.open("w") as stream:
                    async for row in conn.cursor(
                        "SELECT row_to_json(r)::text AS row FROM llm_records r WHERE task_id=$1 ORDER BY id", str(task_id)
                    ):
                        stream.write(row["row"] + "\n")
                        count += 1
                package["tables"][table] = []
                counts[table] = count
                continue
            if scope in ("task", "exp"):
                if table in ("skill_usage", "tool_usage"):
                    rows = await conn.fetch(f"SELECT * FROM {table} WHERE task_id=$1 OR exploration_id=$2", task_id, eid)
                else:
                    rows = await conn.fetch(f"SELECT * FROM {table} WHERE {column}=$1", task_id if scope == "task" else eid)
            elif scope == "text_task":
                if table == "llm_usage":
                    rows = await conn.fetch("SELECT * FROM llm_usage WHERE task_id=$1 OR exploration_id=$2", str(task_id), eid)
                else:
                    rows = await conn.fetch(f"SELECT * FROM {table} WHERE task_id=$1", str(task_id))
            elif scope == "assets":
                rows = await conn.fetch(
                    "SELECT * FROM assets WHERE $1=ANY(task_ids) OR id IN (SELECT asset_id FROM task_asset_links WHERE task_id=$1) OR id IN (SELECT asset_id FROM exploration_anchors a JOIN exploration_nodes n ON n.id=a.node_id WHERE n.exploration_id=$2) OR id IN (SELECT value::bigint FROM findings f CROSS JOIN LATERAL jsonb_array_elements_text(CASE WHEN jsonb_typeof(f.asset_ids)='array' THEN f.asset_ids ELSE '[]'::jsonb END) value WHERE f.task_id=$1 AND value ~ '^[0-9]+$')",
                    task_id,
                    eid,
                )
            elif scope == "conversations":
                rows = await conn.fetch(
                    f"SELECT * FROM {table} WHERE {column} IN (SELECT conversation_id FROM finding_retests r JOIN findings f ON f.id=r.finding_id WHERE f.task_id=$1)",
                    task_id,
                )
            elif scope == "snapshots":
                rows = await conn.fetch(
                    "SELECT s.* FROM traffic_evidence_snapshots s WHERE EXISTS (SELECT 1 FROM finding_traffic_bindings b JOIN findings f ON f.id=b.finding_id WHERE b.snapshot_id=s.id AND f.task_id=$1)",
                    task_id,
                )
            elif scope == "nodes":
                rows = await conn.fetch(
                    f"SELECT * FROM {table} WHERE node_id IN (SELECT id FROM exploration_nodes WHERE exploration_id=$1)",
                    eid,
                )
            elif scope == "findings":
                rows = await conn.fetch(
                    f"SELECT * FROM {table} WHERE finding_id IN (SELECT id FROM findings WHERE task_id=$1)", task_id
                )
            else:
                rows = await conn.fetch(
                    f"SELECT * FROM {table} WHERE session_key IN (SELECT session_key FROM side_question_sessions WHERE task_id=$1)",
                    task_id,
                )
            package["tables"][table] = [decoded(r) for r in rows]
            counts[table] = len(rows)
        package["tables"]["tasks"] = [package["task"]]
        package["tables"]["explorations"] = [package["exploration"]]
        counts["tasks"], counts["explorations"] = 1, 1
        task_dir = root.parent / "tasks" / str(task_id)
        if task_dir.is_dir():
            shutil.copytree(task_dir, payload / "files" / "tasks" / str(task_id), symlinks=True)
        transcripts = []
        for entry in (root.parent / "transcripts").glob(f"exp{eid}-*"):
            if entry.is_symlink() or not (entry.is_dir() or entry.suffix == ".jsonl"):
                continue
            destination = payload / "files" / "transcripts" / entry.name
            destination.parent.mkdir(parents=True, exist_ok=True)
            if entry.is_dir():
                shutil.copytree(entry, destination, symlinks=True)
            else:
                shutil.copy2(entry, destination)
            transcripts.append(entry)
        # Old Python evidence used UUIDs. Native readers verify metadata hashes,
        # so translate IDs and their references in the package without changing
        # the live shared evidence store.
        from deadfall.evidence.identity import normalize_snapshot, snapshot_id

        snapshot_ids = {}
        snapshots = []
        for snapshot in package["tables"]["traffic_evidence_snapshots"]:
            normalized = normalize_snapshot(snapshot)
            normalized["id"] = snapshot_id(normalized)
            snapshot_ids[snapshot["id"]] = normalized["id"]
            snapshots.append(normalized)
        package["tables"]["traffic_evidence_snapshots"] = snapshots
        for binding in package["tables"]["finding_traffic_bindings"]:
            binding["snapshot_id"] = snapshot_ids[binding["snapshot_id"]]
        await export_evidence(root.parent, payload, snapshots)
        hosts = set()
        for asset in package["tables"]["assets"]:
            hosts.update(str(asset[key]).strip().lower() for key in ("domain", "ip") if asset.get(key))
            if asset.get("url"):
                host = urlsplit(asset["url"]).hostname
                if host:
                    hosts.add(host.lower())
        counts["traffic"] = await export_traffic(root.parent, payload, sorted(hosts), task_id=task_id)
        from collections import Counter
        from deadfall.db.records import update

        ledger = package["tables"]["llm_usage"]
        aggregate = {
            "tokens": {
                "calls": len(ledger),
                **{
                    out: sum(r.get(key, 0) or 0 for r in ledger)
                    for out, key in (
                        ("input_tokens", "input_tokens"),
                        ("output_tokens", "output_tokens"),
                        ("cache_read_tokens", "cache_read"),
                        ("cache_write_tokens", "cache_write"),
                    )
                },
            },
            "skills": dict(Counter(r["skill"] for r in package["tables"]["skill_usage"] if r["found"])),
            "tools": dict(Counter(r["tool_key"] for r in package["tables"]["tool_usage"])),
            "findings": dict(Counter(r["severity"] for r in package["tables"]["findings"])),
            "finding_statuses": dict(Counter(r["status"] for r in package["tables"]["findings"])),
            "finding_verifications": dict(Counter(r["verification_status"] for r in package["tables"]["findings"])),
            "finding_vulnclasses": sorted({r["vulnclass"] for r in package["tables"]["findings"] if r["vulnclass"]}),
        }
        from deadfall.db.skill_stats import summarize as summarize_skills

        aggregate["skill_stats"] = summarize_skills(package["tables"]["skill_usage"])
        aggregate["missing_skill_stats"] = summarize_skills(package["tables"]["skill_usage"], found=False)
        from deadfall.db.usage_views import summarize_ledger
        aggregate["token_profiles"] = summarize_ledger(ledger, ("profile_name",))
        aggregate["token_models"] = summarize_ledger(ledger, ("model",))
        daily = [{**r, "date": r["ts"].astimezone(timezone.utc).date().isoformat()} for r in ledger]
        aggregate["token_daily"] = summarize_ledger(daily, ("profile_name", "date"))
        legacy = [
            {
                **r,
                "date": r["created_at"].astimezone(timezone.utc).date().isoformat(),
                "cache_read": r["cache_read_tokens"],
                "cache_write": r["cache_write_tokens"],
            }
            for r in package["tables"]["activity"]
            if r["kind"] == "result"
        ]
        aggregate["legacy_token_daily"] = summarize_ledger(legacy, ("date",))
        manifest = {
            "format_version": VERSION, "created_at": datetime.now(timezone.utc),
            "task_id": task_id, "exploration_id": eid,
            "source_task_ids": [r["source_task_id"] for r in package["tables"]["task_relations"]],
            "hosts": sorted(hosts), "exclusive_hosts": [], "exclusive_asset_ids": [],
            "tables": package["tables"], "data_counts": counts, "aggregate_stats": aggregate,
            "streamed_tables": {"llm_records": LLM_RECORDS},
        }
        exclusive_assets = await conn.fetch(
            "SELECT a.id FROM assets a WHERE a.id=ANY($1::bigint[]) AND a.company_id IS NULL "
            "AND NOT EXISTS(SELECT 1 FROM unnest(a.task_ids) owner WHERE owner<>$2) "
            "AND NOT EXISTS(SELECT 1 FROM task_asset_links l WHERE l.asset_id=a.id AND l.task_id<>$2) "
            "AND NOT EXISTS(SELECT 1 FROM exploration_anchors x JOIN exploration_nodes n ON n.id=x.node_id WHERE x.asset_id=a.id AND n.exploration_id<>$3) "
            "AND NOT EXISTS(SELECT 1 FROM findings f WHERE f.task_id IS DISTINCT FROM $2 AND f.asset_ids @> to_jsonb(ARRAY[a.id]))",
            [a["id"] for a in package["tables"]["assets"]], task_id, eid)
        manifest["exclusive_asset_ids"] = [a["id"] for a in exclusive_assets]
        original_size, compressed_size, checksum = write_package(path, payload, manifest)
        cleanup = [str(task_dir.relative_to(root.parent)), *[str(p.relative_to(root.parent)) for p in transcripts]]
        operation = await files.prepare(task_id, "archive_cleanup",
            {"cleanup": cleanup, "delete_traffic_task": task_id}, connection=conn)
        # Publish a durable package before removing any hot rows.
        await conn.execute(
            "INSERT INTO task_archives(task_id,state,phase,progress,archive_path,sha256,compressed_size,original_size,task_name,task_description,task_goal,original_status,archived_at) VALUES($1,'ready','ready',100,$2,$3,$4,$5,$6,$7,$8,$9,now()) ON CONFLICT(task_id) DO UPDATE SET state='ready',phase='ready',progress=100,archive_path=EXCLUDED.archive_path,sha256=EXCLUDED.sha256,compressed_size=EXCLUDED.compressed_size,original_size=EXCLUDED.original_size,archived_at=now()",
            task_id, str(path), checksum, compressed_size, original_size,
            task["name"], task["description"], task["goal"], task["status"],
        )
        archive_id = await conn.fetchval("SELECT id FROM task_archives WHERE task_id=$1", task_id)
        await update(
            "task_archives",
            archive_id,
            {
                "format_version": VERSION,
                "data_counts": counts,
                "aggregate_stats": aggregate,
                "category_id_snapshot": task["category_id"],
                "category_name_snapshot": await conn.fetchval(
                    "SELECT name FROM task_categories WHERE id=$1", task["category_id"]
                )
                or "",
                "source_task_ids": [r["source_task_id"] for r in package["tables"]["task_relations"]],
                "remaining_timeout_seconds": max(
                    0, (task["timeout_seconds"] or 0) - int(task["duration_seconds"] or 0)
                ),
            },
            connection=conn,
        )
        for table in ("llm_records", "intercept_pending"):
            await conn.execute(f"DELETE FROM {table} WHERE task_id=$1", str(task_id))
        await conn.execute("DELETE FROM llm_usage WHERE task_id=$1 OR exploration_id=$2", str(task_id), eid)
        for table in ("skill_usage", "tool_usage"):
            await conn.execute(f"DELETE FROM {table} WHERE task_id=$1 OR exploration_id=$2", task_id, eid)
        for table in (
            "side_question_sessions",
            "findings",
            "task_asset_links",
            "task_llm_profiles",
            "task_relations",
            "task_scope",
            "coverage_ledger",
            "coverage_ledger_history",
            "task_credentials",
            "task_intercept_rules",
            "target_pins",
        ):
            await conn.execute(f"DELETE FROM {table} WHERE task_id=$1", task_id)
        await conn.execute("DELETE FROM activity WHERE exploration_id=$1", eid)
        await conn.execute("DELETE FROM task_constraints WHERE exploration_id=$1", eid)
        await conn.execute("DELETE FROM exploration_nodes WHERE exploration_id=$1", eid)
        await conn.execute("DELETE FROM assets WHERE id=ANY($1::bigint[])", manifest["exclusive_asset_ids"])
        await conn.execute("UPDATE assets SET task_ids=array_remove(task_ids,$1) WHERE $1=ANY(task_ids)", task_id)
        await conn.execute(
            "UPDATE tasks SET archived_at=now(),deleted_at=now(),paused=true,queued=false,run_token='' WHERE id=$1", task_id
        )
        await files.committed(conn, operation)
    warning = await files.finish(operation, root.parent)
    if warning:
        await pool().execute("UPDATE task_archives SET warnings=coalesce(warnings,'[]'::jsonb)||$2::jsonb WHERE task_id=$1", task_id, json.dumps([warning]))
    return str(path)


async def restore_archive(archive_path: str, *, data_dir: str | None = None, expected_task_id: int | None = None) -> int:
    path = Path(archive_path)
    if data_dir is None:
        root = path.parent.parent.parent if path.parent.name == "tasks" and path.parent.parent.name == "archives" else path.parent.parent
    else:
        root = Path(data_dir)
    with read_package(path) as (manifest, payload):
        task_id = int(manifest["task_id"])
        if expected_task_id is not None and task_id != expected_task_id:
            raise ValueError("archive task identity does not match its metadata")
        from deadfall.server.task_file_operations import task_guard, restore_guard, settle_pending

        async with task_guard(task_id):
            await settle_pending(task_id, root)
            async with restore_guard():
                return await _restore_manifest(manifest, payload, root)


async def _restore_manifest(manifest: dict, payload: Path, root: Path) -> int:
    from deadfall.server import task_file_operations as files
    from deadfall.evidence.collector import EVIDENCE_LOCK_KEY
    from deadfall.server.archive_restore import (
        insert_row, restore_stub, restore_assets, remap_assets, sanitize_row, synchronize_sequence,
    )

    task_id, eid = int(manifest["task_id"]), int(manifest["exploration_id"])
    tables = manifest["tables"]
    task, exploration = dict(tables["tasks"][0]), tables["explorations"][0]
    if task.get("exploration_id") != eid:
        raise ValueError("archive task exploration identity mismatch")
    warnings, operation = [], None
    try:
        async with pool().acquire() as conn, conn.transaction():
            await conn.execute("SELECT pg_advisory_xact_lock($1)", EVIDENCE_LOCK_KEY)
            current = await conn.fetchrow("SELECT * FROM tasks WHERE id=$1 FOR UPDATE", task_id)
            if not current or current["exploration_id"] != eid:
                raise ValueError("archive task/exploration stub is missing or mismatched")
            if current["archived_at"] is None and current["deleted_at"] is None:
                # Database restoration already committed; a retry only needs to
                # finish archive metadata/package cleanup in the caller.
                return task_id
            archive = await conn.fetchrow("SELECT * FROM task_archives WHERE task_id=$1", task_id)
            for key, target in (("category_id", "task_categories"), ("company_id", "companies"), ("llm_profile_id", "llm_profiles"), ("active_llm_profile_id", "llm_profiles")):
                if task.get(key) and not await conn.fetchval(f"SELECT id FROM {target} WHERE id=$1", task[key]):
                    warnings.append(f"{key} {task[key]} is unavailable; association skipped")
                    task[key] = None
            candidates = [(payload / "files" / "tasks" / str(task_id), root / "tasks" / str(task_id))]
            transcript_root = payload / "files" / "transcripts"
            if transcript_root.is_dir():
                for source in transcript_root.iterdir():
                    if not source.name.startswith(f"exp{eid}-"):
                        raise ValueError("archive transcript does not belong to this exploration")
                    candidates.append((source, root / "transcripts" / source.name))
            for source, destination in candidates:
                files.managed(root, destination.relative_to(root))
                if not source.exists():
                    continue
                if destination.exists() or destination.is_symlink():
                    raise ValueError(f"archive restore destination already exists: {destination}")
            operation = await files.prepare(task_id, "restore", {
                "installed": [str(destination.relative_to(root)) for source, destination in candidates if source.exists()]})
            await install_evidence(root, payload, tables.get("traffic_evidence_snapshots", []))
            await install_traffic(root, payload, operation_id=operation)
            for source, destination in candidates:
                if source.exists():
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    shutil.move(str(source), str(destination))
            asset_map = await restore_assets(conn, tables.get("assets", []), task_id, warnings)
            remap_assets(tables, asset_map)
            await restore_stub(conn, "explorations", exploration, {})
            overrides = {"archived_at": None, "deleted_at": None, "deleting_at": None, "run_token": "", "paused": True,
                         "status": "paused", "queued": False, "queued_at": None, "queue_mode": ""}
            if task.get("status") == "timeout":
                # Admission normally clears these for timeout tasks, but the
                # restored task deliberately presents as paused until started.
                overrides.update(first_run_at=None, deadline_at=None, paused_at=None)
            elif task.get("paused") and archive and task.get("timeout_seconds", 0) > 0:
                paused_at = datetime.now(timezone.utc)
                overrides["paused_at"] = paused_at
                overrides["deadline_at"] = paused_at + timedelta(seconds=max(0, archive["remaining_timeout_seconds"]))
            await restore_stub(conn, "tasks", task, overrides)
            position = 0
            for table in OWNED:
                if table == "assets":
                    continue
                for original in tables.get(table, []):
                    row = await sanitize_row(conn, table, original, warnings)
                    if row is None:
                        continue
                    if table == "task_llm_profiles":
                        row["position"] = position
                        position += 1
                    if table == "task_asset_links":
                        # Restoring assets fires the ownership trigger first.
                        # Replace its default link with archived provenance.
                        await conn.execute("DELETE FROM task_asset_links WHERE task_id=$1 AND asset_id=$2", row["task_id"], row["asset_id"])
                    shared = table in ("traffic_evidence_snapshots", "conversations", "conversation_activities")
                    await insert_row(conn, table, row, shared=shared)
            if manifest.get("streamed_tables"):
                count = 0
                with (payload / LLM_RECORDS).open() as stream:
                    for line in stream:
                        if not line.strip():
                            continue
                        row = json.loads(line)
                        if not isinstance(row, dict):
                            raise ValueError("archive streamed row must be an object")
                        await insert_row(conn, "llm_records", row)
                        count += 1
                if count != manifest.get("data_counts", {}).get("llm_records"):
                    raise ValueError("archive streamed LLM row count mismatch")
            for table in OWNED:
                await synchronize_sequence(conn, table)
            if archive:
                await conn.execute("UPDATE task_archives SET warnings=$2::jsonb,phase='database_restored',progress=85 WHERE id=$1", archive["id"], json.dumps(warnings))
            await files.committed(conn, operation)
    except BaseException:
        if operation:
            await files.finish(operation, root, commit=False)
        raise
    if operation:
        await files.finish(operation, root)
    return task_id
