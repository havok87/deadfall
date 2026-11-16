"""Task deletion with a committed writer barrier and recoverable file quarantine."""
import json
import uuid
from pathlib import Path
from fastapi import HTTPException
from deadfall.db.connection import pool
from deadfall.db.records import decoded
from deadfall.db.lifecycle import lock_task
from deadfall.server import task_file_operations as files


async def delete_task(task_id, root, options, engine):
    async with files.task_guard(task_id):
        await files.settle_pending(task_id, root)
        return await _delete_task(task_id, root, options, engine)


async def _delete_task(task_id, root, options, engine):
    current = await pool().fetchrow('SELECT * FROM tasks WHERE id=$1', task_id)
    if not current:
        raise HTTPException(404, 'task not found')
    if current['deleted_at'] and not current['archived_at']:
        operation = await pool().fetchrow("SELECT * FROM task_file_operations WHERE task_id=$1 AND kind='delete' ORDER BY id DESC LIMIT 1", task_id)
        if operation:
            warning = await files.finish(operation['id'], root)
            operation = await pool().fetchrow('SELECT * FROM task_file_operations WHERE id=$1', operation['id'])
            return {**decoded(operation)['manifest'].get('result', {'deleted': str(task_id)}), **({'warning': warning} if warning else {})}
        return {'deleted': str(task_id)}
    result = dict(deleted=str(task_id), assets_deleted=0, assets_detached=0, traffic_deleted=0,
                  files_deleted=False, findings_deleted=0, llm_records_deleted=0)
    eid = current['exploration_id']
    token = uuid.uuid4().hex
    paths = [f'tasks/{task_id}'] if options.get('delete_files') else []
    if options.get('delete_files'):
        paths += [str(p.relative_to(root)) for p in (Path(root)/'transcripts').glob(f'exp{eid}-*') if p.is_dir() or p.suffix == '.jsonl']
    moves = [{'source': rel, 'staged': f'.task-operations/{token}/{i}'} for i, rel in enumerate(paths)]
    for move in moves:
        files.managed(root, move['source'])
        files.managed(root, move['staged'])
    manifest = {'moves': moves, 'delete_traffic_task': task_id if options.get('delete_traffic') else None, 'result': result}
    async with pool().acquire() as conn, conn.transaction():
        await lock_task(conn, task_id)
        await conn.execute("UPDATE tasks SET deleting_at=now(),run_token='',paused=true,queued=false,status='paused' WHERE id=$1", task_id)
        operation = await files.prepare(task_id, 'delete', manifest, connection=conn)
    runtime = None
    try:
        from deadfall.server.conversation_runtime import get_runtime
        from deadfall.server.routes_side_questions import drain_task
        try:
            runtime = get_runtime()
        except RuntimeError:
            pass
        if runtime:
            await runtime.block_task(task_id)
        await engine.stop_task(task_id)
        await drain_task(task_id)
        for move in moves:
            source, staged = files.managed(root, move['source']), files.managed(root, move['staged'])
            if source.exists():
                staged.parent.mkdir(parents=True, exist_ok=True)
                source.rename(staged)
                result['files_deleted'] = True
        async with pool().acquire() as conn, conn.transaction():
            await lock_task(conn, task_id, allow_deleting=True)
            assets = await conn.fetch('SELECT * FROM assets WHERE $1=ANY(task_ids) ORDER BY id FOR UPDATE', task_id)
            if options.get('delete_findings'):
                status = await conn.execute('DELETE FROM findings WHERE task_id=$1', task_id)
                result['findings_deleted'] = int(status.split()[-1])
            if options.get('delete_llm_records'):
                status = await conn.execute('DELETE FROM llm_records WHERE task_id=$1', str(task_id))
                result['llm_records_deleted'] = int(status.split()[-1])
            for asset in assets:
                exclusive = not any(i != task_id for i in asset['task_ids']) and asset['company_id'] is None
                referenced = await conn.fetchval(
                    'SELECT EXISTS(SELECT 1 FROM exploration_anchors x JOIN exploration_nodes n ON n.id=x.node_id WHERE x.asset_id=$1 AND n.exploration_id<>$2) '
                    'OR EXISTS(SELECT 1 FROM findings WHERE asset_ids @> to_jsonb(ARRAY[$1::bigint]))', asset['id'], eid)
                if options.get('delete_assets') and exclusive and not referenced:
                    await conn.execute('DELETE FROM assets WHERE id=$1', asset['id'])
                    result['assets_deleted'] += 1
                else:
                    await conn.execute('UPDATE assets SET task_ids=array_remove(task_ids,$1) WHERE id=$2', task_id, asset['id'])
                    result['assets_detached'] += 1
            await conn.execute('DELETE FROM side_question_sessions WHERE task_id=$1', task_id)
            await conn.execute("DELETE FROM activity WHERE exploration_id=$1 AND kind='parent_context'", eid)
            await conn.execute("UPDATE tasks SET deleted_at=now(),deleting_at=NULL,queued=false,paused=true,run_token='' WHERE id=$1", task_id)
            manifest['result'] = result
            await conn.execute('UPDATE task_file_operations SET manifest=$2::jsonb WHERE id=$1', operation, json.dumps(manifest))
            await files.committed(conn, operation)
    except BaseException:
        warning = await files.finish(operation, root, commit=False)
        if not warning:
            await pool().execute('UPDATE tasks SET deleting_at=NULL WHERE id=$1 AND deleted_at IS NULL', task_id)
        if runtime and not warning:
            await runtime.unblock_task(task_id)
        raise
    warning = await files.finish(operation, root)
    saved = await pool().fetchrow('SELECT manifest FROM task_file_operations WHERE id=$1', operation)
    result = decoded(saved)['manifest'].get('result', result)
    return {**result, **({'warning': warning} if warning else {})}
