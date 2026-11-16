"""Committed, ordered event delivery independent from wall-clock timestamps."""
import json
from deadfall.db.connection import pool
from deadfall.db.records import decoded
from deadfall.server.trigger_validation import tool_names

LOCK = 7337741006


def bounded(value, limit):
    value = str(value or '')
    return value if len(value) <= limit else value[:limit] + f'…(truncated, {len(value)} chars in total)'


async def emit(kind, task_id, payload, *, connection=None):
    return await (connection or pool()).fetchval('SELECT emit_agent_event($1,$2,$3::jsonb)', kind, task_id, json.dumps(payload, default=str))


async def event_context(conn, event):
    """Resolve committed domain records; deleted parents never launch automation."""
    task = await conn.fetchrow('SELECT * FROM tasks WHERE id=$1', event['task_id'])
    if not task or task['deleted_at'] or task['deleting_at'] or task['archived_at']:
        return None
    kind = event['kind']
    data = decoded(event)['payload']
    ident = data.get('id')
    if kind == 'tool_call':
        row = await conn.fetchrow(
            "SELECT r.tool,r.detail,r.is_error,coalesce((SELECT u.detail FROM activity u "
            "WHERE u.exploration_id=r.exploration_id AND u.tool_use_id=r.tool_use_id AND u.kind='tool_use' "
            "AND u.id<r.id AND u.node_id IS NOT DISTINCT FROM r.node_id "
            "AND u.main_seg IS NOT DISTINCT FROM r.main_seg "
            "AND u.metadata->>'run_id' IS NOT DISTINCT FROM r.metadata->>'run_id' ORDER BY u.id DESC LIMIT 1),'') AS input "
            "FROM activity r WHERE r.id=$1 AND r.kind='tool_result' AND r.exploration_id=$2", ident, task['exploration_id'])
        if not row or not row['tool'] or (row['is_error'] and row['tool'].casefold() in ('report_finding','insert_finding')):
            return None
        data = {'tool':row['tool'], 'input':bounded(row['input'],1500), 'output':bounded(row['detail'],1500), 'is_error':row['is_error']}
    elif kind == 'finding':
        row = await conn.fetchrow('SELECT summary,vulnclass,severity FROM findings WHERE id=$1 AND task_id=$2', ident, task['id'])
        if not row:
            return None
        data = {key:bounded(value,1500) for key,value in dict(row).items()}
    elif kind == 'goal_met':
        # A goal is consumed once even if later reopened, edited and marked met again.
        if await conn.fetchval("SELECT 1 FROM agent_events WHERE kind='goal_met' AND task_id=$1 AND id<$2 AND payload->>'id'=$3 LIMIT 1", task['id'], event['id'], str(ident)):
            return None
        payload = await conn.fetchval("SELECT payload FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='goal'", ident, task['exploration_id'])
        if payload is None:
            return None
        if isinstance(payload,str):
            payload=json.loads(payload)
        data = {'goal':bounded(payload.get('text') or payload.get('summary'),1500)}
    return json.dumps(data, ensure_ascii=False), data


async def collect():
    """Persist matching fires and their cursor in one transaction."""
    async with pool().acquire() as conn, conn.transaction():
        await conn.execute('SELECT pg_advisory_xact_lock($1)', LOCK)
        now = await conn.fetchval('SELECT now()')
        high = await conn.fetchval('SELECT coalesce(max(id),0) FROM agent_events')
        triggers = await conn.fetch('SELECT tr.* FROM agent_triggers tr JOIN agents a ON a.key=tr.agent_key WHERE tr.enabled AND a.enabled AND NOT a.builtin ORDER BY tr.id FOR UPDATE OF tr')
        contexts = {}
        for trigger in triggers:
            events = await conn.fetch('SELECT * FROM agent_events WHERE id>$1 AND id<=$2 ORDER BY id', trigger['event_cursor'], high)
            names = set(tool_names(trigger['tool_names']))
            for event in events:
                kind = event['kind']
                flag = 'on_' + kind
                if flag not in trigger or not trigger[flag]:
                    continue
                if event['id'] not in contexts:
                    contexts[event['id']] = await event_context(conn, event)
                resolved = contexts[event['id']]
                if resolved is None:
                    continue
                context, data = resolved
                if kind == 'tool_call' and data.get('tool','').casefold() not in names:
                    continue
                message_key = {'goal_met':'goal_message'}.get(kind, kind+'_message')
                # Preserve bounded event evidence even when an operator configured a long prompt.
                message = bounded(trigger[message_key] or kind,3500) + '\n\n' + context
                await conn.execute(
                    "INSERT INTO agent_trigger_fires(trigger_id,event_id,agent_key,task_id,title,message) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(trigger_id,event_id) DO NOTHING",
                    trigger['id'], event['id'], trigger['agent_key'], event['task_id'], f"Trigger {trigger['id']}", message)
            since = trigger['last_fire'] or trigger['created_at']
            if trigger['interval_sec'] > 0 and (now-since).total_seconds() >= trigger['interval_sec']:
                await conn.execute(
                    "INSERT INTO agent_trigger_fires(trigger_id,agent_key,title,message,mergeable) VALUES($1,$2,$3,$4,false)",
                    trigger['id'], trigger['agent_key'], f"Trigger {trigger['id']}", bounded(trigger['interval_message'] or 'Scheduled agent run',8000))
                await conn.execute('UPDATE agent_triggers SET last_fire=$2 WHERE id=$1', trigger['id'], now)
            await conn.execute('UPDATE agent_triggers SET event_cursor=$2 WHERE id=$1', trigger['id'], high)
