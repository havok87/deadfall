from __future__ import annotations

import asyncio
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone


@dataclass
class OperatorRequest:
    request_id: str
    task_id: int
    question: str
    context: str
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


_pending: dict[str, asyncio.Event] = {}
_responses: dict[str, str] = {}
_requests: dict[str, OperatorRequest] = {}


async def create_request(task_id: int, question: str, context: str = "") -> str:
    request_id = uuid.uuid4().hex
    _requests[request_id] = OperatorRequest(
        request_id=request_id,
        task_id=task_id,
        question=question,
        context=context,
    )
    _pending[request_id] = asyncio.Event()
    return request_id


async def wait_for_response(request_id: str, timeout: float = 300) -> str | None:
    event = _pending.get(request_id)
    if event is None:
        return None
    try:
        await asyncio.wait_for(event.wait(), timeout=timeout)
    except asyncio.TimeoutError:
        return None
    return _responses.pop(request_id, None)


def respond(request_id: str, answer: str) -> bool:
    event = _pending.get(request_id)
    if event is None:
        return False
    _responses[request_id] = answer
    event.set()
    _pending.pop(request_id, None)
    _requests.pop(request_id, None)
    return True


def get_request(request_id: str) -> OperatorRequest | None:
    return _requests.get(request_id)


def list_pending(task_id: int | None = None) -> list[OperatorRequest]:
    reqs = list(_requests.values())
    if task_id is not None:
        reqs = [r for r in reqs if r.task_id == task_id]
    return reqs


def target_derived_hosts(question, goal):
    """Audit command targets, without turning target text into an authorization."""
    import ipaddress
    import re
    from urllib.parse import urlsplit
    domain = r'(?:[A-Za-z0-9-]+\.)+[A-Za-z][A-Za-z0-9-]*'
    def normalized(host):
        host=host.lower().strip('[]').rstrip('.')
        try:
            return str(ipaddress.ip_address(host))
        except ValueError:
            return host
    goals={normalized(m.group()) for m in re.finditer(domain,goal)}
    pattern=re.compile(r'https?://[^\s<>\"\']+|\[[0-9a-fA-F:]+\](?::\d+)?|(?:\d{1,3}\.){3}\d{1,3}(?::\d+|/\d+)?|'+domain+r':\d+')
    def targets(text):
        result=[]
        for match in pattern.finditer(text):
            token=match.group().rstrip('.,;)')
            try:
                if '://' in token:
                    host=urlsplit(token).hostname
                elif token.startswith('['):
                    host=token.split(']')[0][1:]
                else:
                    host=token.split(':')[0].split('/')[0]
                if host:
                    result.append(normalized(host))
            except ValueError:
                continue
        return result
    goals.update(targets(goal))
    return list(dict.fromkeys(host for host in targets(question) if host not in goals))


_pause_tasks = set()


async def ask_worker(params, *, data_dir=''):
    import json
    from pathlib import Path
    from deadfall.agent.run_context import current
    from deadfall.db.connection import pool
    from deadfall.db.lifecycle import lock_task
    from deadfall.server.file_paths import within
    ctx=current.get()
    question=str(params.get('question') or '').strip()
    if not question:
        raise ValueError('question is required')
    if not ctx or not ctx.task_id or not ctx.intent_id or ctx.agent_key not in ('worker','pentest'):
        raise ValueError('ask_operator requires a worker intent run')
    root=Path(ctx.work_dir or data_dir).resolve()
    task_root=None
    for parent in (root,*root.parents):
        if parent.name==str(ctx.task_id) and parent.parent.name=='tasks':
            task_root=parent
            break
    if task_root is None:
        raise ValueError('worker task directory is unavailable')
    attachments=[]
    async with pool().acquire() as conn, conn.transaction():
        task=await lock_task(conn,ctx.task_id,shared=True)
        node=await conn.fetchrow("SELECT id,state FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='intent' FOR SHARE",ctx.intent_id,task['exploration_id'])
        if not node or node['state']!='running':
            raise ValueError('intent is not running')
        source=str(params.get('image_path') or '').strip()
        if source:
            candidate=Path(source)
            if candidate.is_absolute():
                try:
                    source=candidate.resolve().relative_to(task_root).as_posix()
                except ValueError:
                    raise ValueError('screenshot must be within the task workspace')
            else:
                source=(root / source).resolve().relative_to(task_root).as_posix()
            image=within(task_root,source,allow_root=False)
            if image.suffix.lower() not in ('.png','.jpg','.jpeg','.webp','.gif') or not image.is_file():
                raise ValueError('image_path must be a readable png/jpg/jpeg/webp/gif')
            with image.open('rb') as stream:
                content=stream.read(10*1024*1024+1)
            if len(content)>10*1024*1024:
                raise ValueError('screenshot exceeds 10 MiB')
            uploads=within(task_root,'uploads')
            uploads.mkdir(parents=True,exist_ok=True)
            name='ask-operator-'+uuid.uuid4().hex+image.suffix.lower()
            destination=within(task_root,'uploads/'+name)
            destination.write_bytes(content)
            attachments=[{'name':name,'path':'uploads/'+name,'size':len(content)}]
        text='OPERATOR INPUT REQUESTED: '+question+' (this intent is pausing; reply here to resume it with your answer)'
        detail={'text':text,'attachments':attachments,'target_derived_hosts':target_derived_hosts(question,task['goal'])}
        from deadfall.db.records import insert
        await insert('activity',{'exploration_id':task['exploration_id'],'node_id':ctx.intent_id,'worker':'worker','kind':'user','summary':text,'detail':json.dumps(detail)},connection=conn)
    from deadfall.server.routes_task_workflows import intent_control
    async def pause():
        await intent_control(ctx.task_id,ctx.intent_id,{'action':'pause','reason':question[:120]})
    pending=asyncio.create_task(pause(),name=f'operator-pause-{ctx.intent_id}')
    _pause_tasks.add(pending)
    def finished(handle):
        _pause_tasks.discard(handle)
        if not handle.cancelled() and handle.exception():
            __import__('logging').getLogger(__name__).error(
                "operator handoff could not pause intent %s", ctx.intent_id, exc_info=handle.exception())
    pending.add_done_callback(finished)
    return 'Question delivered to the operator. This intent is pausing; the operator reply will resume it.'
