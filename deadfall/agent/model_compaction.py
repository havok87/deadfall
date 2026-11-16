"""Run-scoped, opt-in model compression with durable original-content archives."""
import json
from pathlib import Path
import uuid

from deadfall.agent.tools import Tool


class ModelCompaction:
    def __init__(self, session, root, session_id):
        self.session = session
        safe = ''.join(c if c.isalnum() or c in '-_.' else '_' for c in session_id) or 'session'
        self.directory = Path(root) / 'noa' / (safe + '-' + uuid.uuid4().hex)
        self.directory.mkdir(parents=True, exist_ok=False)

    async def compress(self, params):
        summary = params.get('summary', '').strip()
        count = params.get('message_count')
        messages = self.session.messages
        if not summary or not isinstance(count, int) or isinstance(count, bool) or not 1 <= count < len(messages):
            raise ValueError('summary and message_count (a prefix leaving the current turn intact) are required')
        # A call/result pair is indivisible. Never leave a result without its call.
        removed = {b.get('id') for m in messages[:count] if isinstance(m.get('content'),list)
                   for b in m['content'] if isinstance(b,dict) and b.get('type')=='tool_use'}
        if any(b.get('tool_use_id') in removed for m in messages[count:] if isinstance(m.get('content'),list)
               for b in m['content'] if isinstance(b,dict) and b.get('type')=='tool_result'):
            raise ValueError('compression boundary splits a tool call/result pair')
        archive = self.directory / (uuid.uuid4().hex + '.json')
        # Exclusive creation and flush before replacing memory: archive failure loses no context.
        with archive.open('x', encoding='utf-8') as output:
            json.dump(messages[:count], output, ensure_ascii=False)
            output.flush()
            __import__('os').fsync(output.fileno())
        self.session.messages = [{'role':'user','content':f'[Compressed context; originals: {archive}]\n{summary}'}] + messages[count:]
        return json.dumps({'archived_messages':count,'archive':str(archive)})

    def tool(self):
        return Tool(name='Compress', description='Summarize an earlier message prefix. Originals are archived before replacement. Retain current intent, unresolved work, evidence and exact identifiers; keep tool call/result pairs together.',
                    input_schema={'type':'object','properties':{'message_count':{'type':'integer','minimum':1},'summary':{'type':'string'}},'required':['message_count','summary']}, execute=self.compress)

    @property
    def prompt(self):
        return '\n\nModel-directed compression is enabled for this run. Use Compress to summarize older context before approaching the context limit. Preserve constraints, current intent, unresolved work and evidence. Originals are archived on disk; use read_file to recover details. Compression is a context operation, not evidence that work succeeded.'
