"""Portable finding reports with retained evidence and assessment context."""

import io
import json
import re
import zipfile
from deadfall.db.connection import pool
from deadfall.db.records import decoded
from deadfall.evidence.collector import EVIDENCE_LOCK_KEY
from deadfall.evidence.store import EvidenceStore


def markdown(f):
    parts = [f"# {f['name'] or f['vulnclass']}",
             f"Finding #{f['id']} · {f['severity']} · {f['status']}",
             f"Task: {f.get('task_name') or f.get('task_id') or 'Unassigned'}\n\n{f.get('task_description') or ''}",
             f"Created: {f['created_at']}",
             f"Verification: {f['verification_status']} (POE L{f['poe_level']}). {f['verification_note']}"]
    if f['report_evidence_version'] < f['evidence_version']:
        parts.append('Evidence changed after this report was written; reassessment is required.')
    if f.get('assets'):
        parts.append('## Assets\n\n' + '\n'.join('- ' + str(a.get('label') or a.get('url') or a.get('domain') or a.get('ip') or a['id']) for a in f['assets']))
    for key, title in [('summary','Summary'),('evidence','Evidence'),('counterevidence','Counterevidence'),
                       ('confidence_rationale','Confidence rationale'),('report','Report')]:
        if f.get(key):
            parts.append('## ' + title + '\n\n' + f[key])
    if f.get('traffic_bindings'):
        lines = []
        for b in f['traffic_bindings']:
            base = f"evidence/{f['id']}/{b['id']}/"
            lines.append(f"- Evidence #{b['id']} · {b['role']} · {b['method']} {b['url']} ({b['status']})\n  {b['note']}\n  [Request]({base}request.http) · [Response]({base}response.http)")
        parts.append('## Captured traffic\n\n' + '\n'.join(lines))
    return '\n\n'.join(parts) + '\n'


def filename(f):
    stem = re.sub(r'[^\w. -]', '-', f['name'] or f['vulnclass']).strip(' .-') or 'finding'
    while len(stem.encode()) > 120:
        stem = stem[:-1]
    return f"{f['id']}-{stem}.md"


async def prepare(found, data_dir, *, with_bodies=False):
    from deadfall.server.finding_views import dto

    result, bodies = [], {}
    # GC uses this transaction lock; copy all immutable bytes before releasing it.
    async with pool().acquire() as conn, conn.transaction():
        await conn.execute('SELECT pg_advisory_xact_lock($1)', EVIDENCE_LOCK_KEY)
        for row in found:
            f = await dto(row, True)
            bindings = await conn.fetch(
                'SELECT b.*,s.source_traffic_id,s.captured_at,s.url,s.method,s.status,s.content_type,'
                's.req_head,s.resp_head,s.req_hash,s.resp_hash,s.req_len,s.resp_len '
                'FROM finding_traffic_bindings b JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id '
                'WHERE b.finding_id=$1 ORDER BY b.position,b.id', row['id'])
            f['traffic_bindings'] = [decoded(b) for b in bindings]
            if with_bodies:
                for b in bindings:
                    for side in ('req', 'resp'):
                        body = await EvidenceStore(data_dir).get_blob(b[side+'_hash'])
                        if body is None or len(body) != b[side+'_len']:
                            raise ValueError('captured evidence is missing or truncated')
                        bodies[(b['id'],side)] = body
            result.append(f)
    return result, bodies


def evidence_zip(found, bodies):
    out = io.BytesIO()
    with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as archive:
        for f in found:
            archive.writestr(filename(f), markdown(f))
            for b in f['traffic_bindings']:
                base = f"evidence/{f['id']}/{b['id']}/"
                archive.writestr(base+'manifest.json', json.dumps(b, default=str, indent=2))
                for side, label in [('req','request'),('resp','response')]:
                    body = bodies[(b['id'],side)]
                    archive.writestr(base+label+'.bin', body)
                    archive.writestr(base+label+'.http', b[side+'_head'].rstrip('\r\n').encode() + b'\n\n' + body)
    content = out.getvalue()
    with zipfile.ZipFile(io.BytesIO(content)) as archive:
        if archive.testzip() is not None:
            raise ValueError('export archive integrity failure')
    return content
