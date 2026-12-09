"""Shared finding filters for lists, groups, trees and exports."""

from __future__ import annotations

from deadfall.db.connection import pool
from deadfall.db.records import decoded
from deadfall.server.finding_asset_tree import tree

FILTER_KEYS = (
    'task',
    'task_id',
    'severity',
    'status',
    'report_state',
    'verification_status',
    'q',
    'vulnclass',
    'asset_scope',
    'sort',
)
SEVERITY_ORDER = (
    "CASE lower(COALESCE(f.severity,'')) "
    "WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 "
    "WHEN 'low' THEN 4 WHEN 'info' THEN 5 ELSE 99 END"
)


def integer(value, *, default=0):
    try:
        number = int(value)
        return number if 0 < number <= 9223372036854775807 else default
    except (ValueError, TypeError, OverflowError):
        return default


async def where(filters):
    args, clauses = [], []

    def add(value):
        args.append(value)
        return f'${len(args)}'

    for column in ('severity', 'status', 'report_state', 'verification_status', 'vulnclass'):
        if filters.get(column) not in (None, '', 'all'):
            clauses.append(f'f.{column}={add(filters[column])}')
    if filters.get('exclude_statuses'):
        clauses.append(f"NOT (COALESCE(f.status,'pending')=ANY({add(list(filters['exclude_statuses']))}::text[]))")
    task_id = filters.get('task_id')
    if task_id == '__unassigned__':
        clauses.append('(f.task_id IS NULL OR t.id IS NULL)')
    elif integer(task_id):
        clauses.append(f'f.task_id={add(integer(task_id))}')
    if integer(filters.get('task')):
        arg = add(integer(filters['task']))
        clauses.append(f'(f.task_id={arg} OR f.task_id IN (SELECT source_task_id FROM task_relations WHERE task_id={arg}))')
    query = (filters.get('q') or '').strip()
    if query:
        query = query.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')
        arg = add('%' + query + '%')
        clauses.append('(' + ' OR '.join(f"coalesce(f.{c},'') ILIKE {arg} ESCAPE '\\'" for c in ('name','summary','vulnclass','evidence','report')) + ')')
    scope = (filters.get('asset_scope') or '').strip()
    if scope == '__none__':
        clauses.append('NOT EXISTS(SELECT 1 FROM assets a WHERE f.asset_ids @> to_jsonb(ARRAY[a.id]))')
    elif scope:
        found, _ = await rows(**{**filters, 'asset_scope': ''}, limit=None)
        hierarchy = await tree(found, maximum=0)
        nodes = {n['key']: n for n in hierarchy['nodes']}
        selected = {scope} if scope in nodes else set()
        pending = list(selected)
        while pending:
            key = pending.pop()
            for child in nodes.values():
                if child['parent'] == key and child['key'] not in selected:
                    selected.add(child['key'])
                    pending.append(child['key'])
        ids = [nodes[k]['asset_id'] for k in selected if nodes[k]['asset_id']]
        if ids:
            arg = add(ids)
            clauses.append(f'EXISTS(SELECT 1 FROM unnest({arg}::bigint[]) a(id) WHERE f.asset_ids @> to_jsonb(ARRAY[a.id]))')
        else:
            clauses.append('FALSE')
    if filters.get('ids') is not None:
        clauses.append(f"f.id=ANY({add(filters['ids'])}::bigint[])")
    return ' AND '.join(clauses) or 'TRUE', args


async def rows(*, limit=100, offset=0, **filters):
    predicate, args = await where(filters)
    base = f'FROM findings f LEFT JOIN tasks t ON t.id=f.task_id WHERE {predicate}'
    total = await pool().fetchval('SELECT count(*) ' + base, *args)
    if offset >= total:
        return [], total
    order = f'{SEVERITY_ORDER} ASC,' if filters.get('sort') == 'severity' else ''
    query = "SELECT f.*,coalesce(t.name,'') AS task_name,coalesce(t.description,'') AS task_description,t.status AS task_status " + base
    query += f' ORDER BY {order} f.created_at DESC,f.id DESC'
    if limit is not None:
        query += f' LIMIT ${len(args)+1} OFFSET ${len(args)+2}'
        args += [max(1, limit), offset]
    return [decoded(r) for r in await pool().fetch(query, *args)], total


async def grouped(filters, page, size):
    predicate, args = await where(filters)
    base = f'FROM findings f LEFT JOIN tasks t ON t.id=f.task_id WHERE {predicate} GROUP BY t.id,t.name,t.description,t.status'
    totals = await pool().fetchrow(f'SELECT count(*) AS groups,coalesce(sum(n),0)::bigint AS findings FROM (SELECT count(*) AS n {base}) counts', *args)
    if (page-1)*size >= totals['groups']:
        return [], totals['groups'], totals['findings']
    order = f'MIN({SEVERITY_ORDER}) ASC,' if filters.get('sort') == 'severity' else ''
    counts = ','.join(f"count(*) FILTER(WHERE f.severity='{s}') AS {s}" for s in ('critical','high','medium','low'))
    query = f"SELECT t.id AS task_id,coalesce(t.name,'') AS task_name,coalesce(t.description,'') AS task_description,coalesce(t.status,'') AS task_status,count(*) AS count,{counts},max(f.created_at) AS last_found_at {base} ORDER BY {order} max(f.created_at) DESC,t.id DESC NULLS LAST LIMIT ${len(args)+1} OFFSET ${len(args)+2}"
    result = [dict(r) for r in await pool().fetch(query, *args, size, (page-1)*size)]
    for r in result:
        r['task_id'] = str(r['task_id']) if r['task_id'] else None
    return result, totals['groups'], totals['findings']


async def dto(row, detail=False):
    result = {**row, 'id': str(row['id']), 'finding_id': str(row['id']),
              'task_id': str(row['task_id']) if row['task_id'] else '', 'ts': row['created_at'].isoformat()}
    result['report_state'] = row.get('report_state') or 'none'
    assets = await pool().fetch("SELECT id,type,coalesce(nullif(url,''),nullif(domain,''),nullif(ip,''),app_name,'') AS label FROM assets WHERE id=ANY($1::bigint[]) ORDER BY id", [int(i) for i in row.get('asset_ids', [])])
    result['assets'] = [dict(a) for a in assets]
    result['traffic_count'] = await pool().fetchval('SELECT count(*) FROM finding_traffic_bindings WHERE finding_id=$1', row['id'])
    result['report_stale'] = row['report_evidence_version'] < row['evidence_version']
    if not detail:
        result.pop('report', None)
    return result


def filters(request):
    return {key: request.query_params.get(key, '') for key in FILTER_KEYS}


def page(request):
    q = request.query_params
    return integer(q.get('page'), default=1), min(1000, integer(q.get('limit', q.get('page_size')), default=50))
