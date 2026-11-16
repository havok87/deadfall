"""Read-only task context includes its explicitly attached sources, one level deep."""

from deadfall.db.connection import pool
from deadfall.db.records import decoded

CONTEXT = """
context_tasks AS (
  SELECT id AS task_id,exploration_id FROM tasks WHERE id=$1 AND deleted_at IS NULL
  UNION ALL
  SELECT s.id,s.exploration_id FROM task_relations r
  JOIN tasks s ON s.id=r.source_task_id AND s.deleted_at IS NULL WHERE r.task_id=$1
)
"""

# Mirrors upstream db/task_assets_context.go: declared scope and graph anchors
# establish membership; only fact anchors establish that an asset was tested.
COVERAGE = (
    CONTEXT
    + """,
target AS (
  SELECT DISTINCT a.id FROM assets a JOIN task_scope ts ON (
    (ts.kind='company' AND a.company_id=ts.company_id)
    OR (ts.kind='root_domain' AND a.root_domain=ts.domain)
    OR (ts.kind='subdomain' AND a.domain=ts.domain)
    OR (ts.kind IN ('ip','cidr') AND ts.net >>= try_inet(a.ip))
    OR (ts.kind='icp' AND (
      lower(regexp_replace(coalesce(a.icp,''),'[[:space:]]+','','g'))=ts.value
      OR lower(regexp_replace(coalesce(a.app_icp,''),'[[:space:]]+','','g'))=ts.value
    )))
  JOIN context_tasks ctx ON ctx.task_id=ts.task_id
  WHERE ts.source <> 'auto' OR EXISTS (
    SELECT 1 FROM task_scope declared WHERE declared.task_id=ts.task_id AND declared.source<>'auto'
      AND ((declared.kind IN ('root_domain','subdomain') AND ts.domain IS NOT NULL
            AND (ts.domain=declared.domain OR right(ts.domain,length(declared.domain)+1)='.'||declared.domain))
           OR (declared.kind IN ('ip','cidr') AND ts.net IS NOT NULL AND ts.net <<= declared.net)))
  UNION
  SELECT ea.asset_id FROM exploration_anchors ea
  JOIN exploration_nodes n ON n.id=ea.node_id AND n.kind='fact'
  JOIN context_tasks ctx ON ctx.exploration_id=n.exploration_id
),
tested AS (
  SELECT DISTINCT ea.asset_id FROM exploration_anchors ea
  JOIN exploration_nodes n ON n.id=ea.node_id AND n.kind='fact'
  JOIN context_tasks ctx ON ctx.exploration_id=n.exploration_id
)
"""
)


async def scope_rows(task_id):
    return [
        decoded(r)
        for r in await pool().fetch(
            f"""WITH {CONTEXT} SELECT ts.*,coalesce(c.name,'') AS company_name
        FROM task_scope ts JOIN context_tasks ctx ON ctx.task_id=ts.task_id
        LEFT JOIN companies c ON c.id=ts.company_id
        ORDER BY (ts.task_id=$1) DESC,ts.id""",
            task_id,
        )
    ]


async def coverage_assets(task_id):
    return [
        decoded(r)
        for r in await pool().fetch(
            f"""WITH {COVERAGE} SELECT a.*,(a.id IN (SELECT asset_id FROM tested)) AS tested
        FROM assets a JOIN target t ON t.id=a.id ORDER BY a.id""",
            task_id,
        )
    ]
