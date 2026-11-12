"""Upstream finding filters and response projections shared by list/group/export."""

from collections import defaultdict
from deadfall.db.connection import pool
from deadfall.db.records import decoded


async def rows(task="", severity="", status="", q="", vulnclass="", asset_scope="", sort="time", limit=100, offset=0):
    args = []
    clauses = []
    for col, value in [("task_id", task), ("severity", severity), ("status", status), ("vulnclass", vulnclass)]:
        if value and value != "all":
            args.append(int(value) if col == "task_id" else value)
            clauses.append(f"f.{col}=${len(args)}")
    if q:
        args.append("%" + q + "%")
        clauses.append(f"(f.name ILIKE ${len(args)} OR f.summary ILIKE ${len(args)} OR f.vulnclass ILIKE ${len(args)})")
    if asset_scope == "__none__":
        clauses.append("jsonb_array_length(f.asset_ids)=0")
    elif asset_scope:
        if asset_scope.startswith("a:"):
            args.append(int(asset_scope[2:]))
            clauses.append(f"f.asset_ids @> to_jsonb(ARRAY[${len(args)}::bigint])")
        elif asset_scope.startswith(("c:", "r:")):
            args.append(int(asset_scope[2:]) if asset_scope.startswith("c:") else asset_scope[2:])
            predicate = (
                f"a.company_id=${len(args)}"
                if asset_scope.startswith("c:")
                else f"(a.root_domain=${len(args)} OR a.domain=${len(args)})"
            )
            clauses.append(f"EXISTS(SELECT 1 FROM assets a WHERE {predicate} AND f.asset_ids @> to_jsonb(ARRAY[a.id]))")
        else:
            raise ValueError("invalid asset scope")
    where = " AND ".join(clauses) or "TRUE"
    total = await pool().fetchval(f"SELECT count(*) FROM findings f WHERE {where}", *args)
    order = (
        "CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,"
        if sort == "severity"
        else ""
    )
    found = await pool().fetch(
        f"SELECT f.*,coalesce(t.name,'') AS task_name,coalesce(t.description,'') AS task_description,t.status AS task_status FROM findings f LEFT JOIN tasks t ON t.id=f.task_id WHERE {where} ORDER BY {order} f.id DESC LIMIT ${len(args) + 1} OFFSET ${len(args) + 2}",
        *args,
        limit,
        offset,
    )
    return [decoded(r) for r in found], total


async def dto(row, detail=False):
    result = {
        **row,
        "id": str(row["id"]),
        "finding_id": str(row["id"]),
        "task_id": str(row["task_id"]) if row["task_id"] else "",
        "ts": row["created_at"].isoformat(),
    }
    assets = await pool().fetch(
        "SELECT id,type,coalesce(url,domain,ip,app_name,'') AS label FROM assets WHERE id=ANY($1::bigint[])",
        [int(i) for i in row.get("asset_ids", [])],
    )
    result["assets"] = [dict(a) for a in assets]
    result["traffic_count"] = await pool().fetchval(
        "SELECT count(*) FROM finding_traffic_bindings WHERE finding_id=$1", row["id"]
    )
    result["report_stale"] = row["report_evidence_version"] < row["evidence_version"]
    if not detail:
        result.pop("report", None)
    return result


def filters(request):
    q = request.query_params
    return {key: q.get(key, "") for key in ("task", "severity", "status", "q", "vulnclass", "asset_scope", "sort")}


def page(request):
    q = request.query_params
    return max(1, int(q.get("page", 1))), min(1000, max(1, int(q.get("limit", 50))))


async def tree(found):
    ids = {int(i) for f in found for i in f["asset_ids"]}
    assets = {
        a["id"]: decoded(a) for a in await pool().fetch("SELECT * FROM assets WHERE id=ANY($1::bigint[])", list(ids))
    }
    companies = {c["id"]: dict(c) for c in await pool().fetch("SELECT id,name FROM companies")}
    nodes = {}
    members = defaultdict(dict)

    def add(key, kind, label, parent=None, asset_id=None, company_id=None):
        nodes.setdefault(
            key,
            {
                "key": key,
                "kind": kind,
                "label": label,
                "parent": parent,
                "asset_id": asset_id,
                "company_id": company_id,
                "self": 0,
            },
        )
        return key

    for f in found:
        linked = [assets[i] for i in [int(v) for v in f["asset_ids"]] if i in assets]
        if not linked:
            key = add("__none__", "none", "Unassigned")
            members[key][f["id"]] = f
            nodes[key]["self"] += 1
        for asset in linked:
            parent = None
            ancestors = []
            if asset["company_id"] in companies:
                parent = add(
                    "c:" + str(asset["company_id"]),
                    "company",
                    companies[asset["company_id"]]["name"],
                    company_id=asset["company_id"],
                )
                ancestors.append(parent)
            root = asset.get("root_domain") or (asset.get("domain") if asset["type"] == "root_domain" else None)
            if root and asset["type"] != "root_domain":
                parent = add("r:" + root, "root_domain", root, parent)
                ancestors.append(parent)
            key = add(
                "a:" + str(asset["id"]),
                asset["type"],
                asset.get("url") or asset.get("domain") or asset.get("ip") or asset.get("app_name") or str(asset["id"]),
                parent,
                asset_id=asset["id"],
            )
            nodes[key]["self"] += 1
            for key in [key, *ancestors]:
                members[key][f["id"]] = f
    for key, node in nodes.items():
        fs = list(members[key].values())
        node["total"] = len(fs)
        node.update({s: sum(f["severity"] == s for f in fs) for s in ("critical", "high", "medium", "low")})
        node["last_found_at"] = max((f["created_at"].isoformat() for f in fs), default="")
    return {"nodes": list(nodes.values()), "finding_total": len(found), "truncated": False}
