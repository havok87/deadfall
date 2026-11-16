"""Coverage hierarchy using three bounded database reads, independent of asset count."""

from urllib.parse import urlsplit
from deadfall.db.connection import pool
from deadfall.db.task_views import coverage_assets


def host_port(row):
    host, port = row.get("domain") or "", row.get("port") or 0
    if row.get("url"):
        u = urlsplit(row["url"])
        host = host or u.hostname or ""
        port = port or u.port or (443 if u.scheme == "https" else 80)
    return host or row.get("ip") or "", port


async def build(task_id):
    assets = await coverage_assets(task_id)
    nodes = {}
    roots = {}
    subs = {}
    ips = {}
    services = {}
    services_by_host = {}

    def add(row, scoped=False):
        key = "a:" + str(row["id"])
        node = {
            **row,
            "key": key,
            "kind": row["type"],
            "asset_id": row["id"],
            "label": row.get("url") or row.get("domain") or row.get("ip") or row.get("app_name") or key,
            "tested": bool(row.get("tested")) if scoped else False,
            "in_scope": scoped,
        }
        nodes.setdefault(key, node)
        return key

    for row in assets:
        key = add(row, True)
        if row["type"] == "root_domain":
            roots[row["domain"]] = key
        elif row["type"] == "subdomain":
            subs[row["domain"]] = key
        elif row["type"] == "ip":
            ips[row["ip"]] = key
        elif row["type"] == "service":
            host, port = host_port(row)
            services[host, port] = key
            services_by_host[host] = key
    missing = sorted(
        {
            a["root_domain"]
            for a in assets
            if a["type"] == "subdomain" and a.get("root_domain") and a["root_domain"] not in roots
        }
    )
    if missing:
        for row in await pool().fetch(
            "SELECT * FROM assets WHERE type='root_domain' AND domain=ANY($1::text[]) ORDER BY id", missing
        ):
            roots[row["domain"]] = add(dict(row))
    for domain in missing:
        if domain not in roots:
            key = "r:" + domain
            roots[domain] = key
            nodes[key] = {
                "key": key,
                "kind": "root_domain",
                "domain": domain,
                "label": domain,
                "tested": False,
                "in_scope": False,
            }
    company_ids = sorted({n["company_id"] for n in nodes.values() if n.get("company_id")})
    if company_ids:
        for company in await pool().fetch(
            "SELECT id,name FROM companies WHERE id=ANY($1::bigint[]) ORDER BY id", company_ids
        ):
            key = "c:" + str(company["id"])
            nodes[key] = {
                "key": key,
                "kind": "company",
                "company_id": company["id"],
                "label": company["name"],
                "tested": False,
                "in_scope": False,
            }
    edges = set()
    for key, n in nodes.items():
        kind = n["kind"]
        parents = []
        if kind == "subdomain":
            parents = [roots.get(n.get("root_domain"))]
        elif kind in ("root_domain", "app", "ip"):
            parents = ["c:" + str(n.get("company_id"))]
        elif kind == "service":
            parents = [subs.get(n.get("domain")), ips.get(n.get("ip")), roots.get(n.get("root_domain"))]
        elif kind == "endpoint":
            host, port = host_port(n)
            parents = [
                services.get((host, port)),
                services_by_host.get(host),
                subs.get(host),
                subs.get(n.get("domain")),
                ips.get(host),
                ips.get(n.get("ip")),
                roots.get(n.get("root_domain")),
            ]
        parent = next((p for p in parents if p in nodes and p != key), None)
        if parent:
            edges.add((key, parent))
    return {"nodes": list(nodes.values()), "edges": [{"src": a, "dst": b} for a, b in sorted(edges)]}
