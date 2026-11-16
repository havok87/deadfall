"""Finding membership and ancestor reconstruction shared with subtree filters."""

from urllib.parse import urlsplit
from deadfall.db.connection import pool
from deadfall.db.records import decoded


def host_port(asset):
    try:
        url = urlsplit(asset.get("url") or "")
        return asset.get("domain") or url.hostname or asset.get("ip") or "", (
            asset.get("port") or url.port or (443 if url.scheme == "https" else 80 if url.scheme == "http" else 0)
        )
    except ValueError:
        return asset.get("domain") or asset.get("ip") or "", asset.get("port") or 0


async def tree(found, maximum=3000):
    ids = {int(i) for f in found for i in f["asset_ids"]}
    assets = {r["id"]: decoded(r) for r in await pool().fetch(
        "SELECT * FROM assets WHERE id=ANY($1::bigint[])", list(ids)
    )}
    for _ in range(4):
        hosts = {host_port(a)[0] for a in assets.values()} | {
            a.get("root_domain") or "" for a in assets.values()
        } | {a.get("ip") or "" for a in assets.values()}
        hosts.discard("")
        extra = await pool().fetch(
            "SELECT * FROM assets WHERE type IN ('root_domain','subdomain','ip','service') "
            "AND (domain=ANY($1::text[]) OR ip=ANY($1::text[]))", list(hosts)
        )
        before = len(assets)
        assets.update((a["id"], decoded(a)) for a in extra)
        if len(assets) == before:
            break
    companies = {r["id"]: r["name"] for r in await pool().fetch("SELECT id,name FROM companies")}
    nodes = {}
    indexes = {kind: {} for kind in ("root_domain", "subdomain", "ip", "service", "service_port")}

    def add(key, kind, label, *, asset_id=None, company_id=None):
        return nodes.setdefault(key, dict(key=key, kind=kind, label=label, parent=None,
                                         asset_id=asset_id, company_id=company_id, self=0,
                                         total=0, critical=0, high=0, medium=0, low=0, last_found_at=""))

    for a in sorted(assets.values(), key=lambda a: a["id"], reverse=True):
        key, kind = f"a:{a['id']}", a["type"]
        host, port = host_port(a)
        label = a.get("url") or a.get("domain") or a.get("ip") or a.get("app_name") or str(a["id"])
        if kind == "service" and not a.get("url") and port:
            label = f"{host}:{port}"
        add(key, kind, label, asset_id=a["id"], company_id=a.get("company_id"))
        if kind in ("root_domain", "subdomain"):
            indexes[kind][a.get("domain")] = key
        if kind == "ip":
            indexes[kind][a.get("ip")] = key
        if kind == "service":
            indexes[kind][host] = key
            indexes["service_port"][(host, port)] = key
    for a in assets.values():
        root = a.get("root_domain")
        if a["type"] == "subdomain" and root and root not in indexes["root_domain"]:
            key = "r:" + root
            add(key, "root_domain", root)
            indexes["root_domain"][root] = key
    for a in assets.values():
        node, host, port = nodes[f"a:{a['id']}"], *host_port(a)
        root, sub, ip = (indexes[k] for k in ("root_domain", "subdomain", "ip"))
        candidates = []
        if a["type"] == "subdomain":
            candidates = [root.get(a.get("root_domain"))]
        elif a["type"] == "service":
            candidates = [sub.get(a.get("domain")), sub.get(host), ip.get(a.get("ip")), ip.get(host),
                          root.get(a.get("root_domain")), root.get(host)]
        elif a["type"] == "endpoint":
            candidates = [indexes["service_port"].get((host, port)), indexes["service"].get(host),
                          sub.get(host), sub.get(a.get("domain")), ip.get(host), ip.get(a.get("ip")),
                          root.get(a.get("root_domain")), root.get(host)]
        node["parent"] = next((k for k in candidates if k and k != node["key"]), None)
        cid = a.get("company_id")
        if not node["parent"] and a["type"] in ("root_domain", "ip", "app") and cid in companies:
            key = f"c:{cid}"
            add(key, "company", companies[cid] or f"Company #{cid}", company_id=cid)
            node["parent"] = key
    for finding in found:
        direct = {f"a:{i}" for i in finding["asset_ids"] if f"a:{i}" in nodes}
        if not direct:
            add("__none__", "none", "Unlinked assets")
            direct = {"__none__"}
        touched = set()
        for key in direct:
            nodes[key]["self"] += 1
            while key and key not in touched:
                touched.add(key)
                key = nodes[key]["parent"]
        for key in touched:
            node = nodes[key]
            node["total"] += 1
            if finding["severity"] in ("critical", "high", "medium", "low"):
                node[finding["severity"]] += 1
            node["last_found_at"] = max(node["last_found_at"], finding["created_at"].isoformat())
    result = sorted((n for n in nodes.values() if n["total"]),
                    key=lambda n: (n["kind"] == "none", -n["total"], n["label"]))
    dropped = []
    for kind in ("endpoint", "service"):
        if maximum > 0 and len(result) > maximum:
            result = [n for n in result if n["kind"] != kind]
            dropped.append(kind)
    return {"nodes": result, "finding_total": len(found), "truncated": bool(dropped), "dropped_kinds": dropped}
