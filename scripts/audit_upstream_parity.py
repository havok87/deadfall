#!/usr/bin/env python3
"""Inventory DEADFALL port coverage and check literal PostgreSQL queries.

This is an audit, not a claim of behavioral equivalence. Matching routes and
preparing a query are necessary checks; neither proves the feature works.
The upstream checkout is read only. --probe-dsn must point at a disposable
database already initialized with deadfall/db/schema.sql. Queries are prepared,
never executed, inside a read-only transaction.
"""

from __future__ import annotations

import argparse
import ast
import asyncio
import hashlib
import json
import re
import subprocess
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
METHODS = {"get", "post", "put", "patch", "delete", "options", "head", "websocket"}


def git(root: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", str(root), *args], text=True).strip()


def fingerprint(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def literal(node: ast.AST, default=""):
    return node.value if isinstance(node, ast.Constant) else default


def kwargs(node: ast.Call) -> dict:
    return {item.arg: literal(item.value) for item in node.keywords}


def route_key(route: dict) -> str:
    return route["method"] + " " + re.sub(r"\{[^}]+\}", "{}", route["path"])


def python_routes() -> list[dict]:
    app_tree = ast.parse((ROOT / "deadfall/server/app.py").read_text())
    imports = {}
    mounts = defaultdict(list)
    for node in ast.walk(app_tree):
        if isinstance(node, ast.ImportFrom):
            for name in node.names:
                imports[name.asname or name.name] = (node.module, name.name)
    for node in ast.walk(app_tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "include_router"
            and node.args
            and isinstance(node.args[0], ast.Name)
        ):
            reference = imports[node.args[0].id]
            mounts[reference].append(kwargs(node).get("prefix", ""))

    result = []
    for (module, router_name), prefixes in sorted(mounts.items()):
        path = ROOT / (module.replace(".", "/") + ".py")
        tree = ast.parse(path.read_text())
        local_prefix = ""
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == router_name for t in node.targets
            ):
                call = node.value
                if isinstance(call, ast.Call) and isinstance(call.func, ast.Name) and call.func.id == "APIRouter":
                    local_prefix = kwargs(call).get("prefix", "")
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for decorator in node.decorator_list:
                if not (
                    isinstance(decorator, ast.Call)
                    and isinstance(decorator.func, ast.Attribute)
                    and decorator.func.attr in METHODS
                    and isinstance(decorator.func.value, ast.Name)
                    and decorator.func.value.id == router_name
                    and decorator.args
                ):
                    continue
                for prefix in prefixes:
                    result.append(
                        {
                            "method": decorator.func.attr.upper(),
                            "path": prefix + local_prefix + literal(decorator.args[0]),
                            "file": str(path.relative_to(ROOT)),
                            "line": node.lineno,
                            "handler": node.name,
                        }
                    )
    return result


def go_routes(upstream: Path) -> list[dict]:
    result = []
    pattern = re.compile(r"\bHandle(?:Func)?\(\s*([^,\n]+),")
    for path in sorted((upstream / "server").glob("*.go")):
        if path.name.endswith("_test.go"):
            continue
        source = path.read_text()
        # Preserve line numbers while excluding commented-out registrations.
        source = re.sub(r"/\*.*?\*/", lambda m: "\n" * m[0].count("\n"), source, flags=re.S)
        source = re.sub(r"(?m)^[ \t]*//[^\n]*$", "", source)
        for match in pattern.finditer(source):
            expression = match[1].strip()
            location = {
                "file": str(path.relative_to(upstream)),
                "line": source[: match.start()].count("\n") + 1,
            }
            expanded = []
            if "route.path" in expression:
                # The upstream side-question routes are registered by nested
                # loops, not by a literal HandleFunc call.
                scope = source[source.rfind("\nfunc ", 0, match.start()) : match.start()]
                parents = re.findall(r'\{"([^"]+)",\s*"[^"]+"\}', scope)
                method_arrays = re.findall(r'\[\]string\{((?:"[^"]+"\s*,?\s*)+)\}', scope)
                if expression.replace(" ", "") != 'method+""+route.path+"/side-questions"':
                    raise ValueError(f"Unrecognized route expression at {location}: {expression}")
                if not parents or not method_arrays:
                    raise ValueError(f"Cannot resolve route loop at {location}")
                methods = re.findall(r'"([^"]+)"', method_arrays[-1])
                expanded = [method + " " + parent + "/side-questions" for parent in parents for method in methods]
            else:
                parts = []
                for token in expression.split("+"):
                    token = token.strip()
                    if token.startswith('"') and token.endswith('"'):
                        parts.append(json.loads(token))
                    elif re.fullmatch(r"\w+", token):
                        assignments = re.findall(
                            rf'\b{re.escape(token)}\s*(?::=|=)\s*("[^"]*")',
                            source[: match.start()],
                        )
                        if not assignments:
                            raise ValueError(f"Cannot resolve route variable at {location}: {token}")
                        parts.append(json.loads(assignments[-1]))
                    else:
                        raise ValueError(f"Unrecognized route expression at {location}: {expression}")
                expanded = ["".join(parts)]
            for route in expanded:
                if route.startswith("/"):
                    continue  # Static UI handler; not a method-specific API.
                method, route_path = route.split(" ", 1)
                result.append({"method": method, "path": route_path, **location})
    return result


def source_inventory(upstream: Path) -> dict:
    python_files = []
    for path in sorted((ROOT / "deadfall").rglob("*.py")):
        tree = ast.parse(path.read_text())
        python_files.append(
            {
                "file": str(path.relative_to(ROOT)),
                "lines": len(path.read_text().splitlines()),
                "sha256": fingerprint(path),
                "definitions": [
                    {"name": node.name, "line": node.lineno}
                    for node in ast.walk(tree)
                    if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
                ],
            }
        )
    go_files = []
    for path in sorted(upstream.rglob("*.go")):
        if path.name.endswith("_test.go") or ".git" in path.parts:
            continue
        go_files.append(
            {
                "file": str(path.relative_to(upstream)),
                "lines": len(path.read_text().splitlines()),
                "sha256": fingerprint(path),
            }
        )
    ignored = subprocess.run(
        ["git", "check-ignore", "--stdin"],
        cwd=ROOT,
        input="\n".join(row["file"] for row in python_files),
        capture_output=True,
        text=True,
        check=False,
    )
    groups = defaultdict(lambda: {"python_files": 0, "python_lines": 0, "go_files": 0, "go_lines": 0})
    for row in python_files:
        subsystem = Path(row["file"]).parts[1] if len(Path(row["file"]).parts) > 2 else "entrypoint"
        groups[subsystem]["python_files"] += 1
        groups[subsystem]["python_lines"] += row["lines"]
    for row in go_files:
        subsystem = Path(row["file"]).parts[0]
        groups[subsystem]["go_files"] += 1
        groups[subsystem]["go_lines"] += row["lines"]
    return {
        "python_files": python_files,
        "upstream_go_files": go_files,
        "subsystems": dict(sorted(groups.items())),
        "ignored_python_sources": ignored.stdout.splitlines(),
    }


def tool_inventory(upstream: Path) -> dict:
    """Compare statically named tool declarations, not semantic equivalents."""
    source_tools = []
    pattern = re.compile(r'\b(?:readExpTool|writeExpTool|readTool|writeTool|roTool|wrTool)\(\s*"([^"]+)"')
    for directory in ("agent", "server"):
        for path in sorted((upstream / directory).glob("*.go")):
            if path.name.endswith("_test.go"):
                continue
            source = path.read_text()
            for match in pattern.finditer(source):
                source_tools.append(
                    {
                        "name": match[1],
                        "file": str(path.relative_to(upstream)),
                        "line": source[: match.start()].count("\n") + 1,
                    }
                )
    python_tools = []
    for path in sorted((ROOT / "deadfall").rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "Tool":
                name = kwargs(node).get("name")
                if name:
                    python_tools.append(
                        {
                            "name": name,
                            "file": str(path.relative_to(ROOT)),
                            "line": node.lineno,
                        }
                    )
    names = {row["name"] for row in python_tools}
    return {
        "scope": "Statically named local tools only; excludes SDK, MCP, and dynamically named tools.",
        "upstream_declarations": source_tools,
        "python_declarations": python_tools,
        "upstream_names_without_exact_python_declaration": [r for r in source_tools if r["name"] not in names],
    }


def literal_queries() -> tuple[list[dict], list[dict]]:
    result, dynamic = [], []
    for path in sorted((ROOT / "deadfall").rglob("*.py")):
        if path.relative_to(ROOT).as_posix() == "deadfall/traffic/store.py":
            continue  # This module uses SQLite, not PostgreSQL.
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if not (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in {"execute", "fetch", "fetchrow", "fetchval", "executemany"}
                and node.args
            ):
                continue
            query = literal(node.args[0], None)
            location = {"file": str(path.relative_to(ROOT)), "line": node.lineno}
            if not isinstance(query, str):
                dynamic.append(location)
            elif re.match(r"^\s*(SELECT|INSERT|UPDATE|DELETE|WITH)\b", query, flags=re.I):
                result.append({**location, "sql": query})
    return result, dynamic


async def prepare_queries(dsn: str) -> dict:
    import asyncpg

    queries, dynamic = literal_queries()
    connection = await asyncpg.connect(dsn, command_timeout=20)
    try:
        async with connection.transaction(readonly=True):
            tables = await connection.fetch(
                "SELECT table_name, column_name, data_type FROM information_schema.columns "
                "WHERE table_schema = 'public' ORDER BY table_name, ordinal_position"
            )
            version = await connection.fetchval("SELECT version()")
        for query in queries:
            # A failed prepare aborts its transaction; use a separate read-only
            # transaction per query so the next statement can still be checked.
            try:
                async with connection.transaction(readonly=True):
                    statement = await connection.prepare(query["sql"])
                    query["parameters"] = [p.name for p in statement.get_parameters()]
                    query["status"] = "prepared"
            except asyncpg.PostgresError as exc:
                query.update(status="failed", error_type=type(exc).__name__, error=str(exc))
    finally:
        await connection.close()
    return {
        "mode": "prepare_only_readonly",
        "database_version": version,
        "columns": [dict(row) for row in tables],
        "literal_queries": queries,
        "literal_query_count": len(queries),
        "failed_query_count": sum(q["status"] == "failed" for q in queries),
        "failures_by_file": dict(sorted(Counter(q["file"] for q in queries if q["status"] == "failed").items())),
        "nonliteral_database_style_calls_not_checked": dynamic,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--probe-dsn", help="Disposable PostgreSQL database with the port schema already loaded")
    args = parser.parse_args()
    upstream = args.upstream.resolve()
    upstream_routes = go_routes(upstream)
    port_routes = python_routes()
    upstream_keys = {route_key(row) for row in upstream_routes}
    port_keys = {route_key(row) for row in port_routes}
    duplicate_keys = {key for key, count in Counter(route_key(row) for row in port_routes).items() if count > 1}
    corrected_prefix_keys = {
        route_key({**row, "path": row["path"].replace("/api/api/", "/api/", 1)}) for row in port_routes
    }
    result = {
        "verdict": "coverage_inventory_only_not_behavioral_equivalence",
        "upstream_commit": git(upstream, "rev-parse", "HEAD"),
        "upstream_commit_date": git(upstream, "show", "-s", "--format=%cI", "HEAD"),
        "upstream_remote": git(upstream, "remote", "get-url", "origin"),
        "inventory": source_inventory(upstream),
        "tools": tool_inventory(upstream),
        "routes": {
            "upstream": upstream_routes,
            "python": port_routes,
            "upstream_unique_count": len(upstream_keys),
            "python_unique_count": len(port_keys),
            "matching_method_path_count": len(upstream_keys & port_keys),
            "hypothetical_matches_after_prefix_fix": len(upstream_keys & corrected_prefix_keys),
            "missing_even_after_prefix_fix": [r for r in upstream_routes if route_key(r) not in corrected_prefix_keys],
            "missing_in_python": [r for r in upstream_routes if route_key(r) not in port_keys],
            "python_only": [r for r in port_routes if route_key(r) not in upstream_keys],
            "duplicate_python_routes": [r for r in port_routes if route_key(r) in duplicate_keys],
            "double_api_prefix": [r for r in port_routes if r["path"].startswith("/api/api/")],
        },
        "schema": {
            "python_sha256": fingerprint(ROOT / "deadfall/db/schema.sql"),
            "upstream_sha256": fingerprint(upstream / "db/schema.sql"),
            "identical": (ROOT / "deadfall/db/schema.sql").read_bytes() == (upstream / "db/schema.sql").read_bytes(),
        },
        "resources": {
            "local_frontend_manifest": (ROOT / "web/package.json").exists(),
            "local_frontend_export": (ROOT / "web/out/index.html").exists(),
            "upstream_skill_files": [
                str(p.relative_to(upstream)) for p in sorted((upstream / "skills").rglob("*")) if p.is_file()
            ],
            "local_skill_files": [
                str(p.relative_to(ROOT)) for p in sorted((ROOT / "skills").rglob("*")) if p.is_file()
            ],
        },
    }
    if args.probe_dsn:
        result["database_probe"] = asyncio.run(prepare_queries(args.probe_dsn))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    routes = result["routes"]
    print(f"Upstream: {result['upstream_commit']}")
    print(f"Routes: {routes['matching_method_path_count']}/{routes['upstream_unique_count']} method/path matches")
    print(
        f"Missing routes: {len(routes['missing_in_python'])}; double /api prefixes: {len(routes['double_api_prefix'])}"
    )
    if "database_probe" in result:
        probe = result["database_probe"]
        print(f"SQL prepare failures: {probe['failed_query_count']}/{probe['literal_query_count']}")
    print(f"Evidence: {args.output}")
    # A missing route or invalid query disproves parity; passing does not prove it.
    return int(
        bool(
            routes["missing_in_python"]
            or routes["duplicate_python_routes"]
            or result.get("database_probe", {}).get("failed_query_count")
        )
    )


if __name__ == "__main__":
    raise SystemExit(main())
