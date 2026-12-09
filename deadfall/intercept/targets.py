"""Opt-in, scope-owned target approvals and fresh address checks."""
from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import re
import socket
from dataclasses import dataclass
from contextvars import ContextVar
from datetime import datetime, timezone
from urllib.parse import urlsplit

from deadfall.agent.run_context import current
from deadfall.db.connection import pool
from deadfall.db.records import decoded
from deadfall.db.settings import get_setting

connection_proxy = ContextVar("target_connection_proxy", default=None)
_first_use: set[tuple] = set()

# These operate on local platform records; URLs in their data are evidence.
READ_ONLY = set("""
web_search read_file write_file Read Write Edit MultiEdit LS Glob Grep digest
TodoWrite sleep TaskOutput TaskStop TaskList load_skill list_skills discover_tools
graph_overview list_findings list_facts node_detail expand_digest get_worker_output
get_worker_trace search_all_worker_traces add_hint add_intent steer_work kill_work
set_goals set_constraints list_goals prove_goal goal_met insert_assets insert_asset add_company_scope
add_task_scope list_assets list_untested_assets list_companies report_finding insert_finding record_fact Compress
save_task_credential list_task_credentials ingest_bbot ingest_scan_output record_coverage
list_tasks list_llm_profiles spawn_task pause_task get_task_graph list_task_findings
add_task_hint get_task_worker_trace list_task_worker_traces search_task_worker_traces
get_task_node_detail update_finding_report get_finding_traffic bind_finding_traffic
get_finding_retest_context record_finding_retest_result delete_assets_by_host
create_skill update_skill_file ask_operator traffic_search traffic_get traffic_blob
traffic_messages
""".split())


class TargetError(RuntimeError):
    def __init__(self, code, reason, target=None, pending_id=None):
        from deadfall.guard.guard import target_block_message
        self.code, self.pending_id = code, pending_id
        super().__init__(target_block_message(code, reason, target.host if target else "", target.port if target else 0))


@dataclass(frozen=True)
class Target:
    host: str
    port: int = 0
    kind: str = "domain"
    url: str = ""


def normalize(raw, port=None):
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("target must name a host")
    raw = raw.strip()
    url = ""
    if "://" in raw:
        u = urlsplit(raw)
        host = u.hostname or ""
        port = u.port or {"https": 443, "http": 80, "wss": 443, "ws": 80, "socks5": 1080, "socks5h": 1080}.get(u.scheme, 0)
        url = raw
    elif port is not None:
        host = raw.strip("[]")
    else:
        try:
            host = str(ipaddress.ip_network(raw, strict=False)) if "/" in raw else str(ipaddress.ip_address(raw))
        except ValueError:
            u = urlsplit("//" + raw)
            host, port = u.hostname or "", u.port or 0
        else:
            port = 0
    port = port or 0
    if type(port) is not int or not 0 <= port <= 65535:
        raise ValueError("invalid target port")
    host = host.rstrip(".").lower()
    try:
        if "/" in host:
            return Target(str(ipaddress.ip_network(host, strict=False)), port, "cidr", url)
        addr = ipaddress.ip_address(host.split("%")[0])
        addr = getattr(addr, "ipv4_mapped", None) or addr
        return Target(str(addr), port, "ip", url)
    except ValueError:
        # Match the numeric IPv4 forms accepted by system resolvers and common
        # shell clients, so 2130706433 or 127.1 cannot masquerade as a hostname.
        try:
            return Target(str(ipaddress.ip_address(socket.inet_aton(host))), port, "ip", url)
        except OSError:
            pass
        host = host.encode("idna").decode("ascii")
        if len(host) > 253 or not all(re.fullmatch(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?", label) for label in host.split(".")):
            raise ValueError("invalid exact host name")
        return Target(host, port, "domain", url)


def extract(tool, data):
    if tool in ("ExecuteExtraTool", "execute_extra_tool") and isinstance(data, dict):
        inner = data.get("tool_name", "")
        if inner and inner != tool:
            return extract(inner, data.get("params", {}))
    if tool in READ_ONLY:
        return []
    if tool in ("WebFetch", "http_request", "dns_lookup"):
        raw = data.get("url", data.get("hostname", ""))
        return [normalize(raw)] if raw else []
    strings = []

    def walk(value):
        if isinstance(value, str):
            strings.append(value)
        elif isinstance(value, dict):
            for v in value.values():
                walk(v)
        elif isinstance(value, list):
            for v in value:
                walk(v)
    walk(data)
    targets = {}
    patterns = [
        r"""(?i)\b[a-z][a-z0-9+.-]*://[^\s"'<>`]+""",
        r"\[[0-9a-fA-F:.%]+\](?::\d{1,5})?",
        r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2}|:\d{1,5})?(?![\w.])",
        r"(?<![\w./\\])(?:localhost|[\w-]+(?:\.[\w-]+)+):\d{1,5}(?![\w.])",
        r"(?<![\w:])[0-9a-fA-F:.]*:[0-9a-fA-F:.]*:[0-9a-fA-F:.]*(?:/\d{1,3})?(?![\w:])",
    ]
    for text in strings:
        for pattern in patterns:
            def consume(match):
                raw = match.group()
                readings = [raw]
                if "://" in raw:
                    scheme, rest = raw.split("://", 1)
                    authority = re.split(r"[/#?]", rest)[0]
                    if re.search(r"[|;&(){},\\]", authority):
                        readings += [scheme + "://" + re.split(r"[|;&(){},\\]", authority)[0],
                                     scheme + "://" + authority.replace("\\", "")]
                for reading in readings:
                    try:
                        target = normalize(reading)
                        if target.host != "::":
                            targets.setdefault((target.host, target.port), target)
                    except ValueError:
                        pass
                return " " * len(raw)
            text = re.sub(pattern, consume, text)
    if tool in ("bash", "Bash", "execute_command", "shell_open", "shell_send") and isinstance(data, dict):
        from deadfall.intercept.shell_targets import operands
        for raw, port in operands(data.get("command", data.get("cmd", data.get("text", data.get("input", ""))))):
            try:
                target = normalize(raw, port)
                targets.setdefault((target.host, target.port), target)
            except ValueError:
                pass
    return [target for target in targets.values()
            if not target.port or (target.host, 0) not in targets]


def scope_ref(ctx=None):
    ctx = ctx or current.get()
    # A main-agent conversation belongs to its task's approval boundary.
    if ctx and ctx.task_id:
        return "task_id", int(ctx.task_id)
    if ctx and ctx.conversation_id:
        return "conversation_id", int(ctx.conversation_id)
    return None


async def enabled(ref=None):
    ref = ref or scope_ref()
    if not ref:
        return False
    column, ident = ref
    table = "tasks" if column == "task_id" else "conversations"
    row = await pool().fetchrow(f"SELECT * FROM {table} WHERE id=$1", ident)
    if not row or (column == "task_id" and (row["deleted_at"] or row["archived_at"] or row.get("deleting_at"))):
        raise TargetError("TARGET_GATE_UNAVAILABLE", "the execution scope is no longer available")
    return row["target_gate"]


async def lock_scope(conn, ref):
    column, ident = ref
    if column == "task_id":
        from deadfall.db.lifecycle import lock_task
        await lock_task(conn, ident, shared=True)
    elif not await conn.fetchval("SELECT id FROM conversations WHERE id=$1 FOR SHARE", ident):
        raise ValueError("conversation not found")
    await conn.execute("SELECT pg_advisory_xact_lock(hashtextextended($1,0))", f"target:{column}:{ident}")


async def resolve_ips(target):
    if target.kind in ("ip", "cidr"):
        return [target.host]
    try:
        async with asyncio.timeout(10):
            result = await asyncio.get_running_loop().getaddrinfo(target.host, None, type=socket.SOCK_STREAM)
        ips = sorted({str(ipaddress.ip_address(r[4][0])) for r in result})
        if not ips:
            raise ValueError("no addresses returned")
        return ips
    except (OSError, ValueError, TimeoutError) as exc:
        raise TargetError("TARGET_RESOLVE_FAILED", f"DNS lookup failed: {exc}", target) from exc


def forbidden_literal(ip):
    a = ipaddress.ip_address(ip)
    return (a.is_loopback or a.is_unspecified or a.is_link_local or a.is_multicast
            or str(a) in ("fd00:ec2::254", "100.100.100.200"))


def validate_exemptions(values):
    if not isinstance(values, list) or len(values) > 1000:
        raise ValueError("exemptions must contain at most 1000 exact hosts and ports")
    result, seen = [], set()
    for value in values:
        if not isinstance(value, dict):
            raise ValueError("invalid exemption")
        t = normalize(value.get("host", ""), value.get("port"))
        if not t.port or t.kind == "cidr" or "://" in value.get("host", ""):
            raise ValueError("exemptions require an exact host and port 1..65535")
        if t.kind == "ip" and forbidden_literal(t.host):
            raise ValueError("loopback, metadata, link-local, multicast and unspecified addresses cannot be exempt")
        if (t.host, t.port) not in seen:
            seen.add((t.host, t.port))
            result.append(dict(host=t.host, port=t.port, note=str(value.get("note") or "").strip()[:2000]))
    return result


async def derived_exemptions():
    from deadfall.agent.egress import _recording_proxy
    urls = [_recording_proxy, await get_setting("global_proxy", ""), await get_setting("web_search_proxy", "")]
    if connection_proxy.get():
        urls.append(connection_proxy.get())
    for row in await pool().fetch("SELECT base_url,proxy FROM llm_profiles"):
        urls.extend([row["base_url"], row["proxy"]])
    backend = await get_setting("web_search_backend", "ddgs")
    urls += {"brave": ["https://api.search.brave.com"], "brave-free": ["https://api.search.brave.com"],
             "tavily": ["https://api.tavily.com"], "keenable": ["https://api.keenable.ai"],
             "ddgs": ["https://html.duckduckgo.com", "https://www.bing.com"],
             "deepseek": ["https://chat.deepseek.com"]}.get(backend, [])
    results = {}
    for raw in urls:
        if raw:
            try:
                t = normalize(raw if "://" in raw else "http://" + raw)
                if t.port:
                    results[(t.host, t.port)] = dict(host=t.host, port=t.port)
            except ValueError:
                pass
    return list(results.values())


async def exemptions():
    row = await pool().fetchrow("SELECT * FROM target_exemption_changes ORDER BY id DESC LIMIT 1")
    values = decoded(row)["exemptions"] if row else []
    digest = row["digest"] if row else hashlib.sha256(b"[]").hexdigest()
    return {"exemptions": values, "digest": digest, "derived": await derived_exemptions()}


async def check_rules(target, ips, ref):
    from deadfall.db.asset_intercept_match import load_asset_intercept_rules, matches_asset_rule
    rules = await load_asset_intercept_rules()
    if ref[0] == "task_id":
        rules += [dict(r) for r in await pool().fetch(
            "SELECT * FROM task_intercept_rules WHERE task_id=$1 AND enabled AND action='block'", ref[1])]
    for rule in rules:
        if rule.get("action", "block") != "block":
            continue
        matches = matches_asset_rule(rule, domain=target.host if target.kind == "domain" else "",
                                     ip=target.host if target.kind == "ip" else "", url=target.url)
        if not matches:
            matches = any(matches_asset_rule(rule, ip=ip) for ip in ips)
        if target.kind == "cidr" and rule.get("kind") in ("cidr", "exact_ip"):
            try:
                matches |= ipaddress.ip_network(target.host).overlaps(ipaddress.ip_network(rule["pattern"], strict=False))
            except ValueError:
                pass
        if matches:
            raise TargetError("TARGET_RULE_BLOCKED", "excluded by rule " + rule["pattern"], target)


async def _deny_previous(target, ref, db):
    denied = await db.fetchrow(
        f"SELECT * FROM intercept_pending WHERE {ref[0]}=$1 AND decision_source='target' "
        "AND status IN ('denied','timeout') AND audit->'targets'->0->>'host'=$2 "
        "AND ((audit->'targets'->0->>'port')::int=ANY($3::int[]) OR $4=0) ORDER BY id DESC LIMIT 1",
        str(ref[1]) if ref[0] == "task_id" else ref[1], target.host, [target.port, 0], target.port)
    if denied:
        raise TargetError("TARGET_DENIED", denied["reason"] or "operator did not approve this target", target, denied["id"])


async def _decision(target, ref, ex):
    await check_rules(target, [], ref)
    if any(e["host"] == target.host and e["port"] == target.port for e in ex["derived"]):
        return {"ips": None, "outcome": "derived_exemption", "target": target}
    await _deny_previous(target, ref, pool())
    ips = await resolve_ips(target)
    await check_rules(target, ips, ref)
    stored = any(e["host"] == target.host and e["port"] == target.port for e in ex["exemptions"])
    void = stored and target.kind == "domain" and any(
        ipaddress.ip_address(ip).is_private or forbidden_literal(ip) for ip in ips)
    if stored and not void:
        return {"ips": ips, "outcome": "exemption", "target": target}
    rows = await pool().fetch(
        f"SELECT * FROM target_pins WHERE {ref[0]}=$1 AND host=$2 AND port=ANY($3::int[]) "
        "ORDER BY (port=$4) DESC,id DESC", ref[1], target.host, [target.port, 0], target.port)
    active = [decoded(r) for r in rows if r["state"] == "active"]
    from deadfall.agent.egress import _uses_recording
    selected_proxy = connection_proxy.get()
    proxied = bool(await get_setting("global_proxy", "")) if selected_proxy is None or _uses_recording(selected_proxy) else bool(selected_proxy)
    # name_only records how approval was granted. Its effective behavior comes
    # from this connection, so switching to direct access restores IP fencing.
    pin = next((p for p in active if proxied or set(ips) <= set(p["pinned_ips"])), None)
    if pin:
        name_only = proxied
        return {"ips": None if name_only else ips, "outcome": "pin", "target": target,
                "pin": pin, "name_only": name_only}
    pin = active[0] if active else None
    if pin:
        # New addresses extend the same approval key, including an all-ports pin.
        target = Target(target.host, pin["port"], target.kind, target.url)
    return {"ips": ips, "outcome": "requested", "target": target, "pin": pin, "name_only": proxied,
            "exempt_void": void, "reason": "new_ip" if pin else "revoked" if rows else "no_pin"}


async def open_request(check, ref, tool, data, redirect_from=""):
    t, ips = check["target"], check["ips"]
    if not ips:
        raise TargetError("TARGET_RESOLVE_FAILED", "approval cannot pin an empty address list", t)
    column, ident = ref
    async with pool().acquire() as conn, conn.transaction():
        await lock_scope(conn, ref)
        await _deny_previous(t, ref, conn)
        # Never replace the address set an operator may already be reading.
        row = await conn.fetchrow(
            f"SELECT * FROM intercept_pending WHERE {column}=$1 AND decision_source='target' "
            "AND status='pending' AND audit->'targets'->0->>'host'=$2 "
            "AND (audit->'targets'->0->>'port')::int=ANY($3::int[]) "
            "ORDER BY id LIMIT 1",
            str(ident) if column == "task_id" else ident, t.host, [t.port, 0])
        if row:
            return row["id"]
        pin = check.get("pin")
        audit_target = dict(host=t.host, port=t.port, kind=t.kind, resolved_ips=ips, resolver="system",
                            resolved_at=datetime.now(timezone.utc).isoformat(), reason=check["reason"],
                            outcome="requested", name_only_effective=check["name_only"],
                            exempt_void=check["exempt_void"], redirect_from=redirect_from)
        if pin:
            audit_target.update(pin_id=pin["id"], pin_version=pin["version"], pinned_ips=pin["pinned_ips"])
        reason = (f"Approve {t.host}:{t.port or '*'} for {column} {ident}. "
                  f"Addresses shown and pinned: {', '.join(ips)}.")
        if redirect_from:
            reason = f"Redirect from {redirect_from} was not followed. " + reason
        if check["name_only"]:
            reason += " The configured upstream proxy chooses the connection address; approval is name-only."
        ctx = current.get()
        audit = dict(targets=[audit_target], initial_action="ask", initial_reason=reason,
                     effective_action="ask", correlation="unavailable", execution_status="not_started")
        return await conn.fetchval(
            "INSERT INTO intercept_pending(task_id,conversation_id,agent_name,tool_name,tool_input,"
            "reason,status,decision_source,decided_by,audit) VALUES($1,$2,$3,$4,$5::jsonb,$6,'pending','target','system',$7::jsonb) RETURNING id",
            str(ident) if column == "task_id" else None, ident if column == "conversation_id" else None,
            ctx.agent_key if ctx else "", tool, json.dumps(data), reason, json.dumps(audit))


async def check(tool, data, *, targets=None, redirect_from=""):
    ref = scope_ref()
    try:
        if not await enabled(ref):
            return []
        declared = extract(tool, data) if targets is None else targets
        if not declared:
            return []
        ex = await exemptions()
        decisions = [await _decision(t, ref, ex) for t in declared]
        needed = [d for d in decisions if d["outcome"] == "requested"]
        if len(needed) > 5:
            raise TargetError("TARGET_TOO_MANY", "at most five new targets per call")
        ids = [await open_request(d, ref, tool, data, redirect_from) for d in needed]
        if ids:
            raise TargetError("TARGET_APPROVAL_PENDING", f"operator approval #{ids[0]} is pending", needed[0]["target"], ids[0])
        for decision in decisions:
            await log_use(decision, ref, ex["digest"], tool, data)
        return decisions
    except TargetError:
        raise
    except Exception as exc:
        raise TargetError("TARGET_GATE_UNAVAILABLE", f"target validation failed: {type(exc).__name__}") from exc


async def log_use(decision, ref, digest, tool, data):
    """Audit the first use of each pin or exemption configuration in this process."""
    t, pin = decision["target"], decision.get("pin")
    key = (ref, t.host, t.port, pin["id"] if pin else digest, bool(decision.get("name_only")))
    if key in _first_use:
        return
    async with pool().acquire() as conn, conn.transaction():
        await lock_scope(conn, ref)
        if key in _first_use:
            return
        target = dict(host=t.host, port=t.port, kind=t.kind,
                      resolved_ips=decision["ips"] or [], outcome="pin_match" if pin else "exempt",
                      name_only_effective=bool(decision.get("name_only")))
        if pin:
            target.update(pin_id=pin["id"], pin_version=pin["version"], pinned_ips=pin["pinned_ips"])
        audit = dict(targets=[target], config_digest=digest if not pin else "",
                     effective_action="allow", execution_status="unknown", correlation="unavailable")
        ctx = current.get()
        await conn.execute(
            "INSERT INTO intercept_pending(task_id,conversation_id,agent_name,tool_name,tool_input,"
            "reason,status,decision_source,decided_by,decided_at,audit) "
            "VALUES($1,$2,$3,$4,$5::jsonb,$6,'allowed','target','system',now(),$7::jsonb)",
            str(ref[1]) if ref[0] == "task_id" else None, ref[1] if ref[0] == "conversation_id" else None,
            ctx.agent_key if ctx else "", tool, json.dumps(data),
            f"Target {t.host}:{t.port or '*'} covered by " + (f"pin v{pin['version']}." if pin else "exemption."),
            json.dumps(audit))
    # Bound the process-local deduplication cache. Eviction only adds audit rows.
    if len(_first_use) >= 10_000:
        _first_use.clear()
    _first_use.add(key)


async def pin_approval(conn, row, actor):
    """Inside the pending-decision transaction; never re-resolve displayed IPs."""
    audit = decoded(row).get("audit") or {}
    targets = audit.get("targets") or []
    if not targets:
        raise ValueError("target approval has no displayed address set")
    ref = ("task_id", int(row["task_id"])) if row["task_id"] else ("conversation_id", row["conversation_id"])
    for item in targets:
        ips = item.get("resolved_ips") or []
        if not ips:
            raise ValueError("target approval cannot pin an empty address list")
        t = normalize(item["host"], item["port"])
        ips = sorted({str(ipaddress.ip_network(ip, strict=False)) if "/" in ip else str(ipaddress.ip_address(ip)) for ip in ips})
        previous = await conn.fetchrow(
            f"SELECT * FROM target_pins WHERE {ref[0]}=$1 AND host=$2 AND port=$3 ORDER BY id DESC LIMIT 1 FOR UPDATE",
            ref[1], t.host, t.port)
        version = previous["version"] + 1 if previous else 1
        if previous and previous["state"] == "active":
            ips = sorted(set(ips) | set(decoded(previous)["pinned_ips"]))
        await conn.execute(f"UPDATE target_pins SET state='superseded' WHERE {ref[0]}=$1 AND host=$2 AND port=$3 AND state='active'",
                           ref[1], t.host, t.port)
        pin_id = await conn.fetchval(
            "INSERT INTO target_pins(task_id,conversation_id,host,port,kind,pinned_ips,version,name_only,approved_by,pending_id) "
            "VALUES($1,$2,$3,$4,$5,$6::jsonb,$7,$8,$9,$10) RETURNING id",
            ref[1] if ref[0] == "task_id" else None, ref[1] if ref[0] == "conversation_id" else None,
            t.host, t.port, t.kind, json.dumps(ips), version, bool(item.get("name_only_effective")), actor, row["id"])
        item.update(outcome="pinned", pin_id=pin_id, pin_version=version, pinned_ips=ips)
    return targets
