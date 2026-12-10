"""AST-restricted Python sandbox for capture-proxy tampering hooks."""

from __future__ import annotations

import ast
import base64
import difflib
import fnmatch
import json
import logging
import re
import time
from typing import Any
from urllib.parse import urlsplit

log = logging.getLogger("deadfall.traffic.hookvm")

MAX_HOOK_STEPS = 2000
MAX_HOOK_BODY = 1024 * 1024
MAX_REGEX_LEN = 2000
MAX_NUM_STR_LEN = 1024
MAX_LOG_ENTRIES = 100
MAX_LOG_CHARS = 4096

ALLOWED_CALLS = frozenset(
    {
        "len",
        "str",
        "int",
        "float",
        "bool",
        "lower",
        "upper",
        "strip",
        "replace",
        "startswith",
        "endswith",
        "contains",
        "split",
        "join",
        "re_sub",
        "re_search",
        "b64encode",
        "b64decode",
        "json_loads",
        "json_dumps",
        "get_header",
        "set_header",
        "del_header",
        "set_body",
        "set_url",
        "set_status",
        "log",
    }
)

ALLOWED_STR_METHODS = frozenset(
    {
        "lower",
        "upper",
        "strip",
        "replace",
        "startswith",
        "endswith",
        "split",
        "join",
    }
)

ALLOWED_MSG_ATTRS = frozenset(
    {
        "phase",
        "method",
        "url",
        "host",
        "path",
        "status",
        "headers",
        "body",
    }
)

_FORBIDDEN_NODE_NAMES = (
    "Import",
    "ImportFrom",
    "While",
    "FunctionDef",
    "AsyncFunctionDef",
    "ClassDef",
    "Lambda",
    "Global",
    "Nonlocal",
    "Delete",
    "With",
    "AsyncWith",
    "Raise",
    "Try",
    "TryStar",
    "Yield",
    "YieldFrom",
    "Await",
    "ListComp",
    "SetComp",
    "DictComp",
    "GeneratorExp",
    "NamedExpr",
    "Match",
)
_FORBIDDEN_NODES = tuple(getattr(ast, name) for name in _FORBIDDEN_NODE_NAMES if hasattr(ast, name))

_ALLOWED_STMT_NODES = (
    ast.Module,
    ast.Expr,
    ast.Assign,
    ast.AugAssign,
    ast.If,
    ast.For,
    ast.Break,
    ast.Continue,
    ast.Pass,
)

_ALLOWED_EXPR_NODES = (
    ast.BinOp,
    ast.UnaryOp,
    ast.BoolOp,
    ast.Compare,
    ast.IfExp,
    ast.Call,
    ast.Constant,
    ast.Name,
    ast.List,
    ast.Tuple,
    ast.Dict,
    ast.Set,
    ast.Subscript,
    ast.Slice,
    ast.Attribute,
    ast.JoinedStr,
    ast.FormattedValue,
    ast.Load,
    ast.Store,
    ast.Add,
    ast.Sub,
    ast.Mult,
    ast.Div,
    ast.FloorDiv,
    ast.Mod,
    ast.Pow,
    ast.UAdd,
    ast.USub,
    ast.Not,
    ast.Invert,
    ast.And,
    ast.Or,
    ast.Eq,
    ast.NotEq,
    ast.Lt,
    ast.LtE,
    ast.Gt,
    ast.GtE,
    ast.In,
    ast.NotIn,
    ast.Is,
    ast.IsNot,
)

_RESERVED_NAMES = frozenset({"True", "False", "None"}) | ALLOWED_CALLS

_CACHE_TTL_SECONDS = 5.0
_cached_hooks: list[dict[str, Any]] = []
_cached_at: float = 0.0


class HookError(ValueError):
    """Raised when hook code fails static validation or sandbox execution."""


class _BreakLoop(Exception):
    pass


class _ContinueLoop(Exception):
    pass


class _MessageView:
    """Read-only view exposing safe message fields inside the hook sandbox."""

    def __init__(self, getter) -> None:
        object.__setattr__(self, "_getter", getter)

    def __getattr__(self, name: str) -> Any:
        if name not in ALLOWED_MSG_ATTRS:
            raise HookError(f"forbidden message attribute: {name}")
        return object.__getattribute__(self, "_getter")(name)

    def __setattr__(self, name: str, value: Any) -> None:
        raise HookError("direct attribute assignment is forbidden; use explicit setters")


def invalidate_hook_cache() -> None:
    """Clear the in-process tampering hook cache."""
    global _cached_hooks, _cached_at
    _cached_hooks = []
    _cached_at = 0.0


def get_cached_hooks() -> list[dict[str, Any]]:
    """Return the most recently cached active hooks synchronously."""
    return list(_cached_hooks)


async def load_enabled_hooks() -> list[dict[str, Any]]:
    """Load enabled tampering hooks joined with active version code (5s TTL)."""
    global _cached_hooks, _cached_at
    now = time.monotonic()
    if _cached_at and (now - _cached_at) < _CACHE_TTL_SECONDS:
        return list(_cached_hooks)
    try:
        from deadfall.db.connection import pool

        rows = await pool().fetch(
            "SELECT h.id, h.name, h.description, h.enabled, h.phase, h.match_host, "
            "h.match_path, h.priority, h.active_version, v.code "
            "FROM traffic_hooks h "
            "JOIN traffic_hook_versions v ON v.hook_id = h.id AND v.version = h.active_version "
            "WHERE h.enabled = TRUE "
            "ORDER BY h.priority ASC, h.id ASC"
        )
        hooks = [dict(r) for r in rows]
    except Exception:
        return []
    _cached_hooks = hooks
    _cached_at = now
    return list(hooks)


def matches_hook_scope(hook: dict[str, Any], *, host: str, path: str) -> bool:
    """Check whether an enabled hook matches target host and path."""
    if hook.get("enabled") is False:
        return False
    mh = (hook.get("match_host") or "").strip()
    if mh:
        h = (host or "").strip().lower().rstrip(".")
        if mh.startswith("re:"):
            if not re.search(mh[3:], h, re.IGNORECASE):
                return False
        elif "*" in mh:
            if not fnmatch.fnmatchcase(h, mh.lower().rstrip(".")):
                return False
        elif mh.startswith("."):
            base = mh.lower().lstrip(".").rstrip(".")
            if h != base and not h.endswith("." + base):
                return False
        elif h != mh.lower().rstrip("."):
            return False

    mp = (hook.get("match_path") or "").strip()
    if mp:
        actual = path or "/"
        if mp.startswith("re:"):
            if not re.search(mp[3:], actual):
                return False
        elif mp.startswith("^") or any(ch in mp for ch in "[]()+|"):
            if not re.search(mp, actual):
                return False
        elif "*" in mp:
            if not fnmatch.fnmatchcase(actual, mp):
                return False
        elif not actual.startswith(mp):
            return False
    return True


def _validate_target(target: ast.AST) -> None:
    if isinstance(target, ast.Name):
        if target.id.startswith("_") or target.id in _RESERVED_NAMES:
            raise HookError(f"cannot assign to reserved name: {target.id}")
        return
    if isinstance(target, (ast.Tuple, ast.List)):
        for elt in target.elts:
            _validate_target(elt)
        return
    raise HookError(f"forbidden assignment target: {type(target).__name__}")


def validate_hook_code(code: str) -> ast.Module:
    """Statically validate hook Python source against the restricted AST sandbox."""
    if not isinstance(code, str) or not code.strip():
        raise HookError("hook code must be a non-empty string")
    if len(code.encode("utf-8")) > 64 * 1024:
        raise HookError("hook code exceeds 64 KiB limit")
    try:
        tree = ast.parse(code, mode="exec")
    except SyntaxError as exc:
        raise HookError(f"hook syntax error: {exc.msg} (line {exc.lineno})") from exc

    call_func_nodes: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, _FORBIDDEN_NODES):
            raise HookError(f"forbidden syntax: {type(node).__name__}")
        if not isinstance(node, (_ALLOWED_STMT_NODES, _ALLOWED_EXPR_NODES)):
            raise HookError(f"unsupported syntax: {type(node).__name__}")

        if isinstance(node, ast.Assign):
            for target in node.targets:
                _validate_target(target)
        elif isinstance(node, ast.AugAssign):
            _validate_target(node.target)
        elif isinstance(node, ast.For):
            _validate_target(node.target)
        elif isinstance(node, ast.Name):
            if node.id.startswith("_"):
                raise HookError(f"forbidden identifier: {node.id}")
        elif isinstance(node, ast.Call):
            if any(isinstance(a, ast.Starred) for a in node.args):
                raise HookError("starred call arguments are forbidden")
            if any(kw.arg is None for kw in node.keywords):
                raise HookError("double-starred keyword arguments are forbidden")
            if isinstance(node.func, ast.Name):
                if node.func.id not in ALLOWED_CALLS:
                    raise HookError(f"forbidden call: {node.func.id}")
            elif isinstance(node.func, ast.Attribute):
                if node.func.attr.startswith("_") or node.func.attr not in ALLOWED_STR_METHODS:
                    raise HookError(f"forbidden method call: {node.func.attr}")
                call_func_nodes.add(id(node.func))
            else:
                raise HookError("dynamic call targets are forbidden")

    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            if node.attr.startswith("_"):
                raise HookError(f"forbidden underscore attribute: {node.attr}")
            if id(node) not in call_func_nodes and node.attr not in ALLOWED_MSG_ATTRS:
                raise HookError(f"forbidden attribute access: {node.attr}")

    return tree


def _normalize_headers(headers: Any) -> list[tuple[str, str]]:
    if headers is None:
        return []
    if isinstance(headers, dict):
        return [(str(k), str(v)) for k, v in headers.items()]
    result: list[tuple[str, str]] = []
    for item in headers:
        if isinstance(item, (tuple, list)) and len(item) >= 2:
            result.append((str(item[0]), str(item[1])))
    return result


def _to_bytes(body: Any) -> bytes:
    if body is None:
        return b""
    if isinstance(body, (bytes, bytearray, memoryview)):
        return bytes(body)
    return str(body).encode("utf-8", errors="replace")


def _apply_binop(op: ast.operator, left: Any, right: Any) -> Any:
    if isinstance(op, ast.Add):
        res = left + right
        if isinstance(res, (str, bytes, list, tuple)) and len(res) > MAX_HOOK_BODY:
            raise HookError("value exceeds maximum size")
        return res
    if isinstance(op, ast.Sub):
        return left - right
    if isinstance(op, ast.Mult):
        if isinstance(left, (str, bytes, list, tuple)) and isinstance(right, int):
            if len(left) * max(0, right) > MAX_HOOK_BODY:
                raise HookError("repeated value exceeds maximum size")
        if isinstance(right, (str, bytes, list, tuple)) and isinstance(left, int):
            if len(right) * max(0, left) > MAX_HOOK_BODY:
                raise HookError("repeated value exceeds maximum size")
        return left * right
    if isinstance(op, ast.Div):
        return left / right
    if isinstance(op, ast.FloorDiv):
        return left // right
    if isinstance(op, ast.Mod):
        if isinstance(left, (str, bytes)):
            if len(left) > MAX_HOOK_BODY:
                raise HookError("format string exceeds maximum size")
            text = left if isinstance(left, str) else left.decode("latin1")
            for match in re.finditer(r"%%|%(?:\([^)]*\))?[#0\- +]*(\d+|\*)?(?:\.(\d+|\*))?", text):
                if match.group(0) == "%%":
                    continue
                for field in (match.group(1), match.group(2)):
                    if not field:
                        continue
                    if field == "*":
                        raise HookError("dynamic format width is not supported")
                    if int(field) > MAX_HOOK_BODY:
                        raise HookError("format width exceeds maximum size")
            result = left % right
            if len(result) > MAX_HOOK_BODY:
                raise HookError("formatted value exceeds maximum size")
            return result
        return left % right
    if isinstance(op, ast.Pow):
        if isinstance(right, (int, float)) and abs(right) > 64:
            raise HookError("exponent out of bounds")
        return left**right
    raise HookError(f"unsupported binary operator: {type(op).__name__}")


def _apply_compare(op: ast.cmpop, left: Any, right: Any) -> bool:
    if isinstance(op, ast.Eq):
        return left == right
    if isinstance(op, ast.NotEq):
        return left != right
    if isinstance(op, ast.Lt):
        return left < right
    if isinstance(op, ast.LtE):
        return left <= right
    if isinstance(op, ast.Gt):
        return left > right
    if isinstance(op, ast.GtE):
        return left >= right
    if isinstance(op, ast.In):
        return left in right
    if isinstance(op, ast.NotIn):
        return left not in right
    if isinstance(op, ast.Is):
        return left is right
    if isinstance(op, ast.IsNot):
        return left is not right
    raise HookError(f"unsupported comparison operator: {type(op).__name__}")


def run_hook(
    code: str,
    *,
    phase: str,
    message: dict[str, Any],
    max_steps: int = MAX_HOOK_STEPS,
) -> dict[str, Any]:
    """Execute validated hook code against a request or response message."""
    if phase not in ("request", "response"):
        raise HookError("phase must be 'request' or 'response'")
    tree = validate_hook_code(code)

    orig_method = str(message.get("method") or "GET").upper()
    orig_url = str(message.get("url") or "")
    orig_status = int(message.get("status") or 0)
    orig_headers = _normalize_headers(message.get("headers"))
    orig_body = _to_bytes(message.get("body"))

    state: dict[str, Any] = {
        "method": orig_method,
        "url": orig_url,
        "status": orig_status,
        "headers": list(orig_headers),
        "body": orig_body,
    }
    logs: list[str] = []

    def _current_host_path() -> tuple[str, str]:
        if state["url"]:
            parsed = urlsplit(state["url"])
            host = (parsed.hostname or message.get("host") or "").lower()
            path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
            return host, path
        return str(message.get("host") or "").lower(), str(message.get("path") or "/")

    def _headers_dict() -> dict[str, str]:
        return {k: v for k, v in state["headers"]}

    def _body_str() -> str:
        return state["body"][:MAX_HOOK_BODY].decode("utf-8", errors="replace")

    def _msg_attr(name: str) -> Any:
        host, path = _current_host_path()
        if name == "phase":
            return phase
        if name == "method":
            return state["method"]
        if name == "url":
            return state["url"]
        if name == "host":
            return host
        if name == "path":
            return path
        if name == "status":
            return state["status"]
        if name == "headers":
            return _headers_dict()
        if name == "body":
            return _body_str()
        raise HookError(f"forbidden message attribute: {name}")

    msg_view = _MessageView(_msg_attr)

    def _fn_int(val: Any) -> int:
        if isinstance(val, str) and len(val) > MAX_NUM_STR_LEN:
            raise HookError("integer literal too large")
        return int(val)

    def _fn_float(val: Any) -> float:
        if isinstance(val, str) and len(val) > MAX_NUM_STR_LEN:
            raise HookError("float literal too large")
        return float(val)

    def _fn_contains(haystack: Any, needle: Any) -> bool:
        if isinstance(haystack, str):
            return str(needle) in haystack
        return needle in haystack

    def _fn_join(sep_or_items: Any, items_or_sep: Any) -> str:
        if isinstance(sep_or_items, str):
            return sep_or_items.join(str(x) for x in items_or_sep)
        if isinstance(items_or_sep, str) and isinstance(sep_or_items, (list, tuple)):
            return items_or_sep.join(str(x) for x in sep_or_items)
        raise HookError("join expects (sep: str, items)")

    def _fn_re_sub(pattern: Any, repl: Any, string: Any, count: int = 0) -> str:
        pat = str(pattern)
        txt = str(string)
        if len(pat) > MAX_REGEX_LEN or len(txt) > MAX_HOOK_BODY:
            raise HookError("re_sub input exceeds limit")
        try:
            return re.sub(pat, str(repl), txt, count=int(count))
        except re.error as exc:
            raise HookError(f"invalid regex: {exc}") from exc

    def _fn_re_search(pattern: Any, string: Any) -> bool:
        pat = str(pattern)
        txt = str(string)
        if len(pat) > MAX_REGEX_LEN or len(txt) > MAX_HOOK_BODY:
            raise HookError("re_search input exceeds limit")
        try:
            return bool(re.search(pat, txt))
        except re.error as exc:
            raise HookError(f"invalid regex: {exc}") from exc

    def _fn_b64encode(data: Any) -> str:
        raw = bytes(data) if isinstance(data, (bytes, bytearray)) else str(data).encode("utf-8")
        if len(raw) > MAX_HOOK_BODY:
            raise HookError("b64encode input exceeds 1 MiB")
        return base64.b64encode(raw).decode("ascii")

    def _fn_b64decode(data: Any) -> str:
        raw_text = data.decode("ascii") if isinstance(data, (bytes, bytearray)) else str(data)
        if len(raw_text) > MAX_HOOK_BODY * 2:
            raise HookError("b64decode input exceeds limit")
        try:
            decoded = base64.b64decode(raw_text.strip(), validate=True)
        except Exception as exc:
            raise HookError("invalid base64 data") from exc
        if len(decoded) > MAX_HOOK_BODY:
            raise HookError("decoded base64 exceeds 1 MiB")
        return decoded.decode("utf-8", errors="replace")

    def _fn_json_loads(s: Any) -> Any:
        text = s.decode("utf-8", errors="replace") if isinstance(s, (bytes, bytearray)) else str(s)
        if len(text) > MAX_HOOK_BODY:
            raise HookError("json_loads input exceeds 1 MiB")
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise HookError(f"invalid JSON: {exc}") from exc

    def _fn_json_dumps(obj: Any) -> str:
        dumped = json.dumps(obj)
        if len(dumped) > MAX_HOOK_BODY:
            raise HookError("json_dumps output exceeds 1 MiB")
        return dumped

    def _fn_get_header(name: Any, default: str = "") -> str:
        target = str(name).strip().lower()
        for k, v in state["headers"]:
            if k.lower() == target:
                return v
        return default

    def _fn_set_header(name: Any, value: Any) -> None:
        hname = str(name).strip()
        hval = str(value)
        if not hname or "\r" in hname or "\n" in hname or ":" in hname:
            raise HookError("invalid header name")
        if "\r" in hval or "\n" in hval:
            raise HookError("header value cannot contain CR or LF")
        target = hname.lower()
        state["headers"] = [(k, v) for k, v in state["headers"] if k.lower() != target] + [(hname, hval)]

    def _fn_del_header(name: Any) -> None:
        target = str(name).strip().lower()
        state["headers"] = [(k, v) for k, v in state["headers"] if k.lower() != target]

    def _fn_set_body(value: Any) -> None:
        raw = _to_bytes(value)
        if len(raw) > MAX_HOOK_BODY:
            raise HookError(f"body exceeds {MAX_HOOK_BODY} byte limit")
        state["body"] = raw

    def _fn_set_url(value: Any) -> None:
        if phase != "request":
            raise HookError("set_url is only allowed in request phase")
        new_url = str(value).strip()
        if not new_url or "\r" in new_url or "\n" in new_url:
            raise HookError("invalid URL")
        parsed = urlsplit(new_url)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            raise HookError("URL must be an absolute http(s) URL")
        state["url"] = new_url

    def _fn_set_status(code_val: Any) -> None:
        if phase != "response":
            raise HookError("set_status is only allowed in response phase")
        if isinstance(code_val, bool):
            raise HookError("status must be an integer")
        try:
            code_int = int(code_val)
        except (TypeError, ValueError) as exc:
            raise HookError("status must be an integer") from exc
        if not 100 <= code_int <= 599:
            raise HookError("status must be between 100 and 599")
        state["status"] = code_int

    def _fn_log(*args: Any) -> None:
        if len(logs) < MAX_LOG_ENTRIES:
            logs.append(" ".join(str(a) for a in args)[:MAX_LOG_CHARS])

    call_table: dict[str, Any] = {
        "len": len,
        "str": str,
        "int": _fn_int,
        "float": _fn_float,
        "bool": bool,
        "lower": lambda s: str(s).lower(),
        "upper": lambda s: str(s).upper(),
        "strip": lambda s, chars=None: str(s).strip(chars),
        "replace": lambda s, old, new, count=-1: str(s).replace(str(old), str(new), int(count)),
        "startswith": lambda s, prefix: str(s).startswith(prefix),
        "endswith": lambda s, suffix: str(s).endswith(suffix),
        "contains": _fn_contains,
        "split": lambda s, sep=None, maxsplit=-1: str(s).split(sep, int(maxsplit)),
        "join": _fn_join,
        "re_sub": _fn_re_sub,
        "re_search": _fn_re_search,
        "b64encode": _fn_b64encode,
        "b64decode": _fn_b64decode,
        "json_loads": _fn_json_loads,
        "json_dumps": _fn_json_dumps,
        "get_header": _fn_get_header,
        "set_header": _fn_set_header,
        "del_header": _fn_del_header,
        "set_body": _fn_set_body,
        "set_url": _fn_set_url,
        "set_status": _fn_set_status,
        "log": _fn_log,
    }

    env: dict[str, Any] = {
        "True": True,
        "False": False,
        "None": None,
        "message": msg_view,
        "msg": msg_view,
    }

    steps = 0

    def step() -> None:
        nonlocal steps
        steps += 1
        if steps > max_steps:
            raise HookError(f"hook exceeded maximum step limit ({max_steps})")

    def resolve_name(name: str) -> Any:
        if name in env:
            return env[name]
        if name in ALLOWED_MSG_ATTRS:
            return _msg_attr(name)
        raise HookError(f"undefined variable: {name}")

    def assign_target(target: ast.AST, value: Any) -> None:
        if isinstance(target, ast.Name):
            env[target.id] = value
        elif isinstance(target, (ast.Tuple, ast.List)):
            vals = list(value)
            if len(vals) != len(target.elts):
                raise HookError("unpacking length mismatch")
            for sub_t, sub_v in zip(target.elts, vals):
                assign_target(sub_t, sub_v)
        else:
            raise HookError("forbidden assignment target")

    def eval_expr(node: ast.AST) -> Any:
        step()
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Name):
            return resolve_name(node.id)
        if isinstance(node, ast.List):
            return [eval_expr(e) for e in node.elts]
        if isinstance(node, ast.Tuple):
            return tuple(eval_expr(e) for e in node.elts)
        if isinstance(node, ast.Set):
            return {eval_expr(e) for e in node.elts}
        if isinstance(node, ast.Dict):
            return {eval_expr(k): eval_expr(v) for k, v in zip(node.keys, node.values)}
        if isinstance(node, ast.JoinedStr):
            return "".join(str(eval_expr(v)) for v in node.values)
        if isinstance(node, ast.FormattedValue):
            val = eval_expr(node.value)
            if node.format_spec is not None:
                spec = str(eval_expr(node.format_spec))
                for num in re.findall(r"\d+", spec):
                    if int(num) > MAX_HOOK_BODY:
                        raise HookError("format width exceeds maximum size")
                formatted = format(val, spec)
                if len(formatted) > MAX_HOOK_BODY:
                    raise HookError("formatted value exceeds maximum size")
                return formatted
            return str(val)
        if isinstance(node, ast.UnaryOp):
            operand = eval_expr(node.operand)
            if isinstance(node.op, ast.UAdd):
                return +operand
            if isinstance(node.op, ast.USub):
                return -operand
            if isinstance(node.op, ast.Not):
                return not operand
            if isinstance(node.op, ast.Invert):
                return ~operand
            raise HookError(f"unsupported unary operator: {type(node.op).__name__}")
        if isinstance(node, ast.BinOp):
            return _apply_binop(node.op, eval_expr(node.left), eval_expr(node.right))
        if isinstance(node, ast.BoolOp):
            if isinstance(node.op, ast.And):
                val = True
                for vnode in node.values:
                    val = eval_expr(vnode)
                    if not val:
                        return val
                return val
            if isinstance(node.op, ast.Or):
                val = False
                for vnode in node.values:
                    val = eval_expr(vnode)
                    if val:
                        return val
                return val
            raise HookError("unsupported bool operator")
        if isinstance(node, ast.Compare):
            left = eval_expr(node.left)
            for op, comp in zip(node.ops, node.comparators):
                right = eval_expr(comp)
                if not _apply_compare(op, left, right):
                    return False
                left = right
            return True
        if isinstance(node, ast.IfExp):
            return eval_expr(node.body) if eval_expr(node.test) else eval_expr(node.orelse)
        if isinstance(node, ast.Subscript):
            obj = eval_expr(node.value)
            if isinstance(node.slice, ast.Slice):
                lower_v = eval_expr(node.slice.lower) if node.slice.lower is not None else None
                upper_v = eval_expr(node.slice.upper) if node.slice.upper is not None else None
                step_v = eval_expr(node.slice.step) if node.slice.step is not None else None
                return obj[slice(lower_v, upper_v, step_v)]
            idx = eval_expr(node.slice)
            return obj[idx]
        if isinstance(node, ast.Attribute):
            obj = eval_expr(node.value)
            if isinstance(obj, _MessageView):
                return getattr(obj, node.attr)
            raise HookError(f"forbidden attribute access: {node.attr}")
        if isinstance(node, ast.Call):
            args = [eval_expr(a) for a in node.args]
            kwargs = {kw.arg: eval_expr(kw.value) for kw in node.keywords if kw.arg is not None}
            if isinstance(node.func, ast.Name):
                fn = call_table.get(node.func.id)
                if fn is None:
                    raise HookError(f"forbidden call: {node.func.id}")
                return fn(*args, **kwargs)
            if isinstance(node.func, ast.Attribute):
                recv = eval_expr(node.func.value)
                if not isinstance(recv, str):
                    raise HookError(f"method {node.func.attr} is only allowed on str")
                method_name = node.func.attr
                if method_name not in ALLOWED_STR_METHODS:
                    raise HookError(f"forbidden method call: {method_name}")
                return getattr(recv, method_name)(*args, **kwargs)
            raise HookError("forbidden call target")
        raise HookError(f"unsupported expression: {type(node).__name__}")

    def exec_block(stmts: list[ast.stmt]) -> None:
        for stmt in stmts:
            exec_stmt(stmt)

    def exec_stmt(stmt: ast.stmt) -> None:
        step()
        if isinstance(stmt, ast.Pass):
            return
        if isinstance(stmt, ast.Break):
            raise _BreakLoop()
        if isinstance(stmt, ast.Continue):
            raise _ContinueLoop()
        if isinstance(stmt, ast.Expr):
            eval_expr(stmt.value)
            return
        if isinstance(stmt, ast.Assign):
            val = eval_expr(stmt.value)
            for target in stmt.targets:
                assign_target(target, val)
            return
        if isinstance(stmt, ast.AugAssign):
            if not isinstance(stmt.target, ast.Name):
                raise HookError("forbidden augmented assignment target")
            cur_val = resolve_name(stmt.target.id)
            new_val = _apply_binop(stmt.op, cur_val, eval_expr(stmt.value))
            env[stmt.target.id] = new_val
            return
        if isinstance(stmt, ast.If):
            if eval_expr(stmt.test):
                exec_block(stmt.body)
            else:
                exec_block(stmt.orelse)
            return
        if isinstance(stmt, ast.For):
            iterable = eval_expr(stmt.iter)
            items = list(iterable)
            if len(items) > max_steps:
                raise HookError("for-loop iterable exceeds step limit")
            completed = True
            for item in items:
                step()
                assign_target(stmt.target, item)
                try:
                    exec_block(stmt.body)
                except _ContinueLoop:
                    continue
                except _BreakLoop:
                    completed = False
                    break
            if completed and stmt.orelse:
                exec_block(stmt.orelse)
            return
        raise HookError(f"unsupported statement: {type(stmt).__name__}")

    try:
        exec_block(tree.body)
    except (_BreakLoop, _ContinueLoop) as exc:
        raise HookError("break/continue outside loop") from exc
    except HookError:
        raise
    except Exception as exc:
        raise HookError(f"hook runtime error: {type(exc).__name__}: {exc}") from exc

    mutated = (
        state["method"] != orig_method
        or state["url"] != orig_url
        or state["status"] != orig_status
        or state["headers"] != orig_headers
        or state["body"] != orig_body
    )
    return {
        "ok": True,
        "mutated": mutated,
        "phase": phase,
        "method": state["method"],
        "url": state["url"],
        "status": state["status"],
        "headers": state["headers"],
        "body": state["body"],
        "logs": logs,
    }


def _snapshot_dict(phase: str, msg: dict[str, Any]) -> dict[str, Any]:
    body_bytes = _to_bytes(msg.get("body"))
    try:
        body_text = body_bytes.decode("utf-8")
    except UnicodeDecodeError:
        body_text = body_bytes.decode("utf-8", errors="replace")
    headers = [[k, v] for k, v in _normalize_headers(msg.get("headers"))]
    snap: dict[str, Any] = {
        "phase": phase,
        "headers": headers,
        "body": body_text,
    }
    if phase == "request":
        snap["method"] = str(msg.get("method") or "GET").upper()
        snap["url"] = str(msg.get("url") or "")
    else:
        snap["status"] = int(msg.get("status") or 200)
    return snap


def _render_snapshot_lines(phase: str, snap: dict[str, Any]) -> list[str]:
    if phase == "request":
        lines = [f"{snap.get('method', 'GET')} {snap.get('url', '')}"]
    else:
        lines = [f"HTTP/1.1 {snap.get('status', 200)}"]
    for k, v in snap.get("headers", []):
        lines.append(f"{k}: {v}")
    lines.append("")
    lines.extend((snap.get("body") or "").splitlines())
    return [line + "\n" for line in lines]


def dry_run_hook(
    code: str,
    *,
    phase: str = "request",
    sample: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run hook code in isolation against a sample message and return diff + logs."""
    if phase not in ("request", "response"):
        raise ValueError("phase must be 'request' or 'response'")
    if sample is None:
        if phase == "request":
            sample_msg: dict[str, Any] = {
                "method": "GET",
                "url": "https://example.com/api/test",
                "headers": [["Host", "example.com"], ["User-Agent", "DEADFALL"]],
                "body": "",
            }
        else:
            sample_msg = {
                "method": "GET",
                "url": "https://example.com/api/test",
                "status": 200,
                "headers": [["Content-Type", "application/json"]],
                "body": '{"ok":true}',
            }
    else:
        sample_msg = dict(sample)
        if phase == "response" and "status" not in sample_msg:
            sample_msg["status"] = 200
        if phase == "request" and "url" not in sample_msg:
            sample_msg["url"] = "https://example.com/"

    before = _snapshot_dict(phase, sample_msg)
    try:
        result = run_hook(code, phase=phase, message=sample_msg)
    except Exception as exc:
        return {
            "ok": False,
            "mutated": False,
            "applied": False,
            "before": before,
            "after": before,
            "diff": "",
            "logs": [],
            "error": str(exc),
        }

    after = _snapshot_dict(phase, result)
    diff = "".join(
        difflib.unified_diff(
            _render_snapshot_lines(phase, before),
            _render_snapshot_lines(phase, after),
            fromfile="before",
            tofile="after",
        )
    )
    mutated = bool(result["mutated"])
    return {
        "ok": True,
        "mutated": mutated,
        "applied": mutated,
        "before": before,
        "after": after,
        "diff": diff,
        "logs": list(result["logs"]),
        "error": "",
    }


def apply_hooks(
    hooks: list[dict[str, Any]],
    *,
    phase: str,
    method: str,
    url: str,
    status: int = 0,
    headers: list[tuple[str, str]],
    body: bytes,
) -> tuple[str, str, int, list[tuple[str, str]], bytes, list[dict[str, Any]]]:
    """Run enabled hooks matching phase/scope in priority order; errors are non-fatal."""
    cur_method = method
    cur_url = url
    cur_status = int(status)
    cur_headers = [(str(k), str(v)) for k, v in headers]
    cur_body = bytes(body)
    applied: list[dict[str, Any]] = []

    ordered = sorted(hooks, key=lambda h: (int(h.get("priority", 100)), int(h.get("id") or 0)))
    for hook in ordered:
        if hook.get("enabled") is False:
            continue
        if (hook.get("phase") or "request").lower() not in (phase, "both"):
            continue
        parsed = urlsplit(cur_url)
        host = (parsed.hostname or "").lower()
        path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
        if not matches_hook_scope(hook, host=host, path=path):
            continue
        try:
            res = run_hook(
                hook["code"],
                phase=phase,
                message={
                    "method": cur_method,
                    "url": cur_url,
                    "host": host,
                    "path": path,
                    "status": cur_status,
                    "headers": cur_headers,
                    "body": cur_body,
                },
            )
            if res.get("mutated"):
                cur_method = res["method"]
                cur_url = res["url"]
                cur_status = res["status"]
                cur_headers = res["headers"]
                cur_body = res["body"]
                applied.append(
                    {
                        "source": "hook",
                        "rule_id": hook.get("id"),
                        "name": hook.get("name", ""),
                        "phase": phase,
                        "action": "hook",
                        "target": "",
                        "detail": "hook",
                    }
                )
        except Exception:
            log.exception("%s tampering hook %s failed", phase, hook.get("name", hook.get("id")))

    return cur_method, cur_url, cur_status, cur_headers, cur_body, applied
