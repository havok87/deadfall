"""Executor shared by saved tools and the custom-tool editor's test endpoint."""

from __future__ import annotations

import asyncio
import json
import os
import re
import shlex
import signal
import tempfile
from pathlib import Path

import httpx

from deadfall.db.settings import get_setting


def scalar(value):
    if isinstance(value, str):
        return value
    if value is None:
        return ""
    return json.dumps(value, separators=(",", ":"))


def render(template, params, quote=lambda v: v):
    return re.sub(
        r"\{([A-Za-z_][A-Za-z0-9_]*)\}", lambda m: quote(scalar(params[m[1]])) if m[1] in params else m[0], template
    )


async def execute(kind: str, spec: dict, params: dict, *, work_dir: str = "", recording_proxy: str = "") -> dict:
    directory = Path(work_dir or ".").resolve()
    timeout = min(600, max(0.001, float(spec.get("timeout_ms") or (30000 if kind == "http" else 120000)) / 1000))
    if kind == "http":
        url = render(spec.get("url", ""), params)
        if not url:
            return {"output": "http url is empty", "is_error": True}
        proxy = recording_proxy if spec.get("use_recording_proxy") else (spec.get("proxy") or recording_proxy)
        if proxy and "://" not in proxy:
            proxy = "http://" + proxy
        from deadfall.agent.egress import execution_ssl_context, execution_headers, target_user_agent
        from deadfall.agent.run_context import current

        ctx = current.get()
        task_id = ctx.task_id if ctx else None
        verify = await execution_ssl_context(task_id, work_dir, proxy=proxy)
        headers = {k: render(v, params) for k, v in spec.get("headers", {}).items()}
        headers.update(await execution_headers(task_id, work_dir, proxy=proxy))
        if not any(name.lower() == "user-agent" for name in headers):
            headers["User-Agent"] = await target_user_agent(task_id)
        from deadfall.egress import transport
        async with httpx.AsyncClient(
            transport=transport("custom:" + json.dumps(spec, sort_keys=True), proxy=proxy or None, verify=verify),
            timeout=timeout, follow_redirects=True, trust_env=False,
        ) as client:
            try:
                resp = await client.request(
                    (spec.get("method") or "GET").upper(),
                    url,
                    headers=headers,
                    content=render(spec.get("body", ""), params),
                )
                return {
                    "output": json.dumps({"status": resp.status_code, "body": resp.text[:1048576]}),
                    "is_error": False,
                }
            except httpx.HTTPError as exc:
                return {"output": str(exc), "is_error": True}
    if kind not in ("script", "command", "bash"):
        return {"output": f"{kind} is not an executable tool kind", "is_error": True}
    temp = None
    try:
        from deadfall.guard.hardening import apply_child_hardening, harden_python_argv, sealed_subprocess_env

        env = sealed_subprocess_env(os.environ)
        from deadfall.agent.egress import bash_proxy_env

        env.update(await bash_proxy_env(work_dir=work_dir))
        if recording_proxy:
            proxy = recording_proxy if "://" in recording_proxy else "http://" + recording_proxy
            from deadfall.agent.egress import _uses_recording, _ca_cert, mark_proxy
            if _uses_recording(proxy) and _ca_cert and Path(_ca_cert).is_file():
                proxy = mark_proxy(proxy)
            env.update(HTTP_PROXY=proxy, HTTPS_PROXY=proxy, http_proxy=proxy, https_proxy=proxy)
        if kind == "script":
            import sys

            code = spec.get("code", "")
            if not code.strip():
                return {"output": "script code is empty", "is_error": True}
            tool_dir = directory / ".tools"
            tool_dir.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(mode="w", suffix=".py", prefix="tool-", dir=tool_dir, delete=False) as f:
                f.write(code)
                temp = Path(f.name)
            argv = harden_python_argv([await get_setting("python_interpreter") or sys.executable, str(temp)])
            env.update(
                {
                    "TOOL_" + k.upper(): scalar(v)
                    for k, v in params.items()
                    if not isinstance(v, (dict, list)) and re.fullmatch(r"\w+", k)
                }
            )
        else:
            command = spec.get("command", "")
            if not command.strip():
                return {"output": "command is empty", "is_error": True}
            rendered = render(command, params, shlex.quote)
            from deadfall.intercept.targets import check
            await check("bash", {"command": rendered})
            argv = ["/bin/sh", "-c", rendered]
        proc = await asyncio.create_subprocess_exec(
            *argv,
            cwd=directory,
            env=env,
            start_new_session=True,
            preexec_fn=apply_child_hardening,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        try:
            out, _ = await asyncio.wait_for(proc.communicate(json.dumps(params).encode()), timeout)
        except (asyncio.TimeoutError, asyncio.CancelledError) as exc:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            await proc.wait()
            if isinstance(exc, asyncio.CancelledError):
                raise
            return {"output": f"terminated on timeout ({timeout}s)", "is_error": True}
        return {"output": out.decode(errors="replace")[:1048576], "is_error": proc.returncode != 0}
    finally:
        if temp:
            temp.unlink(missing_ok=True)
