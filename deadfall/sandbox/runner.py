"""Per-task disposable read-only container sandbox runner (deadfall-runner) (PARITY-041)."""

from __future__ import annotations

import asyncio
import logging
import os
import uuid
from pathlib import Path
from typing import Any

from deadfall.guard.hardening import sealed_subprocess_env
from deadfall.sandbox.config import SandboxConfig, detect_container_runtime
from deadfall.sandbox.egress_proxy import TaskEgressProxy

log = logging.getLogger("deadfall.sandbox.runner")

_runner: ContainerSandboxRunner | None = None


class SandboxCleanupError(RuntimeError):
    """Raised when fail-closed cleanup verification detects remaining task containers."""


def build_run_args(
    config: SandboxConfig,
    *,
    runtime: str,
    task_id: int,
    work_dir: str | Path,
    command_argv: list[str],
    kind: str = "worker",
    container_name: str = "",
    env: dict[str, str] | None = None,
    interactive: bool = False,
) -> list[str]:
    """Build hardened Docker/Podman run arguments for a disposable per-task worker container."""
    name = container_name or f"deadfall-{kind}-t{task_id}-{uuid.uuid4().hex[:8]}"
    args: list[str] = [
        runtime,
        "run",
        "--rm",
        "--init",
        "--name",
        name,
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--pids-limit",
        str(config.pids_limit),
        "--memory",
        f"{config.memory_mb}m",
        "--cpus",
        str(config.cpus),
        "--network",
        config.network,
        "--label",
        "deadfall.managed=true",
        "--label",
        f"deadfall.task_id={task_id}",
        "--label",
        f"deadfall.kind={kind}",
    ]
    if runtime == "docker":
        args.extend(["--add-host", "host.docker.internal:host-gateway"])
    if interactive:
        args.append("-i")
    if config.readonly_rootfs:
        args.extend(["--read-only", "--tmpfs", f"/tmp:rw,noexec,nosuid,size={config.tmpfs_size_mb}m"])
    if work_dir:
        resolved = str(Path(work_dir).resolve())
        args.extend(["-v", f"{resolved}:/workspace:rw", "-w", "/workspace"])
    sealed = sealed_subprocess_env(env or {})
    for k, v in sorted(sealed.items()):
        args.extend(["-e", f"{k}={v}"])
    args.append(config.image)
    args.extend(command_argv)
    return args


class ContainerSandboxRunner:
    def __init__(self, config: SandboxConfig | None = None) -> None:
        self.config = config or SandboxConfig.from_env()
        self._proxies: dict[int, TaskEgressProxy] = {}
        self._lock = asyncio.Lock()

    async def ensure_task_proxy(self, task_id: int) -> TaskEgressProxy:
        async with self._lock:
            existing = self._proxies.get(task_id)
            if existing is not None:
                return existing
            bind_host = (os.getenv("DEADFALL_SANDBOX_PROXY_BIND", "0.0.0.0") or "0.0.0.0").strip()
            proxy = TaskEgressProxy(task_id, listen_host=bind_host, listen_port=0)
            await proxy.start()
            self._proxies[task_id] = proxy
            return proxy

    async def stop_task_proxy(self, task_id: int) -> None:
        async with self._lock:
            proxy = self._proxies.pop(task_id, None)
        if proxy is not None:
            await proxy.stop()

    def _runtime_bin(self) -> str:
        runtime, _ = detect_container_runtime(self.config.runtime)
        if not runtime:
            raise RuntimeError("Container sandbox enabled but neither docker nor podman is available on PATH")
        return runtime

    def build_stdio_mcp_argv(
        self,
        task_id: int,
        mcp_argv: list[str],
        *,
        work_dir: str | Path,
        extra_env: dict[str, str] | None = None,
    ) -> list[str]:
        """Build isolated container invocation for a per-task stdio MCP server."""
        return build_run_args(
            self.config,
            runtime=self._runtime_bin(),
            task_id=task_id,
            work_dir=work_dir,
            command_argv=mcp_argv,
            kind="mcp",
            env=extra_env,
            interactive=True,
        )

    async def exec_command(
        self,
        task_id: int,
        command: str,
        *,
        work_dir: str | Path = "",
        timeout: float = 120.0,
        kind: str = "worker",
        extra_env: dict[str, str] | None = None,
    ) -> tuple[int, str]:
        """Run a shell command inside a disposable read-only worker container."""
        runtime = self._runtime_bin()
        proxy = await self.ensure_task_proxy(task_id)
        env = dict(extra_env or {})
        proxy_url = f"http://deadfall:{proxy.auth_token}@host.docker.internal:{proxy.bound_port}"
        env.update(
            {
                "HTTP_PROXY": proxy_url,
                "HTTPS_PROXY": proxy_url,
                "http_proxy": proxy_url,
                "https_proxy": proxy_url,
            }
        )
        cname = f"deadfall-{kind}-t{task_id}-{uuid.uuid4().hex[:8]}"
        argv = build_run_args(
            self.config,
            runtime=runtime,
            task_id=task_id,
            work_dir=work_dir,
            command_argv=["/bin/sh", "-c", command],
            kind=kind,
            container_name=cname,
            env=env,
        )
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            limit=1024 * 1024,
        )
        try:
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except (asyncio.TimeoutError, asyncio.CancelledError) as exc:
            await self._force_rm_container(runtime, cname)
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            await proc.wait()
            if isinstance(exc, asyncio.CancelledError):
                raise
            raise TimeoutError(f"sandboxed command timed out after {timeout}s")
        return int(proc.returncode or 0), stdout.decode("utf-8", errors="replace")[:100_000]

    async def _force_rm_container(self, runtime: str, name_or_id: str) -> None:
        proc = await asyncio.create_subprocess_exec(
            runtime, "rm", "-f", name_or_id, stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL
        )
        await proc.wait()

    async def list_task_containers(self, task_id: int) -> list[str]:
        runtime = self._runtime_bin()
        proc = await asyncio.create_subprocess_exec(
            runtime,
            "ps",
            "-aq",
            "--filter",
            "label=deadfall.managed=true",
            "--filter",
            f"label=deadfall.task_id={task_id}",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        out, err = await proc.communicate()
        if proc.returncode != 0:
            detail = err.decode("utf-8", errors="replace").strip()
            raise SandboxCleanupError(f"{runtime} ps failed (rc={proc.returncode}): {detail}")
        return [line.strip() for line in out.decode("utf-8", errors="replace").splitlines() if line.strip()]

    async def cleanup_task(self, task_id: int) -> dict[str, Any]:
        """Fail-closed cleanup: remove all task containers, stop task proxy, and verify zero remain."""
        await self.stop_task_proxy(task_id)
        runtime, _ = detect_container_runtime(self.config.runtime)
        if not runtime:
            return {"task_id": task_id, "removed": 0, "verified_clean": True}
        ids = await self.list_task_containers(task_id)
        for cid in ids:
            await self._force_rm_container(runtime, cid)
        remaining = await self.list_task_containers(task_id)
        if remaining:
            raise SandboxCleanupError(f"fail-closed cleanup failed for task {task_id}; remaining: {remaining}")
        return {"task_id": task_id, "removed": len(ids), "verified_clean": True}

    def status(self) -> dict[str, Any]:
        return {
            **self.config.to_status_dict(),
            "active_task_proxies": sorted(self._proxies.keys()),
        }


def get_sandbox_runner() -> ContainerSandboxRunner:
    global _runner
    if _runner is None:
        _runner = ContainerSandboxRunner()
    return _runner
