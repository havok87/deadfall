"""Session-owned PTYs for interactive programs."""

import asyncio
import os
import signal
import uuid

from deadfall.agent.run_context import current
from deadfall.agent.tools import Tool


def owner():
    ctx = current.get()
    return (ctx.task_id, ctx.conversation_id, ctx.intent_id, ctx.session_id) if ctx else (None,)


class ShellSessions:
    def __init__(self):
        self.sessions = {}

    async def open(self, params):
        import pty
        from deadfall.agent.egress import bash_proxy_env

        ctx = current.get()
        master, slave = pty.openpty()
        env = dict(os.environ)
        env.update(await bash_proxy_env(ctx.task_id if ctx else None, ctx.work_dir if ctx else None))
        try:
            proc = await asyncio.create_subprocess_shell(
                params.get("command") or "/bin/sh",
                stdin=slave,
                stdout=slave,
                stderr=slave,
                cwd=ctx.work_dir if ctx and ctx.work_dir else None,
                env=env,
                start_new_session=True,
            )
        except BaseException:
            os.close(master)
            raise
        finally:
            os.close(slave)
        os.set_blocking(master, False)
        ident = uuid.uuid4().hex
        self.sessions[ident] = (owner(), proc, master)
        return await self.read(ident, params.get("wait_ms", 150))

    def get(self, ident):
        row = self.sessions.get(ident)
        if not row or row[0] != owner():
            raise ValueError("interactive shell not found in this session")
        return row

    async def read(self, ident, wait_ms=150):
        _, proc, fd = self.get(ident)
        await asyncio.sleep(max(0, min(int(wait_ms), 2000)) / 1000)
        chunks = []
        size = 0
        while size < 100_000:
            try:
                data = os.read(fd, min(8192, 100_000 - size))
            except (BlockingIOError, OSError):
                break
            if not data:
                break
            chunks.append(data)
            size += len(data)
        import json

        return json.dumps(
            {"session_id": ident, "output": b"".join(chunks).decode(errors="replace"), "exit_code": proc.returncode}
        )

    async def send(self, params):
        ident = params.get("session_id") or params.get("id")
        _, _, fd = self.get(ident)
        data = params.get("text", params.get("input", ""))
        if params.get("enter", False):
            data += "\n"
        os.write(fd, data.encode())
        return await self.read(ident, params.get("wait_ms", 150))

    async def close(self, params):
        ident = params.get("session_id") or params.get("id")
        self.get(ident)
        await self._close(ident)
        return "shell closed"

    async def _close(self, ident):
        row = self.sessions.pop(ident, None)
        if row:
            _, proc, fd = row
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            await proc.wait()
            os.close(fd)

    async def close_owner(self):
        for ident, row in list(self.sessions.items()):
            if row[0] == owner():
                await self._close(ident)

    async def close_all(self):
        for ident in list(self.sessions):
            await self._close(ident)

    def install(self, registry):
        definitions = [
            (
                "shell_open",
                "Open an interactive program in a PTY.",
                {"command": {"type": "string"}, "wait_ms": {"type": "integer"}},
                self.open,
            ),
            (
                "shell_send",
                "Send text or control characters to your interactive program; include a newline to submit a command.",
                {"session_id": {"type": "string"}, "text": {"type": "string"}, "wait_ms": {"type": "integer"}},
                self.send,
            ),
            (
                "shell_close",
                "Close an interactive program and reap its process.",
                {"session_id": {"type": "string"}},
                self.close,
            ),
        ]
        for name, description, props, handler in definitions:
            registry.register(Tool(name, description, {"type": "object", "properties": props}, handler))
        if registry.get("bash"):
            registry.get("bash").description += "\nFor interactive programs use shell_open, shell_send and shell_close."
        registry.shells = self
