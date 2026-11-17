"""A one-connection loopback tunnel lets mitmproxy stream through SOCKS5."""
from __future__ import annotations

import asyncio
import ipaddress
from urllib.parse import unquote, urlsplit


class SocksTunnel:
    def __init__(self, destination):
        self.destination = destination
        self.server = self.writer = self.client_writer = self.job = None
        self.ready = asyncio.Event()
        self.claimed = False

    @classmethod
    async def open(cls, proxy, destination):
        tunnel = cls(destination)
        try:
            async with asyncio.timeout(30):
                parsed = urlsplit(proxy)
                reader, tunnel.writer = await asyncio.open_connection(parsed.hostname, parsed.port or 1080)
                auth = parsed.username is not None
                tunnel.writer.write(b"\x05\x01" + (b"\x02" if auth else b"\x00"))
                await tunnel.writer.drain()
                if await reader.readexactly(2) != b"\x05" + (b"\x02" if auth else b"\x00"):
                    raise OSError("SOCKS authentication method rejected")
                if auth:
                    user, password = unquote(parsed.username).encode(), unquote(parsed.password or "").encode()
                    if not 1 <= len(user) <= 255 or len(password) > 255:
                        raise ValueError("invalid SOCKS credential length")
                    tunnel.writer.write(b"\x01" + bytes([len(user)]) + user + bytes([len(password)]) + password)
                    await tunnel.writer.drain()
                    if await reader.readexactly(2) != b"\x01\x00":
                        raise OSError("SOCKS authentication rejected")
                host, port = destination
                try:
                    ip = ipaddress.ip_address(host)
                    address = (b"\x01" if ip.version == 4 else b"\x04") + ip.packed
                except ValueError:
                    name = host.encode("idna")
                    if not 1 <= len(name) <= 255:
                        raise ValueError("invalid SOCKS destination")
                    address = b"\x03" + bytes([len(name)]) + name
                tunnel.writer.write(b"\x05\x01\x00" + address + port.to_bytes(2, "big"))
                await tunnel.writer.drain()
                version, reply, reserved, kind = await reader.readexactly(4)
                if (version, reply, reserved) != (5, 0, 0):
                    raise OSError("SOCKS connection rejected")
                size = {1: 4, 4: 16}.get(kind)
                if kind == 3:
                    size = (await reader.readexactly(1))[0]
                if size is None:
                    raise OSError("invalid SOCKS reply")
                await reader.readexactly(size + 2)
                tunnel.reader = reader
                tunnel.server = await asyncio.start_server(tunnel._accept, "127.0.0.1", 0, limit=65536)
                tunnel.address = tunnel.server.sockets[0].getsockname()[:2]
                tunnel.job = asyncio.create_task(tunnel._run())
                return tunnel
        except BaseException:
            await tunnel.close()
            raise

    async def _accept(self, reader, writer):
        if self.claimed:
            writer.close()
            await writer.wait_closed()
            return
        self.claimed = True
        self.server.close()
        self.client_reader, self.client_writer = reader, writer
        self.ready.set()

    async def _run(self):
        async def copy(reader, writer):
            while chunk := await reader.read(65536):
                writer.write(chunk)
                await writer.drain()
            if writer.can_write_eof():
                writer.write_eof()
        copies = []
        try:
            await asyncio.wait_for(self.ready.wait(), 30)
            copies = [asyncio.create_task(copy(self.reader, self.client_writer)),
                      asyncio.create_task(copy(self.client_reader, self.writer))]
            await asyncio.gather(*copies)
        except (OSError, TimeoutError):
            pass
        finally:
            for job in copies:
                job.cancel()
            await asyncio.gather(*copies, return_exceptions=True)
            await self._close_io()

    async def _close_io(self):
        if self.server:
            self.server.close()
        for writer in (self.client_writer, self.writer):
            if writer:
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass
        if self.server:
            await self.server.wait_closed()

    async def close(self):
        if self.job:
            self.job.cancel()
            await asyncio.gather(self.job, return_exceptions=True)
        await self._close_io()
