"""Raw SOCKS5 (TCP + UDP) and Linux SO_ORIGINAL_DST transparent TCP capture."""

from __future__ import annotations

import asyncio
import inspect
import ipaddress
import logging
import socket
import struct
import sys
import time
import uuid
from typing import Any, Callable

log = logging.getLogger("deadfall.traffic.raw_capture")

_PREVIEW_LIMIT = 4096
_CONNECT_TIMEOUT = 15.0
_SO_ORIGINAL_DST = 80
_IP6T_SO_ORIGINAL_DST = 80


def parse_listen_addr(listen_addr: str) -> tuple[str, int]:
    """Parse 'host:port' or '[::1]:port' listen addresses."""
    raw = (listen_addr or "").strip()
    if not raw or ":" not in raw:
        raise ValueError("listen_addr must be in host:port format")
    host, _, port_str = raw.rpartition(":")
    host = host.strip("[]").strip() or "127.0.0.1"
    port = int(port_str)
    if not 0 <= port <= 65535:
        raise ValueError("listen port out of range")
    return host, port


def _pack_socks_addr(host: str, port: int) -> bytes:
    try:
        ip = ipaddress.ip_address(host)
        atyp = b"\x01" if ip.version == 4 else b"\x04"
        return atyp + ip.packed + port.to_bytes(2, "big")
    except ValueError:
        encoded = host.encode("idna")[:255]
        return b"\x03" + bytes([len(encoded)]) + encoded + port.to_bytes(2, "big")


async def _read_socks_addr(reader: asyncio.StreamReader) -> tuple[str, int]:
    atyp_raw = await reader.readexactly(1)
    atyp = atyp_raw[0]
    if atyp == 1:
        host = socket.inet_ntop(socket.AF_INET, await reader.readexactly(4))
    elif atyp == 4:
        host = socket.inet_ntop(socket.AF_INET6, await reader.readexactly(16))
    elif atyp == 3:
        length = (await reader.readexactly(1))[0]
        if length == 0:
            raise ValueError("empty SOCKS domain")
        host = (await reader.readexactly(length)).decode("utf-8", errors="replace")
    else:
        raise ValueError(f"unsupported SOCKS address type: {atyp}")
    port = int.from_bytes(await reader.readexactly(2), "big")
    return host, port


def _parse_udp_packet(data: bytes) -> tuple[str, int, bytes] | None:
    if len(data) < 10:
        return None
    frag = data[2]
    if frag != 0:
        return None
    atyp = data[3]
    offset = 4
    if atyp == 1:
        if len(data) < offset + 4 + 2:
            return None
        host = socket.inet_ntop(socket.AF_INET, data[offset : offset + 4])
        offset += 4
    elif atyp == 4:
        if len(data) < offset + 16 + 2:
            return None
        host = socket.inet_ntop(socket.AF_INET6, data[offset : offset + 16])
        offset += 16
    elif atyp == 3:
        if len(data) < offset + 1:
            return None
        dlen = data[offset]
        offset += 1
        if len(data) < offset + dlen + 2 or dlen == 0:
            return None
        host = data[offset : offset + dlen].decode("utf-8", errors="replace")
        offset += dlen
    else:
        return None
    port = int.from_bytes(data[offset : offset + 2], "big")
    offset += 2
    return host, port, data[offset:]


def _wrap_udp_packet(host: str, port: int, payload: bytes) -> bytes:
    return b"\x00\x00\x00" + _pack_socks_addr(host, port) + payload


async def default_target_gate_check(host: str, port: int, protocol: str = "tcp") -> bool:
    """Optional target-gate check using asset intercept rules when DB pool is active."""
    try:
        from deadfall.db.asset_intercept_match import check_asset_intercept

        ip_arg = ""
        domain_arg = ""
        try:
            ip_arg = str(ipaddress.ip_address(host))
        except ValueError:
            domain_arg = host
        blocked = await check_asset_intercept(domain=domain_arg, ip=ip_arg)
        return not blocked
    except RuntimeError:
        return True
    except Exception:
        return True


async def _run_target_check(
    target_check: Callable[[str, int, str], Any] | None,
    host: str,
    port: int,
    protocol: str,
) -> bool:
    if target_check is None:
        return True
    res = target_check(host, port, protocol)
    if inspect.isawaitable(res):
        res = await res
    return bool(res)


def _format_endpoint(addr: Any) -> str:
    if isinstance(addr, tuple) and len(addr) >= 2:
        host = str(addr[0])
        port = int(addr[1])
        return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    return str(addr or "")


async def _relay_tcp(
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
    remote_reader: asyncio.StreamReader,
    remote_writer: asyncio.StreamWriter,
) -> tuple[int, int, bytes, bytes]:
    tx_bytes = 0
    rx_bytes = 0
    preview_tx = bytearray()
    preview_rx = bytearray()

    async def pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter, is_tx: bool) -> None:
        nonlocal tx_bytes, rx_bytes
        while True:
            chunk = await src.read(65536)
            if not chunk:
                break
            if is_tx:
                tx_bytes += len(chunk)
                if len(preview_tx) < _PREVIEW_LIMIT:
                    preview_tx.extend(chunk[: _PREVIEW_LIMIT - len(preview_tx)])
            else:
                rx_bytes += len(chunk)
                if len(preview_rx) < _PREVIEW_LIMIT:
                    preview_rx.extend(chunk[: _PREVIEW_LIMIT - len(preview_rx)])
            dst.write(chunk)
            await dst.drain()
        if dst.can_write_eof():
            dst.write_eof()

    await asyncio.gather(
        pipe(client_reader, remote_writer, True),
        pipe(remote_reader, client_writer, False),
    )
    return tx_bytes, rx_bytes, bytes(preview_tx), bytes(preview_rx)


class _Socks5UdpClientProtocol(asyncio.DatagramProtocol):
    def __init__(self, handler: Callable[[bytes, tuple[str, int]], None]) -> None:
        self._handler = handler
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[Any, ...]) -> None:
        self._handler(data, (str(addr[0]), int(addr[1])))


class _Socks5UdpRemoteProtocol(asyncio.DatagramProtocol):
    def __init__(self, handler: Callable[[bytes, tuple[str, int]], None]) -> None:
        self._handler = handler
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[Any, ...]) -> None:
        self._handler(data, (str(addr[0]), int(addr[1])))


class Socks5CaptureServer:
    """Asyncio RFC 1928 SOCKS5 server recording TCP streams and UDP datagrams."""

    def __init__(
        self,
        listen_addr: str,
        store: Any,
        *,
        task_id: int | None = None,
        target_check: Callable[[str, int, str], Any] | None = None,
    ) -> None:
        self._listen_addr = listen_addr
        self._store = store
        self._task_id = task_id
        self._target_check = target_check
        self._server: asyncio.AbstractServer | None = None
        self._tasks: set[asyncio.Task[Any]] = set()
        self.address: tuple[str, int] = ("", 0)

    @property
    def port(self) -> int:
        return self.address[1]

    async def start(self) -> None:
        host, port = parse_listen_addr(self._listen_addr)
        self._server = await asyncio.start_server(self._accept, host, port)
        sockname = self._server.sockets[0].getsockname()
        self.address = (str(sockname[0]), int(sockname[1]))
        log.info("SOCKS5 capture server listening on %s:%d", self.address[0], self.address[1])

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        for task in tuple(self._tasks):
            if not task.done():
                task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()

    def _track(self, coro) -> asyncio.Task[Any]:
        task = asyncio.create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return task

    async def _accept(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        if task is not None:
            self._tasks.add(task)
        try:
            await self._handle_client(reader, writer)
        except (asyncio.IncompleteReadError, ConnectionResetError, BrokenPipeError, OSError):
            pass
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("SOCKS5 client handling error")
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass
            if task is not None:
                self._tasks.discard(task)

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        header = await asyncio.wait_for(reader.readexactly(2), timeout=_CONNECT_TIMEOUT)
        ver, nmethods = header[0], header[1]
        if ver != 5 or nmethods == 0:
            writer.write(b"\x05\xff")
            await writer.drain()
            return
        methods = await asyncio.wait_for(reader.readexactly(nmethods), timeout=_CONNECT_TIMEOUT)
        if 0 not in methods:
            writer.write(b"\x05\xff")
            await writer.drain()
            return
        writer.write(b"\x05\x00")
        await writer.drain()

        req_hdr = await asyncio.wait_for(reader.readexactly(3), timeout=_CONNECT_TIMEOUT)
        ver, cmd, _rsv = req_hdr[0], req_hdr[1], req_hdr[2]
        if ver != 5:
            return
        dst_host, dst_port = await asyncio.wait_for(_read_socks_addr(reader), timeout=_CONNECT_TIMEOUT)
        src_addr = _format_endpoint(writer.get_extra_info("peername"))

        if cmd == 1:
            await self._handle_connect(reader, writer, src_addr, dst_host, dst_port)
        elif cmd == 3:
            await self._handle_udp_associate(reader, writer, src_addr)
        else:
            writer.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()

    async def _handle_connect(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        src_addr: str,
        dst_host: str,
        dst_port: int,
    ) -> None:
        allowed = await _run_target_check(self._target_check, dst_host, dst_port, "socks5_tcp")
        if not allowed:
            client_writer.write(b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00")
            await client_writer.drain()
            return

        stream_id = uuid.uuid4().hex
        started_at = time.time()
        tx_bytes = 0
        rx_bytes = 0
        preview_tx = b""
        preview_rx = b""
        error_text = ""
        remote_writer: asyncio.StreamWriter | None = None

        try:
            remote_reader, remote_writer = await asyncio.wait_for(
                asyncio.open_connection(dst_host, dst_port), timeout=_CONNECT_TIMEOUT
            )
            sockname = remote_writer.get_extra_info("sockname")
            bnd_host = str(sockname[0]) if sockname else "0.0.0.0"
            bnd_port = int(sockname[1]) if sockname else 0
            client_writer.write(b"\x05\x00\x00" + _pack_socks_addr(bnd_host, bnd_port))
            await client_writer.drain()
            tx_bytes, rx_bytes, preview_tx, preview_rx = await _relay_tcp(
                client_reader, client_writer, remote_reader, remote_writer
            )
        except Exception as exc:
            error_text = f"{type(exc).__name__}: {exc}"
            if remote_writer is None:
                try:
                    client_writer.write(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
                    await client_writer.drain()
                except OSError:
                    pass
        finally:
            if remote_writer is not None:
                remote_writer.close()
                try:
                    await remote_writer.wait_closed()
                except OSError:
                    pass
            if self._store is not None:
                try:
                    await self._store.record_raw_tcp(
                        id=stream_id,
                        protocol="socks5",
                        src=src_addr,
                        dst=f"{dst_host}:{dst_port}",
                        host=dst_host,
                        port=dst_port,
                        tx_bytes=tx_bytes,
                        rx_bytes=rx_bytes,
                        preview_tx=bytes(preview_tx),
                        preview_rx=bytes(preview_rx),
                        started_at=started_at,
                        ended_at=time.time(),
                        task_id=self._task_id,
                        error=error_text,
                    )
                except Exception:
                    log.exception("failed to record SOCKS5 TCP stream")

    async def _handle_udp_associate(
        self,
        control_reader: asyncio.StreamReader,
        control_writer: asyncio.StreamWriter,
        src_addr: str,
    ) -> None:
        loop = asyncio.get_running_loop()
        local_sock = control_writer.get_extra_info("sockname")
        bind_ip = str(local_sock[0]) if local_sock else "127.0.0.1"
        if bind_ip in ("0.0.0.0", "::"):
            bind_ip = "127.0.0.1"

        client_udp_addr: tuple[str, int] | None = None
        remote_names: dict[tuple[str, int], tuple[str, int]] = {}
        pending_records: set[asyncio.Task[Any]] = set()
        client_transport: asyncio.DatagramTransport | None = None
        remote_transport: asyncio.DatagramTransport | None = None

        def record_udp(client: str, dst: str, host: str, port: int, direction: str, payload: bytes) -> None:
            if self._store is None:
                return

            async def _write() -> None:
                try:
                    await self._store.record_raw_udp(
                        id=uuid.uuid4().hex,
                        client=client,
                        dst=dst,
                        host=host,
                        port=port,
                        direction=direction,
                        size=len(payload),
                        preview=payload[:_PREVIEW_LIMIT],
                        ts=time.time(),
                        task_id=self._task_id,
                    )
                except Exception:
                    log.exception("failed to record SOCKS5 UDP datagram")

            t = asyncio.create_task(_write())
            pending_records.add(t)
            t.add_done_callback(pending_records.discard)

        async def forward_c2s(dst_host: str, dst_port: int, payload: bytes, peer: tuple[str, int]) -> None:
            if remote_transport is None:
                return
            allowed = await _run_target_check(self._target_check, dst_host, dst_port, "socks5_udp")
            if not allowed:
                return
            resolved_ip = dst_host
            try:
                ipaddress.ip_address(dst_host)
            except ValueError:
                try:
                    infos = await loop.getaddrinfo(dst_host, dst_port, type=socket.SOCK_DGRAM)
                    if infos:
                        resolved_ip = str(infos[0][4][0])
                except OSError:
                    return
            remote_names[(resolved_ip, dst_port)] = (dst_host, dst_port)
            remote_transport.sendto(payload, (resolved_ip, dst_port))
            record_udp(_format_endpoint(peer), f"{dst_host}:{dst_port}", dst_host, dst_port, "c2s", payload)

        def on_client_dgram(data: bytes, peer: tuple[str, int]) -> None:
            nonlocal client_udp_addr
            parsed = _parse_udp_packet(data)
            if parsed is None:
                return
            client_udp_addr = peer
            dst_host, dst_port, payload = parsed
            t = asyncio.create_task(forward_c2s(dst_host, dst_port, payload, peer))
            pending_records.add(t)
            t.add_done_callback(pending_records.discard)

        def on_remote_dgram(data: bytes, remote_peer: tuple[str, int]) -> None:
            if client_transport is None or client_udp_addr is None:
                return
            logical_host, logical_port = remote_names.get(remote_peer, remote_peer)
            wrapped = _wrap_udp_packet(logical_host, logical_port, data)
            client_transport.sendto(wrapped, client_udp_addr)
            record_udp(
                _format_endpoint(client_udp_addr),
                f"{logical_host}:{logical_port}",
                logical_host,
                logical_port,
                "s2c",
                data,
            )

        family = socket.AF_INET6 if ":" in bind_ip else socket.AF_INET
        client_transport, _ = await loop.create_datagram_endpoint(
            lambda: _Socks5UdpClientProtocol(on_client_dgram),
            local_addr=(bind_ip, 0),
            family=family,
        )
        remote_transport, _ = await loop.create_datagram_endpoint(
            lambda: _Socks5UdpRemoteProtocol(on_remote_dgram),
            local_addr=("0.0.0.0" if family == socket.AF_INET else "::", 0),
            family=family,
        )

        try:
            udp_sockname = client_transport.get_extra_info("sockname")
            bnd_host = str(udp_sockname[0])
            bnd_port = int(udp_sockname[1])
            control_writer.write(b"\x05\x00\x00" + _pack_socks_addr(bnd_host, bnd_port))
            await control_writer.drain()

            while await control_reader.read(4096):
                pass
        finally:
            if client_transport is not None:
                client_transport.close()
            if remote_transport is not None:
                remote_transport.close()
            if pending_records:
                await asyncio.gather(*pending_records, return_exceptions=True)


class TransparentTcpCaptureServer:
    """Asyncio transparent TCP proxy capturing Linux SO_ORIGINAL_DST streams."""

    def __init__(
        self,
        listen_addr: str,
        store: Any,
        *,
        task_id: int | None = None,
        target_check: Callable[[str, int, str], Any] | None = None,
    ) -> None:
        self._listen_addr = listen_addr
        self._store = store
        self._task_id = task_id
        self._target_check = target_check
        self._server: asyncio.AbstractServer | None = None
        self._tasks: set[asyncio.Task[Any]] = set()
        self.address: tuple[str, int] = ("", 0)

    @property
    def port(self) -> int:
        return self.address[1]

    @staticmethod
    def _get_original_dst(sock: socket.socket | None) -> tuple[str, int] | None:
        if sock is None or not sys.platform.startswith("linux"):
            return None
        try:
            if sock.family == socket.AF_INET6:
                raw = sock.getsockopt(socket.IPPROTO_IPV6, _IP6T_SO_ORIGINAL_DST, 28)
                _family, port, _flow, addr_bytes, _scope = struct.unpack("!HHI16sI", raw)
                return socket.inet_ntop(socket.AF_INET6, addr_bytes), port
            raw = sock.getsockopt(socket.SOL_IP, _SO_ORIGINAL_DST, 16)
            _family, port, addr_bytes, _zero = struct.unpack("!HH4s8s", raw)
            return socket.inet_ntop(socket.AF_INET, addr_bytes), port
        except OSError:
            return None

    async def start(self) -> None:
        host, port = parse_listen_addr(self._listen_addr)
        self._server = await asyncio.start_server(self._accept, host, port)
        sockname = self._server.sockets[0].getsockname()
        self.address = (str(sockname[0]), int(sockname[1]))
        if not sys.platform.startswith("linux"):
            log.info(
                "Transparent TCP capture server bound on %s:%d (SO_ORIGINAL_DST inactive on %s)",
                self.address[0],
                self.address[1],
                sys.platform,
            )

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        for task in tuple(self._tasks):
            if not task.done():
                task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()

    async def _accept(self, client_reader: asyncio.StreamReader, client_writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        if task is not None:
            self._tasks.add(task)
        remote_writer: asyncio.StreamWriter | None = None
        stream_id = uuid.uuid4().hex
        started_at = time.time()
        tx_bytes = 0
        rx_bytes = 0
        preview_tx = b""
        preview_rx = b""
        error_text = ""
        src_addr = _format_endpoint(client_writer.get_extra_info("peername"))
        dst_host = ""
        dst_port = 0

        try:
            sock = client_writer.get_extra_info("socket")
            orig = self._get_original_dst(sock)
            if orig is None:
                error_text = "SO_ORIGINAL_DST unavailable on this platform or socket"
                return
            dst_host, dst_port = orig
            allowed = await _run_target_check(self._target_check, dst_host, dst_port, "transparent_tcp")
            if not allowed:
                error_text = "blocked by target check"
                return
            remote_reader, remote_writer = await asyncio.wait_for(
                asyncio.open_connection(dst_host, dst_port), timeout=_CONNECT_TIMEOUT
            )
            tx_bytes, rx_bytes, preview_tx, preview_rx = await _relay_tcp(
                client_reader, client_writer, remote_reader, remote_writer
            )
        except Exception as exc:
            error_text = f"{type(exc).__name__}: {exc}"
        finally:
            if remote_writer is not None:
                remote_writer.close()
                try:
                    await remote_writer.wait_closed()
                except OSError:
                    pass
            client_writer.close()
            try:
                await client_writer.wait_closed()
            except OSError:
                pass
            if self._store is not None and (dst_host or error_text):
                try:
                    await self._store.record_raw_tcp(
                        id=stream_id,
                        protocol="transparent_tcp",
                        src=src_addr,
                        dst=f"{dst_host}:{dst_port}" if dst_host else "",
                        host=dst_host,
                        port=dst_port,
                        tx_bytes=tx_bytes,
                        rx_bytes=rx_bytes,
                        preview_tx=bytes(preview_tx),
                        preview_rx=bytes(preview_rx),
                        started_at=started_at,
                        ended_at=time.time(),
                        task_id=self._task_id,
                        error=error_text,
                    )
                except Exception:
                    log.exception("failed to record transparent TCP stream")
            if task is not None:
                self._tasks.discard(task)
