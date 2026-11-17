"""Bounded stream capture; persistence failures never affect forwarding."""
from __future__ import annotations

import asyncio
import json
import logging
import time

log = logging.getLogger(__name__)
MAX_PAYLOAD = 1 << 20
MAX_MESSAGES = 10_000
MAX_BYTES = 32 << 20
PREVIEW = 4096
INLINE = 1024  # Every payload larger than a tool preview has a retrievable blob.


class SSEDecoder:
    """Decode capture bytes in bounded pieces without altering forwarded bytes."""
    def __init__(self, parser, encoding=""):
        import zlib
        self.parser, self.encoding = parser, encoding.strip().lower()
        self.pending = b""
        self.decoder = None
        if self.encoding in ("gzip", "x-gzip"):
            self.decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
        elif self.encoding == "br":
            import brotli
            self.decoder = brotli.Decompressor()
        elif self.encoding == "zstd":
            try:
                from compression.zstd import ZstdDecompressor, DecompressionParameter
            except ImportError:
                from backports.zstd import ZstdDecompressor, DecompressionParameter
            self._zstd_factory = lambda: ZstdDecompressor(options={DecompressionParameter.window_log_max: 25})
            self.decoder = self._zstd_factory()
            self._zstd_seen = False
        elif self.encoding not in ("", "identity", "deflate"):
            raise ValueError("unsupported SSE content encoding")

    def feed(self, chunk):
        if self.encoding in ("", "identity"):
            self.parser.feed(chunk)
            return
        if self.encoding == "br":
            while True:
                self.parser.feed(self.decoder.process(chunk, output_buffer_limit=65536))
                if self.decoder.can_accept_more_data():
                    return
                chunk = b""
        if self.encoding == "zstd":
            self._zstd_seen |= bool(chunk)
            while True:
                if self.decoder.eof:
                    if not chunk:
                        return
                    self.decoder = self._zstd_factory()
                self.parser.feed(self.decoder.decompress(chunk, max_length=65536))
                chunk = self.decoder.unused_data if self.decoder.eof else b""
                if self.decoder.needs_input and not chunk:
                    return
                if self.decoder.eof and not chunk:
                    return
        if self.decoder is None:
            import zlib
            self.pending += chunk
            if len(self.pending) < 2:
                return
            chunk, self.pending = self.pending, b""
            wrapped = chunk[0] & 15 == 8 and int.from_bytes(chunk[:2], "big") % 31 == 0
            self.decoder = zlib.decompressobj(zlib.MAX_WBITS if wrapped else -zlib.MAX_WBITS)
        while chunk:
            self.parser.feed(self.decoder.decompress(chunk, 65536))
            chunk = self.decoder.unconsumed_tail

    def finish(self):
        if self.encoding == "zstd" and self._zstd_seen and not self.decoder.eof:
            raise ValueError("incomplete Zstandard stream")
        self.parser.finish()


class SSEParser:
    """Incremental SSE parser; bounds data and even unterminated lines."""
    def __init__(self, emit):
        self.emit = emit
        self.line = bytearray()
        self.data = bytearray()
        self.size = 0
        self.event = self.event_id = ""
        self.retry = 0
        self.has_data = False
        self.skip_lf = False
        self.first = True
        self.line_size = 0

    def feed(self, chunk):
        for byte in chunk:
            if self.skip_lf:
                self.skip_lf = False
                if byte == 10:
                    continue
            if byte in (10, 13):
                self._line()
                self.skip_lf = byte == 13
            else:
                self.line_size += 1
                if len(self.line) < MAX_PAYLOAD + 16:
                    self.line.append(byte)

    def _line(self):
        line, size = bytes(self.line), self.line_size
        self.line.clear()
        self.line_size = 0
        if self.first:
            self.first = False
            if line.startswith(b"\xef\xbb\xbf"):
                line, size = line[3:], size - 3
        if not line:
            self.dispatch()
            return
        field, sep, value = line.partition(b":")
        value_size = max(0, size - len(field) - (1 if sep else 0))
        if value.startswith(b" "):
            value, value_size = value[1:], max(0, value_size - 1)
        if field == b"data":
            if self.has_data:
                self.size += 1
                if len(self.data) < MAX_PAYLOAD:
                    self.data.append(10)
            self.has_data = True
            self.size += value_size
            self.data.extend(value[:max(0, MAX_PAYLOAD - len(self.data))])
        elif field == b"event":
            self.event = value[:4096].decode("utf-8", "replace")
        elif field == b"id" and b"\0" not in value:
            self.event_id = value[:4096].decode("utf-8", "replace")
        elif field == b"retry" and value.isdigit() and len(value) < 12:
            self.retry = int(value)

    def dispatch(self):
        if self.has_data:
            self.emit(bytes(self.data), "s2c", 0, size=self.size, event=self.event,
                      event_id=self.event_id, retry=self.retry)
        self.data.clear()
        self.size = 0
        self.has_data = False
        self.event = ""

    def finish(self):
        # Preserve a final server event even if the connection omitted its last
        # separator; mark it as observed evidence, without changing wire data.
        if self.line_size:
            self._line()
        self.dispatch()


class StreamCapture:
    def __init__(self, recorder, entry):
        self.recorder, self.entry = recorder, entry
        self.queue = asyncio.Queue()
        self.seq = self.kept = self.kept_bytes = 0
        self.dropped_messages = self.dropped_bytes = 0
        self.req_bytes, self.resp_bytes = len(entry.req_body), 0
        self.closed = False
        self.complete = False
        self.error = ""
        self.job = asyncio.create_task(self._write())
        recorder._writes.add(self.job)
        self.job.add_done_callback(recorder._writes.discard)

    def message(self, payload, direction, kind, *, size=None, **fields):
        if self.closed:
            return
        size = len(payload) if size is None else size
        if direction == "c2s":
            self.req_bytes += size
        else:
            self.resp_bytes += size
        raw = payload[:MAX_PAYLOAD]
        cost = len(raw) + (min(PREVIEW, len(raw)) if len(raw) > INLINE else 0)
        # Once a limit is reached, capture stays dropped. Queue memory is bounded
        # by the same cumulative byte/message ceilings even if SQLite is slow.
        if self.dropped_messages or self.kept >= MAX_MESSAGES or self.kept_bytes + cost > MAX_BYTES:
            self.dropped_messages += 1
            self.dropped_bytes += size
            return
        self.seq += 1
        self.kept += 1
        self.kept_bytes += cost
        self.queue.put_nowait(dict(seq=self.seq, ts=time.time(), direction=direction, kind=kind,
                                   size=size, payload=raw, truncated=size > len(raw), **fields))

    def finish(self, *, complete=True, error=""):
        if not self.closed:
            self.complete, self.error = complete, error
            self.closed = True
            self.queue.put_nowait(None)

    async def _write(self):
        from deadfall.traffic.lifecycle import record, stream_write
        store = self.recorder._store
        try:
            if store is None:
                return
            await record(store, self.entry)
            while True:
                row = await self.queue.get()
                if row is None:
                    break
                async with stream_write(self.entry.task_id):
                    await store.record_stream_message(self.entry.id, row)
            if self.dropped_messages:
                raw = json.dumps({"dropped_messages": self.dropped_messages,
                                  "dropped_bytes": self.dropped_bytes}).encode()
                async with stream_write(self.entry.task_id):
                    await store.record_stream_message(self.entry.id, dict(
                        seq=self.seq + 1, ts=time.time(), direction="meta", kind=0,
                        size=len(raw), payload=raw, truncated=False))
            async with stream_write(self.entry.task_id):
                await store.finish_stream(self.entry.id, self.req_bytes, self.resp_bytes,
                                          self.dropped_messages, self.dropped_bytes,
                                          complete=self.complete, error=self.error)
        except Exception:
            self.closed = True
            log.exception("stream capture failed for %s", self.entry.id)
        finally:
            while not self.queue.empty():
                self.queue.get_nowait()
