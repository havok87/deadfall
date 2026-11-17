"""Shared, dynamically replaceable limits for platform-owned target HTTP."""
from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import random
import ssl
import time
from collections import OrderedDict
from dataclasses import asdict, dataclass, field
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit

import httpx

log = logging.getLogger(__name__)
MAX_SHARED = 2 << 20
MAX_CACHE_BYTES = 16 << 20
MAX_CACHE_ENTRIES = 128


@dataclass(frozen=True)
class Profile:
    name: str = "off"
    rps: float = 0
    burst: int = 1
    max_per_host: int = 1
    max_global: int = 1
    jitter: float = 0
    cache_ttl: float = 0
    max_retries: int = 0
    base_delay: float = 0
    max_delay: float = 0


PROFILES = {
    "off": Profile(),
    "quiet": Profile("quiet", 2, 4, 1, 8, .25, 60, 3, 2, 60),
    "balanced": Profile("balanced", 5, 10, 2, 16, .04, 30, 3, 1, 30),
    "aggressive": Profile("aggressive", 20, 40, 4, 32, .005, 10, 2, .5, 10),
}


def profile_name(value):
    if not isinstance(value, str) or value.strip().lower() not in PROFILES:
        raise ValueError("noise_profile must be off, quiet, balanced, or aggressive")
    return value.strip().lower()


def environment_profile():
    try:
        return profile_name(os.getenv("DEADFALL_NOISE_PROFILE", os.getenv("ARTEX_NOISE_PROFILE", "off")))
    except ValueError:
        return "off"


def host_key(url):
    u = urlsplit(str(url))
    host = (u.hostname or "").lower()
    if u.port and u.port != (443 if u.scheme == "https" else 80):
        return f"[{host}]:{u.port}" if ":" in host else f"{host}:{u.port}"
    return host


@dataclass
class Host:
    slots: asyncio.Semaphore
    tokens: float
    last: float = field(default_factory=time.monotonic)
    not_before: float = 0
    sent: int = 0
    dupes: int = 0
    inflight: int = 0
    peak_inflight: int = 0
    peak_rpm: int = 0


class Governor:
    def __init__(self, profile: Profile):
        self.profile = profile
        self.global_slots = asyncio.Semaphore(profile.max_global)
        self.hosts: dict[str, Host] = {}
        self.flights: OrderedDict[str, tuple[asyncio.Future, float]] = OrderedDict()
        self.cache_bytes = 0
        self._cache_sizes = {}
        self._expiry = None

    def _drop(self, key):
        self.flights.pop(key, None)
        self.cache_bytes -= self._cache_sizes.pop(key, 0)

    def expire(self):
        self._expiry = None
        now = time.monotonic()
        for key, (future, until) in list(self.flights.items()):
            if future.done() and until <= now:
                self._drop(key)
        self._schedule_expiry()

    def _schedule_expiry(self):
        if self._expiry:
            self._expiry.cancel()
            self._expiry = None
        deadlines = [until for future, until in self.flights.values() if future.done() and until]
        if deadlines:
            self._expiry = asyncio.get_running_loop().call_later(max(0, min(deadlines) - time.monotonic()), self.expire)

    def reserve_flight(self, key, future):
        if len(self.flights) >= MAX_CACHE_ENTRIES:
            victim = next((k for k, (f, _) in self.flights.items() if f.done()), None)
            if victim is None:
                return False  # Never evict or cancel another request's live flight.
            self._drop(victim)
        self.flights[key] = (future, 0)
        return True

    def cache_result(self, key, future, value, ttl):
        if self.flights.get(key, (None,))[0] is not future:
            return  # Profile replacement discarded this cache, not its waiters.
        size = len(value[2]) + sum(len(k) + len(v) for k, v in value[1])
        size += sum(len(v) for v in value[3].values() if isinstance(v, bytes))
        if ttl <= 0 or size > MAX_CACHE_BYTES:
            self._drop(key)
        else:
            while self.cache_bytes + size > MAX_CACHE_BYTES:
                victim = next((k for k in self._cache_sizes), None)
                if victim is None:
                    break
                self._drop(victim)
            self._cache_sizes[key] = size
            self.cache_bytes += size
            self.flights[key] = (future, time.monotonic() + ttl)
            self.flights.move_to_end(key)
        self._schedule_expiry()

    def close_cache(self):
        if self._expiry:
            self._expiry.cancel()
            self._expiry = None
        self.flights.clear()
        self._cache_sizes.clear()
        self.cache_bytes = 0

    def host(self, key):
        if key not in self.hosts:
            self.hosts[key] = Host(asyncio.Semaphore(self.profile.max_per_host), self.profile.burst)
        return self.hosts[key]

    def reserve(self, h):
        now = time.monotonic()
        h.tokens = min(self.profile.burst, h.tokens + (now - h.last) * self.profile.rps) - 1
        h.last = now
        return max(0, -h.tokens / self.profile.rps, h.not_before - now) + random.uniform(0, self.profile.jitter)

    async def acquire(self, key):
        if not self.profile.rps:
            return lambda: None
        h = self.host(key)
        await h.slots.acquire()
        try:
            await asyncio.sleep(self.reserve(h))
            await self.global_slots.acquire()
        except BaseException:
            h.slots.release()
            raise
        h.sent += 1
        h.inflight += 1
        h.peak_inflight = max(h.peak_inflight, h.inflight)
        released = False

        def release():
            nonlocal released
            if not released:
                released = True
                h.inflight -= 1
                self.global_slots.release()
                h.slots.release()
        return release

    async def wait(self, key):
        """Proxy pacing only: no slots, retry, or response sharing."""
        if not self.profile.rps:
            return
        h = self.host(key)
        try:
            await asyncio.sleep(self.reserve(h))
        finally:
            h.sent += 1

    def backoff(self, headers, attempt):
        value = headers.get("retry-after", "").strip()
        try:
            delay = float(int(value))
            if delay < 0:
                raise ValueError
        except ValueError:
            try:
                delay = max(0, parsedate_to_datetime(value).timestamp() - time.time())
            except (ValueError, TypeError, OverflowError):
                delay = min(self.profile.max_delay, self.profile.base_delay * 2 ** attempt)
        return delay, delay <= self.profile.max_delay

    def snapshot(self):
        return [
            dict(host=key, rpm=h.sent, peak_rpm=max(h.peak_rpm, h.sent),
                 peak_inflight=h.peak_inflight, inflight=h.inflight, duplicates_avoided=h.dupes)
            for key, h in sorted(self.hosts.items())
            if h.sent or h.dupes or h.inflight or h.peak_rpm
        ]

    def report(self):
        rows = self.snapshot()
        for h in self.hosts.values():
            h.peak_rpm = max(h.peak_rpm, h.sent)
            h.sent = h.dupes = 0
            h.peak_inflight = h.inflight
        return rows


_current: Governor | None = None


def current():
    global _current
    if _current is None:
        _current = Governor(PROFILES[environment_profile()])
    return _current


def set_profile(name):
    global _current
    replacement = Governor(PROFILES[profile_name(name)])
    if _current:
        _current.close_cache()
    _current = replacement
    return _current


async def load_profile():
    from deadfall.db.settings import get_setting
    value = await get_setting("noise_profile")
    try:
        name = profile_name(value)
    except ValueError:
        name = environment_profile()
    return set_profile(name)


async def reporter():
    while True:
        await asyncio.sleep(60)
        for row in current().report():
            log.info("noise profile=%s %s", current().profile.name, row)


def status():
    g = current()
    return {"profile": g.profile.name, "limits": asdict(g.profile), "hosts": g.snapshot()}


def prompt():
    p = current().profile
    return (f"Outbound noise profile: {p.name}. "
            f"Platform HTTP limits: {p.rps:g} requests/second per host, "
            f"{p.max_per_host} per-host and {p.max_global} global concurrent requests."
            if p.rps else "Outbound noise profile: off (no governor pacing).")


class ReleaseStream(httpx.AsyncByteStream):
    def __init__(self, stream, release, prefix=b""):
        self.stream, self.release, self.prefix = stream, release, prefix

    async def __aiter__(self):
        try:
            if self.prefix:
                yield self.prefix
            async for chunk in self.stream:
                yield chunk
        except BaseException:
            await self.aclose()
            raise

    async def aclose(self):
        try:
            await self.stream.aclose()
        finally:
            self.release()


class IteratorStream(httpx.AsyncByteStream):
    """Restore bytes consumed while deciding whether a response is shareable."""
    def __init__(self, iterator, original):
        self.iterator, self.original = iterator, original

    async def __aiter__(self):
        async for chunk in self.iterator:
            yield chunk

    async def aclose(self):
        await self.original.aclose()


class GovernedTransport(httpx.AsyncBaseTransport):
    def __init__(self, base, namespace, *, retry=True, share=True):
        self.base, self.namespace, self.retry, self.share = base, namespace, retry, share

    async def aclose(self):
        await self.base.aclose()

    async def _send(self, request, g):
        key = host_key(request.url)
        for attempt in range(g.profile.max_retries + 1):
            release = await g.acquire(key)
            try:
                response = await self.base.handle_async_request(request)
            except BaseException:
                release()
                raise
            if response.is_closed:
                release()
            else:
                response.stream = ReleaseStream(response.stream, release)
            if not self.retry or response.status_code not in (429, 503):
                return response
            delay, retry = g.backoff(response.headers, attempt)
            h = g.host(key)
            h.not_before = max(h.not_before, time.monotonic() + min(delay, g.profile.max_delay))
            if (not retry or attempt >= g.profile.max_retries
                    or request.method not in ("GET", "HEAD", "OPTIONS")
                    or has_body(request)):
                return response
            # Close without buffering an unbounded error body.
            await response.aclose()

    async def handle_async_request(self, request):
        g = current()
        if not g.profile.rps:
            return await self.base.handle_async_request(request)
        ua = os.getenv("DEADFALL_TARGET_USER_AGENT", os.getenv("ARTEX_TARGET_USER_AGENT", "")).strip()
        if ua and not any(ord(c) < 32 or ord(c) == 127 for c in ua):
            request.headers.setdefault("User-Agent", ua)
        from deadfall.agent.run_context import current as run
        ctx = run.get()
        scope = (f"conv:{ctx.conversation_id}" if ctx and ctx.conversation_id
                 else f"task:{ctx.task_id}" if ctx and ctx.task_id else "")
        if not self.share or not scope or request.method != "GET" or has_body(request):
            return await self._send(request, g)
        # The namespace includes the client's proxy/TLS configuration. Gate checks
        # run outside this transport on every request, including cache hits.
        key = hashlib.sha256(repr((self.namespace, scope, str(request.url), sorted(request.headers.raw))).encode()).hexdigest()
        flight = g.flights.get(key)
        if flight and flight[0].done() and flight[1] <= time.monotonic():
            g._drop(key)
            flight = None
        if flight:
            value = await asyncio.shield(flight[0])
            if value is not None:
                g.host(host_key(request.url)).dupes += 1
                return httpx.Response(value[0], headers=value[1], content=value[2], extensions=value[3])
            return await self._send(request, g)
        future = asyncio.get_running_loop().create_future()
        if not g.reserve_flight(key, future):
            return await self._send(request, g)
        response = None
        try:
            response = await self._send(request, g)
            if response.status_code == 101 or "text/event-stream" in response.headers.get("content-type", "").lower():
                future.set_result(None)
                return response
            body = bytearray()
            iterator = response.stream.__aiter__()
            async for part in iterator:
                body.extend(part)
                if len(body) > MAX_SHARED:
                    response.stream = ReleaseStream(IteratorStream(iterator, response.stream), lambda: None, bytes(body))
                    future.set_result(None)
                    return response
            await response.aclose()
            extensions = {k: v for k, v in response.extensions.items() if k in ("http_version", "reason_phrase")}
            value = (response.status_code, list(response.headers.raw), bytes(body), extensions)
            future.set_result(value)
            ttl = 0 if response.status_code == 429 or response.status_code >= 500 else g.profile.cache_ttl
            g.cache_result(key, future, value, ttl)
            return httpx.Response(value[0], headers=value[1], content=value[2], extensions=value[3])
        except BaseException:
            if response is not None:
                await response.aclose()
            if not future.done():
                future.set_result(None)  # A cancelled leader never cancels its followers.
            raise
        finally:
            if g.flights.get(key, (None,))[0] is future and g.flights[key][1] == 0:
                g._drop(key)


def transport(namespace, *, proxy=None, verify=True, retry=True, share=True):
    from deadfall.intercept.target_transport import PinnedTransport, TargetTransport
    base = PinnedTransport(namespace, proxy=proxy, verify=verify)
    tls_key = verify
    if isinstance(verify, ssl.SSLContext):
        tls_key = hashlib.sha256(b"".join(sorted(verify.get_ca_certs(binary_form=True)))).hexdigest()
        tls_key += f":{verify.verify_mode}:{verify.check_hostname}"
    governed = GovernedTransport(base, f"{namespace}:{proxy or ''}:{tls_key}", retry=retry, share=share)
    return TargetTransport(governed, namespace, proxy=proxy)


def has_body(request):
    try:
        return bool(request.content)
    except httpx.RequestNotRead:
        return True
