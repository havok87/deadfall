"""Zero-overhead optional OpenTelemetry (OTLP + OpenInference) tracing for Deadfall.

Works seamlessly with Arize Phoenix (`docker-compose.phoenix.yml`), Langfuse, or any
standard OTLP HTTP collector. When `OTEL_EXPORTER_OTLP_ENDPOINT` is unset or the
optional `opentelemetry` packages are not installed, all spans are no-ops.
"""

from __future__ import annotations

import logging
import os
from contextlib import contextmanager
from typing import Any, Iterator

log = logging.getLogger("deadfall.observability.otel")

_MAX_ATTR_CHARS = 8000
_provider: Any = None
_tracer: Any = None
_enabled: bool = False


def _truncate(value: Any, limit: int = _MAX_ATTR_CHARS) -> Any:
    if isinstance(value, str) and len(value) > limit:
        return value[:limit] + f"... [truncated {len(value) - limit} chars]"
    return value


def _coerce_attr(value: Any) -> str | int | float | bool | None:
    if value is None:
        return None
    if isinstance(value, (bool, int, float)):
        return value
    return _truncate(str(value))


class _SpanHandle:
    """Thin wrapper over an OTel Span (or None when disabled)."""

    __slots__ = ("_span",)

    def __init__(self, otel_span: Any = None) -> None:
        self._span = otel_span

    def set(self, key: str, value: Any) -> None:
        if self._span is None:
            return
        coerced = _coerce_attr(value)
        if coerced is not None:
            try:
                self._span.set_attribute(key, coerced)
            except Exception:
                pass

    def set_many(self, attributes: dict[str, Any]) -> None:
        if self._span is None or not attributes:
            return
        for k, v in attributes.items():
            self.set(k, v)

    def record_error(self, exc: BaseException) -> None:
        if self._span is None:
            return
        try:
            self._span.record_exception(exc)
            try:
                from opentelemetry.trace import Status, StatusCode

                self._span.set_status(Status(StatusCode.ERROR, str(exc)[:500]))
            except Exception:
                pass
        except Exception:
            pass


_NOOP_HANDLE = _SpanHandle(None)


def is_enabled() -> bool:
    return _enabled and _tracer is not None


def set_tracer(tracer: Any | None) -> None:
    """Override the active tracer (useful for unit tests or custom SDK wiring)."""
    global _tracer, _enabled
    _tracer = tracer
    _enabled = tracer is not None


def _parse_headers(raw: str) -> dict[str, str]:
    headers: dict[str, str] = {}
    for pair in (raw or "").split(","):
        pair = pair.strip()
        if not pair or "=" not in pair:
            continue
        k, v = pair.split("=", 1)
        k, v = k.strip(), v.strip()
        if k:
            headers[k] = v
    return headers


def init_otel() -> bool:
    """Initialize OTLP HTTP tracing if OTEL_EXPORTER_OTLP_ENDPOINT is configured."""
    global _provider, _tracer, _enabled
    endpoint = (
        os.getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")
        or os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT")
        or os.getenv("DEADFALL_OTEL_ENDPOINT")
        or ""
    ).strip()
    if not endpoint:
        _enabled = False
        return False

    try:
        from opentelemetry import trace
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor
    except ImportError:
        log.warning(
            "OTEL_EXPORTER_OTLP_ENDPOINT is set (%s) but opentelemetry packages are not installed; "
            "install with `uv sync --extra otel` or `pip install 'deadfall[otel]'`",
            endpoint,
        )
        _enabled = False
        return False

    # Normalize bare collector base URLs (e.g. http://phoenix:6006 -> http://phoenix:6006/v1/traces)
    if not endpoint.rstrip("/").endswith("/v1/traces"):
        endpoint = endpoint.rstrip("/") + "/v1/traces"

    service_name = (os.getenv("OTEL_SERVICE_NAME") or "deadfall").strip() or "deadfall"
    project_name = (os.getenv("DEADFALL_OTEL_PROJECT") or os.getenv("PHOENIX_PROJECT_NAME") or service_name).strip()
    resource_attrs = {
        "service.name": service_name,
        "openinference.project.name": project_name,
    }
    headers = _parse_headers(os.getenv("OTEL_EXPORTER_OTLP_HEADERS", ""))
    exporter_kwargs: dict[str, Any] = {"endpoint": endpoint}
    if headers:
        exporter_kwargs["headers"] = headers

    provider = TracerProvider(resource=Resource.create(resource_attrs))
    provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(**exporter_kwargs)))
    trace.set_tracer_provider(provider)
    _provider = provider
    _tracer = trace.get_tracer("deadfall")
    _enabled = True
    log.info("OpenTelemetry tracing enabled -> %s (service=%s, project=%s)", endpoint, service_name, project_name)
    return True


def shutdown_otel() -> None:
    """Flush and shut down the OTel TracerProvider cleanly on server exit."""
    global _provider, _tracer, _enabled
    if _provider is not None:
        try:
            _provider.force_flush(timeout_millis=5000)
            _provider.shutdown()
        except Exception:
            log.debug("OTel shutdown failed", exc_info=True)
    _provider = None
    _tracer = None
    _enabled = False


@contextmanager
def span(
    name: str,
    *,
    kind: str = "CHAIN",
    attributes: dict[str, Any] | None = None,
) -> Iterator[_SpanHandle]:
    """Open an OpenInference-annotated OTel span, or yield a zero-cost no-op handle when disabled."""
    if not _enabled or _tracer is None:
        yield _NOOP_HANDLE
        return

    with _tracer.start_as_current_span(name) as otel_span:
        handle = _SpanHandle(otel_span)
        if kind:
            handle.set("openinference.span.kind", kind.upper())
        if attributes:
            handle.set_many(attributes)
        try:
            yield handle
        except BaseException as exc:
            handle.record_error(exc)
            raise
