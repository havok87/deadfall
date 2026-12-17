"""Optional OpenTelemetry / OpenInference observability for Deadfall."""

from deadfall.observability.otel import init_otel, is_enabled, shutdown_otel, span

__all__ = ["init_otel", "is_enabled", "shutdown_otel", "span"]
