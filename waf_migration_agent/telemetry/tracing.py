"""OpenTelemetry distributed tracing setup for Cloud Trace and local OTLP/console export."""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

from waf_migration_agent.config.settings import AppSettings, load_settings


@dataclass
class _FallbackSpan:
    """Lightweight span used when opentelemetry-sdk is not installed in bare test envs."""

    name: str
    trace_id: str
    attributes: dict[str, Any] = field(default_factory=dict)
    status: str = "OK"

    def set_attribute(self, key: str, value: Any) -> None:
        self.attributes[key] = value

    def record_exception(self, exc: BaseException) -> None:
        self.status = "ERROR"
        self.attributes["error.type"] = type(exc).__name__


class TracingManager:
    """Manages OpenTelemetry TracerProvider setup and span creation across agent turns."""

    def __init__(
        self,
        service_name: str = "waf-migration-agent",
        settings: AppSettings | None = None,
    ) -> None:
        """Initializes OpenTelemetry tracing with Cloud Trace or console exporter."""
        self.service_name = service_name
        self.settings = settings or load_settings()
        self._tracer: Any | None = None
        self._recorded_fallback_spans: list[_FallbackSpan] = []
        self._configure_opentelemetry()

    def _configure_opentelemetry(self) -> None:
        """Configures OpenTelemetry SDK and Cloud Trace exporter when available."""
        try:
            from opentelemetry import trace
            from opentelemetry.sdk.resources import Resource
            from opentelemetry.sdk.trace import TracerProvider
            from opentelemetry.sdk.trace.export import BatchSpanProcessor, ConsoleSpanExporter

            resource = Resource.create({"service.name": self.service_name})
            provider = TracerProvider(resource=resource)

            if self.settings.cloud_trace_enabled and self.settings.project_id:
                try:
                    from opentelemetry.exporter.cloud_trace import CloudTraceSpanExporter

                    exporter: Any = CloudTraceSpanExporter(  # type: ignore[no-untyped-call]
                        project_id=self.settings.project_id
                    )
                except ImportError:
                    exporter = ConsoleSpanExporter()
                provider.add_span_processor(BatchSpanProcessor(exporter))

            trace.set_tracer_provider(provider)
            self._tracer = trace.get_tracer(self.service_name)
        except ImportError:
            self._tracer = None

    @contextmanager
    def start_span(
        self,
        name: str,
        attributes: dict[str, Any] | None = None,
    ) -> Iterator[Any]:
        """Starts an OpenTelemetry span (or fallback span) wrapping an agent or tool step."""
        if self._tracer is not None:
            with self._tracer.start_as_current_span(name) as span:
                for key, value in (attributes or {}).items():
                    span.set_attribute(key, str(value))
                yield span
            return

        span = _FallbackSpan(
            name=name,
            trace_id=uuid.uuid4().hex,
            attributes=dict(attributes or {}),
        )
        self._recorded_fallback_spans.append(span)
        yield span

    def get_current_trace_id(self) -> str:
        """Returns the active OpenTelemetry 32-hex trace ID, or a synthetic correlation ID."""
        try:
            from opentelemetry import trace

            span = trace.get_current_span()
            span_ctx = span.get_span_context()
            if span_ctx and span_ctx.trace_id:
                return f"{span_ctx.trace_id:032x}"
        except ImportError:
            pass

        if self._recorded_fallback_spans:
            return self._recorded_fallback_spans[-1].trace_id
        return uuid.uuid4().hex


_DEFAULT_TRACING_MANAGER: TracingManager | None = None


def get_tracing_manager(settings: AppSettings | None = None) -> TracingManager:
    """Returns the singleton ``TracingManager`` instance."""
    global _DEFAULT_TRACING_MANAGER
    if _DEFAULT_TRACING_MANAGER is None:
        _DEFAULT_TRACING_MANAGER = TracingManager(settings=settings)
    return _DEFAULT_TRACING_MANAGER


def get_current_trace_id() -> str:
    """Returns the current trace correlation ID."""
    return get_tracing_manager().get_current_trace_id()
