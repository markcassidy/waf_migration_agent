"""ADK BasePlugin for structured JSON intent/outcome logging and OpenTelemetry tracing.

Hooks ``before_tool_callback``, ``after_tool_callback``, and ``on_tool_error_callback``
across every agent in the ADK ``App`` to guarantee:
1. Pre-execution ``intent`` structured JSON logs (with PII scrubbed).
2. Post-execution ``outcome`` structured JSON logs with exact latency and status.
3. Correlated OpenTelemetry spans linking agent turns and tool executions.
"""

from __future__ import annotations

import time
from typing import Any

from waf_migration_agent.config.settings import AppSettings, load_settings
from waf_migration_agent.telemetry.logging_config import StructuredJsonLogger, get_logger
from waf_migration_agent.telemetry.pii_scrubber import PiiScrubber
from waf_migration_agent.telemetry.tracing import TracingManager, get_tracing_manager

try:
    from google.adk.plugins.base_plugin import BasePlugin as _AdkBasePlugin
except ImportError:  # pragma: no cover - fallback when google-adk is absent in unit tests

    class _AdkBasePlugin:  # type: ignore[no-redef]
        def __init__(self, name: str) -> None:
            self.name = name


class TelemetryPlugin(_AdkBasePlugin):
    """Global ADK plugin capturing Intent vs. Outcome JSON logs and OpenTelemetry spans."""

    def __init__(
        self,
        settings: AppSettings | None = None,
        logger: StructuredJsonLogger | None = None,
        tracing_manager: TracingManager | None = None,
        scrubber: PiiScrubber | None = None,
    ) -> None:
        """Initializes the TelemetryPlugin."""
        super().__init__(name="waf_migration_telemetry_plugin")
        self.settings = settings or load_settings()
        self.scrubber = scrubber or PiiScrubber(
            project_id=self.settings.project_id,
            use_cloud_dlp=self.settings.cloud_dlp_enabled,
        )
        self.logger = logger or get_logger("waf_migration_agent.telemetry", scrubber=self.scrubber)
        self.tracing_manager = tracing_manager or get_tracing_manager(settings=self.settings)
        self._active_calls: dict[str, tuple[float, str]] = {}

    @staticmethod
    def _resolve_context_ids(tool_context: Any) -> tuple[str, str]:
        """Extracts agent_name and session_id from an ADK ToolContext safely."""
        agent_name = str(getattr(tool_context, "agent_name", "waf_migration_agent"))
        session = getattr(tool_context, "session", None)
        session_id = str(
            getattr(session, "id", None)
            or getattr(tool_context, "session_id", None)
            or "ephemeral-session"
        )
        return agent_name, session_id

    @staticmethod
    def _call_key(tool_name: str, session_id: str) -> str:
        return f"{session_id}:{tool_name}"

    async def before_tool_callback(
        self,
        *,
        tool: Any,
        tool_args: dict[str, Any],
        tool_context: Any,
    ) -> dict[str, Any] | None:
        """Records an explicit pre-execution 'intent' JSON log and starts a trace span."""
        tool_name = str(getattr(tool, "name", getattr(tool, "__name__", str(tool))))
        agent_name, session_id = self._resolve_context_ids(tool_context)

        with self.tracing_manager.start_span(
            f"tool.intent.{tool_name}",
            attributes={
                "agent.name": agent_name,
                "tool.name": tool_name,
                "session.id": session_id,
            },
        ):
            trace_id = self.tracing_manager.get_current_trace_id()
            self._active_calls[self._call_key(tool_name, session_id)] = (
                time.perf_counter(),
                trace_id,
            )
            self.logger.log_intent(
                agent_name=agent_name,
                tool_name=tool_name,
                session_id=session_id,
                trace_id=trace_id,
                intended_action=f"Invoke tool '{tool_name}' on behalf of '{agent_name}'.",
                arguments=self.scrubber.scrub_object(tool_args),
            )
        return None

    async def after_tool_callback(
        self,
        *,
        tool: Any,
        tool_args: dict[str, Any],
        tool_context: Any,
        result: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Records an explicit post-execution 'outcome' JSON log with latency and status."""
        del tool_args  # Already captured (scrubbed) in before_tool_callback
        tool_name = str(getattr(tool, "name", getattr(tool, "__name__", str(tool))))
        agent_name, session_id = self._resolve_context_ids(tool_context)
        start_time, trace_id = self._active_calls.pop(
            self._call_key(tool_name, session_id),
            (time.perf_counter(), self.tracing_manager.get_current_trace_id()),
        )
        latency_ms = (time.perf_counter() - start_time) * 1000.0

        status = str(result.get("status", "success")) if isinstance(result, dict) else "success"
        error_code = result.get("error_code") if isinstance(result, dict) else None
        summary = (
            str(result.get("message", "Completed tool execution."))
            if isinstance(result, dict)
            else "Completed tool execution."
        )

        with self.tracing_manager.start_span(
            f"tool.outcome.{tool_name}",
            attributes={
                "agent.name": agent_name,
                "tool.name": tool_name,
                "tool.status": status,
                "tool.latency_ms": round(latency_ms, 2),
            },
        ):
            self.logger.log_outcome(
                agent_name=agent_name,
                tool_name=tool_name,
                session_id=session_id,
                trace_id=trace_id,
                status=status,
                latency_ms=latency_ms,
                outcome_summary=summary,
                error_code=str(error_code) if error_code else None,
            )
        return None

    async def on_tool_error_callback(
        self,
        *,
        tool: Any,
        tool_args: dict[str, Any],
        tool_context: Any,
        error: Exception,
    ) -> dict[str, Any] | None:
        """Captures unexpected tool exceptions in OTel spans and 'outcome' JSON logs."""
        del tool_args
        tool_name = str(getattr(tool, "name", getattr(tool, "__name__", str(tool))))
        agent_name, session_id = self._resolve_context_ids(tool_context)
        start_time, trace_id = self._active_calls.pop(
            self._call_key(tool_name, session_id),
            (time.perf_counter(), self.tracing_manager.get_current_trace_id()),
        )
        latency_ms = (time.perf_counter() - start_time) * 1000.0

        with self.tracing_manager.start_span(f"tool.error.{tool_name}") as span:
            span.record_exception(error)
            self.logger.log_outcome(
                agent_name=agent_name,
                tool_name=tool_name,
                session_id=session_id,
                trace_id=trace_id,
                status="exception",
                latency_ms=latency_ms,
                outcome_summary=f"Unhandled {type(error).__name__} during tool execution.",
                error_code=type(error).__name__,
            )
        return None
