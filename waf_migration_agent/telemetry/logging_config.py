"""Structured JSON logging with automatic PII scrubbing via structlog (and stdlib fallback)."""

from __future__ import annotations

import json
import logging
import sys
from datetime import datetime, timezone
from typing import Any

from waf_migration_agent.telemetry.pii_scrubber import PiiScrubber


def _scrub_structlog_processor(scrubber: PiiScrubber) -> Any:
    """Creates a structlog processor that scrubs PII from every log event dictionary."""

    def _processor(_logger: Any, _method_name: str, event_dict: dict[str, Any]) -> dict[str, Any]:
        return dict(scrubber.scrub_object(event_dict))

    return _processor


def configure_logging(
    level: str = "INFO",
    scrubber: PiiScrubber | None = None,
) -> None:
    """Configures structured JSON logging using ``structlog`` when installed."""
    resolved_scrubber = scrubber or PiiScrubber()
    numeric_level = getattr(logging, level.upper(), logging.INFO)
    logging.basicConfig(
        format="%(message)s",
        stream=sys.stdout,
        level=numeric_level,
        force=False,
    )

    try:
        import structlog

        structlog.configure(
            processors=[
                structlog.processors.TimeStamper(fmt="iso", utc=True),
                structlog.stdlib.add_log_level,
                _scrub_structlog_processor(resolved_scrubber),
                structlog.processors.JSONRenderer(),
            ],
            wrapper_class=structlog.make_filtering_bound_logger(numeric_level),
            logger_factory=structlog.PrintLoggerFactory(),
            cache_logger_on_first_use=False,
        )
    except ImportError:
        pass


class StructuredJsonLogger:
    """Machine-readable JSON logger with integrated PII scrubbing and intent/outcome helpers."""

    def __init__(
        self,
        name: str = "waf_migration_agent",
        scrubber: PiiScrubber | None = None,
        sink: list[dict[str, Any]] | None = None,
    ) -> None:
        """Initializes the structured logger.

        Args:
            name: Logger component name.
            scrubber: Optional ``PiiScrubber`` applied to all emitted payloads.
            sink: Optional in-memory list that records parsed JSON events for unit testing.
        """
        self.name = name
        self.scrubber = scrubber or PiiScrubber()
        self.sink = sink
        self._stdlib_logger = logging.getLogger(name)
        try:
            import structlog

            self._structlog_logger: Any | None = structlog.get_logger(name)
        except ImportError:
            self._structlog_logger = None

    def emit(
        self,
        event: str,
        *,
        level: str = "info",
        event_type: str = "system",
        **fields: Any,
    ) -> dict[str, Any]:
        """Emits a scrubbed, structured JSON log record and returns the emitted dict."""
        record: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": level.lower(),
            "logger": self.name,
            "event": event,
            "event_type": event_type,
            **fields,
        }
        scrubbed_record: dict[str, Any] = self.scrubber.scrub_object(record)

        if self.sink is not None:
            self.sink.append(scrubbed_record)

        if self._structlog_logger is not None:
            log_method = getattr(self._structlog_logger, level.lower(), self._structlog_logger.info)
            payload_without_event = {
                k: v for k, v in scrubbed_record.items() if k not in {"event", "timestamp", "level"}
            }
            log_method(scrubbed_record["event"], **payload_without_event)
        else:
            log_fn = getattr(self._stdlib_logger, level.lower(), self._stdlib_logger.info)
            log_fn(json.dumps(scrubbed_record, default=str, sort_keys=True))

        return scrubbed_record

    def log_intent(
        self,
        *,
        agent_name: str,
        tool_name: str,
        session_id: str,
        trace_id: str,
        intended_action: str,
        arguments: dict[str, Any],
    ) -> dict[str, Any]:
        """Records an explicit pre-execution 'intent' JSON log before a tool runs."""
        return self.emit(
            "tool_execution_intent",
            level="info",
            event_type="intent",
            agent_name=agent_name,
            tool_name=tool_name,
            session_id=session_id,
            trace_id=trace_id,
            intended_action=intended_action,
            arguments=arguments,
        )

    def log_outcome(
        self,
        *,
        agent_name: str,
        tool_name: str,
        session_id: str,
        trace_id: str,
        status: str,
        latency_ms: float,
        outcome_summary: str,
        error_code: str | None = None,
    ) -> dict[str, Any]:
        """Records an explicit post-execution 'outcome' JSON log after a tool finishes."""
        level = "error" if status in {"error", "exception"} else "info"
        return self.emit(
            "tool_execution_outcome",
            level=level,
            event_type="outcome",
            agent_name=agent_name,
            tool_name=tool_name,
            session_id=session_id,
            trace_id=trace_id,
            status=status,
            latency_ms=round(latency_ms, 2),
            outcome_summary=outcome_summary,
            error_code=error_code,
        )


def get_logger(
    name: str = "waf_migration_agent",
    scrubber: PiiScrubber | None = None,
    sink: list[dict[str, Any]] | None = None,
) -> StructuredJsonLogger:
    """Returns a configured ``StructuredJsonLogger`` instance."""
    return StructuredJsonLogger(name=name, scrubber=scrubber, sink=sink)
