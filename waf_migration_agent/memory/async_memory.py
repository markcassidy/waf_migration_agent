"""Asynchronous background memory consolidation to avoid blocking user turns.

Uses ``asyncio.create_task`` to offload session summarization and learned rule-mapping
persistence into non-blocking background tasks so interactive responses stay fast.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from typing import Any

from waf_migration_agent.memory.session_store import MigrationKnowledgeStore
from waf_migration_agent.telemetry.pii_scrubber import PiiScrubber

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class MemoryConsolidationJob:
    """Payload describing a background memory consolidation task."""

    session_id: str
    web_acl_name: str
    turns: list[str]
    manual_review_count: int = 0
    approved_mappings: list[dict[str, str]] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


class AsyncMemoryConsolidator:
    """Schedules non-blocking background memory consolidation via ``asyncio.create_task``."""

    def __init__(
        self,
        store: MigrationKnowledgeStore,
        scrubber: PiiScrubber | None = None,
    ) -> None:
        """Initializes the consolidator with a persistent knowledge store and PII scrubber."""
        self.store = store
        self.scrubber = scrubber or PiiScrubber()
        self._pending_tasks: set[asyncio.Task[int]] = set()

    @staticmethod
    def _condense_turns(turns: list[str], max_chars: int = 600) -> str:
        """Produces a concise deterministic summary of conversational migration turns."""
        cleaned = [turn.strip() for turn in turns if turn and turn.strip()]
        if not cleaned:
            return "No conversational turns recorded."
        joined = " | ".join(cleaned)
        if len(joined) <= max_chars:
            return joined
        return joined[: max_chars - 3].rstrip() + "..."

    async def _consolidate_worker(self, job: MemoryConsolidationJob) -> int:
        """Background coroutine that scrubs PII, summarizes turns, and writes to storage."""
        scrubbed_turns = [self.scrubber.scrub_text(turn) for turn in job.turns]
        summary_text = self._condense_turns(scrubbed_turns)
        scrubbed_metadata = self.scrubber.scrub_object(job.metadata)

        # Offload blocking SQLite I/O to a worker thread so the event loop stays responsive
        record_id = await asyncio.to_thread(
            self.store.save_migration_summary,
            job.session_id,
            job.web_acl_name,
            summary_text,
            job.manual_review_count,
            scrubbed_metadata,
        )

        for mapping in job.approved_mappings:
            await asyncio.to_thread(
                self.store.upsert_rule_mapping,
                mapping["aws_identifier"],
                self.scrubber.scrub_text(mapping["cloud_armor_expression"]),
                mapping.get("confidence", "exact"),
                self.scrubber.scrub_text(
                    mapping.get("notes", "Learned from completed migration session.")
                ),
            )

        return record_id

    def schedule_consolidation(self, job: MemoryConsolidationJob) -> asyncio.Task[int]:
        """Schedules memory consolidation asynchronously without blocking the caller.

        Args:
            job: ``MemoryConsolidationJob`` containing turns and approved mappings.

        Returns:
            The scheduled ``asyncio.Task`` handle.
        """
        task = asyncio.create_task(
            self._consolidate_worker(job),
            name=f"memory-consolidate-{job.session_id}",
        )
        self._pending_tasks.add(task)

        def _on_done(completed: asyncio.Task[int]) -> None:
            self._pending_tasks.discard(completed)
            if completed.cancelled():
                return
            exc = completed.exception()
            if exc is not None:
                logger.error(
                    "Background memory consolidation failed for session %s: %s",
                    job.session_id,
                    type(exc).__name__,
                )

        task.add_done_callback(_on_done)
        return task

    @property
    def pending_count(self) -> int:
        """Returns the number of currently in-flight background memory tasks."""
        return len(self._pending_tasks)

    async def drain(self) -> list[int]:
        """Awaits completion of all in-flight background tasks (used during graceful shutdown)."""
        if not self._pending_tasks:
            return []
        tasks = list(self._pending_tasks)
        results = await asyncio.gather(*tasks, return_exceptions=False)
        return list(results)
