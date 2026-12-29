"""ADK BasePlugin wiring asynchronous background memory consolidation into the agent lifecycle.

Hooks ``after_agent_callback`` on completed coordinator turns to schedule
non-blocking memory summarization and persistence via ``AsyncMemoryConsolidator``
(``asyncio.create_task``), and drains in-flight background tasks on ``close()``.
"""

from __future__ import annotations

import os
from typing import Any

from waf_migration_agent.config.settings import AppSettings, load_settings
from waf_migration_agent.memory.async_memory import (
    AsyncMemoryConsolidator,
    MemoryConsolidationJob,
)
from waf_migration_agent.memory.session_store import MigrationKnowledgeStore
from waf_migration_agent.telemetry.pii_scrubber import PiiScrubber

try:
    from google.adk.plugins.base_plugin import BasePlugin as _AdkBasePlugin
except ImportError:  # pragma: no cover - fallback when google-adk is absent in unit tests

    class _AdkBasePlugin:  # type: ignore[no-redef]
        def __init__(self, name: str) -> None:
            self.name = name


class AsyncMemoryPlugin(_AdkBasePlugin):
    """ADK plugin that triggers non-blocking memory consolidation after coordinator turns."""

    def __init__(
        self,
        settings: AppSettings | None = None,
        store: MigrationKnowledgeStore | None = None,
        consolidator: AsyncMemoryConsolidator | None = None,
    ) -> None:
        """Initializes the AsyncMemoryPlugin."""
        super().__init__(name="waf_migration_async_memory_plugin")
        self.settings = settings or load_settings()
        memory_db_path = os.getenv("WAF_MEMORY_DB_PATH", "./waf_migration_memory.db")
        self.store = store or MigrationKnowledgeStore(db_path=memory_db_path)
        scrubber = PiiScrubber(
            project_id=self.settings.project_id,
            use_cloud_dlp=self.settings.cloud_dlp_enabled,
        )
        self.consolidator = consolidator or AsyncMemoryConsolidator(
            store=self.store,
            scrubber=scrubber,
        )

    @staticmethod
    def _extract_turn_texts(callback_context: Any) -> tuple[str, str, list[str]]:
        """Extracts session_id, web_acl_name, and recent turn strings from CallbackContext."""
        session = getattr(callback_context, "session", None)
        session_id = str(
            getattr(session, "id", None)
            or getattr(callback_context, "session_id", None)
            or "ephemeral-session"
        )
        state = getattr(callback_context, "state", None) or {}
        web_acl_name = str(
            state.get("web_acl_name", "unknown-web-acl")
            if isinstance(state, dict)
            else "unknown-web-acl"
        )

        turns: list[str] = []
        events = getattr(session, "events", None) or []
        for event in events[-6:]:
            content = getattr(event, "content", None)
            parts = getattr(content, "parts", None) or []
            for part in parts:
                text = getattr(part, "text", None)
                if isinstance(text, str) and text.strip():
                    turns.append(text.strip())

        if not turns and isinstance(state, dict):
            last_summary = state.get("last_turn_summary")
            if isinstance(last_summary, str) and last_summary.strip():
                turns.append(last_summary.strip())

        return session_id, web_acl_name, turns

    async def after_agent_callback(
        self,
        *,
        agent: Any,
        callback_context: Any,
    ) -> Any | None:
        """Schedules non-blocking memory consolidation after coordinator turns complete."""
        agent_name = str(getattr(agent, "name", ""))
        if agent_name and agent_name != "waf_migration_coordinator":
            return None

        session_id, web_acl_name, turns = self._extract_turn_texts(callback_context)
        if not turns:
            return None

        job = MemoryConsolidationJob(
            session_id=session_id,
            web_acl_name=web_acl_name,
            turns=turns,
            metadata={"agent_name": agent_name or "waf_migration_coordinator"},
        )
        self.consolidator.schedule_consolidation(job)
        return None

    async def close(self) -> None:
        """Drains in-flight background memory consolidation tasks on graceful shutdown."""
        await self.consolidator.drain()
        self.store.close()
