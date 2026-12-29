"""Strategic model routing between low-latency Flash and high-reasoning Pro models."""

from __future__ import annotations

from typing import Literal

from waf_migration_agent.config.settings import AppSettings, load_settings

TaskComplexity = Literal[
    "triage",
    "parsing",
    "summarization",
    "translation",
    "critique",
    "planning",
]

_FLASH_TASKS = frozenset({"triage", "parsing", "summarization"})
_PRO_TASKS = frozenset({"translation", "critique", "planning"})


class ModelRouter:
    """Routes agent subtasks to the most cost- and latency-appropriate Gemini model.

    - **Fast / Routine Tasks** (``triage``, ``parsing``, ``summarization``) route to
      ``gemini-3.5-flash-lite`` for low latency and low token cost.
    - **High-Reasoning Tasks** (``translation``, ``critique``, ``planning``) route to
      ``gemini-4-neon`` for accurate CEL synthesis, semantic gap analysis, and
      security policy auditing.
    """

    def __init__(self, settings: AppSettings | None = None) -> None:
        """Initializes the router from application settings."""
        resolved = settings or load_settings()
        self.flash_model = resolved.model_flash
        self.pro_model = resolved.model_pro

    def select_model(self, task_type: TaskComplexity) -> str:
        """Returns the optimal Gemini model identifier for the given task type.

        Args:
            task_type: Semantic category of the agent subtask.

        Returns:
            Gemini model name (e.g., ``"gemini-3.5-flash-lite"`` or ``"gemini-4-neon"``).

        Raises:
            ValueError: If ``task_type`` is not a recognized routing category.
        """
        if task_type in _FLASH_TASKS:
            return self.flash_model
        if task_type in _PRO_TASKS:
            return self.pro_model
        raise ValueError(
            f"Unsupported task_type '{task_type}'. "
            f"Expected one of: {sorted(_FLASH_TASKS | _PRO_TASKS)}."
        )
