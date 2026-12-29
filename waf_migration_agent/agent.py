"""Root Google ADK entrypoint exporting ``root_agent`` and ``app``.

Wires the Coordinator / Worker / Critic multi-agent topology with:
- Strategic Flash/Pro model routing via ``ModelRouter``
- Non-destructive sliding-window history compaction via ADK ``EventsCompactionConfig``
  and ``LlmEventSummarizer``
- Persistent session state via ADK ``DatabaseSessionService``
- Native ADK Human-in-the-Loop (HITL) confirmation on high-risk Terraform exports
"""

from __future__ import annotations

from typing import Any

from waf_migration_agent.agents.critic_agent import build_security_critic_agent
from waf_migration_agent.agents.parser_agent import build_aws_waf_parser_agent
from waf_migration_agent.agents.router import ModelRouter
from waf_migration_agent.agents.translator_agent import build_cloud_armor_translator_agent
from waf_migration_agent.config.settings import AppSettings, load_settings
from waf_migration_agent.memory.session_store import create_session_service
from waf_migration_agent.plugins.guardrails_plugin import GuardrailsPlugin
from waf_migration_agent.plugins.memory_plugin import AsyncMemoryPlugin
from waf_migration_agent.plugins.telemetry_plugin import TelemetryPlugin
from waf_migration_agent.prompts.constitution import COORDINATOR_INSTRUCTION
from waf_migration_agent.telemetry.logging_config import configure_logging
from waf_migration_agent.telemetry.pii_scrubber import PiiScrubber
from waf_migration_agent.tools.export_tools import export_cloud_armor_terraform_policy


def build_root_agent(settings: AppSettings | None = None) -> Any:
    """Builds the Coordinator ``LlmAgent`` orchestrating parser, translator, and critic agents.

    Args:
        settings: Optional ``AppSettings`` for model routing configuration.

    Returns:
        Configured root ``google.adk.agents.LlmAgent``.
    """
    from google.adk.agents import LlmAgent
    from google.adk.tools.function_tool import FunctionTool

    router = ModelRouter(settings=settings)
    parser_agent = build_aws_waf_parser_agent(router=router)
    translator_agent = build_cloud_armor_translator_agent(router=router)
    critic_agent = build_security_critic_agent(router=router)

    return LlmAgent(
        name="waf_migration_coordinator",
        model=router.select_model("triage"),
        description=(
            "Coordinates AWS WAFv2 to Google Cloud Armor migrations across specialized "
            "parsing, CEL translation, security critique, and HITL Terraform export steps."
        ),
        instruction=COORDINATOR_INSTRUCTION,
        sub_agents=[parser_agent, translator_agent, critic_agent],
        tools=[FunctionTool(export_cloud_armor_terraform_policy)],
    )


def build_adk_app(
    settings: AppSettings | None = None,
    plugins: list[Any] | None = None,
    compaction_interval: int = 4,
    overlap_size: int = 1,
) -> Any:
    """Builds the ADK ``App`` with native ``EventsCompactionConfig`` and plugins.

    Args:
        settings: Optional ``AppSettings`` instance.
        plugins: Optional list of ADK ``BasePlugin`` instances (guardrails, telemetry).
        compaction_interval: Number of turns between automatic sliding-window compactions.
        overlap_size: Number of prior turns retained across compaction boundaries.

    Returns:
        Configured ``google.adk.apps.app.App`` instance.
    """
    from google.adk.apps.app import App, EventsCompactionConfig
    from google.adk.apps.llm_event_summarizer import LlmEventSummarizer
    from google.adk.models import Gemini

    resolved_settings = settings or load_settings()
    scrubber = PiiScrubber(
        project_id=resolved_settings.project_id,
        use_cloud_dlp=resolved_settings.cloud_dlp_enabled,
    )
    configure_logging(level=resolved_settings.log_level, scrubber=scrubber)

    router = ModelRouter(settings=resolved_settings)
    coordinator = build_root_agent(settings=resolved_settings)

    summarizer = LlmEventSummarizer(
        llm=Gemini(model=router.select_model("summarization")),
    )
    compaction_config = EventsCompactionConfig(
        compaction_interval=compaction_interval,
        overlap_size=overlap_size,
        summarizer=summarizer,
    )

    resolved_plugins = (
        plugins
        if plugins is not None
        else [
            GuardrailsPlugin(settings=resolved_settings, scrubber=scrubber),
            TelemetryPlugin(settings=resolved_settings, scrubber=scrubber),
            AsyncMemoryPlugin(settings=resolved_settings),
        ]
    )

    return App(
        name="waf_migration_agent",
        root_agent=coordinator,
        events_compaction_config=compaction_config,
        plugins=resolved_plugins,
    )


def create_runner(
    settings: AppSettings | None = None,
    plugins: list[Any] | None = None,
    *,
    use_in_memory_session: bool = False,
) -> Any:
    """Creates an ADK ``Runner`` bound to the ``App`` and persistent ``DatabaseSessionService``."""
    from google.adk.runners import Runner

    resolved_settings = settings or load_settings()
    adk_app = build_adk_app(settings=resolved_settings, plugins=plugins)
    session_service = create_session_service(
        settings=resolved_settings,
        use_in_memory=use_in_memory_session,
    )
    return Runner(app=adk_app, session_service=session_service)


# Standard ADK CLI discovery exports (`adk web`, `adk run`, `adk eval`)
try:
    root_agent = build_root_agent()
    app = build_adk_app()
except ImportError:
    root_agent = None
    app = None
