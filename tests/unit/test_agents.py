"""Unit tests for ModelRouter, Agent Constitution, and multi-agent ADK App wiring."""

from __future__ import annotations

import sys
import types
import unittest
from typing import Any
from unittest.mock import patch

from waf_migration_agent.agents.router import ModelRouter
from waf_migration_agent.config.settings import AppSettings
from waf_migration_agent.prompts.constitution import (
    AGENT_CONSTITUTION,
    COORDINATOR_INSTRUCTION,
    CRITIC_INSTRUCTION,
    PARSER_INSTRUCTION,
    TRANSLATOR_INSTRUCTION,
)


def _build_fake_adk_modules() -> dict[str, types.ModuleType]:
    """Creates lightweight fake google.adk modules for offline structural unit tests."""
    google_pkg = types.ModuleType("google")
    adk_pkg = types.ModuleType("google.adk")
    agents_mod = types.ModuleType("google.adk.agents")
    tools_mod = types.ModuleType("google.adk.tools")
    apps_pkg = types.ModuleType("google.adk.apps")
    app_mod = types.ModuleType("google.adk.apps.app")
    summarizer_mod = types.ModuleType("google.adk.apps.llm_event_summarizer")
    models_mod = types.ModuleType("google.adk.models")
    sessions_mod = types.ModuleType("google.adk.sessions")

    class FakeObj:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            self.args = args
            self.kwargs = kwargs
            for key, value in kwargs.items():
                setattr(self, key, value)

    agents_mod.LlmAgent = FakeObj  # type: ignore[attr-defined]
    tools_mod.FunctionTool = FakeObj  # type: ignore[attr-defined]
    app_mod.App = FakeObj  # type: ignore[attr-defined]
    app_mod.EventsCompactionConfig = FakeObj  # type: ignore[attr-defined]
    summarizer_mod.LlmEventSummarizer = FakeObj  # type: ignore[attr-defined]
    models_mod.Gemini = FakeObj  # type: ignore[attr-defined]
    sessions_mod.DatabaseSessionService = FakeObj  # type: ignore[attr-defined]
    sessions_mod.InMemorySessionService = FakeObj  # type: ignore[attr-defined]

    return {
        "google": google_pkg,
        "google.adk": adk_pkg,
        "google.adk.agents": agents_mod,
        "google.adk.tools": tools_mod,
        "google.adk.tools.function_tool": tools_mod,
        "google.adk.apps": apps_pkg,
        "google.adk.apps.app": app_mod,
        "google.adk.apps.llm_event_summarizer": summarizer_mod,
        "google.adk.models": models_mod,
        "google.adk.sessions": sessions_mod,
    }


class TestModelRouterAndConstitution(unittest.TestCase):
    """Verifies strategic Flash/Pro routing and formal constitution guardrails."""

    def test_strategic_model_routing_flash_vs_pro(self) -> None:
        router = ModelRouter()
        self.assertEqual(router.select_model("triage"), "gemini-3.5-flash-lite")
        self.assertEqual(router.select_model("parsing"), "gemini-3.5-flash-lite")
        self.assertEqual(router.select_model("summarization"), "gemini-3.5-flash-lite")
        self.assertEqual(router.select_model("translation"), "gemini-4-neon")
        self.assertEqual(router.select_model("critique"), "gemini-4-neon")
        self.assertEqual(router.select_model("planning"), "gemini-4-neon")

    def test_constitution_includes_core_waf_guardrails(self) -> None:
        self.assertIn("preview = true", AGENT_CONSTITUTION)
        self.assertIn("2147483647", AGENT_CONSTITUTION)
        self.assertIn("Human-in-the-Loop", AGENT_CONSTITUTION)
        self.assertIn("aws_waf_parser_agent", COORDINATOR_INSTRUCTION)
        self.assertIn("parse_aws_wafv2_web_acl_json", PARSER_INSTRUCTION)
        self.assertIn("validate_cloud_armor_cel_expression", TRANSLATOR_INSTRUCTION)
        self.assertIn("security_critic_agent", CRITIC_INSTRUCTION)


class TestMultiAgentAdkWiring(unittest.TestCase):
    """Verifies Coordinator/Worker/Critic wiring, EventsCompactionConfig, and DatabaseSession."""

    def test_build_adk_app_wires_subagents_routing_and_compaction(self) -> None:
        from waf_migration_agent.agent import build_adk_app
        from waf_migration_agent.memory.session_store import create_session_service

        settings = AppSettings(
            project_id="synthetic-gcp-project",
            location="us-central1",
            use_vertex_ai=True,
            model_flash="gemini-3.5-flash-lite",
            model_pro="gemini-4-neon",
            session_db_url="sqlite+aiosqlite:///./test_sessions.db",
            cloud_trace_enabled=False,
            cloud_dlp_enabled=False,
            model_armor_enabled=False,
            log_level="INFO",
        )

        with (
            patch.dict(sys.modules, _build_fake_adk_modules()),
            patch.dict("os.environ", {"WAF_MEMORY_DB_PATH": ":memory:"}),
        ):
            adk_app = build_adk_app(settings=settings, compaction_interval=5, overlap_size=2)
            self.assertEqual(adk_app.name, "waf_migration_agent")
            self.assertEqual(len(adk_app.plugins), 3)
            plugin_names = {p.name for p in adk_app.plugins}
            self.assertEqual(
                plugin_names,
                {
                    "waf_migration_guardrails_plugin",
                    "waf_migration_telemetry_plugin",
                    "waf_migration_async_memory_plugin",
                },
            )

            coordinator = adk_app.root_agent
            self.assertEqual(coordinator.name, "waf_migration_coordinator")
            self.assertEqual(coordinator.model, "gemini-3.5-flash-lite")
            self.assertEqual(len(coordinator.sub_agents), 3)

            sub_by_name = {agent.name: agent for agent in coordinator.sub_agents}
            self.assertEqual(sub_by_name["aws_waf_parser_agent"].model, "gemini-3.5-flash-lite")
            self.assertEqual(sub_by_name["cloud_armor_translator_agent"].model, "gemini-4-neon")
            self.assertEqual(sub_by_name["security_critic_agent"].model, "gemini-4-neon")

            compaction = adk_app.events_compaction_config
            self.assertEqual(compaction.compaction_interval, 5)
            self.assertEqual(compaction.overlap_size, 2)
            self.assertEqual(compaction.summarizer.llm.model, "gemini-3.5-flash-lite")

            session_service = create_session_service(settings=settings)
            self.assertEqual(session_service.db_url, "sqlite+aiosqlite:///./test_sessions.db")


if __name__ == "__main__":
    unittest.main()
