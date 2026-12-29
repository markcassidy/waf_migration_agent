"""Google Cloud Armor Translator specialist agent routed to Gemini Pro."""

from __future__ import annotations

from typing import Any

from waf_migration_agent.agents.router import ModelRouter
from waf_migration_agent.prompts.constitution import TRANSLATOR_INSTRUCTION
from waf_migration_agent.tools.cloud_armor_tools import (
    lookup_cloud_armor_rule_mapping,
    validate_cloud_armor_cel_expression,
)


def build_cloud_armor_translator_agent(router: ModelRouter | None = None) -> Any:
    """Constructs the reasoning-tier ADK specialist agent for Cloud Armor CEL translation.

    Args:
        router: Optional ``ModelRouter`` controlling model selection (defaults to
            ``gemini-2.5-pro`` via ``router.select_model("translation")``).

    Returns:
        Configured ``google.adk.agents.LlmAgent`` instance.
    """
    from google.adk.agents import LlmAgent
    from google.adk.tools.function_tool import FunctionTool

    model_router = router or ModelRouter()
    return LlmAgent(
        name="cloud_armor_translator_agent",
        model=model_router.select_model("translation"),
        description=(
            "Translates normalized AWS WAFv2 rules into validated Google Cloud Armor "
            "CEL expressions, preconfigured WAF rules, and rate-limiting policies."
        ),
        instruction=TRANSLATOR_INSTRUCTION,
        tools=[
            FunctionTool(lookup_cloud_armor_rule_mapping),
            FunctionTool(validate_cloud_armor_cel_expression),
        ],
    )
