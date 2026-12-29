"""Security Critic self-evaluation specialist agent routed to Gemini Pro."""

from __future__ import annotations

from typing import Any

from waf_migration_agent.agents.router import ModelRouter
from waf_migration_agent.prompts.constitution import CRITIC_INSTRUCTION
from waf_migration_agent.tools.cloud_armor_tools import validate_cloud_armor_cel_expression


def build_security_critic_agent(router: ModelRouter | None = None) -> Any:
    """Constructs the reasoning-tier ADK self-evaluation critic agent.

    Audits translated Cloud Armor policies for overly permissive defaults, priority
    collisions, CEL sub-expression overflows, and preview-mode safety before export.

    Args:
        router: Optional ``ModelRouter`` controlling model selection (defaults to
            ``gemini-2.5-pro`` via ``router.select_model("critique")``).

    Returns:
        Configured ``google.adk.agents.LlmAgent`` instance.
    """
    from google.adk.agents import LlmAgent
    from google.adk.tools.function_tool import FunctionTool

    model_router = router or ModelRouter()
    return LlmAgent(
        name="security_critic_agent",
        model=model_router.select_model("critique"),
        description=(
            "Independent self-evaluation security critic that audits translated Cloud "
            "Armor policies for syntax errors, priority collisions, and risky defaults."
        ),
        instruction=CRITIC_INSTRUCTION,
        tools=[FunctionTool(validate_cloud_armor_cel_expression)],
    )
