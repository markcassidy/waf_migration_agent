"""AWS WAFv2 Parser specialist agent routed to Gemini Flash."""

from __future__ import annotations

from typing import Any

from waf_migration_agent.agents.router import ModelRouter
from waf_migration_agent.prompts.constitution import PARSER_INSTRUCTION
from waf_migration_agent.tools.aws_waf_tools import parse_aws_wafv2_web_acl_json


def build_aws_waf_parser_agent(router: ModelRouter | None = None) -> Any:
    """Constructs the fast-tier ADK specialist agent for parsing AWS WAFv2 JSON.

    Args:
        router: Optional ``ModelRouter`` controlling model selection (defaults to
            ``gemini-3.5-flash-lite`` via ``router.select_model("parsing")``).

    Returns:
        Configured ``google.adk.agents.LlmAgent`` instance.
    """
    from google.adk.agents import LlmAgent
    from google.adk.tools.function_tool import FunctionTool

    model_router = router or ModelRouter()
    return LlmAgent(
        name="aws_waf_parser_agent",
        model=model_router.select_model("parsing"),
        description=(
            "Parses and normalizes AWS WAFv2 Web ACL JSON payloads into structured "
            "rules, priorities, exclusions, and manual-review flags."
        ),
        instruction=PARSER_INSTRUCTION,
        tools=[FunctionTool(parse_aws_wafv2_web_acl_json)],
    )
