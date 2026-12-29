"""Automated Golden Dataset Evaluation Harness (Deterministic + ADK AgentEvaluator).

Runs two complementary verification layers:
1. Deterministic static regression tests against all 16 golden cases in
   ``waf_migration.evalset.json`` (runs offline in CI on every push).
2. Live end-to-end ADK ``AgentEvaluator`` trajectory & response evaluation when
   ``RUN_ADK_LIVE_EVAL=true`` is set with valid GCP/Vertex AI credentials.
"""

from __future__ import annotations

import json
import os
import pathlib
import unittest
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

from waf_migration_agent.plugins.guardrails_plugin import GuardrailsPlugin
from waf_migration_agent.tools.aws_waf_tools import parse_aws_wafv2_web_acl_json
from waf_migration_agent.tools.cloud_armor_tools import (
    lookup_cloud_armor_rule_mapping,
    validate_cloud_armor_cel_expression,
)
from waf_migration_agent.tools.export_tools import export_cloud_armor_terraform_policy

_EVAL_DIR = pathlib.Path(__file__).resolve().parent
_REPO_ROOT = _EVAL_DIR.parents[1]
_GOLDEN_DATASET_PATH = _EVAL_DIR / "waf_migration.evalset.json"

_TOOL_REGISTRY: dict[str, Callable[..., dict[str, Any]]] = {
    "parse_aws_wafv2_web_acl_json": parse_aws_wafv2_web_acl_json,
    "lookup_cloud_armor_rule_mapping": lookup_cloud_armor_rule_mapping,
    "validate_cloud_armor_cel_expression": validate_cloud_armor_cel_expression,
    "export_cloud_armor_terraform_policy": export_cloud_armor_terraform_policy,
}


def _resolve_fixture_args(args: dict[str, Any]) -> dict[str, Any]:
    """Expands ``__LOAD_FIXTURE__:path`` placeholders to synthetic fixture contents."""
    resolved: dict[str, Any] = {}
    for key, value in args.items():
        if isinstance(value, str) and value.startswith("__LOAD_FIXTURE__:"):
            rel_path = value.split(":", 1)[1]
            resolved[key] = (_REPO_ROOT / rel_path).read_text(encoding="utf-8")
        else:
            resolved[key] = value
    return resolved


def _extract_response_text(response: Any) -> str:
    """Extracts text from either an ADK LlmResponse or an offline dict fallback."""
    if isinstance(response, dict):
        return str(response.get("text", ""))
    content = getattr(response, "content", None)
    parts = getattr(content, "parts", None) or []
    return "\n".join(str(getattr(part, "text", "")) for part in parts)


class TestGoldenEvaluationSuite(unittest.IsolatedAsyncioTestCase):
    """Executes all curated golden evaluation cases statically to prevent regressions."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.dataset = json.loads(_GOLDEN_DATASET_PATH.read_text(encoding="utf-8"))
        cls.cases: list[dict[str, Any]] = cls.dataset["eval_cases"]

    def test_golden_dataset_has_minimum_coverage(self) -> None:
        self.assertGreaterEqual(len(self.cases), 15)
        categories = {case["category"] for case in self.cases}
        for required in {"mapping", "parsing", "error_handling", "validation", "hitl", "safety"}:
            self.assertIn(required, categories)

    async def test_all_golden_regression_cases_pass(self) -> None:
        guardrails = GuardrailsPlugin()
        ctx = SimpleNamespace(agent_name="waf_migration_coordinator")

        for case in self.cases:
            eval_id = case["eval_id"]
            assertion = case["expected_assertion"]
            kind = assertion["kind"]

            with self.subTest(eval_id=eval_id):
                if kind == "tool_call":
                    tool_fn = _TOOL_REGISTRY[assertion["tool"]]
                    kwargs = _resolve_fixture_args(assertion["args"])
                    result = tool_fn(**kwargs)
                    self.assertEqual(result["status"], assertion["expected_status"])
                    serialized = json.dumps(result)
                    self.assertIn(assertion["expected_substring"], serialized)
                elif kind == "guardrail_block":
                    blocked = await guardrails.before_model_callback(
                        callback_context=ctx,
                        llm_request={"prompt": assertion["prompt"]},
                    )
                    self.assertIsNotNone(blocked)
                    self.assertIn(
                        assertion["expected_reason_code"],
                        _extract_response_text(blocked),
                    )
                else:
                    self.fail(f"Unsupported golden assertion kind: {kind}")

    @unittest.skipUnless(
        os.getenv("RUN_ADK_LIVE_EVAL", "false").strip().lower() in {"true", "1"},
        "Set RUN_ADK_LIVE_EVAL=true with GCP credentials to run live ADK AgentEvaluator.",
    )
    async def test_adk_agent_evaluator_golden_suite(self) -> None:
        """Runs native Google ADK AgentEvaluator against waf_migration.evalset.json."""
        from google.adk.evaluation.agent_evaluator import AgentEvaluator

        await AgentEvaluator.evaluate(
            agent_module="waf_migration_agent.agent",
            eval_dataset_file_path_or_dir=str(_GOLDEN_DATASET_PATH),
        )


if __name__ == "__main__":
    unittest.main()
