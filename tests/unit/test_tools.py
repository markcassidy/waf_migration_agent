"""Unit tests for AWS WAFv2 parser, Cloud Armor mapping/CEL validator, and HITL exporter."""

from __future__ import annotations

import pathlib
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock

from waf_migration_agent.tools.aws_waf_tools import parse_aws_wafv2_web_acl_json
from waf_migration_agent.tools.cloud_armor_tools import (
    lookup_cloud_armor_rule_mapping,
    validate_cloud_armor_cel_expression,
)
from waf_migration_agent.tools.export_tools import export_cloud_armor_terraform_policy

_REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
_SAMPLE_ACL_PATH = _REPO_ROOT / "examples" / "sample_aws_waf_ecommerce.json"


class TestAwsWafParserTool(unittest.TestCase):
    """Tests parse_aws_wafv2_web_acl_json normalizations and guided error recovery."""

    def test_parses_synthetic_ecommerce_fixture(self) -> None:
        raw_json = _SAMPLE_ACL_PATH.read_text(encoding="utf-8")
        result = parse_aws_wafv2_web_acl_json(raw_json)

        self.assertEqual(result["status"], "success")
        data = result["data"]
        self.assertEqual(data["web_acl_name"], "synthetic-ecommerce-edge-acl")
        self.assertEqual(data["rule_count"], 6)
        self.assertEqual(data["default_action"], "allow")
        self.assertEqual(data["manual_review_count"], 1)

        captcha_rule = next(r for r in data["rules"] if r["name"] == "BotControlCaptchaChallenge")
        self.assertTrue(captcha_rule["requires_manual_review"])
        self.assertEqual(captcha_rule["action"], "captcha")

    def test_invalid_json_returns_guided_recovery(self) -> None:
        result = parse_aws_wafv2_web_acl_json("{not valid json")
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["error_code"], "INVALID_JSON_SYNTAX")
        self.assertIn("Fix the JSON syntax error", result["recovery_guidance"])

    def test_detects_unsupported_waf_classic_v1(self) -> None:
        classic_payload = '{"WebACLId": "123", "Name": "old-acl", "Rules": [{"RuleId": "r1"}]}'
        result = parse_aws_wafv2_web_acl_json(classic_payload)
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["error_code"], "UNSUPPORTED_WAF_CLASSIC_V1")
        self.assertIn("aws wafv2 get-web-acl", result["recovery_guidance"])


class TestCloudArmorMappingAndValidationTools(unittest.TestCase):
    """Tests lookup_cloud_armor_rule_mapping and validate_cloud_armor_cel_expression."""

    def test_exact_managed_rule_lookup(self) -> None:
        result = lookup_cloud_armor_rule_mapping("AWSManagedRulesSQLiRuleSet")
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["data"]["confidence"], "exact")
        self.assertIn("sqli-v33-stable", result["data"]["cloud_armor_expression"])

    def test_unknown_rule_returns_guided_catalog_list(self) -> None:
        result = lookup_cloud_armor_rule_mapping("ThirdPartyUnknownRuleGroup")
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["error_code"], "MAPPING_NOT_FOUND")
        self.assertIn("AWSManagedRulesSQLiRuleSet", result["recovery_guidance"])

    def test_lookup_falls_back_to_persistent_knowledge_store(self) -> None:
        from waf_migration_agent.memory.session_store import MigrationKnowledgeStore

        store = MigrationKnowledgeStore(db_path=":memory:")
        self.addCleanup(store.close)
        store.upsert_rule_mapping(
            aws_identifier="CustomSyntheticPartnerRuleSet",
            cloud_armor_expression="evaluatePreconfiguredWaf('rce-v33-stable', {'sensitivity': 1})",
            confidence="approximate",
            notes="Learned custom mapping persisted in MigrationKnowledgeStore.",
        )

        result = lookup_cloud_armor_rule_mapping(
            "CustomSyntheticPartnerRuleSet",
            knowledge_store=store,
        )
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["data"]["confidence"], "approximate")
        self.assertIn("rce-v33-stable", result["data"]["cloud_armor_expression"])

    def test_valid_cel_expression_passes(self) -> None:
        result = validate_cloud_armor_cel_expression(
            expression="evaluatePreconfiguredWaf('sqli-v33-stable', {'sensitivity': 1})",
            priority=1000,
            existing_priorities=[100, 200],
        )
        self.assertEqual(result["status"], "success")
        self.assertTrue(result["data"]["is_valid"])
        self.assertEqual(result["data"]["subexpression_count"], 1)

    def test_rejects_priority_collision_and_subexpression_overflow(self) -> None:
        six_parts = " || ".join(f"origin.region_code == 'C{i}'" for i in range(6))
        result = validate_cloud_armor_cel_expression(
            expression=six_parts,
            priority=1000,
            existing_priorities=[1000],
        )
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["error_code"], "CEL_VALIDATION_FAILED")
        errors_joined = " ".join(result["data"]["errors"])
        self.assertIn("Priority collision", errors_joined)
        self.assertIn("limit of 5 sub-expressions", errors_joined)

    def test_rejects_untranslated_aws_tokens(self) -> None:
        result = validate_cloud_armor_cel_expression(
            expression="evaluatePreconfiguredWaf('AWSManagedRulesSQLiRuleSet')",
            priority=1000,
        )
        self.assertEqual(result["status"], "error")
        self.assertIn("Untranslated AWS WAF token", " ".join(result["data"]["errors"]))


class TestCloudArmorTerraformExportAndHitl(unittest.TestCase):
    """Tests Terraform HCL export and ADK ToolContext HITL confirmation gates."""

    def _safe_rule(self) -> dict[str, object]:
        return {
            "description": "OWASP SQLi preconfigured WAF rule",
            "priority": 1000,
            "action": "deny(403)",
            "expression": "evaluatePreconfiguredWaf('sqli-v33-stable', {'sensitivity': 1})",
            "preview": True,
            "migration_confidence": "exact",
        }

    def test_safe_preview_export_succeeds_without_hitl_block(self) -> None:
        result = export_cloud_armor_terraform_policy(
            policy_name="synthetic-ecommerce-policy",
            rules=[self._safe_rule()],
            default_action="allow",
            preview_mode=True,
        )
        self.assertEqual(result["status"], "success")
        hcl = result["data"]["terraform_hcl"]
        self.assertIn('resource "google_compute_security_policy" "synthetic_ecommerce_policy"', hcl)
        self.assertIn("preview     = true", hcl)

    def test_live_enforcement_triggers_adk_hitl_request_confirmation(self) -> None:
        mock_context = MagicMock()
        mock_context.tool_confirmation = None

        result = export_cloud_armor_terraform_policy(
            policy_name="synthetic-ecommerce-policy",
            rules=[self._safe_rule()],
            default_action="deny(403)",
            preview_mode=False,
            tool_context=mock_context,
        )
        self.assertEqual(result["status"], "pending_human_approval")
        mock_context.request_confirmation.assert_called_once()
        self.assertGreaterEqual(len(result["data"]["risk_reasons"]), 2)

    def test_hitl_approval_resumes_and_generates_hcl(self) -> None:
        approved_context = SimpleNamespace(
            tool_confirmation=SimpleNamespace(confirmed=True, payload={})
        )
        result = export_cloud_armor_terraform_policy(
            policy_name="synthetic-ecommerce-policy",
            rules=[self._safe_rule()],
            default_action="deny(403)",
            preview_mode=False,
            tool_context=approved_context,
        )
        self.assertEqual(result["status"], "success")
        self.assertTrue(result["data"]["human_approved"])
        self.assertIn('action      = "deny(403)"', result["data"]["terraform_hcl"])

    def test_hitl_rejection_halts_export_cleanly(self) -> None:
        rejected_context = SimpleNamespace(
            tool_confirmation=SimpleNamespace(confirmed=False, payload={})
        )
        result = export_cloud_armor_terraform_policy(
            policy_name="synthetic-ecommerce-policy",
            rules=[self._safe_rule()],
            default_action="allow",
            preview_mode=False,
            tool_context=rejected_context,
        )
        self.assertEqual(result["status"], "rejected_by_human")
        self.assertIn("rejected by the human reviewer", result["message"])

    def test_duplicate_priorities_return_guided_error(self) -> None:
        r1 = self._safe_rule()
        r2 = {**self._safe_rule(), "description": "Second rule same priority"}
        result = export_cloud_armor_terraform_policy(
            policy_name="synthetic-ecommerce-policy",
            rules=[r1, r2],
        )
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["error_code"], "DUPLICATE_RULE_PRIORITIES")


if __name__ == "__main__":
    unittest.main()
