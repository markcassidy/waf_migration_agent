"""Tools for parsing and normalizing AWS WAFv2 Web ACL JSON definitions."""

from __future__ import annotations

import json
from typing import Any

from waf_migration_agent.tools.schemas import (
    AwsWafRuleSummary,
    AwsWafWebAclSummary,
    ToolExecutionResult,
)

_MANUAL_REVIEW_STATEMENTS = frozenset(
    {"LabelMatchStatement", "RuleGroupReferenceStatement", "RegexPatternSetReferenceStatement"}
)
_MANUAL_REVIEW_ACTIONS = frozenset({"captcha", "challenge"})


def _extract_action(rule: dict[str, Any]) -> str:
    """Normalizes AWS WAFv2 Action or OverrideAction blocks into a lowercase string."""
    action_block = rule.get("Action") or {}
    if isinstance(action_block, dict) and action_block:
        return str(next(iter(action_block.keys()))).lower()

    override_block = rule.get("OverrideAction") or {}
    if isinstance(override_block, dict) and override_block:
        override_key = next(iter(override_block.keys())).lower()
        return f"override_{override_key}"

    return "unspecified"


def _extract_statement(statement: dict[str, Any]) -> tuple[str, dict[str, Any], list[str]]:
    """Extracts statement type, relevant parameters, and migration caveats."""
    if not isinstance(statement, dict) or not statement:
        return "UnknownStatement", {}, ["Rule is missing a valid AWS WAFv2 Statement block."]

    stmt_type = next(iter(statement.keys()))
    body = statement.get(stmt_type) or {}
    notes: list[str] = []
    details: dict[str, Any] = {}

    if stmt_type == "ManagedRuleGroupStatement":
        excluded = [
            item.get("Name", "")
            for item in body.get("ExcludedRules", [])
            if isinstance(item, dict) and item.get("Name")
        ]
        details = {
            "vendor_name": body.get("VendorName", "UNKNOWN"),
            "rule_group_name": body.get("Name", "UNKNOWN"),
            "excluded_rules": excluded,
        }
        if excluded:
            notes.append(
                f"Excluded AWS sub-rules ({', '.join(excluded)}) should be translated "
                "using Cloud Armor opt-out signature IDs."
            )
    elif stmt_type == "RateBasedStatement":
        details = {
            "limit_per_5min": body.get("Limit"),
            "aggregate_key_type": body.get("AggregateKeyType", "IP"),
            "has_scope_down_statement": "ScopeDownStatement" in body,
        }
        if "ScopeDownStatement" in body:
            scope_type, scope_details, _ = _extract_statement(body["ScopeDownStatement"])
            details["scope_down_type"] = scope_type
            details["scope_down_details"] = scope_details
        notes.append(
            "AWS RateBasedStatement evaluates a 5-minute window (300s); map to Cloud Armor "
            "rate_limit_options with interval_sec=300 and equivalent threshold count."
        )
    elif stmt_type == "GeoMatchStatement":
        details = {"country_codes": body.get("CountryCodes", [])}
    elif stmt_type == "IPSetReferenceStatement":
        details = {
            "ip_set_arn": body.get("ARN", ""),
            "cidrs": body.get("CIDRs", []),
        }
        if not details["cidrs"]:
            notes.append(
                "IPSetReferenceStatement only provides an ARN without inline CIDRs; "
                "collect CIDR ranges before generating inIpRange() expressions."
            )
    elif stmt_type == "ByteMatchStatement":
        field_to_match = body.get("FieldToMatch", {})
        field_name = next(iter(field_to_match.keys()), "Unknown") if field_to_match else "Unknown"
        details = {
            "field_to_match": field_name,
            "positional_constraint": body.get("PositionalConstraint", "CONTAINS"),
            "search_string": body.get("SearchString", ""),
        }
    elif stmt_type in {"AndStatement", "OrStatement", "NotStatement"}:
        nested = body.get("Statements") or ([body["Statement"]] if "Statement" in body else [])
        details = {"nested_statement_count": len(nested)}
        notes.append(
            f"Compound {stmt_type} detected; verify Cloud Armor 5-subexpression limit per rule."
        )
    elif stmt_type == "LabelMatchStatement":
        details = {
            "scope": body.get("Scope", "LABEL"),
            "key": body.get("Key", ""),
        }
        notes.append(
            "AWS LabelMatchStatement has no direct 1:1 Cloud Armor equivalent; "
            "requires manual redesign using custom headers or reCAPTCHA Enterprise."
        )
    else:
        details = {"raw_keys": list(body.keys()) if isinstance(body, dict) else []}
        notes.append(f"Statement type '{stmt_type}' requires manual review for Cloud Armor parity.")

    return stmt_type, details, notes


def parse_aws_wafv2_web_acl_json(web_acl_json: str) -> dict[str, Any]:
    """Parses and normalizes an AWS WAFv2 Web ACL JSON document for migration planning.

    Extracts the Web ACL metadata, default action, ordered rules, statement types,
    exclusions, and flags any AWS-specific constructs (such as Captcha, Challenge,
    or LabelMatchStatement) that require manual engineering review when migrating
    to Google Cloud Armor.

    Args:
        web_acl_json: Raw JSON string representing an AWS WAFv2 Web ACL export
            (for example, output from ``aws wafv2 get-web-acl`` or a Web ACL JSON
            definition containing ``Name``, ``DefaultAction``, and ``Rules``).

    Returns:
        A JSON-serializable ``ToolExecutionResult`` dictionary. On success,
        ``data`` contains a validated ``AwsWafWebAclSummary``. On failure,
        ``status`` is ``"error"`` with a machine-readable ``error_code`` and
        actionable ``recovery_guidance`` explaining how to correct the input.
    """
    tool_name = "parse_aws_wafv2_web_acl_json"

    if not isinstance(web_acl_json, str) or not web_acl_json.strip():
        return ToolExecutionResult(
            status="error",
            tool_name=tool_name,
            error_code="EMPTY_WEB_ACL_INPUT",
            message="Received an empty or non-string AWS WAFv2 Web ACL payload.",
            recovery_guidance=(
                "Provide a valid JSON string exported from AWS WAFv2 containing at least "
                "'Name', 'DefaultAction', and 'Rules'. You can load a synthetic example "
                "from examples/sample_aws_waf_ecommerce.json."
            ),
        ).model_dump()

    try:
        parsed = json.loads(web_acl_json)
    except json.JSONDecodeError as exc:
        return ToolExecutionResult(
            status="error",
            tool_name=tool_name,
            error_code="INVALID_JSON_SYNTAX",
            message=f"Failed to parse Web ACL JSON at line {exc.lineno}, column {exc.colno}.",
            recovery_guidance=(
                "Fix the JSON syntax error (check for trailing commas, unescaped quotes, "
                "or truncated output) and call parse_aws_wafv2_web_acl_json again."
            ),
        ).model_dump()

    if not isinstance(parsed, dict):
        return ToolExecutionResult(
            status="error",
            tool_name=tool_name,
            error_code="UNEXPECTED_JSON_ROOT",
            message="AWS WAFv2 Web ACL JSON must be a top-level JSON object.",
            recovery_guidance=(
                "Pass a JSON object representing a single Web ACL (or unwrap the "
                "'WebACL' key if exported directly from 'aws wafv2 get-web-acl')."
            ),
        ).model_dump()

    # Support both bare WebACL objects and aws CLI wrapper {"WebACL": {...}}
    web_acl = parsed.get("WebACL", parsed) if isinstance(parsed.get("WebACL"), dict) else parsed

    # Detect legacy AWS WAF Classic v1 format
    if "WebACLId" in web_acl and "Rules" in web_acl and "Scope" not in web_acl:
        first_rule = (web_acl.get("Rules") or [{}])[0]
        if (
            isinstance(first_rule, dict)
            and "RuleId" in first_rule
            and "Statement" not in first_rule
        ):
            return ToolExecutionResult(
                status="error",
                tool_name=tool_name,
                error_code="UNSUPPORTED_WAF_CLASSIC_V1",
                message="Detected legacy AWS WAF Classic (v1) schema instead of AWS WAFv2.",
                recovery_guidance=(
                    "AWS WAF Classic v1 uses 'RuleId' predicates rather than WAFv2 'Statement' "
                    "blocks. Ask the user to export the Web ACL in AWS WAFv2 JSON format "
                    "(aws wafv2 get-web-acl) before retrying."
                ),
            ).model_dump()

    raw_rules = web_acl.get("Rules")
    if not isinstance(raw_rules, list):
        return ToolExecutionResult(
            status="error",
            tool_name=tool_name,
            error_code="MISSING_RULES_ARRAY",
            message="Web ACL JSON is missing a valid 'Rules' list.",
            recovery_guidance=(
                "Ensure the JSON payload contains a 'Rules' array of AWS WAFv2 rule objects "
                "with 'Name', 'Priority', and 'Statement' fields."
            ),
        ).model_dump()

    default_action_block = web_acl.get("DefaultAction") or {}
    default_action = "block" if "Block" in default_action_block else "allow"

    scope_raw = str(web_acl.get("Scope", "REGIONAL")).upper()
    scope = scope_raw if scope_raw in {"REGIONAL", "CLOUDFRONT"} else "UNKNOWN"

    normalized_rules: list[AwsWafRuleSummary] = []
    manual_review_count = 0

    try:
        for idx, rule in enumerate(raw_rules):
            if not isinstance(rule, dict):
                continue
            action = _extract_action(rule)
            stmt_type, details, notes = _extract_statement(rule.get("Statement") or {})
            requires_review = (
                stmt_type in _MANUAL_REVIEW_STATEMENTS
                or action in _MANUAL_REVIEW_ACTIONS
                or stmt_type == "UnknownStatement"
            )
            if action in _MANUAL_REVIEW_ACTIONS:
                notes.append(
                    f"AWS action '{action}' requires Google Cloud Armor integration with "
                    "reCAPTCHA Enterprise rather than a simple allow/deny rule."
                )
            if requires_review:
                manual_review_count += 1

            normalized_rules.append(
                AwsWafRuleSummary(
                    name=str(rule.get("Name") or f"unnamed-rule-{idx}"),
                    priority=int(rule.get("Priority", idx * 10)),
                    action=action,
                    statement_type=stmt_type,
                    details=details,
                    requires_manual_review=requires_review,
                    migration_notes=notes,
                )
            )
    except (ValueError, TypeError) as exc:
        return ToolExecutionResult(
            status="error",
            tool_name=tool_name,
            error_code="MALFORMED_RULE_ENTRY",
            message=(
                f"Encountered malformed rule entry during normalization ({type(exc).__name__})."
            ),
            recovery_guidance=(
                "Verify each rule in 'Rules' has an integer 'Priority', string 'Name', "
                "and object 'Statement', then invoke parse_aws_wafv2_web_acl_json again."
            ),
        ).model_dump()

    normalized_rules.sort(key=lambda r: r.priority)

    summary = AwsWafWebAclSummary(
        web_acl_name=str(web_acl.get("Name") or "unnamed-web-acl"),
        scope=scope,  # type: ignore[arg-type]
        default_action=default_action,  # type: ignore[arg-type]
        rule_count=len(normalized_rules),
        rules=normalized_rules,
        manual_review_count=manual_review_count,
    )

    return ToolExecutionResult(
        status="success",
        tool_name=tool_name,
        data=summary.model_dump(),
        message=(
            f"Parsed AWS WAFv2 Web ACL '{summary.web_acl_name}' with "
            f"{summary.rule_count} rules ({summary.manual_review_count} flagged for manual review)."
        ),
    ).model_dump()
