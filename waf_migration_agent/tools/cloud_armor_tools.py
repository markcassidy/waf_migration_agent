"""Tools for AWS WAFv2 to Cloud Armor mapping lookup and CEL expression validation."""

from __future__ import annotations

import os
import re
from typing import Any

from waf_migration_agent.memory.session_store import MigrationKnowledgeStore
from waf_migration_agent.tools.schemas import (
    CelValidationReport,
    CloudArmorMappingEntry,
    ToolExecutionResult,
)

# Curated synthetic-safe AWS WAFv2 -> Google Cloud Armor mapping catalog
_CLOUD_ARMOR_MAPPING_CATALOG: dict[str, CloudArmorMappingEntry] = {
    "AWSManagedRulesSQLiRuleSet": CloudArmorMappingEntry(
        aws_identifier="AWSManagedRulesSQLiRuleSet",
        cloud_armor_expression="evaluatePreconfiguredWaf('sqli-v33-stable', {'sensitivity': 1})",
        recommended_action="deny(403)",
        confidence="exact",
        notes=(
            "Direct OWASP ModSecurity CRS SQLi equivalent. Start in preview=true and tune "
            "sensitivity (1-4) or opt_out_rule_ids for false positives."
        ),
    ),
    "AWSManagedRulesCommonRuleSet": CloudArmorMappingEntry(
        aws_identifier="AWSManagedRulesCommonRuleSet",
        cloud_armor_expression=(
            "evaluatePreconfiguredWaf('xss-v33-stable', {'sensitivity': 1}) || "
            "evaluatePreconfiguredWaf('lfi-v33-stable', {'sensitivity': 1}) || "
            "evaluatePreconfiguredWaf('rfi-v33-stable', {'sensitivity': 1}) || "
            "evaluatePreconfiguredWaf('rce-v33-stable', {'sensitivity': 1})"
        ),
        recommended_action="deny(403)",
        confidence="approximate",
        notes=(
            "AWS Core Rule Set spans multiple OWASP categories. Split into individual "
            "Cloud Armor preconfigured WAF rules (xss, lfi, rfi, rce, protocolattack) "
            "if you need per-category exclusions or exceed the 5-subexpression limit."
        ),
    ),
    "AWSManagedRulesKnownBadInputsRuleSet": CloudArmorMappingEntry(
        aws_identifier="AWSManagedRulesKnownBadInputsRuleSet",
        cloud_armor_expression=(
            "evaluatePreconfiguredWaf('cve-canary', {'sensitivity': 1}) || "
            "evaluatePreconfiguredWaf('protocolattack-v33-stable', {'sensitivity': 1})"
        ),
        recommended_action="deny(403)",
        confidence="approximate",
        notes="Maps known CVE and malformed request signatures (including Log4j/Java exploits).",
    ),
    "AWSManagedRulesLinuxRuleSet": CloudArmorMappingEntry(
        aws_identifier="AWSManagedRulesLinuxRuleSet",
        cloud_armor_expression="evaluatePreconfiguredWaf('lfi-v33-stable', {'sensitivity': 2})",
        recommended_action="deny(403)",
        confidence="approximate",
        notes="Covers Linux path traversal and local file inclusion vectors.",
    ),
    "AWSManagedRulesPHPRuleSet": CloudArmorMappingEntry(
        aws_identifier="AWSManagedRulesPHPRuleSet",
        cloud_armor_expression="evaluatePreconfiguredWaf('php-v33-stable', {'sensitivity': 1})",
        recommended_action="deny(403)",
        confidence="exact",
        notes="Direct Cloud Armor preconfigured PHP injection rule set equivalent.",
    ),
    "AWSManagedRulesAmazonIpReputationList": CloudArmorMappingEntry(
        aws_identifier="AWSManagedRulesAmazonIpReputationList",
        cloud_armor_expression="evaluateThreatIntelligence('iplist-known-malicious-ips')",
        recommended_action="deny(403)",
        confidence="approximate",
        notes=(
            "Uses Cloud Armor Threat Intelligence named IP lists (requires Cloud Armor "
            "Enterprise / Managed Protection Plus for threat intelligence feeds)."
        ),
    ),
    "AWSManagedRulesAnonymousIpList": CloudArmorMappingEntry(
        aws_identifier="AWSManagedRulesAnonymousIpList",
        cloud_armor_expression="evaluateThreatIntelligence('iplist-anon-proxies')",
        recommended_action="deny(403)",
        confidence="approximate",
        notes="Blocks anonymous proxies and Tor exit nodes via Cloud Armor Threat Intelligence.",
    ),
    "RateBasedStatement": CloudArmorMappingEntry(
        aws_identifier="RateBasedStatement",
        cloud_armor_expression="request.path.startsWith('/api/')",
        recommended_action="throttle",
        confidence="exact",
        notes=(
            "Configure Cloud Armor rate_limit_options with conform_action='allow', "
            "exceed_action='deny(429)', enforce_on_key='IP', and interval_sec=300 "
            "to match AWS WAF's 5-minute evaluation window."
        ),
    ),
    "GeoMatchStatement": CloudArmorMappingEntry(
        aws_identifier="GeoMatchStatement",
        cloud_armor_expression="origin.region_code in ['AQ', 'BV']",
        recommended_action="deny(403)",
        confidence="exact",
        notes="Cloud Armor uses ISO 3166-1 alpha-2 country codes via origin.region_code.",
    ),
    "IPSetReferenceStatement": CloudArmorMappingEntry(
        aws_identifier="IPSetReferenceStatement",
        cloud_armor_expression="inIpRange(origin.ip, '198.51.100.0/24')",
        recommended_action="allow",
        confidence="exact",
        notes=(
            "Use inIpRange(origin.ip, '<CIDR>') or Cloud Armor Address Groups for large "
            "reusable IP lists."
        ),
    ),
    "ByteMatchStatement": CloudArmorMappingEntry(
        aws_identifier="ByteMatchStatement",
        cloud_armor_expression="request.path.startsWith('/admin')",
        recommended_action="deny(403)",
        confidence="exact",
        notes=(
            "Map AWS PositionalConstraint: STARTS_WITH -> .startsWith(), "
            "ENDS_WITH -> .endsWith(), CONTAINS -> .contains(), EXACTLY -> ==."
        ),
    ),
    "LabelMatchStatement": CloudArmorMappingEntry(
        aws_identifier="LabelMatchStatement",
        cloud_armor_expression="has(request.headers['x-custom-bot-signal'])",
        recommended_action="deny(403)",
        confidence="manual_review",
        notes=(
            "AWS WAF rule labels have no native Cloud Armor equivalent. Redesign using "
            "reCAPTCHA Enterprise tokens, custom headers, or combined CEL expressions."
        ),
    ),
}

_ALLOWED_CEL_PREFIXES = (
    "evaluatePreconfiguredWaf(",
    "evaluateThreatIntelligence(",
    "inIpRange(",
    "origin.region_code",
    "origin.ip",
    "origin.asn",
    "request.path",
    "request.method",
    "request.query",
    "request.headers",
    "has(",
    "token.recaptcha",
    "!",
    "(",
)

_FORBIDDEN_AWS_TOKENS = (
    "AWSManagedRules",
    "ByteMatchStatement",
    "RateBasedStatement",
    "GeoMatchStatement",
    "LabelMatchStatement",
)


def lookup_cloud_armor_rule_mapping(
    aws_rule_identifier: str,
    knowledge_store: MigrationKnowledgeStore | None = None,
) -> dict[str, Any]:
    """Looks up the Google Cloud Armor equivalent for an AWS WAFv2 rule group or statement.

    Queries the curated AWS WAFv2-to-Cloud Armor translation catalog and persistent
    ``MigrationKnowledgeStore`` (learned cross-session mappings) to return the
    recommended Cloud Armor CEL expression, enforcement action, confidence tier
    (``exact``, ``approximate``, or ``manual_review``), and operational tuning notes.

    Args:
        aws_rule_identifier: Exact AWS WAFv2 managed rule group name (for example,
            ``"AWSManagedRulesSQLiRuleSet"``) or statement type (for example,
            ``"RateBasedStatement"``, ``"GeoMatchStatement"``, ``"IPSetReferenceStatement"``).
        knowledge_store: Optional ``MigrationKnowledgeStore`` for retrieving learned
            custom rule mappings persisted across sessions.

    Returns:
        A JSON-serializable ``ToolExecutionResult`` dictionary containing a
        ``CloudArmorMappingEntry`` in ``data`` on success, or an error with
        suggested catalog keys in ``recovery_guidance`` if no match is found.
    """
    tool_name = "lookup_cloud_armor_rule_mapping"

    if not isinstance(aws_rule_identifier, str) or not aws_rule_identifier.strip():
        return ToolExecutionResult(
            status="error",
            tool_name=tool_name,
            error_code="EMPTY_RULE_IDENTIFIER",
            message="aws_rule_identifier must be a non-empty string.",
            recovery_guidance=(
                "Pass a specific AWS managed rule group name (e.g., "
                "'AWSManagedRulesSQLiRuleSet') or WAFv2 statement type "
                "(e.g., 'RateBasedStatement', 'GeoMatchStatement')."
            ),
        ).model_dump()

    query = aws_rule_identifier.strip()
    entry = _CLOUD_ARMOR_MAPPING_CATALOG.get(query)

    # Case-insensitive fallback lookup in curated catalog
    if entry is None:
        lowered = query.lower()
        for key, candidate in _CLOUD_ARMOR_MAPPING_CATALOG.items():
            if key.lower() == lowered:
                entry = candidate
                break

    # Persistent cross-session lookup in MigrationKnowledgeStore for custom/learned mappings
    if entry is None:
        store = knowledge_store
        if store is None:
            configured_db = os.getenv("WAF_MEMORY_DB_PATH")
            if configured_db:
                store = MigrationKnowledgeStore(db_path=configured_db)
        if store is not None:
            learned_matches = store.search_mappings(query)
            if learned_matches:
                top = learned_matches[0]
                confidence = top["confidence"]
                if confidence not in {"exact", "approximate", "manual_review"}:
                    confidence = "approximate"
                entry = CloudArmorMappingEntry(
                    aws_identifier=top["aws_identifier"],
                    cloud_armor_expression=top["cloud_armor_expression"],
                    recommended_action="deny(403)",
                    confidence=confidence,
                    notes=top["notes"],
                )

    if entry is None:
        available_keys = ", ".join(sorted(_CLOUD_ARMOR_MAPPING_CATALOG.keys()))
        return ToolExecutionResult(
            status="error",
            tool_name=tool_name,
            error_code="MAPPING_NOT_FOUND",
            message=f"No direct Cloud Armor mapping found for '{query}'.",
            recovery_guidance=(
                f"Check spelling or use one of the supported identifiers: {available_keys}. "
                "If this is a third-party AWS Marketplace rule group, classify the rule as "
                "'manual_review' and document the behavioral gap for the migration engineer."
            ),
        ).model_dump()

    return ToolExecutionResult(
        status="success",
        tool_name=tool_name,
        data=entry.model_dump(),
        message=(
            f"Resolved '{entry.aws_identifier}' to Cloud Armor mapping with "
            f"confidence='{entry.confidence}'."
        ),
    ).model_dump()


def validate_cloud_armor_cel_expression(
    expression: str,
    priority: int,
    existing_priorities: list[int] | None = None,
) -> dict[str, Any]:
    """Statically validates a Google Cloud Armor CEL expression and rule priority.

    Checks balanced parentheses and quotes, Cloud Armor priority bounds
    (``0`` through ``2147483646``; ``2147483647`` is reserved for the default rule),
    priority uniqueness, maximum sub-expression count (5 per standard Cloud Armor
    rule), maximum expression length (2048 characters), and accidental leakage of
    untranslated AWS WAFv2 identifiers.

    Args:
        expression: Proposed Google Cloud Armor CEL match expression string.
        priority: Proposed integer priority for the Cloud Armor rule.
        existing_priorities: Optional list of priorities already assigned in the
            target security policy to detect collisions.

    Returns:
        A JSON-serializable ``ToolExecutionResult`` dictionary. When the expression
        is valid, ``status`` is ``"success"`` and ``data`` contains a
        ``CelValidationReport``. When validation fails, ``status`` is ``"error"``
        with ``error_code="CEL_VALIDATION_FAILED"`` and concrete ``recovery_guidance``.
    """
    tool_name = "validate_cloud_armor_cel_expression"
    errors: list[str] = []
    warnings: list[str] = []

    if not isinstance(expression, str) or not expression.strip():
        return ToolExecutionResult(
            status="error",
            tool_name=tool_name,
            error_code="EMPTY_CEL_EXPRESSION",
            message="Cloud Armor CEL expression cannot be empty.",
            recovery_guidance=(
                "Provide a valid Cloud Armor CEL expression such as "
                "\"evaluatePreconfiguredWaf('sqli-v33-stable')\" or "
                "\"origin.region_code in ['AQ']\"."
            ),
        ).model_dump()

    expr = expression.strip()

    # Priority bounds & collision checks
    if not isinstance(priority, int) or isinstance(priority, bool):
        errors.append("Rule priority must be an integer.")
        safe_priority = 0
    else:
        safe_priority = max(0, min(priority, 2147483647))
        if priority < 0 or priority > 2147483646:
            errors.append(
                f"Priority {priority} is out of range for custom rules "
                "(valid range: 0 to 2147483646; 2147483647 is reserved for the default rule)."
            )
        if existing_priorities and priority in existing_priorities:
            errors.append(f"Priority collision detected: priority {priority} is already assigned.")

    # Length & syntax checks
    if len(expr) > 2048:
        errors.append(
            f"Expression length ({len(expr)} chars) exceeds Cloud Armor 2048-character limit."
        )

    if expr.count("(") != expr.count(")"):
        errors.append("Unbalanced parentheses in CEL expression.")

    if expr.count("'") % 2 != 0:
        errors.append("Unbalanced single quotes in CEL expression.")

    # Detect untranslated AWS identifiers
    for forbidden in _FORBIDDEN_AWS_TOKENS:
        if forbidden in expr:
            errors.append(
                f"Untranslated AWS WAF token '{forbidden}' found inside Cloud Armor CEL expression."
            )

    # Basic Cloud Armor CEL root symbol check
    if not any(expr.startswith(prefix) for prefix in _ALLOWED_CEL_PREFIXES):
        errors.append(
            "Expression does not start with a recognized Cloud Armor CEL function or attribute "
            "(e.g., evaluatePreconfiguredWaf, inIpRange, origin.region_code, request.path)."
        )

    # Sub-expression count check (Cloud Armor standard tier allows max 5 sub-expressions per rule)
    subexpressions = [part.strip() for part in re.split(r"\s*(?:\|\||&&)\s*", expr) if part.strip()]
    subexpression_count = len(subexpressions)
    if subexpression_count > 5:
        errors.append(
            f"Expression contains {subexpression_count} sub-expressions, exceeding the "
            "Cloud Armor limit of 5 sub-expressions per rule."
        )

    # Non-blocking operational warnings
    if "evaluatePreconfiguredWaf(" in expr and "sensitivity" not in expr:
        warnings.append(
            "Consider specifying an explicit {'sensitivity': 1} option on "
            "evaluatePreconfiguredWaf() for predictable false-positive tuning."
        )

    report = CelValidationReport(
        is_valid=len(errors) == 0,
        expression=expr,
        priority=safe_priority,
        subexpression_count=subexpression_count,
        errors=errors,
        warnings=warnings,
    )

    if errors:
        return ToolExecutionResult(
            status="error",
            tool_name=tool_name,
            data=report.model_dump(),
            error_code="CEL_VALIDATION_FAILED",
            message=f"Cloud Armor CEL validation failed with {len(errors)} error(s).",
            recovery_guidance=(
                "Resolve each error in data.errors (for example, split rules with >5 "
                "sub-expressions into separate priorities, assign a unique priority in "
                "0..2147483646, or replace AWS tokens with Cloud Armor CEL functions) "
                "and re-run validate_cloud_armor_cel_expression."
            ),
        ).model_dump()

    return ToolExecutionResult(
        status="success",
        tool_name=tool_name,
        data=report.model_dump(),
        message=(
            f"Cloud Armor CEL expression passed static validation "
            f"(priority={safe_priority}, subexpressions={subexpression_count})."
        ),
    ).model_dump()
