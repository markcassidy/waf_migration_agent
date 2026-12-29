"""Strict Pydantic v2 JSON schemas for WAF migration tools.

All tool inputs and outputs conform to explicit Pydantic models so the LLM receives
strongly-typed JSON schemas and deterministic, actionable recovery guidance on errors.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class ToolExecutionResult(BaseModel):
    """Standardized envelope returned by all WAF migration tools."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["success", "error", "pending_human_approval", "rejected_by_human"] = Field(
        ...,
        description="Outcome status of the tool invocation.",
    )
    tool_name: str = Field(
        ...,
        min_length=1,
        description="Name of the tool that produced this result.",
    )
    data: dict[str, Any] = Field(
        default_factory=dict,
        description="Structured payload returned on success or pending approval.",
    )
    error_code: str | None = Field(
        default=None,
        description="Machine-readable error code when status is 'error'.",
    )
    message: str = Field(
        ...,
        min_length=1,
        description="Human- and LLM-readable summary of the execution outcome.",
    )
    recovery_guidance: str | None = Field(
        default=None,
        description=(
            "Actionable recovery instructions telling the LLM how to fix invalid "
            "inputs or handle unsupported WAF constructs."
        ),
    )


class AwsWafRuleSummary(BaseModel):
    """Normalized representation of a single AWS WAFv2 rule."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=1, description="AWS WAFv2 rule name.")
    priority: int = Field(..., ge=0, description="Evaluation priority (lower executes first).")
    action: str = Field(
        ...,
        description=(
            "Normalized AWS action (allow, block, count, captcha, challenge, override_none)."
        ),
    )
    statement_type: str = Field(
        ...,
        description=(
            "Primary AWS WAFv2 statement type (e.g., ManagedRuleGroupStatement, "
            "RateBasedStatement, GeoMatchStatement, IPSetReferenceStatement, ByteMatchStatement)."
        ),
    )
    details: dict[str, Any] = Field(
        default_factory=dict,
        description=(
            "Extracted statement parameters (rule group name, limit, CIDRs, country codes)."
        ),
    )
    requires_manual_review: bool = Field(
        default=False,
        description="True when the AWS rule uses constructs without a 1:1 Cloud Armor equivalent.",
    )
    migration_notes: list[str] = Field(
        default_factory=list,
        description="Specific migration caveats discovered during parsing.",
    )


class AwsWafWebAclSummary(BaseModel):
    """Normalized representation of an AWS WAFv2 Web ACL."""

    model_config = ConfigDict(extra="forbid")

    web_acl_name: str = Field(..., min_length=1, description="Name of the AWS WAFv2 Web ACL.")
    scope: Literal["REGIONAL", "CLOUDFRONT", "UNKNOWN"] = Field(
        default="REGIONAL",
        description="AWS WAFv2 scope (REGIONAL or CLOUDFRONT).",
    )
    default_action: Literal["allow", "block"] = Field(
        ...,
        description="Default action applied when no rule matches.",
    )
    rule_count: int = Field(..., ge=0, description="Total number of parsed rules.")
    rules: list[AwsWafRuleSummary] = Field(
        default_factory=list,
        description="Ordered list of normalized AWS WAFv2 rules.",
    )
    manual_review_count: int = Field(
        default=0,
        ge=0,
        description="Count of rules flagged for manual engineering review.",
    )


class CloudArmorMappingEntry(BaseModel):
    """Mapping record translating an AWS WAFv2 rule construct to Google Cloud Armor."""

    model_config = ConfigDict(extra="forbid")

    aws_identifier: str = Field(
        ...,
        min_length=1,
        description="AWS managed rule group name or statement type.",
    )
    cloud_armor_expression: str = Field(
        ...,
        min_length=1,
        description="Equivalent Google Cloud Armor CEL expression or configuration snippet.",
    )
    recommended_action: Literal["allow", "deny(403)", "deny(429)", "throttle", "rate_based_ban"] = (
        Field(
            default="deny(403)",
            description="Recommended Cloud Armor rule action.",
        )
    )
    confidence: Literal["exact", "approximate", "manual_review"] = Field(
        ...,
        description="Translation fidelity tier.",
    )
    notes: str = Field(
        ...,
        min_length=1,
        description="Operational guidance, sensitivity tuning, or behavioral differences.",
    )


class CelValidationReport(BaseModel):
    """Deterministic validation result for a Google Cloud Armor CEL expression."""

    model_config = ConfigDict(extra="forbid")

    is_valid: bool = Field(..., description="True if the expression passes all static checks.")
    expression: str = Field(..., description="Evaluated CEL expression string.")
    priority: int = Field(..., ge=0, le=2147483647, description="Proposed Cloud Armor priority.")
    subexpression_count: int = Field(
        ...,
        ge=0,
        description=(
            "Estimated number of sub-expressions (Cloud Armor limit is 5 per standard rule)."
        ),
    )
    errors: list[str] = Field(
        default_factory=list,
        description="Blocking syntax or Cloud Armor quota violations.",
    )
    warnings: list[str] = Field(
        default_factory=list,
        description="Non-blocking operational recommendations (e.g., sensitivity level tuning).",
    )


class CloudArmorRuleSpec(BaseModel):
    """Validated specification for a single Google Cloud Armor security policy rule."""

    model_config = ConfigDict(extra="forbid")

    description: str = Field(
        ...,
        min_length=3,
        max_length=64,
        description="Concise Cloud Armor rule description (max 64 characters).",
    )
    priority: int = Field(
        ...,
        ge=0,
        le=2147483646,
        description="Unique Cloud Armor rule priority (0 to 2147483646; 2147483647 is reserved).",
    )
    action: Literal[
        "allow", "deny(403)", "deny(404)", "deny(429)", "throttle", "rate_based_ban"
    ] = Field(
        ...,
        description="Cloud Armor enforcement action.",
    )
    expression: str = Field(
        ...,
        min_length=3,
        description="Validated Cloud Armor CEL match expression.",
    )
    preview: bool = Field(
        default=True,
        description="When True, logs matches without enforcing (recommended for initial cutover).",
    )
    migration_confidence: Literal["exact", "approximate", "manual_review"] = Field(
        default="exact",
        description="Fidelity tier from the AWS WAFv2 translation.",
    )
    rate_limit_count: int | None = Field(
        default=None,
        ge=1,
        description="Requests per interval when action is 'throttle' or 'rate_based_ban'.",
    )
    rate_limit_interval_sec: int | None = Field(
        default=None,
        ge=10,
        le=3600,
        description=(
            "Interval in seconds for rate-limiting actions (e.g., 300 for AWS 5-min window)."
        ),
    )


class CloudArmorTerraformExportRequest(BaseModel):
    """Validated input schema for generating a Cloud Armor Terraform policy."""

    model_config = ConfigDict(extra="forbid")

    policy_name: str = Field(
        ...,
        min_length=3,
        max_length=63,
        pattern=r"^[a-z][a-z0-9-]{1,61}[a-z0-9]$",
        description="Valid GCP resource name (lowercase letters, digits, hyphens).",
    )
    project_id: str = Field(
        default="var.project_id",
        min_length=1,
        description="GCP project ID or Terraform variable reference.",
    )
    default_action: Literal["allow", "deny(403)"] = Field(
        default="allow",
        description="Default Cloud Armor rule action at priority 2147483647.",
    )
    preview_mode: bool = Field(
        default=True,
        description=(
            "Global preview mode toggle. Setting False triggers Human-in-the-Loop approval."
        ),
    )
    rules: list[CloudArmorRuleSpec] = Field(
        ...,
        min_length=1,
        description="Non-empty list of validated Cloud Armor rules to export.",
    )
