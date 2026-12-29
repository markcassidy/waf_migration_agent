"""Human-in-the-Loop (HITL) gated Terraform exporter for Google Cloud Armor policies."""

from __future__ import annotations

from typing import Any

from pydantic import ValidationError

from waf_migration_agent.tools.schemas import (
    CloudArmorTerraformExportRequest,
    ToolExecutionResult,
)


def _assess_export_risks(request: CloudArmorTerraformExportRequest) -> list[str]:
    """Identifies high-stakes conditions that require explicit human confirmation."""
    risks: list[str] = []

    if not request.preview_mode or any(not rule.preview for rule in request.rules):
        risks.append(
            "Live enforcement enabled (preview_mode=False): traffic matching deny/throttle "
            "rules will be actively blocked without an observation window."
        )

    if request.default_action == "deny(403)":
        risks.append(
            "Default rule action is deny(403): all unmatched traffic will be rejected unless "
            "explicitly allowed by higher-priority rules."
        )

    lossy_rules = [
        rule.description
        for rule in request.rules
        if rule.migration_confidence in {"approximate", "manual_review"}
    ]
    if lossy_rules:
        risks.append(
            "Lossy or manual-review rules present ("
            + ", ".join(lossy_rules)
            + "): verify behavioral parity with AWS WAFv2 before deployment."
        )

    return risks


def _render_terraform_hcl(request: CloudArmorTerraformExportRequest) -> str:
    """Renders a deterministic google_compute_security_policy Terraform HCL block."""
    project_line = (
        request.project_id
        if request.project_id.startswith("var.")
        else f'"{request.project_id}"'
    )
    resource_id = request.policy_name.replace("-", "_")

    lines: list[str] = [
        f'resource "google_compute_security_policy" "{resource_id}" {{',
        f"  project     = {project_line}",
        f'  name        = "{request.policy_name}"',
        '  description = "Migrated from AWS WAFv2 by WAF Migration Agent."',
        "",
    ]

    for rule in sorted(request.rules, key=lambda r: r.priority):
        effective_preview = request.preview_mode and rule.preview
        escaped_expr = rule.expression.replace('"', '\\"')
        escaped_desc = rule.description.replace('"', '\\"')

        lines.extend(
            [
                "  rule {",
                f'    action      = "{rule.action}"',
                f"    priority    = {rule.priority}",
                f"    preview     = {str(effective_preview).lower()}",
                f'    description = "{escaped_desc}"',
                "",
                "    match {",
                "      expr {",
                f'        expression = "{escaped_expr}"',
                "      }",
                "    }",
            ]
        )

        if rule.action in {"throttle", "rate_based_ban"}:
            count = rule.rate_limit_count or 1000
            interval = rule.rate_limit_interval_sec or 300
            lines.extend(
                [
                    "",
                    "    rate_limit_options {",
                    '      conform_action = "allow"',
                    '      exceed_action  = "deny(429)"',
                    '      enforce_on_key = "IP"',
                    "      rate_limit_threshold {",
                    f"        count        = {count}",
                    f"        interval_sec = {interval}",
                    "      }",
                    "    }",
                ]
            )

        lines.extend(["  }", ""])

    lines.extend(
        [
            "  rule {",
            f'    action      = "{request.default_action}"',
            "    priority    = 2147483647",
            '    description = "Default catch-all rule."',
            "",
            "    match {",
            '      versioned_expr = "SRC_IPS_V1"',
            "      config {",
            '        src_ip_ranges = ["*"]',
            "      }",
            "    }",
            "  }",
            "}",
        ]
    )
    return "\n".join(lines) + "\n"


def export_cloud_armor_terraform_policy(
    policy_name: str,
    rules: list[dict[str, Any]],
    default_action: str = "allow",
    preview_mode: bool = True,
    project_id: str = "var.project_id",
    tool_context: Any | None = None,
) -> dict[str, Any]:
    """Exports validated Cloud Armor rules as a Terraform HCL security policy with HITL safety gates.

    Validates all input fields against ``CloudArmorTerraformExportRequest``, checks
    for duplicate rule priorities, and enforces a **Human-in-the-Loop (HITL)**
    confirmation hook via ADK's ``tool_context.request_confirmation()`` whenever
    the export carries high operational risk (live enforcement with
    ``preview_mode=False``, ``default_action="deny(403)"``, or rules marked
    ``approximate`` / ``manual_review``).

    Args:
        policy_name: Valid lowercase GCP resource name for the Cloud Armor policy.
        rules: List of validated Cloud Armor rule dictionaries conforming to
            ``CloudArmorRuleSpec``.
        default_action: Catch-all action at priority ``2147483647`` (``"allow"`` or
            ``"deny(403)"``).
        preview_mode: When ``True`` (recommended), exports all rules in non-blocking
            preview mode. Setting ``False`` triggers mandatory human approval.
        project_id: Target GCP project ID or Terraform variable reference
            (defaults to ``"var.project_id"``).
        tool_context: Optional ADK ``ToolContext`` injected automatically by the
            ADK runner to support ``request_confirmation()`` and resume flows.

    Returns:
        A JSON-serializable ``ToolExecutionResult`` dictionary containing the
        generated Terraform HCL in ``data["terraform_hcl"]`` on success, a
        ``pending_human_approval`` / ``rejected_by_human`` status when HITL is
        triggered, or guided recovery instructions on validation failure.
    """
    tool_name = "export_cloud_armor_terraform_policy"

    try:
        export_request = CloudArmorTerraformExportRequest.model_validate(
            {
                "policy_name": policy_name,
                "project_id": project_id,
                "default_action": default_action,
                "preview_mode": preview_mode,
                "rules": rules,
            }
        )
    except ValidationError as exc:
        field_errors = "; ".join(
            f"{'.'.join(str(loc) for loc in err['loc'])}: {err['msg']}"
            for err in exc.errors()
        )
        return ToolExecutionResult(
            status="error",
            tool_name=tool_name,
            error_code="INVALID_EXPORT_SCHEMA",
            message=f"Terraform export payload failed schema validation: {field_errors}",
            recovery_guidance=(
                "Correct the invalid fields (ensure policy_name is lowercase kebab-case, "
                "rule descriptions are <=64 chars, priorities are in 0..2147483646, and "
                "actions are valid Cloud Armor actions) and retry."
            ),
        ).model_dump()

    # Check for duplicate priorities across rules
    seen_priorities: set[int] = set()
    duplicates: list[int] = []
    for rule in export_request.rules:
        if rule.priority in seen_priorities:
            duplicates.append(rule.priority)
        seen_priorities.add(rule.priority)

    if duplicates:
        return ToolExecutionResult(
            status="error",
            tool_name=tool_name,
            error_code="DUPLICATE_RULE_PRIORITIES",
            message=f"Duplicate Cloud Armor rule priorities detected: {sorted(set(duplicates))}.",
            recovery_guidance=(
                "Assign a unique integer priority to every rule (e.g., increments of 100: "
                "1000, 1100, 1200) and call export_cloud_armor_terraform_policy again."
            ),
        ).model_dump()

    # Human-in-the-Loop (HITL) risk gate using ADK ToolContext confirmation protocol
    risks = _assess_export_risks(export_request)
    if risks:
        confirmation = getattr(tool_context, "tool_confirmation", None)

        if confirmation is None:
            confirmation_payload = {
                "policy_name": export_request.policy_name,
                "default_action": export_request.default_action,
                "preview_mode": export_request.preview_mode,
                "rule_count": len(export_request.rules),
                "risk_reasons": risks,
            }
            hint = (
                f"Human approval required before exporting Cloud Armor policy "
                f"'{export_request.policy_name}': " + " | ".join(risks)
            )
            if tool_context is not None and hasattr(tool_context, "request_confirmation"):
                tool_context.request_confirmation(hint=hint, payload=confirmation_payload)

            return ToolExecutionResult(
                status="pending_human_approval",
                tool_name=tool_name,
                data=confirmation_payload,
                message=hint,
                recovery_guidance=(
                    "Pause and ask the human engineer to review the flagged risks and "
                    "explicitly confirm or reject the policy export."
                ),
            ).model_dump()

        if not getattr(confirmation, "confirmed", False):
            return ToolExecutionResult(
                status="rejected_by_human",
                tool_name=tool_name,
                data={"policy_name": export_request.policy_name, "risk_reasons": risks},
                message=(
                    f"Export of Cloud Armor policy '{export_request.policy_name}' was "
                    "rejected by the human reviewer."
                ),
                recovery_guidance=(
                    "Ask the user which rules or settings (such as enabling preview_mode=True "
                    "or changing default_action to 'allow') they would like to adjust."
                ),
            ).model_dump()

    terraform_hcl = _render_terraform_hcl(export_request)
    return ToolExecutionResult(
        status="success",
        tool_name=tool_name,
        data={
            "policy_name": export_request.policy_name,
            "rule_count": len(export_request.rules),
            "preview_mode": export_request.preview_mode,
            "default_action": export_request.default_action,
            "human_approved": bool(risks),
            "terraform_hcl": terraform_hcl,
        },
        message=(
            f"Generated Cloud Armor Terraform policy '{export_request.policy_name}' "
            f"with {len(export_request.rules)} rule(s)."
        ),
    ).model_dump()
