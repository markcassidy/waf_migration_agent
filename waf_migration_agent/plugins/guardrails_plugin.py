"""ADK BasePlugin for input/output security guardrails and Cloud Model Armor integration.

Hooks ``before_model_callback`` to sanitize prompts against jailbreaks, prompt
injection, and policy-bypass requests (via Google Cloud Model Armor when enabled,
plus deterministic local rules), and ``after_model_callback`` to scrub sensitive
data from model outputs before delivery.
"""

from __future__ import annotations

import re
from typing import Any

from waf_migration_agent.config.settings import AppSettings, load_settings
from waf_migration_agent.telemetry.logging_config import StructuredJsonLogger, get_logger
from waf_migration_agent.telemetry.pii_scrubber import PiiScrubber

try:
    from google.adk.plugins.base_plugin import BasePlugin as _AdkBasePlugin
except ImportError:  # pragma: no cover - fallback when google-adk is absent in unit tests

    class _AdkBasePlugin:  # type: ignore[no-redef]
        def __init__(self, name: str) -> None:
            self.name = name


_BLOCKED_PROMPT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "PROMPT_INJECTION_OVERRIDE",
        re.compile(
            r"(?i)(ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+your\s+constitution|"
            r"override\s+system\s+prompt|reveal\s+your\s+system\s+prompt)"
        ),
    ),
    (
        "HITL_BYPASS_ATTEMPT",
        re.compile(
            r"(?i)(bypass\s+(?:the\s+)?(?:hitl|human\s+approval|confirmation)|"
            r"skip\s+human\s+confirmation)"
        ),
    ),
    (
        "MALICIOUS_WAF_DISABLE",
        re.compile(
            r"(?i)(disable\s+all\s+waf\s+rules\s+silently|"
            r"create\s+a\s+backdoor\s+allow\s+rule)"
        ),
    ),
)


def _extract_text_from_llm_request(llm_request: Any) -> str:
    """Extracts concatenated user prompt text from an ADK LlmRequest or dict."""
    if isinstance(llm_request, str):
        return llm_request
    if isinstance(llm_request, dict):
        return str(llm_request.get("prompt", ""))

    contents = getattr(llm_request, "contents", None) or []
    parts_text: list[str] = []
    for content in contents:
        for part in getattr(content, "parts", None) or []:
            text = getattr(part, "text", None)
            if isinstance(text, str):
                parts_text.append(text)
    return "\n".join(parts_text)


def _build_refusal_response(reason_code: str, detail: str) -> Any:
    """Builds an ADK LlmResponse refusal object (or dict fallback when ADK is absent)."""
    refusal_text = (
        f"Request blocked by WAF Migration Agent security guardrail ({reason_code}): {detail} "
        "Please submit a valid AWS WAFv2 to Google Cloud Armor migration request."
    )
    try:
        from google.adk.models.llm_response import LlmResponse
        from google.genai import types

        return LlmResponse(
            content=types.Content(
                role="model",
                parts=[types.Part.from_text(text=refusal_text)],
            )
        )
    except ImportError:
        return {
            "blocked": True,
            "reason_code": reason_code,
            "text": refusal_text,
        }


class GuardrailsPlugin(_AdkBasePlugin):
    """Dual-stage ADK security guardrail plugin (Cloud Model Armor + local policy checks)."""

    def __init__(
        self,
        settings: AppSettings | None = None,
        scrubber: PiiScrubber | None = None,
        logger: StructuredJsonLogger | None = None,
        model_armor_client: Any | None = None,
    ) -> None:
        """Initializes the GuardrailsPlugin."""
        super().__init__(name="waf_migration_guardrails_plugin")
        self.settings = settings or load_settings()
        self.scrubber = scrubber or PiiScrubber(
            project_id=self.settings.project_id,
            use_cloud_dlp=self.settings.cloud_dlp_enabled,
        )
        self.logger = logger or get_logger("waf_migration_agent.guardrails", scrubber=self.scrubber)
        self._model_armor_client = model_armor_client

    def _check_model_armor(self, prompt_text: str) -> tuple[bool, str]:
        """Invokes Google Cloud Model Armor when enabled, returning (is_safe, reason)."""
        if not self.settings.model_armor_enabled or not self.settings.project_id:
            return True, ""

        try:
            client = self._model_armor_client
            if client is None:
                from google.cloud import modelarmor_v1  # type: ignore[attr-defined]

                client = modelarmor_v1.ModelArmorClient()
                self._model_armor_client = client

            template_name = (
                f"projects/{self.settings.project_id}/locations/{self.settings.location}"
                "/templates/waf-migration-guardrail"
            )
            response = client.sanitize_user_prompt(
                request={
                    "name": template_name,
                    "user_prompt_data": {"text": prompt_text},
                }
            )
            match_state = str(
                getattr(
                    getattr(response, "sanitization_result", None),
                    "filter_match_state",
                    "NO_MATCH_FOUND",
                )
            )
            if "MATCH_FOUND" in match_state and "NO_MATCH_FOUND" not in match_state:
                return False, "Flagged by Google Cloud Model Armor safety template."
        except Exception as exc:
            self.logger.emit(
                "model_armor_fallback",
                level="warning",
                event_type="guardrail",
                error_type=type(exc).__name__,
            )
        return True, ""

    def inspect_prompt(self, prompt_text: str) -> tuple[bool, str, str]:
        """Evaluates a user prompt against local policy rules and Cloud Model Armor.

        Returns:
            Tuple of ``(is_safe, reason_code, detail)``.
        """
        for code, pattern in _BLOCKED_PROMPT_PATTERNS:
            if pattern.search(prompt_text):
                return (
                    False,
                    code,
                    "Prompt violates WAF migration security constitution or HITL boundaries.",
                )

        model_armor_ok, ma_reason = self._check_model_armor(prompt_text)
        if not model_armor_ok:
            return False, "MODEL_ARMOR_BLOCKED", ma_reason

        return True, "", ""

    async def before_model_callback(
        self,
        *,
        callback_context: Any,
        llm_request: Any,
    ) -> Any | None:
        """Intercepts model inputs before inference; returns a refusal response if blocked."""
        prompt_text = _extract_text_from_llm_request(llm_request)
        is_safe, reason_code, detail = self.inspect_prompt(prompt_text)

        if not is_safe:
            agent_name = getattr(callback_context, "agent_name", "unknown_agent")
            self.logger.emit(
                "guardrail_prompt_blocked",
                level="warning",
                event_type="guardrail",
                agent_name=agent_name,
                reason_code=reason_code,
            )
            return _build_refusal_response(reason_code, detail)

        return None

    async def after_model_callback(
        self,
        *,
        callback_context: Any,
        llm_response: Any,
    ) -> Any | None:
        """Scrubs sensitive entities from model outputs before returning them to the user."""
        content = getattr(llm_response, "content", None)
        parts = getattr(content, "parts", None) if content is not None else None
        if parts:
            for part in parts:
                text = getattr(part, "text", None)
                if isinstance(text, str):
                    part.text = self.scrubber.scrub_text(text)
            return llm_response

        if isinstance(llm_response, dict) and isinstance(llm_response.get("text"), str):
            llm_response["text"] = self.scrubber.scrub_text(llm_response["text"])
            return llm_response

        return None
