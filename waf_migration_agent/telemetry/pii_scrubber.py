"""PII and sensitive-data redaction pipeline backed by Cloud DLP with regex fallback.

Intercepts outbound structured logs, trace attributes, and persistent memory writes
to scrub sensitive entities (emails, phone numbers, AWS Account IDs in ARNs,
credentials/API keys, and non-documentation IPv4 addresses) before storage.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from waf_migration_agent.config.settings import AppSettings, load_settings

# RFC 5737 synthetic documentation IP ranges allowed in synthetic training fixtures
_RFC5737_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_AWS_ACCESS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_GCP_API_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")
_BEARER_TOKEN_RE = re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._~+/=-]{16,}\b")
_AWS_ARN_ACCOUNT_RE = re.compile(r"(arn:aws:[a-z0-9-]+:[a-z0-9-]*:)(\d{12})(:)")
_PHONE_RE = re.compile(r"(?<!\d)(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\d)")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _redact_non_doc_ip(match: re.Match[str]) -> str:
    """Redacts real IPv4 addresses while preserving RFC 5737 synthetic documentation IPs."""
    candidate = match.group(0)
    try:
        addr = ipaddress.ip_address(candidate)
    except ValueError:
        return candidate

    if any(addr in net for net in _RFC5737_NETWORKS):
        return candidate
    return "[REDACTED_IP]"


def _redact_aws_arn_account(match: re.Match[str]) -> str:
    """Redacts real 12-digit AWS Account IDs in ARNs while keeping synthetic 000000000000."""
    prefix, account_id, suffix = match.groups()
    if account_id == "000000000000":
        return match.group(0)
    return f"{prefix}[REDACTED_AWS_ACCOUNT]{suffix}"


class PiiScrubber:
    """Scrubs PII and secrets via Google Cloud DLP with a deterministic regex fallback."""

    def __init__(
        self,
        project_id: str | None = None,
        use_cloud_dlp: bool | None = None,
        dlp_client: Any | None = None,
    ) -> None:
        """Initializes the PII scrubber.

        Args:
            project_id: Optional GCP project ID for Cloud DLP requests.
            use_cloud_dlp: Explicit toggle for Cloud DLP API usage. Defaults to
                ``AppSettings.cloud_dlp_enabled``.
            dlp_client: Optional pre-configured ``DlpServiceClient`` for testing.
        """
        settings: AppSettings = load_settings()
        self.project_id = project_id if project_id is not None else settings.project_id
        self.use_cloud_dlp = (
            use_cloud_dlp if use_cloud_dlp is not None else settings.cloud_dlp_enabled
        )
        self._dlp_client = dlp_client

    def _get_dlp_client(self) -> Any:
        """Lazily constructs the Google Cloud DLP v2 client."""
        if self._dlp_client is None:
            from google.cloud import dlp_v2

            self._dlp_client = dlp_v2.DlpServiceClient()
        return self._dlp_client

    def _scrub_with_cloud_dlp(self, text: str) -> str:
        """Calls Google Cloud Sensitive Data Protection (DLP) deidentify_content."""
        client = self._get_dlp_client()
        parent = f"projects/{self.project_id}/locations/global"
        inspect_config = {
            "info_types": [
                {"name": "EMAIL_ADDRESS"},
                {"name": "PHONE_NUMBER"},
                {"name": "US_SOCIAL_SECURITY_NUMBER"},
                {"name": "GCP_API_KEY"},
                {"name": "AWS_CREDENTIALS"},
            ]
        }
        deidentify_config = {
            "info_type_transformations": {
                "transformations": [
                    {
                        "primitive_transformation": {
                            "replace_with_info_type_config": {}
                        }
                    }
                ]
            }
        }
        response = client.deidentify_content(
            request={
                "parent": parent,
                "inspect_config": inspect_config,
                "deidentify_config": deidentify_config,
                "item": {"value": text},
            }
        )
        return str(response.item.value)

    @staticmethod
    def _scrub_with_regex(text: str) -> str:
        """Applies deterministic local regex redaction for credentials and PII."""
        redacted = _AWS_ACCESS_KEY_RE.sub("[REDACTED_AWS_KEY]", text)
        redacted = _GCP_API_KEY_RE.sub("[REDACTED_GCP_API_KEY]", redacted)
        redacted = _BEARER_TOKEN_RE.sub(r"\1[REDACTED_TOKEN]", redacted)
        redacted = _AWS_ARN_ACCOUNT_RE.sub(_redact_aws_arn_account, redacted)
        redacted = _EMAIL_RE.sub("[REDACTED_EMAIL]", redacted)
        redacted = _SSN_RE.sub("[REDACTED_SSN]", redacted)
        redacted = _PHONE_RE.sub("[REDACTED_PHONE]", redacted)
        redacted = _IPV4_RE.sub(_redact_non_doc_ip, redacted)
        return redacted

    def scrub_text(self, text: str) -> str:
        """Redacts sensitive entities from a single string."""
        if not text:
            return text

        working = text
        if self.use_cloud_dlp and self.project_id:
            try:
                working = self._scrub_with_cloud_dlp(working)
            except Exception:
                # Fall back deterministically so redaction never silently drops
                pass

        return self._scrub_with_regex(working)

    def scrub_object(self, value: Any) -> Any:
        """Recursively redacts sensitive entities inside dicts, lists, and strings."""
        if isinstance(value, str):
            return self.scrub_text(value)
        if isinstance(value, dict):
            return {str(k): self.scrub_object(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self.scrub_object(item) for item in value]
        if isinstance(value, tuple):
            return [self.scrub_object(item) for item in value]
        return value
