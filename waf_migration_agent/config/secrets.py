"""Runtime secret injection via Google Cloud Secret Manager with local env fallback.

Never hardcode API keys, database URLs, or service credentials in source code.
In production GCP environments (Cloud Run / Vertex AI Agent Engine), secrets are
resolved dynamically from Google Cloud Secret Manager. For local development and
offline CI tests, set ``SECRET_MANAGER_ENABLED=false`` to resolve values from
environment variables instead.
"""

from __future__ import annotations

import os
from functools import lru_cache
from typing import Any


class SecretAccessError(RuntimeError):
    """Raised when a required secret cannot be resolved without leaking secret values."""


class SecretManagerLoader:
    """Loads secrets from Google Cloud Secret Manager with environment fallback.

    Attributes:
        project_id: Google Cloud project ID hosting Secret Manager secrets.
        use_secret_manager: Whether to query Secret Manager before env fallback.
    """

    def __init__(
        self,
        project_id: str | None = None,
        use_secret_manager: bool | None = None,
        client: Any | None = None,
    ) -> None:
        """Initializes the secret loader.

        Args:
            project_id: Optional GCP project ID. Defaults to ``GOOGLE_CLOUD_PROJECT``.
            use_secret_manager: Explicit toggle for Secret Manager lookups.
                Defaults to reading ``SECRET_MANAGER_ENABLED`` (``"true"``/``"1"``).
            client: Optional pre-configured ``SecretManagerServiceClient`` for testing.
        """
        self.project_id = project_id or os.getenv("GOOGLE_CLOUD_PROJECT", "")
        if use_secret_manager is None:
            env_toggle = os.getenv("SECRET_MANAGER_ENABLED", "false").strip().lower()
            self.use_secret_manager = env_toggle in {"true", "1", "yes"}
        else:
            self.use_secret_manager = use_secret_manager
        self._client = client

    def _get_client(self) -> Any:
        """Lazily instantiates the Google Cloud Secret Manager client."""
        if self._client is None:
            try:
                from google.cloud import secretmanager
            except ImportError as exc:
                raise SecretAccessError(
                    "google-cloud-secret-manager is not installed. Install project "
                    "dependencies or set SECRET_MANAGER_ENABLED=false for local dev."
                ) from exc
            self._client = secretmanager.SecretManagerServiceClient()
        return self._client

    def get_secret(
        self,
        secret_id: str,
        env_var: str | None = None,
        version: str = "latest",
        required: bool = True,
        default: str | None = None,
    ) -> str | None:
        """Retrieves a secret value from Secret Manager or local environment.

        Args:
            secret_id: The Secret Manager secret name (without project prefix).
            env_var: Optional local environment variable name to check when
                Secret Manager is disabled or as a local override.
            version: Secret Manager version alias or number (defaults to ``"latest"``).
            required: If True, raises ``SecretAccessError`` when the secret cannot
                be resolved.
            default: Optional fallback value when ``required`` is False.

        Returns:
            The resolved secret string, or ``default`` / ``None`` if optional and unset.

        Raises:
            SecretAccessError: If ``required`` is True and resolution fails.
        """
        if not self.use_secret_manager:
            if env_var:
                local_value = os.getenv(env_var)
                if local_value:
                    return local_value
            if required:
                raise SecretAccessError(
                    f"Secret '{secret_id}' not found in local environment "
                    f"(expected env var '{env_var or secret_id}' with "
                    "SECRET_MANAGER_ENABLED=false)."
                )
            return default

        if not self.project_id:
            raise SecretAccessError(
                f"Cannot fetch secret '{secret_id}' from Secret Manager: "
                "GOOGLE_CLOUD_PROJECT is not configured."
            )

        resource_name = (
            f"projects/{self.project_id}/secrets/{secret_id}/versions/{version}"
        )
        try:
            client = self._get_client()
            response = client.access_secret_version(request={"name": resource_name})
            payload: str = response.payload.data.decode("utf-8").strip()
            if not payload and required:
                raise SecretAccessError(
                    f"Secret '{secret_id}' version '{version}' resolved to an empty payload."
                )
            return payload or default
        except SecretAccessError:
            raise
        except Exception as exc:
            # Never include raw exception payloads that might echo sensitive metadata.
            if env_var and os.getenv(env_var):
                return os.getenv(env_var)
            if not required:
                return default
            raise SecretAccessError(
                f"Failed to access secret '{secret_id}' in project '{self.project_id}' "
                f"({type(exc).__name__}). Verify Secret Manager IAM permissions "
                "(roles/secretmanager.secretAccessor) or set SECRET_MANAGER_ENABLED=false."
            ) from exc


@lru_cache(maxsize=1)
def _default_loader() -> SecretManagerLoader:
    """Returns a cached default SecretManagerLoader instance."""
    return SecretManagerLoader()


def get_secret(
    secret_id: str,
    env_var: str | None = None,
    version: str = "latest",
    required: bool = True,
    default: str | None = None,
) -> str | None:
    """Convenience wrapper around the default ``SecretManagerLoader``."""
    return _default_loader().get_secret(
        secret_id=secret_id,
        env_var=env_var,
        version=version,
        required=required,
        default=default,
    )
