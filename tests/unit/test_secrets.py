"""Unit tests for SecretManagerLoader and AppSettings."""

from __future__ import annotations

import os
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from waf_migration_agent.config.secrets import SecretAccessError, SecretManagerLoader
from waf_migration_agent.config.settings import load_settings


class TestSecretManagerLoader(unittest.TestCase):
    """Verifies Secret Manager resolution, local fallback, and error hygiene."""

    def test_local_env_fallback_when_secret_manager_disabled(self) -> None:
        with patch.dict(
            os.environ,
            {
                "SECRET_MANAGER_ENABLED": "false",
                "TEST_SYNTHETIC_KEY": "synthetic-local-value",
            },
            clear=False,
        ):
            loader = SecretManagerLoader()
            value = loader.get_secret("my-secret", env_var="TEST_SYNTHETIC_KEY")
            self.assertEqual(value, "synthetic-local-value")

    def test_missing_required_local_secret_raises_clear_error(self) -> None:
        with patch.dict(os.environ, {"SECRET_MANAGER_ENABLED": "false"}, clear=False):
            os.environ.pop("MISSING_SYNTHETIC_VAR", None)
            loader = SecretManagerLoader()
            with self.assertRaises(SecretAccessError) as ctx:
                loader.get_secret("my-secret", env_var="MISSING_SYNTHETIC_VAR")
            self.assertIn("my-secret", str(ctx.exception))
            self.assertIn("SECRET_MANAGER_ENABLED=false", str(ctx.exception))

    def test_secret_manager_client_resolution(self) -> None:
        mock_client = MagicMock()
        mock_client.access_secret_version.return_value = SimpleNamespace(
            payload=SimpleNamespace(data=b"synthetic-sm-secret\n")
        )
        loader = SecretManagerLoader(
            project_id="synthetic-gcp-project",
            use_secret_manager=True,
            client=mock_client,
        )
        value = loader.get_secret("waf-migration-genai-api-key", version="1")
        self.assertEqual(value, "synthetic-sm-secret")
        mock_client.access_secret_version.assert_called_once_with(
            request={
                "name": (
                    "projects/synthetic-gcp-project/secrets/"
                    "waf-migration-genai-api-key/versions/1"
                )
            }
        )

    def test_secret_manager_requires_project_id(self) -> None:
        loader = SecretManagerLoader(project_id="", use_secret_manager=True)
        with self.assertRaises(SecretAccessError) as ctx:
            loader.get_secret("waf-migration-genai-api-key")
        self.assertIn("GOOGLE_CLOUD_PROJECT", str(ctx.exception))

    def test_secret_manager_failure_falls_back_to_default_when_optional(self) -> None:
        mock_client = MagicMock()
        mock_client.access_secret_version.side_effect = RuntimeError("permission denied")
        loader = SecretManagerLoader(
            project_id="synthetic-gcp-project",
            use_secret_manager=True,
            client=mock_client,
        )
        value = loader.get_secret(
            "optional-secret",
            required=False,
            default="fallback-db-url",
        )
        self.assertEqual(value, "fallback-db-url")

    def test_load_settings_uses_expected_defaults(self) -> None:
        with patch.dict(
            os.environ,
            {
                "SECRET_MANAGER_ENABLED": "false",
                "GOOGLE_CLOUD_PROJECT": "synthetic-gcp-project",
                "GOOGLE_CLOUD_LOCATION": "us-central1",
            },
            clear=False,
        ):
            settings = load_settings()
            self.assertEqual(settings.project_id, "synthetic-gcp-project")
            self.assertEqual(settings.model_flash, "gemini-2.5-flash")
            self.assertEqual(settings.model_pro, "gemini-2.5-pro")
            self.assertTrue(settings.session_db_url.startswith("sqlite+aiosqlite://"))


if __name__ == "__main__":
    unittest.main()
