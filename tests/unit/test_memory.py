"""Unit tests for persistent MigrationKnowledgeStore and AsyncMemoryConsolidator."""

from __future__ import annotations

import asyncio
import tempfile
import unittest
from pathlib import Path

from waf_migration_agent.memory.async_memory import (
    AsyncMemoryConsolidator,
    MemoryConsolidationJob,
)
from waf_migration_agent.memory.session_store import MigrationKnowledgeStore


class TestMigrationKnowledgeStore(unittest.TestCase):
    """Verifies durable SQLite persistence across store instances."""

    def test_persists_summaries_and_mappings_across_restarts(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_file = Path(tmpdir) / "waf_memory.db"

            store_a = MigrationKnowledgeStore(db_path=db_file)
            record_id = store_a.save_migration_summary(
                session_id="sess-001",
                web_acl_name="synthetic-ecommerce-edge-acl",
                summary="Migrated 6 rules; 1 Captcha rule flagged for reCAPTCHA Enterprise.",
                manual_review_count=1,
                metadata={"default_action": "allow"},
            )
            self.assertGreater(record_id, 0)

            store_a.upsert_rule_mapping(
                aws_identifier="AWSManagedRulesSQLiRuleSet",
                cloud_armor_expression="evaluatePreconfiguredWaf('sqli-v33-stable')",
                confidence="exact",
                notes="Verified in preview mode.",
            )

            # Open a fresh instance against the same SQLite file to verify persistence
            store_b = MigrationKnowledgeStore(db_path=db_file)
            summaries = store_b.get_session_summaries("sess-001")
            self.assertEqual(len(summaries), 1)
            self.assertEqual(summaries[0]["web_acl_name"], "synthetic-ecommerce-edge-acl")
            self.assertEqual(summaries[0]["manual_review_count"], 1)
            self.assertEqual(summaries[0]["metadata"]["default_action"], "allow")

            matches = store_b.search_mappings("sqli")
            self.assertEqual(len(matches), 1)
            self.assertEqual(matches[0]["aws_identifier"], "AWSManagedRulesSQLiRuleSet")


class TestAsyncMemoryConsolidator(unittest.IsolatedAsyncioTestCase):
    """Verifies non-blocking asyncio.create_task background memory consolidation."""

    async def test_schedule_consolidation_runs_in_background_and_persists(self) -> None:
        store = MigrationKnowledgeStore(db_path=":memory:")
        self.addCleanup(store.close)
        consolidator = AsyncMemoryConsolidator(store=store)

        job = MemoryConsolidationJob(
            session_id="sess-async-01",
            web_acl_name="synthetic-api-gateway-acl",
            turns=[
                "User uploaded AWS WAFv2 JSON with 4 rules.",
                "Translated SQLi and RateLimit rules to Cloud Armor CEL.",
                "Security critic approved preview-mode export.",
            ],
            manual_review_count=0,
            approved_mappings=[
                {
                    "aws_identifier": "CustomCheckoutRateLimit",
                    "cloud_armor_expression": "request.path.startsWith('/api/v1/checkout')",
                    "confidence": "exact",
                    "notes": "2000 req / 300s per IP.",
                }
            ],
        )

        task = consolidator.schedule_consolidation(job)
        self.assertIsInstance(task, asyncio.Task)

        results = await consolidator.drain()
        self.assertEqual(len(results), 1)
        self.assertEqual(consolidator.pending_count, 0)

        summaries = store.get_session_summaries("sess-async-01")
        self.assertEqual(len(summaries), 1)
        self.assertIn("Translated SQLi and RateLimit rules", summaries[0]["summary"])

        learned = store.search_mappings("CustomCheckoutRateLimit")
        self.assertEqual(len(learned), 1)
        self.assertEqual(learned[0]["confidence"], "exact")

    async def test_async_memory_plugin_after_agent_callback_persists_turns(self) -> None:
        from types import SimpleNamespace

        from waf_migration_agent.plugins.memory_plugin import AsyncMemoryPlugin

        store = MigrationKnowledgeStore(db_path=":memory:")
        self.addCleanup(store.close)
        plugin = AsyncMemoryPlugin(store=store)

        fake_event = SimpleNamespace(
            content=SimpleNamespace(
                parts=[SimpleNamespace(text="Migrated SQLi rule for owner@example.org.")]
            )
        )
        ctx = SimpleNamespace(
            session=SimpleNamespace(id="sess-plugin-01", events=[fake_event]),
            state={"web_acl_name": "synthetic-storefront-acl"},
        )
        await plugin.after_agent_callback(
            agent=SimpleNamespace(name="waf_migration_coordinator"),
            callback_context=ctx,
        )
        await plugin.consolidator.drain()

        summaries = store.get_session_summaries("sess-plugin-01")
        self.assertEqual(len(summaries), 1)
        self.assertEqual(summaries[0]["web_acl_name"], "synthetic-storefront-acl")
        self.assertIn("[REDACTED_EMAIL]", summaries[0]["summary"])
        self.assertNotIn("owner@example.org", summaries[0]["summary"])


if __name__ == "__main__":
    unittest.main()
