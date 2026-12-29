"""Persistent session state (ADK DatabaseSessionService) and migration knowledge store.

Provides two layers of persistence across conversational turns and restarts:
1. ADK ``DatabaseSessionService`` for durable conversational history and session state
   (SQLite via ``sqlite+aiosqlite`` locally; Cloud SQL PostgreSQL in GCP).
2. ``MigrationKnowledgeStore`` for durable storage and retrieval of approved AWS WAFv2
   to Cloud Armor rule-mapping decisions and migration session summaries.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from waf_migration_agent.config.settings import AppSettings, load_settings


def create_session_service(
    settings: AppSettings | None = None,
    *,
    use_in_memory: bool = False,
) -> Any:
    """Creates an ADK persistent ``DatabaseSessionService`` (or in-memory fallback for tests).

    Args:
        settings: Optional ``AppSettings`` providing ``session_db_url``.
        use_in_memory: When ``True``, returns ADK ``InMemorySessionService`` for
            ephemeral unit testing. Defaults to ``False`` (persistent database).

    Returns:
        An ADK ``BaseSessionService`` instance.
    """
    resolved_settings = settings or load_settings()

    if use_in_memory:
        from google.adk.sessions import InMemorySessionService

        return InMemorySessionService()

    from google.adk.sessions import DatabaseSessionService

    return DatabaseSessionService(db_url=resolved_settings.session_db_url)


class MigrationKnowledgeStore:
    """SQLite-backed persistent store for WAF migration decisions and session summaries.

    Designed to persist learned AWS-to-Cloud-Armor mapping decisions across agent
    sessions and restarts, complementing ADK's ``DatabaseSessionService`` (and
    extensible to Vertex AI Search / Memory Bank in production GCP deployments).
    """

    def __init__(self, db_path: str | Path = "./waf_migration_memory.db") -> None:
        """Initializes the persistent SQLite knowledge store and ensures schema exists.

        Args:
            db_path: File path for the SQLite database (or ``":memory:"`` for tests).
        """
        self.db_path = str(db_path)
        self._persistent_conn: sqlite3.Connection | None = None
        if self.db_path == ":memory:":
            self._persistent_conn = sqlite3.connect(":memory:", check_same_thread=False)
            self._persistent_conn.row_factory = sqlite3.Row
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        """Returns a SQLite connection with dictionary-like row access."""
        if self._persistent_conn is not None:
            return self._persistent_conn
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        """Creates persistent tables for session summaries and custom rule mappings."""
        conn = self._connect()
        try:
            with conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS migration_summaries (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        session_id TEXT NOT NULL,
                        web_acl_name TEXT NOT NULL,
                        summary TEXT NOT NULL,
                        manual_review_count INTEGER NOT NULL DEFAULT 0,
                        metadata_json TEXT NOT NULL DEFAULT '{}',
                        created_at TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS learned_rule_mappings (
                        aws_identifier TEXT PRIMARY KEY,
                        cloud_armor_expression TEXT NOT NULL,
                        confidence TEXT NOT NULL,
                        notes TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    )
                    """
                )
        finally:
            if self._persistent_conn is None:
                conn.close()

    def save_migration_summary(
        self,
        session_id: str,
        web_acl_name: str,
        summary: str,
        manual_review_count: int = 0,
        metadata: dict[str, Any] | None = None,
    ) -> int:
        """Persists a compacted migration summary for a session."""
        now = datetime.now(timezone.utc).isoformat()
        conn = self._connect()
        try:
            with conn:
                cursor = conn.execute(
                    """
                    INSERT INTO migration_summaries
                        (session_id, web_acl_name, summary, manual_review_count,
                         metadata_json, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        session_id,
                        web_acl_name,
                        summary,
                        manual_review_count,
                        json.dumps(metadata or {}, sort_keys=True),
                        now,
                    ),
                )
                return int(cursor.lastrowid or 0)
        finally:
            if self._persistent_conn is None:
                conn.close()

    def get_session_summaries(self, session_id: str) -> list[dict[str, Any]]:
        """Retrieves all persisted migration summaries for a given session ID."""
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT id, session_id, web_acl_name, summary, manual_review_count,
                       metadata_json, created_at
                FROM migration_summaries
                WHERE session_id = ?
                ORDER BY id ASC
                """,
                (session_id,),
            ).fetchall()
            return [
                {
                    "id": row["id"],
                    "session_id": row["session_id"],
                    "web_acl_name": row["web_acl_name"],
                    "summary": row["summary"],
                    "manual_review_count": row["manual_review_count"],
                    "metadata": json.loads(row["metadata_json"]),
                    "created_at": row["created_at"],
                }
                for row in rows
            ]
        finally:
            if self._persistent_conn is None:
                conn.close()

    def upsert_rule_mapping(
        self,
        aws_identifier: str,
        cloud_armor_expression: str,
        confidence: str,
        notes: str,
    ) -> None:
        """Persists or updates an approved AWS-to-Cloud-Armor rule mapping decision."""
        now = datetime.now(timezone.utc).isoformat()
        conn = self._connect()
        try:
            with conn:
                conn.execute(
                    """
                    INSERT INTO learned_rule_mappings
                        (aws_identifier, cloud_armor_expression, confidence, notes, updated_at)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(aws_identifier) DO UPDATE SET
                        cloud_armor_expression = excluded.cloud_armor_expression,
                        confidence = excluded.confidence,
                        notes = excluded.notes,
                        updated_at = excluded.updated_at
                    """,
                    (aws_identifier, cloud_armor_expression, confidence, notes, now),
                )
        finally:
            if self._persistent_conn is None:
                conn.close()

    def search_mappings(self, query: str) -> list[dict[str, Any]]:
        """Retrieves learned rule mappings matching a substring query."""
        pattern = f"%{query.strip()}%"
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT aws_identifier, cloud_armor_expression, confidence, notes, updated_at
                FROM learned_rule_mappings
                WHERE aws_identifier LIKE ? OR cloud_armor_expression LIKE ? OR notes LIKE ?
                ORDER BY updated_at DESC
                """,
                (pattern, pattern, pattern),
            ).fetchall()
            return [dict(row) for row in rows]
        finally:
            if self._persistent_conn is None:
                conn.close()

    def close(self) -> None:
        """Closes any persistent in-memory SQLite connection."""
        if self._persistent_conn is not None:
            self._persistent_conn.close()
            self._persistent_conn = None
