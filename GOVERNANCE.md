# AgentOps Architecture & Operational Governance

This document defines the engineering standards, safety controls, observability contracts, and operational guardrails enforced across the **WAF Migration Agent** (`waf_migration_agent`).

## 1. Tool Contracts & Interface Design

All agent-callable tools are implemented as strongly-typed, self-describing interfaces designed to minimize hallucination risk and prevent raw exceptions from interrupting reasoning loops.

| Control | Engineering Standard | Implementation |
| :--- | :--- | :--- |
| **Tool Documentation** | Every tool function provides Google-style docstrings describing intent, parameter semantics, return structure, and failure modes. | `waf_migration_agent/tools/` |
| **Unambiguous Naming** | Tool names map 1:1 to discrete WAF migration operations rather than generic CRUD verbs. | `parse_aws_wafv2_web_acl_json`, `lookup_cloud_armor_rule_mapping`, `validate_cloud_armor_cel_expression`, `export_cloud_armor_terraform_policy` |
| **Strict Schema Validation** | Inputs and outputs are validated against Pydantic v2 models (`ConfigDict(extra="forbid")`) with field-level bounds. | `waf_migration_agent/tools/schemas.py` |
| **Guided Error Recovery** | Tools never emit unhandled stack traces; failures return a structured `ToolExecutionResult` with `error_code` and actionable `recovery_guidance`. | `waf_migration_agent/tools/aws_waf_tools.py`, `cloud_armor_tools.py`, `export_tools.py` |

## 2. Context & Memory Governance

Long-running WAF migrations require bounded context windows, durable cross-session state, and non-blocking background memory updates.

| Control | Engineering Standard | Implementation |
| :--- | :--- | :--- |
| **Agent Constitution** | Formal system instructions establish persona, preview-first Cloud Armor cutover policy, quota boundaries, and refusal rules. | `waf_migration_agent/prompts/constitution.py` |
| **Context Compaction** | Sliding-window session compaction condenses older turns non-destructively via ADK `EventsCompactionConfig` and `LlmEventSummarizer`. | `waf_migration_agent/agent.py` |
| **Persistent Session State** | Conversational history persists via ADK `DatabaseSessionService` (`sqlite+aiosqlite` locally, Cloud SQL PostgreSQL in GCP) alongside a durable `MigrationKnowledgeStore`. | `waf_migration_agent/memory/session_store.py` |
| **Asynchronous Consolidation** | Turn summarization and learned rule-mapping persistence execute off the hot path via `asyncio.create_task` through `AsyncMemoryPlugin`. | `waf_migration_agent/memory/async_memory.py`, `waf_migration_agent/plugins/memory_plugin.py` |

## 3. Orchestration, Safety & Human-in-the-Loop Controls

Complex WAF migrations are decomposed across specialized agents with explicit model routing, preventive guardrails, and mandatory human confirmation before risky exports.

| Control | Engineering Standard | Implementation |
| :--- | :--- | :--- |
| **Multi-Agent Decomposition** | Coordinator / Worker / Critic topology separates parsing, CEL translation, and independent security review. | `waf_migration_agent/agent.py`, `waf_migration_agent/agents/` |
| **Strategic Model Routing** | Routine triage, parsing, and summarization route to `gemini-3.5-flash-lite`; CEL synthesis and security critique route to `gemini-4-neon`. | `waf_migration_agent/agents/router.py` |
| **Preventive Guardrails & Self-Eval** | ADK `BasePlugin` hooks integrate Google Cloud Model Armor (with deterministic local policy checks), complemented by `security_critic_agent` self-evaluation. | `waf_migration_agent/plugins/guardrails_plugin.py`, `waf_migration_agent/agents/critic_agent.py` |
| **Human-in-the-Loop (HITL) Gates** | High-stakes Terraform exports (`preview_mode=False`, `default_action="deny(403)"`, or `approximate`/`manual_review` rules) halt via ADK `tool_context.request_confirmation()`. | `waf_migration_agent/tools/export_tools.py` |

## 4. Observability, Tracing & Privacy

Every agent turn and tool invocation emits structured, trace-correlated telemetry scrubbed of sensitive entities prior to logging or persistence.

| Control | Engineering Standard | Implementation |
| :--- | :--- | :--- |
| **Structured JSON Logging** | Machine-readable JSON logs capture timestamps, agent names, session IDs, trace IDs, and latencies via `structlog`. | `waf_migration_agent/telemetry/logging_config.py` |
| **Intent vs. Outcome Auditing** | ADK `BasePlugin` hooks emit paired pre-execution (`event_type="intent"`) and post-execution (`event_type="outcome"`) audit records for every tool call. | `waf_migration_agent/plugins/telemetry_plugin.py` |
| **Distributed Tracing** | OpenTelemetry `TracerProvider` exports spans to Google Cloud Trace (`CloudTraceSpanExporter`) or local console/OTLP sinks. | `waf_migration_agent/telemetry/tracing.py` |
| **PII & Secret Redaction** | Google Cloud Sensitive Data Protection (Cloud DLP) with deterministic regex fallback redacts emails, credentials, real AWS Account IDs, and non-documentation IPs before logging and memory storage. | `waf_migration_agent/telemetry/pii_scrubber.py` |

## 5. Infrastructure, Secrets & Continuous Verification

All cloud dependencies, credentials, and regression gates are codified and verified automatically prior to merge.

| Control | Engineering Standard | Implementation |
| :--- | :--- | :--- |
| **Automated Evaluation Suite** | 16-case golden regression dataset executed deterministically in CI and natively via ADK `AgentEvaluator` when live credentials are enabled. | `tests/eval_suite/waf_migration.evalset.json`, `tests/eval_suite/test_agent_eval.py` |
| **Infrastructure as Code** | Terraform provisions required GCP APIs, least-privilege service accounts, Secret Manager containers, Artifact Registry, Cloud Run v2, and a preview-mode Cloud Armor baseline policy, paired with `adk deploy` helpers. | `terraform/`, `Makefile` |
| **Secure Secret Management** | Zero hardcoded credentials; runtime secrets load dynamically from Google Cloud Secret Manager with local `.env` fallback. | `waf_migration_agent/config/secrets.py`, `.env.example` |
| **Pre-Commit & CI Gates** | Local `pre-commit` hooks and GitHub Actions enforce `ruff`, strict `mypy`, `pytest`, `terraform fmt`/`validate`, and secret hygiene on every change. | `.pre-commit-config.yaml`, `.github/workflows/ci.yml` |
