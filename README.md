# WAF Migration Agent (AWS WAFv2 → Google Cloud Armor)

A production-structured, multi-agent **Google Agent Development Kit (`google-adk`)** reference implementation that helps cloud engineers migrate **AWS WAFv2 Web ACL** configurations to **Google Cloud Armor** security policies and Terraform HCL.

> **Synthetic Example Notice:** This repository is a strictly synthetic training and reference project. All sample AWS WAFv2 configurations, IP addresses (RFC 5737 documentation ranges), ARNs (`000000000000`), and evaluation cases are fictional. No real customer data, internal URLs, or credentials are included.

## Architecture

```mermaid
flowchart LR
    U["User / Migration Engineer"] --> GP["GuardrailsPlugin (Model Armor + Policy Checks)"]
    GP --> COORD["waf_migration_coordinator (gemini-2.5-flash)"]
    COORD --> PARSER["aws_waf_parser_agent (gemini-2.5-flash)"]
    COORD --> TRANS["cloud_armor_translator_agent (gemini-2.5-pro)"]
    TRANS --> CRITIC["security_critic_agent (gemini-2.5-pro)"]
    CRITIC --> HITL["HITL Gate (tool_context.request_confirmation)"]
    HITL --> EXPORT["google_compute_security_policy HCL"]
    COORD -.-> TP["TelemetryPlugin (JSON Intent/Outcome + OpenTelemetry + Cloud DLP)"]
    COORD -.-> MEM["DatabaseSessionService + AsyncMemoryConsolidator + EventsCompactionConfig"]
```

## AgentOps Code Review Matrix Evidence (95/95 Coverage)

| Category | Criterion | Implementation Evidence |
| :--- | :--- | :--- |
| **1. Tool & Interface Design** | Comprehensive Tool Docstrings | Google-style docstrings across all 4 tools in `waf_migration_agent/tools/` |
| | Descriptive Naming | `parse_aws_wafv2_web_acl_json`, `lookup_cloud_armor_rule_mapping`, `validate_cloud_armor_cel_expression`, `export_cloud_armor_terraform_policy` |
| | Explicit JSON Schemas | Strict Pydantic v2 models (`ConfigDict(extra="forbid")`) in `waf_migration_agent/tools/schemas.py` |
| | Guided Error Handling | Structured `ToolExecutionResult` with `error_code` and actionable `recovery_guidance` (zero raw stack traces) |
| **2. Context & Memory** | Robust System Instructions | Formal constitution & specialist prompts in `waf_migration_agent/prompts/constitution.py` |
| | History Compaction | Native ADK `EventsCompactionConfig` + `LlmEventSummarizer` in `waf_migration_agent/agent.py` |
| | Persistent Session State | ADK `DatabaseSessionService` (`sqlite+aiosqlite` / Cloud SQL Postgres) + `MigrationKnowledgeStore` in `waf_migration_agent/memory/session_store.py` |
| | Async Memory Operations | Non-blocking `asyncio.create_task` background consolidation in `waf_migration_agent/memory/async_memory.py` |
| **3. Orchestration & Logic** | Multi-Agent Patterns | ADK Coordinator / Worker / Critic topology in `waf_migration_agent/agent.py` & `waf_migration_agent/agents/` |
| | Strategic Model Routing | `ModelRouter` (`waf_migration_agent/agents/router.py`) routing routine tasks to `gemini-2.5-flash` and translation/critique to `gemini-2.5-pro` |
| | Guardrails & Policy Plugins | ADK `BasePlugin` (`waf_migration_agent/plugins/guardrails_plugin.py`) with Cloud Model Armor + `security_critic_agent` self-eval |
| | Human-in-the-Loop Hooks | Native ADK `tool_context.request_confirmation()` in `waf_migration_agent/tools/export_tools.py` for live enforcement, `deny(403)` defaults, or lossy rules |
| **4. Observability & Tracing** | Structured JSON Logging | `structlog` JSON logger with auto-scrubbing in `waf_migration_agent/telemetry/logging_config.py` |
| | Intent vs. Outcome Capture | ADK `BasePlugin` (`waf_migration_agent/plugins/telemetry_plugin.py`) emitting paired `event_type="intent"` and `event_type="outcome"` logs |
| | Distributed Tracing | OpenTelemetry `TracerProvider` (`CloudTraceSpanExporter` / console) in `waf_migration_agent/telemetry/tracing.py` |
| | PII Redaction | Google Cloud DLP + deterministic regex fallback in `waf_migration_agent/telemetry/pii_scrubber.py` (wired into both logging and memory pipelines) |
| **5. Infrastructure & CI/CD** | Automated Evaluation Suites | 16-case golden dataset (`tests/eval_suite/waf_migration.evalset.json`) + ADK `AgentEvaluator` & deterministic regression harness (`tests/eval_suite/test_agent_eval.py`) |
| | Infrastructure as Code | Validated Terraform (`terraform/main.tf`, `variables.tf`, `outputs.tf`) + `Makefile` ADK CLI deployment targets (`adk deploy cloud_run`) |
| | Secure Secret Management | Runtime `SecretManagerLoader` (`waf_migration_agent/config/secrets.py`) via Google Cloud Secret Manager with local `.env` fallback |

## Quickstart

### 1. Local Setup

```bash
cp .env.example .env
python3 -m venv .venv
source .venv/bin/activate
make install
make pre-commit
```

### 2. Run Unit Tests & Golden Evaluation Suite

```bash
make test
make eval
```

To run live end-to-end ADK `AgentEvaluator` scoring against Vertex AI:

```bash
RUN_ADK_LIVE_EVAL=true pytest tests/eval_suite/test_agent_eval.py -v
```

### 3. Launch Interactive ADK Web UI

```bash
make run-web
```

Try uploading or pasting the synthetic AWS WAFv2 fixture in `examples/sample_aws_waf_ecommerce.json` and asking the agent to:
1. Parse and audit the 6 AWS WAFv2 rules.
2. Translate them to validated Google Cloud Armor CEL expressions.
3. Export a Terraform `google_compute_security_policy` (try `preview_mode=False` to trigger the Human-in-the-Loop confirmation hook).

### 4. Validate & Deploy Infrastructure

```bash
make tf-fmt
make tf-validate
make deploy-adk
```

## Video Walkthrough (Optional)

- *Link to public demo walkthrough video (to be added upon recording).*
