# WAF Migration Agent (AWS WAFv2 → Google Cloud Armor)

A production-structured, multi-agent **Google Agent Development Kit (`google-adk`)** reference implementation that helps cloud engineers migrate **AWS WAFv2 Web ACL** configurations to **Google Cloud Armor** security policies and Terraform HCL.

> **Synthetic Example Notice:** This repository is a strictly synthetic training and reference project. All sample AWS WAFv2 configurations, IP addresses (RFC 5737 documentation ranges), ARNs (`000000000000`), and evaluation cases are fictional. No real customer data, internal URLs, or credentials are included.

## Architecture

```mermaid
flowchart LR
    U["User / Migration Engineer"] --> GP["GuardrailsPlugin (Model Armor + Policy Checks)"]
    GP --> COORD["waf_migration_coordinator (gemini-3.5-flash-lite)"]
    COORD --> PARSER["aws_waf_parser_agent (gemini-3.5-flash-lite)"]
    COORD --> TRANS["cloud_armor_translator_agent (gemini-4-neon)"]
    TRANS --> CRITIC["security_critic_agent (gemini-4-neon)"]
    CRITIC --> HITL["HITL Gate (tool_context.request_confirmation)"]
    HITL --> EXPORT["google_compute_security_policy HCL"]
    COORD -.-> TP["TelemetryPlugin (JSON Intent/Outcome + OpenTelemetry + Cloud DLP)"]
    COORD -.-> MEM["DatabaseSessionService + AsyncMemoryConsolidator + EventsCompactionConfig"]
```

## Key Capabilities

- **Multi-Agent ADK Orchestration:** Coordinator (`gemini-3.5-flash-lite`), AWS WAFv2 Parser (`gemini-3.5-flash-lite`), Cloud Armor CEL Translator (`gemini-4-neon`), and Security Critic (`gemini-4-neon`).
- **Deterministic Validation & HITL Safety:** Pydantic v2 tool schemas, static Cloud Armor CEL and priority validation, and native ADK `tool_context.request_confirmation()` approval gates before exporting live-blocking or lossy policies.
- **Enterprise AgentOps Controls:** ADK `EventsCompactionConfig`, `DatabaseSessionService`, async background memory consolidation, Cloud Model Armor guardrails, structured JSON intent/outcome logging, OpenTelemetry tracing, Cloud DLP PII scrubbing, Terraform IaC, and a 16-case golden evaluation suite.

For the full breakdown of engineering controls, operational guardrails, and module mappings, see [`GOVERNANCE.md`](GOVERNANCE.md).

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
