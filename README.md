# WAF Migration Agent (AWS WAFv2 to Google Cloud Armor)

A multi-agent **Google Agent Development Kit (`google-adk`)** reference implementation that assists cloud engineers in migrating **AWS WAFv2 Web ACL** rules to **Google Cloud Armor** security policies and Terraform HCL.

> **Synthetic Example Notice:** This repository is a strictly synthetic training and reference project. All sample AWS WAFv2 configurations, IP addresses (RFC 5737 documentation ranges), and test datasets are fictional. Do not commit real credentials, customer policies, or proprietary configurations.

## Phase 1 Foundation Status

This initial foundation establishes:
- **Root ADK package layout** (`waf_migration_agent/`) with `pyproject.toml`, `Dockerfile`, and `Makefile`.
- **Secure Secret Management** (`waf_migration_agent/config/secrets.py`) using Google Cloud Secret Manager with local environment variable fallback and zero hardcoded keys.
- **Infrastructure as Code** (`terraform/`) provisioning GCP APIs, a least-privilege Cloud Run runtime service account, Artifact Registry, Secret Manager secrets, a Cloud Run v2 service, and a preview-mode Cloud Armor baseline policy.

## Quickstart

### 1. Local Environment Setup

```bash
cp .env.example .env
python3 -m venv .venv
source .venv/bin/activate
make install
```

### 2. Validate Infrastructure as Code

```bash
make tf-validate
```

### 3. Deploy via Terraform or ADK CLI

- **Terraform:** Copy `terraform/terraform.tfvars.example` to `terraform/terraform.tfvars`, populate your synthetic sandbox project ID, and run `terraform -chdir=terraform plan`.
- **ADK CLI / Agent Starter Pack:** Use `make deploy-adk` (wrapping `adk deploy cloud_run`) or scaffold additional enterprise deployment templates with `agent-starter-pack`.

## Upcoming Phases

- **Phase 2:** AWS WAFv2 JSON parser, Cloud Armor mapping lookup, CEL validator, and HITL-gated Terraform exporter tools.
- **Phase 3:** Multi-agent ADK `App` (`Coordinator`, `Parser`, `Translator`, `Security Critic`), Flash/Pro model routing, `EventsCompactionConfig`, `DatabaseSessionService`, and async memory consolidation.
- **Phase 4:** ADK `BasePlugin` guardrails (Cloud Model Armor), structured JSON `intent`/`outcome` logging, OpenTelemetry tracing, and Cloud DLP PII redaction.
- **Phase 5:** ADK `AgentEvaluator` golden dataset, full `pytest` suite, and GitHub Actions CI/CD.
