variable "project_id" {
  description = "Target Google Cloud project ID for deploying the WAF Migration Agent."
  type        = string

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{4,28}[a-z0-9]$", var.project_id))
    error_message = "project_id must be a valid 6-30 character lowercase GCP project ID."
  }
}

variable "region" {
  description = "Google Cloud region for Cloud Run, Artifact Registry, and Vertex AI."
  type        = string
  default     = "us-central1"
}

variable "environment" {
  description = "Deployment environment label (dev, staging, prod)."
  type        = string
  default     = "dev"

  validation {
    condition     = contains(["dev", "staging", "prod"], var.environment)
    error_message = "environment must be one of: dev, staging, prod."
  }
}

variable "service_name" {
  description = "Name of the Cloud Run v2 service hosting the WAF Migration Agent."
  type        = string
  default     = "waf-migration-agent"
}

variable "container_image" {
  description = "Container image URI built from the root Dockerfile and pushed to Artifact Registry."
  type        = string
  default     = "us-docker.pkg.dev/cloudrun/container/hello"
}

variable "enable_cloud_dlp" {
  description = "Enable Google Cloud Sensitive Data Protection (DLP) API for runtime PII redaction."
  type        = bool
  default     = true
}

variable "enable_model_armor" {
  description = "Enable Google Cloud Model Armor guardrails plugin in the agent runtime."
  type        = bool
  default     = true
}

variable "labels" {
  description = "Common resource labels applied across provisioned Google Cloud resources."
  type        = map(string)
  default = {
    app        = "waf-migration-agent"
    managed_by = "terraform"
  }
}
