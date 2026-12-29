locals {
  common_labels = merge(var.labels, {
    environment = var.environment
  })

  required_apis = toset([
    "aiplatform.googleapis.com",
    "artifactregistry.googleapis.com",
    "cloudtrace.googleapis.com",
    "compute.googleapis.com",
    "dlp.googleapis.com",
    "logging.googleapis.com",
    "run.googleapis.com",
    "secretmanager.googleapis.com",
  ])

  runtime_project_roles = toset([
    "roles/aiplatform.user",
    "roles/cloudtrace.agent",
    "roles/dlp.user",
    "roles/logging.logWriter",
  ])
}

# Enable required Google Cloud APIs
resource "google_project_service" "required" {
  for_each = local.required_apis

  project            = var.project_id
  service            = each.value
  disable_on_destroy = false
}

# Least-privilege dedicated runtime Service Account for Cloud Run
resource "google_service_account" "agent_runtime" {
  project      = var.project_id
  account_id   = "${var.service_name}-sa"
  display_name = "WAF Migration Agent Runtime Service Account"
  description  = "Dedicated least-privilege identity for the WAF Migration Agent Cloud Run service."

  depends_on = [google_project_service.required]
}

# Non-authoritative project-level IAM bindings
resource "google_project_iam_member" "agent_runtime_roles" {
  for_each = local.runtime_project_roles

  project = var.project_id
  role    = each.value
  member  = "serviceAccount:${google_service_account.agent_runtime.email}"
}

# Artifact Registry repository for agent container images
resource "google_artifact_registry_repository" "agent_images" {
  project       = var.project_id
  location      = var.region
  repository_id = var.service_name
  description   = "Container images for the WAF Migration Agent."
  format        = "DOCKER"
  labels        = local.common_labels

  depends_on = [google_project_service.required]
}

# Secret Manager secret containers (secret versions are populated out-of-band; never hardcoded in IaC)
resource "google_secret_manager_secret" "genai_api_key" {
  project   = var.project_id
  secret_id = "${var.service_name}-genai-api-key"
  labels    = local.common_labels

  replication {
    auto {}
  }

  depends_on = [google_project_service.required]
}

resource "google_secret_manager_secret" "session_db_url" {
  project   = var.project_id
  secret_id = "${var.service_name}-session-db-url"
  labels    = local.common_labels

  replication {
    auto {}
  }

  depends_on = [google_project_service.required]
}

# Secret-scoped least-privilege IAM bindings (rather than project-wide secretAccessor)
resource "google_secret_manager_secret_iam_member" "genai_api_key_accessor" {
  project   = var.project_id
  secret_id = google_secret_manager_secret.genai_api_key.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.agent_runtime.email}"
}

resource "google_secret_manager_secret_iam_member" "session_db_url_accessor" {
  project   = var.project_id
  secret_id = google_secret_manager_secret.session_db_url.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.agent_runtime.email}"
}

# Cloud Run v2 Service hosting the ADK API server
resource "google_cloud_run_v2_service" "waf_migration_agent" {
  project  = var.project_id
  name     = var.service_name
  location = var.region
  ingress  = "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"
  labels   = local.common_labels

  template {
    service_account = google_service_account.agent_runtime.email

    scaling {
      min_instance_count = 0
      max_instance_count = 5
    }

    containers {
      image = var.container_image

      ports {
        container_port = 8080
      }

      env {
        name  = "GOOGLE_CLOUD_PROJECT"
        value = var.project_id
      }

      env {
        name  = "GOOGLE_CLOUD_LOCATION"
        value = var.region
      }

      env {
        name  = "GOOGLE_GENAI_USE_VERTEXAI"
        value = "true"
      }

      env {
        name  = "SECRET_MANAGER_ENABLED"
        value = "true"
      }

      env {
        name  = "SECRET_NAME_GENAI_API_KEY"
        value = google_secret_manager_secret.genai_api_key.secret_id
      }

      env {
        name  = "SECRET_NAME_SESSION_DB_URL"
        value = google_secret_manager_secret.session_db_url.secret_id
      }

      env {
        name  = "CLOUD_TRACE_ENABLED"
        value = "true"
      }

      env {
        name  = "CLOUD_DLP_ENABLED"
        value = tostring(var.enable_cloud_dlp)
      }

      env {
        name  = "MODEL_ARMOR_ENABLED"
        value = tostring(var.enable_model_armor)
      }

      resources {
        limits = {
          cpu    = "2"
          memory = "2Gi"
        }
      }
    }
  }

  depends_on = [
    google_project_iam_member.agent_runtime_roles,
    google_secret_manager_secret_iam_member.genai_api_key_accessor,
    google_secret_manager_secret_iam_member.session_db_url_accessor,
  ]
}

# Synthetic baseline Cloud Armor security policy in preview mode (illustrating migration target)
resource "google_compute_security_policy" "baseline_preview" {
  project     = var.project_id
  name        = "${var.service_name}-baseline-preview"
  description = "Synthetic preview-mode Cloud Armor baseline policy for WAF migration testing."

  rule {
    action      = "deny(403)"
    priority    = 1000
    preview     = true
    description = "OWASP SQLi preconfigured WAF rule in preview mode."

    match {
      expr {
        expression = "evaluatePreconfiguredWaf('sqli-v33-stable')"
      }
    }
  }

  rule {
    action      = "allow"
    priority    = 2147483647
    description = "Default allow rule during initial migration observation window."

    match {
      versioned_expr = "SRC_IPS_V1"
      config {
        src_ip_ranges = ["*"]
      }
    }
  }

  depends_on = [google_project_service.required]
}
