output "service_url" {
  description = "URL of the deployed Cloud Run v2 WAF Migration Agent service."
  value       = google_cloud_run_v2_service.waf_migration_agent.uri
}

output "service_account_email" {
  description = "Email of the dedicated least-privilege runtime service account."
  value       = google_service_account.agent_runtime.email
}

output "artifact_registry_repository" {
  description = "Full resource ID of the Artifact Registry Docker repository."
  value       = google_artifact_registry_repository.agent_images.id
}

output "secret_ids" {
  description = "Secret Manager secret IDs provisioned for runtime injection."
  value = {
    genai_api_key  = google_secret_manager_secret.genai_api_key.secret_id
    session_db_url = google_secret_manager_secret.session_db_url.secret_id
  }
}

output "baseline_security_policy_self_link" {
  description = "Self link of the synthetic preview-mode Cloud Armor baseline policy."
  value       = google_compute_security_policy.baseline_preview.self_link
}
