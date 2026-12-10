output "cluster_name" {
  value = google_container_cluster.this.name
}

output "get_credentials_command" {
  value = "gcloud container clusters get-credentials ${google_container_cluster.this.name} --zone=${var.zone} --project=${var.project_id}"
}

output "registry" {
  description = "Prefijo de las imágenes"
  value       = "${var.region}-docker.pkg.dev/${var.project_id}/${google_artifact_registry_repository.images.repository_id}"
}

output "ingress_ip_name" {
  description = "Nombre de la IP estática global (anotación del Ingress)"
  value       = google_compute_global_address.ingress.name
}

output "ingress_ip" {
  value = google_compute_global_address.ingress.address
}

output "ingress_domain" {
  description = "Dominio sslip.io derivado de la IP, para el certificado administrado"
  value       = "${replace(google_compute_global_address.ingress.address, ".", "-")}.sslip.io"
}

output "github_set_variables_command" {
  description = "Comandos para configurar las variables de GitHub Actions (identificadores, no secretos)"
  value       = <<-EOT
    gh variable set GCP_PROJECT_ID --body "${var.project_id}" --repo ${var.github_repo}
    gh variable set GCP_WIF_PROVIDER --body "${google_iam_workload_identity_pool_provider.github.name}" --repo ${var.github_repo}
    gh variable set GCP_SERVICE_ACCOUNT --body "${google_service_account.github_deployer.email}" --repo ${var.github_repo}
  EOT
}

output "ssl_policy_name" {
  description = "Política TLS para el FrontendConfig del Ingress"
  value       = google_compute_ssl_policy.tls.name
}
