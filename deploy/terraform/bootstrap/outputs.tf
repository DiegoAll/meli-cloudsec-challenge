output "state_bucket" {
  description = "Bucket del state; se pasa al clúster con -backend-config"
  value       = google_storage_bucket.tfstate.name
}

output "cluster_init_command" {
  description = "Comando para inicializar el Terraform del clúster con este bucket"
  value       = "terraform -chdir=../cluster init -backend-config=\"bucket=${google_storage_bucket.tfstate.name}\""
}
