# ---------------------------
# Bucket del state de Terraform
# ---------------------------
# El backend "gcs" bloquea el state con un archivo .tflock dentro del bucket:
# no se necesita una tabla aparte (como DynamoDB en AWS).

resource "google_project_service" "storage" {
  service            = "storage.googleapis.com"
  disable_on_destroy = false
}

resource "google_storage_bucket" "tfstate" {
  name     = var.state_bucket_name
  location = var.region

  # Sin ACL por objeto: el acceso se controla solo con IAM.
  uniform_bucket_level_access = true
  # Bloquea cualquier intento de hacer público el bucket.
  public_access_prevention = "enforced"

  # Permite recuperar un state anterior si se corrompe o se borra.
  versioning {
    enabled = true
  }

  lifecycle_rule {
    condition {
      num_newer_versions = var.state_versions_to_keep
      with_state         = "ARCHIVED"
    }
    action {
      type = "Delete"
    }
  }

  # Evita borrar el state por accidente con terraform destroy.
  force_destroy = false

  depends_on = [google_project_service.storage]
}
