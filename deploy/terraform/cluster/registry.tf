# ---------------------------
# Artifact Registry
# ---------------------------
# - Tags inmutables: un tag publicado no se puede sobrescribir.
# - Escaneo continuo: lo hace Artifact Analysis al tener activa containerscanning.googleapis.com.
# - Acceso: los nodos solo leen; GitHub Actions es el único que escribe.

resource "google_artifact_registry_repository" "images" {
  location      = var.region
  repository_id = var.name
  format        = "DOCKER"
  description   = "Imágenes del servicio ${var.name}"

  docker_config {
    immutable_tags = true
  }

  depends_on = [google_project_service.apis]
}

resource "google_artifact_registry_repository_iam_member" "nodes_pull" {
  location   = google_artifact_registry_repository.images.location
  repository = google_artifact_registry_repository.images.name
  role       = "roles/artifactregistry.reader"
  member     = "serviceAccount:${google_service_account.nodes.email}"
}
