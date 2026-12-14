# ---------------------------
# Kyverno: verificación de firmas al admitir el pod (ADR-027)
# ---------------------------

# El control plane de un clúster privado solo llega a los nodos por los puertos 443 y 10250. El webhook
# de admisión de Kyverno escucha en el 9443: sin esta regla, el API server no puede consultarlo.
resource "google_compute_firewall" "control_plane_to_kyverno" {
  name      = "${var.name}-control-plane-to-kyverno"
  network   = google_compute_network.vpc.id
  direction = "INGRESS"

  source_ranges           = [var.master_cidr]
  target_service_accounts = [google_service_account.nodes.email]

  allow {
    protocol = "tcp"
    ports    = ["9443"]
  }
}

# Identidad de Kyverno en GCP para leer las firmas de Artifact Registry, sin llaves:
# la ServiceAccount de Kubernetes kyverno/kyverno-admission-controller actúa como esta cuenta (Workload Identity).
resource "google_service_account" "kyverno" {
  account_id   = "${var.name}-kyverno"
  display_name = "Kyverno: lectura de firmas en Artifact Registry"
}

# Solo lectura y solo sobre el repositorio de imágenes del proyecto.
resource "google_artifact_registry_repository_iam_member" "kyverno_read" {
  location   = google_artifact_registry_repository.images.location
  repository = google_artifact_registry_repository.images.name
  role       = "roles/artifactregistry.reader"
  member     = "serviceAccount:${google_service_account.kyverno.email}"
}

resource "google_service_account_iam_member" "kyverno_workload_identity" {
  service_account_id = google_service_account.kyverno.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "serviceAccount:${var.project_id}.svc.id.goog[kyverno/kyverno-admission-controller]"
}

output "kyverno_service_account" {
  description = "Cuenta de servicio de GCP para la anotación de Workload Identity de Kyverno"
  value       = google_service_account.kyverno.email
}
