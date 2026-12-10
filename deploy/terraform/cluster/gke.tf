# ---------------------------
# Clúster GKE endurecido
# ---------------------------

resource "google_container_cluster" "this" {
  name     = var.name
  location = var.zone # zonal

  network    = google_compute_network.vpc.id
  subnetwork = google_compute_subnetwork.nodes.id

  remove_default_node_pool = true
  initial_node_count       = 1

  # Permite terraform destroy al terminar la evaluación.
  deletion_protection = false

  release_channel {
    channel = "REGULAR"
  }

  # VPC nativa: los pods toman IPs de los rangos secundarios.
  networking_mode = "VPC_NATIVE"
  ip_allocation_policy {
    cluster_secondary_range_name  = "pods"
    services_secondary_range_name = "services"
  }

  # Dataplane V2 (eBPF): GKE aplica las NetworkPolicies de forma nativa.
  # Solo se puede definir al crear el clúster.
  datapath_provider = "ADVANCED_DATAPATH"

  # Nodos sin IP pública; el control plane mantiene un endpoint público protegido por IAM
  # y, opcionalmente, por redes autorizadas.
  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = false
    master_ipv4_cidr_block  = var.master_cidr
  }

  dynamic "master_authorized_networks_config" {
    for_each = length(var.authorized_networks) > 0 ? [1] : []
    content {
      dynamic "cidr_blocks" {
        for_each = var.authorized_networks
        content {
          cidr_block   = cidr_blocks.value.cidr
          display_name = cidr_blocks.value.name
        }
      }
    }
  }

  # Workload Identity: cada pod usa su propia identidad, no la del nodo.
  workload_identity_config {
    workload_pool = "${var.project_id}.svc.id.goog"
  }

  # Binary Authorization activado a nivel de clúster; la política del proyecto
  # define qué imágenes se admiten (firmadas).
  binary_authorization {
    evaluation_mode = "PROJECT_SINGLETON_POLICY_ENFORCE"
  }

  # Security Posture: auditoría de configuración y de vulnerabilidades de los workloads.
  security_posture_config {
    mode               = "BASIC"
    vulnerability_mode = "VULNERABILITY_BASIC"
  }

  enable_shielded_nodes = true

  depends_on = [google_project_service.apis]
}

# ---------------------------
# Node pool
# ---------------------------

resource "google_container_node_pool" "default" {
  name       = "default-pool"
  cluster    = google_container_cluster.this.name
  location   = var.zone
  node_count = var.num_nodes

  management {
    auto_repair  = true
    auto_upgrade = true # obligatorio con release channel
  }

  node_config {
    machine_type = var.machine_type
    disk_size_gb = var.disk_size_gb
    disk_type    = "pd-standard"
    image_type   = "COS_CONTAINERD"
    spot         = var.spot

    service_account = google_service_account.nodes.email
    # El alcance real lo limitan los roles IAM de la cuenta de servicio.
    oauth_scopes = ["https://www.googleapis.com/auth/cloud-platform"]

    # Los pods consultan el GKE metadata server, no el de la VM.
    workload_metadata_config {
      mode = "GKE_METADATA"
    }

    shielded_instance_config {
      enable_secure_boot          = true
      enable_integrity_monitoring = true
    }

    metadata = {
      disable-legacy-endpoints = "true"
    }
  }
}
