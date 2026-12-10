terraform {
  required_version = ">= 1.10.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 6.0"
    }
  }

  # Configuración parcial: el bucket se pasa en el init.
  #   terraform init -backend-config="bucket=<bucket-del-bootstrap>"
  backend "gcs" {
    prefix = "cluster"
  }
}

provider "google" {
  project = var.project_id
  region  = var.region
  zone    = var.zone
}
