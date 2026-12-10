terraform {
  required_version = ">= 1.10.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 6.0"
    }
  }

  # El bootstrap usa state local a propósito: crea el bucket donde vivirá el state del clúster.
  # El archivo terraform.tfstate de esta carpeta no se versiona (ver deploy/.gitignore).
}

provider "google" {
  project = var.project_id
  region  = var.region
}
