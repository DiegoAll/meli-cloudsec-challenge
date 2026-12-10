variable "project_id" {
  description = "ID del proyecto de GCP"
  type        = string
}

variable "region" {
  description = "Región del bucket del state"
  type        = string
  default     = "us-east1"
}

variable "state_bucket_name" {
  description = "Nombre del bucket del state de Terraform (único a nivel global)"
  type        = string
}

variable "state_versions_to_keep" {
  description = "Versiones anteriores del state que se conservan"
  type        = number
  default     = 10
}
