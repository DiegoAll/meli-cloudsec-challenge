variable "project_id" {
  description = "ID del proyecto de GCP"
  type        = string
}

variable "region" {
  description = "Región de la red y del Artifact Registry"
  type        = string
  default     = "us-east1"
}

variable "zone" {
  description = "Zona del clúster. Zonal: la tarifa de gestión de un clúster zonal la cubre el crédito mensual de GKE"
  type        = string
  default     = "us-east1-b"
}

variable "name" {
  description = "Prefijo de los recursos (clúster, red, registry, IP)"
  type        = string
  default     = "vuln-tracker"
}

# ---------------------------
# Red
# ---------------------------

variable "subnet_cidr" {
  description = "Rango de los nodos"
  type        = string
  default     = "10.10.0.0/20"
}

variable "pods_cidr" {
  description = "Rango secundario de los pods"
  type        = string
  default     = "10.20.0.0/16"
}

variable "services_cidr" {
  description = "Rango secundario de los Services"
  type        = string
  default     = "10.30.0.0/20"
}

variable "master_cidr" {
  description = "Rango /28 del control plane (clúster privado)"
  type        = string
  default     = "172.16.0.0/28"
}

variable "authorized_networks" {
  description = "Redes autorizadas a usar el endpoint público del control plane. Vacío = sin restricción por IP (solo IAM)"
  type = list(object({
    cidr = string
    name = string
  }))
  default = []
}

# ---------------------------
# Nodos
# ---------------------------

variable "machine_type" {
  description = "Tipo de máquina de los nodos"
  type        = string
  default     = "e2-medium"
}

variable "num_nodes" {
  description = "Número de nodos. 4 e2-medium: los DaemonSets de GKE y Falco piden unos 640m de CPU por nodo y Kyverno necesita espacio (ADR-029)"
  type        = number
  default     = 4
}

variable "spot" {
  description = "true = nodos spot (más baratos, Google puede apagarlos). false para estabilidad durante la evaluación"
  type        = bool
  default     = true
}

variable "disk_size_gb" {
  description = "Disco de arranque por nodo (GB)"
  type        = number
  default     = 20
}

# ---------------------------
# CI/CD
# ---------------------------

variable "github_repo" {
  description = "Repositorio de GitHub autorizado a publicar imágenes y desplegar (propietario/nombre)"
  type        = string
  default     = "DiegoAll/meli-cloudsec-challenge"
}
