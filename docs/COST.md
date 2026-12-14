# Costos de la arquitectura

Estimación del costo de la infraestructura en Google Cloud definida en `deploy/terraform/`.

- **Región / zona:** `us-east1` / `us-east1-b`
- **Moneda:** USD (precios de lista). Conversión a COP con la tasa implícita del crédito de prueba (USD 300 = COP 949.041, es decir, **1 USD ≈ COP 3.163**).
- **Mes:** 730 horas.
- **Fecha de la estimación:** 2026-12-14 (4 nodos desde que se agregaron Falco y Kyverno).

> Son valores aproximados. Los precios spot cambian con la demanda y los precios de lista pueden cambiar. Se valida con la [calculadora de Google Cloud](https://cloud.google.com/products/calculator) y con el reporte de facturación del proyecto.

## Resumen

| Concepto | USD / hora | USD / día | USD / mes | COP / mes |
|---|---|---|---|---|
| **Total estimado** | **≈ 0,084** | **≈ 2,02** | **≈ 61** | **≈ 193.000** |

Con el crédito disponible (COP 849.261 ≈ USD 268) y 75 días restantes, el consumo estimado del periodo es de **≈ USD 150 (≈ COP 474.000)**: el crédito alcanza. Lo que limita es la fecha: la prueba gratuita dura 90 días.

## Detalle por componente

| Componente | Recurso | Base de cálculo | USD / hora | USD / día | USD / mes |
|---|---|---|---|---|---|
| Gestión del clúster GKE | `google_container_cluster` | USD 0,10/h por clúster, cubierto por el crédito gratuito de GKE (USD 74,40/mes por cuenta de facturación, equivale a un clúster zonal) | 0,000 | 0,00 | **0,00** |
| Nodos | 4 × `e2-medium` spot | ≈ USD 0,010/h por nodo (precio spot variable). El tercer y el cuarto nodo dan CPU a Falco y Kyverno (ADR-029) | 0,040 | 0,96 | **29,20** |
| Discos de arranque | 4 × 20 GB `pd-standard` | USD 0,04 por GB-mes | 0,004 | 0,11 | **3,20** |
| Disco de Postgres | PVC 5 GiB (`pd-balanced`) | USD 0,10 por GB-mes | 0,001 | 0,02 | **0,50** |
| Balanceador HTTP(S) | Reglas de reenvío (80 y 443) | USD 0,025/h por las primeras 5 reglas | 0,025 | 0,60 | **18,25** |
| Procesamiento del balanceador | Datos que pasan por el balanceador | USD 0,008 por GB (tráfico bajo) | — | — | **< 0,10** |
| IP estática global | `google_compute_global_address` | Sin costo mientras está asignada a una regla de reenvío | 0,000 | 0,00 | **0,00** |
| Cloud NAT (gateway) | `google_compute_router_nat` | USD 0,0014/h por VM (4 nodos) | 0,006 | 0,13 | **4,09** |
| Cloud NAT (IP externa) | IP efímera del NAT | USD 0,005/h | 0,005 | 0,12 | **3,65** |
| Cloud NAT (datos) | Salida a la API de NVD | USD 0,045 por GiB (< 1 GiB/mes) | — | — | **< 0,05** |
| Artifact Registry | Repositorio Docker | 0,5 GB gratis; luego USD 0,10 por GB-mes | — | — | **≈ 0,00** |
| Escaneo de imágenes | Artifact Analysis | USD 0,26 por imagen nueva (cada digest se escanea una sola vez) | — | — | **≈ 2,60** (≈ 10 imágenes) |
| State de Terraform | Bucket GCS | Almacenamiento de pocos KB | — | — | **≈ 0,00** |
| Logs | Cloud Logging (GKE, flow logs, NAT y alertas de Falco) | 50 GiB/mes gratis por proyecto | — | — | **0,00 – 2,00** |
| Certificado administrado | `ManagedCertificate` | Sin costo | 0,000 | 0,00 | **0,00** |
| Binary Authorization, Security Posture (básico), Workload Identity Federation | — | Sin costo | 0,000 | 0,00 | **0,00** |
| **Total** | | | **≈ 0,084** | **≈ 2,02** | **≈ 61** |

## Costo acumulado del periodo de desarrollo

La infraestructura se empezó a crear el **miércoles 9 de diciembre de 2026**. Mientras no exista el Ingress no se cobra el balanceador (≈ USD 0,60/día), así que el costo diario real hasta el despliegue de la API es de **≈ USD 0,75** (nodos, discos y Cloud NAT).

| Periodo | Días | Costo diario estimado | Acumulado estimado |
|---|---|---|---|
| Miércoles 9 al sábado 12 de diciembre (sin balanceador) | ≈ 3,5 | ≈ USD 0,75 | **≈ USD 2,60 (≈ COP 8.200)** |
| Desde el despliegue de la API (con balanceador) | — | ≈ USD 1,35 | Según los días que esté desplegada |

El valor real se consulta en **Facturación**, sección **Informes**, del proyecto, filtrando por el periodo. Todo se descuenta del crédito de prueba.

## Servicios externos

| Servicio | Uso en vuln-tracker | Plan | Costo | Límites relevantes del plan |
|---|---|---|---|---|
| Auth0 (tenant `vuln-tracker.us.auth0.com`) | Proveedor de identidad: login con Google, permisos (RBAC) y emisión de access tokens para la API | Free (sin tarjeta). Los primeros 22 días incluyen una prueba de funciones pagas que no se usan | **USD 0** | Hasta 25.000 usuarios activos al mes y 1.000 tokens machine-to-machine al mes. Cada token pedido con *client credentials* cuenta: en las pruebas se reutiliza el token durante su hora de vida en lugar de pedir uno por petición |
| API de NIST NVD | Fuente de vulnerabilidades | Pública, con API key gratuita | **USD 0** | 50 peticiones cada 30 s con API key (el limitador de la API usa como máximo 45) |
| GitHub Actions | Pipeline de CI/CD | Plan gratuito | **USD 0** | Minutos incluidos en el plan |

Ninguno de estos servicios agrega costo a la estimación de Google Cloud.

## Qué mueve el costo

- **Balanceador (≈ 30 %).** Es fijo mientras exista el Ingress, aunque no haya tráfico.
- **Nodos (≈ 48 %).** Con `spot = false` cada nodo pasa a ≈ USD 0,034/h y el total sube a ≈ USD 132/mes.
- **Escaneo de imágenes.** Se cobra por cada imagen nueva. Conviene publicar desde el pipeline solo las versiones a desplegar, no cada commit.

## Cómo reducirlo mientras se espera la evaluación

| Acción | Ahorro | Comando |
|---|---|---|
| Apagar los nodos (deja el clúster y el balanceador) | ≈ USD 36/mes | `gcloud container clusters resize vuln-tracker --node-pool=default-pool --num-nodes=0 --zone=us-east1-b --project=project-2a03a444-1034-4078-a25` |
| Destruir todo y recrearlo cuando se necesite (≈ 15 min con Terraform y el pipeline) | ≈ USD 61/mes | `kubectl delete namespace vuln-tracker` y luego `terraform -chdir=deploy/terraform/cluster destroy`. El bucket del state se conserva |

Se configura además una alerta de presupuesto en Facturación para recibir aviso al 50 %, 90 % y 100 % del monto definido.

## Fuentes

- [Precios de GKE](https://cloud.google.com/kubernetes-engine/pricing)
- [Precios de Spot VMs](https://cloud.google.com/spot-vms/pricing)
- [Precios de Cloud NAT](https://cloud.google.com/nat/pricing)
- [Precios de Cloud Load Balancing](https://cloud.google.com/load-balancing/pricing)
- [Precios de VPC (IPs externas)](https://cloud.google.com/vpc/network-pricing)
- [Precios de Artifact Analysis](https://cloud.google.com/artifact-analysis/pricing)
- [Precios de Persistent Disk](https://cloud.google.com/compute/disks-image-pricing)
- [Precios de Auth0](https://auth0.com/pricing)
