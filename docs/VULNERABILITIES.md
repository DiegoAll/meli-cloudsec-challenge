# Gestión de vulnerabilidades y hallazgos

Registro único de los hallazgos de las herramientas de seguridad del pipeline (Checkov, gosec, CodeQL, govulncheck, Grype y gitleaks). Cada hallazgo se clasifica (verdadero o falso positivo) y recibe una decisión justificada. Un hallazgo no se ignora en silencio: se corrige, se acepta con justificación o queda pendiente con referencia.

## Resumen

Línea base de infraestructura: PR #2, commit `0863fe4`, 2026-12-10. Checkov: **234 checks aprobados y 15 fallidos (94 %)**.
Primer análisis de código Go: PR #3 (`feat/api-scaffold`), 2026-12-11. govulncheck y gosec detectaron 8 hallazgos, corregidos en el mismo PR antes de llegar a `main`.
Tablero web (`frontend/`): PR #21, 2026-12-14. npm audit y gitleaks detectaron 3 hallazgos, resueltos en el mismo PR antes de llegar a `main`.

| Herramienta | Hallazgos | Falsos positivos | Verdaderos positivos | Corregidos | Aceptados | Pendientes |
|---|---|---|---|---|---|---|
| Checkov (Terraform y Kubernetes) | 15 | 3 | 12 | 0 | 7 | 8 |
| gitleaks (historial completo) | 1 | 1 | 0 | 0 | 0 | 0 |
| govulncheck (dependencias y librería estándar) | 5 | 0 | 5 | 5 | 0 | 0 |
| gosec (código Go) | 3 | 0 | 3 | 3 | 0 | 0 |
| CodeQL (código Go) | 7 | 7 | 0 | 0 | 0 | 0 |
| npm audit (dependencias del tablero) | 2 | 0 | 2 | 2 | 0 | 0 |
| Revisión manual | 1 | 0 | 1 | 1 | 0 | 0 |
| Grype (imagen) | Sin críticas ni altas en la imagen publicada | — | — | — | — | — |

*Aceptados* incluye los falsos positivos con excepción documentada. *Pendientes* incluye las correcciones planificadas.

## Criterios

| Término | Significado |
|---|---|
| **Falso positivo** | El control que pide la regla ya está implementado de otra forma, o la herramienta no interpreta bien la configuración. Se documenta la evidencia |
| **Verdadero positivo** | La regla describe correctamente la configuración. Puede corregirse o aceptarse |
| **Corregir** | Se cambia la configuración. El hallazgo se cierra con el commit que lo corrige |
| **Aceptar riesgo** | Decisión consciente de no corregir, con justificación técnica y riesgo residual bajo en el contexto del reto |
| **Pendiente** | Se corregirá; tiene momento definido en el ROADMAP |

**Severidad:** la asigna el triage según el impacto en este entorno (la edición gratuita de Checkov no la informa).

**Excepciones en el código:** los hallazgos aceptados se marcan junto al recurso con `#checkov:skip=<ID>:<motivo>`, para que la decisión quede visible donde aplica. Cuando todas las excepciones estén en el código, Checkov deja de correr en `--soft-fail` y pasa a bloquear: un hallazgo nuevo sin justificar rompe el pipeline.

## Registro

| ID | Herramienta | Regla | Recurso | Severidad | Clasificación | Decisión | Justificación | Estado |
|---|---|---|---|---|---|---|---|---|
| VULN-001 | Checkov | CKV_GCP_12: Network Policy habilitada | `google_container_cluster.this` | — | Falso positivo | Excepción documentada | El clúster usa Dataplane V2 (`ADVANCED_DATAPATH`, eBPF), que aplica las NetworkPolicies de forma nativa. El bloque `network_policy` que busca la regla es el mecanismo anterior (Calico) y no se puede combinar con Dataplane V2. Verificado en el clúster: un pod sin la identidad de la API no llega a PostgreSQL ni a Valkey | Aceptado |
| VULN-002 | Checkov | CKV_GCP_69: GKE Metadata Server habilitado | `google_container_cluster.this` | — | Falso positivo | Excepción documentada | `workload_metadata_config { mode = "GKE_METADATA" }` está en el node pool. La regla lo busca en el clúster porque no considera `remove_default_node_pool = true` | Aceptado |
| VULN-003 | Checkov | CKV_GCP_13: autenticación con certificado de cliente deshabilitada | `google_container_cluster.this` | Baja | Falso positivo | Corregir (declarar explícito) | GKE no emite certificados de cliente por defecto desde la versión 1.12. Se declara `issue_client_certificate = false` para que la configuración sea explícita y auditable | Pendiente |
| VULN-004 | Checkov | CKV_GCP_125: política de confianza OIDC de GitHub Actions | `google_iam_workload_identity_pool_provider.github` | **Alta** | Verdadero positivo | Corregir antes del tag `v0.1.0` | La condición solo valida el nombre del repositorio: cualquier rama puede asumir la cuenta de despliegue, y un nombre de repositorio se puede volver a registrar si se borra. Se exigirá también el ID del dueño (inmutable) y que solo los tags `v*` puedan desplegar | Pendiente |
| VULN-005 | Checkov | CKV_K8S_35: Secrets como archivos y no como variables de entorno | `StatefulSet.vuln-tracker.db` | Media | Verdadero positivo | Corregir | Las variables de entorno se ven en `/proc/<pid>/environ` y pueden aparecer en volcados. Se usará `POSTGRES_PASSWORD_FILE`, que la imagen oficial soporta | Pendiente |
| VULN-006 | Checkov | CKV_K8S_35: Secrets como archivos y no como variables de entorno | `Deployment.vuln-tracker.cache` | Media | Verdadero positivo | Corregir | El servidor ya lee la contraseña desde un archivo (`include`); solo la probe usa la variable `VALKEYCLI_AUTH`. La probe pasará a leerla desde un archivo montado | Pendiente |
| VULN-007 | Checkov | CKV_GCP_21: clúster con labels | `google_container_cluster.this` | Baja | Verdadero positivo | Corregir | Se agregan `resource_labels` (servicio, entorno y dueño) para inventario y asignación de costos. Cambio en el lugar | Pendiente |
| VULN-008 | Checkov | CKV_GCP_65: RBAC administrado con Google Groups | `google_container_cluster.this` | Baja | Verdadero positivo | Aceptar riesgo | Requiere Google Workspace y la organización del proyecto no lo tiene. El acceso al clúster lo controla IAM con una sola identidad administradora. Evolución: Workforce Identity Federation con un IdP (ver ROADMAP) | Aceptado |
| VULN-009 | Checkov | CKV_K8S_11: límites de CPU definidos | `StatefulSet.vuln-tracker.db` | Baja | Verdadero positivo | Aceptar riesgo | Decisión de diseño: un límite de CPU causa *throttling* aunque el nodo tenga CPU libre, lo que degrada la latencia. Se definen *requests* de CPU (reserva y programación) y límites de memoria (protección del nodo) | Aceptado |
| VULN-010 | Checkov | CKV_K8S_11: límites de CPU definidos | `Deployment.vuln-tracker.cache` | Baja | Verdadero positivo | Aceptar riesgo | Mismo criterio que VULN-009 | Aceptado |
| VULN-011 | Checkov | CKV_K8S_40: contenedor con UID alto | `StatefulSet.vuln-tracker.db` | Baja | Verdadero positivo | Aceptar riesgo | El UID 70 lo fija la imagen oficial de PostgreSQL (dueño de los archivos de datos). El riesgo que cubre la regla (colisión con usuarios del host) está mitigado con `runAsNonRoot`, sin escalada de privilegios, sin capabilities, raíz de solo lectura y seccomp `RuntimeDefault`. La API y Valkey corren con UID 65532 | Aceptado |
| VULN-012 | Checkov | CKV2_GCP_18: la red define un firewall propio | `google_compute_network.vpc` | Baja | Verdadero positivo | Aceptar riesgo | La VPC es propia (no la `default`) y no tiene reglas que permitan entrada: aplica la regla implícita de GCP que deniega todo el tráfico entrante. GKE administra sus propias reglas para el control plane y los health checks. Los nodos no tienen IP pública | Aceptado |
| VULN-013 | Checkov | CKV_GCP_84: Artifact Registry cifrado con llave propia | `google_artifact_registry_repository.images` | Baja | Verdadero positivo | Pendiente | El repositorio usa cifrado administrado por Google. Agregar una llave propia (CMEK) recrea el repositorio y borra las imágenes. Se evalúa junto con CMEK del bucket del state (ROADMAP, revisión de pendientes) | Pendiente |
| VULN-014 | Checkov | CKV_GCP_62: el bucket registra los accesos | `google_storage_bucket.tfstate` | Media | Verdadero positivo | Pendiente | El bucket del state tiene versionado, acceso uniforme y prevención de acceso público. Faltan los registros de acceso a datos (Data Access audit logs). Ya está en SECURITY.md §8 y en el ROADMAP | Pendiente |
| VULN-015 | Checkov | CKV_GCP_61: VPC Flow Logs y visibilidad intranodo | `google_container_cluster.this` | Baja | Verdadero positivo (parcial) | Pendiente | Los VPC Flow Logs ya están activos en la subred (muestreo 50 %, intervalo 5 s). Falta la visibilidad intranodo, que se evalúa junto con Hubble (EX-010) para la observabilidad de red entre pods | Pendiente |
| VULN-016 | govulncheck | GO-2026-6859: caída del servidor HTTP/1 por condición de carrera en `MaxBytesReader` (`net/http`) | Librería estándar Go 1.27.2 (`ReadJSON`, `serve`) | Alta | Verdadero positivo | Corregir | El código llama a las funciones afectadas (govulncheck muestra las trazas). Denegación de servicio. Corregido en Go 1.27.4 | Corregido: Go 1.27.5 en `go.mod` y en la imagen de build |
| VULN-017 | govulncheck | GO-2026-7037: asignaciones excesivas al parsear tipos de contenido (`net/http`, `mime/multipart`) | Librería estándar Go 1.27.2 (`serve`) | Media | Verdadero positivo | Corregir | Denegación de servicio por consumo de memoria. Corregido en Go 1.27.5 | Corregido: Go 1.27.5 |
| VULN-018 | govulncheck | GO-2026-7038: consumo excesivo de memoria por errores de decodificación (`encoding/json`) | Librería estándar Go 1.27.2 (`ReadJSON`, `WriteJSON`) | Media | Verdadero positivo | Corregir | Afecta la decodificación de cuerpos JSON de la API. Corregido en Go 1.27.5 | Corregido: Go 1.27.5 |
| VULN-019 | govulncheck | GO-2026-7039: encabezados `Content-Disposition` grandes retenidos en memoria (`mime/multipart`) | Librería estándar Go 1.27.2 (`serve`) | Baja | Verdadero positivo | Corregir | Alcanzable desde el servidor HTTP aunque la API no procesa formularios multipart. Corregido en Go 1.27.5 | Corregido: Go 1.27.5 |
| VULN-020 | govulncheck | GO-2026-7052: uso excesivo de CPU con muchos *trailers* en HTTP/2 (`net/http`) | Librería estándar Go 1.27.2 (`serve`, `WriteJSON`) | Media | Verdadero positivo | Corregir | Denegación de servicio por CPU. Corregido en Go 1.27.5 | Corregido: Go 1.27.5 |
| VULN-021 | gosec | G104 (CWE-703): error no manejado | `SystemController.Liveness` | Baja | Verdadero positivo | Corregir | El error de `WriteJSON` se ignoraba; si la escritura falla, no quedaba registro | Corregido: se registra con el logger inyectado |
| VULN-022 | gosec | G104 (CWE-703): error no manejado | `SystemController.Readiness` (respuesta 503) | Baja | Verdadero positivo | Corregir | Mismo caso que VULN-021 | Corregido: una sola escritura con manejo de error |
| VULN-023 | gosec | G104 (CWE-703): error no manejado | `SystemController.Readiness` (respuesta 200) | Baja | Verdadero positivo | Corregir | Mismo caso que VULN-021 | Corregido: una sola escritura con manejo de error |
| VULN-024 | Revisión manual | Rol IAM del pipeline con `roles/container.developer` en todo el proyecto | `google_project_iam_member.github_gke` | Alta | Verdadero positivo | Corregir | La cuenta de servicio del CD podía crear, modificar y borrar recursos en todos los namespaces del clúster, incluidos `kube-system` y `falco` | Corregido: IAM `roles/container.clusterViewer` y Role `deployer` limitado al namespace `vuln-tracker` (PR #12) |
| VULN-025 | CodeQL | go/log-injection (CWE-117): entrada de log con un valor del usuario | `cmd/api/controllers/pending_controller.go:43` | Media | Falso positivo | Excepción documentada | La regla marca que un valor del usuario llega al logger. Los valores van como atributos de `slog`, no concatenados en el mensaje, y los handlers JSON y Text de `slog` escapan los caracteres de control: no se pueden inyectar saltos de línea para falsificar entradas del log. CodeQL no modela ese escape | Aceptado |
| VULN-026 | CodeQL | go/log-injection (CWE-117): entrada de log con un valor del usuario | `cmd/api/controllers/remediation_controller.go:91` | Media | Falso positivo | Excepción documentada | Mismo caso que VULN-025 | Aceptado |
| VULN-027 | CodeQL | go/log-injection (CWE-117): entrada de log con un valor del usuario | `cmd/api/controllers/remediation_controller.go:100` | Media | Falso positivo | Excepción documentada | Mismo caso que VULN-025 | Aceptado |
| VULN-028 | CodeQL | go/log-injection (CWE-117): entrada de log con un valor del usuario | `cmd/api/controllers/remediation_controller.go:103` | Media | Falso positivo | Excepción documentada | Mismo caso que VULN-025 | Aceptado |
| VULN-029 | CodeQL | go/log-injection (CWE-117): entrada de log con un valor del usuario | `database/postgresql/findings.go:45` | Media | Falso positivo | Excepción documentada | Mismo caso que VULN-025 | Aceptado |
| VULN-030 | CodeQL | go/log-injection (CWE-117): entrada de log con un valor del usuario | `internal/middleware/auth.go:51` | Media | Falso positivo | Excepción documentada | Mismo caso que VULN-025 | Aceptado |
| VULN-031 | CodeQL | go/log-injection (CWE-117): entrada de log con un valor del usuario | `internal/middleware/permission.go:20` | Media | Falso positivo | Excepción documentada | Mismo caso que VULN-025 | Aceptado |
| VULN-032 | npm audit | Advertencias de severidad alta en `react-router-dom` 6 | `frontend/package.json` | Alta | Verdadero positivo | Corregir | Dependencia directa del tablero con versión corregida disponible | Corregido: `react-router-dom` 7.18.7 (PR #21) |
| VULN-033 | npm audit | GHSA-67mh-4wv8-2f99: el servidor de desarrollo de esbuild acepta peticiones de cualquier origen | `vite` 5 (`esbuild`) | Media | Verdadero positivo | Corregir | Solo afecta el servidor de desarrollo, no la imagen publicada, que sirve archivos estáticos con nginx | Corregido: `vite` 7.3.8 (PR #21) |
| VULN-034 | gitleaks | generic-api-key: posible llave en un archivo de configuración | `frontend/.env.example` | — | Falso positivo | Excepción documentada | El valor era el client id de la SPA de Auth0, que es público: la app usa PKCE y no tiene client secret. Aun así, el archivo quedó solo con variables comentadas y el commit se reescribió para que el historial no dispare la regla | Aceptado |

### Limitaciones de las herramientas

| Herramienta | Problema | Resolución |
|---|---|---|
| gosec v2.21.4 y v2.27.1 | No analizaban el código: error `invalid array length` y luego `export data version 5 is greater than maximum supported version 4`. Sus analizadores (`golang.org/x/tools`) no soportaban el formato de Go 1.27, y el resultado `Issues: 0` no era válido | gosec v2.30.0 (`golang.org/x/tools` v0.52.0). Un resultado en cero solo cuenta si la herramienta analizó el código |
| govulncheck v1.1.3 | Mismo error de análisis con Go 1.27 | govulncheck v1.9.0 |

