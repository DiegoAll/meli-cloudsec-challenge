# Seguridad

Este documento describe los controles de seguridad aplicados en el ciclo de vida del servicio: código, dependencias, imágenes de contenedor, registry, CI/CD, runtime en Kubernetes y la API. Las razones de cada elección están en [DECISIONS.md](DECISIONS.md) y los hallazgos de las herramientas, en [VULNERABILITIES.md](VULNERABILITIES.md).

> Estados: ✅ implementado · 🟡 parcial · 📋 evolución (documentado, fuera del alcance de esta versión)

## Reporte de vulnerabilidades

No se deben abrir issues públicos para hallazgos de seguridad. Se reportan de forma privada a través de GitHub Security Advisories ("Report a vulnerability" en la pestaña Security). Los reportes se atienden en un plazo de 72 horas.

---

## 1. Desarrollo seguro (S-SDLC)

Las guías de [Secure Code Warrior](https://www.securecodewarrior.com) son la referencia de desarrollo seguro del proyecto.

| Control | Herramienta / práctica | Estado |
|---|---|---|
| Validación de entrada: CVE con regex (`^CVE-[0-9]{4}-[0-9]{4,19}$`) en la API y en la base de datos, equipo contra una lista permitida, body de máximo 1 MB | Go, `http.MaxBytesReader`, restricciones `CHECK` de PostgreSQL | ✅ |
| Decodificación estricta de JSON: rechaza campos no definidos y más de un valor JSON | `encoding/json` (`DisallowUnknownFields`) | ✅ |
| Solo consultas parametrizadas, sin SQL construido con strings | capa repository (`database/postgresql`) | ✅ |
| Respuestas de error genéricas en errores 5xx; el detalle interno solo en logs (CWE-209) | `utils.ErrorJSON` | ✅ |
| Timeouts en el servidor HTTP y en el cliente hacia NVD (`ReadHeaderTimeout`, deadlines de contexto) | `net/http` | ✅ |
| Llamadas salientes restringidas a una URL base fija de NVD (sin URLs controladas por el usuario, no hay superficie de SSRF) | cliente NVD | ✅ |
| Secretos nunca en código, imágenes ni manifiestos; se cargan desde variables de entorno inyectadas por la plataforma | capa config, Secrets de Kubernetes | ✅ |
| Datos sensibles nunca en logs ni respuestas: no se registra el header `Authorization`; la API key de NVD y las contraseñas llevan `json:"-"` | capa config, middleware | ✅ |
| El equipo y el autor de una remediación salen del token, nunca del body | middleware de autenticación | ✅ |
| Análisis estático (SAST) de seguridad: inyecciones, criptografía débil, errores sin manejar, timeouts del servidor | `gosec` (local y en cada PR) y CodeQL `security-extended` (en cada PR) | ✅ |
| Análisis estático de corrección con la herramienta oficial de Go: formatos de `Printf` incorrectos, copias de `sync.Mutex` por valor, `cancel()` de contexto sin llamar, etiquetas de struct mal formadas y código inalcanzable | `go vet ./...` (local y en el job `build-test`) | ✅ |
| Detección de condiciones de carrera: falla si dos goroutines tocan el mismo dato sin sincronizar. Relevante por las consultas paralelas a NVD, el lock distribuido y las peticiones simultáneas. Ya detectó una carrera real (contador de una prueba, corregido con `atomic.Int32`) | `go test -race` (local y en el pipeline) | ✅ |
| Formato del código | `gofmt` en el pipeline | ✅ |
| Vulnerabilidades en dependencias (SCA), solo las alcanzables desde el código | `govulncheck` (local y en cada PR) | ✅ |
| Detección de secretos en todo el historial de Git | `gitleaks` en cada PR | ✅ |
| Reglas adicionales de análisis estático (por ejemplo SA1029: llaves de contexto de tipo string) | `staticcheck` | 📋 |
| Hooks de pre-commit para retroalimentación local rápida (gitleaks, gosec, govulncheck) | `pre-commit` | 📋 |

### Minimización de datos (PII)

- Los datos de CVE son públicos; el servicio solo almacena CVE IDs, severidad, equipo, notas y timestamps.
- Los equipos son identificadores cortos de una lista permitida (`cloudsec`, `websec`…), nunca nombres de personas ni correos.
- El actor que registra una remediación se toma del subject del token (`sub`) y se guarda para auditoría; no se persisten correos ni nombres.
- No se envía PII en URLs ni query strings, porque terminan en los logs del ingress, del balanceador y de los proxies.

## 2. Seguridad de imágenes de contenedor

| Control | Detalle | Estado |
|---|---|---|
| Build multietapa | Etapa de compilación con `golang` y etapa final con un runtime mínimo; solo se copian los binarios estáticos de la API y del migrador | ✅ |
| Runtime distroless | `gcr.io/distroless/static-debian12:nonroot` (sin shell ni gestor de paquetes) | ✅ |
| Rootless | Se ejecuta con UID/GID `65532` (`nonroot`) | ✅ |
| Binario estático y reproducible | `CGO_ENABLED=0`, `-trimpath`, `-ldflags="-s -w"` | ✅ |
| Imágenes base fijadas por digest | `image@sha256:...` en el Dockerfile, los manifiestos y Docker Compose | ✅ |
| Linting del Dockerfile | `hadolint` (falla desde severidad *warning*) y Checkov | ✅ |
| Generación de SBOM | `syft` (SPDX), una sola vez por build | ✅ |
| Escaneo de vulnerabilidades del SBOM (falla con severidad alta o crítica que tenga corrección) | `grype sbom:` sobre el mismo SBOM que se firma | ✅ |
| Sin secretos en las capas, `.dockerignore` configurado | — | ✅ |

### Selección de imágenes base

Cada imagen que corre en el clúster es parte de la superficie de ataque y de la cadena de suministro. Las imágenes se eligen con criterios explícitos y se tratan igual que cualquier dependencia: con versión fija, escaneadas y renovadas.

**Criterios de selección**

| Criterio | Qué se exige |
|---|---|
| Origen y mantenimiento | Mantenedor identificable (proyecto oficial, Docker Official Images o proveedor reconocido) con parches de seguridad frecuentes |
| Versión fija | Tag de versión explícito y, en los manifiestos, referencia por digest (`imagen@sha256:...`); nunca `latest` |
| Superficie mínima | Sin shell ni gestor de paquetes cuando el workload lo permite; si no, la variante más pequeña (Alpine) |
| Usuario no privilegiado | La imagen debe poder correr como non-root con un UID fijo, compatible con PSS `restricted` y `readOnlyRootFilesystem` |
| Postura de vulnerabilidades | Sin hallazgos de severidad alta o crítica con corrección disponible al momento de fijar el digest |
| Licencia | Licencia de código abierto compatible con el uso del servicio |
| Verificabilidad | Preferencia por imágenes firmadas o con SBOM publicado |

**Imágenes del servicio**

| Componente | Imagen | UID | Justificación | Estado |
|---|---|---|---|---|
| API (Go) | `gcr.io/distroless/static-debian12:nonroot` | 65532 | Sin shell, sin gestor de paquetes y sin libc (binario estático); mantenida por Google y firmada con Cosign | ✅ |
| Builder (etapa de compilación) | `golang:1.27.5-alpine` | — | Solo existe en la etapa de build; no llega a la imagen final | ✅ |
| PostgreSQL | `postgres:17-alpine` (Docker Official Image) | 70 | Mantenida por la comunidad de PostgreSQL y Docker con actualizaciones frecuentes; variante Alpine de menor tamaño | ✅ |
| Caché en GKE | Valkey 9.2, Docker Hardened Image copiada a Artifact Registry | 999 | Imagen endurecida y mínima; fork de Redis con licencia BSD-3, mantenido por la Linux Foundation | ✅ |
| Caché en local | `valkey/valkey:8-alpine` (imagen oficial) | 999 | Pública, para que cualquiera levante el entorno local sin acceso al registry privado (ADR-020) | ✅ |

**Descartadas**

| Imagen | Motivo |
|---|---|
| Imágenes de Bitnami (`docker.io/bitnami/*`) | Desde 2025 el catálogo gratuito quedó limitado a imágenes de desarrollo con solo el tag `latest`, y las versiones anteriores se movieron a `bitnamilegacy`, que no recibe parches. No permite fijar versión ni garantiza actualizaciones de seguridad |
| Imágenes de Chainguard (plan gratuito) | Mínimas y con muy pocas CVE, pero el plan gratuito solo ofrece `latest`, lo que impide fijar versión. Válidas con suscripción |
| Imágenes base completas (`debian`, `ubuntu`) para la API | Incluyen shell, gestor de paquetes y librerías innecesarias para un binario estático de Go |

**Ciclo de vida de las imágenes**

| Control | Detalle | Estado |
|---|---|---|
| Fijación por digest | Las imágenes de terceros se referencian por digest en los manifiestos, el Helm chart y Docker Compose | ✅ |
| Escaneo en CI | Syft + Grype sobre la imagen de la API en cada PR y en cada versión | ✅ |
| Escaneo continuo | Artifact Analysis en el registry y Security Posture en el clúster detectan CVE nuevas después del despliegue | ✅ |
| Renovación | Actualización explícita de tags y digests, seguida de escaneo | ✅ Manual · 📋 Dependabot o Renovate |
| Verificación de origen | Verificación de la firma de la imagen base distroless con Cosign antes del build | 📋 |

## 3. Seguridad del container registry

| Control | Detalle | Estado |
|---|---|---|
| Firma de artefactos | `cosign sign` keyless (Sigstore con el OIDC de GitHub Actions), en cada versión (ADR-021) | ✅ |
| Atestación del SBOM | `cosign attest --type spdxjson` sobre la imagen publicada | ✅ |
| Procedencia SLSA | Atestación de cómo y dónde se construyó la imagen | 📋 |
| Tags inmutables; despliegue por digest | `immutable_tags = true` en Artifact Registry y manifiestos que referencian digests | ✅ |
| Acceso con mínimo privilegio | El pipeline publica con una cuenta de servicio federada por OIDC (`artifactregistry.writer`); los nodos solo tienen `artifactregistry.reader` | ✅ |
| Escaneo continuo | Artifact Analysis (`containerscanning.googleapis.com`) | ✅ |
| Verificación de firmas al admitir el pod | Kyverno (`ImageValidatingPolicy`): un pod de la API solo se admite si su imagen viene por digest y tiene la firma keyless de `pipeline.yml` desde un tag `v*` (ADR-027) | ✅ |

### Decisión: verificación de firmas en el clúster con Kyverno y no con Gatekeeper

El stack de Kubernetes de referencia (Mercado Libre) usa Gatekeeper. Se evaluó primero, y se descartó para este control por una brecha concreta con Google Cloud:

- **Gatekeeper no verifica firmas de Cosign por sí solo.** Necesita Ratify como *external data provider*.
- **Ratify no se autentica con Google Cloud.** Sus proveedores de autenticación para registries son Docker, Secrets de Kubernetes, Azure y AWS ECR. Para leer las firmas desde Artifact Registry, que es privado, habría que guardar en el clúster una **llave JSON de larga duración** de una cuenta de servicio, o renovar un token cada hora con un proceso propio. Una llave de larga duración en el clúster es justo lo que el proyecto elimina en todas partes con Workload Identity Federation.
- **Madurez y antecedentes.** Ratify es un proyecto *sandbox* de la CNCF y en 2025 tuvo una vulnerabilidad (CVE-2025-27403) en la que sus proveedores de autenticación de Azure podían filtrar tokens hacia registries de terceros.

**Kyverno** verifica la firma keyless de Cosign de forma nativa y se autentica en Artifact Registry con **Workload Identity**, sin llaves. Es un proyecto graduado de la CNCF, igual que OPA/Gatekeeper. El detalle y las demás alternativas (Binary Authorization y Sigstore policy-controller) están en [ADR-027](DECISIONS.md#adr-027--kyverno-para-exigir-la-firma-de-la-imagen-al-admitir-el-pod).

## 4. Seguridad del CI/CD

| Control | Detalle | Estado |
|---|---|---|
| Sin credenciales cloud de larga duración | GitHub Actions se autentica con Workload Identity Federation, restringido a este repositorio | ✅ |
| Tokens de workflow con mínimo privilegio | `permissions: contents: read` por defecto; cada job pide solo lo que necesita (`id-token`, `security-events`) | ✅ |
| Acceso del pipeline al clúster con mínimo privilegio | IAM `container.clusterViewer` y un Role `deployer` solo en el namespace `vuln-tracker`, sin borrar, leer Secrets ni ejecutar en pods (ADR-022) | ✅ |
| Los controles de seguridad rompen el build | gosec, CodeQL, govulncheck, gitleaks, hadolint, pruebas y Grype bloquean. Checkov corre en modo informativo (`--soft-fail`) y sus hallazgos se gestionan en [VULNERABILITIES.md](VULNERABILITIES.md) | 🟡 |
| Herramientas como contenedores o binarios oficiales con versión fija | Menos acciones de terceros del marketplace en la cadena de suministro | ✅ |
| Actions de terceros fijadas por SHA de commit | Hoy se fijan por versión mayor (`@v6`) | 📋 |
| Build único y promoción | La imagen escaneada es la misma que se publica, se firma y se despliega por digest | ✅ |
| Verificación de firma antes de desplegar | `cosign verify` contra la identidad OIDC del workflow y tags `v*` | ✅ |
| Rollback automático | Si el rollout falla, el pipeline ejecuta `kubectl rollout undo` | ✅ |
| Hallazgos publicados en SARIF | gosec, CodeQL y Checkov guardan SARIF como artefacto de cada ejecución; la pestaña Security de GitHub requiere que el repositorio sea público | 🟡 |
| Aprobación manual antes de producción | `environment: production` con *required reviewers* | 📋 |

## 5. Seguridad del runtime en Kubernetes

| Control | Detalle | Estado |
|---|---|---|
| Pod Security Standards | Namespace etiquetado con `pod-security.kubernetes.io/enforce: restricted` (también `audit` y `warn`) | ✅ |
| `securityContext` | `runAsNonRoot`, `readOnlyRootFilesystem`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault` | ✅ |
| NetworkPolicies | Denegación por defecto de entrada y salida; entrada a la API solo desde el balanceador; salida solo hacia DNS, PostgreSQL, Valkey y NVD por 443 | ✅ |
| RBAC de los workloads | Una ServiceAccount por workload (`api`, `db`, `cache`), sin Roles y con `automountServiceAccountToken: false` | ✅ |
| Identidad de workload para acceso a la nube | GKE Workload Identity activo en el clúster; hoy ningún pod necesita acceder a servicios de Google Cloud | ✅ |
| Gestión de secretos | Secrets de Kubernetes creados fuera del repositorio y del pipeline | ✅ |
| Gestión centralizada de secretos | External Secrets Operator con GCP Secret Manager | 📋 |
| Requests/limits de recursos, PodDisruptionBudget | Requests y limits en todos los contenedores; PDB con `minAvailable: 1` para la API | ✅ |
| Probes de liveness y readiness | `/health/live` y `/health/ready` | ✅ |
| Nodos endurecidos | Nodos privados sin IP pública, Shielded Nodes con Secure Boot, cuenta de servicio de nodos con roles mínimos | ✅ |
| Control de admisión | Kyverno exige la firma de la imagen de la API antes de crear el pod (ADR-027) | ✅ |
| Seguridad en runtime | Falco con driver *modern eBPF* en un namespace propio; detecta shells en contenedores, lecturas de archivos sensibles y escaladas de privilegios, y envía las alertas a Cloud Logging (ADR-023) | ✅ |

## 6. Seguridad de la API

| Control | Detalle | Estado |
|---|---|---|
| Autenticación | Access tokens JWT de un IdP OIDC (Auth0 con Google), validando firma (JWKS), `alg`, `iss`, `aud` y `exp` (ADR-009) | ✅ |
| Autorización | Permisos `read:vulnerabilities` (endpoints 1 y 3) y `write:remediations` (endpoint 2); el equipo sale del claim del token | ✅ |
| Validación de entrada | `ReadJSON` limita el cuerpo a 1 MB, rechaza campos no definidos (`DisallowUnknownFields`) y más de un valor JSON, y traduce los errores de decodificación con `errors.As` a mensajes controlados | ✅ |
| Llamadas salientes a NVD (SSRF) | La URL base de NVD viene de la configuración del operador (`NVD_BASE_URL`), nunca de la petición del usuario. `LoadConfig()` exige que sea `https` con host y limita el timeout a 1–60 s. El usuario solo aporta el `cve_id`, validado con regex y enviado como parámetro con `url.Values` | ✅ |
| Errores sin detalle interno | `ErrorJSON` responde 500 por defecto y, en errores 5xx, envía un mensaje genérico; el detalle va al log (CWE-209) | ✅ |
| Headers de seguridad | En `/docs`: CSP estricta, `X-Content-Type-Options: nosniff` y `Referrer-Policy: no-referrer`. Falta extenderlos a `/api/v1` junto con `Cache-Control: no-store` | 🟡 |
| TLS | Terminado en el balanceador con certificado administrado, redirección de HTTP a HTTPS y política TLS 1.2+ | ✅ |
| Rate limiting por cliente | Respuesta `429` con `Retry-After` (Valkey) y por IP en el borde (Cloud Armor) | 📋 |

### Equipo y permisos en el access token

Una Action de Auth0 decide qué equipo y qué permisos lleva cada token (ADR-009 y ADR-024). Estos son dos tokens reales del 14 de diciembre, con el identificador de Google recortado:

**Usuario con equipo asignado** (un administrador fijó `app_metadata.team` en Auth0):

```json
{
  "https://vuln-tracker/team": "cloudsec",
  "iss": "https://vuln-tracker.us.auth0.com/",
  "sub": "google-oauth2|1103…",
  "aud": "https://vuln-tracker.api",
  "scope": "read:vulnerabilities write:remediations",
  "client_id": "5wc0Ie5hOPvZxEiQ2oYX9piJDUIM1kVn",
  "permissions": ["read:vulnerabilities", "write:remediations"]
}
```

**Evaluador con una cuenta de Google personal** (modo evaluación activo):

```json
{
  "https://vuln-tracker/team": "evaluacion",
  "iss": "https://vuln-tracker.us.auth0.com/",
  "sub": "google-oauth2|1096…",
  "aud": "https://vuln-tracker.api",
  "scope": "read:vulnerabilities write:remediations",
  "client_id": "5wc0Ie5hOPvZxEiQ2oYX9piJDUIM1kVn",
  "permissions": []
}
```

| | Usuario con equipo asignado | Evaluador |
|---|---|---|
| Equipo (`https://vuln-tracker/team`) | El de `app_metadata.team`, que solo un administrador puede cambiar | `evaluacion`, fijo: queda aislado de los equipos reales |
| `permissions` | Los de su rol en Auth0 (RBAC): `viewer` solo lee; `remediator` lee y registra | Vacío: no tiene rol asignado |
| `scope` | Los permisos pedidos al iniciar sesión | La Action agrega `read:vulnerabilities` y `write:remediations` |
| Quién lo habilita | Un administrador, usuario por usuario | El secreto `EVALUATION_MODE=true` de la Action; en producción va en `false` |
| Si no cumple ninguna regla | — | La Action niega el acceso y no se emite token |

La API acepta el permiso si viene en `permissions` o en `scope`, y en los dos casos exige además firma, emisor, audiencia y vigencia válidos. El equipo siempre sale del token: un `team` en el body se rechaza con 400. Por eso lo que registra un evaluador no se mezcla con el riesgo pendiente de `cloudsec` ni de ningún otro equipo.

### OWASP API Security Top 10 (2023)

| Riesgo | Control en vuln-tracker | Estado |
|---|---|---|
| API1 · Autorización a nivel de objeto (BOLA) | El equipo sale del claim del token, no del body: nadie registra remediaciones a nombre de otro equipo | ✅ |
| API2 · Autenticación rota | Validación estricta del JWT: firma, `alg`, `iss`, `aud` y `exp` | ✅ |
| API3 · Autorización a nivel de propiedad | `ReadJSON` rechaza campos no definidos (por ejemplo, `"team"` o `"admin": true` enviados para escalar privilegios); respuestas con DTOs sin campos internos | ✅ |
| API4 · Consumo de recursos sin límite | Cuerpo limitado a 1 MB, timeouts del servidor y del cliente NVD, caché y limitador hacia NVD | ✅ · 📋 rate limit por cliente |
| API5 · Autorización a nivel de función | Permisos por ruta (`read:vulnerabilities`, `write:remediations`) | ✅ |
| API6 · Flujos de negocio sensibles | Límite más estricto en el `POST` de remediaciones | 📋 |
| API7 · SSRF | URL de NVD desde la configuración del operador y solo `https`; `cve_id` validado con regex y enviado con `url.Values`; NetworkPolicy de salida solo por 443 | ✅ |
| API8 · Mala configuración de seguridad | Errores 5xx sin detalle interno, CSP en `/docs`, TLS 1.2+ y configuración validada al arrancar | ✅ |
| API9 · Gestión de inventario | Solo rutas versionadas (`/api/v1`), todas documentadas en `openapi/vuln-tracker.yaml` | ✅ |
| API10 · Consumo inseguro de APIs | Respuestas de NVD con timeout, límite de 5 MB, decodificación tipada y reintentos acotados; los errores de NVD no se propagan al cliente (ADR-017) | ✅ |

### Riesgos

| ID | Riesgo | Mitigación | Estado |
|---|---|---|---|
| RISK-001 | Equipo declarado sin verificar en el endpoint 2 (STRIDE: suplantación y repudio; OWASP API1:2023 y API3:2023; CWE-639) | El equipo sale del claim del token (`app_metadata.team`, que solo un administrador puede modificar; nunca `user_metadata`, que edita el propio usuario) y la persona sale de `sub`. Un campo `team` en el body se rechaza con 400 | ✅ Corregido |
| RISK-002 | PostgreSQL del clúster sin TLS | La NetworkPolicy solo deja llegar a la API y al migrador. En producción, Cloud SQL con IP privada y TLS | Aceptado |

**Riesgos residuales.** El token mitiga la suplantación desde el cliente, pero no todo:

- **Cuentas de administración de Auth0**: quien administra el tenant puede asignar cualquier equipo. Se mitiga con MFA en la cuenta de administración y pocos administradores.
- **Robo de tokens**: un token robado sirve hasta que expira. Se mitiga con tokens de vida corta, solo HTTPS y sin guardar tokens en logs.
- **Asignación incorrecta del equipo**: un error humano al editar `app_metadata`. Se mitiga con la auditoría de Auth0 (registro de cambios de usuarios).
- **Modo evaluación** (ADR-024): mientras está activo, cualquier cuenta de Google verificada entra al equipo `evaluacion` con permiso de escritura. Queda aislado de los demás equipos y se desactiva al terminar la evaluación.

## 7. Logs, auditoría y trazabilidad

| Control | Detalle | Estado |
|---|---|---|
| Logs estructurados en JSON | `log/slog`; Cloud Logging indexa los campos | ✅ |
| Identificador de petición | `X-Request-ID` generado en cada petición (middleware `RequestID` de chi) e incluido en el log de auditoría | ✅ |
| Trazas de auditoría | Cada remediación guarda quién la registró (`sub`), el equipo y la fecha | ✅ |
| Log de auditoría por petición | Una línea JSON por petición a `/api/v1` con `audit: true`, `request_id`, `sub`, equipo, método, ruta, resultado y duración, incluidos los rechazos 401 y 403. Sin token, body ni IP (ADR-028). Filtro en Cloud Logging: `jsonPayload.audit=true` | ✅ |
| Trazas distribuidas | OpenTelemetry (servidor HTTP, cliente NVD, base de datos) | 📋 |
| Métricas | Prometheus `/metrics`, accesible solo dentro del clúster | 📋 |
| Observabilidad de red | Hubble (Dataplane V2): flujos entre pods y conexiones bloqueadas por NetworkPolicies (EX-010) | 📋 |
| Alertas de runtime | Falco envía sus alertas en JSON a Cloud Logging | ✅ |

## 8. Seguridad del state de Terraform

El state de Terraform describe toda la infraestructura y puede contener datos sensibles (identificadores, direcciones y, en algunos recursos, secretos). Se guarda en un bucket de Cloud Storage creado por `deploy/terraform/bootstrap/`.

| Control | Detalle | Estado |
|---|---|---|
| Bloqueo de acceso público | `public_access_prevention = "enforced"`: el bucket no puede hacerse público aunque se asigne un permiso por error | ✅ |
| Acceso uniforme | `uniform_bucket_level_access = true`: sin ACL por objeto; el acceso se controla solo con IAM | ✅ |
| Versionado | Permite recuperar una versión anterior del state si se corrompe o se borra | ✅ |
| Retención de versiones | Regla de ciclo de vida: se conservan las 10 versiones anteriores y se eliminan las más antiguas | ✅ |
| Protección contra borrado | `force_destroy = false`: un `terraform destroy` no elimina el bucket si contiene archivos | ✅ |
| Bloqueo de concurrencia | El backend `gcs` crea un archivo `.tflock` durante cada operación y evita que dos `apply` simultáneos corrompan el state | ✅ |
| Cifrado | En reposo con llaves administradas por Google y en tránsito con TLS | ✅ |
| State fuera del repositorio | `*.tfstate`, `*.tfvars` y `*.tfplan` están excluidos en `deploy/.gitignore` | ✅ |
| Plan revisado antes de aplicar | `terraform plan` antes de cada `terraform apply`; se aplica solo lo revisado | ✅ |
| Cifrado con llave propia (CMEK) | Llave de Cloud KMS para cifrar el bucket, con rotación y control de quién puede usarla | 📋 |
| Logs de auditoría de acceso a datos | Cloud Audit Logs (`DATA_READ` / `DATA_WRITE`) para registrar quién lee o modifica el state | 📋 |
