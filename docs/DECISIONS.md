# Decisiones de arquitectura y seguridad

Registro de las decisiones tomadas en el proyecto: qué se decidió, por qué y qué alternativas se descartaron.

> Estados: **Aceptada** · **Propuesta** (pendiente de confirmar) · **Evolución** (documentada, fuera del alcance de esta versión)

## Índice

| ID | Decisión | Estado |
|---|---|---|
| ADR-001 | Clúster GKE Standard zonal nuevo y endurecido | Aceptada |
| ADR-002 | State de Terraform en Cloud Storage con bootstrap separado | Aceptada |
| ADR-003 | CI/CD en GitHub Actions | Aceptada |
| ADR-004 | Escaneo de IaC solo con Checkov | Aceptada |
| ADR-005 | Cadena de suministro: SBOM con Syft y escaneo con Grype | Aceptada |
| ADR-006 | Artifact Registry como registry de imágenes | Aceptada |
| ADR-007 | Despliegue con manifiestos de Kubernetes; Helm como plus | Aceptada |
| ADR-008 | RollingUpdate como estrategia de despliegue | Aceptada |
| ADR-009 | Autenticación delegada en un IdP OIDC (Auth0 con Google) | Aceptada |
| ADR-010 | PostgreSQL como base de datos | Aceptada |
| ADR-011 | Migraciones de base de datos con goose en un initContainer | Aceptada |
| ADR-012 | Valkey para caché compartida, lock distribuido y limitador de peticiones hacia NVD | Aceptada |
| ADR-013 | Arquitectura n capas con inyección de dependencias | Aceptada |
| ADR-014 | chi como router HTTP | Aceptada |
| ADR-015 | Logger estructurado con `log/slog` | Aceptada |
| ADR-016 | Apagado ordenado del servidor y probes de salud separadas | Aceptada |
| ADR-017 | Integración resiliente con la API de NVD | Aceptada |
| ADR-018 | Cliente oficial `valkey-go` con lock y limitador incluidos | Aceptada |
| ADR-019 | Swagger UI embebido en el binario y servido en `/docs` | Aceptada |
| ADR-020 | Imágenes de contenedor: distroless para la API, endurecidas en GKE y públicas en local | Aceptada |
| ADR-021 | Firma keyless con Cosign y verificación antes de desplegar | Aceptada |
| ADR-022 | RBAC de Kubernetes de mínimo privilegio para el pipeline | Aceptada |
| ADR-023 | Seguridad en runtime con Falco | Aceptada |
| ADR-024 | Modo evaluación en Auth0 para revisores externos | Aceptada |
| ADR-025 | Trunk-based development y versiones con SemVer | Aceptada |
| ADR-026 | Docker Compose para el entorno local | Aceptada |
| ADR-027 | Kyverno para exigir la firma de la imagen al admitir el pod | Aceptada |
| ADR-028 | Log de auditoría por petición | Aceptada |
| ADR-029 | Cuarto nodo en el clúster | Aceptada |
| ADR-030 | Tablero web complementario en `frontend/` | Aceptada |
| ADR-031 | Listado de remediaciones solo del equipo del token | Aceptada |

---

## ADR-001 · Clúster GKE Standard zonal nuevo y endurecido

**Contexto.** El reto pide NetworkPolicies, Pod Security Standards y RBAC. Existía un clúster previo en el proyecto sin un dataplane que aplicara NetworkPolicies, con nodos públicos y con la cuenta de servicio por defecto de Compute.

**Decisión.** Crear un clúster nuevo con Terraform: GKE Standard zonal (`us-east1-b`), Dataplane V2 (Cilium/eBPF), nodos privados con Cloud NAT, cuenta de servicio de nodos con roles mínimos, Workload Identity, Shielded Nodes con Secure Boot, Binary Authorization y Security Posture.

**Por qué.**
- Dataplane V2 solo se define al crear el clúster; sin él, las NetworkPolicies se aceptan pero no se aplican.
- Zonal: la tarifa de gestión la cubre el crédito gratuito de GKE (ver [COST.md](COST.md)).
- Los nodos COS no permiten módulos de kernel y son compatibles con el driver *modern eBPF* de Falco.

**Descartado.** Reutilizar el clúster anterior (no se pueden habilitar las NetworkPolicies sin recrearlo) y GKE Autopilot (restringe workloads privilegiados como Falco).

## ADR-002 · State de Terraform en Cloud Storage con bootstrap separado

**Decisión.** El bucket del state se crea en `deploy/terraform/bootstrap/` con state local; el clúster usa ese bucket como backend `gcs`.

**Por qué.** Resuelve el problema de "huevo y gallina" (el bucket debe existir antes de guardar el state). El backend `gcs` trae bloqueo nativo, así que no se necesita una tabla de bloqueo como DynamoDB en AWS. Los controles del bucket están en la [sección 8 de SECURITY.md](SECURITY.md#8-seguridad-del-state-de-terraform).

## ADR-003 · CI/CD en GitHub Actions

**Decisión.** Pipeline en `.github/workflows/pipeline.yml`, con etapas equivalentes a un pipeline corporativo basado en Jenkins.

**Por qué.**
- El repositorio vive en GitHub: los evaluadores ven las ejecuciones sin infraestructura adicional.
- OIDC hacia Google Cloud (Workload Identity Federation): sin llaves de servicio de larga duración.
- El mismo token OIDC permite firmar imágenes de forma keyless con Cosign.

**Descartado.** Jenkins (requiere operar un servidor propio y credenciales estáticas hacia la nube) y DefectDojo (no aporta en este alcance; los hallazgos quedan como artefactos SARIF).

## ADR-004 · Escaneo de IaC solo con Checkov

**Decisión.** Checkov revisa Terraform, manifiestos de Kubernetes, el Helm chart y el Dockerfile. hadolint complementa el análisis específico del Dockerfile.

**Por qué.** Una sola herramienta cubre todos los formatos de IaC del repositorio y evita hallazgos duplicados y tiempo de pipeline.

**Descartado.** KICS (cobertura equivalente a Checkov, redundante) y Kubescape (solapa con Checkov en manifiestos).

## ADR-005 · Cadena de suministro: SBOM con Syft y escaneo con Grype

**Decisión.** Syft genera el SBOM (SPDX) una sola vez por build; Grype escanea **ese mismo SBOM**; ese mismo SBOM se firma y se adjunta a la imagen como atestación con Cosign.

**Por qué.**
- Enfoque centrado en el SBOM: lo que se escanea es exactamente lo que se publica y se atesta.
- Separación de responsabilidades: generación del inventario y análisis de vulnerabilidades en herramientas distintas.
- Se alinea con el dominio del servicio: una API que gestiona vulnerabilidades debe tener su propia cadena de suministro trazable.

**Descartado.** Trivy como herramienta única (más simple y rápida, pero mezcla inventario y análisis en un solo componente).

## ADR-006 · Artifact Registry como registry de imágenes

**Decisión.** Artifact Registry administrado, con tags inmutables, acceso por IAM (el pipeline escribe, los nodos solo leen) y escaneo continuo con Artifact Analysis.

**Por qué.** Cubre la consideración 7 del reto (firmas, control de acceso y escaneo continuo) sin operar infraestructura adicional. Las firmas y atestaciones de Cosign se guardan como artefactos OCI en el mismo registry.

**Descartado.** Harbor dentro del clúster: requiere varios GB de memoria, suma costo y superficie de ataque, y hay que operarlo y asegurarlo. Es una alternativa válida para entornos multinube u on-premise.

## ADR-007 · Despliegue con manifiestos de Kubernetes; Helm como plus

**Decisión.** El pipeline despliega con los manifiestos de `deploy/k8s/`, aplicando la imagen por digest. El Helm chart de `deploy/helm/vuln-tracker/` queda como método de instalación alternativo (EX-007).

**Por qué.** Los manifiestos son explícitos y revisables línea por línea, sin lenguaje de plantillas.

## ADR-008 · RollingUpdate como estrategia de despliegue

**Decisión.** `RollingUpdate` con `maxSurge: 1` y `maxUnavailable: 0`, readiness probe, PodDisruptionBudget y rollback automático (`kubectl rollout undo`) si el rollout falla en el pipeline.

**Por qué.** No requiere componentes adicionales y garantiza cero pods no disponibles durante el despliegue.

**Evolución (EX-008).** Canary o blue/green con Argo Rollouts o división de tráfico con Gateway API.

## ADR-009 · Autenticación delegada en un IdP OIDC (Auth0 con Google)

**Contexto.** vuln-tracker se plantea como una plataforma interna de postura de vulnerabilidades en la nube: los equipos de ingeniería consultan la exposición y registran remediaciones. Quien la evalúa es externo y no debería tener que crear credenciales ni escribir una contraseña en un sitio desconocido.

**Decisión.** La API no gestiona identidades: es un **servidor de recursos OAuth 2.0** que solo valida access tokens JWT emitidos por un IdP OIDC. Para la demostración, el IdP es **Auth0** (plan gratuito) con inicio de sesión de **Google**:

- **Validación en la API:** firma con las llaves públicas del IdP (JWKS, en caché y con rotación), algoritmo esperado, `iss`, `aud` (específica de la API), `exp` y `nbf`. Librerías genéricas (`golang-jwt/jwt/v5` y `MicahParks/keyfunc/v3`), sin SDK de un proveedor.
- **Autorización por permisos:** `read:vulnerabilities` (endpoints 1 y 3) y `write:remediations` (endpoint 2), agrupados en los roles `viewer`, `remediator` y `admin`, más un claim con el equipo del usuario. Un `remediator` solo registra remediaciones de su equipo.
- **Acceso de evaluadores:** sin registro con contraseña. Una Action de Auth0 decide quién entra: un usuario con equipo asignado por un administrador (`app_metadata.team`), un correo **verificado por Google** de un dominio corporativo permitido (comparación exacta del dominio, nunca "contiene") o, con el modo evaluación activo, cualquier cuenta de Google verificada (ADR-024). El resto se rechaza.
- La validación queda detrás de una interfaz (`token.TokenValidator`); el emisor y la audiencia son configuración (`AUTH_ISSUER` y `AUTH_AUDIENCE`).

**Por qué.**
- No construir autenticación propia: contraseñas, emisión, refresh y revocación quedan en un proveedor especializado. La superficie de ataque propia se reduce a validar tokens.
- El evaluador entra con su cuenta de Google en dos clics desde Swagger UI o el frontend, y nadie envía credenciales.
- **Portabilidad al entorno corporativo:** la API valida tokens OIDC estándar, no tokens propios de Auth0. Para usar Okta como IdP corporativo basta con apuntar `AUTH_ISSUER` y `AUTH_AUDIENCE` a su servidor de autorización. El único ajuste de código es el nombre del claim de permisos: Auth0 usa `permissions` y Okta usa `scp`.

**Controles.** MFA en la cuenta administradora del tenant, audiencia específica de la API, tokens de vida corta y cliente OAuth de Google propio (no las llaves de desarrollo del IdP).

**Riesgo aceptado.** Si el IdP no está disponible, no se emiten tokens nuevos. Evolución: acceso de emergencia (*break-glass*, EX-006).

**Descartado.** JWT propio con registro, login y refresh en la API (más código crítico propio y obliga a distribuir credenciales a los evaluadores). Okta Integrator Free Plan (la plataforma corporativa de referencia, pero el inicio de sesión social y la asignación automática de roles requieren más configuración; además, sus términos lo limitan a desarrollo). Google directo como emisor (sus access tokens no son JWT validables por la API y no permite permisos propios).

## ADR-010 · PostgreSQL como base de datos

**Decisión.** PostgreSQL para los hallazgos por equipo: qué CVE se registró como corregido, quién lo registró (`sub` del token) y cuándo. Dentro del clúster para la evaluación; Cloud SQL con IP privada en producción.

**Por qué.** Persistencia que sobrevive a reinicios de pods, restricción única por equipo y CVE (registrar dos veces el mismo CVE no lo duplica), restricciones `CHECK` sobre el formato del CVE, del equipo y de la severidad, y transacciones.

## ADR-011 · Migraciones de base de datos con goose en un initContainer

**Decisión.** goose con migraciones SQL embebidas en el binario (`go:embed`). La misma imagen trae un segundo binario, `vuln-tracker-migrate`, que corre como initContainer del Deployment de la API: aplica el esquema y termina antes de que arranque la API. En local, Docker Compose lo ejecuta como un servicio previo.

**Por qué.**
- Solo se crea el esquema, sin datos: cumple la consideración 5 (no precargar la base de datos).
- Con varias réplicas, el bloqueo de goose en PostgreSQL (*advisory lock*) evita que dos pods migren al mismo tiempo.
- No hace falta un Job aparte ni un paso extra en el pipeline: la migración va atada a la versión que se despliega.

**Evolución.** Un usuario de base de datos con permisos DDL solo para el migrador, distinto del usuario de la aplicación.

**Descartado.** Atlas (funciones relevantes de pago) y crear las tablas al arrancar la API (mezcla el esquema con el arranque y no deja historial de versiones).

## ADR-012 · Valkey para caché compartida, lock distribuido y limitador de peticiones hacia NVD

**Contexto.** La API corre con 2 réplicas y la API de NVD limita las peticiones (5 cada 30 segundos sin API key, 50 con API key). Con una caché en memoria, cada réplica consultaría NVD por separado.

**Decisión.** Un servidor compatible con Redis (Valkey, ver *Implementación*) como única pieza que coordina el acceso a NVD:
- **Caché con TTL** para los conteos por severidad y los CVE consultados, compartida por todas las réplicas.
- **Lock distribuido** (`SET clave valor NX PX <ttl>`): un bloqueo compartido entre réplicas que garantiza que solo una haga el trabajo a la vez. Cuando la caché vence, solo la réplica que obtiene el lock consulta NVD; las demás esperan y leen el resultado de la caché. Evita la *estampida de caché* (*cache stampede*): que todas las réplicas consulten NVD al mismo tiempo.
- **Limitador de tasa distribuido**: entre todas las réplicas no se supera la cuota de NVD.

**Por qué.** Resuelve los tres problemas entre réplicas con un solo componente.

**Seguridad.** Autenticación con contraseña o ACL (Secret de Kubernetes), sin exposición fuera del namespace, NetworkPolicy que solo permite el puerto 6379 desde la API, contenedor non-root compatible con PSS `restricted` y sin persistencia en disco (los datos son regenerables desde NVD).

**Descartado.** Caché en memoria por réplica con `singleflight` (solo coordina dentro de un pod, no entre réplicas).

**Implementación.** Valkey (fork de Redis bajo licencia BSD-3, gobernado por la Linux Foundation y compatible con el protocolo y los clientes de Redis), con la Docker Hardened Image copiada a Artifact Registry y fijada por digest. Se eligió por licencia: Redis pasó a SSPL en 2024 y luego a AGPLv3.

## ADR-013 · Arquitectura n capas con inyección de dependencias

**Decisión.** La API se organiza en capas con responsabilidades separadas y dependencias en un solo sentido:

```
router (chi)
  controller
    service
      repository (interfaz)
        implementado por: database/postgresql
```

- **Router:** define las rutas, los middlewares y los grupos protegidos con autenticación.
- **Controller:** traduce HTTP a llamadas del servicio: decodifica y valida la entrada, y arma la respuesta y el código de estado. No contiene lógica de negocio.
- **Service:** reglas de negocio (sumarizar por severidad, validar que el CVE exista en NVD, excluir los corregidos). No conoce HTTP ni SQL.
- **Repository:** se divide en dos partes. El **repositorio abstracto** es una interfaz que define el contrato (los métodos que el servicio necesita). El **repositorio concreto** implementa ese contrato contra PostgreSQL. El servicio depende solo de la interfaz.
- **Inyección de dependencias por constructor**, sin frameworks: cada capa recibe sus dependencias al crearse (`NewService(repo, nvdClient, cache)`) y todo se conecta en un único punto de composición, el `main`.

El código vive bajo `internal/`. El compilador de Go no permite que otro módulo importe paquetes que estén dentro de un directorio `internal/`. Así, las capas quedan encapsuladas como detalle de implementación de este servicio y no como una API pública que alguien más pueda empezar a usar.

**Por qué.**
- Principios SOLID aplicados con medida, sin sobreingeniería para un servicio de tres endpoints: responsabilidad única por capa e inversión de dependencias (el servicio depende de una abstracción, no de PostgreSQL).
- Pruebas unitarias del servicio con implementaciones falsas del repositorio, del cliente de NVD y de la caché, sin base de datos ni red (NFR-011).
- Cambiar la persistencia o el cliente externo no afecta a las capas superiores.

**Descartado.** Arquitectura hexagonal o DDD completa (demasiadas capas y conceptos para el alcance) y frameworks de inyección de dependencias como `uber-go/fx` o `google/wire` (agregan dependencias y abstracción que no se necesitan con constructores explícitos).

## ADR-014 · chi como router HTTP

**Decisión.** `go-chi/chi` como router.

**Por qué.**
- Es compatible con `net/http`: los controllers son `http.Handler` estándar, sin un contexto propio del framework. Si se cambia el router, los controllers no cambian.
- Middlewares componibles por grupo de rutas: identificador de petición, recuperación de *panics*, timeouts, autenticación solo en el grupo protegido y registro de auditoría.
- Es liviano y sin dependencias transitivas, lo que reduce la superficie que revisan govulncheck y Grype.
- Es un router de uso extendido en la industria y en equipos de ingeniería de gran escala, así que el código resulta familiar para quien lo revise.

**Seguridad.** El middleware `RealIP` de chi confía en las cabeceras `X-Forwarded-For` y `X-Real-IP`. Solo se usa detrás del balanceador, que reescribe esas cabeceras. Si no, un cliente podría falsificar su IP en los registros de auditoría.

**Descartado.** `net/http` con el `ServeMux` de Go 1.22 (es válido y no agrega dependencias, pero no tiene grupos de rutas ni middlewares por subárbol, que habría que construir a mano), Gin y Echo (usan un contexto propio que acopla los controllers al framework) y Fiber (no es compatible con `net/http`).

## ADR-015 · Logger estructurado con `log/slog`

**Decisión.** El paquete `internal/pkg/logger` expone `Init()`, que devuelve un `*slog.Logger` inyectado en `application` (sin variables globales). Escribe JSON por defecto y texto con `LOG_FORMAT=text`; el nivel se define con `LOG_LEVEL`.

**Por qué.** Cloud Logging indexa los campos del JSON (`cve_id`, `actor`, `status`), necesarios para los logs de auditoría. `slog` es parte de la librería estándar: no agrega dependencias a la cadena de suministro.

**Descartado.** Logger propio con `log` y texto plano (sin campos ni niveles estructurados) y `uber-go/zap` (agrega dependencias; puede conectarse más adelante como motor de `slog` sin cambiar el código).

## ADR-016 · Apagado ordenado del servidor y probes de salud separadas

**Contexto.** En cada despliegue (RollingUpdate) Kubernetes envía `SIGTERM` a los pods viejos y, si no terminan en 30 s (`terminationGracePeriodSeconds`), los mata. Si el proceso termina de golpe, se cortan las peticiones en curso.

**Decisión.**
- **Apagado ordenado (*graceful shutdown*):** el servidor HTTP corre en una goroutine; `main` espera en un `select` entre un canal de errores del servidor y la señal de apagado (`signal.NotifyContext` con `SIGTERM` y `SIGINT`). Al recibir la señal, `srv.Shutdown` deja de aceptar conexiones nuevas y termina las peticiones en curso, con un límite de 20 s (por debajo de los 30 s de Kubernetes).
- **Timeouts del servidor:** `ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout` e `IdleTimeout`, para que una conexión lenta no retenga recursos (Slowloris, gosec G112).
- **Probes separadas, fuera de `/api/v1`:** `/health/live` (el proceso responde; si falla, Kubernetes reinicia el pod) y `/health/ready` (las dependencias responden; si falla, Kubernetes deja de enviarle tráfico sin reiniciarlo). El readiness consulta una lista de `HealthChecker` (interfaz `Name()` + `Check(ctx)`), así `SystemController` no conoce el dominio ni los detalles de cada dependencia, y no expone el detalle de los errores.

**Por qué.** Es un atributo de **disponibilidad y resiliencia**: los despliegues y reinicios no cortan peticiones (cero tiempo de inactividad junto con `maxUnavailable: 0`), un pod con una dependencia caída sale del balanceo en lugar de responder errores, y las conexiones lentas no agotan el servidor.

## ADR-017 · Integración resiliente con la API de NVD

**Contexto.** NVD es una dependencia externa lenta e inestable: responde 503 con frecuencia, aplica límites de peticiones (5 por 30 s sin API key y 50 por 30 s con ella) y contiene más de 330 mil CVEs.

**Decisión.** Un cliente propio en `internal/nvd`, detrás de la interfaz `nvd.Client`, con:

- **Conteo sin descargar datos:** `resultsPerPage=1` y lectura de `totalResults`, con un filtro `cvssV3Severity` por severidad. UNKNOWN = total − suma de las cuatro severidades v3 (supuesto S-5 de [DESIGN.md](DESIGN.md)).
- **Timeout** configurable (`NVD_TIMEOUT`, 1–60 s) y **cancelación por contexto**: si la petición del usuario termina, se cortan la llamada y las esperas.
- **Reintentos** solo ante errores transitorios (429, 502, 503, 504 y fallas de red), hasta 3 intentos, con espera exponencial (1 s, 2 s). Se respeta `Retry-After` (segundos o fecha HTTP) con un tope de 30 s. Los errores definitivos (403, JSON inválido) no se reintentan.
- **Seguridad de la llamada saliente:** URL base desde la configuración y solo `https`; API key en el header `apiKey`, nunca en la URL, en los logs ni al serializar la configuración; parámetros con `url.Values`; severidad validada contra una lista cerrada y `cve_id` validado con regex antes de llamar (OWASP API7); respuesta limitada a 5 MB (OWASP API10).
- **Severidad de un CVE:** se usa CVSS v3.1 y, si no existe, v3.0, prefiriendo la métrica de NVD (`Primary`) sobre la de otras fuentes; sin v3, UNKNOWN.

**Por qué.** Es un atributo de **resiliencia**: una falla puntual de NVD no se convierte en un error para el usuario, y una falla prolongada no retiene recursos indefinidamente. La interfaz permite probar el servicio sin red.

**Complemento.** La caché compartida, el lock distribuido contra la estampida de caché y el limitador de peticiones hacia NVD van en Valkey (ADR-012), para que varias réplicas no multipliquen las llamadas.

## ADR-018 · Cliente oficial `valkey-go` con lock y limitador incluidos

**Contexto.** El servidor de caché es Valkey (ADR-012). Para hablarle desde Go hay dos clientes compatibles: `redis/go-redis/v9` y `valkey-io/valkey-go`. La caché del resumen necesita, además de leer y escribir, dos primitivas concurrentes: un **lock distribuido** (contra la estampida de caché) y un **limitador de peticiones compartido** entre réplicas (para no superar la cuota de NVD).

**Decisión.** `valkey-io/valkey-go`, el cliente oficial del proyecto Valkey, usando sus paquetes `valkeylock` (lock distribuido) y `valkeylimiter` (limitador). La lógica propia se limita a la del negocio: buscar el resumen en la caché, calcularlo si no está, guardarlo y servir la copia de respaldo si NVD falla.

| Criterio | `go-redis/v9` | `valkey-go` (elegido) |
|---|---|---|
| Lock distribuido | Hay que escribirlo (`SET NX PX` y liberación segura con Lua) | Incluido: `valkeylock` |
| Limitador de peticiones | Hay que escribirlo o sumar otra librería (`redis_rate`) | Incluido: `valkeylimiter` |
| Caché con protección contra estampida | Hay que escribirla | Disponible: `valkeyaside` |
| Rendimiento | Muy bueno | *Auto-pipelining*: mejor en alta concurrencia |
| Coherencia | Cliente de Redis contra un servidor Valkey | Servidor, cliente y licencia del mismo proyecto |
| Servicio administrado | Compatible | Paquete `valkeygcp` para Memorystore for Valkey en GCP |
| Comunidad | Mucho mayor (decenas de miles de proyectos dependientes) | Menor, pero es el cliente oficial y mantenido |

**Por qué.**
- **No reinventar primitivas concurrentes críticas.** Un lock o un limitador escritos a mano son fuente clásica de errores sutiles: liberar el lock que tomó otra réplica, condiciones de carrera al expirar, ventanas de conteo mal calculadas. Es el mismo criterio que con la autenticación (ADR-009): usar implementaciones probadas.
- Menos código propio que mantener, probar y auditar.
- Camino directo a producción: el contenedor de Valkey se reemplaza por **Memorystore for Valkey** sin cambiar el cliente.

**Riesgo aceptado.** Comunidad más pequeña que la de go-redis, es decir, menos ojos revisando el código de la dependencia. Se mitiga con el análisis de govulncheck y Grype en cada PR y con la versión fijada en `go.sum`.

**Descartado.** `go-redis/v9` con lock y limitador propios (más código crítico propio) y la caché en memoria por réplica (cada réplica consultaría NVD por separado y multiplicaría las peticiones).


## ADR-019 · Swagger UI embebido en el binario y servido en `/docs`

**Decisión.** La especificación OpenAPI 3.1 (`openapi/vuln-tracker.yaml`) y los archivos de Swagger UI se embeben en el binario con `go:embed` y se sirven en `/docs`. El botón **Authorize** inicia sesión con Auth0 (OAuth 2.0 con PKCE) y cada llamada de prueba sale con el access token.

**Por qué.**
- El evaluador prueba la API desde el navegador, sin Postman ni copiar tokens a mano.
- El contrato viaja con la versión desplegada: no hay un servidor de documentación aparte ni archivos que se desincronicen.
- Los archivos se sirven desde la propia API, sin CDN: la CSP de `/docs` solo permite scripts propios y conexiones a la API y a Auth0, y bloquea scripts inline y `frame-ancestors`.

**Riesgo aceptado.** `/docs` es público. No expone datos: cada llamada a `/api/v1` sigue exigiendo un token válido.

**Descartado.** Swagger UI desde un CDN (dependencia externa que no controla la CSP) y generar la especificación desde anotaciones en el código con `swaggo` (el contrato queda acoplado a comentarios del código; se prefiere escribir el contrato primero).

## ADR-020 · Imágenes de contenedor: distroless para la API, endurecidas en GKE y públicas en local

**Decisión.**
- **API:** build multietapa; la imagen final es `gcr.io/distroless/static-debian12:nonroot`, sin shell ni gestor de paquetes, con UID 65532. Las bases se fijan por digest.
- **Valkey en GKE:** Docker Hardened Image copiada a Artifact Registry y fijada por digest.
- **Valkey en local:** la imagen oficial pública `valkey/valkey:8-alpine`, fijada por digest.

**Por qué.** En el clúster se usa lo más endurecido disponible. En local, quien clone el repositorio debe poder levantar el entorno sin acceso al registry privado: la imagen endurecida pide credenciales de Google Cloud y bloquearía a cualquier evaluador.

**Riesgo aceptado.** El entorno local no es idéntico al del clúster en la imagen de la caché. El protocolo y el comportamiento son los mismos; cambia la superficie de ataque, que en local no es relevante.

## ADR-021 · Firma keyless con Cosign y verificación antes de desplegar

**Decisión.** En cada tag `v*.*.*` el pipeline firma la imagen con `cosign sign` en modo keyless (Sigstore con el token OIDC de GitHub Actions) y adjunta el SBOM como atestación (`cosign attest`). El job de despliegue ejecuta `cosign verify` y exige que la firma venga de este workflow (`pipeline.yml`) desde un tag de versión. Si no, no despliega.

**Por qué.** No hay llaves privadas que custodiar ni rotar. La identidad del firmante es el propio workflow, así que una imagen subida a mano al registry no pasa la verificación.

**Complemento (ADR-027).** La firma se exige también en el clúster: Kyverno rechaza cualquier pod de la API cuya imagen no esté firmada por este workflow, aunque alguien la despliegue por fuera del pipeline.

## ADR-022 · RBAC de Kubernetes de mínimo privilegio para el pipeline

**Contexto.** El pipeline entraba al clúster con el rol de IAM `roles/container.developer`, que permite operar sobre casi cualquier objeto en todos los namespaces (hallazgo VULN-024).

**Decisión.**
- En IAM, la cuenta de servicio del pipeline queda solo con `roles/container.clusterViewer`: puede autenticarse en el clúster, pero no tiene permisos sobre los objetos.
- Los permisos reales los da Kubernetes con un Role `deployer` en el namespace `vuln-tracker` (`deploy/k8s/05-deployer-rbac.yaml`), unido a la cuenta de servicio por un RoleBinding. Puede leer, crear y actualizar solo los objetos que despliega (ConfigMaps, Services, Deployments, StatefulSets, NetworkPolicies, Ingress, PodDisruptionBudgets y los objetos de GKE del Ingress).
- El Role no permite borrar, leer Secrets ni ejecutar comandos en pods. El pipeline tampoco aplica el Namespace: lo crea un administrador.

**Por qué.** Si se comprometiera el pipeline, el atacante quedaría limitado a un namespace y sin acceso a credenciales. Se verificó con `kubectl auth can-i` como la cuenta de servicio: 3 acciones permitidas y 6 negadas.

## ADR-023 · Seguridad en runtime con Falco

**Decisión.** Falco con el chart oficial (`falcosecurity/falco` 9.2.2, Falco 0.45.2) en su propio namespace `falco`, con el driver *modern eBPF*. Las alertas salen en JSON por stdout y GKE las envía a Cloud Logging. Las reglas oficiales las instala falcoctl; las reglas propias se cargan desde `deploy/falco/falco_rules.local.yaml` en `/etc/falco/rules.d`.

**Por qué.**
- Los controles del pipeline protegen lo que se despliega; Falco detecta lo que pasa después: shells dentro de un contenedor, lectura de archivos sensibles o escalada de privilegios.
- *Modern eBPF* viene dentro del binario de Falco y funciona en Container-Optimized OS, que no permite cargar módulos de kernel.
- Va en un namespace propio porque necesita acceso privilegiado al nodo, algo que PSS `restricted` del namespace `vuln-tracker` no permite. Su ServiceAccount no tiene ClusterRole: los metadatos de los contenedores los obtiene de containerd.

**Evidencia.** Se dispararon las reglas *Terminal shell in container* y *Read sensitive file untrusted* y las alertas aparecieron en Cloud Logging.

## ADR-024 · Modo evaluación en Auth0 para revisores externos

**Contexto.** El diseño original solo admitía correos corporativos de Mercado Libre verificados por Google. En la práctica, un revisor no inicia sesión con su cuenta corporativa en un dominio desconocido: se parece demasiado a un intento de phishing.

**Decisión.** Un secreto de la Action de Auth0, `EVALUATION_MODE`, permite que cualquier cuenta de Google con correo verificado entre como miembro del equipo `evaluacion`, con permisos de lectura y escritura. En producción el secreto va en `false` y solo aplica el filtro por dominio.

**Por qué.** Nadie tiene que recibir credenciales ni usar su cuenta corporativa en un sitio externo, y la API se prueba con el flujo real de OAuth 2.0.

**Riesgo aceptado.** Es un control relajado a propósito y por tiempo limitado. Cualquier persona con una cuenta de Google puede registrar remediaciones, pero solo en el equipo `evaluacion`, que está separado de los demás equipos. Se desactiva al terminar la evaluación.

## ADR-025 · Trunk-based development y versiones con SemVer

**Decisión.** Ramas cortas por funcionalidad (`feat/`, `fix/`, `ci/`, `docs/`) que se integran a `main` por Pull Request, con Conventional Commits. El pipeline completo de seguridad corre en cada PR. El despliegue solo ocurre con un tag `vMAJOR.MINOR.PATCH` y cada versión queda en [CHANGELOG.md](../CHANGELOG.md).

**Por qué.** `main` siempre queda desplegable, los cambios son pequeños y revisables, y liberar una versión es una decisión explícita. Las ramas remotas se conservan para mantener la trazabilidad del proyecto.

## ADR-026 · Docker Compose para el entorno local

**Decisión.** `docker-compose.yaml` levanta PostgreSQL, Valkey, las migraciones y la API, en ese orden y con chequeos de salud. Las contraseñas vienen de un `.env` que no se versiona (`.env.example` sirve de plantilla).

**Por qué.** Cualquier persona prueba el servicio con tres comandos, sin Kubernetes ni una cuenta de Google Cloud, y el entorno usa la misma imagen de la API que se publica.


## ADR-027 · Kyverno para exigir la firma de la imagen al admitir el pod

**Contexto.** El pipeline verifica la firma con `cosign verify` antes de desplegar (ADR-021), pero el clúster aceptaba cualquier imagen: alguien con permisos podía desplegar una imagen sin firmar con `kubectl apply`. La consideración 7 del reto pide firmas digitales en el registry, y una firma que nadie exige en el clúster es un control a medias.

**Decisión.** Kyverno, con el chart oficial, en su propio namespace y solo con el controlador de admisión. Una `ImageValidatingPolicy` (el tipo estable de Kyverno 1.20 para verificar imágenes; `ClusterPolicy` está deprecado) exige que la imagen de la API (`.../vuln-tracker/api`) tenga una firma keyless de Cosign emitida para el workflow `pipeline.yml` del repositorio desde un tag `v*`. Si no la tiene, el pod se rechaza. Kyverno lee las firmas de Artifact Registry con **Workload Identity**: su ServiceAccount se liga a una cuenta de servicio de GCP con `roles/artifactregistry.reader`, sin llaves.

**Alternativas evaluadas.**

| Opción | Resultado |
|---|---|
| **Gatekeeper con Ratify** (stack de referencia: Mercado Libre usa Gatekeeper) | Descartada. Gatekeeper no verifica firmas por sí solo y necesita Ratify como *external data provider*. Ratify no tiene un proveedor de autenticación para Google Cloud (solo Docker, Secrets de Kubernetes, Azure y AWS ECR): para leer las firmas de Artifact Registry obliga a guardar en el clúster una **llave JSON de larga duración** de una cuenta de servicio, o a renovar un token cada hora con un proceso propio. Eso contradice el diseño sin llaves del proyecto (ADR-003). Además, Ratify es un proyecto *sandbox* de la CNCF y en 2025 tuvo una vulnerabilidad (CVE-2025-27403) en la que sus proveedores de Azure podían filtrar tokens hacia registries de terceros |
| **Binary Authorization** (activado en el clúster) | Descartada para esta versión. No lee firmas de Cosign: requiere una llave en Cloud KMS, un *attestor* y un paso nuevo en el pipeline para crear atestaciones propias |
| **Sigstore policy-controller** | Hace la misma verificación, pero es menos adoptado que Kyverno |
| **Kyverno** | Elegida. Verifica Cosign keyless de forma nativa, se autentica en Artifact Registry con Workload Identity, es un proyecto graduado de la CNCF (como OPA/Gatekeeper) y la política se escribe en YAML |

**Por qué.** Cierra la brecha entre "la imagen está firmada" y "solo corren imágenes firmadas", sin introducir llaves en el clúster.

**Riesgos aceptados.**
- Si Kyverno no responde, se bloquean los despliegues de la API (`failurePolicy: Fail`), pero no los pods que ya corren ni los demás namespaces. Es preferible a admitir una imagen sin verificar.
- PostgreSQL y Valkey no se verifican: son imágenes de terceros fijadas por digest y escaneadas, pero no las firma este pipeline.

**En un entorno ya estandarizado en Gatekeeper**, este control se resolvería con Gatekeeper y Ratify (aceptando su modelo de credenciales) o con Binary Authorization, dejando Gatekeeper para las demás políticas del clúster.

## ADR-028 · Log de auditoría por petición

**Decisión.** Un middleware (`AuditLog`) escribe una línea JSON por cada petición a `/api/v1` con `audit: true`, el `request_id`, el `sub` y el equipo del token, el método, el patrón de la ruta, el código de respuesta y la duración. Va antes de la autenticación, así que también registra los intentos rechazados (401 y 403).

**Por qué.**
- Responde quién hizo qué y cuándo, incluidos los intentos fallidos, que son los que más interesan en una investigación.
- Cloud Logging indexa los campos: `jsonPayload.audit=true` filtra solo la auditoría.
- Se registra el patrón de la ruta (`/api/v1/vulnerabilities/summary`) y no la URL que manda el cliente; nunca el token, el body ni la IP. Así no entra al log nada controlado por el cliente.

**Evolución.** Exportar la auditoría a un bucket o a BigQuery con retención definida (*log sink*) y alertas ante ráfagas de 401 o 403.

## ADR-029 · Cuarto nodo en el clúster

**Contexto.** Cada nodo e2-medium tiene unos 940m de CPU asignables, y los DaemonSets de GKE y Falco ya piden unos 640m por nodo. Con 3 nodos, un reemplazo de nodo spot dejó un pod de Falco sin espacio y no quedaba CPU para Kyverno.

**Decisión.** Subir el node pool de 3 a 4 nodos `e2-medium` spot (`num_nodes = 4`), con un cambio en el mismo node pool que no recrea los nodos existentes.

**Por qué.** Deja margen para Kyverno y para que Falco entre en cualquier nodo después de un reemplazo, por unos USD 9 más al mes (ver [COST.md](COST.md)).

**Descartado.** Bajar las solicitudes de CPU de Falco o de los componentes de GKE (riesgo de que se queden sin CPU bajo carga) y nodos más grandes (cambiar el tipo de máquina recrea el node pool).

## ADR-030 · Tablero web complementario en `frontend/`

**Contexto.** El reto pide una API, y por sí sola no muestra para qué sirve: un equipo consulta cifras, registra lo que corrigió y ve lo que le queda pendiente.

**Decisión.** Un tablero en React que solo consume la API, como complemento y no como parte del alcance del reto: resumen por severidad (endpoint 1), riesgo pendiente del equipo (endpoint 3), registro de corregidas (endpoint 2) y listado (FR-006). El repositorio se separa en `backend/` y `frontend/`.

**Por qué.**
- Da contexto de aplicación de gestión de vulnerabilidades sin cambiar los tres endpoints del reto.
- Vite, React, TypeScript y Ant Design: el mismo stack de otros proyectos, con tipos que siguen el contrato OpenAPI.
- Inicio de sesión con Auth0 (Authorization Code con PKCE) y token en memoria, no en `localStorage`. El equipo se muestra desde el token, pero lo decide la API.
- Sin CORS: en local Vite envía `/api` a la API y en GKE el Ingress sirve ambos en el mismo dominio.
- Las dependencias pasan por `npm audit` en el pipeline; React Router y Vite se subieron de versión mayor porque las anteriores tenían vulnerabilidades conocidas. La tipografía va en el bundle, sin cargar fuentes de terceros.

**Descartado.** Bootstrap (se ve como plantilla y cuesta acercarlo al estilo buscado) y replicar Andes, el design system de Mercado Libre, que no es público.

**Evolución.** Desplegarlo en GKE en su propio pod con nginx sin privilegios, con la misma cadena de firma, admisión con Kyverno y NetworkPolicies que la API.

## ADR-031 · Listado de remediaciones solo del equipo del token

**Decisión.** `GET /api/v1/vulnerabilities/remediated` lista solo las remediaciones del equipo del token, paginadas con `limit` (50 por defecto, máximo 100) y `offset`, y entrega el total para paginar.

**Por qué.**
- Las notas y quién registró cada remediación son información del equipo: no se exponen a otros equipos (OWASP API1:2023).
- El tope de `limit` evita respuestas sin límite (OWASP API4:2023). El orden por fecha y luego por id hace que las páginas no repitan ni salten registros.
- Usa el permiso `read:vulnerabilities`, el mismo de los resúmenes: no hace falta un permiso nuevo en Auth0.

**Descartado.** Un filtro `?team=` como el del endpoint 3, que dejaría ver las notas y los autores de otros equipos. Para mostrar quién registró cada una se usa el `sub` del token, recortado en el tablero, en lugar de agregar el correo al token, que sumaría un dato personal.

---

## Controles implementados en el endpoint 1 (valor agregado)

Cada control tiene un ID estable para poder citarlo desde el código, las pruebas y los demás documentos.

La columna OWASP usa el [OWASP API Security Top 10 (2023)](https://owasp.org/API-Security/editions/2023/en/0x11-t10/). Un guion indica que el control es de disponibilidad o resiliencia y no corresponde a una categoría del Top 10.

### Resiliencia y protección de la cuota de NVD

| ID | Control | Qué hace | OWASP | Código |
|---|---|---|---|---|
| CTL-001 | Caché del resumen | Guarda el resumen en Valkey durante `SUMMARY_CACHE_TTL` (1 h por defecto). Las peticiones siguientes responden en ~1 ms sin consultar NVD | API4:2023 | `services/cached_vulnerability_service.go` |
| CTL-002 | Copia de respaldo (*stale*) | Cada resumen se guarda dos veces: la copia normal (1 h) y una de respaldo (24 h). Si NVD falla y la copia normal venció, se responde la de respaldo con `stale: true`; `generated_at` indica de cuándo es. Es preferible un dato de hace unas horas que un error | — | `services/cached_vulnerability_service.go` |
| CTL-003 | Lock distribuido contra la estampida de caché | Cuando el resumen expira, solo una petición de todas las réplicas consulta NVD; las demás esperan y leen el resultado de la caché. Espera máxima de 5 s | API4:2023 | `internal/cache/lock.go` (`valkeylock`) |
| CTL-004 | Limitador compartido de peticiones a NVD | Cupo común a todas las réplicas con el algoritmo GCRA. Con API key: ráfaga de 5 + 40 por 30 s, máximo 45 en cualquier ventana de 30 s (NVD permite 50). Sin API key: máximo 5 en 30 s. Si el cupo se agota, la petición espera su turno | API4:2023, API10:2023 | `internal/cache/ratelimit.go` (`valkeylimiter`), `internal/nvd/ratelimit.go` |
| CTL-005 | Reintentos con espera exponencial | Ante 429, 502, 503, 504 o errores de red: hasta 3 intentos con esperas de 1 s y 2 s. Cada reintento también pide turno al limitador | API10:2023 | `internal/nvd/client.go` |
| CTL-006 | Respeto de `Retry-After` con tope | Si NVD indica cuánto esperar (en segundos o como fecha HTTP), se respeta, con un tope de 30 s para no bloquear la petición | API10:2023 | `internal/nvd/client.go` |
| CTL-007 | Consultas paralelas con cancelación | Las 5 consultas del resumen van en paralelo; si una falla, se cancelan las demás para no gastar cupo de NVD en un resumen que ya no se puede armar | API4:2023 | `services/vulnerability_service.go` |
| CTL-008 | Fallo abierto ante la caída de Valkey | Caché, lock y limitador son ayudas, no requisitos: si Valkey no responde, cada uno se rinde y el resumen se calcula directo contra NVD. Probado de punta a punta: 200 en 1,39 s con Valkey caído | — | `services/`, `internal/cache/`, `internal/nvd/ratelimit.go` |
| CTL-009 | Plazo propio por operación en Valkey | 500 ms por lectura o escritura. Evita que los reintentos internos de `valkey-go` agoten el tiempo de la petición (hallazgo de la prueba de integración) | API4:2023 | `internal/cache/cache.go` |

### Consumo seguro de la API de NVD

| ID | Control | Qué hace | OWASP | Código |
|---|---|---|---|---|
| CTL-010 | Límite de tamaño de la respuesta | Las respuestas de NVD se leen con un máximo de 5 MB; una respuesta anómala no agota la memoria del pod | API10:2023, API4:2023 | `internal/nvd/client.go` |
| CTL-011 | Timeouts hacia NVD y del endpoint | Timeout HTTP configurable (`NVD_TIMEOUT`, 1 a 60 s) y 25 s para el resumen completo, por debajo del `WriteTimeout` del servidor (30 s) | API4:2023, API10:2023 | `internal/nvd/client.go`, `cmd/api/controllers/vulnerability_controller.go` |
| CTL-012 | URL base fija y solo https | La URL de NVD viene de la configuración, se valida al arrancar (https y con host) y el usuario nunca la controla | API7:2023 | `internal/config/config.go` |
| CTL-013 | Parámetros validados y codificados | El identificador CVE se valida con regex (`^CVE-[0-9]{4}-[0-9]{4,19}$`) antes de consultar NVD, y todos los parámetros se codifican con `url.Values`: nunca se envía texto arbitrario | API7:2023, API10:2023 | `internal/nvd/client.go` |

### Configuración y manejo de errores

| ID | Control | Qué hace | OWASP | Código |
|---|---|---|---|---|
| CTL-014 | Secretos fuera de logs y respuestas | La API key de NVD y la contraseña de Valkey llevan `json:"-"`; la API key viaja en un header, nunca en la URL | API8:2023 | `internal/config/model_config.go`, `internal/nvd/client.go` |
| CTL-015 | Autenticación obligatoria en Valkey | `VALKEY_PASSWORD` es obligatoria: la API no arranca sin ella, también en local | API8:2023 | `internal/config/config.go` |
| CTL-016 | Validación de la configuración al arrancar | Puerto, URL, timeouts y TTL fuera de rango detienen el arranque con un mensaje claro, en lugar de fallar en ejecución | API8:2023 | `internal/config/config.go` |
| CTL-017 | Errores 5xx sin detalles internos | Ante un error del servidor la respuesta solo dice que hubo un error; el detalle queda en el log. El readiness tampoco expone el error de cada dependencia | API8:2023 | `internal/pkg/utils/utils.go`, `cmd/api/controllers/system_controller.go` |
| CTL-018 | Timeouts del servidor HTTP | `ReadHeaderTimeout` de 5 s (contra Slowloris, gosec G112), `ReadTimeout` 10 s, `WriteTimeout` 30 s e `IdleTimeout` 60 s | API4:2023 | `cmd/api/main.go` |
| CTL-019 | Límite y validación del body | Bodies de máximo 1 MB y rechazo de campos desconocidos; lo usa el endpoint 2 | API4:2023, API3:2023 | `internal/pkg/utils/utils.go` |
| CTL-020 | Probes de salud separadas | `/health/live` (el proceso está vivo) y `/health/ready` (PostgreSQL y Valkey responden). Con una dependencia caída el pod sale del balanceo sin reiniciarse, y vuelve solo cuando se recupera | — | `cmd/api/controllers/system_controller.go` |
| CTL-021 | Apagado ordenado | Ante SIGTERM deja de aceptar peticiones, termina las que están en curso (máximo 20 s) y cierra las conexiones a Valkey | — | `cmd/api/main.go` |
