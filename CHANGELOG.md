# Changelog

Registro de los cambios de cada versión. Cada versión publicada tiene su tag de Git (`vMAJOR.MINOR.PATCH`) y sigue Versionamiento Semántico: el número mayor cambia cuando se rompe el contrato de la API, el menor cuando se agregan funcionalidades y el de parche con las correcciones. Mientras el proyecto está en `0.x`, la API todavía puede cambiar; `1.0.0` se libera cuando la solución haya pasado por revisión.

## [0.2.0] · 2026-12-14

Versión entregada para el reto. Agrega el listado de remediaciones, un tablero web complementario y la documentación completa.

### Agregado

- **Listado de remediaciones** (FR-006): `GET /api/v1/vulnerabilities/remediated` devuelve las vulnerabilidades corregidas por el equipo del token, de la más reciente a la más antigua, paginadas con `limit` (50 por defecto, máximo 100) y `offset`. Cada equipo ve solo las suyas (ADR-031).
- **Tablero web complementario** (EX-014) en React, TypeScript y Ant Design: resumen por severidad, riesgo pendiente del equipo, registro de vulnerabilidades corregidas y listado. Inicia sesión con Auth0 (PKCE, token en memoria) y solo consume la API: los tres endpoints del reto no cambian (ADR-030).
- **Controles del frontend en el pipeline** (NFR-018): `npm ci` sin scripts de instalación, `npm audit` y build con TypeScript estricto; CodeQL analiza también TypeScript.

### Cambiado

- El código Go pasa a `backend/` y el tablero vive en `frontend/`; el pipeline, Docker Compose y la documentación apuntan a las rutas nuevas. El código y los imports de Go no cambian.
- Logo de VulnTracker en la pantalla de login de Auth0, en Swagger UI y en el tablero.

### Documentación

- README con el cumplimiento del reto, la arquitectura de software y de despliegue, la metodología de trabajo y los controles de seguridad en Kubernetes.
- Diagramas de arquitectura de software, de despliegue en GKE y del pipeline DevSecOps.
- Tablero de postura de seguridad: 31 hallazgos de las herramientas clasificados y con decisión documentada en [VULNERABILITIES.md](docs/VULNERABILITIES.md).
- Colección de Postman con pruebas de los tres endpoints y de los controles.
- Diseño, decisiones de arquitectura (ADR-001 a ADR-031), controles de seguridad, uso de IA, costos y evolución.

## [0.1.0] · 2026-12-14

Controles de seguridad del clúster y auditoría de la API.

### Agregado

- **Log de auditoría** por petición a `/api/v1`: quién, qué ruta, resultado y duración, incluidos los intentos rechazados (401 y 403).
- **Kyverno** exige al admitir el pod que la imagen de la API venga por digest y tenga la firma keyless del pipeline; lee las firmas con Workload Identity.
- **Falco** con reglas de la comunidad y 9 reglas personalizadas [custom], con alertas en Cloud Logging.
- **Helm chart** como alternativa de instalación a los manifiestos.
- **RBAC del pipeline** limitado al namespace `vuln-tracker`: IAM de solo lectura y un Role `deployer` sin permisos para borrar, leer Secrets ni ejecutar en pods.

### Cambiado

- El node pool pasa de 3 a 4 nodos para dar espacio a Falco y Kyverno.
- Docker Compose usa la imagen pública de Valkey, para que cualquiera levante el entorno local sin acceso al registry privado.

### Seguridad

- Permisos del pipeline en el clúster reducidos de `roles/container.developer` a un Role por namespace (VULN-024).

## [0.0.1] · 2026-12-13

Primera versión desplegada en GKE desde el pipeline.

### Agregado

- **API en Go** con arquitectura n capas y los tres endpoints del reto:
  - `GET /api/v1/vulnerabilities/summary`: total de vulnerabilidades de NIST NVD por severidad.
  - `POST /api/v1/vulnerabilities/remediated`: registro de vulnerabilidades corregidas por un equipo, validadas contra NVD.
  - `GET /api/v1/vulnerabilities/pending`: total por severidad sin las corregidas, con filtro opcional `?team=`.
- **Autenticación y autorización** con Auth0 (OAuth 2.0 y OIDC): validación del access token, permisos `read:vulnerabilities` y `write:remediations`, y equipo y autor tomados del token.
- **Swagger UI** embebido en `/docs`, con inicio de sesión y la especificación OpenAPI 3.1.
- **Integración resiliente con NVD**: caché compartida en Valkey, lock distribuido contra la estampida de caché, limitador de peticiones entre réplicas, reintentos con espera exponencial y copia de respaldo del resumen.
- **PostgreSQL** con migraciones de goose que solo crean el esquema, ejecutadas en un initContainer.
- **Infraestructura como código** con Terraform: clúster GKE privado con Dataplane V2, Cloud NAT, Artifact Registry con tags inmutables y Workload Identity Federation para el pipeline.
- **Kubernetes**: namespace con Pod Security Standards `restricted`, NetworkPolicies con denegación por defecto, una ServiceAccount sin token por workload, PodDisruptionBudget e Ingress con HTTPS y TLS 1.2+.
- **Pipeline DevSecOps** en GitHub Actions: gitleaks, Checkov, hadolint, gosec, CodeQL, govulncheck, pruebas con detector de carreras, SBOM con Syft, escaneo con Grype, firma y atestación con Cosign, verificación de la firma y despliegue con rollback automático.
- **Entorno local** con Docker Compose.

### Seguridad

- Go actualizado de 1.27.2 a **1.27.5** para corregir cinco vulnerabilidades de denegación de servicio en la librería estándar detectadas por govulncheck: GO-2026-6859, GO-2026-7037, GO-2026-7038, GO-2026-7039 y GO-2026-7052 (VULN-016 a VULN-020).
- Errores de escritura de respuestas registrados en `SystemController` (gosec G104, VULN-021 a VULN-023).
- `ReadJSON` rechaza campos no definidos y cuerpos de más de 1 MB; `ErrorJSON` no expone detalles internos en errores 5xx (OWASP API3, API4 y API8).

[0.2.0]: https://github.com/DiegoAll/meli-cloudsec-challenge/releases/tag/v0.2.0
[0.1.0]: https://github.com/DiegoAll/meli-cloudsec-challenge/releases/tag/v0.1.0
[0.0.1]: https://github.com/DiegoAll/meli-cloudsec-challenge/releases/tag/v0.0.1
