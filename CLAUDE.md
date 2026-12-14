# CLAUDE.md

Guía para asistentes de IA (Claude Code) que trabajan en este repositorio. Resume la arquitectura, las convenciones y las reglas de seguridad con las que se desarrolló el reto. El uso de la IA y las propuestas aceptadas o rechazadas están en [docs/AI_USAGE.md](docs/AI_USAGE.md).

## Proyecto

VulnTracker es un microservicio en Go que resume por severidad las vulnerabilidades publicadas en NIST NVD, registra las que cada equipo ya corrigió y calcula el riesgo pendiente. Se despliega en GKE con Terraform, manifiestos de Kubernetes y un chart de Helm.

## Estructura

El código Go vive en `backend/`; la infraestructura, la documentación y el pipeline quedan en la raíz.

| Ruta | Contenido |
|---|---|
| `backend/cmd/api` | `main.go` (solo conecta e instancia las piezas), `routes.go` y `controllers/` |
| `backend/cmd/migrate` | Migraciones con goose; en Kubernetes corren como initContainer |
| `backend/services/` | Lógica de negocio; cada service expone una interfaz y su implementación |
| `backend/internal/repository` | Interfaz del repositorio |
| `backend/database/postgresql` | Implementación del repositorio y apertura de la conexión sobre `*sql.DB` con el driver pgx |
| `backend/internal/middleware` | Autenticación, permisos, auditoría y headers de seguridad |
| `backend/internal/nvd` | Cliente de NVD con límite de peticiones y reintentos |
| `backend/internal/cache` | Valkey: caché, lock distribuido y limitador |
| `backend/internal/config`, `backend/internal/pkg` | Configuración por entorno, logger, validación de tokens y utilidades |
| `backend/openapi/` | Contrato OpenAPI 3.1 y Swagger UI, embebidos en el binario |
| `deploy/` | `k8s/`, `helm/`, `terraform/`, `falco/` y `kyverno/` |
| `docs/` | Diseño, decisiones (ADR), seguridad, hallazgos y colección de Postman |

## Comandos

```bash
cd backend
go build ./...
go vet ./...
go test -race -count=1 ./...
gosec ./...
govulncheck ./...
cd ..
docker compose up -d --build
helm lint deploy/helm/vuln-tracker
```

## Reglas de arquitectura

- N capas: controller, service y repository. La lógica de negocio no va en los controllers.
- Los services dependen de interfaces; las pruebas usan mocks (gomock y go-sqlmock).
- La conexión a la base de datos se abre en `backend/database/postgresql`, no en `main.go`.
- Logs con `log/slog` en JSON. Los valores del usuario van como atributos, nunca concatenados en el mensaje.
- Sin frameworks de inyección de dependencias ni dependencias que la librería estándar ya cubre.
- Si Valkey falla, la caché, el lock y el limitador fallan de forma abierta: la API sigue respondiendo.

## Reglas de seguridad

- El equipo y el autor salen del access token (claim de equipo y `sub`), nunca del body. Un campo `team` en el body se rechaza con 400.
- Toda ruta de `/api/v1` exige un access token de Auth0 y su permiso: `read:vulnerabilities` o `write:remediations`.
- Validar toda entrada: formato del CVE, campos desconocidos rechazados y body de máximo 1 MB.
- Los errores 5xx no exponen detalles internos y los errores de NVD no se propagan al cliente.
- Sin secretos en el código ni en el repositorio; la configuración llega por variables de entorno.
- Imágenes referenciadas por digest, nunca `latest`. Runtime distroless y sin root.
- No proponer permisos amplios en IAM ni en RBAC: mínimo privilegio y por namespace.
- Un resultado en cero de una herramienta de seguridad solo cuenta si la herramienta analizó el código.
- Cada hallazgo se clasifica como verdadero o falso positivo y se registra en `docs/VULNERABILITIES.md`.

## Forma de trabajo

- Consultar cada decisión de diseño antes de implementarla y resolver el reto con lo mínimo necesario.
- Verificar los datos de APIs externas (NVD, Auth0) en su documentación oficial antes de usarlos.
- Ningún cambio se integra sin pasar las pruebas y el pipeline.
- Una rama y un PR por funcionalidad, con commits atómicos en Conventional Commits y en español.
- Versiones `0.x.x` publicadas por tag; la `1.0.0` se publica después de la revisión.
- Despliegue solo con manifiestos o Helm, sin scripts sueltos.
- Las decisiones se registran como ADR en `docs/DECISIONS.md`.
