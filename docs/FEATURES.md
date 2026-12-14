# Catálogo de requerimientos y funcionalidades

Cada requerimiento tiene un ID estable. La columna **Versión** lo relaciona con la versión de [CHANGELOG.md](../CHANGELOG.md) en la que se entregó.

> Estados: ✅ Hecho · 🟡 Parcial · 📋 Evolución (documentado, fuera del alcance de esta versión)

## Requerimientos funcionales

| ID | Requerimiento | Endpoint | Origen | Estado | Versión |
|---|---|---|---|---|---|
| FR-001 | Retornar el total de vulnerabilidades de NIST NVD agrupadas por severidad | `GET /api/v1/vulnerabilities/summary` | Reto, punto 1 | ✅ | 0.0.1 |
| FR-002 | Registrar las vulnerabilidades ya corregidas por un equipo; el CVE debe existir en NVD | `POST /api/v1/vulnerabilities/remediated` | Reto, punto 2 | ✅ | 0.0.1 |
| FR-003 | Retornar el resumen por severidad excluyendo las vulnerabilidades corregidas; `?team=` resta solo las de un equipo | `GET /api/v1/vulnerabilities/pending` | Reto, punto 3 | ✅ | 0.0.1 |
| FR-004 | Probes de liveness y readiness | `GET /health/live`, `GET /health/ready` | Operación | ✅ | 0.0.1 |
| FR-005 | Documentación interactiva con inicio de sesión (Swagger UI) | `GET /docs` | Extra | ✅ | 0.0.1 |
| FR-006 | Listar las remediaciones del equipo del token, de la más reciente a la más antigua, paginadas con `limit` y `offset` (ADR-031) | `GET /api/v1/vulnerabilities/remediated` | Extra | ✅ | 0.2.0 |
| FR-007 | Importar el reporte de Grype del pipeline como hallazgos abiertos | `POST /api/v1/findings/import` | Extra | 📋 | — |
| FR-008 | Tablero de la organización: abiertas, corregidas y pendientes por severidad | `GET /api/v1/vulnerabilities/dashboard` | Extra | 📋 | — |

## Requerimientos no funcionales

| ID | Requerimiento | Origen | Estado | Versión |
|---|---|---|---|---|
| NFR-001 | Desarrollado en Go con arquitectura n capas (controller, service y repository) | Reto, consideración 2 | ✅ | 0.0.1 |
| NFR-002 | Dockerfile multietapa, runtime distroless y rootless | Reto, consideraciones 2 y 6 | ✅ | 0.0.1 |
| NFR-003 | Manifiestos de Kubernetes y Helm chart preparados para GKE | Reto, consideración 2 | ✅ | 0.0.1 |
| NFR-004 | No precargar la base de datos: las migraciones solo crean el esquema y los datos vienen de NVD bajo demanda | Reto, consideración 5 | ✅ | 0.0.1 |
| NFR-005 | Análisis estático del Dockerfile y escaneo automático de vulnerabilidades de la imagen | Reto, consideración 6 | ✅ | 0.0.1 |
| NFR-006 | Artefactos firmados, control de acceso al registry y escaneo continuo | Reto, consideración 7 | ✅ | 0.0.1 |
| NFR-007 | NetworkPolicies, Pod Security Standards (restricted) y RBAC | Reto, entregables | ✅ | 0.0.1 |
| NFR-008 | Pipeline de CI/CD con controles de seguridad (SAST, SCA, secretos, IaC, escaneo de imagen, firma) | Decisión del proyecto | ✅ | 0.0.1 |
| NFR-009 | Uso explícito y documentado de asistentes de IA | Reto, consideración 3 | ✅ | 0.2.0 |
| NFR-010 | Respetar los límites de peticiones de la API de NVD (con y sin API key) | Términos de la API de NVD | ✅ | 0.0.1 |
| NFR-011 | Pruebas unitarias de las capas controller, service y repository (cobertura del 77,8 %) | Decisión del proyecto | ✅ | 0.0.1 |
| NFR-012 | Pruebas de integración con PostgreSQL y Valkey reales | Decisión del proyecto | 🟡 Manual con Docker Compose | 0.0.1 |
| NFR-013 | Pruebas de carga de los endpoints con k6 | Decisión del proyecto | 📋 | — |
| NFR-014 | Caché compartida en Valkey con TTL, lock distribuido contra la estampida de caché y limitador de peticiones hacia NVD (ADR-012) | Decisión del proyecto | ✅ | 0.0.1 |
| NFR-015 | Reintentos con espera exponencial ante respuestas 429 y 503 de NVD, respetando el header `Retry-After` | Decisión del proyecto | ✅ | 0.0.1 |
| NFR-016 | Funcionamiento con Valkey caído: la caché, el lock y el limitador fallan de forma abierta | Decisión del proyecto | ✅ | 0.0.1 |
| NFR-017 | Despliegue sin cortes: RollingUpdate, PodDisruptionBudget, apagado ordenado y rollback automático | Decisión del proyecto | ✅ | 0.0.1 |
| NFR-018 | Controles del frontend en el pipeline: `npm ci` sin scripts de instalación, `npm audit` (altas y críticas) y build con TypeScript estricto; CodeQL también analiza TypeScript | Decisión del proyecto | ✅ | 0.2.0 |

## Opcionales (puntos extra)

| ID | Requerimiento | Estado | Versión |
|---|---|---|---|
| EX-001 | Autenticación y autorización de la API (OAuth 2.0 con Auth0, permisos y equipo en el token) | ✅ | 0.0.1 |
| EX-002 | Métodos y rutas adicionales de la API: `/docs`, probes de salud, filtro `?team=` en el endpoint 3 y listado de remediaciones (FR-006). FR-007 y FR-008 quedan como evolución | 🟡 | 0.2.0 |
| EX-003 | Logs y trazas de auditoría: log de auditoría por petición (incluidos los rechazos) y autor, equipo y fecha de cada remediación | ✅ | 0.1.0 |
| EX-004 | Despliegue en un proveedor cloud (GKE en Google Cloud con Terraform) | ✅ | 0.0.1 |
| EX-005 | Seguridad en runtime con Falco en el clúster | ✅ | 0.1.0 |
| EX-006 | Acceso de emergencia (*break-glass*): cuentas locales de respaldo, muy restringidas y auditadas, por si el IdP no está disponible | 📋 | — |
| EX-007 | Instalación con Helm chart (alternativa a los manifiestos, que son el método de despliegue del pipeline) | ✅ | 0.1.0 |
| EX-008 | Estrategia de despliegue canary o blue/green (Argo Rollouts o división de tráfico con Gateway API) | 📋 | — |
| EX-009 | Verificación de firmas al admitir el pod con Kyverno (`ImageValidatingPolicy`), además de la verificación en el pipeline | ✅ | 0.1.0 |
| EX-010 | Observabilidad de red con Hubble (Dataplane V2) | 📋 | — |
| EX-011 | Revisión criptográfica alineada a FIPS 140-3 y guías del NIST | 📋 | — |
| EX-012 | RBAC de Kubernetes de mínimo privilegio para el pipeline (ADR-022) | ✅ | 0.1.0 |
| EX-013 | Tablero de postura de seguridad generado automáticamente desde los resultados del pipeline | 📋 | — |
| EX-014 | Tablero web complementario (React) que consume la API: resumen por severidad, riesgo pendiente del equipo, registro de corregidas y listado. No cambia la API del reto; da contexto de gestión de vulnerabilidades (ADR-030) | ✅ | 0.2.0 |

## Supuestos

Los supuestos por ambigüedad del enunciado (qué es un "equipo", qué significa "sumarizado", qué universo resta el endpoint 3 y cómo se mide la severidad) están en [DESIGN.md](DESIGN.md#supuestos-por-ambigüedad). En resumen:

- **Equipos** son equipos de trabajo, no servidores. El equipo sale del token del usuario y se valida contra una lista permitida.
- **Validación contra NVD.** Un CVE mal formado se rechaza con 400 y uno que no existe en NVD, con 404.
- **Idempotencia.** Registrar dos veces el mismo CVE para el mismo equipo no lo duplica: la primera vez responde 201 y las siguientes, 200.
- **Severidad.** CVSS v3.1 y, si no existe, v3.0. Un CVE sin métrica v3 cuenta como `UNKNOWN`. Se guarda al registrar la corrección, para que el endpoint 3 la reste sin volver a consultar NVD.
- **Alcance de la exclusión.** El endpoint 3 resta cada CVE corregido una sola vez, aunque lo hayan registrado varios equipos.
