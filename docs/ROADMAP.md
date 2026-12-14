# Cronograma y evolución

- **Inicio:** miércoles 9 de diciembre de 2026
- **Entrega:** lunes 14 de diciembre de 2026, versión `v0.2.0`. La `v1.0.0` se libera después de la revisión
- Los IDs entre paréntesis remiten a [FEATURES.md](FEATURES.md) y [DECISIONS.md](DECISIONS.md).

## Diagrama de Gantt

Cómo se ejecutó el reto. Cada bloque terminó en uno o más Pull Requests; la trazabilidad completa está en el historial de Git.

```mermaid
gantt
    title vuln-tracker, 9 al 14 de diciembre de 2026
    dateFormat YYYY-MM-DD
    axisFormat %a %d

    section Diseño
    Lectura del reto, supuestos y decisiones        :done, d1, 2026-12-09, 2d

    section Infraestructura
    State de Terraform y clúster GKE endurecido     :done, i1, 2026-12-09, 2d
    Namespace PSS, NetworkPolicies, PostgreSQL y Valkey :done, i2, 2026-12-10, 1d
    Pipeline de CI antes del código                 :done, i3, 2026-12-10, 1d

    section Desarrollo
    Scaffold Go, cliente NVD y endpoint 1 con caché :done, a1, 2026-12-11, 1d
    Endpoints 2 y 3, PostgreSQL y migraciones       :done, a2, 2026-12-12, 1d
    Resiliencia ante la caída de Valkey             :done, a3, 2026-12-12, 1d
    Autenticación con Auth0 y permisos (EX-001)     :done, a4, 2026-12-12, 2d
    OpenAPI y Swagger UI con inicio de sesión       :done, a5, 2026-12-13, 1d

    section Seguridad y entrega
    Firma, verificación y despliegue en GKE (EX-004) :done, s1, 2026-12-13, 1d
    RBAC del pipeline por namespace (EX-012)        :done, s2, 2026-12-13, 1d
    Falco en el clúster (EX-005)                    :done, s3, 2026-12-13, 1d
    Gestión de hallazgos y postura de seguridad     :done, s4, 2026-12-13, 2d
    Log de auditoría por petición (EX-003)          :done, s7, 2026-12-14, 1d
    Cuarto nodo y Kyverno: firma exigida (EX-009)   :done, s8, 2026-12-14, 1d
    Diagramas, README y documentación               :done, s5, 2026-12-13, 2d
    Listado de remediaciones y tablero (FR-006)     :done, s9, 2026-12-14, 1d
    Versión v0.2.0 (entrega)                        :milestone, s6, 2026-12-14, 0d
```

## Evolución

Lo que queda fuera de esta versión, ordenado por prioridad. Todo está documentado para que no se confunda con lo implementado.

| Prioridad | Mejora | Por qué | Referencia |
|---|---|---|---|
| 1 | Exportar el log de auditoría a BigQuery o a un bucket con retención, y alertas ante ráfagas de 401 o 403 | Hoy la auditoría vive en Cloud Logging con su retención por defecto | ADR-028 |
| 2 | Políticas de admisión adicionales: registries permitidos, prohibir `latest` y exigir digest en todos los namespaces | Hoy Kyverno solo verifica la firma de la API | ADR-027 |
| 3 | Tablero de postura generado automáticamente desde los resultados del pipeline | Hoy las cifras del README se actualizan a mano | EX-013 |
| 4 | Rutas de hallazgos: importar el reporte de Grype y tablero de la organización | Convierte el servicio en un gestor de vulnerabilidades | FR-007, FR-008 y ADR-030 |
| 5 | Rate limiting por cliente y headers de seguridad en `/api/v1` | OWASP API4 y API8 | [SECURITY.md](SECURITY.md#6-seguridad-de-la-api) |
| 6 | Sesión persistente en el tablero: refresh token con rotación en una cookie `HttpOnly`, `Secure` y `SameSite` emitida por el backend (patrón BFF), sin tokens en el almacenamiento del navegador | Hoy el token vive en memoria: una pestaña nueva pide login porque los navegadores bloquean la cookie de Auth0 como tercero | ADR-030 |
| 7 | Checkov bloqueante y Actions fijadas por SHA | Endurece el pipeline | [SECURITY.md](SECURITY.md#4-seguridad-del-cicd) |
| 8 | Aprobación manual antes de producción (*required reviewers*) | Una persona aprueba cada despliegue | [SECURITY.md](SECURITY.md#4-seguridad-del-cicd) |
| 9 | Canary o blue/green (Argo Rollouts o Gateway API) | Despliegues con menos riesgo que RollingUpdate | EX-008 |
| 10 | External Secrets Operator con Secret Manager | Secretos centralizados y rotables | [SECURITY.md](SECURITY.md#5-seguridad-del-runtime-en-kubernetes) |
| 11 | OpenTelemetry, métricas en Prometheus y Hubble | Observabilidad de la API y de la red | EX-010 |
| 12 | Cloud SQL con IP privada y TLS en lugar de PostgreSQL en el clúster | Cierra RISK-002 | ADR-010 |
| 13 | Pruebas de carga con k6 y pruebas de integración automatizadas | Hoy la integración se prueba a mano con Docker Compose | NFR-012, NFR-013 |
| 14 | Acceso de emergencia (*break-glass*) y revisión criptográfica alineada a FIPS 140-3 | Continuidad si el IdP cae y cumplimiento | EX-006, EX-011 |

## Riesgos de la evaluación

| Riesgo | Mitigación |
|---|---|
| Google apaga un nodo spot durante la evaluación | La API corre con 2 réplicas y un PodDisruptionBudget; si hace falta, se cambia a `spot = false` (ver [COST.md](COST.md)) |
| Límite de peticiones de la API de NVD | API key de NVD, caché compartida, limitador y copia de respaldo del resumen |
| Un revisor no puede iniciar sesión | Modo evaluación en Auth0: cualquier cuenta de Google verificada entra al equipo `evaluacion` (ADR-024) |
| NVD no responde | El endpoint 1 responde la copia de respaldo con `stale: true` |
