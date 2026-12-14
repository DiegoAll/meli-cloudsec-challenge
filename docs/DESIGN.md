# Diseño de vuln-tracker

Este documento describe cómo se comporta el servicio por dentro. Las razones de cada elección están en [DECISIONS.md](DECISIONS.md).

## Interpretación del enunciado y alcance

### Qué responde cada endpoint

| Frase del objetivo | Endpoint | Ruta |
|---|---|---|
| "Disponibilizar un listado de vulnerabilidades del NIST sumarizado por severidad" | 1 | `GET /api/v1/vulnerabilities/summary` |
| "Indicarle qué vulnerabilidades ya se encuentran corregidas en nuestra infraestructura" (deben existir en el NIST) | 2 | `POST /api/v1/vulnerabilities/remediated` |
| Listado sumarizado exceptuando las corregidas del punto 2 | 3 | `GET /api/v1/vulnerabilities/pending` |

"Indicarle" significa que la compañía informa a la aplicación: no hace falta conocer de antemano las vulnerabilidades de la infraestructura. El endpoint 3 es el endpoint 1 menos lo registrado en el 2, es decir, información de NIST.

### Supuestos por ambigüedad

| # | Ambigüedad | Supuesto | Alternativa considerada |
|---|---|---|---|
| S-1 | "Equipos" | Equipos de trabajo. Se validan contra una lista permitida en la configuración (websec, obsec, infrasec, datasec, cryptosec, irt, cloudsec), como dato de trazabilidad | Equipos como servidores o hosts |
| S-2 | "Listado… sumarizado por severidad" | Conteos agrupados por severidad, no la lista de cada CVE (todo NVD son ~445 000 CVE) | Lista paginada de CVE |
| S-3 | Universo del endpoint 3 | Todo NVD menos los CVE registrados como corregidos | Solo las vulnerabilidades de la compañía |
| S-4 | CVE corregido por varios equipos | Se resta una sola vez; `?team=` resta solo lo de un equipo | Restar una vez por equipo |
| S-5 | Severidad | CVSS v3.x (v3.1 y luego v3.0); sin métrica v3, UNKNOWN | Incluir v2 o v4 |

### Evolución: estado de la organización y tablero

Ningún endpoint del enunciado responde cuál es el estado de las vulnerabilidades de la compañía: la aplicación sabe lo corregido, pero no lo abierto. El modelo de datos ya lo contempla (estados `OPEN` y `REMEDIATED`); las rutas quedan como evolución, sin cambiar los tres endpoints del reto:

| Ruta propuesta | Qué haría |
|---|---|
| `POST /api/v1/findings/import` | Recibir el reporte JSON de Grype del pipeline, validar cada CVE en NIST y guardarlo como `OPEN` con la imagen de origen |
| `GET /api/v1/vulnerabilities/dashboard` | Conteos por severidad: NIST total, abiertas y corregidas en la organización, y pendientes de NIST |

El listado de lo registrado ya existe: `GET /api/v1/vulnerabilities/remediated` lista las remediaciones del equipo del token, paginadas (FR-006, ADR-031).

Con esas rutas, el endpoint 2 pasaría un hallazgo `OPEN` del equipo a `REMEDIATED`; hoy siempre lo crea como `REMEDIATED`.

### Modelo de datos

```sql
CREATE TABLE findings (
    id             UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    cve_id         TEXT        NOT NULL CHECK (cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,19}$'),
    team           TEXT        NOT NULL CHECK (team ~ '^[a-z0-9-]{2,32}$'),
    severity       TEXT        NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN')),
    status         TEXT        NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'REMEDIATED')),
    source         TEXT,                   -- imagen de origen cuando el hallazgo viene de Grype
    notes          TEXT        CHECK (char_length(notes) <= 1000),
    created_by     TEXT,                   -- sub del token, nunca del body
    remediated_by  TEXT,
    remediated_at  TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (team, cve_id),
    CHECK ((status = 'REMEDIATED') = (remediated_at IS NOT NULL))
);
```

El equipo sale del claim `https://vuln-tracker/team` del access token y la persona, del claim `sub`. Un campo `team` en el body se rechaza. La severidad se toma de NVD al validar el CVE y se guarda, para que el endpoint 3 pueda restarla sin volver a consultar NVD.

Referencia descartada: otra solución generada con IA usa un `cve_id` único global, sin equipo, auditoría ni UNKNOWN, con caché en memoria por réplica y la tabla creada al arrancar la app. Se tomaron de ella los nombres de rutas `remediated` y `pending`, el límite de largo de `notes` y el rechazo de bodies con más de un objeto JSON.

## Resiliencia ante la caída de Valkey

Valkey cumple tres funciones para el endpoint 1 (`GET /api/v1/vulnerabilities/summary`): caché del resumen, lock distribuido contra la estampida de caché (que todas las réplicas consulten NVD a la vez) y limitador compartido de peticiones a NVD. Ninguna es indispensable para responder: si Valkey se cae, las tres **fallan de forma abierta** y el resumen se calcula directo contra NVD. Valkey mejora el rendimiento y protege la cuota de NVD, pero no es un punto único de falla.

### Comportamiento de cada capa

| Capa | Con Valkey disponible | Con Valkey caído |
|---|---|---|
| Caché del resumen | Responde en milisegundos sin consultar NVD (TTL de 1 h) | La lectura se corta a los 500 ms y se trata como si la llave no estuviera |
| Lock distribuido (`valkeylock`) | Solo una petición de todas las réplicas consulta NVD cuando el resumen expira | No se intenta: no tiene sentido esperar un lock que vive en Valkey |
| Limitador (`valkeylimiter`) | Máximo 45 peticiones a NVD en cualquier ventana de 30 s | Cada consulta sigue sin él; NVD conserva su propio límite y el cliente reintenta los 429 respetando `Retry-After` |
| Guardado en la caché | Guarda el resumen (1 h) y una copia de respaldo (24 h) | Falla en 500 ms, se registra y no afecta la respuesta |
| Readiness (`/health/ready`) | `valkey: ok` | `valkey: no disponible` (503) |

### Flujo del resumen

```mermaid
flowchart TD
    A[Petición] --> B{¿Resumen en caché?}
    B -- Sí --> R[200 desde la caché]
    B -- No está --> C[Tomar el lock, espera máxima 5 s]
    B -- Valkey no responde --> E
    C --> D{¿Otra réplica ya lo calculó?}
    D -- Sí --> R
    D -- No --> E[Consultar NVD: 5 consultas en paralelo,<br/>cada una pide turno al limitador]
    E -- Responde --> F[Guardar en caché y copia de respaldo] --> R2[200 desde NVD]
    E -- Falla --> G{¿Hay copia de respaldo?}
    G -- Sí --> R3[200 con stale: true]
    G -- No --> R4[503]
```

### Plazos

Todos los plazos están por debajo del tiempo máximo del endpoint (25 s) para que una dependencia lenta no se coma la petición completa.

| Operación | Plazo | Motivo |
|---|---|---|
| Cada lectura o escritura en Valkey | 500 ms | `valkey-go` reintenta las lecturas ante errores de red hasta que se cancela el contexto; sin plazo propio, un `GET` contra Valkey caído agotaba los 25 s. Una operación sana tarda menos de 1 ms |
| Espera del lock | 5 s | `valkeylock` reintenta hasta que se cancela el contexto; con NVD sano el resumen tarda cerca de 1 s |
| Chequeo de Valkey en el readiness | 2 s | El mismo plazo de todas las dependencias del readiness |
| Resumen completo | 25 s | Por debajo del `WriteTimeout` del servidor (30 s), para responder 503 antes de que se corte la conexión |

### Recuperación

No hace falta reiniciar la API. `valkey-go` se reconecta solo: cuando Valkey vuelve, el readiness pasa a `ok` y la siguiente petición vuelve a llenar la caché. Valkey corre sin persistencia, así que después de un reinicio la caché arranca vacía y la primera petición consulta NVD.

### Evidencia

Prueba de punta a punta con `docker compose` (imagen distroless de la API y Valkey), deteniendo el contenedor de Valkey con la API en ejecución:

| Escenario | Resultado |
|---|---|
| Valkey disponible, caché vacía | 200 en 0,95 s (consulta a NVD) |
| Valkey disponible, caché llena | 200 en 1 a 3 ms |
| Valkey caído | 200 en 1,39 s; readiness `no disponible` |
| Valkey de vuelta | Readiness `ok` sin reiniciar la API |

Los logs con Valkey caído muestran las tres capas fallando de forma abierta, en orden:

1. La lectura de la caché se corta a los 500 ms (`context deadline exceeded`).
2. El limitador falla en las 5 consultas paralelas a NVD y cada una continúa sin él.
3. NVD responde y el guardado en la caché falla sin afectar la respuesta.

La primera versión no cumplía este diseño: con Valkey caído, el resumen respondía 503 a los 25 s, porque los reintentos internos de `valkey-go` agotaban el tiempo de la petición. Las pruebas unitarias no lo detectaron (el reintento ocurre dentro de la librería); lo encontró la prueba de integración. Se corrigió con el plazo propio de 500 ms por operación y saltando el lock cuando Valkey no responde (commits `dbd86b2` y `fa773a2`).
