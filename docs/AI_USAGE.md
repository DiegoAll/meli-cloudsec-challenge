# Registro de uso de IA

El reto exige el uso explícito de asistentes de IA. Este registro documenta los prompts utilizados, lo que propuso el asistente y qué sugerencias se aceptaron, ajustaron o rechazaron, y por qué.

**Asistente principal:** Claude y Claude Code (Anthropic). **Segunda opinión:** Gemini (Google), Perplexity y Antigravity, consultados para contrastar respuestas entre modelos, sobre todo en la interpretación del enunciado y en datos de la API de NVD.

## Registro

| # | Fecha | Tema | Prompt (resumen) | Resultado | Decisión |
|---|---|---|---|---|---|
| 1 | 2026-12-09 | Nombre del repositorio | Sugerir un nombre de repositorio y nombres de API considerando PII y seguridad | Se propuso mantener `meli-cloudsec-challenge` y usar un nombre de servicio neutro dentro del código | Se aceptó el nombre del repo |
| 2 | 2026-12-09 | Rutas de la API | Proponer rutas REST para los tres endpoints requeridos | Versionado `/api/v1`, recursos en plural, `?exclude=remediated` como filtro en lugar de un endpoint aparte, `teamId` opaco, actor tomado del token | Ajustado: se mantuvieron `/api/v1` y el actor del token; las rutas finales son `remediated` y `pending`, más claras para el enunciado |
| 3 | 2026-12-09 | Descripción del repositorio | Descripción corta en inglés sin la palabra "summarize" | Se usó "aggregates" | Aceptado |
| 4 | 2026-12-09 | Estrategia de CI/CD | Jenkins (pipeline existente) vs GitHub Actions | GitHub Actions: OIDC hacia la nube, firma keyless con Cosign, SARIF en la pestaña Security | Aceptado; se migran los stages de Jenkins |
| 5 | 2026-12-09 | Documentación | Generar SECURITY, CHANGELOG, FEATURES y un borrador de OpenAPI | Versiones iniciales de `docs/` | Aceptado con revisión: cada documento se reescribió y se mantuvo actualizado a mano |
| 6 | 2026-12-10 | Interpretación de "equipos" (endpoint 2) | Contrastar la lectura del enunciado con tres asistentes | Lecturas distintas: equipos de trabajo, hosts/activos y un campo genérico `team \| asset` | Decisión humana: equipos de trabajo (ver sección siguiente) |
| 7 | 2026-12-10 | Cuerpo del POST de remediaciones | Gemini propuso enviar `team` en el JSON | Si el cliente declara su equipo, cualquiera puede registrar remediaciones a nombre de otro (falla de autorización) | Rechazado: el equipo y el actor salen del JWT autenticado |
| 8 | 2026-12-10 | Validación de CVE en NVD | Perplexity indicó un parámetro `cveIds` que acepta hasta 100 CVE por llamada | Contrastado con la documentación oficial de NVD: la API 2.0 solo tiene `cveId` (singular) | Rechazado: se valida un CVE por llamada con `cveId` |
| 9 | 2026-12-10 | Severidad y versiones de CVSS | Revisar cómo agrupar por severidad | Los filtros `cvssV2Severity`, `cvssV3Severity` y `cvssV4Severity` no se combinan; la prioridad (v3.1, luego v3.0 y por último v2) no se puede aplicar contando con filtros | Ajustado: se cuenta con CVSS v3; UNKNOWN = total − suma de v3 |
| 10 | 2026-12-10 | Logger | Gemini recomendó `uber-go/zap` frente a la librería propia basada en `log` | JSON estructurado y contexto por petición son necesarios; `log/slog` (librería estándar) los ofrece sin dependencias externas | Aceptado `log/slog` (ADR-015); se descartó zap por sumar dependencias |
| 11 | 2026-12-10 | Pipeline falla al clonar | Diagnosticar `couldn't find remote ref` (hash de 64 caracteres) en el checkout | El repositorio usa SHA-256; `actions/checkout@v4` inicializa en SHA-1. Se verificó en el repositorio oficial que la corrección para SHA-256 está en `v6` | Aceptado: `actions/checkout@v6`; pipeline en verde |
| 12 | 2026-12-11 | gosec y govulncheck fallan con Go 1.27 | Diagnosticar `invalid array length` y `export data version 5` | Las versiones fijadas de las herramientas no soportaban el formato de Go 1.27; con gosec v2.27.1 el resultado era `Issues: 0` sin haber analizado nada | Aceptado tras verificar en local: gosec v2.30.0 y govulncheck v1.9.0. Se descartó confiar en un resultado en cero sin análisis |
| 13 | 2026-12-11 | Vulnerabilidades de la librería estándar | Interpretar el reporte de govulncheck | Cinco verdaderos positivos alcanzables (trazas en `ReadJSON`, `WriteJSON` y `serve`), corregidos en Go 1.27.5 | Aceptado: Go 1.27.5 en `go.mod` y en la imagen de build; govulncheck sin hallazgos |
| 14 | 2026-12-12 | Resiliencia ante la caída de Valkey | Revisar por qué el resumen respondía 503 a los 25 s con Valkey caído | Los reintentos internos de `valkey-go` agotaban el plazo de la petición; propuso un plazo propio por operación y saltar el lock | Aceptado tras reproducirlo con Docker Compose (DESIGN.md, sección de resiliencia) |
| 15 | 2026-12-13 | RBAC del pipeline | Revisar los permisos con que el pipeline entra al clúster | `roles/container.developer` daba acceso a todos los namespaces; propuso IAM de solo lectura y un Role por namespace | Aceptado tras verificarlo con `kubectl auth can-i` (ADR-022, VULN-024) |
| 16 | 2026-12-13 | Hallazgos de CodeQL | Clasificar 7 alertas `go/log-injection` | Los valores van como atributos de `slog` y los handlers JSON y Text escapan los caracteres de control; CodeQL no modela ese escape | Falsos positivos documentados (VULN-025 a VULN-031), revisados en el código uno por uno |
| 17 | 2026-12-13 | Diagramas de arquitectura | Generar diagramas en draw.io a partir del código y los manifiestos | Varias versiones; se descartaron las que parecían plantilla o tenían demasiado texto | Ajustado: la versión final se editó a mano en draw.io |
| 18 | 2026-12-14 | Acceso de evaluadores | Un revisor no quiso iniciar sesión con su cuenta corporativa en un dominio desconocido | Modo evaluación en la Action de Auth0, aislado en el equipo `evaluacion` | Aceptado y documentado como riesgo aceptado (ADR-024) |

## Interpretación del enunciado: "agregar a los equipos"

El endpoint 2 dice "agregar a los **equipos** las vulnerabilidades que ya fueron corregidas". La palabra admite dos lecturas: equipos de trabajo (*teams*) o equipos como hosts o servidores. Se consultó a tres asistentes y cada uno la vio desde otro ángulo:

| Asistente | Lectura propuesta | Observación |
|---|---|---|
| Claude | Hosts/activos, con un inventario de activos | Inferencia: el enunciado no menciona activos, inventario ni hosts |
| Gemini | Equipos de trabajo, con el equipo enviado en el cuerpo del POST | Correcto en la lectura, inseguro en el diseño (ver registro #7) |
| Perplexity | Ambigua; propone un campo genérico `team \| asset` y preguntar al reclutador | Útil para cubrir ambas lecturas; contenía un dato incorrecto sobre la API de NVD (registro #8) |

**Decisión (humana):** equipos de trabajo. La decisión no salió de los asistentes, sino del rol (Cloud Security Engineer: imágenes, *golden images*, vulnerabilidades en servicios y aplicaciones en la nube) y de la experiencia previa operando un gestor de vulnerabilidades corporativo desarrollado *in-house*, que consolida y da trazabilidad sobre los hallazgos de servicios de AWS (Amazon Inspector, AWS Systems Manager Patch Manager y AWS Security Hub) y los asigna a los equipos dueños de cada servicio para su remediación. En ese contexto, quien corrige una vulnerabilidad es un equipo que opera un servicio, no un host aislado. Se envió la consulta al reclutador; mientras tanto se avanza con esta interpretación y queda como supuesto en el README.

**Alcance que se deriva:**

- **Core (literal):** los tres endpoints tal como los pide el enunciado. El endpoint 3 excluye del total del NVD los CVE registrados en el endpoint 2. Nada de lo siguiente altera esa lógica.
- **Valor agregado (contexto inferido):** la frase "indicarle qué vulnerabilidades ya se encuentran corregidas en **nuestra infraestructura**" sugiere un gestor de vulnerabilidades: contrastar los CVE presentes en la infraestructura de la organización contra el NVD. Se emula con hallazgos reales de la propia cadena de suministro (reportes de Grype sobre el SBOM de las imágenes desplegadas), en el papel que cumple Amazon Inspector en AWS, y se visualiza en un frontend.

## Decisiones aceptadas / rechazadas

Patrones que se repitieron a lo largo del reto:

- **Se rechazó** código que no seguía la arquitectura n capas del proyecto o que movía lógica de negocio a los controllers.
- **Se rechazó** todo valor por defecto inseguro: el equipo enviado en el body (registro #7), contraseñas opcionales en Valkey, imágenes con `latest` o permisos amplios en IAM.
- **Se rechazó** cualquier dato que no se pudiera verificar en la documentación oficial, como el parámetro `cveIds` de NVD (registro #8).
- **Se rechazaron** dependencias innecesarias: frameworks de inyección de dependencias, `zap` y SDKs de un proveedor de identidad.
- **Se aceptó** con verificación: cada cambio propuesto pasó por las pruebas, el pipeline o una prueba de punta a punta antes de integrarse.

## Cómo ayudó la IA

La IA aceleró la escritura de código Go y sus pruebas, los manifiestos de Kubernetes, el Dockerfile, el pipeline, Terraform y la documentación. Las decisiones de arquitectura y de seguridad, la interpretación del enunciado y la revisión final de cada cambio fueron humanas.

Donde más valor aportó fue en la **gestión de vulnerabilidades**. Las herramientas del pipeline (Checkov, gosec, CodeQL, govulncheck, Grype y gitleaks) generaron 31 hallazgos. Con ayuda de la IA, cada uno se analizó contra el código real: se confirmó si era alcanzable, se clasificó como **verdadero o falso positivo** y se decidió si se corregía, se aceptaba con justificación o quedaba en plan de corrección. La IA propuso las correcciones (por ejemplo, subir Go a 1.27.5 por cinco CVE de la librería estándar, o reducir los permisos del pipeline) y la justificación de cada falso positivo, como las 7 alertas de *log injection* de CodeQL. Con esa clasificación se armaron las **estadísticas de postura** del README: 21 verdaderos positivos, 10 falsos positivos, 43 % corregido y 77,8 % de cobertura de pruebas. Cada clasificación la revisó y aprobó una persona; el registro completo está en [VULNERABILITIES.md](VULNERABILITIES.md).
