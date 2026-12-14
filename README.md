# meli-cloudsec-challenge

Construido con **Security by Design**:

![Secure Coding](https://img.shields.io/badge/Secure_Coding-1f6feb?style=flat-square)
![Container Security](https://img.shields.io/badge/Container_Security-1f6feb?style=flat-square)
![Kubernetes Security](https://img.shields.io/badge/Kubernetes_Security-1f6feb?style=flat-square)
![Cloud Security Architecture](https://img.shields.io/badge/Cloud_Security_Architecture-1f6feb?style=flat-square)
![AuthN / AuthZ](https://img.shields.io/badge/AuthN_%2F_AuthZ-1f6feb?style=flat-square)
![Supply Chain Security](https://img.shields.io/badge/Supply_Chain_Security-1f6feb?style=flat-square)
![Policy as Code](https://img.shields.io/badge/Policy_as_Code-1f6feb?style=flat-square)
![Runtime Security](https://img.shields.io/badge/Runtime_Security-1f6feb?style=flat-square)
![Zero Trust](https://img.shields.io/badge/Zero_Trust-1f6feb?style=flat-square)
![Defense in Depth](https://img.shields.io/badge/Defense_in_Depth-1f6feb?style=flat-square)


<img src="docs/assets/postura-seguridad.png" alt="Reporte de seguridad del proyecto" width="1100">

Microservicio en Go que, a partir de la base de datos NVD de NIST, ayuda a cada equipo a medir su riesgo frente a las vulnerabilidades conocidas. Tiene tres capacidades:

1. **Visibilidad total:** consulta en NVD el total de vulnerabilidades publicadas y lo resume por severidad (crítica, alta, media y baja).
2. **Registro de correcciones:** cada equipo registra los CVE que ya corrigió, y el servicio valida que existan en NVD.
3. **Riesgo pendiente:** entrega el mismo resumen por severidad, descontando lo que el equipo ya corrigió.

Se despliega en GKE con infraestructura como código (Terraform) y con controles de seguridad en todo el ciclo de vida, desde el código hasta el runtime.

- **Desarrollo seguro:** guías de Secure Code Warrior como referencia, SAST con gosec y CodeQL, y validación de entrada en cada endpoint.
- **Pipeline DevSecOps con GitHub Actions:** análisis del código, de las dependencias, de la IaC y de los Dockerfiles en cada PR; SBOM, escaneo de la imagen y firma con cosign en cada versión.
- **Contenedores endurecidos:** builds multietapa, imagen distroless sin root y bases fijadas por digest.
- **Kubernetes seguro:** NetworkPolicies con denegación por defecto, Pod Security Standards (restricted) y RBAC de mínimo privilegio.
- **Control de admisión:** Kyverno solo deja crear pods de la API con una imagen firmada por el pipeline.
- **Autenticación y autorización:** OAuth 2.0 con Auth0, permisos por rol y equipo tomados del token.
- **Seguridad en runtime:** Falco con reglas de la comunidad y personalizadas [custom], con alertas en Cloud Logging.



## Inicio rápido

### En GKE: 
Sin instalar nada: **<https://136-82-193-36.sslip.io/docs>**

1. **Authorize:** iniciar sesión con una cuenta de Google. Durante la evaluación, cualquier cuenta verificada entra como el equipo `evaluacion` ([modo evaluación](docs/DECISIONS.md#adr-024--modo-evaluación-en-auth0-para-revisores-externos)).
2. **Try it out** en los tres endpoints: total por severidad, registrar un CVE corregido y ver el riesgo pendiente.

### En local 

Con Docker y Docker Compose:

```bash
git clone https://github.com/DiegoAll/meli-cloudsec-challenge.git
cd meli-cloudsec-challenge
cp .env.example .env        # completar contraseñas; la API key de NVD es opcional
docker compose up -d --build
```

Compose levanta PostgreSQL, Valkey, las migraciones y la API, en ese orden. En local se usan imágenes públicas fijadas por digest; en GKE, imágenes endurecidas y firmadas desde un registry privado. Luego:

1. Abrir Swagger UI en <http://localhost:8088/docs>.
2. **Authorize**: iniciar sesión con Google y aceptar los permisos.
3. Probar los endpoints con **Try it out**.

### Con curl o Postman

La API solo acepta access tokens de Auth0. Después de **Authorize** en Swagger, al ejecutar cualquier endpoint Swagger muestra el `curl` con el header `Authorization: Bearer …`; de ahí se copia el token.

```bash
export API=https://136-82-193-36.sslip.io        # en local: http://localhost:8088
export TOKEN=<access token copiado de Swagger>

curl -s -H "Authorization: Bearer $TOKEN" $API/api/v1/vulnerabilities/summary
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d '{"cve_id":"CVE-2021-44228","notes":"Log4j actualizado a 2.17.1"}' $API/api/v1/vulnerabilities/remediated
curl -s -H "Authorization: Bearer $TOKEN" $API/api/v1/vulnerabilities/pending
```

**Postman:** importar [vuln-tracker.postman_collection.json](docs/postman/vuln-tracker.postman_collection.json), pegar el token en la variable `vuln_tracker_token` de la colección y ejecutar **Run collection**. Recorre los tres endpoints y los controles de seguridad (sin token, CVE inexistente y equipo en el body) con pruebas automáticas.

![Demo de la API](docs/assets/demo.gif)

<br>

<details><summary><code> Contexto </code></summary>

##
Para este reto intenté emular el ecosistema de Mercado Libre: un pipeline CI/CD con las mismas herramientas de seguridad de Fury, montado en GitHub Actions por agilidad y para sumar CodeQL a gosec; un clúster desplegado con Terraform, como se haría con la capa interna de IaC; y controles que conocí allá, como Checkov y Falco, este último con reglas propias para detectar comportamientos maliciosos. La trazabilidad completa está en el historial de Git y en los PRs.

</details>

-----------------------------------------------------------
<details><summary><code> Cumplimiento del reto </code></summary>

##
**Entregables**

- ✅ Microservicio (API REST) en Go
  - ✅ 1. Total de vulnerabilidades de NVD resumido por severidad
  - ✅ 2. Registro de las vulnerabilidades corregidas por cada equipo, validadas contra NIST
  - ✅ 3. Total por severidad, excluyendo las corregidas
- ✅ Arquitectura de seguridad en Kubernetes y GCP con NetworkPolicies, Pod Security Standards y RBAC

**Consideraciones**

1. ✅ Base de datos: PostgreSQL
2. ✅ Go, containerizado con Dockerfile multietapa, manifiestos de Kubernetes y chart de Helm para GKE
3. ✅ Asistentes de IA: Claude Code, Perplexity, Gemini y Antigravity (comparación de respuestas entre modelos) ([uso documentado](docs/AI_USAGE.md))
4. ✅ API key de NVD generada sin información de Mercado Libre
5. ✅ Sin precarga de la base de datos: NVD se consulta bajo demanda
6. ✅ Seguridad en imágenes Docker: hardening, build multietapa, análisis del Dockerfile y escaneo de la imagen
7. ✅ Seguridad en el Container Registry: firma, control de acceso y escaneo continuo; la firma se exige al admitir el pod

**Puntos extra (Opcionales)**

- ✅ Autenticación y autorización de la API
- ✅ Métodos y rutas adicionales
- ✅ Logs y trazas de auditoría
- ✅ Solución en la nube (GCP)

**Valor agregado**

- Swagger UI embebido con login
- Pipeline DevSecOps con firma y verificación de la imagen antes de desplegar
- Infraestructura completa como código con Terraform
- RBAC de Kubernetes de mínimo privilegio para el pipeline
- Control de admisión con Kyverno: solo corren imágenes firmadas por el pipeline
- Falco Runtime Security con reglas personalizadas [custom] de detección
- Tablero web complementario en React que consume la API, para dar contexto de gestión de vulnerabilidades ([ADR-030](docs/DECISIONS.md#adr-030--tablero-web-complementario-en-frontend))

</details>

-----------------------------------------------------------
<details><summary><code> Arquitectura de software </code></summary>

##
Arquitectura en capas (n-tier): **handlers, services y repositories**, cada una con una sola responsabilidad. Los services dependen de **interfaces** y no de implementaciones (inversión de dependencias, la "D" de SOLID), lo que permite probar con mocks y cambiar de motor de base de datos sin tocar la lógica de negocio. `main.go` solo arma las piezas.

- **Stateless:** la API no guarda estado; escala horizontalmente y el estado vive en PostgreSQL y Valkey.
- **Resiliente:** si Valkey cae, la API consulta directo a NVD; respeta el límite de NVD con un rate limit compartido entre réplicas y, si NVD no responde, sirve la última copia conocida.
- **Contrato primero:** OpenAPI 3.1 publicado con Swagger UI en `/docs`.
- **Configuración por entorno** (12-factor), sin secretos en el código.

![Arquitectura de software](docs/assets/arquitectura-software.png)

</details>

-----------------------------------------------------------
<details><summary><code> Arquitectura de despliegue en GKE </code></summary>

##
Un clúster GKE privado, desplegado con Terraform, donde cada capa agrega su propio control:

- **Entrada:** un único punto público, el balanceador HTTPS con certificado administrado y TLS 1.2+. Los nodos no tienen IP pública y la única salida a Internet es Cloud NAT.
- **Namespace `vuln-tracker`:** Pod Security Standards en modo *restricted*, NetworkPolicies con denegación por defecto (solo pasa el tráfico de las líneas verdes) y una ServiceAccount sin token por carga de trabajo.
- **RBAC del pipeline:** GitHub Actions entra por Workload Identity Federation y solo puede desplegar en su namespace, con un Role sin permisos para borrar, leer secrets ni ejecutar en pods.
- **Admisión:** Kyverno solo deja crear pods de la API con una imagen firmada por el pipeline desde un tag de versión.
- **Runtime:** Falco corre en cada nodo y envía sus alertas a Cloud Logging.

![Arquitectura de despliegue en GKE](docs/assets/02-despliegue-kubernetes.png)

</details>

-----------------------------------------------------------
<details><summary><code> Metodología de trabajo </code></summary>

##
**1. Análisis y diseño.** Se partió del enunciado y de los ítems de evaluación para definir la arquitectura, los controles de seguridad y las decisiones técnicas ([DECISIONS.md](docs/DECISIONS.md)).

**2. Planeación por hitos.** Una rama por funcionalidad y un PR por hito: scaffolding, cliente de NVD, endpoints, caché, autenticación, OpenAPI, despliegue en GKE y RBAC del pipeline. La trazabilidad completa queda en el historial de Git y en los PRs.

**3. CI/CD con trunk-based development.** Ramas cortas que se integran a `main` por PR.
- **En cada PR:** pruebas, SAST (gosec y CodeQL), SCA (govulncheck), secretos (gitleaks), IaC (Checkov) y Dockerfile (hadolint). Si un control falla, el pipeline falla.
- **En cada versión (tag `v*.*.*`):** build, SBOM con Syft, escaneo de la imagen con Grype, firma y atestación con cosign, verificación de la firma y despliegue en GKE.

![Pipeline DevSecOps](docs/assets/golang-security-pipeline.png)

**4. Security by Design.**

| Práctica | Cómo se aplica |
|---|---|
| Secure Coding | Guías de [Secure Code Warrior](https://www.securecodewarrior.com) como referencia de desarrollo seguro; gosec y CodeQL en el pipeline; validación de entrada; el equipo y el autor salen del token, nunca del body |
| Container Security | Build multietapa, imagen distroless sin root, bases fijadas por digest y escaneo con Grype |
| Kubernetes Security | Pod Security Standards (restricted), NetworkPolicies con denegación por defecto y ServiceAccounts sin token |
| Cloud Security Architecture | VPC privada, nodos sin IP pública, Cloud NAT como única salida y balanceador con TLS 1.2+ |
| Authentication / Authorization | OAuth 2.0 con Auth0 y permisos por rol en el token |
| Supply Chain | SBOM, firma con cosign, verificación de la firma en el pipeline y en la admisión (Kyverno), tags inmutables en Artifact Registry y Workload Identity Federation sin llaves |
| Zero Trust | Cada petición valida su token; entre pods solo pasa el tráfico permitido; el pipeline solo opera en su namespace |
| Defense in Depth | Controles en el código, la imagen, el clúster y el runtime (Falco) |

**5. Estrategia de despliegue.** RollingUpdate con `maxSurge: 1` y `maxUnavailable: 0`: los pods se reemplazan de a uno y solo reciben tráfico cuando la readiness probe responde. El PodDisruptionBudget mantiene al menos un pod disponible, y si el rollout falla, el pipeline lo revierte con `kubectl rollout undo`. Canary y blue/green quedan como evolución (Argo Rollouts o división de tráfico con Gateway API).

</details>

-----------------------------------------------------------
<details><summary><code> Controles de seguridad en Kubernetes </code></summary>

##
Cada capa del clúster tiene su propio control; si una falla, la siguiente sigue protegiendo.

| Capa | Control | Qué evita |
|---|---|---|
| Red | NetworkPolicies con denegación por defecto (Dataplane V2) | Que un pod comprometido alcance a otros pods o salga a Internet |
| Pod | Pod Security Standards *restricted* | Contenedores como root, privilegiados o con capacidades extra |
| Identidad | Una ServiceAccount sin token por carga de trabajo y Workload Identity | Que un pod hable con la API de Kubernetes o use la identidad del nodo |
| Pipeline | Role `deployer` limitado al namespace, sin borrar, leer Secrets ni ejecutar en pods | Que un pipeline comprometido tome el clúster |
| Imagen | Escaneo continuo con Artifact Analysis y GKE Security Posture | CVE nuevas en imágenes que ya están desplegadas |
| Admisión | Kyverno exige la firma del pipeline y el digest de la imagen de la API | Que corra una imagen sin firmar o desplegada por fuera del pipeline |
| Runtime | Falco con reglas de la comunidad y personalizadas [custom] | Comportamiento malicioso dentro de un contenedor en ejecución |

### Kyverno: solo corren imágenes firmadas por el pipeline

El pipeline firma cada versión con Cosign (keyless, con la identidad OIDC de GitHub Actions) y verifica la firma antes de desplegar. Kyverno cierra la brecha en el clúster: cuando se crea un pod de la API, verifica que la imagen venga por digest y que tenga la firma de `pipeline.yml` desde un tag `v*`. Si no, el pod no se crea, aunque alguien lo despliegue a mano. Lee las firmas de Artifact Registry con Workload Identity, sin llaves ([verify-image-signature.yaml](deploy/kyverno/verify-image-signature.yaml)).

Se evaluó Gatekeeper, que es el estándar en el stack de referencia, pero para verificar firmas necesita Ratify, que no se autentica en Google Cloud y obligaría a guardar una llave en el clúster ([decisión completa](docs/SECURITY.md#decisión-verificación-de-firmas-en-el-clúster-con-kyverno-y-no-con-gatekeeper)).

Prueba en el clúster:

| Imagen de la API | Resultado |
|---|---|
| Sin firma | ❌ Rechazada: `no signatures found` |
| Firmada, pero referenciada por tag (`:v0.0.1`) | ❌ Rechazada: `does not have a digest` |
| Firmada por el pipeline y por digest | ✅ Admitida |

Y en un despliegue real: el tag `v0.1.0` publicó y firmó una imagen nueva, y Kyverno la verificó antes de crear los pods.

```text
verifying cosign image signature  attestor=pipeline
  image=.../vuln-tracker/api@sha256:4128bad133828b9f5015afef51f365d28818108a87e2ab0a0e2ccae9a7bc518d
```

### Falco: reglas de la comunidad y personalizadas [custom]

Falco observa las llamadas al sistema de cada nodo con eBPF y alerta cuando un contenedor hace algo que no debería: abrir una shell, leer credenciales, escalar privilegios o abrir un túnel. Corre en su propio namespace y envía las alertas en JSON a Cloud Logging. Usa las reglas de la comunidad (falcosecurity/rules, instaladas y actualizadas con falcoctl) y **9 reglas personalizadas [custom]**, escritas y probadas en producción en Mercado Libre y adaptadas a Falco 0.45 ([falco_rules.local.yaml](deploy/falco/falco_rules.local.yaml)).

La columna **Precisión** indica qué tan probable es que una alerta sea un ataque real y no un falso positivo. Se estima por lo específica que es la condición de cada regla y por su comportamiento en producción; con historial de alertas clasificadas, se mide como verdaderos positivos ÷ (verdaderos positivos + falsos positivos).

| Regla [custom] | Detecta | Prioridad | Precisión |
|---|---|---|---|
| Connect to NGROK Service | Conexiones a ngrok: canal de comando y control o exposición de servicios internos | INFO | Alta |
| Ngrok service download/configuration/start | Descarga, configuración o arranque de ngrok | INFO | Alta |
| Launch malicious Kubernetes Tools | Herramientas ofensivas contra Kubernetes (peirates, kubeshark) | NOTICE | Alta |
| Privilege Escalation based bad permissions | Búsqueda de archivos con permisos de escritura para todos | NOTICE | Media |
| Privilege Escalation based SUID | Búsqueda de binarios SUID o uso de `find` para abrir una shell | NOTICE | Media |
| Container Escape using core_pattern | Escritura en `core_pattern`, una vía de escape al host | CRITICAL | Alta |
| Interactive Terminal spawned via python | Terminal interactiva con `pty` o `pexpect`, típica al estabilizar una reverse shell | NOTICE | Alta |
| SSH tunneling / port forwarding | Túneles SSH, sshuttle, chisel o iodine dentro de un contenedor | WARNING | Media |
| Creating a root like user | Usuarios nuevos con UID 0 (`useradd -o -u 0`) | WARNING | Alta |

**Caso de uso: un atacante dentro de un contenedor.** Tras explotar una aplicación, un atacante suele estabilizar su shell y buscar cómo escalar privilegios. Se simularon ambos pasos en el clúster y Falco los detectó en menos de un segundo:

```text
Notice  Interactive Terminal spawned via python [custom]
        command=python3 -c import pty; pty.spawn("/bin/true")   pod=falco-prueba-python
        tags=[mitre_execution, T1059.006]

Notice  Privilege Escalation behavior detected based SUID [custom]
        command=find / -type f -perm -4000   pod=falco-prueba-suid
        tags=[mitre_privilege_escalation, mitre_discovery]
```

Las alertas se consultan en Cloud Logging con el filtro `resource.labels.namespace_name="falco" AND jsonPayload.rule:"[custom]"`.

</details>

-----------------------------------------------------------
<details><summary><code> Documentación </code></summary>

##
| Documento | Contenido |
|---|---|
| [DESIGN.md](docs/DESIGN.md) | Interpretación del enunciado, rutas de cada endpoint y comportamiento interno del servicio |
| [DECISIONS.md](docs/DECISIONS.md) | Decisiones de arquitectura y seguridad (ADR): qué se eligió, por qué y qué se descartó |
| [SECURITY.md](docs/SECURITY.md) | Controles por capa: código, imagen, registry, CI/CD, Kubernetes, API y auditoría |
| [VULNERABILITIES.md](docs/VULNERABILITIES.md) | Registro de hallazgos de las herramientas, con su clasificación y decisión |
| [FEATURES.md](docs/FEATURES.md) | Requerimientos funcionales y no funcionales con su estado y versión |
| [vuln-tracker.yaml](backend/openapi/vuln-tracker.yaml) | Contrato OpenAPI 3.1 de la API, el mismo que sirve Swagger UI |
| [AI_USAGE.md](docs/AI_USAGE.md) | Uso de asistentes de IA: prompts, propuestas y qué se aceptó o rechazó |
| [COST.md](docs/COST.md) | Costo estimado de la infraestructura en Google Cloud |
| [ROADMAP.md](docs/ROADMAP.md) | Cronograma del reto, riesgos y evolución |
| [CHANGELOG.md](CHANGELOG.md) | Cambios por versión |
| [deploy/README.md](deploy/README.md) | Cómo desplegar la infraestructura y la aplicación |

</details>
