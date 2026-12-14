# Despliegue en GKE

Todo como código: Terraform crea la infraestructura y el servicio se despliega con **manifiestos de Kubernetes** (`k8s/`) o con el **Helm chart** (`helm/vuln-tracker/`). Son dos formas alternativas de desplegar lo mismo: se usa una u otra, no ambas a la vez.

```
deploy/
├── terraform/
│   ├── bootstrap/   # bucket del state de Terraform (state local, se ejecuta una sola vez)
│   └── cluster/     # VPC, NAT, clúster GKE, Artifact Registry, IAM, Workload Identity Federation
├── k8s/             # manifiestos planos
├── helm/vuln-tracker/  # Helm chart equivalente
└── falco/           # valores y reglas propias de Falco (runtime security)
```

## Controles de seguridad

| Capa | Control |
|---|---|
| State de Terraform | Bucket GCS con versionado, acceso uniforme, sin acceso público; bloqueo nativo con `.tflock` |
| Red | VPC propia, nodos privados (sin IP pública), salida por Cloud NAT, flow logs |
| Clúster | Dataplane V2 (NetworkPolicies nativas), Workload Identity, Shielded Nodes con Secure Boot, Binary Authorization, Security Posture, release channel |
| Nodos | Cuenta de servicio dedicada con roles mínimos (no la de Compute por defecto), GKE metadata server |
| Registry | Tags inmutables, escaneo continuo (Artifact Analysis), nodos solo con lectura |
| CI/CD | GitHub Actions sin llaves (Workload Identity Federation) restringido a este repositorio |
| Kubernetes | Pod Security Standards `restricted`, NetworkPolicies con deny por defecto, ServiceAccounts sin permisos ni token montado, contenedores non-root con sistema de archivos de solo lectura |
| Entrada | HTTPS con certificado administrado, redirección de HTTP a HTTPS, política TLS 1.2+ |
| RBAC del pipeline | IAM `container.clusterViewer` y un Role `deployer` solo en el namespace `vuln-tracker`, sin borrar, leer Secrets ni ejecutar en pods |
| Admisión | Kyverno exige la firma keyless de la imagen de la API antes de crear el pod |
| Runtime | Falco con driver *modern eBPF* en su propio namespace; alertas en JSON hacia Cloud Logging |

## Requisitos

`gcloud`, `terraform` (>= 1.10), `kubectl`, `helm`, `envsubst` y `gke-gcloud-auth-plugin`.

```bash
gcloud auth login
gcloud auth application-default login
gcloud config set project project-2a03a444-1034-4078-a25
gcloud components install gke-gcloud-auth-plugin kubectl
```

## 1. Bootstrap del state (una sola vez)

```bash
cd deploy/terraform/bootstrap
cp terraform.tfvars.example terraform.tfvars
terraform init
terraform apply
```

## 2. Clúster

```bash
cd ../cluster
cp terraform.tfvars.example terraform.tfvars
terraform init -backend-config="bucket=project-2a03a444-1034-4078-a25-tfstate"
terraform apply
eval "$(terraform output -raw get_credentials_command)"
```

## 3. Namespace, RBAC del pipeline y secretos

Los aplica un administrador, no el pipeline: el Role del pipeline no puede crear el Namespace ni leer Secrets.

```bash
kubectl apply -f ../../k8s/00-namespace.yaml -f ../../k8s/05-deployer-rbac.yaml
DB_PASSWORD="$(openssl rand -hex 24)"
VALKEY_PASSWORD="$(openssl rand -hex 24)"
kubectl create secret generic db-credentials -n vuln-tracker --from-literal=POSTGRES_USER=vulntracker --from-literal=POSTGRES_PASSWORD="$DB_PASSWORD" --from-literal=POSTGRES_DB=vulntracker
kubectl create secret generic cache-credentials -n vuln-tracker --from-literal=VALKEY_PASSWORD="$VALKEY_PASSWORD"
kubectl create secret generic api-secrets -n vuln-tracker --from-literal=NVD_API_KEY=""
```

La API key de NVD es opcional: sin ella la API funciona con un cupo menor de consultas a NVD.

Con Helm, el host de la base de datos es `vuln-tracker-db` (nombre del release + `-db`) en lugar de `db`.

## 4a. Despliegue con manifiestos

```bash
cd ../../k8s
export IMAGE="$(terraform -chdir=../terraform/cluster output -raw registry)/api@sha256:DIGEST"
export DOMAIN="$(terraform -chdir=../terraform/cluster output -raw ingress_domain)"
export INGRESS_IP_NAME="$(terraform -chdir=../terraform/cluster output -raw ingress_ip_name)"
export SSL_POLICY_NAME="$(terraform -chdir=../terraform/cluster output -raw ssl_policy_name)"
kubectl apply -f 10-rbac.yaml -f 20-networkpolicies.yaml -f 30-postgres.yaml -f 35-valkey.yaml
envsubst '${IMAGE}' < 40-api.yaml | kubectl apply -f -
envsubst '${DOMAIN} ${INGRESS_IP_NAME} ${SSL_POLICY_NAME}' < 50-ingress.yaml | kubectl apply -f -
```

## 4b. Despliegue con Helm

```bash
cd ../helm
helm upgrade --install vuln-tracker ./vuln-tracker -n vuln-tracker --set image.repository="$(terraform -chdir=../terraform/cluster output -raw registry)/api" --set image.digest="sha256:DIGEST" --set ingress.domain="$(terraform -chdir=../terraform/cluster output -raw ingress_domain)" --set ingress.staticIpName="$(terraform -chdir=../terraform/cluster output -raw ingress_ip_name)" --set ingress.sslPolicy="$(terraform -chdir=../terraform/cluster output -raw ssl_policy_name)"
```

El certificado administrado tarda entre 15 y 60 minutos en quedar `Active`.

## 5. Falco (runtime security)

Se instala con el chart oficial en su propio namespace: necesita acceso privilegiado al nodo, algo que el Pod Security Standard `restricted` de `vuln-tracker` no permite.

```bash
helm repo add falcosecurity https://falcosecurity.github.io/charts
helm repo update
helm upgrade --install falco falcosecurity/falco --version 9.2.2 -n falco --create-namespace -f deploy/falco/values.yaml --set-file 'customRules.falco_rules\.local\.yaml=deploy/falco/falco_rules.local.yaml'
kubectl get pods -n falco
```

Las alertas se consultan en Cloud Logging con el filtro `resource.labels.namespace_name="falco" AND jsonPayload.rule:*`.

## 6. Kyverno (firma exigida en la admisión)

Terraform ya crea la regla de firewall hacia el webhook (puerto 9443) y la cuenta de servicio con lectura del registry (`kyverno.tf`). Se instala solo el controlador de admisión y luego la política:

```bash
helm repo add kyverno https://kyverno.github.io/kyverno/
helm repo update
helm upgrade --install kyverno kyverno/kyverno --version 3.10.0 -n kyverno --create-namespace -f deploy/kyverno/values.yaml
kubectl rollout status deployment/kyverno-admission-controller -n kyverno --timeout=5m
kubectl apply -f deploy/kyverno/verify-image-signature.yaml
kubectl get imagevalidatingpolicy verify-api-image-signature
```

La política debe quedar en `READY true`. Desde ese momento, un pod de la API solo se crea si su imagen viene por digest y tiene la firma del pipeline.

## Costo y limpieza

Clúster zonal (la tarifa de gestión la cubre el crédito mensual de GKE), 4 nodos `e2-medium` spot, Cloud NAT, un disco de 5 Gi y el balanceador. Detalle en [COST.md](../docs/COST.md). Al terminar la evaluación:

```bash
kubectl delete namespace vuln-tracker
helm uninstall kyverno -n kyverno
helm uninstall falco -n falco
terraform -chdir=deploy/terraform/cluster destroy
```

El bucket del state se conserva (`force_destroy = false`).
