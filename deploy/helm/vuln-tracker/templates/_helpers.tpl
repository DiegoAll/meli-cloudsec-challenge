{{/* Etiquetas comunes. El selector usa name y component, igual que deploy/k8s/, para que las
NetworkPolicies seleccionen los pods por componente. */}}
{{- define "vuln-tracker.labels" -}}
app.kubernetes.io/name: vuln-tracker
app.kubernetes.io/component: {{ .component }}
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/version: {{ .root.Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .root.Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .root.Chart.Name .root.Chart.Version }}
{{- end -}}

{{- define "vuln-tracker.selector" -}}
app.kubernetes.io/name: vuln-tracker
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{/* Imagen de la API: por digest si existe; si no, por tag. */}}
{{- define "vuln-tracker.apiImage" -}}
{{- $img := .Values.api.image -}}
{{- if $img.digest -}}
{{ $img.repository }}@{{ $img.digest }}
{{- else if $img.tag -}}
{{ $img.repository }}:{{ $img.tag }}
{{- else -}}
{{- fail "Define api.image.digest (recomendado) o api.image.tag" -}}
{{- end -}}
{{- end -}}

{{/* Endurecimiento común de los contenedores (Pod Security Standards "restricted"). */}}
{{- define "vuln-tracker.containerSecurityContext" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop: ["ALL"]
{{- end -}}

{{/* Credenciales de PostgreSQL desde el Secret de la base. */}}
{{- define "vuln-tracker.dbEnv" -}}
- name: DB_USER
  valueFrom:
    secretKeyRef: { name: {{ .Values.db.secretName }}, key: POSTGRES_USER }
- name: DB_PASSWORD
  valueFrom:
    secretKeyRef: { name: {{ .Values.db.secretName }}, key: POSTGRES_PASSWORD }
- name: DB_NAME
  valueFrom:
    secretKeyRef: { name: {{ .Values.db.secretName }}, key: POSTGRES_DB }
{{- end -}}
