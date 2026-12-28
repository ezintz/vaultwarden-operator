{{/*
Expand the name of the chart.
*/}}
{{- define "vaultwarden-operator.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
We truncate at 63 chars because some Kubernetes name fields are limited to this.
*/}}
{{- define "vaultwarden-operator.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "vaultwarden-operator.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels.
*/}}
{{- define "vaultwarden-operator.labels" -}}
helm.sh/chart: {{ include "vaultwarden-operator.chart" . }}
{{ include "vaultwarden-operator.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels. Keep app.kubernetes.io/name fixed so the NetworkPolicy and
Deployment selectors keep matching after an upgrade.
*/}}
{{- define "vaultwarden-operator.selectorLabels" -}}
app.kubernetes.io/name: vaultwarden-operator
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
ServiceAccount name.
*/}}
{{- define "vaultwarden-operator.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "vaultwarden-operator.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Resolved container image: by digest if there is one, else by tag, which defaults to appVersion.
*/}}
{{- define "vaultwarden-operator.image" -}}
{{- if .Values.image.digest }}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest }}
{{- else }}
{{- printf "%s:%s" .Values.image.repository (.Values.image.tag | default .Chart.AppVersion) }}
{{- end }}
{{- end }}

{{/*
The namespaces the operator works in, separated by commas, or * for all. Everything that
grants rights uses this too, so that both always agree.
*/}}
{{- define "vaultwarden-operator.watchNamespaces" -}}
{{- if eq .Values.scope.mode "ClusterWide" }}
{{- if .Values.scope.namespaces }}
{{- fail "scope.namespaces has no effect with scope.mode ClusterWide; remove one of them" }}
{{- end }}
{{- print "*" }}
{{- else if eq .Values.scope.mode "Namespaced" }}
{{- range .Values.scope.namespaces }}
{{- if not (regexMatch "^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$" (toString .)) }}
{{- fail (printf "scope.namespaces: %q is no name of a namespace" (toString .)) }}
{{- end }}
{{- end }}
{{- .Values.scope.namespaces | uniq | sortAlpha | join "," }}
{{- else }}
{{- fail "scope.mode must be Namespaced or ClusterWide" }}
{{- end }}
{{- end }}
