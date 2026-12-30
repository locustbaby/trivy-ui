{{/*
Expand the name of the chart.
*/}}
{{- define "trivy-ui.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
We truncate at 63 chars because some Kubernetes name fields are limited to this (by the DNS naming spec).
If release name contains chart name it will be used as a full name.
*/}}
{{- define "trivy-ui.fullname" -}}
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
{{- define "trivy-ui.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels
*/}}
{{- define "trivy-ui.labels" -}}
helm.sh/chart: {{ include "trivy-ui.chart" . }}
{{ include "trivy-ui.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels
*/}}
{{- define "trivy-ui.selectorLabels" -}}
app.kubernetes.io/name: {{ include "trivy-ui.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Create the name of the service account to use
*/}}
{{- define "trivy-ui.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "trivy-ui.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Create the namespace name
*/}}
{{- define "trivy-ui.namespace" -}}
{{- default .Release.Namespace .Values.namespace }}
{{- end }}

{{- define "trivy-ui.validateAuth" -}}
{{- $auth := .Values.auth -}}
{{- if not (has $auth.mode (list "none" "local" "oidc")) }}
{{- fail "auth.mode must be one of: none, local, oidc" }}
{{- end }}
{{- if eq $auth.mode "local" }}
{{- if ne $auth.local.backend "file" }}
{{- fail "auth.local.backend must be file" }}
{{- end }}
{{- if or (empty $auth.local.existingSecret) (empty $auth.local.configKey) (empty $auth.local.sessionSecretKey) }}
{{- fail "auth.local.existingSecret, auth.local.configKey and auth.local.sessionSecretKey are required when auth.mode=local" }}
{{- end }}
{{- end }}
{{- if eq $auth.mode "oidc" }}
{{- range $key := list "issuerURL" "clientID" "redirectURL" "existingSecret" "clientSecretKey" "sessionSecretKey" }}
{{- if empty (index $auth.oidc $key) }}
{{- fail (printf "auth.oidc.%s is required when auth.mode=oidc" $key) }}
{{- end }}
{{- end }}
{{- if empty $auth.policy }}
{{- fail "auth.policy is required when auth.mode=oidc" }}
{{- end }}
{{- end }}
{{- if .Values.mcp.enabled }}
{{- if and (eq $auth.mode "local") (empty .Values.mcp.tokens.existingSecret) }}
{{- fail "mcp.tokens.existingSecret is required when mcp.enabled=true and auth.mode=local" }}
{{- end }}
{{- if and .Values.mcp.tokens.existingSecret (or (eq $auth.mode "none") (empty $auth.policy)) }}
{{- fail "mcp.tokens needs auth.mode local or oidc and auth.policy" }}
{{- end }}
{{- end }}
{{- end }}

{{- define "trivy-ui.hasMCPTokens" -}}
{{- if and .Values.mcp.enabled .Values.mcp.tokens.existingSecret }}true{{ end -}}
{{- end }}

{{- define "trivy-ui.hasAuthPolicy" -}}
{{- if and (ne .Values.auth.mode "none") .Values.auth.policy }}true{{ end -}}
{{- end }}

{{- define "trivy-ui.podAnnotations" -}}
{{- $annotations := dict -}}
{{- if ne .Values.auth.mode "none" }}
{{- $_ := set $annotations "checksum/trivy-ui-auth" (include "trivy-ui.authSecretChecksum" .) -}}
{{- end }}
{{- if include "trivy-ui.hasAuthPolicy" . }}
{{- $_ := set $annotations "checksum/trivy-ui-auth-policy" (sha256sum .Values.auth.policy) -}}
{{- end }}
{{- if include "trivy-ui.hasMCPTokens" . }}
{{- $secret := lookup "v1" "Secret" (include "trivy-ui.namespace" .) .Values.mcp.tokens.existingSecret -}}
{{- $_ := set $annotations "checksum/trivy-ui-mcp-tokens" (ternary (sha256sum (toJson $secret.data)) (sha256sum .Values.mcp.tokens.existingSecret) (not (empty $secret))) -}}
{{- end }}
{{- if and .Values.kubeconfigs.enabled .Values.kubeconfigs.secretName }}
{{- $_ := set $annotations "checksum/trivy-ui-kubeconfigs" (include "trivy-ui.kubeconfigSecretChecksum" .) -}}
{{- end }}
{{- with merge $annotations (.Values.podAnnotations | default dict) }}
{{- toYaml . }}
{{- end }}
{{- end }}

{{- define "trivy-ui.authSecretChecksum" -}}
{{- $name := .Values.auth.local.existingSecret -}}
{{- if eq .Values.auth.mode "oidc" }}{{ $name = .Values.auth.oidc.existingSecret }}{{ end -}}
{{- $secret := lookup "v1" "Secret" (include "trivy-ui.namespace" .) $name -}}
{{- if $secret }}{{ sha256sum (toJson $secret.data) }}{{ else }}{{ $name | sha256sum }}{{ end }}
{{- end }}

{{- define "trivy-ui.kubeconfigSecretChecksum" -}}
{{- $secret := lookup "v1" "Secret" (include "trivy-ui.namespace" .) .Values.kubeconfigs.secretName -}}
{{- if $secret }}{{ sha256sum (toJson $secret.data) }}{{ else }}{{ toJson .Values.kubeconfigs.data | sha256sum }}{{ end }}
{{- end }}

{{- define "trivy-ui.errorPageConfig" -}}
{{- $cfg := dict "title" (.Values.customErrorPage.title | default "Security dashboard unavailable") "message" (.Values.customErrorPage.message | default "") "items" (.Values.customErrorPage.items | default list) -}}
{{- $cfg | toJson -}}
{{- end -}}

{{- define "trivy-ui.dataPath" -}}
{{- if .Values.cache.enabled }}{{ .Values.cache.mountPath | default "/cache" }}{{ else }}/tmp/trivy-ui-data{{ end -}}
{{- end -}}
