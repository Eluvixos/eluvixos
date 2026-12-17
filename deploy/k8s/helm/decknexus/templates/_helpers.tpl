{{/*
Expand the name of the chart.
*/}}
{{- define "decknexus.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "decknexus.fullname" -}}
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
{{- define "decknexus.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels
*/}}
{{- define "decknexus.labels" -}}
helm.sh/chart: {{ include "decknexus.chart" . }}
{{ include "decknexus.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels
*/}}
{{- define "decknexus.selectorLabels" -}}
app.kubernetes.io/name: {{ include "decknexus.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Create the name of the service account to use
*/}}
{{- define "decknexus.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "decknexus.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Secret name for sensitive environment variables
*/}}
{{- define "decknexus.secretName" -}}
{{- if .Values.secret.existingSecret }}
{{- .Values.secret.existingSecret }}
{{- else }}
{{- include "decknexus.fullname" . }}
{{- end }}
{{- end }}

{{/*
Hunt S6-6/S6-14: fail rendering when the DeckNexus image digest is
empty or malformed, unless allowUnpinnedImages=true (CI/dev only).
*/}}
{{- define "decknexus.requireImageDigest" -}}
{{- if not .Values.allowUnpinnedImages -}}
{{- if not (regexMatch "^sha256:[a-f0-9]{64}$" (.Values.image.digest | default "")) -}}
{{- fail "decknexus: .Values.image.digest must be a sha256:<64-hex> digest for ghcr.io/axonwall/decknexus before deploying to production" -}}
{{- end -}}
{{- end -}}
{{- end -}}
