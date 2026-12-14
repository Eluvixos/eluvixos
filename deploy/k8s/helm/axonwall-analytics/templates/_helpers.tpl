{{- define "axonwall-analytics.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "axonwall-analytics.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "axonwall-analytics.namespace" -}}
{{- if .Values.namespaceOverride -}}
{{- .Values.namespaceOverride -}}
{{- else -}}
{{- .Release.Namespace -}}
{{- end -}}
{{- end -}}

{{- define "axonwall-analytics.labels" -}}
app.kubernetes.io/name: {{ include "axonwall-analytics.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "axonwall-analytics.secretName" -}}
{{- if .Values.auth.existingSecret -}}
{{- .Values.auth.existingSecret -}}
{{- else -}}
{{- printf "%s-secrets" (include "axonwall-analytics.fullname" .) -}}
{{- end -}}
{{- end -}}

{{/*
Audit M-07 (2026-12-14): fail rendering when an Axonwall image digest is
empty, unless the deployment explicitly opts out with
allowUnpinnedImages=true (CI smoke tests and local dev only — never for a
production deployment). Third-party images are already digest-pinned in
values.yaml and are not covered here.
*/}}
{{- define "axonwall-analytics.requireImageDigests" -}}
{{- if not .Values.allowUnpinnedImages -}}
{{- if empty .Values.collector.axonwalld.image.digest -}}
{{- fail "axonwall-analytics: .Values.collector.axonwalld.image.digest is empty — pin the immutable sha256 digest for ghcr.io/axonwall/axonwalld before deploying to production" -}}
{{- end -}}
{{- if empty .Values.collector.ui.image.digest -}}
{{- fail "axonwall-analytics: .Values.collector.ui.image.digest is empty — pin the immutable sha256 digest for ghcr.io/axonwall/axonwall-ui before deploying to production" -}}
{{- end -}}
{{- if empty .Values.controller.image.digest -}}
{{- fail "axonwall-analytics: .Values.controller.image.digest is empty — pin the immutable sha256 digest for ghcr.io/axonwall/axonwall-controller before deploying to production" -}}
{{- end -}}
{{- end -}}
{{- end -}}
