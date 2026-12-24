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

Hunt S6-14: validate digest FORMAT (sha256:<64 lowercase hex>), and only
require digests for components that will actually render. The controller
image is also used by the observability proxy, which renders when
ingress is enabled with VictoriaMetrics/Logs — so its digest is required
then even if controller.enabled=false (previously undocumented coupling).
*/}}
{{- define "axonwall-analytics.requireImageDigests" -}}
{{- if not .Values.allowUnpinnedImages -}}
{{- if .Values.collector.enabled -}}
{{- if not (regexMatch "^sha256:[a-f0-9]{64}$" (.Values.collector.axonwalld.image.digest | default "")) -}}
{{- fail "axonwall-analytics: .Values.collector.axonwalld.image.digest must be a sha256:<64-hex> digest for ghcr.io/eluvixos/axonwalld before deploying to production" -}}
{{- end -}}
{{- if .Values.collector.ui.enabled -}}
{{- if not (regexMatch "^sha256:[a-f0-9]{64}$" (.Values.collector.ui.image.digest | default "")) -}}
{{- fail "axonwall-analytics: .Values.collector.ui.image.digest must be a sha256:<64-hex> digest for ghcr.io/eluvixos/axonwall-ui before deploying to production" -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if or .Values.controller.enabled (and .Values.ingress.enabled (or .Values.victoriametrics.enabled .Values.victorialogs.enabled)) -}}
{{- if not (regexMatch "^sha256:[a-f0-9]{64}$" (.Values.controller.image.digest | default "")) -}}
{{- fail "axonwall-analytics: .Values.controller.image.digest must be a sha256:<64-hex> digest for ghcr.io/eluvixos/axonwall-controller (also used by the observability proxy) before deploying to production" -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
