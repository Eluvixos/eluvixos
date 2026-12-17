{{/*
Audit M-07 (2026-12-14): fail rendering when an Axonwall image digest is
empty, unless the deployment explicitly opts out with
allowUnpinnedImages=true (CI smoke tests and local dev only — never for a
production deployment). Third-party images are not covered here; Axonwall's
own images must be pinned by immutable sha256 digest in production, so a
retagged/mutated image can never be deployed silently.

Hunt S6-14: validate digest FORMAT (sha256:<64 lowercase hex>), not just
presence, and only require the nodeFirewall digest when that component
is enabled.
*/}}
{{- define "axonwall.requireImageDigests" -}}
{{- if not .Values.allowUnpinnedImages -}}
{{- if not (regexMatch "^sha256:[a-f0-9]{64}$" (.Values.image.digest | default "")) -}}
{{- fail "axonwall: .Values.image.digest must be a sha256:<64-hex> digest for the Axonwall UI image (ghcr.io/axonwall/axonwall-ui) before deploying to production" -}}
{{- end -}}
{{- if .Values.nodeFirewall.enabled -}}
{{- if not (regexMatch "^sha256:[a-f0-9]{64}$" (.Values.nodeFirewall.image.digest | default "")) -}}
{{- fail "axonwall: .Values.nodeFirewall.image.digest must be a sha256:<64-hex> digest for the axonwalld image (ghcr.io/axonwall/axonwalld) before deploying to production" -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Hunt S6-8: database.embedded / ldap.embedded / observability.* used to
promise embedded components that no template renders, so a default
install silently produced a UI pointing at services that do not exist.
Fail closed until those templates exist; point the values at external
services instead.
*/}}
{{- define "axonwall.validateValues" -}}
{{- if .Values.database.embedded -}}
{{- fail "axonwall: database.embedded=true is not implemented by this chart (no database template); set database.embedded=false and database.host to an external Postgres/Supabase service" -}}
{{- end -}}
{{- if .Values.ldap.embedded -}}
{{- fail "axonwall: ldap.embedded=true is not implemented by this chart (no LDAP template); set ldap.embedded=false and ldap.host/port to an external LDAPS service" -}}
{{- end -}}
{{- if or .Values.observability.victoriaMetrics.enabled .Values.observability.victoriaLogs.enabled -}}
{{- fail "axonwall: observability.victoriaMetrics/victoriaLogs are not implemented by this chart; deploy axonwall-analytics for metrics/logs and set both to false here" -}}
{{- end -}}
{{- end -}}
