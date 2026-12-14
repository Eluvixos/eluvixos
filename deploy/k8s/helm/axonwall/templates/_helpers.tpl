{{/*
Audit M-07 (2026-12-14): fail rendering when an Axonwall image digest is
empty, unless the deployment explicitly opts out with
allowUnpinnedImages=true (CI smoke tests and local dev only — never for a
production deployment). Third-party images are not covered here; Axonwall's
own images must be pinned by immutable sha256 digest in production, so a
retagged/mutated image can never be deployed silently.
*/}}
{{- define "axonwall.requireImageDigests" -}}
{{- if not .Values.allowUnpinnedImages -}}
{{- if empty .Values.image.digest -}}
{{- fail "axonwall: .Values.image.digest is empty — pin the immutable sha256 digest for the Axonwall UI image (ghcr.io/axonwall/axonwall-ui) before deploying to production" -}}
{{- end -}}
{{- if empty .Values.nodeFirewall.image.digest -}}
{{- fail "axonwall: .Values.nodeFirewall.image.digest is empty — pin the immutable sha256 digest for the axonwalld image (ghcr.io/axonwall/axonwalld) before deploying to production" -}}
{{- end -}}
{{- end -}}
{{- end -}}
