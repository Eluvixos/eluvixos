#!/usr/bin/env bash
# Hunt S6-15: cosign/SBOM/provenance were produced in CI but never
# verified anywhere in-repo. This script verifies the keyless cosign
# signature of each published EluvixOS image and Helm chart against
# the containers.yml workflow identity, then prints digest-pinned
# references to use in Helm values / raw manifests.
#
# Usage: scripts/verify-container-images.sh <tag> [owner]
#   e.g. scripts/verify-container-images.sh v0.23.5
#        scripts/verify-container-images.sh main        # dispatch build
# Requires: cosign, and (for digest resolution) crane/skopeo/docker.
set -euo pipefail

ref="${1:?usage: verify-container-images.sh <vX.Y.Z|main> [owner]}"
owner="${2:-Eluvixos}"
# GHCR references must be lowercase; the cosign certificate identity
# below keeps the owner case GitHub issued it with.
owner_lc="$(printf '%s' "$owner" | tr '[:upper:]' '[:lower:]')"
issuer="https://token.actions.githubusercontent.com"
if [ "$ref" = "main" ]; then
  identity="https://github.com/${owner}/eluvixos/.github/workflows/containers.yml@refs/heads/main"
  image_tag="sha-$(git rev-parse --short=7 HEAD 2>/dev/null || echo unknown)"
else
  identity="https://github.com/${owner}/eluvixos/.github/workflows/containers.yml@refs/tags/${ref}"
  image_tag="$ref"
fi

command -v cosign >/dev/null 2>&1 || { echo "cosign is required" >&2; exit 1; }

resolve_digest() {
  # Print sha256:... for an image/chart reference, or nothing.
  if command -v crane >/dev/null 2>&1; then
    crane digest "$1" 2>/dev/null || true
  elif command -v skopeo >/dev/null 2>&1; then
    skopeo inspect --format '{{.Digest}}' "docker://$1" 2>/dev/null || true
  elif command -v docker >/dev/null 2>&1; then
    docker buildx imagetools inspect "$1" --format '{{.Manifest.Digest}}' 2>/dev/null || true
  fi
}

fail=0
for component in axonwalld axonwall-ui axonwall-controller; do
  image="ghcr.io/${owner_lc}/${component}:${image_tag}"
  echo "== $image"
  if cosign verify "$image" \
      --certificate-identity "$identity" \
      --certificate-oidc-issuer "$issuer" >/dev/null; then
    digest="$(resolve_digest "$image")"
    echo "   signature OK${digest:+  pin: ghcr.io/${owner_lc}/${component}:${image_tag}@${digest}}"
  else
    echo "   SIGNATURE VERIFICATION FAILED" >&2
    fail=1
  fi
done

for chart in axonwall axonwall-analytics decknexus; do
  chart_ref="ghcr.io/${owner_lc}/charts/${chart}"
  digest="$(resolve_digest "${chart_ref}:${ref#v}")"
  target="${chart_ref}${digest:+@${digest}}"
  echo "== $target"
  if [ -n "$digest" ] && cosign verify "$target" \
      --certificate-identity "$identity" \
      --certificate-oidc-issuer "$issuer" >/dev/null; then
    echo "   signature OK  pin: ${target}"
  else
    echo "   could not resolve/verify chart digest (unsigned or not published for $ref)" >&2
    fail=1
  fi
done

exit "$fail"
