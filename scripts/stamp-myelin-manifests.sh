#!/usr/bin/env bash
# Stamp Myelin ImageManifest YAML copies with the real SHA-256 digest of
# live/filesystem.squashfs (either extracted from an ISO or passed directly).
# Fails closed if any all-zero placeholder digest remains.
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "Usage: $0 <iso-path-or-squashfs-path> <out-dir>" >&2
  exit 2
fi

INPUT="$1"
OUT_DIR="$2"
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MANIFEST_SRC_DIR="${REPO_ROOT}/packaging/myelin"
ZERO_SHA="0000000000000000000000000000000000000000000000000000000000000000"

if [[ ! -r "${INPUT}" ]]; then
  echo "error: input file not readable: ${INPUT}" >&2
  exit 2
fi

mkdir -p "${OUT_DIR}"

if [[ "${INPUT}" == *.iso ]]; then
  TMP_DIR="$(mktemp -d)"
  trap 'rm -rf "${TMP_DIR}"' EXIT
  if command -v xorriso >/dev/null 2>&1; then
    xorriso -osirrox on -indev "${INPUT}" -extract /live/filesystem.squashfs "${TMP_DIR}/filesystem.squashfs" >/dev/null
  elif command -v bsdtar >/dev/null 2>&1; then
    bsdtar -xOf "${INPUT}" live/filesystem.squashfs > "${TMP_DIR}/filesystem.squashfs"
  else
    echo "error: xorriso or bsdtar is required to extract live/filesystem.squashfs from ISO" >&2
    exit 1
  fi
  DIGEST="$(sha256sum "${TMP_DIR}/filesystem.squashfs" | awk '{print $1}')"
else
  DIGEST="$(sha256sum "${INPUT}" | awk '{print $1}')"
fi

if [[ ! "${DIGEST}" =~ ^[0-9a-f]{64}$ || "${DIGEST}" == "${ZERO_SHA}" ]]; then
  echo "error: invalid squashfs sha256 digest: ${DIGEST}" >&2
  exit 1
fi

for manifest in eluvixos-server.manifest.yaml eluvixos-vault.manifest.yaml; do
  src="${MANIFEST_SRC_DIR}/${manifest}"
  dst="${OUT_DIR}/${manifest}"
  if [[ ! -f "${src}" ]]; then
    echo "error: missing manifest template: ${src}" >&2
    exit 1
  fi
  sed -E "s|(sha256:[[:space:]]*)${ZERO_SHA}|\1${DIGEST}|g" "${src}" > "${dst}"
  if grep -q "${ZERO_SHA}" "${dst}"; then
    echo "error: placeholder zero sha256 still remains in ${dst}" >&2
    exit 1
  fi
  echo "stamped ${dst} with sha256:${DIGEST}"
done
