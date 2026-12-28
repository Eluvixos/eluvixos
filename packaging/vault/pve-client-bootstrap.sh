#!/usr/bin/env bash
# Idempotent Proxmox VE 8/9 PBS client bootstrap script for EluvixOS Vault.
# Defaults to --dry-run and never prints secret token values to stdout/stderr.
set -euo pipefail

DRY_RUN=1
STORAGE="eluvix-vault"
SERVER=""
PORT="8007"
DATASTORE="vault"
USERNAME="pve-writer@pbs!ingest"
FINGERPRINT=""
TOKEN_FILE=""

usage() {
  cat <<'EOF'
Usage: pve-client-bootstrap.sh [options]

Options:
  --storage <name>       Proxmox storage ID (default: eluvix-vault)
  --server <host>        Vault IP or FQDN (required)
  --port <port>          PBS listener port (default: 8007)
  --datastore <name>     PBS datastore name (default: vault)
  --username <auth-id>   PBS auth ID (default: pve-writer@pbs!ingest)
  --fingerprint <fpr>    Pinned SHA-256 TLS fingerprint (required)
  --token-file <path>    Path to 0600 file containing the PBS token secret (required)
  --apply                Apply changes via pvesm (default is --dry-run)
  --dry-run              Preview actions without modifying Proxmox storage (default)
  -h, --help             Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --storage)     STORAGE="${2:-}"; shift 2 ;;
    --server)      SERVER="${2:-}"; shift 2 ;;
    --port)        PORT="${2:-}"; shift 2 ;;
    --datastore)   DATASTORE="${2:-}"; shift 2 ;;
    --username)    USERNAME="${2:-}"; shift 2 ;;
    --fingerprint) FINGERPRINT="${2:-}"; shift 2 ;;
    --token-file)  TOKEN_FILE="${2:-}"; shift 2 ;;
    --apply)       DRY_RUN=0; shift ;;
    --dry-run)     DRY_RUN=1; shift ;;
    -h|--help)     usage; exit 0 ;;
    *)
      echo "error: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

missing=0
for pair in \
  "--server:${SERVER}" \
  "--fingerprint:${FINGERPRINT}" \
  "--token-file:${TOKEN_FILE}"; do
  flag="${pair%%:*}"
  val="${pair#*:}"
  if [[ -z "${val}" ]]; then
    echo "error: missing required option ${flag}" >&2
    missing=1
  fi
done
if [[ "${missing}" -ne 0 ]]; then
  exit 2
fi

if [[ ! "${PORT}" =~ ^[0-9]+$ ]]; then
  echo "error: --port must be numeric" >&2
  exit 2
fi

if [[ ! -r "${TOKEN_FILE}" ]]; then
  echo "error: token file not readable: ${TOKEN_FILE}" >&2
  exit 2
fi

if [[ -L "${TOKEN_FILE}" ]]; then
  echo "error: refusing symlink token file: ${TOKEN_FILE}" >&2
  exit 2
fi

echo "storage:     ${STORAGE}"
echo "server:      ${SERVER}:${PORT}"
echo "datastore:   ${DATASTORE}"
echo "username:    ${USERNAME}"
echo "fingerprint: ${FINGERPRINT}"
echo "token-file:  ${TOKEN_FILE} (contents redacted)"

if [[ "${DRY_RUN}" -eq 1 ]]; then
  echo "[dry-run] Would configure PBS storage '${STORAGE}' using pvesm (secret read from ${TOKEN_FILE}, never echoed)."
  echo "[dry-run] Re-run with --apply on a Proxmox VE 8/9 host to apply."
  exit 0
fi

if ! command -v pvesm >/dev/null 2>&1; then
  echo "error: pvesm not found; run this script on a Proxmox VE 8/9 node." >&2
  exit 1
fi

TOKEN_SECRET="$(tr -d '\r\n' < "${TOKEN_FILE}")"
if [[ -z "${TOKEN_SECRET}" ]]; then
  echo "error: token file is empty: ${TOKEN_FILE}" >&2
  exit 2
fi

if pvesm status --storage "${STORAGE}" >/dev/null 2>&1; then
  echo "Storage '${STORAGE}' already exists; updating non-secret parameters."
  pvesm set "${STORAGE}" \
    --server "${SERVER}" \
    --port "${PORT}" \
    --datastore "${DATASTORE}" \
    --username "${USERNAME}" \
    --fingerprint "${FINGERPRINT}" \
    --password "${TOKEN_SECRET}"
else
  echo "Creating PBS storage '${STORAGE}'."
  pvesm add pbs "${STORAGE}" \
    --server "${SERVER}" \
    --port "${PORT}" \
    --datastore "${DATASTORE}" \
    --username "${USERNAME}" \
    --fingerprint "${FINGERPRINT}" \
    --password "${TOKEN_SECRET}"
fi

unset TOKEN_SECRET
echo "Done: PBS storage '${STORAGE}' configured."
