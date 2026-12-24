#!/usr/bin/env bash
# ==============================================================================
# update-kubeconfig.sh — Axonwall K3s Credentials & ~/.kube/config Synchronizer
#
# Retrieves administrative credentials from an Axonwall K3s cluster and
# merges/writes them into the current user's ~/.kube/config file.
#
# Supports:
#   • Local execution directly on an Axonwall host (/etc/rancher/k3s/k3s.yaml)
#   • Remote execution over SSH from an administrator's workstation/laptop
#   • Automatic failover VIP resolution (from /etc/eluvixos/ha.yaml or --server)
#   • Non-destructive merging into existing ~/.kube/config with automated backup
# ==============================================================================
set -euo pipefail

SCRIPT_NAME="$(basename "$0")"
KUBEDIR="${HOME}/.kube"
DEFAULT_KUBECONFIG="${KUBECONFIG:-${KUBEDIR}/config}"

TARGET_HOST=""
SERVER_OVERRIDE=""
CONTEXT_NAME="axonwall-k3s"
USER_NAME="axonwall-admin"
CLUSTER_NAME="axonwall-k3s"
USE_VIP=false
OVERWRITE=false
PRINT_ONLY=false
SSH_USER="${USER:-admin}"
SSH_PORT="22"

show_help() {
  cat <<EOF
Usage:
  ${SCRIPT_NAME} [options] [HOST]

Arguments:
  HOST                      Remote appliance hostname or IP (e.g. 192.168.1.1, ${SSH_USER}@node-ip).
                            If omitted, the script inspects the local machine (/etc/rancher/k3s/k3s.yaml).

Options:
  -s, --server <URL>        Override the Kubernetes API server URL (e.g. https://<vip-or-ip>:6443).
      --vip                 Resolve HA floating Virtual IP from /etc/eluvixos/ha.yaml instead of localhost.
  -c, --context <name>      Name of the context and cluster to create or update (default: ${CONTEXT_NAME}).
  -u, --user <name>         Name of the user credentials entry (default: ${USER_NAME}).
  -o, --output <path>       Target kubeconfig file path (default: ${DEFAULT_KUBECONFIG}).
  -f, --force, --overwrite  Overwrite the target kubeconfig completely instead of merging contexts.
  -p, --print               Print the generated kubeconfig YAML to stdout instead of writing to disk.
      --port <port>         SSH port for remote connections (default: 22).
  -h, --help                Show this help message.

Examples:
  # On an Axonwall appliance:
  ${SCRIPT_NAME}                      # Sets up ~/.kube/config for the current user
  ${SCRIPT_NAME} --vip                # Points ~/.kube/config to the HA Virtual IP from /etc/eluvixos/ha.yaml

  # On your admin workstation:
  ${SCRIPT_NAME} 192.168.1.1          # Fetches credentials via SSH from the primary appliance
  ${SCRIPT_NAME} ${SSH_USER}@<node-ip> # Fetches credentials from a specific cluster node
EOF
}

# Parse command line options
while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help)
      show_help
      exit 0
      ;;
    -s|--server)
      [[ $# -ge 2 ]] || { echo "Option $1 requires an argument" >&2; exit 1; }
      SERVER_OVERRIDE="$2"
      shift 2
      ;;
    --vip)
      USE_VIP=true
      shift
      ;;
    -c|--context)
      [[ $# -ge 2 ]] || { echo "Option $1 requires an argument" >&2; exit 1; }
      CONTEXT_NAME="$2"
      CLUSTER_NAME="$2"
      shift 2
      ;;
    -u|--user)
      [[ $# -ge 2 ]] || { echo "Option $1 requires an argument" >&2; exit 1; }
      USER_NAME="$2"
      shift 2
      ;;
    -o|--output)
      [[ $# -ge 2 ]] || { echo "Option $1 requires an argument" >&2; exit 1; }
      DEFAULT_KUBECONFIG="$2"
      shift 2
      ;;
    -f|--force|--overwrite)
      OVERWRITE=true
      shift
      ;;
    -p|--print)
      PRINT_ONLY=true
      shift
      ;;
    --port)
      [[ $# -ge 2 ]] || { echo "Option $1 requires an argument" >&2; exit 1; }
      SSH_PORT="$2"
      shift 2
      ;;
    -*)
      echo "Unknown option: $1" >&2
      show_help >&2
      exit 1
      ;;
    *)
      if [[ -z "${TARGET_HOST}" ]]; then
        TARGET_HOST="$1"
        shift
      else
        echo "Unexpected argument: $1" >&2
        show_help >&2
        exit 1
      fi
      ;;
  esac
done

# Temporary files cleanup
TMP_DIR="$(umask 077 && mktemp -d /tmp/axonwall-kubeconfig.XXXXXX)"
trap 'rm -rf "${TMP_DIR}"' EXIT

RAW_YAML="${TMP_DIR}/raw.yaml"
PROCESSED_YAML="${TMP_DIR}/processed.yaml"

# 1. Fetch raw kubeconfig YAML
if [[ -z "${TARGET_HOST}" ]]; then
  # Local mode: read /etc/rancher/k3s/k3s.yaml
  LOCAL_K3S_CONFIG="/etc/rancher/k3s/k3s.yaml"
  if [[ ! -f "${LOCAL_K3S_CONFIG}" ]]; then
    echo "Error: ${LOCAL_K3S_CONFIG} not found on this system." >&2
    echo "If you are running on your workstation, please specify the appliance IP:" >&2
    echo "  ${SCRIPT_NAME} <appliance-ip>" >&2
    exit 1
  fi

  if [[ -r "${LOCAL_K3S_CONFIG}" ]]; then
    cp "${LOCAL_K3S_CONFIG}" "${RAW_YAML}"
  else
    if command -v sudo >/dev/null 2>&1; then
      echo "Elevating with sudo to read ${LOCAL_K3S_CONFIG}..."
      sudo cat "${LOCAL_K3S_CONFIG}" > "${RAW_YAML}"
      # Keep /etc/rancher/k3s/k3s.yaml strictly root:root 0600 (never grant
      # group axonwall-api read access to cluster-admin credentials). API or
      # non-root consumers must use a dedicated, RBAC-scoped ServiceAccount token.
    else
      echo "Error: Cannot read ${LOCAL_K3S_CONFIG} and sudo is not available." >&2
      exit 1
    fi
  fi
else
  # Remote mode: fetch over SSH
  SSH_TARGET="${TARGET_HOST}"
  CLEAN_IP="${TARGET_HOST}"
  if [[ "${TARGET_HOST}" == *"@"* ]]; then
    CLEAN_IP="${TARGET_HOST#*@}"
  fi

  echo "Fetching K3s configuration from ${SSH_TARGET}..."
  ssh -p "${SSH_PORT}" -- "${SSH_TARGET}" "sudo cat /etc/rancher/k3s/k3s.yaml 2>/dev/null || cat /etc/rancher/k3s/k3s.yaml" > "${RAW_YAML}"
fi

if [[ ! -s "${RAW_YAML}" ]]; then
  echo "Error: Failed to obtain valid kubeconfig from source." >&2
  exit 1
fi

# 2. Determine target API server endpoint
SERVER_URL=""
if [[ -n "${SERVER_OVERRIDE}" ]]; then
  SERVER_URL="${SERVER_OVERRIDE}"
elif [[ "${USE_VIP}" == "true" ]]; then
  HA_VIP="${AXONWALL_HA_VIP:-}"
  if [[ -z "${HA_VIP}" ]] && [[ -f "/etc/eluvixos/ha.yaml" ]]; then
    HA_VIP="$(python3 -c '
import re
with open("/etc/eluvixos/ha.yaml") as f:
    vips = re.findall(r"-\s*([0-9.]+)/\d+", f.read())
lan_vips = [v for v in vips if v.startswith("10.") or v.startswith("192.168.") or re.match(r"^172\.(1[6-9]|2\d|3[01])\.", v)]
print(lan_vips[0] if lan_vips else (vips[0] if vips else ""))
' 2>/dev/null || true)"
  fi
  if [[ -z "${HA_VIP}" ]]; then
    echo "Error: --vip requested, but no VIP could be resolved from /etc/eluvixos/ha.yaml (set AXONWALL_HA_VIP or pass --server https://<vip>:6443)." >&2
    exit 1
  fi
  SERVER_URL="https://${HA_VIP}:6443"
elif [[ -n "${TARGET_HOST}" ]]; then
  # For remote hosts, point to remote host IP instead of 127.0.0.1
  CLEAN_IP="${TARGET_HOST}"
  [[ "${TARGET_HOST}" == *"@"* ]] && CLEAN_IP="${TARGET_HOST#*@}"
  SERVER_URL="https://${CLEAN_IP}:6443"
else
  # Local host default: 127.0.0.1
  SERVER_URL="https://127.0.0.1:6443"
fi

# 3. Process YAML: update server endpoint, cluster, user, and context names
PY_STATUS=0
python3 - "${RAW_YAML}" "${PROCESSED_YAML}" "${SERVER_URL}" "${CLUSTER_NAME}" "${USER_NAME}" "${CONTEXT_NAME}" <<'EOF' || PY_STATUS=$?
import re, sys

try:
    raw_yaml, processed_yaml, server_url, cluster_name, user_name, context_name = sys.argv[1:7]
    with open(raw_yaml, "r") as f:
        content = f.read()

    if server_url:
        content = re.sub(r"(\s*server:\s*)https?://[^\s]+", lambda m: m.group(1) + server_url, content)

    content = re.sub(r"(\s*name:\s*)default(\s*\ncontexts:)", lambda m: m.group(1) + cluster_name + m.group(2), content)
    content = re.sub(r"(\s*cluster:\s*)default", lambda m: m.group(1) + cluster_name, content)
    content = re.sub(r"(\s*user:\s*)default", lambda m: m.group(1) + user_name, content)
    content = re.sub(r"(\s*name:\s*)default(\s*\ncurrent-context:)", lambda m: m.group(1) + context_name + m.group(2), content)
    content = re.sub(r"(\s*current-context:\s*)default", lambda m: m.group(1) + context_name, content)
    content = re.sub(r"(\s*-\s*name:\s*)default(\s*\n\s*user:)", lambda m: m.group(1) + user_name + m.group(2), content)

    with open(processed_yaml, "w") as f:
        f.write(content)
except Exception as e:
    print(f"kubeconfig python rewrite failed: {e}", file=sys.stderr)
    sys.exit(2)
EOF

if [[ ${PY_STATUS} -ne 0 ]]; then
  # Fallback: using sed
  sed -e "s|server: https://127.0.0.1:6443|server: ${SERVER_URL}|g" \
      -e "s|name: default|name: ${CONTEXT_NAME}|g" \
      -e "s|cluster: default|cluster: ${CLUSTER_NAME}|g" \
      -e "s|user: default|user: ${USER_NAME}|g" \
      -e "s|current-context: default|current-context: ${CONTEXT_NAME}|g" \
      "${RAW_YAML}" > "${PROCESSED_YAML}"
fi

# 4. Print or Save to kubeconfig
if [[ "${PRINT_ONLY}" == "true" ]]; then
  cat "${PROCESSED_YAML}"
  exit 0
fi

TARGET_DIR="$(dirname "${DEFAULT_KUBECONFIG}")"
if [[ ! -d "${TARGET_DIR}" ]]; then
  mkdir -p -m 700 "${TARGET_DIR}"
  chmod 700 "${TARGET_DIR}"
fi

if [[ -f "${DEFAULT_KUBECONFIG}" ]] && [[ -s "${DEFAULT_KUBECONFIG}" ]] && [[ "${OVERWRITE}" == "false" ]]; then
  # Backup existing config with 0600 permissions before merge
  BACKUP_PATH="${DEFAULT_KUBECONFIG}.bak.$(date +%Y%m%d%H%M%S)"
  install -m 0600 "${DEFAULT_KUBECONFIG}" "${BACKUP_PATH}"
  echo "Existing kubeconfig backed up to: ${BACKUP_PATH}"

  if command -v kubectl >/dev/null 2>&1; then
    echo "Merging context '${CONTEXT_NAME}' into ${DEFAULT_KUBECONFIG}..."
    MERGED_CONF="${TMP_DIR}/merged.yaml"
    ( umask 077 && KUBECONFIG="${PROCESSED_YAML}:${DEFAULT_KUBECONFIG}" kubectl config view --flatten > "${MERGED_CONF}" )
    chmod 0600 "${MERGED_CONF}"
    mv "${MERGED_CONF}" "${DEFAULT_KUBECONFIG}"
    kubectl --kubeconfig="${DEFAULT_KUBECONFIG}" config use-context "${CONTEXT_NAME}" >/dev/null 2>&1 || true
  else
    # Simple replace if kubectl is not available locally
    install -m 0600 "${PROCESSED_YAML}" "${DEFAULT_KUBECONFIG}"
  fi
else
  echo "Writing credentials to ${DEFAULT_KUBECONFIG}..."
  install -m 0600 "${PROCESSED_YAML}" "${DEFAULT_KUBECONFIG}"
fi

chmod 600 "${DEFAULT_KUBECONFIG}"

echo "✓ Successfully installed K3s credentials for context '${CONTEXT_NAME}' into ${DEFAULT_KUBECONFIG}"
echo "  Server: ${SERVER_URL}"

# 5. Connection Verification
if command -v kubectl >/dev/null 2>&1; then
  echo ""
  echo "Testing cluster connectivity with kubectl..."
  if kubectl --kubeconfig="${DEFAULT_KUBECONFIG}" --request-timeout='6s' get nodes -o wide 2>/dev/null; then
    echo ""
    echo "✓ Cluster connectivity verified! You can now run:"
    echo "    kubectl get nodes"
    echo "    kubectl get pods -A"
  else
    echo "Notice: Could not contact API server at ${SERVER_URL} immediately."
    echo "If you are using an HA VIP or remote IP, ensure network connectivity and firewall rules."
  fi
fi
