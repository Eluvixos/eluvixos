# shellcheck shell=bash
# Shared safety, evidence, SSH, and assertion helpers for the lab kit.
set -Eeuo pipefail

LAB_KIT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LAB_REPO_DIR="$(cd "$LAB_KIT_DIR/../.." && pwd)"
LAB_ENV_FILE="${LAB_ENV_FILE:-$LAB_KIT_DIR/lab.env}"

if [[ -f "$LAB_ENV_FILE" ]]; then
  # lab.env is operator-owned shell configuration, copied from env.example.
  # shellcheck disable=SC1090
  source "$LAB_ENV_FILE"
fi

: "${LAB_CONFIRM:=}"
: "${LAB_SSH_USER:=admin}"
: "${LAB_SSH_OPTS:=-o BatchMode=yes -o StrictHostKeyChecking=accept-new}"
: "${LAB_NODE_A_HOST:=axlab-a}"
: "${LAB_NODE_B_HOST:=axlab-b}"
: "${LAB_NODE_C_HOST:=axlab-c}"
: "${LAB_NODE_A_IP:=192.168.250.11}"
: "${LAB_NODE_B_IP:=192.168.250.12}"
: "${LAB_NODE_C_IP:=192.168.250.13}"
: "${LAB_VIP:=192.168.250.254}"
: "${LAB_INTERFACE:=eth0}"
: "${LAB_DOMAIN:=identity.lab.home.arpa}"
: "${LAB_REALM:=IDENTITY.LAB.HOME.ARPA}"
: "${LAB_IPA1_FQDN:=ipa1.$LAB_DOMAIN}"
: "${LAB_IPA2_FQDN:=ipa2.$LAB_DOMAIN}"
: "${LAB_IPA3_FQDN:=ipa3.$LAB_DOMAIN}"
: "${LAB_K3S_VERSION:=v1.32.3+k3s1}"
: "${LAB_K3S_SHA256:=b19216803650b567bf980888dec39035edaf664339c55bc4462f7a003edbef83}"
: "${LAB_CHART_DIR:=$LAB_REPO_DIR/../charts/freeipa}"
: "${LAB_STORAGE_CLASS:=axonwall-zfs-local}"
: "${LAB_NAMESPACE:=freeipa}"
: "${LAB_PROMOTION_TIMEOUT_SECONDS:=90}"
: "${LAB_FAILBACK_STABILITY_SECONDS:=600}"
: "${LAB_EVIDENCE_ROOT:=$LAB_KIT_DIR/evidence}"
: "${LAB_PAUSE_CMD:=}"
: "${LAB_RESUME_CMD:=}"
: "${LAB_KILL_CMD:=}"
: "${LAB_START_CMD:=}"
: "${LAB_FREEIPA_GATE_PASSED:=0}"
: "${LAB_ALLOW_UNSAFE_TARGETS:=}"

LAB_STAGE="${LAB_STAGE:-stage}"
LAB_RUN_ID="${LAB_RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)-$LAB_STAGE}"
LAB_EVIDENCE_DIR="${LAB_EVIDENCE_DIR:-$LAB_EVIDENCE_ROOT/$LAB_RUN_ID}"
LAB_FAILURES=0

lab_banner() {
  cat >&2 <<'EOF'
======================================================================
AXONWALL LAB PROOF ONLY
Destructive HA/identity scenarios. Never run against production.
======================================================================
EOF
}

lab_die() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 2
}

lab_is_rfc1918() {
  python3 - "$1" <<'PY'
import ipaddress, sys
try:
    ip = ipaddress.ip_address(sys.argv[1])
except ValueError:
    raise SystemExit(1)
raise SystemExit(0 if ip.is_private and not ip.is_loopback else 1)
PY
}

lab_require_safe_targets() {
  lab_banner
  [[ "$LAB_CONFIRM" == "axonwall-lab-proof" ]] ||
    lab_die "set LAB_CONFIRM=axonwall-lab-proof in lab.env"
  if [[ "$LAB_ALLOW_UNSAFE_TARGETS" == "1" ]]; then
    printf 'WARNING: LAB_ALLOW_UNSAFE_TARGETS=1; safety checks bypassed.\n' >&2
    return
  fi
  local host ip
  for host in "$LAB_NODE_A_HOST" "$LAB_NODE_B_HOST" "$LAB_NODE_C_HOST"; do
    [[ "$host" == axlab-* ]] || lab_die "hostname $host does not use axlab- prefix"
  done
  for ip in "$LAB_NODE_A_IP" "$LAB_NODE_B_IP" "$LAB_NODE_C_IP" "$LAB_VIP"; do
    lab_is_rfc1918 "$ip" || lab_die "address $ip is not RFC1918/private"
  done
  [[ "$LAB_DOMAIN" == *.home.arpa ]] ||
    lab_die "LAB_DOMAIN must be under home.arpa for this kit"
}

lab_evidence_init() {
  mkdir -p "$LAB_EVIDENCE_DIR"
  : >>"$LAB_EVIDENCE_DIR/assertions.tsv"
  : >>"$LAB_EVIDENCE_DIR/commands.log"
  {
    printf 'run_id=%s\n' "$LAB_RUN_ID"
    printf 'stage=%s\n' "$LAB_STAGE"
    printf 'started_utc=%s\n' "$(date -u +%FT%TZ)"
    printf 'repo_sha=%s\n' "$(git -C "$LAB_REPO_DIR" rev-parse HEAD 2>/dev/null || echo unknown)"
    printf 'k3s_version=%s\n' "$LAB_K3S_VERSION"
    printf 'nodes=%s,%s,%s\n' "$LAB_NODE_A_HOST" "$LAB_NODE_B_HOST" "$LAB_NODE_C_HOST"
    printf 'vip=%s\n' "$LAB_VIP"
    printf 'storage_class=%s\n' "$LAB_STORAGE_CLASS"
  } >"$LAB_EVIDENCE_DIR/summary.txt"
}

lab_record() {
  local result="$1" name="$2" detail="${3:-}"
  detail="${detail//$'\t'/ }"
  detail="${detail//$'\n'/ }"
  printf '%s\t%s\t%s\n' "$result" "$name" "$detail" >>"$LAB_EVIDENCE_DIR/assertions.tsv"
  printf '%s %s %s\n' "$result" "$name" "$detail"
  if [[ "$result" == "FAIL" ]]; then
    LAB_FAILURES=$((LAB_FAILURES + 1))
  fi
}

lab_pass() { lab_record PASS "$1" "${2:-}"; }
lab_fail() { lab_record FAIL "$1" "${2:-}"; }

lab_assert_eq() {
  local name="$1" expected="$2" actual="$3"
  if [[ "$actual" == "$expected" ]]; then
    lab_pass "$name" "expected=$expected actual=$actual"
  else
    lab_fail "$name" "expected=$expected actual=$actual"
  fi
}

lab_assert_contains() {
  local name="$1" haystack="$2" needle="$3"
  if [[ "$haystack" == *"$needle"* ]]; then
    lab_pass "$name" "found: $needle"
  else
    lab_fail "$name" "missing: $needle"
  fi
}

lab_finish() {
  printf 'finished_utc=%s\nfailures=%s\n' "$(date -u +%FT%TZ)" "$LAB_FAILURES" \
    >>"$LAB_EVIDENCE_DIR/summary.txt"
  printf 'Evidence: %s\n' "$LAB_EVIDENCE_DIR"
  [[ "$LAB_FAILURES" -eq 0 ]]
}

lab_ssh() {
  local host="$1"
  shift
  # LAB_SSH_OPTS is intentionally word-split operator configuration.
  # shellcheck disable=SC2086
  ssh $LAB_SSH_OPTS "$LAB_SSH_USER@$host" "$@"
}

lab_node_host() {
  case "$1" in
    a|node-a) printf '%s\n' "$LAB_NODE_A_HOST" ;;
    b|node-b) printf '%s\n' "$LAB_NODE_B_HOST" ;;
    c|node-c) printf '%s\n' "$LAB_NODE_C_HOST" ;;
    *) lab_die "unknown node $1" ;;
  esac
}

lab_node_ip() {
  case "$1" in
    a|node-a) printf '%s\n' "$LAB_NODE_A_IP" ;;
    b|node-b) printf '%s\n' "$LAB_NODE_B_IP" ;;
    c|node-c) printf '%s\n' "$LAB_NODE_C_IP" ;;
    *) lab_die "unknown node $1" ;;
  esac
}

lab_capture() {
  local name="$1"
  shift
  local file="$LAB_EVIDENCE_DIR/$name.log"
  printf '%s\t%s\n' "$(date -u +%FT%TZ)" "$*" >>"$LAB_EVIDENCE_DIR/commands.log"
  set +e
  "$@" >"$file" 2>&1
  local rc=$?
  set -e
  printf 'exit=%s\t%s\n' "$rc" "$name" >>"$LAB_EVIDENCE_DIR/commands.log"
  cat "$file"
  return "$rc"
}

lab_daemon_status() {
  local node="$1" host
  host="$(lab_node_host "$node")"
  lab_ssh "$host" 'sudo -n bash -s' <<'EOS'
set -Eeuo pipefail
token=""
for f in /etc/axonwall/agent.token /var/lib/axonwall/etc-axonwall/agent.token /run/axonwall/agent.token; do
  if [[ -r "$f" ]]; then token="$(tr -d '\n' <"$f")"; break; fi
done
args=(--fail --silent --show-error --unix-socket /run/axonwall/agent.sock)
[[ -n "$token" ]] && args+=(-H "X-Axonwall-Agent-Token: $token")
curl "${args[@]}" http://localhost/v1/ha/sync-trust
EOS
}

lab_json_get() {
  local json="$1" expr="$2"
  printf '%s' "$json" | python3 -c '
import json, sys
value = json.load(sys.stdin)
for part in sys.argv[1].split("."):
    if part:
        value = value.get(part) if isinstance(value, dict) else None
print("" if value is None else str(value).lower() if isinstance(value, bool) else value)
' "$expr"
}

lab_wait_for() {
  local name="$1" timeout="$2"
  shift 2
  local deadline=$((SECONDS + timeout))
  while ((SECONDS < deadline)); do
    if "$@" >/dev/null 2>&1; then
      lab_pass "$name" "within ${timeout}s"
      return 0
    fi
    sleep 5
  done
  lab_fail "$name" "not true within ${timeout}s"
  return 1
}

lab_hypervisor_cmd() {
  local template="$1" node="$2" host cmd
  [[ -n "$template" ]] || lab_die "hypervisor command for $node is unset in lab.env"
  host="$(lab_node_host "$node")"
  cmd="${template//\{node\}/$host}"
  printf 'Running hypervisor command for %s: %s\n' "$host" "$cmd" >&2
  bash -c "$cmd"
}
