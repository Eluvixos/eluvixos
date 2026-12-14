#!/usr/bin/env bash
LAB_STAGE="fencing-${1:-baseline}"
# shellcheck source=../lib/common.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/lib/common.sh"
lab_require_safe_targets
lab_evidence_init

status_field() {
  local node="$1" field="$2" json
  json="$(lab_daemon_status "$node")"
  printf '%s\n' "$json" >"$LAB_EVIDENCE_DIR/status-$node-$(date +%s).json"
  lab_json_get "$json" "fencing.$field"
}

assert_status() {
  local node="$1" field="$2" expected="$3" actual
  actual="$(status_field "$node" "$field")"
  lab_assert_eq "node $node fencing.$field" "$expected" "$actual"
}

write_probe() {
  # Returns 0 if daemon accepts a directory write, 1 if refused.
  local node="$1" username="$2" host
  host="$(lab_node_host "$node")"
  lab_ssh "$host" "LAB_USERNAME='$username' sudo -n bash -s" <<'EOS'
set -uo pipefail
token=""
for f in /etc/axonwall/agent.token /var/lib/axonwall/etc-axonwall/agent.token /run/axonwall/agent.token; do
  [[ -r "$f" ]] && { token="$(tr -d '\n' <"$f")"; break; }
done
python3 - <<'PY' >/tmp/lab-write-probe.json
import json, os, secrets, string
pw = ''.join(secrets.choice(string.ascii_letters + string.digits) for _ in range(24))
print(json.dumps({"username": os.environ["LAB_USERNAME"], "comment": "lab proof", "password": pw, "shell": "/bin/bash"}))
PY
args=(--silent --show-error --unix-socket /run/axonwall/agent.sock
      -H 'Content-Type: application/json' --data @/tmp/lab-write-probe.json)
[[ -n "$token" ]] && args+=(-H "X-Axonwall-Agent-Token: $token")
out="$(curl "${args[@]}" http://localhost/v1/system/users 2>&1)"
printf '%s\n' "$out"
grep -q '"success":true' <<<"$out"
EOS
}

assert_write() {
  local node="$1" expected="$2" username="labprobe$(date +%s)$RANDOM"
  if write_probe "$node" "$username" >"$LAB_EVIDENCE_DIR/write-$node-$username.log" 2>&1; then
    lab_assert_eq "write on $node" "$expected" allowed
  else
    lab_assert_eq "write on $node" "$expected" refused
  fi
}

isolate_node() {
  local node="$1" host
  host="$(lab_node_host "$node")"
  lab_ssh "$host" "sudo -n bash -s" <<EOS
set -Eeuo pipefail
nft delete table inet labproof 2>/dev/null || true
nft add table inet labproof
nft add chain inet labproof input '{ type filter hook input priority -300; policy accept; }'
nft add chain inet labproof output '{ type filter hook output priority -300; policy accept; }'
for ip in $LAB_NODE_A_IP $LAB_NODE_B_IP $LAB_NODE_C_IP $LAB_VIP; do
  [[ "\$ip" == "$(lab_node_ip "$node")" ]] && continue
  nft add rule inet labproof input ip saddr \$ip drop
  nft add rule inet labproof output ip daddr \$ip drop
done
EOS
}

heal_node() {
  local node="$1" host
  host="$(lab_node_host "$node")"
  lab_ssh "$host" 'sudo -n nft delete table inet labproof 2>/dev/null || true'
}

wait_fenced() {
  local node="$1" expected="$2" timeout="${3:-180}" deadline=$((SECONDS + timeout)) actual=""
  while ((SECONDS < deadline)); do
    actual="$(status_field "$node" fenced 2>/dev/null || true)"
    [[ "$actual" == "$expected" ]] && { lab_pass "node $node fenced=$expected"; return 0; }
    sleep 5
  done
  lab_fail "node $node fenced=$expected" "actual=$actual after ${timeout}s"
  return 1
}

baseline() {
  for node in a b c; do
    assert_status "$node" fencingEnabled true
    assert_status "$node" quorumMet true
    assert_status "$node" fenced false
    assert_status "$node" effectiveAuthorityNodeId node-a
  done
  assert_write a allowed
}

partition() {
  baseline
  isolate_node c
  trap 'heal_node c || true' EXIT
  wait_fenced c true 180 || true
  assert_write c refused
  assert_write a allowed
  # Direct directory layer evidence where readable.
  lab_capture olcreadonly-c lab_ssh "$(lab_node_host c)" \
    'sudo -n ldapsearch -Y EXTERNAL -H ldapi:/// -b "olcDatabase={1}mdb,cn=config" olcReadOnly' || true
  lab_assert_contains "olcReadOnly on fenced node" \
    "$(cat "$LAB_EVIDENCE_DIR/olcreadonly-c.log")" "olcReadOnly: TRUE"
  heal_node c
  trap - EXIT
  wait_fenced c false 300 || true
  local report
  report="$(status_field c lastConflictReport.bothModifiedCount || true)"
  if [[ -n "$report" ]]; then
    lab_pass "conflict report present after heal" "bothModifiedCount=$report"
  else
    lab_fail "conflict report present after heal" "TODO/no report in status"
  fi
}

kill_scenario() {
  baseline
  local start=$SECONDS
  if [[ -n "$LAB_KILL_CMD" ]]; then
    lab_hypervisor_cmd "$LAB_KILL_CMD" a
  else
    lab_ssh "$(lab_node_host a)" 'sudo -n systemctl stop axonwalld'
    printf 'limitation=kill scenario stopped daemon, not VM; set LAB_KILL_CMD for VM death\n' >>"$LAB_EVIDENCE_DIR/summary.txt"
  fi
  # Majority B/C remains: authority should move without promotion timeout.
  local deadline=$((SECONDS + 180)) authority=""
  while ((SECONDS < deadline)); do
    authority="$(status_field b effectiveAuthorityNodeId 2>/dev/null || true)"
    [[ "$authority" == "node-b" ]] && break
    sleep 5
  done
  lab_assert_eq "authority after master kill" node-b "$authority"
  lab_pass "authority move timing" "$((SECONDS-start))s"
  assert_write b allowed
  if [[ -n "$LAB_START_CMD" ]]; then
    lab_hypervisor_cmd "$LAB_START_CMD" a
  else
    lab_ssh "$(lab_node_host a)" 'sudo -n systemctl start axonwalld'
  fi
  sleep 15
  authority="$(status_field b effectiveAuthorityNodeId 2>/dev/null || true)"
  lab_assert_eq "no immediate failback before stability window" node-b "$authority"
  printf 'TODO: full failback assertion requires waiting LAB_FAILBACK_STABILITY_SECONDS=%s plus lag-zero probe\n' \
    "$LAB_FAILBACK_STABILITY_SECONDS" >>"$LAB_EVIDENCE_DIR/summary.txt"
}

flap() {
  baseline
  local epoch_before epoch_after promoted
  epoch_before="$(status_field c epoch)"
  isolate_node c
  trap 'heal_node c || true' EXIT
  sleep $((LAB_PROMOTION_TIMEOUT_SECONDS / 3))
  heal_node c
  trap - EXIT
  sleep 20
  promoted="$(status_field c promoted)"
  epoch_after="$(status_field c epoch)"
  lab_assert_eq "flap does not promote" false "$promoted"
  lab_assert_eq "flap epoch stable" "$epoch_before" "$epoch_after"
}

pause_scenario() {
  baseline
  [[ -n "$LAB_PAUSE_CMD" && -n "$LAB_RESUME_CMD" ]] ||
    lab_die "LAB_PAUSE_CMD and LAB_RESUME_CMD are required for pause scenario"
  lab_hypervisor_cmd "$LAB_PAUSE_CMD" b
  trap 'lab_hypervisor_cmd "$LAB_RESUME_CMD" b || true' EXIT
  sleep $((LAB_PROMOTION_TIMEOUT_SECONDS + 30))
  assert_write a allowed
  lab_hypervisor_cmd "$LAB_RESUME_CMD" b
  trap - EXIT
  sleep 30
  assert_status b quorumMet true
  assert_status b effectiveAuthorityNodeId node-a
  printf 'TODO: assert stale sync-source rejection from daemon logs once log path is confirmed live\n' \
    >>"$LAB_EVIDENCE_DIR/summary.txt"
}

break_glass() {
  baseline
  isolate_node c
  trap 'heal_node c || true' EXIT
  wait_fenced c true 180 || true
  assert_write c refused
  lab_capture break-glass-start lab_ssh "$(lab_node_host c)" \
    "sudo -n axonwalld -ha-break-glass -ha-break-glass-actor lab-proof -ha-break-glass-reason 'lab scenario' -ha-break-glass-confirm 'ENABLE BREAK-GLASS WRITES'" || true
  assert_write c allowed
  lab_capture break-glass-end lab_ssh "$(lab_node_host c)" \
    "sudo -n axonwalld -ha-break-glass-end -ha-break-glass-actor lab-proof" || true
  assert_write c refused
  lab_capture break-glass-audit lab_ssh "$(lab_node_host c)" \
    'sudo -n tail -20 /var/lib/axonwall/ha-fencing-audit.jsonl' || true
  lab_assert_contains "break-glass audit recorded" \
    "$(cat "$LAB_EVIDENCE_DIR/break-glass-audit.log")" "break-glass"
  heal_node c
  trap - EXIT
  wait_fenced c false 300 || true
}

case "${1:-baseline}" in
  baseline) baseline ;;
  partition) partition ;;
  kill) kill_scenario ;;
  flap) flap ;;
  pause) pause_scenario ;;
  break-glass) break_glass ;;
  *) lab_die "usage: $0 baseline|partition|kill|flap|pause|break-glass" ;;
esac

lab_finish
