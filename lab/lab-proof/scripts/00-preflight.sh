#!/usr/bin/env bash
LAB_STAGE=preflight
# shellcheck source=../lib/common.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/lib/common.sh"
lab_require_safe_targets
lab_evidence_init

for tool in ssh curl python3; do
  if command -v "$tool" >/dev/null; then lab_pass "driver tool $tool"; else lab_fail "driver tool $tool" "missing"; fi
done
for tool in kubectl helm; do
  if command -v "$tool" >/dev/null; then lab_pass "driver tool $tool"; else lab_fail "driver tool $tool" "required for FreeIPA gate"; fi
done

driver_epoch="$(date +%s)"
for node in a b c; do
  host="$(lab_node_host "$node")"
  if out="$(lab_capture "preflight-$node" lab_ssh "$host" 'hostname; hostname -I; date +%s; sudo -n true && echo sudo-ok; uname -m; grep -m1 "model name" /proc/cpuinfo || true')"; then
    lab_pass "ssh/sudo $host"
    remote_epoch="$(printf '%s\n' "$out" | sed -n '3p')"
    skew=$((driver_epoch - remote_epoch)); skew="${skew#-}"
    if ((skew <= 2)); then lab_pass "clock skew $host" "${skew}s"; else lab_fail "clock skew $host" "${skew}s > 2s"; fi
  else
    lab_fail "ssh/sudo $host" "see preflight-$node.log"
  fi
done

lab_finish
