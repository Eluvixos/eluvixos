#!/usr/bin/env bash
LAB_STAGE=render-desired-state
# shellcheck source=../lib/common.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/lib/common.sh"
lab_require_safe_targets
lab_evidence_init
mkdir -p "$LAB_EVIDENCE_DIR/desired-state"

render_node() {
  local node="$1" id="$2" fencing_enabled="$3"
  cat >"$LAB_EVIDENCE_DIR/desired-state/ha-$node.yaml" <<EOF
# LAB ONLY fragment. Merge into DesiredState through the console/apply
# pipeline; do not write daemon state files directly. TODO: automate apply
# and HA PKI enrollment once the supported calls are confirmed live.
ha:
  enabled: true
  nodeId: $id
  nodes:
    - { id: node-a, address: $LAB_NODE_A_IP, role: master, vrrpPriority: 150 }
    - { id: node-b, address: $LAB_NODE_B_IP, role: backup, vrrpPriority: 120 }
    - { id: node-c, address: $LAB_NODE_C_IP, role: backup, vrrpPriority: 110 }
  vrrpInstances:
    - name: lab-lan
      interface: $LAB_INTERFACE
      virtualIps: ["$LAB_VIP/24"]
      priority: 150
  fencing:
    enabled: $fencing_enabled
    promotionTimeoutSeconds: $LAB_PROMOTION_TIMEOUT_SECONDS
    failbackStabilitySeconds: $LAB_FAILBACK_STABILITY_SECONDS
EOF
}

# Explicit two-step: topology first with flag off, fencing second.
render_node a node-a false
render_node b node-b false
render_node c node-c false
mkdir -p "$LAB_EVIDENCE_DIR/desired-state/fencing-enabled"
for node in a b c; do
  sed 's/enabled: false/enabled: true/' \
    "$LAB_EVIDENCE_DIR/desired-state/ha-$node.yaml" \
    >"$LAB_EVIDENCE_DIR/desired-state/fencing-enabled/ha-$node.yaml"
done
lab_pass "render HA DesiredState fragments" "flag-off and fencing-enabled variants"
lab_finish
