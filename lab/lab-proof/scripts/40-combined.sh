#!/usr/bin/env bash
LAB_STAGE=combined
# shellcheck source=../lib/common.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/lib/common.sh"
lab_require_safe_targets
lab_evidence_init

cat >"$LAB_EVIDENCE_DIR/combined-outline.txt" <<'EOF'
TODO after FreeIPA full gate + fencing scenarios pass:
1. Enable identity.backend=freeipa on the fenced 3-node topology.
2. Verify VIP consumers, Kerberos, LDAPS, and integrated DNS.
3. Partition minority node; assert daemon-layer write refusal.
4. Record the known limitation: 389 directory-layer read-only is
   spike-gated; do not claim olcReadOnly equivalence.
5. Heal; assert FreeIPA replication recovery and conflict reporting.
6. Kill master pod and declared HA master in separate runs; do not
   conflate Kubernetes recovery with quorum authority movement.
EOF
lab_fail "combined scenario" "outline only until FreeIPA gate and fencing proof pass"
lab_finish
