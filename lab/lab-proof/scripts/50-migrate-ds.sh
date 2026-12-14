#!/usr/bin/env bash
LAB_STAGE=migrate-ds
# shellcheck source=../lib/common.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/lib/common.sh"
lab_require_safe_targets
lab_evidence_init

if [[ "$LAB_FREEIPA_GATE_PASSED" != "1" ]]; then
  lab_fail "migrate-ds gate" "blocked: set LAB_FREEIPA_GATE_PASSED=1 only from reviewed evidence"
  lab_finish
  exit 1
fi

cat >"$LAB_EVIDENCE_DIR/migrate-ds-outline.txt" <<'EOF'
TODO after gate evidence is reviewed:
1. Seed OpenLDAP users/groups with SSHA passwords.
2. Freeze writes; snapshot OpenLDAP and FreeIPA.
3. Run ipa migrate-ds in the lab realm; capture counts and errors.
4. Assert migrated user LDAP bind with old password.
5. Assert first cleartext Kerberos login generates keys; kinit succeeds.
6. Assert group membership and deletion behavior.
7. Flip identity.backend only after consumer checks; rehearse rollback
   inside the documented freeze window.
EOF
lab_fail "migrate-ds scenario" "outline only; implementation follows gate readout"
lab_finish
