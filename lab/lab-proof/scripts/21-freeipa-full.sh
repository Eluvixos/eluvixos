#!/usr/bin/env bash
LAB_STAGE=freeipa-full
# shellcheck source=../lib/common.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/lib/common.sh"
# shellcheck source=../lib/freeipa.sh
source "$LAB_KIT_DIR/lib/freeipa.sh"
lab_require_safe_targets
lab_evidence_init
lab_freeipa_prepare

install_replica() {
  local release="$1" fqdn="$2" otp_secret="freeipa-$1-otp" otp_file out otp values
  otp_file="$LAB_EVIDENCE_DIR/$release-otp.txt"
  # TODO(live-contract): confirm host-add --random output on the pinned
  # image. Failure is captured verbatim rather than guessed around.
  if ! out="$(lab_freeipa_exec freeipa1 sh -c \
      "export KRB5CCNAME=/tmp/lab-krb5cc; ipa host-add '$fqdn' --random" 2>&1)"; then
    printf '%s\n' "$out" >"$LAB_EVIDENCE_DIR/$release-host-add.log"
    lab_fail "replica OTP $release" "ipa host-add failed; see $release-host-add.log"
    return 1
  fi
  otp="$(printf '%s\n' "$out" | sed -n 's/.*Random password:[[:space:]]*//p' | head -1)"
  if [[ -z "$otp" ]]; then
    printf '%s\n' "$out" >"$LAB_EVIDENCE_DIR/$release-host-add.log"
    lab_fail "replica OTP $release" "could not parse Random password"
    return 1
  fi
  umask 077; printf '%s' "$otp" >"$otp_file"; chmod 0600 "$otp_file"
  lab_kubectl -n "$LAB_NAMESPACE" create secret generic "$otp_secret" \
    --from-file=otp="$otp_file" --dry-run=client -o yaml |
    lab_kubectl apply -f - >/dev/null
  values="$LAB_EVIDENCE_DIR/$release-values.yaml"
  lab_freeipa_values replica "$fqdn" "$values" "$LAB_IPA1_FQDN" "$otp_secret"
  lab_capture "helm-$release" helm upgrade --install "$release" "$LAB_CHART_DIR" \
    --kubeconfig "$(lab_kubeconfig)" --namespace "$LAB_NAMESPACE" \
    --values "$values" --timeout 30m
  lab_freeipa_wait_ready "$release" 1800 >/dev/null
}

install_replica freeipa2 "$LAB_IPA2_FQDN" || true
install_replica freeipa3 "$LAB_IPA3_FQDN" || true

for release in freeipa1 freeipa2 freeipa3; do
  pod="$(lab_freeipa_pod "$release" || true)"
  [[ -n "$pod" ]] || { lab_fail "$release pod exists"; continue; }
  ready="$(lab_kubectl -n "$LAB_NAMESPACE" get pod "$pod" \
    -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null || true)"
  lab_assert_eq "$release Ready" True "$ready"
done

if lab_capture replication-status lab_freeipa_exec freeipa1 sh -c '
  export KRB5CCNAME=/tmp/lab-krb5cc
  ipa-replica-manage list -v || ipa-replica-manage list
  ipa server-role-find --role="CA server" || true
'; then
  lab_pass "replication status command"
  lab_assert_contains "CA replicas listed" \
    "$(cat "$LAB_EVIDENCE_DIR/replication-status.log")" "CA server"
else
  lab_fail "replication status command" "see replication-status.log"
fi

if lab_capture freeipa-dns lab_freeipa_exec freeipa1 \
    dig +short @127.0.0.1 "_ldap._tcp.$LAB_DOMAIN" SRV; then
  if grep -q "$LAB_IPA1_FQDN" "$LAB_EVIDENCE_DIR/freeipa-dns.log"; then
    lab_pass "integrated DNS SRV" "$LAB_IPA1_FQDN"
  else
    lab_fail "integrated DNS SRV" "master FQDN absent"
  fi
else
  lab_fail "integrated DNS query" "see freeipa-dns.log"
fi

# Cross-replica user visibility.
lab_freeipa_exec freeipa1 sh -c \
  'export KRB5CCNAME=/tmp/lab-krb5cc; ipa user-add labrepl --first=Lab --last=Replica --random' \
  >"$LAB_EVIDENCE_DIR/replication-user-add.log" 2>&1 || true
sleep 10
if lab_capture replication-user-show lab_freeipa_exec freeipa3 sh -c \
    'export KRB5CCNAME=/tmp/lab-krb5cc; ipa user-show labrepl'; then
  lab_pass "user replicated to freeipa3"
else
  lab_fail "user replicated to freeipa3" "see replication-user-show.log"
fi

# Pod-kill recovery on the master release.
pod="$(lab_freeipa_pod freeipa1 || true)"
if [[ -n "$pod" ]]; then
  start=$SECONDS
  lab_kubectl -n "$LAB_NAMESPACE" delete pod "$pod" --wait=false >/dev/null
  if lab_freeipa_wait_ready freeipa1 900 >/dev/null; then
    lab_pass "master pod-kill recovery" "$((SECONDS-start))s"
  fi
fi

lab_fail "replica promotion procedure" \
  "TODO: confirm supported CA/CRL role handover commands live; not automated yet"
printf 'limitation=replica promotion procedure TODO; full gate cannot pass until implemented\n' \
  >>"$LAB_EVIDENCE_DIR/summary.txt"
lab_finish
