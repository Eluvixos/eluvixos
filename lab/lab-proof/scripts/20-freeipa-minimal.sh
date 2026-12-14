#!/usr/bin/env bash
LAB_STAGE=freeipa-minimal
# shellcheck source=../lib/common.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/lib/common.sh"
# shellcheck source=../lib/freeipa.sh
source "$LAB_KIT_DIR/lib/freeipa.sh"
lab_require_safe_targets
lab_evidence_init
lab_freeipa_prepare

values="$LAB_EVIDENCE_DIR/freeipa1-values.yaml"
lab_freeipa_values master "$LAB_IPA1_FQDN" "$values"
lab_capture helm-freeipa1 helm upgrade --install freeipa1 "$LAB_CHART_DIR" \
  --kubeconfig "$(lab_kubeconfig)" --namespace "$LAB_NAMESPACE" \
  --values "$values" --timeout 30m || lab_fail "helm install freeipa1" "see helm-freeipa1.log"

pod="$(lab_freeipa_wait_ready freeipa1 1800 || true)"
if [[ -n "$pod" ]]; then
  admin_pw="$(lab_secret_file freeipa-admin)"
  if lab_kubectl -n "$LAB_NAMESPACE" exec -i "$pod" -- \
      env KRB5CCNAME=/tmp/lab-krb5cc kinit admin <"$admin_pw" \
      >"$LAB_EVIDENCE_DIR/kinit.log" 2>&1; then
    lab_pass "FreeIPA admin kinit"
  else
    lab_fail "FreeIPA admin kinit" "see kinit.log"
  fi

  if lab_capture ipa-user-crud lab_freeipa_exec freeipa1 sh -c '
    export KRB5CCNAME=/tmp/lab-krb5cc
    ipa user-add labprobe --first=Lab --last=Probe --random &&
    ipa user-show labprobe &&
    ipa user-del labprobe
  '; then
    lab_pass "FreeIPA user CRUD"
  else
    lab_fail "FreeIPA user CRUD" "see ipa-user-crud.log"
  fi

  lab_capture freeipa1-klist lab_freeipa_exec freeipa1 \
    env KRB5CCNAME=/tmp/lab-krb5cc klist || true
  lab_assert_contains "Kerberos ticket present" \
    "$(cat "$LAB_EVIDENCE_DIR/freeipa1-klist.log")" "krbtgt/$LAB_REALM"
fi

lab_kubectl -n "$LAB_NAMESPACE" get pods,pvc,svc -o wide \
  >"$LAB_EVIDENCE_DIR/freeipa-minimal-resources.log" 2>&1 || true
lab_kubectl -n "$LAB_NAMESPACE" get events --sort-by=.lastTimestamp \
  >"$LAB_EVIDENCE_DIR/freeipa-minimal-events.log" 2>&1 || true
lab_finish
