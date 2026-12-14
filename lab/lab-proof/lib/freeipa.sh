# shellcheck shell=bash
# FreeIPA gate helpers. Sourced after lib/common.sh.

lab_kubeconfig() {
  local file="$LAB_EVIDENCE_DIR/kubeconfig"
  if [[ ! -s "$file" ]]; then
    lab_ssh "$LAB_NODE_A_HOST" 'sudo -n cat /etc/rancher/k3s/k3s.yaml' |
      sed "s/127.0.0.1/$LAB_NODE_A_IP/g" >"$file"
    chmod 0600 "$file"
  fi
  printf '%s\n' "$file"
}

lab_kubectl() {
  kubectl --kubeconfig "$(lab_kubeconfig)" "$@"
}

lab_secret_file() {
  local name="$1" file="$LAB_EVIDENCE_DIR/$name.password"
  if [[ ! -s "$file" ]]; then
    umask 077
    python3 -c 'import secrets,string; print("".join(secrets.choice(string.ascii_letters+string.digits) for _ in range(32)))' >"$file"
    chmod 0600 "$file"
  fi
  printf '%s\n' "$file"
}

lab_freeipa_prepare() {
  [[ -d "$LAB_CHART_DIR" ]] || lab_die "LAB_CHART_DIR does not exist: $LAB_CHART_DIR (clone axonwall/charts or set the path)"
  lab_kubectl create namespace "$LAB_NAMESPACE" --dry-run=client -o yaml |
    lab_kubectl apply -f - >/dev/null
  local dm admin
  dm="$(lab_secret_file freeipa-dm)"
  admin="$(lab_secret_file freeipa-admin)"
  lab_kubectl -n "$LAB_NAMESPACE" create secret generic freeipa-dm \
    --from-file=password="$dm" --dry-run=client -o yaml | lab_kubectl apply -f - >/dev/null
  lab_kubectl -n "$LAB_NAMESPACE" create secret generic freeipa-admin \
    --from-file=password="$admin" --dry-run=client -o yaml | lab_kubectl apply -f - >/dev/null
}

lab_freeipa_values() {
  local mode="$1" fqdn="$2" out="$3" master_fqdn="${4:-}" otp_secret="${5:-}"
  cat >"$out" <<EOF
mode: $mode
realm: $LAB_REALM
domain: $LAB_DOMAIN
fqdn: $fqdn
secrets:
  dm: { name: freeipa-dm, key: password }
  admin: { name: freeipa-admin, key: password }
replica:
  masterFqdn: "$master_fqdn"
  otpSecretRef: { name: "$otp_secret", key: otp }
  setupCa: true
dns:
  enabled: true
  forwarders: []
ca:
  mode: integrated
persistence:
  size: 20Gi
  storageClass: $LAB_STORAGE_CLASS
  accessMode: ReadWriteOnce
affinity:
  antiAffinity: required
topologySpread:
  enabled: true
  maxSkew: 1
  whenUnsatisfiable: DoNotSchedule
EOF
}

lab_freeipa_pod() {
  local release="$1"
  lab_kubectl -n "$LAB_NAMESPACE" get pods \
    -l "app.kubernetes.io/instance=$release" \
    -o jsonpath='{.items[0].metadata.name}' 2>/dev/null
}

lab_freeipa_wait_ready() {
  local release="$1" timeout="${2:-1800}" pod=""
  local deadline=$((SECONDS + timeout))
  while ((SECONDS < deadline)); do
    pod="$(lab_freeipa_pod "$release" || true)"
    if [[ -n "$pod" ]] && lab_kubectl -n "$LAB_NAMESPACE" wait \
      --for=condition=Ready "pod/$pod" --timeout=10s >/dev/null 2>&1; then
      lab_pass "FreeIPA $release Ready" "pod=$pod"
      printf '%s\n' "$pod"
      return 0
    fi
    sleep 15
  done
  lab_fail "FreeIPA $release Ready" "not Ready within ${timeout}s; pod=${pod:-none}"
  lab_kubectl -n "$LAB_NAMESPACE" describe pods -l "app.kubernetes.io/instance=$release" \
    >"$LAB_EVIDENCE_DIR/freeipa-$release-describe.log" 2>&1 || true
  lab_kubectl -n "$LAB_NAMESPACE" logs -l "app.kubernetes.io/instance=$release" \
    --all-containers --tail=500 >"$LAB_EVIDENCE_DIR/freeipa-$release.log" 2>&1 || true
  return 1
}

lab_freeipa_exec() {
  local release="$1"
  shift
  local pod
  pod="$(lab_freeipa_pod "$release")"
  [[ -n "$pod" ]] || lab_die "no pod for release $release"
  lab_kubectl -n "$LAB_NAMESPACE" exec "$pod" -- "$@"
}
