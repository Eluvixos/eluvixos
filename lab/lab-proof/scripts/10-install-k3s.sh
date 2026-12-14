#!/usr/bin/env bash
LAB_STAGE=install-k3s
# shellcheck source=../lib/common.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/lib/common.sh"
lab_require_safe_targets
lab_evidence_init

# Three-server embedded-etcd lab. This is intentionally separate from the
# Axonwall appliance's own k3s lifecycle: the first gate question is whether
# the chart runs on pinned k3s v1.32.3 with user namespaces explicitly on.
for node in a b c; do
  host="$(lab_node_host "$node")"
  if [[ "$node" != a && -s "$LAB_EVIDENCE_DIR/k3s-join-token" ]]; then
    lab_ssh "$host" 'umask 077; cat > /tmp/lab-k3s-token' <"$LAB_EVIDENCE_DIR/k3s-join-token"
  fi
  ip="$(lab_node_ip "$node")"
  join_url="https://$LAB_NODE_A_IP:6443"
  if lab_capture "install-k3s-$node" lab_ssh "$host" \
    "LAB_K3S_VERSION='$LAB_K3S_VERSION' LAB_K3S_SHA256='$LAB_K3S_SHA256' LAB_NODE_IP='$ip' LAB_JOIN_URL='$join_url' LAB_NODE='$node' bash -s" <<'EOS'
set -Eeuo pipefail
if [[ -x /usr/local/bin/k3s ]]; then
  /usr/local/bin/k3s --version
  exit 0
fi
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
url="https://github.com/k3s-io/k3s/releases/download/${LAB_K3S_VERSION//+/%2B}/k3s"
curl --fail --location --output "$tmp" "$url"
printf '%s  %s\n' "$LAB_K3S_SHA256" "$tmp" | sha256sum --check -
sudo install -m 0755 "$tmp" /usr/local/bin/k3s
sudo mkdir -p /etc/rancher/k3s
# UserNamespacesSupport is the D18 gate on k8s 1.32; record it in config.
cat <<EOF | sudo tee /etc/rancher/k3s/config.yaml >/dev/null
node-ip: $LAB_NODE_IP
advertise-address: $LAB_NODE_IP
tls-san:
  - $LAB_NODE_IP
kubelet-arg:
  - feature-gates=UserNamespacesSupport=true
kube-apiserver-arg:
  - feature-gates=UserNamespacesSupport=true
EOF
if [[ "$LAB_NODE" != a ]]; then
  [[ -s /tmp/lab-k3s-token ]] || { echo "join token file missing" >&2; exit 3; }
  cat <<EOF | sudo tee -a /etc/rancher/k3s/config.yaml >/dev/null
server: $LAB_JOIN_URL
token-file: /tmp/lab-k3s-token
EOF
else
  echo "cluster-init: true" | sudo tee -a /etc/rancher/k3s/config.yaml >/dev/null
fi
cat <<'UNIT' | sudo tee /etc/systemd/system/k3s-lab.service >/dev/null
[Unit]
Description=Axonwall lab k3s (pinned)
After=network-online.target
Wants=network-online.target
[Service]
Type=notify
ExecStart=/usr/local/bin/k3s server
Restart=always
RestartSec=5s
LimitNOFILE=1048576
[Install]
WantedBy=multi-user.target
UNIT
sudo systemctl daemon-reload
sudo systemctl enable --now k3s-lab.service
sudo /usr/local/bin/k3s kubectl get nodes -o wide || true
EOS
  then
    lab_pass "k3s install $host" "$LAB_K3S_VERSION"
  else
    lab_fail "k3s install $host" "see install-k3s-$node.log"
  fi
  if [[ "$node" == a ]]; then
    # Wait briefly for embedded-etcd token, then keep it only in evidence.
    for _ in $(seq 1 60); do
      if lab_ssh "$host" 'sudo -n cat /var/lib/rancher/k3s/server/node-token'           >"$LAB_EVIDENCE_DIR/k3s-join-token" 2>/dev/null && [[ -s "$LAB_EVIDENCE_DIR/k3s-join-token" ]]; then
        chmod 0600 "$LAB_EVIDENCE_DIR/k3s-join-token"
        break
      fi
      sleep 5
    done
    [[ -s "$LAB_EVIDENCE_DIR/k3s-join-token" ]] || lab_fail "k3s join token" "not available from node A"
  fi
done

cat >>"$LAB_EVIDENCE_DIR/summary.txt" <<'EOF'
limitation=embedded-etcd join token flow is operator-supplied; appliance k3s lifecycle not proven by this stage
EOF
lab_finish
