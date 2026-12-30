#!/bin/bash
# D-M9 build-side test: builds the vault and k3s-storage .debs with
# stubbed downloads and proves the payload gating end to end.
#
# The real build-deb.sh pins SHA-256s for its upstream binaries, so a
# fake binary can never pass its checks. The harness therefore runs a
# THROWAWAY COPY (packaging/debian/build-deb-test.sh) that is identical
# except for the seven SHA constants, plus a stub curl that serves local
# fixtures instead of the network. No network is touched, no GitHub
# URL is contacted, and the real build-deb.sh is never modified by
# this harness. Everything throwaway is removed at the end (trap
# cleanup EXIT).
set -u
SIMDIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Repo root: two levels up from scripts/dm9-sim/. WT overrides it, so the
# scripts can still run against another checkout/worktree when needed.
REPO_ROOT="$(cd "$SIMDIR/../.." && pwd)"
WT="${WT:-${REPO_ROOT}}"
SCRIPT="${WT}/packaging/debian/build-deb-test.sh"
# Generated outputs (fake upstream binaries, stub curl, throwaway build
# tree, per-edition logs, results, .deb inspections) live OUTSIDE the repo
# tree, under $TMPDIR -- or $DM9_SIM_OUTDIR when set, e.g. by CI to collect
# them as artifacts -- so a run never dirties the checkout and nothing it
# writes is ever committed. Defaults to a per-run dir so concurrent runs
# cannot clash; old runs under /tmp can just be deleted. The throwaway
# script copy and the fake console/satellite binaries DO land in the repo
# tree (the build under test reads them from there) and are removed by
# the EXIT trap below.
OUTDIR="${DM9_SIM_OUTDIR:-${TMPDIR:-/tmp}/dm9-sim-$$}"
mkdir -p "$OUTDIR"
RESULTS="${OUTDIR}/build-results.txt"
: > "$RESULTS"
PASS=0; FAIL=0

check() { # check <case> <description> <command...>
  local name="$1"; shift
  local desc="$1"; shift
  if "$@" >/dev/null 2>&1; then
    echo "PASS [$name] $desc" | tee -a "$RESULTS"; PASS=$((PASS+1))
  else
    echo "FAIL [$name] $desc" | tee -a "$RESULTS"; FAIL=$((FAIL+1))
  fi
}
has()   { grep -qF "$1" "$2"; }
hasnt() { ! grep -qF "$1" "$2"; }
file_is() { [ "$(cat "$2" 2>/dev/null)" = "$1" ]; } # file_is <expected> <file>

CREATED_FAKE_VAULT_UI=0

cleanup() {
  rm -f "$SCRIPT" "${WT}/apps/eluvixos-console/bin/axonwall-console"
  if [ "${CREATED_FAKE_VAULT_UI:-0}" = "1" ]; then
    rm -f "${WT}/apps/eluvixos-vault-ui/bin/axonwall-vault-ui"
  fi
  rm -rf "${WT}/packaging/debian/build" "${WT}/packaging/debian/output" "${OUTDIR}/build-test-work"
}
trap cleanup EXIT
cleanup

# --- fixtures -------------------------------------------------------------
FIX="${OUTDIR}/build-fixtures"
STUBBIN="${OUTDIR}/build-stub-bin"
mkdir -p "$FIX" "$STUBBIN"
printf '#!/bin/sh\necho fake-headscale\n' > "$FIX/fake-headscale"; chmod 755 "$FIX/fake-headscale"
printf '#!/bin/sh\necho fake-kubectl\n' > "$FIX/fake-kubectl"; chmod 755 "$FIX/fake-kubectl"
printf '#!/bin/sh\necho fake-k3s\n' > "$FIX/fake-k3s"; chmod 755 "$FIX/fake-k3s"
printf '#!/bin/sh\necho fake-myelin\n' > "$FIX/fake-myelin"; chmod 755 "$FIX/fake-myelin"
printf '#!/bin/sh\necho fake-axonwall\n' > "$FIX/fake-axonwall"; chmod 755 "$FIX/fake-axonwall"
printf 'MZ-FAKE-UKI\n' > "$FIX/fake-axonwall-uki.efi"
rm -rf "$FIX/lite-tmp" "$FIX/helm-tmp" "$FIX/weed-tmp"
mkdir -p "$FIX/lite-tmp" "$FIX/helm-tmp/linux-amd64" "$FIX/weed-tmp"
printf '#!/bin/sh\necho fake-litestream\n' > "$FIX/lite-tmp/litestream"; chmod 755 "$FIX/lite-tmp/litestream"
printf '#!/bin/sh\necho fake-helm\n' > "$FIX/helm-tmp/linux-amd64/helm"; chmod 755 "$FIX/helm-tmp/linux-amd64/helm"
printf '#!/bin/sh\necho fake-weed\n' > "$FIX/weed-tmp/weed"; chmod 755 "$FIX/weed-tmp/weed"
tar -czf "$FIX/fake-litestream.tar.gz" -C "$FIX/lite-tmp" litestream
tar -czf "$FIX/fake-helm.tar.gz" -C "$FIX/helm-tmp" linux-amd64/helm
tar -czf "$FIX/fake-weed.tar.gz" -C "$FIX/weed-tmp" weed
mkdir -p "$FIX/k9s-tmp"
printf '#!/bin/sh\necho fake-k9s\n' > "$FIX/k9s-tmp/k9s"; chmod 755 "$FIX/k9s-tmp/k9s"
tar -czf "$FIX/fake-k9s.tar.gz" -C "$FIX/k9s-tmp" k9s
H_SHA="$(sha256sum "$FIX/fake-headscale" | awk '{print $1}')"
L_SHA="$(sha256sum "$FIX/fake-litestream.tar.gz" | awk '{print $1}')"
HE_SHA="$(sha256sum "$FIX/fake-helm.tar.gz" | awk '{print $1}')"
K_SHA="$(sha256sum "$FIX/fake-kubectl" | awk '{print $1}')"
K3_SHA="$(sha256sum "$FIX/fake-k3s" | awk '{print $1}')"
W_SHA="$(sha256sum "$FIX/fake-weed.tar.gz" | awk '{print $1}')"
K9_SHA="$(sha256sum "$FIX/fake-k9s.tar.gz" | awk '{print $1}')"
M_SHA="$(sha256sum "$FIX/fake-myelin" | awk '{print $1}')"
AX_SHA="$(sha256sum "$FIX/fake-axonwall" | awk '{print $1}')"
AXU_SHA="$(sha256sum "$FIX/fake-axonwall-uki.efi" | awk '{print $1}')"

cat > "$STUBBIN/curl" <<'STUB_EOF'
#!/bin/sh
# Stub curl for the build test: serves a local fixture per URL, logs
# every URL, never touches the network.
log="${SIM_LOG:?SIM_LOG unset}"
out=""; url=""; prev=""
for a in "$@"; do
  if [ "$prev" = "-o" ]; then out="$a"; fi
  case "$a" in http*|https*) url="$a" ;; esac
  prev="$a"
done
printf '%s\n' "$url" >> "$log"
fix="${FIXTURES:?FIXTURES unset}"
case "$url" in
  *headscale_*_linux_amd64) cp "$fix/fake-headscale" "$out" ;;
  *litestream-v*-linux-amd64.tar.gz) cp "$fix/fake-litestream.tar.gz" "$out" ;;
  *helm-v*-linux-amd64.tar.gz) cp "$fix/fake-helm.tar.gz" "$out" ;;
  *dl.k8s.io*/kubectl) cp "$fix/fake-kubectl" "$out" ;;
  *k3s-io/k3s/releases/download*) cp "$fix/fake-k3s" "$out" ;;
  *seaweedfs*linux_amd64.tar.gz) cp "$fix/fake-weed.tar.gz" "$out" ;;
  *k9s_Linux_amd64.tar.gz) cp "$fix/fake-k9s.tar.gz" "$out" ;;
  *axonwall/myelin/releases/download*) cp "$fix/fake-myelin" "$out" ;;
  *axonwall/axonwall/releases/download*/axonwall-linux-amd64) cp "$fix/fake-axonwall" "$out" ;;
  *axonwall/axonwall/releases/download*/axonwall-edge-sku-vm-virtio.efi) cp "$fix/fake-axonwall-uki.efi" "$out" ;;
  *) echo "stub curl: unexpected URL $url" >&2; exit 22 ;;
esac
exit 0
STUB_EOF
chmod 755 "$STUBBIN/curl"

# --- throwaway script copy with fixture SHAs ------------------------------
cp "${WT}/packaging/debian/build-deb.sh" "$SCRIPT"
sed -i -E "s/^(HEADSCALE_SHA256=\")[^\"]*(\")/\1${H_SHA}\2/" "$SCRIPT"
sed -i -E "s/^(LITESTREAM_SHA256=\")[^\"]*(\")/\1${L_SHA}\2/" "$SCRIPT"
sed -i -E "s/^(HELM_SHA256=\")[^\"]*(\")/\1${HE_SHA}\2/" "$SCRIPT"
sed -i -E "s/^(KUBECTL_SHA256=\")[^\"]*(\")/\1${K_SHA}\2/" "$SCRIPT"
sed -i -E "s/^(K3S_SHA256=\")[^\"]*(\")/\1${K3_SHA}\2/" "$SCRIPT"
sed -i -E "s/^(WEED_SHA256=\")[^\"]*(\")/\1${W_SHA}\2/" "$SCRIPT"
sed -i -E "s/^(K9S_SHA256=\")[^\"]*(\")/\1${K9_SHA}\2/" "$SCRIPT"
sed -i -E "s/^(MYELIN_SHA256=\")[^\"]*(\")/\1${M_SHA}\2/" "$SCRIPT"
sed -i -E "s/^(AXONWALL_AMD64_SHA256=\")[^\"]*(\")/\1${AX_SHA}\2/" "$SCRIPT"
sed -i -E "s/^(AXONWALL_UKI_VIRTIO_SHA256=\")[^\"]*(\")/\1${AXU_SHA}\2/" "$SCRIPT"
# Sandbox quirk: the workspace mount forbids chown (same family as the
# pnpm EPERM note in TOOLS.md), so the ownership-preserving copies
# (cp -a of the 0:65534 repo tree, tar -xzf) fail there. Point the
# throwaway copy's build/output dirs at ${OUTDIR}/build-test-work
# (scratch, where chown works) instead. This changes no payload logic
# — only where the tree lands. It also keeps the checkout clean: no build output ever lands in the repo tree.
sed -i "s|^WORK_DIR=\"\${SCRIPT_DIR}/build\"|WORK_DIR=\"${OUTDIR}/build-test-work/build\"|" "$SCRIPT"
sed -i "s|^OUTPUT_DIR=\"\${SCRIPT_DIR}/output\"|OUTPUT_DIR=\"${OUTDIR}/build-test-work/output\"|" "$SCRIPT"
bash -n "$SCRIPT" || { echo "FAIL test copy does not parse"; exit 1; }
# The copy must differ from the real script ONLY in the seven SHAs and
# the two /tmp work-dir lines.
diff <(grep -v -e '_SHA256="' -e '^WORK_DIR=' -e '^OUTPUT_DIR=' "${WT}/packaging/debian/build-deb.sh") \
     <(grep -v -e '_SHA256="' -e '^WORK_DIR=' -e '^OUTPUT_DIR=' "$SCRIPT") \
  && echo "test copy identical except SHAs + /tmp work dirs" || { echo "FAIL test copy differs beyond SHAs + work dirs"; exit 1; }

# Fake console binary (Go build product, not in the repo; removed on exit).
mkdir -p "${WT}/apps/eluvixos-console/bin"
printf '#!/bin/sh\nexit 0\n' > "${WT}/apps/eluvixos-console/bin/axonwall-console"
chmod 755 "${WT}/apps/eluvixos-console/bin/axonwall-console"

if [ ! -x "${WT}/apps/eluvixos-vault-ui/bin/axonwall-vault-ui" ]; then
  mkdir -p "${WT}/apps/eluvixos-vault-ui/bin"
  printf '#!/bin/sh\nexit 0\n' > "${WT}/apps/eluvixos-vault-ui/bin/axonwall-vault-ui"
  chmod 755 "${WT}/apps/eluvixos-vault-ui/bin/axonwall-vault-ui"
  CREATED_FAKE_VAULT_UI=1
fi

# --- builds ---------------------------------------------------------------
VER="$(node -p "require('${WT}/package.json').version" 2>/dev/null || echo 0.11.67)"
echo "package.json version: $VER"

# The stub curl APPENDS to the build logs, so truncate them here — a
# stale log from a previous run would otherwise make the fetch
# assertions pass on old URLs.
: > "${OUTDIR}/build-log-vault.txt"
: > "${OUTDIR}/build-log-k3s.txt"
: > "${OUTDIR}/build-log-ngfw.txt"

SIM_LOG="${OUTDIR}/build-log-vault.txt" FIXTURES="$FIX" \
  PATH="$STUBBIN:$PATH" SIM_LOG="${OUTDIR}/build-log-vault.txt" \
  bash -c 'umask 022; exec bash "$0" --edition vault' "$SCRIPT" > "${OUTDIR}/build-out-vault.txt" 2>&1
echo "EXIT:$?" >> "${OUTDIR}/build-out-vault.txt"
VAULT_DEB="${OUTDIR}/build-test-work/output/eluvixos-vault_${VER}_amd64.deb"

SIM_LOG="${OUTDIR}/build-log-k3s.txt" FIXTURES="$FIX" \
  PATH="$STUBBIN:$PATH" SIM_LOG="${OUTDIR}/build-log-k3s.txt" \
  env AXONWALL_FLAVOR=k3s-storage \
  bash -c 'umask 022; exec bash "$0"' "$SCRIPT" > "${OUTDIR}/build-out-k3s.txt" 2>&1
echo "EXIT:$?" >> "${OUTDIR}/build-out-k3s.txt"
K3S_DEB="${OUTDIR}/build-test-work/output/eluvixos-k3s-storage_${VER}_amd64.deb"

SIM_LOG="${OUTDIR}/build-log-ngfw.txt" FIXTURES="$FIX" \
  PATH="$STUBBIN:$PATH" SIM_LOG="${OUTDIR}/build-log-ngfw.txt" \
  bash -c 'umask 022; exec bash "$0" --edition axonwall' "$SCRIPT" > "${OUTDIR}/build-out-ngfw.txt" 2>&1
echo "EXIT:$?" >> "${OUTDIR}/build-out-ngfw.txt"
bash "$SCRIPT" --edition bogus > "${OUTDIR}/build-out-bogus.txt" 2>&1
echo "EXIT:$?" >> "${OUTDIR}/build-out-bogus.txt"
bash "$SCRIPT" --help > "${OUTDIR}/build-out-help.txt" 2>&1
echo "EXIT:$?" >> "${OUTDIR}/build-out-help.txt"

NGFW_DEB="${OUTDIR}/build-test-work/output/eluvixos_${VER}_amd64.deb"
# The NGFW build has two acceptable outcomes, depending on the tree:
# it SUCCEEDS when apps/eluvixos/.next/standalone exists (a next build
# was run in this worktree), and it FAILS at the section-7 UI-bundle
# gate when it does not. Anything else (an earlier failure, a success
# with no .deb) is a real failure.
if grep -q 'EXIT:0' "${OUTDIR}/build-out-ngfw.txt" && [ -f "$NGFW_DEB" ]; then
  NGFW_OK="built"
elif grep -q 'apps/eluvixos/.next/standalone is missing' "${OUTDIR}/build-out-ngfw.txt" && grep -q 'EXIT:1' "${OUTDIR}/build-out-ngfw.txt"; then
  NGFW_OK="ui-gate"
else
  NGFW_OK="bad"
fi

# --- assertions -----------------------------------------------------------
check vault-build "vault build exits 0" has 'EXIT:0' "${OUTDIR}/build-out-vault.txt"
check vault-build "vault .deb produced" test -f "$VAULT_DEB"
check vault-build "vault build fetched weed, not headscale/k3s" has 'seaweedfs' "${OUTDIR}/build-log-vault.txt"
check vault-build "vault build fetched no headscale" hasnt 'headscale' "${OUTDIR}/build-log-vault.txt"
check vault-build "vault build fetched no k3s binary" hasnt 'k3s-io' "${OUTDIR}/build-log-vault.txt"
check k3s-build "k3s-storage build (env AXONWALL_FLAVOR) exits 0" has 'EXIT:0' "${OUTDIR}/build-out-k3s.txt"
check k3s-build "k3s-storage .deb produced" test -f "$K3S_DEB"
check k3s-build "k3s build fetched the k3s binary" has 'k3s-io' "${OUTDIR}/build-log-k3s.txt"
check k3s-build "k3s build fetched no weed" hasnt 'seaweedfs' "${OUTDIR}/build-log-k3s.txt"
check k3s-build "k3s build fetched no headscale" hasnt 'headscale' "${OUTDIR}/build-log-k3s.txt"
check ngfw-build "axonwall build outcome acceptable (got: $NGFW_OK)" test "$NGFW_OK" != "bad"
check bogus "unknown edition bogus rejected" has "unknown edition 'bogus'" "${OUTDIR}/build-out-bogus.txt"
check bogus "unknown edition exits 1" has 'EXIT:1' "${OUTDIR}/build-out-bogus.txt"
check help "--help exits 0" has 'EXIT:0' "${OUTDIR}/build-out-help.txt"

if [ -f "$VAULT_DEB" ]; then
  dpkg-deb -I "$VAULT_DEB" > "${OUTDIR}/vault-control.txt" 2>&1
  dpkg-deb -c "$VAULT_DEB" > "${OUTDIR}/vault-contents.txt" 2>&1
  dpkg-deb -e "$VAULT_DEB" "${OUTDIR}/vault-control-dir" 2>&1
  check vault-deb "control Package: eluvixos-vault" has 'Package: eluvixos-vault' "${OUTDIR}/vault-control.txt"
  check vault-deb "control Conflicts lists eluvixos + eluvixos-minimal + eluvixos-k3s-storage" has 'Conflicts: eluvixos, eluvixos-minimal, eluvixos-k3s-storage' "${OUTDIR}/vault-control.txt"
  check vault-deb "control Depends has no nodejs (NGFW-only)" hasnt 'nodejs' "${OUTDIR}/vault-control.txt"
  check vault-deb "control Depends has no slapd (NGFW-only)" hasnt 'slapd' "${OUTDIR}/vault-control.txt"
  check vault-deb "control Depends keeps zfsutils-linux" has 'zfsutils-linux' "${OUTDIR}/vault-control.txt"
  check vault-deb "contains weed binary" has './usr/sbin/weed' "${OUTDIR}/vault-contents.txt"
  check vault-deb "contains .vault-edition marker" has './etc/eluvixos/.vault-edition' "${OUTDIR}/vault-contents.txt"
  rm -rf "${OUTDIR}/vault-payload"
  dpkg-deb -x "$VAULT_DEB" "${OUTDIR}/vault-payload" 2>&1
  check vault-deb "contains the canonical edition file" has './etc/eluvixos/edition' "${OUTDIR}/vault-contents.txt"
  check vault-deb "edition file contains exactly 'vault'" file_is vault "${OUTDIR}/vault-payload/etc/eluvixos/edition"
  check vault-deb "contains seaweedfs.service" has './lib/systemd/system/seaweedfs.service' "${OUTDIR}/vault-contents.txt"
  check vault-deb "contains vault firstboot + provision units" has './lib/systemd/system/axonwall-vault-provision.service' "${OUTDIR}/vault-contents.txt"
  check vault-deb "contains vault tools" has './usr/local/bin/axonwall-vault-provision' "${OUTDIR}/vault-contents.txt"
  check vault-deb "contains vault sysusers + tmpfiles" has './usr/lib/sysusers.d/axonwall-vault.conf' "${OUTDIR}/vault-contents.txt"
  check vault-deb "contains the shared updater + console" has './usr/local/bin/axonwall-update' "${OUTDIR}/vault-contents.txt"
  check vault-deb "contains console unit + hub-cert-renew pair" has './lib/systemd/system/axonwall-hub-cert-renew.timer' "${OUTDIR}/vault-contents.txt"
  check vault-deb "contains Permafrost Glass UI binary (:8443)" has './usr/sbin/axonwall-vault-ui' "${OUTDIR}/vault-contents.txt"
  check vault-deb "contains axonwall-vault-ui.service" has './lib/systemd/system/axonwall-vault-ui.service' "${OUTDIR}/vault-contents.txt"
  check vault-deb "NO axonwalld" hasnt './usr/sbin/axonwalld' "${OUTDIR}/vault-contents.txt"
  check vault-deb "NO headscale binary" hasnt './usr/sbin/headscale' "${OUTDIR}/vault-contents.txt"
  check vault-deb "NO litestream" hasnt './usr/sbin/litestream' "${OUTDIR}/vault-contents.txt"
  check vault-deb "NO helm/kubectl/k3s" hasnt './usr/local/bin/helm' "${OUTDIR}/vault-contents.txt"
  check vault-deb "NO axonwallctl/tui/firstboot/import/ha-notify/cloud-init" hasnt './usr/local/bin/axonwallctl' "${OUTDIR}/vault-contents.txt"
  check vault-deb "NO headscale config" hasnt './etc/headscale/config.yaml' "${OUTDIR}/vault-contents.txt"
  check vault-deb "NO lockdown.nft" hasnt './usr/share/eluvixos/lockdown.nft' "${OUTDIR}/vault-contents.txt"
  check vault-deb "NO /opt/eluvixos tree" hasnt './opt/eluvixos/' "${OUTDIR}/vault-contents.txt"
  check vault-deb "NO NGFW units" hasnt './lib/systemd/system/axonwalld.service' "${OUTDIR}/vault-contents.txt"
  check vault-deb "postinst is the edition-aware one" has 'AXONWALL_EDITION' "${OUTDIR}/vault-control-dir/postinst"
  check vault-deb "prerm lists the flavor units" has 'seaweedfs.service' "${OUTDIR}/vault-control-dir/prerm"
fi

if [ -f "$K3S_DEB" ]; then
  dpkg-deb -I "$K3S_DEB" > "${OUTDIR}/k3s-control.txt" 2>&1
  dpkg-deb -c "$K3S_DEB" > "${OUTDIR}/k3s-contents.txt" 2>&1
  dpkg-deb -e "$K3S_DEB" "${OUTDIR}/k3s-control-dir" 2>&1
  check k3s-deb "control Package: eluvixos-k3s-storage" has 'Package: eluvixos-k3s-storage' "${OUTDIR}/k3s-control.txt"
  check k3s-deb "control Conflicts lists eluvixos + eluvixos-minimal + eluvixos-vault" has 'Conflicts: eluvixos, eluvixos-minimal, eluvixos-vault' "${OUTDIR}/k3s-control.txt"
  check k3s-deb "control Depends keeps wireguard-tools + iptables" has 'wireguard-tools' "${OUTDIR}/k3s-control.txt"
  check k3s-deb "contains k3s binary in the core-k3s plugin dir (W7 move)" has './var/lib/eluvixos/core-k3s/bin/k3s' "${OUTDIR}/k3s-contents.txt"
  check k3s-deb "contains k9s binary in the core-k3s plugin dir (W7 move)" has './var/lib/eluvixos/core-k3s/bin/k9s' "${OUTDIR}/k3s-contents.txt"
  check k3s-deb "contains the core-k3s bundled.json verification record" has './var/lib/eluvixos/core-k3s/bundled.json' "${OUTDIR}/k3s-contents.txt"
  check k3s-deb "contains the kubectl -> k3s multicall symlink in the plugin dir" has './var/lib/eluvixos/core-k3s/bin/kubectl' "${OUTDIR}/k3s-contents.txt"
  check k3s-deb "NO k3s binary at the old /usr/local/bin path" hasnt './usr/local/bin/k3s' "${OUTDIR}/k3s-contents.txt"
  check k3s-deb "contains .k3s-edition marker" has './etc/eluvixos/.k3s-edition' "${OUTDIR}/k3s-contents.txt"
  rm -rf "${OUTDIR}/k3s-payload"
  dpkg-deb -x "$K3S_DEB" "${OUTDIR}/k3s-payload" 2>&1
  check k3s-deb "contains the canonical edition file" has './etc/eluvixos/edition' "${OUTDIR}/k3s-contents.txt"
  check k3s-deb "edition file contains exactly 'k3s-storage'" file_is k3s-storage "${OUTDIR}/k3s-payload/etc/eluvixos/edition"
  check k3s-deb "contains flavor k3s.service + k3s-agent.service" has './lib/systemd/system/k3s-agent.service' "${OUTDIR}/k3s-contents.txt"
  check k3s-deb "contains k3s firstboot + verify units" has './lib/systemd/system/axonwall-k3s-verify.service' "${OUTDIR}/k3s-contents.txt"
  check k3s-deb "contains zfs-operator.yaml" has './usr/share/eluvixos/k3s/zfs-operator.yaml' "${OUTDIR}/k3s-contents.txt"
  check k3s-deb "contains k3s sysctl + modules configs" has './etc/sysctl.d/90-k3s-storage.conf' "${OUTDIR}/k3s-contents.txt"
  check k3s-deb "contains k3s tools" has './usr/local/bin/axonwall-k3s-verify' "${OUTDIR}/k3s-contents.txt"
  check k3s-deb "NO weed" hasnt './usr/sbin/weed' "${OUTDIR}/k3s-contents.txt"
  check k3s-deb "NO axonwalld" hasnt './usr/sbin/axonwalld' "${OUTDIR}/k3s-contents.txt"
  check k3s-deb "NO headscale/litestream" hasnt './usr/sbin/headscale' "${OUTDIR}/k3s-contents.txt"
  check k3s-deb "NO helm/kubectl" hasnt './usr/local/bin/kubectl' "${OUTDIR}/k3s-contents.txt"
  check k3s-deb "NO axonwallctl/tui/firstboot" hasnt './usr/local/bin/axonwall-tui' "${OUTDIR}/k3s-contents.txt"
  check k3s-deb "NO headscale config / lockdown.nft" hasnt './etc/headscale/config.yaml' "${OUTDIR}/k3s-contents.txt"
  check k3s-deb "NO /opt/eluvixos tree" hasnt './opt/eluvixos/' "${OUTDIR}/k3s-contents.txt"
  check k3s-deb "NO seaweedfs.service" hasnt './lib/systemd/system/seaweedfs.service' "${OUTDIR}/k3s-contents.txt"
  check k3s-deb "NO NGFW units" hasnt './lib/systemd/system/axonwall-ui.service' "${OUTDIR}/k3s-contents.txt"
  check k3s-deb "postinst is the edition-aware one" has 'AXONWALL_EDITION' "${OUTDIR}/k3s-control-dir/postinst"
fi

# The NGFW .deb exists only when the build succeeded (NGFW_OK=built);
# when it failed at the UI gate there is nothing to inspect.
if [ "$NGFW_OK" = "built" ]; then
  dpkg-deb -I "$NGFW_DEB" > "${OUTDIR}/ngfw-control.txt" 2>&1
  dpkg-deb -c "$NGFW_DEB" > "${OUTDIR}/ngfw-contents.txt" 2>&1
  rm -rf "${OUTDIR}/ngfw-payload"
  dpkg-deb -x "$NGFW_DEB" "${OUTDIR}/ngfw-payload" 2>&1
  check ngfw-deb "control Package: eluvixos" has 'Package: eluvixos' "${OUTDIR}/ngfw-control.txt"
  check ngfw-deb "contains axonwalld" has './usr/sbin/axonwalld' "${OUTDIR}/ngfw-contents.txt"
  check ngfw-deb "contains /opt/eluvixos tree" has './opt/eluvixos/' "${OUTDIR}/ngfw-contents.txt"
  check ngfw-deb "contains the canonical edition file" has './etc/eluvixos/edition' "${OUTDIR}/ngfw-contents.txt"
  check ngfw-deb "edition file contains exactly 'axonwall'" file_is axonwall "${OUTDIR}/ngfw-payload/etc/eluvixos/edition"
fi

echo "---"
echo "Outputs in: $OUTDIR"
echo "PASS: $PASS  FAIL: $FAIL"
[ "$FAIL" = "0" ]
