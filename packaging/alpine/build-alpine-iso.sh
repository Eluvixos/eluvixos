#!/usr/bin/env bash
# ==============================================================================
# EluvixOS Alpine Linux Appliance ISO Builder
# Supports:
#   --profile virt   Ultra-compact Virtual/Cloud Appliance (~135 MB)
#   --profile lts    Bare-Metal & Hardware Appliance with NIC firmware (~165 MB)
#   --minimal        Exclude heavy IDS/routing packages (Suricata/FRR) (~95 MB)
#   --edition axonwall|vault|minimal|k3s-storage|edge   (alias: --flavor) — one axis;
#                    the last flag wins. axonwall = full NGFW appliance,
#                    vault = backup vault, minimal = reduced-attack-surface
#                    edition, k3s-storage = K3s + OpenZFS host,
#                    edge = minimal edge node (EFI + kernel + axonwalld).
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
PROFILE="virt"
MINIMAL=1
# --flavor and --edition are synonyms for the same single axis, EDITION.
# Both flags (and both env vars) select one of axonwall | vault |
# minimal | k3s-storage | edge; the last flag on the command line wins.
# If both env vars are set and disagree, AXONWALL_EDITION wins.
EDITION="${AXONWALL_EDITION:-${AXONWALL_FLAVOR:-axonwall}}"
IN_CONTAINER=0

ARGS=("$@")
while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile)
      PROFILE="${2:-virt}"
      shift 2
      ;;
    --flavor|--edition)
      EDITION="${2:-axonwall}"
      shift 2
      ;;
    --flavor=*|--edition=*)
      EDITION="${1#*=}"
      shift
      ;;
    --minimal)
      MINIMAL=1
      shift
      ;;
    --full)
      MINIMAL=0
      shift
      ;;
    --in-container)
      IN_CONTAINER=1
      shift
      ;;
    *)
      shift
      ;;
  esac
done

case "${EDITION}" in
  axonwall|vault|minimal|k3s-storage|edge) ;;
  *)
    echo "[!] Unknown --edition '${EDITION}' (expected axonwall, vault, minimal, k3s-storage, or edge)" >&2
    exit 1
    ;;
esac

# Audit D3: Alpine 3.21 is EOL, so the builder and base ISO use 3.23.
# If not running inside Alpine Linux, automatically delegate to digest-pinned Alpine 3.23 Docker container (SEC-M36).
# The builder pin lives in packaging/alpine/Dockerfile (Audit D18) so
# Dependabot's docker ecosystem tracks and updates it; this script reads
# the FROM reference from there. Override ALPINE_BUILDER_IMAGE only when
# using a pre-cached offline or custom local Alpine image.
if [[ -z "${ALPINE_BUILDER_IMAGE:-}" ]]; then
  ALPINE_BUILDER_IMAGE="$(awk 'toupper($1) == "FROM" { print $2; exit }' "${SCRIPT_DIR}/Dockerfile" 2>/dev/null || true)"
  if [[ -z "${ALPINE_BUILDER_IMAGE}" ]]; then
    echo "[!] ERROR: cannot read the Alpine builder image pin from ${SCRIPT_DIR}/Dockerfile." >&2
    echo "    The Dockerfile must carry a 'FROM alpine:<version>@sha256:<digest>' line" >&2
    echo "    (Dependabot tracks it there, Audit D18), or set ALPINE_BUILDER_IMAGE" >&2
    echo "    to a pre-cached offline or custom local Alpine image." >&2
    exit 1
  fi
fi
if [[ "$IN_CONTAINER" -eq 0 ]] && [[ ! -f /etc/alpine-release ]]; then
  echo "[+] Host is not Alpine Linux. Launching isolated ${ALPINE_BUILDER_IMAGE} build container..."
  exec docker run --rm \
    ${K3S_VERSION:+-e K3S_VERSION} \
    ${K3S_SHA256:+-e K3S_SHA256} \
    ${AXONWALL_EDITION:+-e AXONWALL_EDITION} \
    ${ALPINE_ISO_VERSION:+-e ALPINE_ISO_VERSION} \
    -v "${REPO_ROOT}:/repo" \
    -w /repo \
    "${ALPINE_BUILDER_IMAGE}" \
    /bin/sh -c 'apk add --no-cache bash >/dev/null && exec /bin/bash /repo/packaging/alpine/build-alpine-iso.sh --in-container "$@"' -- "${ARGS[@]}"
fi

# Derive the apk branch from the builder pin's tag (alpine:3.23@sha256:...
# -> v3.23) so a Dependabot builder minor bump cannot leave the branch
# silently lagging the builder image. Unparseable overrides fall back to
# the current branch.
ALPINE_BRANCH="v3.23"
if [[ "${ALPINE_BUILDER_IMAGE}" =~ (^|/)alpine:([0-9]+\.[0-9]+) ]]; then
  ALPINE_BRANCH="v${BASH_REMATCH[2]}"
fi
ALPINE_MIRROR="https://dl-cdn.alpinelinux.org/alpine/${ALPINE_BRANCH}"

# Audit M-13 (2026-12-14): every apk package is pinned to an exact
# version resolved from the Alpine v3.23 main+community APKINDEX on
# 2026-12-14. pin_apk_pkgs converts bare names to `pkg=version` and fails
# the build closed on any unpinned name, so live-index drift can never
# silently change the ISO payload. Bump a pin together with the Alpine
# point release; re-resolve from
# https://dl-cdn.alpinelinux.org/alpine/v3.23/main/x86_64/APKINDEX.tar.gz
# (and community/). `zfs-lts`/`zfs-virt` are the kernel-flavour ZFS
# modules selected via "zfs-${ALPINE_KERNEL_FLAVOR}".
declare -A PINNED_APK_VERSIONS=(
  [abuild]=3.16.0-r0
  [alpine-base]=3.23.8-r0
  [alpine-conf]=3.21.0-r0
  [binutils]=2.45.1-r0
  [bridge]=1.5-r5
  [btrfs-progs]=6.17.1-r0
  [busybox]=1.37.0-r31
  [busybox-mdev-openrc]=1.37.0-r31
  [busybox-openrc]=1.37.0-r31
  [bzip2]=1.0.8-r6
  [ca-certificates]=20261020-r0
  [chrony]=4.8-r2
  [chrony-openrc]=4.8-r2
  [cni-plugins]=1.8.0-r6
  [conntrack-tools]=1.4.8-r0
  [cpio]=2.15-r0
  [cryptsetup]=2.8.1-r0
  [curl]=8.23.0-r0
  [dhcpcd]=10.5.2-r1
  [dosfstools]=4.2-r2
  [e2fsprogs]=1.47.3-r0
  [efibootmgr]=18-r2
  [ethtool]=6.15-r0
  [grub]=2.12-r8
  [grub-bios]=2.12-r8
  [grub-efi]=2.12-r8
  [gzip]=1.14-r3
  [ifupdown-ng]=0.12.1-r7
  [iproute2]=6.17.0-r0
  [iptables]=1.8.11-r1
  [jq]=1.8.2-r0
  [kea-dhcp4]=3.0.3-r0
  [kmod]=34.2-r1
  [less]=685-r0
  [linux-firmware-bnx2]=20251125-r1
  [linux-firmware-bnx2x]=20251125-r1
  [linux-firmware-intel]=20251125-r1
  [linux-firmware-rtl_nic]=20251125-r1
  [mdadm]=4.3-r2
  [mtools]=4.0.49-r0
  [nftables]=1.1.5-r2
  [nftables-openrc]=1.1.5-r2
  [nodejs]=24.24.0-r0
  [openrc]=0.63-r1
  [openssh]=10.2_p1-r2
  [openssl]=3.5.10-r0
  [parted]=3.6-r2
  [python3]=3.12.16-r0
  [rsync]=3.5.2-r1
  [sgdisk]=1.0.10-r1
  [shadow]=4.18.0-r0
  [smartmontools]=7.5-r0
  [sqlite]=3.53.4-r0
  [squashfs-tools]=4.7.4-r0
  [sudo]=1.9.17_p2-r0
  [syslinux]=6.04_pre1-r19
  [tar]=1.35-r4
  [tcpdump]=4.99.5-r1
  [unbound]=1.25.2-r1
  [unzip]=6.0-r16
  [wireguard-tools]=1.0.20250521-r1
  [xorriso]=1.5.6-r0
  [xz]=5.8.5-r0
  [zfs]=2.4.5-r0
  [zfs-lts]=6.18.67-r0
  [zfs-openrc]=2.4.5-r0
  [zfs-virt]=6.18.67-r0
  [zstd]=1.6.0-r1
)

# Resolve bare APK package names to their pinned `pkg=version` forms
# (one per line on stdout). Fails closed on any name without a pin.
pin_apk_pkgs() {
  local name ver out=()
  for name in "$@"; do
    ver="${PINNED_APK_VERSIONS[$name]:-}"
    if [[ -z "$ver" ]]; then
      echo "[!] ERROR: no pinned version for APK package '${name}' in PINNED_APK_VERSIONS — resolve it from the Alpine ${ALPINE_BRANCH} APKINDEX and pin it." >&2
      return 1
    fi
    out+=("${name}=${ver}")
  done
  printf '%s\n' "${out[@]}"
}
WORK_DIR="$(mktemp -d /tmp/axonwall-alpine-build.XXXXXX)"
chmod 0700 "${WORK_DIR}"
trap 'rm -rf "${WORK_DIR}"' EXIT INT TERM
OUTPUT_DIR="${REPO_ROOT}/packaging/alpine/output"
if [[ "${EDITION}" == "vault" ]]; then
  ISO_NAME="eluvixos-vault-alpine-${PROFILE}-amd64.iso"
elif [[ "${EDITION}" == "k3s-storage" ]]; then
  ISO_NAME="eluvixos-k3s-storage-alpine-${PROFILE}-amd64.iso"
elif [[ "${EDITION}" == "edge" ]]; then
  ISO_NAME="axonwall-edge-alpine-${PROFILE}-amd64.iso"
elif [[ "${EDITION}" == "minimal" ]]; then
  ISO_NAME="eluvixos-minimal-alpine-${PROFILE}-amd64.iso"
elif [[ "$MINIMAL" -eq 1 ]]; then
  ISO_NAME="eluvixos-alpine-${PROFILE}-minimal-amd64.iso"
else
  ISO_NAME="eluvixos-alpine-${PROFILE}-amd64.iso"
fi

echo "=== EluvixOS Alpine Linux ISO Builder (Edition: ${EDITION}, Profile: ${PROFILE}, Minimal: ${MINIMAL}) ==="

# 1. Install ISO build tools inside Alpine
apk update
# Audit M-13: install pinned tool versions, never unpinned names from the
# live index.
PINNED_TOOLS_TXT="$(pin_apk_pkgs xorriso syslinux grub grub-bios grub-efi mtools dosfstools squashfs-tools curl tar gzip xz openssl ca-certificates abuild cpio)" || exit 1
mapfile -t PINNED_TOOLS <<<"$PINNED_TOOLS_TXT"
apk add --no-cache "${PINNED_TOOLS[@]}"

mkdir -p "${WORK_DIR}/iso/boot/grub" \
         "${WORK_DIR}/iso/boot/syslinux" \
         "${WORK_DIR}/iso/apks/x86_64" \
         "${WORK_DIR}/ovl" \
         "${OUTPUT_DIR}"

# 2. Fetch official Alpine base ISO for kernel, initramfs, modloop, and EFI boot image
echo "[+] Fetching Alpine ${ALPINE_BRANCH} (${PROFILE}) kernel, initramfs & modloop..."
ALPINE_FLAVOR="${PROFILE}"
if [[ "$PROFILE" == "lts" || "$PROFILE" == "standard" ]]; then
  ALPINE_FLAVOR="standard"
fi
# ISO flavor name != kernel flavor name: the standard ISO ships the lts
# kernel (vmlinuz-lts / initramfs-lts); only virt matches its kernel
# name. Bootloader entries must use the kernel flavor, or BIOS boot
# fails to find its kernel (the stock efi.img config is untouched, so
# UEFI boot masked this). Verified against Alpine 3.21.9 and v3.23
# release metadata (vmlinuz-lts / vmlinuz-virt).
ALPINE_KERNEL_FLAVOR="${ALPINE_FLAVOR}"
if [[ "$ALPINE_FLAVOR" == "standard" ]]; then
  ALPINE_KERNEL_FLAVOR="lts"
fi
ALPINE_ISO_VERSION="${ALPINE_ISO_VERSION:-3.23.8}"
ISO_FILE="alpine-${ALPINE_FLAVOR}-${ALPINE_ISO_VERSION}-x86_64.iso"

# Pinned SHA-256 for the stock Alpine base ISOs this build redistributes:
# the kernel, initramfs and modloop are taken from the base ISO verbatim,
# so it is verified before extraction. Values cross-checked against
# Alpine's published release metadata.
# An unpinned base ISO fails the build closed -- bump the pin together
# with the Alpine point release.
case "${ISO_FILE}" in
  alpine-virt-3.21.9-x86_64.iso)
    EXPECTED_ISO_SHA256="1ceafa2ca068faf2925de977815681c182708f3c6cbfbad137f3ffc9324a03b4" ;;
  alpine-standard-3.21.9-x86_64.iso)
    EXPECTED_ISO_SHA256="026d52f9e4571cacb84e8c8d19f05385f3e411f9ac135f3e2178b8eb00b7cc8d" ;;
  alpine-virt-3.21.8-x86_64.iso)
    EXPECTED_ISO_SHA256="478f6629181541a8c24ddcdf4c3f1810cf8deacb47f4e7e2ed367a7b2ef4d80e" ;;
  alpine-standard-3.21.8-x86_64.iso)
    EXPECTED_ISO_SHA256="290e9d0f708f60fcd5adeb08553408a0b9fd267e934633dc787c49657922a25b" ;;
  alpine-virt-3.23.8-x86_64.iso)
    EXPECTED_ISO_SHA256="5e0879304cfbc433bcafd007f5ef88f6c717020bf739a7636b5d5598fd1b4671" ;;
  alpine-standard-3.23.8-x86_64.iso)
    EXPECTED_ISO_SHA256="5d5b4fc2244b25170e915c05141b259fec5350499928eab21c4dd34b24e0dbe4" ;;
  *)
    echo "[!] ERROR: no pinned SHA-256 for Alpine base ISO '${ISO_FILE}'." >&2
    echo "    Verify the new ISO against Alpine's release metadata and pin" >&2
    echo "    its SHA-256 in build-alpine-iso.sh before building with it." >&2
    exit 1 ;;
esac

curl -fsSL --proto '=https' --tlsv1.2 -o "${WORK_DIR}/base.iso" "${ALPINE_MIRROR}/releases/x86_64/${ISO_FILE}"
echo "${EXPECTED_ISO_SHA256}  ${WORK_DIR}/base.iso" | sha256sum -c -
xorriso -osirrox on -indev "${WORK_DIR}/base.iso" -extract / "${WORK_DIR}/iso" 2>/dev/null
chmod -R u+w "${WORK_DIR}/iso"
rm -f "${WORK_DIR}/base.iso"

# 3. Populate offline APK repository with EluvixOS runtime & networking packages
# Minimal mode strips all extra shells/editors/CLI diagnostics (zsh, vim, starship,
# tmux, btop, htop, iftop, sysstat, nmap, git, etckeeper, etc.) to keep the ISO
# as small as possible while retaining 100% OpenLDAP + SSO + HA compatibility.
if [[ "${EDITION}" == "k3s-storage" ]]; then
  # Barebones K3s + OpenZFS + OpenEBS Storage Host package set (no NGFW/UI/LDAP stack)
  CORE_PKGS=(
    alpine-base
    alpine-conf
    openrc
    busybox
    busybox-openrc
    busybox-mdev-openrc
    kmod
    nftables
    nftables-openrc
    iptables
    iproute2
    bridge
    cni-plugins
    ifupdown-ng
    dhcpcd
    wireguard-tools
    conntrack-tools
    ethtool
    tcpdump
    curl
    jq
    openssl
    ca-certificates
    zfs
    "zfs-${ALPINE_KERNEL_FLAVOR}"
    zfs-openrc
    parted
    mdadm
    sgdisk
    e2fsprogs
    btrfs-progs
    dosfstools
    cryptsetup
    rsync
    bash
    syslinux
    efibootmgr
    grub
    grub-bios
    grub-efi
    openssh
    sudo
    shadow
    chrony
    chrony-openrc
  )
elif [[ "${EDITION}" == "minimal" ]]; then
  # Zero-role control plane Minimal edition (control plane + Web UI + local POSIX auth + OpenZFS base)
  CORE_PKGS=(
    alpine-base
    alpine-conf
    openrc
    busybox
    busybox-openrc
    busybox-mdev-openrc
    kmod
    nftables
    iproute2
    ifupdown-ng
    dhcpcd
    ethtool
    nodejs
    sqlite
    curl
    jq
    openssl
    ca-certificates
    zfs
    "zfs-${ALPINE_KERNEL_FLAVOR}"
    zfs-openrc
    parted
    mdadm
    sgdisk
    e2fsprogs
    btrfs-progs
    dosfstools
    cryptsetup
    rsync
    bash
    syslinux
    efibootmgr
    grub
    grub-bios
    grub-efi
    openssh
    sudo
    shadow
    chrony
    chrony-openrc
  )
else
CORE_PKGS=(
  alpine-base
  alpine-conf
  openrc
  busybox
  busybox-openrc
  busybox-mdev-openrc
  kmod
  nftables
  iproute2
  # Interface management + a real DHCP client for the OpenRC networking
  # service (stock Alpine ISOs ship both; kea-dhcp4 below is a DHCP *server*)
  ifupdown-ng
  dhcpcd
  wireguard-tools
  conntrack-tools
  ethtool
  unbound
  kea-dhcp4
  nodejs
  sqlite
  curl
  jq
  openssl
  ca-certificates
  parted
  mdadm
  sgdisk
  e2fsprogs
  btrfs-progs
  dosfstools
  cryptsetup
  rsync
  bash
  syslinux
  efibootmgr
  grub
  grub-bios
  grub-efi
  openssh
  sudo
  shadow
  chrony
  chrony-openrc
)

if [[ "${EDITION}" == "vault" ]]; then
  # Vault edition: base OS + storage/admin tooling only. The firewall
  # stack (WireGuard, HA, conntrack), the OpenLDAP/SSO set, the DHCP
  # *server*, and Node.js are absent from the image by design (not
  # disabled). Data device filesystems are ext4/btrfs — no ZFS on the
  # Alpine edition. nftables-openrc supplies the service that loads
  # /etc/nftables.nft (the static vault ruleset).
  CORE_PKGS=(
    alpine-base
    alpine-conf
    openrc
    busybox
    busybox-openrc
    busybox-mdev-openrc
    kmod
    nftables
    nftables-openrc
    iproute2
    ifupdown-ng
    dhcpcd
    ethtool
    tcpdump
    curl
    jq
    openssl
    ca-certificates
    python3
    parted
    mdadm
    sgdisk
    e2fsprogs
    btrfs-progs
    dosfstools
    grub
    grub-bios
    grub-efi
    openssh
    sudo
    shadow
    chrony
    chrony-openrc
  )
elif [[ "${EDITION}" == "edge" ]]; then
  # Edge edition: minimal edge node — EFI boot + Linux kernel + the
  # axonwalld Go binary. No UI, no controller, no headscale, no
  # satellite, no k3s, no ZFS, no LDAP/SSO, no vault tools.
  CORE_PKGS=(
    alpine-base
    alpine-conf
    openrc
    busybox
    busybox-openrc
    busybox-mdev-openrc
    kmod
    nftables
    nftables-openrc
    iproute2
    ifupdown-ng
    dhcpcd
    wireguard-tools
    ethtool
    tcpdump
    curl
    jq
    openssl
    ca-certificates
    parted
    e2fsprogs
    dosfstools
    cryptsetup
    rsync
    bash
    syslinux
    efibootmgr
    grub
    grub-bios
    grub-efi
    openssh
    sudo
    shadow
    chrony
    chrony-openrc
  )
fi

if [[ "$MINIMAL" -eq 0 && "${EDITION}" == "axonwall" ]]; then
  CORE_PKGS+=(
    zfs
    "zfs-${ALPINE_KERNEL_FLAVOR}"
    zfs-openrc
    smartmontools
    python3
    less
    binutils
    zstd
    bzip2
    xz
    unzip
  )
fi
fi

if [[ "$PROFILE" == "lts" ]]; then
  CORE_PKGS+=(
    linux-firmware-intel
    linux-firmware-rtl_nic
    linux-firmware-bnx2
    linux-firmware-bnx2x
  )
fi

echo "[+] Resolving and caching ${#CORE_PKGS[@]} packages and transitive dependencies into /apks/x86_64..."
# Audit M-13: fetch pinned versions only, and record the exact resolved
# list in the build output so the ISO payload is reproducible.
PINNED_CORE_TXT="$(pin_apk_pkgs "${CORE_PKGS[@]}")" || exit 1
mapfile -t PINNED_CORE_PKGS <<<"$PINNED_CORE_TXT"
apk fetch --recursive --output "${WORK_DIR}/iso/apks/x86_64" "${PINNED_CORE_PKGS[@]}"
{
  echo "# Alpine ${ALPINE_BRANCH} package pins resolved $(date -u +%Y-%m-%dT%H:%M:%SZ) (audit M-13)"
  printf '%s\n' "${PINNED_CORE_PKGS[@]}"
} > "${OUTPUT_DIR}/apk-pinned-versions.txt"
# Generate RSA keypair and sign APKINDEX so apk verifies it offline.
#
# Trust model for this key (audit C-S4, decided 2026-10-22): the key is
# deliberately ephemeral per build. Its job is intra-image integrity —
# the APKINDEX is signed here and the public half is baked into the
# overlay and the initramfs, so boot-time and runtime apk verify the
# offline repo against the image's own key. No cross-release key
# pinning is promised or needed: an installed appliance never
# apk-installs after imaging, and updates replace whole A/B slots
# verified at the image level (release checksum / release signature).
# Publisher identity across releases belongs to the release-signing
# key; whether a persistent APK key is also warranted will be decided
# together with the release-signing enablement, not here.
echo "[+] Generating EluvixOS signing key and indexing APK repository..."
mkdir -p /root/.abuild "${WORK_DIR}/ovl/etc/apk/keys"
# Audit L-19: by default the APK signing key stays ephemeral per build
# (the documented trust decision below — intra-image integrity only;
# cross-release identity belongs to the release-signing key). To use a
# persistent key instead, set AXONWALL_APK_SIGNING_KEY to the path of an
# RSA private key file; its public half must sit next to it as
# <key>.pub (abuild format) and is baked into the overlay like the
# ephemeral key's. Ephemeral remains the default.
if [[ -n "${AXONWALL_APK_SIGNING_KEY:-}" ]]; then
  if [[ ! -f "${AXONWALL_APK_SIGNING_KEY}" ]]; then
    echo "[!] ERROR: AXONWALL_APK_SIGNING_KEY='${AXONWALL_APK_SIGNING_KEY}' does not exist." >&2
    exit 1
  fi
  if [[ ! -f "${AXONWALL_APK_SIGNING_KEY}.pub" ]]; then
    echo "[!] ERROR: persistent APK signing key requires its public half at '${AXONWALL_APK_SIGNING_KEY}.pub'." >&2
    exit 1
  fi
  echo "[+] Using persistent APK signing key ${AXONWALL_APK_SIGNING_KEY} (audit L-19)."
  cp -f "${AXONWALL_APK_SIGNING_KEY}" /root/.abuild/axonwall-apk-signing.rsa
  cp -f "${AXONWALL_APK_SIGNING_KEY}.pub" /root/.abuild/axonwall-apk-signing.rsa.pub
  chmod 0600 /root/.abuild/axonwall-apk-signing.rsa
  SIGN_KEY_PUB="/root/.abuild/axonwall-apk-signing.rsa.pub"
  SIGN_KEY_PRIV="/root/.abuild/axonwall-apk-signing.rsa"
else
  abuild-keygen -a -n -q
  SIGN_KEY_PUB="$(ls /root/.abuild/*.rsa.pub 2>/dev/null | head -n 1)"
  SIGN_KEY_PRIV="$(ls /root/.abuild/*.rsa 2>/dev/null | grep -v '\.pub$' | head -n 1)"
fi
PUBKEY_NAME="$(basename "${SIGN_KEY_PUB}")"

apk index \
  --output "${WORK_DIR}/iso/apks/x86_64/APKINDEX.tar.gz" \
  --rewrite-arch x86_64 \
  --description "EluvixOS Appliance Offline Repository" \
  "${WORK_DIR}/iso/apks/x86_64/"*.apk

abuild-sign -k "${SIGN_KEY_PRIV}" -p "${PUBKEY_NAME}" "${WORK_DIR}/iso/apks/x86_64/APKINDEX.tar.gz"

# Ensure .boot_repository exists so initramfs find_boot_repositories locates it
touch "${WORK_DIR}/iso/apks/.boot_repository"

# Copy official Alpine and EluvixOS signing public keys into overlay
cp -a /etc/apk/keys/* "${WORK_DIR}/ovl/etc/apk/keys/" 2>/dev/null || true
cp -a "${SIGN_KEY_PUB}" "${WORK_DIR}/ovl/etc/apk/keys/"

# Patch initramfs to trust local offline APK repository and include signing key
echo "[+] Patching initramfs with signing keys and offline repository trust..."
for initrd in "${WORK_DIR}/iso/boot"/initramfs-*; do
  if [[ -f "${initrd}" ]]; then
    INITFS_DIR="${WORK_DIR}/initfs_tmp"
    rm -rf "${INITFS_DIR}"
    mkdir -p "${INITFS_DIR}"
    (
      cd "${INITFS_DIR}"
      gzip -dc "${initrd}" | cpio -idmv >/dev/null 2>&1
      mkdir -p etc/apk/keys
      cp -a /etc/apk/keys/* etc/apk/keys/ 2>/dev/null || true
      cp -a "${SIGN_KEY_PUB}" etc/apk/keys/
      # Signature verification stays ON: the initramfs apk must verify
      # the offline repository. The APKINDEX is signed above with the
      # build's abuild key and its public half was just copied into
      # etc/apk/keys (alongside the stock Alpine keys that sign the
      # fetched packages), so no --allow-untrusted escape hatch is
      # needed. (Audit finding C3: this patch previously added
      # --allow-untrusted to apkflags, defeating the signing entirely.)
      find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -9 > "${initrd}.tmp"
    )
    mv "${initrd}.tmp" "${initrd}"
    rm -rf "${INITFS_DIR}"
    echo "    Patched and repacked $(basename "${initrd}")"
  fi
done

# 4. Construct EluvixOS APKOVL (Appliance Overlay)
echo "[+] Building axonwall.apkovl.tar.gz overlay..."
OVL="${WORK_DIR}/ovl"

mkdir -p \
  "${OVL}/etc/eluvixos" \
  "${OVL}/etc/headscale" \
  "${OVL}/etc/init.d" \
  "${OVL}/etc/runlevels/sysinit" \
  "${OVL}/etc/runlevels/boot" \
  "${OVL}/etc/runlevels/default" \
  "${OVL}/etc/runlevels/shutdown" \
  "${OVL}/etc/ssh/sshd_config.d" \
  "${OVL}/etc/sudoers.d" \
  "${OVL}/etc/sysctl.d" \
  "${OVL}/root" \
  "${OVL}/bin" \
  "${OVL}/sbin" \
  "${OVL}/usr/bin" \
  "${OVL}/usr/lib" \
  "${OVL}/usr/local/bin" \
  "${OVL}/usr/sbin" \
  "${OVL}/usr/share/eluvixos/satellites" \
  "${OVL}/opt/eluvixos/apps/eluvixos" \
  "${OVL}/opt/eluvixos/apps/eluvixos-controller/dist" \
  "${OVL}/var/lib/eluvixos/home" \
  "${OVL}/var/lib/eluvixos/ldap/config" \
  "${OVL}/var/lib/eluvixos/ldap/data" \
  "${OVL}/var/lib/eluvixos/ldap/accesslog" \
  "${OVL}/var/lib/eluvixos/ldap/backups" \
  "${OVL}/var/lib/eluvixos/secrets/ldap" \
  "${OVL}/var/lib/eluvixos/secrets/ha-pki" \
  "${OVL}/var/lib/openldap/run" \
  "${OVL}/var/log/eluvixos"

# Deterministic modes for the state directories created above. Without this
# they inherit the build container's umask: a umask-007 build shipped them
# 0770 root:root, which locked slapd (running as ldap) out of its config
# tree under /var/lib/eluvixos and supervise-daemon out of the service log
# directory /var/log/eluvixos. Runtime (firstboot / checkpath) re-asserts
# the tighter service modes; the shipped modes only need to guarantee
# traversal until then.
chmod 0755 \
  "${OVL}/var" \
  "${OVL}/var/lib" \
  "${OVL}/var/log" \
  "${OVL}/var/lib/eluvixos" \
  "${OVL}/var/lib/eluvixos/home" \
  "${OVL}/var/lib/eluvixos/ldap" \
  "${OVL}/var/lib/eluvixos/ldap/config" \
  "${OVL}/var/lib/eluvixos/ldap/data" \
  "${OVL}/var/lib/eluvixos/ldap/accesslog" \
  "${OVL}/var/lib/eluvixos/ldap/backups" \
  "${OVL}/var/lib/openldap/run" \
  "${OVL}/var/log/eluvixos"
chmod 0750 \
  "${OVL}/var/lib/eluvixos/secrets" \
  "${OVL}/var/lib/eluvixos/secrets/ldap" \
  "${OVL}/var/lib/eluvixos/secrets/ha-pki"

# Ensure basic /bin/busybox and /sbin/init symlink exist in overlay as fail-safe
if [[ -f /bin/busybox ]]; then
  cp /bin/busybox "${OVL}/bin/busybox"
  chmod 755 "${OVL}/bin/busybox"
  ln -sf /bin/busybox "${OVL}/sbin/init"
  ln -sf /bin/busybox "${OVL}/bin/sh"
fi

# Symlink Debian OpenLDAP paths (/etc/ldap, /usr/lib/ldap) to Alpine paths (/etc/openldap, /usr/lib/openldap)
if [[ "${EDITION}" == "axonwall" ]]; then
  ln -sf /etc/openldap "${OVL}/etc/ldap"
  ln -sf /usr/lib/openldap "${OVL}/usr/lib/ldap"
fi

if [[ "${EDITION}" == "vault" ]]; then
  # No LDAP/HA state on the vault: drop the skeleton dirs created
  # above for the firewall flavor and add the vault data dir.
  rm -rf "${OVL}/etc/headscale" "${OVL}/opt/eluvixos" \
         "${OVL}/var/lib/eluvixos/ldap" "${OVL}/var/lib/eluvixos/secrets" \
         "${OVL}/var/lib/openldap"
  mkdir -p "${OVL}/var/lib/eluvixos/vault"
elif [[ "${EDITION}" == "edge" ]]; then
  # No LDAP/HA state on edge either: drop the skeleton dirs created
  # above for the firewall flavor. Keep var/lib/axonwall/secrets —
  # the daemon needs it — and add no vault data dir.
  rm -rf "${OVL}/etc/headscale" "${OVL}/opt/eluvixos" \
         "${OVL}/var/lib/eluvixos/ldap" "${OVL}/var/lib/openldap"
fi

# Write /etc/hostname & firstboot/edition markers
if [[ "${EDITION}" == "vault" ]]; then
  echo "axonwall-vault" > "${OVL}/etc/hostname"
  touch "${OVL}/etc/eluvixos/.vault-firstboot" "${OVL}/etc/eluvixos/.vault-edition"
elif [[ "${EDITION}" == "k3s-storage" ]]; then
  echo "axonwall-storage" > "${OVL}/etc/hostname"
  touch "${OVL}/etc/eluvixos/.k3s-edition" "${OVL}/etc/eluvixos/.k3s-firstboot"
elif [[ "${EDITION}" == "edge" ]]; then
  echo "axonwall-edge" > "${OVL}/etc/hostname"
  touch "${OVL}/etc/eluvixos/.edge-edition" "${OVL}/etc/eluvixos/.edge-firstboot"
elif [[ "${EDITION}" == "minimal" ]]; then
  echo "axonwall-minimal" > "${OVL}/etc/hostname"
  touch "${OVL}/etc/eluvixos/.minimal-edition" "${OVL}/etc/eluvixos/.firstboot"
  printf 'disabled=true\n' > "${OVL}/etc/eluvixos/workstation.disabled"
  printf '{\n  "core-firewall": true,\n  "core-nas": true,\n  "core-k3s": true,\n  "core-virt": true,\n  "core-vigilante": true,\n  "cli-workstation": true,\n  "host-malware-rootkit": true,\n  "coroot-ebpf-apm": true\n}\n' > "${OVL}/var/lib/eluvixos/plugins-disabled.json"
  chmod 0644 "${OVL}/etc/eluvixos/workstation.disabled" "${OVL}/var/lib/eluvixos/plugins-disabled.json"
else
  echo "axonwall" > "${OVL}/etc/hostname"
  touch "${OVL}/etc/eluvixos/.firstboot"
fi
# D-M9 (marker): the canonical edition file for the live installer
# environment. EDITION is validated to axonwall|vault|minimal|k3s-storage|edge above.
printf '%s\n' "${EDITION}" > "${OVL}/etc/eluvixos/edition"

printf "%s\n" "${CORE_PKGS[@]}" > "${OVL}/etc/apk/world"

# Copy Alpine overlay files (OpenRC scripts, inittab, shims, installer)
cp -a "${SCRIPT_DIR}/overlay/"* "${OVL}/"
chmod +x "${OVL}/etc/init.d/"* "${OVL}/usr/local/bin/"*

if [[ "${EDITION}" == "vault" ]]; then
  # The stock overlay carries the firewall appliance's services and
  # firstboot; the vault replaces them with its own (installed below
  # from packaging/vault). Kept from stock: inittab/issue/motd, the
  # network-setup service + interface generator, the hub-cert daily
  # renewal, the rotate tool, axonwall-install, and the
  # dhclient/systemctl shims.
  rm -f "${OVL}/etc/init.d/axonwall-controller" "${OVL}/etc/init.d/axonwall-firstboot" \
        "${OVL}/etc/init.d/axonwall-ui" "${OVL}/etc/init.d/axonwalld" \
        "${OVL}/etc/init.d/headscale" "${OVL}/usr/local/bin/axonwall-firstboot-alpine"
  # The stock inittab puts the console TUI on tty1 and ttyS0, but the
  # vault ships no axonwall-console binary — both consoles would be
  # respawn loops with no login at all. Give the vault plain gettys
  # (console + SSH are its only admin surfaces).
  sed -i \
    -e 's|^tty1::respawn:/usr/sbin/axonwall-console|tty1::respawn:/sbin/getty 38400 tty1|' \
    -e 's|^ttyS0::respawn:/usr/sbin/axonwall-console|ttyS0::respawn:/sbin/getty -L ttyS0 115200 vt100|' \
    "${OVL}/etc/inittab"
elif [[ "${EDITION}" == "edge" ]]; then
  # Edge ships no console TUI binary either — the stock inittab would
  # respawn-loop on both consoles. Plain gettys, like the vault.
  # Kept from stock: the axonwalld service and the standard firstboot
  # (edge is installed via unattended/zero-touch, not the TUI); only
  # the firewall-only services edge never ships are pruned.
  rm -f "${OVL}/etc/init.d/axonwall-controller" \
        "${OVL}/etc/init.d/axonwall-ui" \
        "${OVL}/etc/init.d/headscale"
  sed -i \
    -e 's|^tty1::respawn:/usr/sbin/axonwall-console|tty1::respawn:/sbin/getty 38400 tty1|' \
    -e 's|^ttyS0::respawn:/usr/sbin/axonwall-console|ttyS0::respawn:/sbin/getty -L ttyS0 115200 vt100|' \
    "${OVL}/etc/inittab"
fi
# Alpine's stock sshd is built without PAM, so strip UsePAM from sshd_config.d/axonwall.conf
grep -v '^UsePAM ' "${REPO_ROOT}/packaging/iso/config/includes.chroot/etc/ssh/sshd_config.d/axonwall.conf" > "${OVL}/etc/ssh/sshd_config.d/axonwall.conf"
cp "${REPO_ROOT}/packaging/iso/config/includes.chroot/etc/sudoers.d/axonwall" "${OVL}/etc/sudoers.d/axonwall"
chmod 0440 "${OVL}/etc/sudoers.d/axonwall"
# Install kernel hardening sysctl profile across all Alpine editions (SEC-M31)
if [[ -f "${REPO_ROOT}/packaging/iso/config/includes.chroot/etc/sysctl.d/95-axonwall-kernel-hardening.conf" ]]; then
  cp "${REPO_ROOT}/packaging/iso/config/includes.chroot/etc/sysctl.d/95-axonwall-kernel-hardening.conf" "${OVL}/etc/sysctl.d/95-axonwall-kernel-hardening.conf"
  chmod 0644 "${OVL}/etc/sysctl.d/95-axonwall-kernel-hardening.conf"
else
  echo "[!] ERROR: packaging/iso/config/includes.chroot/etc/sysctl.d/95-axonwall-kernel-hardening.conf is missing; refusing to build Alpine ISO without kernel hardening sysctl profile." >&2
  exit 1
fi
if [[ -f "${REPO_ROOT}/packaging/iso/config/includes.chroot/etc/sysctl.d/90-axonwall-k3s-bpf.conf" ]]; then
  cp "${REPO_ROOT}/packaging/iso/config/includes.chroot/etc/sysctl.d/90-axonwall-k3s-bpf.conf" "${OVL}/etc/sysctl.d/90-axonwall-k3s-bpf.conf"
  chmod 0644 "${OVL}/etc/sysctl.d/90-axonwall-k3s-bpf.conf"
fi

if [[ "${EDITION}" == "vault" ]]; then
  # Same ruleset as the Debian vault edition (one source:
  # packaging/vault/nftables.conf); Alpine's nftables service loads
  # /etc/nftables.nft.
  cp "${REPO_ROOT}/packaging/vault/nftables.conf" "${OVL}/etc/nftables.nft"
  # Shared sysctl tuning (also copied for the firewall flavor in the
  # else branch below).
  cp "${REPO_ROOT}/packaging/iso/config/includes.chroot/etc/sysctl.d/99-axonwall.conf" "${OVL}/etc/sysctl.d/"
elif [[ "${EDITION}" == "k3s-storage" ]]; then
  # Strip NGFW-only OpenRC init scripts and stage Barebones K3s + OpenZFS Storage Host configs
  rm -f "${OVL}/etc/init.d/axonwalld" \
        "${OVL}/etc/init.d/axonwall-controller" \
        "${OVL}/etc/init.d/axonwall-ui" \
        "${OVL}/etc/init.d/headscale"
  rmdir "${OVL}/etc/headscale" 2>/dev/null || true
  rm -rf "${OVL}/opt/eluvixos"

  mkdir -p "${OVL}/etc/modules-load.d" "${OVL}/usr/share/eluvixos/k3s"
  cp "${REPO_ROOT}/packaging/k3s-storage/nftables.conf" "${OVL}/etc/nftables.conf"
  cp "${REPO_ROOT}/packaging/k3s-storage/90-k3s-storage.conf" "${OVL}/etc/sysctl.d/90-k3s-storage.conf"
  cp "${REPO_ROOT}/packaging/k3s-storage/k3s-storage.modules.conf" "${OVL}/etc/modules-load.d/k3s-storage.conf"
  cp "${REPO_ROOT}/packaging/k3s-storage/zfs-operator.yaml" "${OVL}/usr/share/eluvixos/k3s/zfs-operator.yaml"
  for _kmod in zfs overlay br_netfilter wireguard nf_conntrack; do
    grep -qxF "$_kmod" "${OVL}/etc/modules" 2>/dev/null || echo "$_kmod" >> "${OVL}/etc/modules"
  done
  for _kbin in axonwall-k3s-firstboot axonwall-k3s-verify axonwall-k3s-status axonwall-k3s-sync-staged axonwall-k3s-pair; do
    cp "${REPO_ROOT}/packaging/k3s-storage/${_kbin}" "${OVL}/usr/local/bin/${_kbin}"
    chmod 0755 "${OVL}/usr/local/bin/${_kbin}"
  done
  cat << 'ZSH_SHIM_EOF' > "${OVL}/usr/bin/zsh"
#!/bin/sh
if [ -x /bin/bash ]; then
  exec /bin/bash "$@"
fi
exec /bin/ash "$@"
ZSH_SHIM_EOF
  chmod 0755 "${OVL}/usr/bin/zsh"
elif [[ "${EDITION}" == "edge" ]]; then
  # Edge: the shared sysctl tuning only. No NGFW configs, no k3s
  # configs, no vault nftables — axonwalld owns the nftables ruleset
  # on the edge node.
  cp "${REPO_ROOT}/packaging/iso/config/includes.chroot/etc/sysctl.d/99-axonwall.conf" "${OVL}/etc/sysctl.d/"
elif [[ "${EDITION}" == "minimal" ]]; then
  # Reduced attack surface: strip headscale and k3s-storage payload; keep core control plane + Web UI + OpenLDAP
  rm -f "${OVL}/etc/init.d/headscale" "${OVL}/etc/init.d/k3s" "${OVL}/etc/init.d/k3s-agent" \
        "${OVL}/etc/init.d/axonwall-k3s-verify"
  rmdir "${OVL}/etc/headscale" 2>/dev/null || true
  cp "${REPO_ROOT}/packaging/iso/config/includes.chroot/etc/sysctl.d/99-axonwall.conf" "${OVL}/etc/sysctl.d/"
  cp "${REPO_ROOT}/packaging/debian/lockdown.nft" "${OVL}/usr/share/eluvixos/lockdown.nft"
  if [[ -d "${REPO_ROOT}/packaging/iso/config/includes.chroot/etc/eluvixos/nvim" ]]; then
    mkdir -p "${OVL}/etc/eluvixos/nvim"
    cp -a "${REPO_ROOT}/packaging/iso/config/includes.chroot/etc/eluvixos/nvim/." "${OVL}/etc/eluvixos/nvim/"
  fi
  cp "${REPO_ROOT}/packaging/iso/config/includes.chroot/usr/local/bin/axonwallctl" "${OVL}/usr/local/bin/"
  if [[ -f "${REPO_ROOT}/packaging/iso/config/includes.chroot/usr/local/bin/axonwall-tui" ]]; then
    cp "${REPO_ROOT}/packaging/iso/config/includes.chroot/usr/local/bin/axonwall-tui" "${OVL}/usr/local/bin/"
  fi
else
  # Copy shared scripts and configs from Debian/ISO packaging
  cp "${REPO_ROOT}/packaging/iso/config/includes.chroot/etc/sysctl.d/99-axonwall.conf" "${OVL}/etc/sysctl.d/"
  cp "${REPO_ROOT}/packaging/debian/headscale-config.yaml" "${OVL}/etc/headscale/config.yaml"
  cp "${REPO_ROOT}/packaging/debian/lockdown.nft" "${OVL}/usr/share/eluvixos/lockdown.nft"

  # Stage k3s-storage configs & OpenEBS manifest so unified Alpine installs can also deploy k3s-storage
  mkdir -p "${OVL}/usr/share/eluvixos/k3s-storage" "${OVL}/usr/share/eluvixos/k3s"
  cp "${REPO_ROOT}/packaging/k3s-storage/nftables.conf" \
     "${REPO_ROOT}/packaging/k3s-storage/90-k3s-storage.conf" \
     "${REPO_ROOT}/packaging/k3s-storage/k3s-storage.modules.conf" \
     "${REPO_ROOT}/packaging/k3s-storage/zfs-operator.yaml" \
     "${REPO_ROOT}/packaging/k3s-storage/axonwall-k3s-firstboot" \
     "${REPO_ROOT}/packaging/k3s-storage/axonwall-k3s-verify" \
     "${REPO_ROOT}/packaging/k3s-storage/axonwall-k3s-status" \
     "${REPO_ROOT}/packaging/k3s-storage/axonwall-k3s-sync-staged" \
     "${REPO_ROOT}/packaging/k3s-storage/axonwall-k3s-pair" \
     "${OVL}/usr/share/eluvixos/k3s-storage/"
  chmod 0755 "${OVL}/usr/share/eluvixos/k3s-storage/axonwall-k3s-firstboot" \
             "${OVL}/usr/share/eluvixos/k3s-storage/axonwall-k3s-verify" \
             "${OVL}/usr/share/eluvixos/k3s-storage/axonwall-k3s-status" \
             "${OVL}/usr/share/eluvixos/k3s-storage/axonwall-k3s-sync-staged" \
             "${OVL}/usr/share/eluvixos/k3s-storage/axonwall-k3s-pair"
  cp "${REPO_ROOT}/packaging/k3s-storage/zfs-operator.yaml" "${OVL}/usr/share/eluvixos/k3s/zfs-operator.yaml"

  if [[ "$MINIMAL" -eq 0 ]]; then
    mkdir -p "${OVL}/etc/zsh" "${OVL}/etc/skel" "${OVL}/etc/vim" "${OVL}/usr/share/oh-my-zsh"
    cp "${REPO_ROOT}/packaging/iso/config/includes.chroot/etc/eluvixos/starship.toml" "${OVL}/etc/eluvixos/starship.toml"
    cp "${REPO_ROOT}/packaging/iso/config/includes.chroot/etc/zsh/axonwall.zsh" "${OVL}/etc/zsh/axonwall.zsh"
    cp "${REPO_ROOT}/packaging/iso/config/includes.chroot/etc/zsh/zshenv" "${OVL}/etc/zsh/zshenv"
    cp "${REPO_ROOT}/packaging/iso/config/includes.chroot/etc/skel/.zshrc" "${OVL}/etc/skel/.zshrc"
    cp "${REPO_ROOT}/packaging/iso/config/includes.chroot/etc/skel/.zshrc" "${OVL}/root/.zshrc"
    cp "${REPO_ROOT}/packaging/iso/config/includes.chroot/etc/vim/vimrc.local" "${OVL}/etc/vim/vimrc.local"
    cp "${REPO_ROOT}/packaging/iso/config/includes.chroot/etc/tmux.conf" "${OVL}/etc/tmux.conf"
    if [[ -d "${REPO_ROOT}/packaging/iso/config/includes.chroot/usr/share/oh-my-zsh" ]]; then
      cp -a "${REPO_ROOT}/packaging/iso/config/includes.chroot/usr/share/oh-my-zsh/." "${OVL}/usr/share/oh-my-zsh/"
    fi
    if [[ -d "${REPO_ROOT}/packaging/iso/config/includes.chroot/etc/eluvixos/nvim" ]]; then
      mkdir -p "${OVL}/etc/eluvixos/nvim"
      cp -a "${REPO_ROOT}/packaging/iso/config/includes.chroot/etc/eluvixos/nvim/." "${OVL}/etc/eluvixos/nvim/"
    fi
  else
    # On minimal-package Alpine (no zsh installed), provide a real wrapper script
    # (never a symlink to /bin/ash -> busybox, which rejects argv[0]=zsh with
    # "zsh: applet not found") so SSO users with loginShell=/usr/bin/zsh work.
    cat << 'ZSH_SHIM_EOF' > "${OVL}/usr/bin/zsh"
#!/bin/sh
if [ -x /bin/bash ]; then
  exec /bin/bash "$@"
fi
exec /bin/ash "$@"
ZSH_SHIM_EOF
    chmod 0755 "${OVL}/usr/bin/zsh"
  fi

  cp "${REPO_ROOT}/packaging/iso/config/includes.chroot/usr/local/bin/axonwall-ha-notify" "${OVL}/usr/local/bin/"
  cp "${REPO_ROOT}/packaging/iso/config/includes.chroot/usr/local/bin/axonwall-import" "${OVL}/usr/local/bin/"
  cp "${REPO_ROOT}/packaging/iso/config/includes.chroot/usr/local/bin/axonwallctl" "${OVL}/usr/local/bin/"
  if [[ -f "${REPO_ROOT}/packaging/iso/config/includes.chroot/usr/local/bin/axonwall-tui" ]]; then
    cp "${REPO_ROOT}/packaging/iso/config/includes.chroot/usr/local/bin/axonwall-tui" "${OVL}/usr/local/bin/"
  fi
fi

if [[ "${EDITION}" == "axonwall" ]]; then
  # axonwallctl / axonwall-tui / axonwall-ha-notify / axonwall-import
  # are copied in the edition else-branch above (axonwall edition
  # only). axonwall-config and axonwall-opshell stay edition-gated
  # here so the vault image stays minimal — main ships them
  # unconditionally, which the vault does not take.
  if [[ -f "${REPO_ROOT}/packaging/iso/config/includes.chroot/usr/local/bin/axonwall-opshell" ]]; then
    cp "${REPO_ROOT}/packaging/iso/config/includes.chroot/usr/local/bin/axonwall-opshell" "${OVL}/usr/local/bin/"
  fi
  if [[ -f "${REPO_ROOT}/packaging/iso/config/includes.chroot/usr/local/bin/axonwall-config" ]]; then
    cp "${REPO_ROOT}/packaging/iso/config/includes.chroot/usr/local/bin/axonwall-config" "${OVL}/usr/local/bin/"
  fi
  cp "${REPO_ROOT}/packaging/k3s-storage/axonwall-k3s-sync-staged" "${OVL}/usr/local/bin/axonwall-k3s-sync-staged"
  chmod 0755 "${OVL}/usr/local/bin/axonwall-k3s-sync-staged"
  cp "${REPO_ROOT}/packaging/k3s-storage/axonwall-k3s-pair" "${OVL}/usr/local/bin/axonwall-k3s-pair"
  chmod 0755 "${OVL}/usr/local/bin/axonwall-k3s-pair"
fi
cp "${REPO_ROOT}/packaging/iso/config/includes.chroot/usr/local/bin/axonwall-update" "${OVL}/usr/local/bin/"
chmod 0755 "${OVL}/usr/local/bin/axonwall-update"
if [[ -f "${REPO_ROOT}/packaging/iso/config/includes.chroot/usr/local/bin/axonwall-btrfs-grub" ]]; then
  cp "${REPO_ROOT}/packaging/iso/config/includes.chroot/usr/local/bin/axonwall-btrfs-grub" "${OVL}/usr/local/bin/"
  chmod 0755 "${OVL}/usr/local/bin/axonwall-btrfs-grub"
fi
# E-M3 (round-3): ship the release-signing trust anchor so an Alpine
# box's first .deb update verifies the detached signature instead of
# falling back to SHA-256 + TLS only. Debian installs get the anchor
# from the ISO chroot and .deb-maintained systems from the package;
# Alpine got neither, so the signature the release workflow produces
# was never checked on the update most likely to carry a waited-for
# fix. Mirror the keyring directory too (E-M2).
if [[ -f "${REPO_ROOT}/packaging/iso/config/includes.chroot/etc/eluvixos/release-signing.pub" ]]; then
  mkdir -p "${OVL}/etc/eluvixos"
  cp "${REPO_ROOT}/packaging/iso/config/includes.chroot/etc/eluvixos/release-signing.pub" "${OVL}/etc/eluvixos/release-signing.pub"
  chmod 644 "${OVL}/etc/eluvixos/release-signing.pub"
fi
if [[ -d "${REPO_ROOT}/packaging/iso/config/includes.chroot/etc/eluvixos/release-signing.d" ]]; then
  mkdir -p "${OVL}/etc/eluvixos/release-signing.d"
  for _keyring_pub in "${REPO_ROOT}"/packaging/iso/config/includes.chroot/etc/eluvixos/release-signing.d/*.pub; do
    [[ -f "$_keyring_pub" ]] || continue
    cp "$_keyring_pub" "${OVL}/etc/eluvixos/release-signing.d/"
    chmod 644 "${OVL}/etc/eluvixos/release-signing.d/$(basename "$_keyring_pub")"
  done
fi
# axonwall-config and axonwall-opshell stay off the vault and edge
# images: the vault ships no operator shell or config TUI (minimal
# payload), and edge ships axonwalld only. Every other edition takes
# them, as on main.
if [[ "${EDITION}" != "vault" ]] && [[ "${EDITION}" != "edge" ]]; then
  if [[ -f "${REPO_ROOT}/packaging/iso/config/includes.chroot/usr/local/bin/axonwall-config" ]]; then
    cp "${REPO_ROOT}/packaging/iso/config/includes.chroot/usr/local/bin/axonwall-config" "${OVL}/usr/local/bin/"
  fi
  if [[ -f "${REPO_ROOT}/packaging/iso/config/includes.chroot/usr/local/bin/axonwall-opshell" ]]; then
    cp "${REPO_ROOT}/packaging/iso/config/includes.chroot/usr/local/bin/axonwall-opshell" "${OVL}/usr/local/bin/"
  fi
fi
chmod +x "${OVL}/usr/local/bin/axonwall"*

if [[ "${EDITION}" == "vault" ]]; then
  # Vault tooling: the shared Phase 1 tools, the Alpine firstboot
  # script, and the OpenRC services (from packaging/vault, the same
  # directory the Debian flavor installs its systemd units from).
  cp "${REPO_ROOT}/packaging/vault/axonwall-vault-provision" "${OVL}/usr/local/bin/"
  cp "${REPO_ROOT}/packaging/vault/axonwall-vault-status" "${OVL}/usr/local/bin/"
  cp "${REPO_ROOT}/packaging/vault/axonwall-vault-firstboot-alpine" "${OVL}/usr/local/bin/"
  cp "${REPO_ROOT}/packaging/vault/openrc/seaweedfs" "${OVL}/etc/init.d/seaweedfs"
  cp "${REPO_ROOT}/packaging/vault/openrc/axonwall-vault-firstboot" "${OVL}/etc/init.d/"
  cp "${REPO_ROOT}/packaging/vault/openrc/axonwall-vault-provision" "${OVL}/etc/init.d/"
  chmod +x "${OVL}/usr/local/bin/axonwall-vault"* \
           "${OVL}/etc/init.d/seaweedfs" "${OVL}/etc/init.d/axonwall-vault"*
fi

# Version stamp
VERSION="$(cat "${REPO_ROOT}/VERSION" 2>/dev/null | tr -d '[:space:]' || true)"
if [ -z "$VERSION" ]; then
  VERSION="$(grep -m1 '"version"' "${REPO_ROOT}/package.json" 2>/dev/null | sed -E 's/.*"version": *"([^"]+)".*/\1/' || true)"
fi
if [ -z "$VERSION" ]; then
  echo "[-] ERROR: cannot determine release version (VERSION file and package.json both missing or unreadable); refusing to stamp a hardcoded fallback version." >&2
  exit 1
fi
echo "${VERSION}" > "${OVL}/etc/eluvixos/version"
AXONWALL_VERSION="$(tr -d 'v[:space:]' < "${REPO_ROOT}/AXONWALL_UKI_VERSION" 2>/dev/null || true)"
if [ -z "$AXONWALL_VERSION" ]; then
  echo "[-] ERROR: cannot determine Axonwall Edge UKI release version (AXONWALL_UKI_VERSION missing or empty)." >&2
  exit 1
fi
printf '%s\n' "${AXONWALL_VERSION}" > "${OVL}/etc/eluvixos/uki-version"

if [[ "${EDITION}" == "vault" ]]; then
  # SeaweedFS, pinned + sha256-verified (the same pin as the Debian
  # flavor in build-iso.sh — bump both together, and re-run the
  # Phase 0 battery on a version change).
  WEED_VERSION="4.48"
  WEED_SHA256="4a7d108384d044d95212d1342cdda9533fa55842c1c9b41f606ca3c8a9561124"
  echo "[+] Fetching SeaweedFS v${WEED_VERSION} for vault overlay..."
  curl -fsSL -o "${WORK_DIR}/seaweedfs.tar.gz" "https://github.com/seaweedfs/seaweedfs/releases/download/${WEED_VERSION}/linux_amd64.tar.gz"
  echo "${WEED_SHA256}  ${WORK_DIR}/seaweedfs.tar.gz" | sha256sum -c -
  tar -xzf "${WORK_DIR}/seaweedfs.tar.gz" -C "${WORK_DIR}" weed
  install -m 0755 "${WORK_DIR}/weed" "${OVL}/usr/sbin/weed"
  rm -f "${WORK_DIR}/seaweedfs.tar.gz" "${WORK_DIR}/weed"
fi

if [[ "${EDITION}" != "vault" ]]; then
# Payload for every edition except the vault (which ships no firewall
# payload at all). Each piece below is gated on the editions that
# need it; edge takes only the axonwalld binary.
# Copy compiled Go daemons (axonwalld, axonwall-console, axonwall-satellite)
# Core payloads are fail-closed, mirroring the console-binary guard in
# build-iso.sh: an image built without its daemon, UI, or controller
# boots "successfully" and is only discovered broken at service start.
if [[ "${EDITION}" == "axonwall" || "${EDITION}" == "edge" || "${EDITION}" == "minimal" ]]; then
  if [[ -f "${REPO_ROOT}/apps/eluvixd/bin/axonwalld" ]]; then
    cp "${REPO_ROOT}/apps/eluvixd/bin/axonwalld" "${OVL}/usr/sbin/axonwalld"
    strip "${OVL}/usr/sbin/axonwalld" 2>/dev/null || true
    chmod +x "${OVL}/usr/sbin/axonwalld"
  else
    echo "[!] ERROR: apps/eluvixd/bin/axonwalld is missing; cannot build Alpine ISO without the daemon." >&2
    exit 1
  fi
fi

if [[ "${EDITION}" != "edge" ]]; then
if [[ -f "${REPO_ROOT}/apps/eluvixos-console/bin/axonwall-console" ]]; then
  cp "${REPO_ROOT}/apps/eluvixos-console/bin/axonwall-console" "${OVL}/usr/sbin/axonwall-console"
  strip "${OVL}/usr/sbin/axonwall-console" 2>/dev/null || true
  chmod +x "${OVL}/usr/sbin/axonwall-console"
else
  echo "[!] ERROR: apps/eluvixos-console/bin/axonwall-console is missing; cannot build Alpine ISO without the console TUI." >&2
  exit 1
fi
fi # EDITION != edge: edge ships no console TUI binary

if [[ "${EDITION}" != "edge" ]]; then
# AXONWALL_VERSION is loaded from AXONWALL_UKI_VERSION above; bump SHA-256 pin in lockstep.
AXONWALL_AMD64_SHA256="08624c5ea9640b901ee18da2648eb274f276f62dee84fdbb7c459d40c090b300"
if [[ "${EDITION}" != "minimal" ]]; then
  if [[ -f "${REPO_ROOT}/apps/axonwall-satellite/bin/axonwall-satellite-amd64" ]]; then
    cp "${REPO_ROOT}/apps/axonwall-satellite/bin/axonwall-satellite-amd64" "${OVL}/usr/sbin/axonwall-satellite"
  elif [[ ! -f "${OVL}/usr/sbin/axonwall-satellite" ]]; then
    echo "[+] Downloading Axonwall v${AXONWALL_VERSION} satellite binary..."
    curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 -o "${OVL}/usr/sbin/axonwall-satellite" "https://github.com/axonwall/axonwall/releases/download/v${AXONWALL_VERSION}/axonwall-linux-amd64"
    echo "${AXONWALL_AMD64_SHA256}  ${OVL}/usr/sbin/axonwall-satellite" | sha256sum -c -
  fi
  strip "${OVL}/usr/sbin/axonwall-satellite" 2>/dev/null || true
  chmod +x "${OVL}/usr/sbin/axonwall-satellite"
  if [[ "${EDITION}" == "axonwall" ]]; then
    ln -sf /usr/sbin/axonwall-satellite "${OVL}/usr/share/eluvixos/satellites/axonwall-satellite-amd64"
  else
    rmdir "${OVL}/usr/share/eluvixos/satellites" 2>/dev/null || true
  fi
else
  rmdir "${OVL}/usr/share/eluvixos/satellites" 2>/dev/null || true
fi
fi # EDITION != edge: edge ships no satellite binary

# Myelin pure-Go disk provisioner, partitioner & Day-2 lifecycle engine (pinned v0.3.0)
MYELIN_VERSION="0.3.0"
MYELIN_SHA256="62eda0dd148cc1058952d5af1733703767b75dd3ddf260573fdb1c59527cfdd8"
mkdir -p "${OVL}/usr/sbin" "${OVL}/etc/eluvixos/myelin"
if [[ ! -f "${OVL}/usr/sbin/myelin" ]]; then
  echo "[+] Downloading Myelin v${MYELIN_VERSION} binary..."
  curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 -o "${OVL}/usr/sbin/myelin" "https://github.com/axonwall/myelin/releases/download/v${MYELIN_VERSION}/myelin-linux-amd64"
  echo "${MYELIN_SHA256}  ${OVL}/usr/sbin/myelin" | sha256sum -c -
  chmod 755 "${OVL}/usr/sbin/myelin"
fi
if [[ -d "${REPO_ROOT}/packaging/myelin" ]]; then
  cp "${REPO_ROOT}/packaging/myelin/"*.manifest.yaml "${OVL}/etc/eluvixos/myelin/" 2>/dev/null || true
  chmod 0644 "${OVL}/etc/eluvixos/myelin/"*.manifest.yaml 2>/dev/null || true
fi

# write_core_k3s_bundled_json writes the bundled.json verification
# record next to the pre-staged plugin binaries, in exactly the
# format axonwalld's installBundledBinaries writes (relative path +
# sha256 of the bytes on disk + manifest entry + kind), so the
# daemon's verifyBundledBinaries passes on the staged tree without
# a re-download. $1 = plugin dir. It records whichever of bin/k3s
# and bin/k9s are staged and executable, and fails the build when
# neither is — a plugin dir with no binaries must never ship a
# record blessing an empty tree. Defined here, outside the
# edition branches, because the k9s block below calls it for both
# editions. Note the axonwall edition stages k9s only (k3s is
# k3s-storage-only here, as before this move), so its record lists
# just bin/k9s and the daemon downloads k3s on first core-k3s
# install/reconfigure.
write_core_k3s_bundled_json() {
  local _dir="$1"
  local _k3s_src_sum="${2:-${K3S_SHA256:-}}"
  local _k9s_src_sum="${3:-${K9S_SHA256:-}}"
  local _k3s_sum="" _k9s_sum="" _n=0
  if [[ -x "${_dir}/bin/k3s" ]]; then
    _k3s_sum="$(sha256sum "${_dir}/bin/k3s" | awk '{print $1}')"
    _k3s_src_sum="${_k3s_src_sum:-${_k3s_sum}}"
    _n=$((_n + 1))
  fi
  if [[ -x "${_dir}/bin/k9s" ]]; then
    _k9s_sum="$(sha256sum "${_dir}/bin/k9s" | awk '{print $1}')"
    if [[ -z "${_k9s_src_sum}" ]]; then
      echo "[!] ERROR: core-k3s plugin dir ${_dir} stages bin/k9s without pinned archive checksum K9S_SHA256." >&2
      return 1
    fi
    _n=$((_n + 1))
  fi
  if [[ "${_n}" -eq 0 ]]; then
    echo "[!] ERROR: core-k3s plugin dir ${_dir} has no staged binaries; cannot write bundled.json." >&2
    return 1
  fi
  {
    printf '{\n  "pluginId": "core-k3s",\n  "sources": {\n'
    if [[ -n "${_k3s_sum}" ]]; then
      printf '    "k3s": "%s"' "${_k3s_src_sum}"
      if [[ -n "${_k9s_sum}" ]]; then printf ',\n'; fi
    fi
    if [[ -n "${_k9s_sum}" ]]; then
      printf '    "k9s": "%s"' "${_k9s_src_sum}"
    fi
    printf '\n  },\n  "files": [\n'
    if [[ -n "${_k3s_sum}" ]]; then
      printf '    {\n      "path": "bin/k3s",\n      "sha256": "%s",\n      "entry": "k3s",\n      "kind": "binary"\n    }' "${_k3s_sum}"
      if [[ -n "${_k9s_sum}" ]]; then printf ',\n'; fi
    fi
    if [[ -n "${_k9s_sum}" ]]; then
      printf '    {\n      "path": "bin/k9s",\n      "sha256": "%s",\n      "entry": "k9s",\n      "kind": "archive"\n    }' "${_k9s_sum}"
    fi
    printf '\n  ]\n}\n'
  } > "${_dir}/bundled.json"
  chmod 0644 "${_dir}/bundled.json"
}

if [[ "${EDITION}" == "k3s-storage" ]]; then
  DEFAULT_K3S_VERSION="v1.32.3+k3s1"
  DEFAULT_K3S_SHA256="b19216803650b567bf980888dec39035edaf664339c55bc4462f7a003edbef83"
  if [[ -n "${K3S_VERSION:-}" && "${K3S_VERSION}" != "${DEFAULT_K3S_VERSION}" && -z "${K3S_SHA256:-}" ]]; then
    echo "[!] ERROR: K3S_VERSION overridden to '${K3S_VERSION}' without explicit K3S_SHA256; refusing TOFU checksum fetch." >&2
    exit 1
  fi
  K3S_VERSION="${K3S_VERSION:-${DEFAULT_K3S_VERSION}}"
  K3S_SHA256="${K3S_SHA256:-${DEFAULT_K3S_SHA256}}"
  if [[ ! "${K3S_SHA256}" =~ ^[0-9a-fA-F]{64}$ ]]; then
    echo "[!] ERROR: Invalid K3S_SHA256 '${K3S_SHA256}' (expected 64-character hex SHA-256)." >&2
    exit 1
  fi
  K3S_URL_VERSION="${K3S_VERSION//+/%2B}"
  echo "[+] Fetching K3s ${K3S_VERSION} for Alpine k3s-storage overlay..."
  mkdir -p "${OVL}/var/lib/eluvixos/core-k3s/bin"
  K3S_TMP="$(mktemp "${WORK_DIR}/k3s.XXXXXX")"
  curl -fsSL --proto '=https' --tlsv1.2 -o "${K3S_TMP}" "https://github.com/k3s-io/k3s/releases/download/${K3S_URL_VERSION}/k3s"
  echo "${K3S_SHA256}  ${K3S_TMP}" | sha256sum -c -
  chmod 0755 "${K3S_TMP}"
  mv -f "${K3S_TMP}" "${OVL}/var/lib/eluvixos/core-k3s/bin/k3s"
  # k3s multicall symlinks in the plugin bin dir (kubectl, crictl,
  # ctr -> k3s). The daemon recreates them on core-k3s reconfigure
  # if they are ever deleted; nothing is linked into /usr/local/bin.
  ln -sf k3s "${OVL}/var/lib/eluvixos/core-k3s/bin/kubectl"
  ln -sf k3s "${OVL}/var/lib/eluvixos/core-k3s/bin/crictl"
  ln -sf k3s "${OVL}/var/lib/eluvixos/core-k3s/bin/ctr"
elif [[ "${EDITION}" == "axonwall" ]]; then
  HEADSCALE_VERSION="0.29.4"
  HEADSCALE_SHA256="212ed0a884c0d3541e094c4bebbe94397df6f4e01bd3d7f059c520cb55e0d757"
  HEADSCALE_TMP="$(mktemp "${WORK_DIR}/headscale.XXXXXX")"
  if [[ -f "${REPO_ROOT}/packaging/iso/config/includes.chroot/usr/sbin/headscale" ]]; then
    cp "${REPO_ROOT}/packaging/iso/config/includes.chroot/usr/sbin/headscale" "${HEADSCALE_TMP}"
    echo "${HEADSCALE_SHA256}  ${HEADSCALE_TMP}" | sha256sum -c -
  else
    echo "[+] Fetching Headscale v${HEADSCALE_VERSION} for Alpine overlay..."
    curl -fsSL --proto '=https' --tlsv1.2 -o "${HEADSCALE_TMP}" "https://github.com/juanfont/headscale/releases/download/v${HEADSCALE_VERSION}/headscale_${HEADSCALE_VERSION}_linux_amd64"
    echo "${HEADSCALE_SHA256}  ${HEADSCALE_TMP}" | sha256sum -c -
  fi
  strip "${HEADSCALE_TMP}" 2>/dev/null || true
  # headscale serves as the dedicated axonwall-headscale user, so the
  # binary must be world-executable: chmod 0755 prevents restrictive umask
  # from locking supervise-daemon out.
  chmod 0755 "${HEADSCALE_TMP}"
  mv -f "${HEADSCALE_TMP}" "${OVL}/usr/sbin/headscale"
fi

# Bundle statically-linked K9s v0.51.0 binary in k3s-storage Alpine edition
# Staged into the core-k3s plugin dir; standard axonwall downloads k3s/k9s on demand when core-k3s is activated.
if [[ "${EDITION}" == "k3s-storage" ]]; then
  K9S_VERSION="0.51.0"
  K9S_SHA256="c3752ad51a5a4015a113819c4eeb6e55a4d0e4b8e652494797532f6fc8161dd7"
  mkdir -p "${OVL}/var/lib/eluvixos/core-k3s/bin"
  echo "[+] Fetching K9s v${K9S_VERSION} for Alpine overlay..."
  K9S_TAR="$(mktemp "${WORK_DIR}/k9s.XXXXXX")"
  curl -fsSL --proto '=https' --tlsv1.2 -o "${K9S_TAR}" "https://github.com/derailed/k9s/releases/download/v${K9S_VERSION}/k9s_Linux_amd64.tar.gz"
  echo "${K9S_SHA256}  ${K9S_TAR}" | sha256sum -c -
  tar -xzf "${K9S_TAR}" -C "${OVL}/var/lib/eluvixos/core-k3s/bin/" k9s
  chmod 0755 "${OVL}/var/lib/eluvixos/core-k3s/bin/k9s"
  rm -f "${K9S_TAR}"
  # Verification record for the staged tree (see the helper above;
  # on the axonwall edition this lists bin/k9s only — k3s is not
  # staged there and the daemon downloads it on first core-k3s
  # install/reconfigure).
  write_core_k3s_bundled_json "${OVL}/var/lib/eluvixos/core-k3s" "${K3S_SHA256:-}" "${K9S_SHA256:-}"
fi

# ZFSBootMenu is ZFS-specific; edge has no ZFS, so the whole UKI
# fetch/theming block is skipped for edge.
if [[ "${EDITION}" != "edge" ]]; then
# Fetch ZFSBootMenu v3.1.0 Unified Kernel Image (UKI) for Root-on-ZFS installations
ZBM_VERSION="3.1.0"
ZBM_KVER="linux6.12"
ZBM_SHA256="131d55c7b385df8cd319d267b6aa15d97f8c32c94f5149bd906556715fadf4e7"
ZBM_CACHE="${REPO_ROOT}/packaging/iso/build/cache/zfsbootmenu-release-x86_64-v${ZBM_VERSION}-${ZBM_KVER}.EFI"
mkdir -p "${OVL}/usr/lib/zfsbootmenu" "${OVL}/usr/lib/eluvixos" "${OVL}/etc/zfsbootmenu/hooks/early-setup.d" "${OVL}/etc/zfsbootmenu/hooks/setup.d" "${OVL}/etc/zfsbootmenu/dracut.conf.d"
RAW_ZBM="${WORK_DIR}/zbm-raw-${ZBM_VERSION}.efi"
LOCAL_ZBM="${REPO_ROOT}/packaging/iso/config/includes.chroot/usr/lib/zfsbootmenu/vmlinuz.efi"
if [[ -f "${ZBM_CACHE}" ]]; then
  echo "${ZBM_SHA256}  ${ZBM_CACHE}" | sha256sum -c -
  cp -f "${ZBM_CACHE}" "$RAW_ZBM"
elif [[ -f "${LOCAL_ZBM}" ]]; then
  cp -f "${LOCAL_ZBM}" "$RAW_ZBM"
  if echo "${ZBM_SHA256}  $RAW_ZBM" | sha256sum -c - >/dev/null 2>&1; then
    echo "[+] Verified local ZFSBootMenu UKI matches ZBM_SHA256"
  else
    echo "[i] Local ${LOCAL_ZBM} does not match upstream ZBM_SHA256 (e.g. themed); fetching verified upstream ZFSBootMenu..."
    rm -f "$RAW_ZBM"
    curl -fsSL --proto '=https' --tlsv1.2 -o "$RAW_ZBM" "https://github.com/zbm-dev/zfsbootmenu/releases/download/v${ZBM_VERSION}/zfsbootmenu-release-x86_64-v${ZBM_VERSION}-${ZBM_KVER}.EFI"
    echo "${ZBM_SHA256}  $RAW_ZBM" | sha256sum -c -
  fi
else
  echo "[+] Fetching ZFSBootMenu v${ZBM_VERSION} (${ZBM_KVER}) UKI for Alpine overlay..."
  curl -fsSL --proto '=https' --tlsv1.2 -o "$RAW_ZBM" "https://github.com/zbm-dev/zfsbootmenu/releases/download/v${ZBM_VERSION}/zfsbootmenu-release-x86_64-v${ZBM_VERSION}-${ZBM_KVER}.EFI"
  echo "${ZBM_SHA256}  $RAW_ZBM" | sha256sum -c -
fi

if [[ ! -f "${OVL}/usr/lib/zfsbootmenu/vmlinuz.efi" && -f "$RAW_ZBM" ]]; then
  if command -v python3 &>/dev/null && command -v objcopy &>/dev/null && [[ -f "${REPO_ROOT}/packaging/iso/branding/theme-zbm-uki.py" && -f "${REPO_ROOT}/packaging/iso/branding/splash.bmp" ]]; then
    echo "[+] Theming ZFSBootMenu UKI for Alpine overlay..."
    python3 "${REPO_ROOT}/packaging/iso/branding/theme-zbm-uki.py" \
      "$RAW_ZBM" \
      -o "${OVL}/usr/lib/zfsbootmenu/vmlinuz.efi" \
      -s "${REPO_ROOT}/packaging/iso/branding/splash.bmp" \
      --hooks-dir "${REPO_ROOT}/packaging/iso/config/includes.chroot/etc/zfsbootmenu/hooks"
  else
    cp -f "$RAW_ZBM" "${OVL}/usr/lib/zfsbootmenu/vmlinuz.efi"
  fi
  rm -f "$RAW_ZBM"
fi
chmod 0644 "${OVL}/usr/lib/zfsbootmenu/vmlinuz.efi"

if [[ -f "${REPO_ROOT}/packaging/iso/branding/theme-zbm-uki.py" ]]; then
  cp -f "${REPO_ROOT}/packaging/iso/branding/theme-zbm-uki.py" "${OVL}/usr/lib/eluvixos/theme-zbm-uki.py"
  chmod +x "${OVL}/usr/lib/eluvixos/theme-zbm-uki.py"
fi
if [[ -f "${REPO_ROOT}/packaging/iso/config/includes.chroot/usr/local/bin/axonwall-zbm-theme" ]]; then
  cp -f "${REPO_ROOT}/packaging/iso/config/includes.chroot/usr/local/bin/axonwall-zbm-theme" "${OVL}/usr/local/bin/axonwall-zbm-theme"
  chmod +x "${OVL}/usr/local/bin/axonwall-zbm-theme"
  ln -sf axonwall-zbm-theme "${OVL}/usr/local/bin/generate-zbm"
  ln -sf axonwall-zbm-theme "${OVL}/usr/local/bin/zbm-kcl"
fi

# Create eluvix* brand-primary symlinks for all binaries staged in this Alpine edition
[[ -f "${OVL}/usr/sbin/axonwalld" ]] && ln -sf axonwalld "${OVL}/usr/sbin/eluvixd"
[[ -f "${OVL}/usr/sbin/axonwall-console" ]] && ln -sf axonwall-console "${OVL}/usr/sbin/eluvixos-console"
[[ -f "${OVL}/usr/sbin/axonwall-satellite" ]] && ln -sf axonwall-satellite "${OVL}/usr/sbin/eluvixos-satellite"
[[ -f "${OVL}/usr/local/bin/axonwallctl" ]] && ln -sf axonwallctl "${OVL}/usr/local/bin/eluvixctl"
for _ovl_bin in "${OVL}/usr/local/bin/"axonwall-*; do
  [[ -f "${_ovl_bin}" && ! -L "${_ovl_bin}" ]] || continue
  _bn="$(basename "${_ovl_bin}")"
  ln -sf "${_bn}" "${OVL}/usr/local/bin/eluvixos-${_bn#axonwall-}"
done
if [[ -f "${REPO_ROOT}/packaging/iso/config/includes.chroot/etc/zfsbootmenu/splash.bmp" ]]; then
  cp -f "${REPO_ROOT}/packaging/iso/config/includes.chroot/etc/zfsbootmenu/splash.bmp" "${OVL}/etc/zfsbootmenu/splash.bmp"
fi
if [[ -f "${REPO_ROOT}/packaging/iso/config/includes.chroot/etc/zfsbootmenu/config.yaml" ]]; then
  cp -f "${REPO_ROOT}/packaging/iso/config/includes.chroot/etc/zfsbootmenu/config.yaml" "${OVL}/etc/zfsbootmenu/config.yaml"
fi
if [[ -f "${REPO_ROOT}/packaging/iso/config/includes.chroot/etc/zfsbootmenu/dracut.conf.d/colors.conf" ]]; then
  cp -f "${REPO_ROOT}/packaging/iso/config/includes.chroot/etc/zfsbootmenu/dracut.conf.d/colors.conf" "${OVL}/etc/zfsbootmenu/dracut.conf.d/colors.conf"
fi
if [[ -f "${REPO_ROOT}/packaging/iso/config/includes.chroot/etc/zfsbootmenu/hooks/early-setup.d/15-axonwall-theme.sh" ]]; then
  cp -f "${REPO_ROOT}/packaging/iso/config/includes.chroot/etc/zfsbootmenu/hooks/early-setup.d/15-axonwall-theme.sh" "${OVL}/etc/zfsbootmenu/hooks/early-setup.d/15-axonwall-theme.sh"
  cp -f "${REPO_ROOT}/packaging/iso/config/includes.chroot/etc/zfsbootmenu/hooks/early-setup.d/15-axonwall-theme.sh" "${OVL}/etc/zfsbootmenu/hooks/early-setup.d/90-axonwall-theme.sh"
  chmod 0755 "${OVL}/etc/zfsbootmenu/hooks/early-setup.d/15-axonwall-theme.sh" "${OVL}/etc/zfsbootmenu/hooks/early-setup.d/90-axonwall-theme.sh"
fi
if [[ -f "${REPO_ROOT}/packaging/iso/config/includes.chroot/etc/zfsbootmenu/hooks/setup.d/20-axonwall-watchdog.sh" ]]; then
  cp -f "${REPO_ROOT}/packaging/iso/config/includes.chroot/etc/zfsbootmenu/hooks/setup.d/20-axonwall-watchdog.sh" "${OVL}/etc/zfsbootmenu/hooks/setup.d/20-axonwall-watchdog.sh"
  chmod 0755 "${OVL}/etc/zfsbootmenu/hooks/setup.d/20-axonwall-watchdog.sh"
fi
fi # EDITION != edge: ZFSBootMenu is ZFS-specific

# Copy Next.js standalone UI & Controller (axonwall & minimal editions)
if [[ "${EDITION}" == "axonwall" || "${EDITION}" == "minimal" ]]; then
  if [[ -d "${REPO_ROOT}/apps/eluvixos/.next/standalone" ]]; then
    cp -a "${REPO_ROOT}/apps/eluvixos/.next/standalone/"* "${OVL}/opt/eluvixos/"
    # Strip build-only dependencies and unused glibc native binaries from standalone bundle
    rm -rf \
      "${OVL}/opt/eluvixos/node_modules/.pnpm/"@img+sharp* \
      "${OVL}/opt/eluvixos/node_modules/.pnpm/"sharp* \
      "${OVL}/opt/eluvixos/node_modules/.pnpm/"typescript* \
      "${OVL}/opt/eluvixos/node_modules/.pnpm/"caniuse-lite* \
      "${OVL}/opt/eluvixos/node_modules/.pnpm/"postcss* \
      "${OVL}/opt/eluvixos/node_modules/.pnpm/"next*/node_modules/next/dist/compiled/@vercel/og \
      "${OVL}/opt/eluvixos/node_modules/.pnpm/"next*/node_modules/next/dist/compiled/webpack \
      2>/dev/null || true
    find "${OVL}/opt/eluvixos" \( -name "*.map" -o -name "*.d.ts" -o -name "*.md" -o -name "LICENSE*" \) -delete 2>/dev/null || true
    # Next's production server loads dist/next-devtools/server/shared.js at
    # startup (via dist/server/patch-error-inspect.js), and in Next.js 16
    # shared.js requires dist/shared/lib/errors/code-frame.js (moved from
    # dist/compiled/babel/code-frame.js in Next 15). Fail the build if any of
    # these runtime files are missing from the payload.
    for next_dir in "${OVL}/opt/eluvixos/node_modules/.pnpm/"next*/node_modules/next; do
      for req in dist/next-devtools/server/shared.js dist/server/patch-error-inspect.js dist/shared/lib/errors/code-frame.js; do
        if [[ ! -f "${next_dir}/${req}" ]]; then
          echo "[!] ERROR: Next.js runtime file missing from UI payload: ${next_dir}/${req}" >&2
          exit 1
        fi
      done
    done
    mkdir -p "${OVL}/opt/eluvixos/apps/eluvixos/.next" "${OVL}/opt/eluvixos/.next"
    if [[ -d "${REPO_ROOT}/apps/eluvixos/.next/static" ]]; then
      cp -a "${REPO_ROOT}/apps/eluvixos/.next/static" "${OVL}/opt/eluvixos/apps/eluvixos/.next/"
    fi
    if [[ -d "${REPO_ROOT}/apps/eluvixos/public" ]]; then
      cp -a "${REPO_ROOT}/apps/eluvixos/public" "${OVL}/opt/eluvixos/apps/eluvixos/"
    fi
  else
    echo "[!] ERROR: apps/eluvixos/.next/standalone is missing (run the Next.js production build first); cannot build Alpine ISO without the web console." >&2
    exit 1
  fi

  if [[ -f "${REPO_ROOT}/apps/eluvixos-controller/dist/index.js" ]]; then
    cp "${REPO_ROOT}/apps/eluvixos-controller/dist/index.js" "${OVL}/opt/eluvixos/apps/eluvixos-controller/dist/"
    cp "${REPO_ROOT}/apps/eluvixos-controller/package.json" "${OVL}/opt/eluvixos/apps/eluvixos-controller/"
  else
    echo "[!] ERROR: apps/eluvixos-controller/dist/index.js is missing (run the controller build first); cannot build Alpine ISO without the controller." >&2
    exit 1
  fi
  for _cdist in axonwallctl.js axonwall-mcp.js axonwall-tui.js eluvixctl.js eluvixos-mcp.js eluvixos-tui.js headscale.js; do
    if [[ -f "${REPO_ROOT}/apps/eluvixos-controller/dist/${_cdist}" ]]; then
      cp "${REPO_ROOT}/apps/eluvixos-controller/dist/${_cdist}" "${OVL}/opt/eluvixos/apps/eluvixos-controller/dist/"
    fi
  done
fi
fi # EDITION != vault payload (daemons, headscale, UI, controller)

# Configure OpenRC runlevel symlinks
# modloop is required on this diskless image: it mounts the modloop squashfs
# and links /lib/modules into the live system. Stock Alpine adds it via the
# initramfs default runlevel set, but a hand-pinned apkovl like this one
# suppresses those defaults. Without it no kernel module can load after the
# initramfs stage -- notably af_packet, so every DHCPv4 client (dhcpcd and
# udhcpc alike) fails with "socket(AF_PACKET): Address family not supported
# by protocol" and the live system never gets an IPv4 lease.
if [[ "${EDITION}" == "vault" ]]; then
  for svc in devfs dmesg mdev hwdrivers modloop; do
    ln -sf "/etc/init.d/${svc}" "${OVL}/etc/runlevels/sysinit/${svc}"
  done
  for svc in axonwall-network-setup modules sysctl hostname bootmisc syslog networking; do
    ln -sf "/etc/init.d/${svc}" "${OVL}/etc/runlevels/boot/${svc}"
  done
  for svc in chronyd crond sshd nftables axonwall-vault-firstboot seaweedfs axonwall-vault-provision local; do
    ln -sf "/etc/init.d/${svc}" "${OVL}/etc/runlevels/default/${svc}"
  done
elif [[ "${EDITION}" == "k3s-storage" ]]; then
  for svc in devfs dmesg mdev hwdrivers modloop cgroups; do
    ln -sf "/etc/init.d/${svc}" "${OVL}/etc/runlevels/sysinit/${svc}"
  done
  for svc in axonwall-network-setup modules sysctl hostname bootmisc syslog networking zfs-import zfs-mount; do
    ln -sf "/etc/init.d/${svc}" "${OVL}/etc/runlevels/boot/${svc}"
  done
  for svc in chronyd crond sshd nftables axonwall-firstboot k3s k3s-agent axonwall-k3s-verify local; do
    ln -sf "/etc/init.d/${svc}" "${OVL}/etc/runlevels/default/${svc}"
  done
elif [[ "${EDITION}" == "minimal" ]]; then
  for svc in devfs dmesg mdev hwdrivers modloop; do
    ln -sf "/etc/init.d/${svc}" "${OVL}/etc/runlevels/sysinit/${svc}"
  done
  for svc in axonwall-network-setup modules sysctl hostname bootmisc syslog networking zfs-import zfs-mount; do
    ln -sf "/etc/init.d/${svc}" "${OVL}/etc/runlevels/boot/${svc}"
  done
  for svc in chronyd crond sshd axonwall-firstboot axonwalld axonwall-controller axonwall-ui local; do
    ln -sf "/etc/init.d/${svc}" "${OVL}/etc/runlevels/default/${svc}"
  done
elif [[ "${EDITION}" == "edge" ]]; then
  # Edge: the daemon plus the standard firstboot; axonwalld owns
  # nftables, so no nftables service, and no headscale/controller/
  # ui/k3s/seaweedfs.
  for svc in devfs dmesg mdev hwdrivers modloop; do
    ln -sf "/etc/init.d/${svc}" "${OVL}/etc/runlevels/sysinit/${svc}"
  done
  for svc in axonwall-network-setup modules sysctl hostname bootmisc syslog networking; do
    ln -sf "/etc/init.d/${svc}" "${OVL}/etc/runlevels/boot/${svc}"
  done
  for svc in chronyd crond sshd axonwall-firstboot axonwalld local; do
    ln -sf "/etc/init.d/${svc}" "${OVL}/etc/runlevels/default/${svc}"
  done
else
  for svc in devfs dmesg mdev hwdrivers modloop; do
    ln -sf "/etc/init.d/${svc}" "${OVL}/etc/runlevels/sysinit/${svc}"
  done
  for svc in axonwall-network-setup modules sysctl hostname bootmisc syslog networking; do
    ln -sf "/etc/init.d/${svc}" "${OVL}/etc/runlevels/boot/${svc}"
  done
  for svc in chronyd crond sshd axonwall-firstboot axonwalld axonwall-controller axonwall-ui local; do
    ln -sf "/etc/init.d/${svc}" "${OVL}/etc/runlevels/default/${svc}"
  done
fi
for svc in mount-ro killprocs savecache; do
  ln -sf "/etc/init.d/${svc}" "${OVL}/etc/runlevels/shutdown/${svc}"
done

# Normalize directory modes across the assembled overlay before packing:
# every directory must stay traversable by the unprivileged service users
# (ldap, the axonwall-api group members, ...). Payload copied with cp -a
# otherwise carries whatever modes the build host produced, which is how
# /var, /var/lib and /usr/lib shipped as 0770 in the v0.11.13 build.
# /root and the secrets tree keep their restrictive modes and are
# re-asserted explicitly after the sweep.
find "${OVL}" -type d \
  ! -path "${OVL}/root" ! -path "${OVL}/root/*" \
  ! -path "${OVL}/var/lib/eluvixos/secrets" ! -path "${OVL}/var/lib/eluvixos/secrets/*" \
  -exec chmod a+rx {} +
chmod 0700 "${OVL}/root"
# Re-assert the restrictive modes on the secrets tree — but only where
# it exists. The vault flavor deliberately drops the whole tree above
# (no LDAP/HA state on the vault), so an unconditional chmod here
# failed the vault Alpine build; the firewall firstboot re-creates and
# re-asserts these dirs at runtime on flavors that have them.
for _secrets_dir in \
  "${OVL}/var/lib/eluvixos/secrets" \
  "${OVL}/var/lib/eluvixos/secrets/ldap" \
  "${OVL}/var/lib/eluvixos/secrets/ha-pki"; do
  if [[ -d "${_secrets_dir}" ]]; then
    chmod 0750 "${_secrets_dir}"
  fi
done

# Stage branded splash artwork into overlay before packing apkovl
if [[ -f "${REPO_ROOT}/packaging/iso/branding/splash.png" ]]; then
  mkdir -p "${OVL}/etc/eluvixos/branding"
  cp "${REPO_ROOT}/packaging/iso/branding/splash.png" "${OVL}/etc/eluvixos/branding/splash.png"
fi

if [[ "${EDITION}" == "vault" ]]; then
  # Never let a build-host umask leak into the image (this packaging
  # once shipped /var, /var/lib and /var/log/eluvixos at 0770
  # root:root on the firewall flavor): pin the skeleton modes the
  # vault services rely on. The service additionally re-asserts its
  # data-dir ownership in start_pre. (Exact 0755 here, after the
  # a+rx sweep above, so group-write cannot survive on these dirs.)
  chmod 0755 "${OVL}/var" "${OVL}/var/lib" "${OVL}/var/log" "${OVL}/usr/lib" "${OVL}/var/lib/eluvixos"
  chmod 0750 "${OVL}/var/lib/eluvixos/vault"
fi

# Pack axonwall.apkovl.tar.gz into ISO root with maximum compression
(cd "${OVL}" && tar -cf - . | gzip -9 > "${WORK_DIR}/iso/axonwall.apkovl.tar.gz")

# 5. Update bootloader configs (SYSLINUX & GRUB EFI) with EluvixOS branding, Next-Gen TUI Installer & Live modes
STORAGE_MODULES="loop,squashfs,sd-mod,usb-storage,sr_mod,cdrom,isofs,virtio_blk,virtio_scsi,virtio_pci,nvme,ata_piix,ahci"

if [[ "${EDITION}" == "k3s-storage" ]]; then
  BOOT_MENU_TITLE="EluvixOS K3s + OpenZFS Storage Host Boot Menu (Alpine Linux)"
  BOOT_INSTALL_LABEL="^Install EluvixOS K3s + ZFS Storage Host — TUI Installer (Recommended)"
  BOOT_GRUB_INSTALL_LABEL="Install EluvixOS K3s + ZFS Storage Host — TUI Installer (Recommended)"
  BOOT_LIVE_LABEL="^Live Storage Host Mode (Evaluate K3s + OpenZFS)"
  BOOT_GRUB_LIVE_LABEL="EluvixOS K3s Storage Host Live Mode"
  EDITION_KARG="axonwall.edition=k3s-storage "
  ISO_VOL_ID="ELUVIXOS_K3S_ALP"
  ISO_APP_ID="EluvixOS Alpine K3s + ZFS Storage Host"
elif [[ "${EDITION}" == "edge" ]]; then
  # Edge has no console TUI: the install entry is the unattended /
  # cloud-init path, not a TUI installer — the label says so.
  BOOT_MENU_TITLE="Axonwall Edge Node Boot Menu (Alpine Linux)"
  BOOT_INSTALL_LABEL="^Install Axonwall Edge Node (Unattended / Cloud-Init)"
  BOOT_GRUB_INSTALL_LABEL="Install Axonwall Edge Node (Unattended / Cloud-Init)"
  BOOT_LIVE_LABEL="^Axonwall Edge Node (Live Mode)"
  BOOT_GRUB_LIVE_LABEL="Axonwall Edge Node (Live Mode)"
  EDITION_KARG="axonwall.edition=edge "
  ISO_VOL_ID="AXONWALL_EDGE"
  ISO_APP_ID="Axonwall Alpine Edge Appliance"
elif [[ "${EDITION}" == "minimal" ]]; then
  BOOT_MENU_TITLE="EluvixOS Minimal Edition Boot Menu (Alpine Linux)"
  BOOT_INSTALL_LABEL="^Install EluvixOS Minimal Edition (Reduced Attack Surface)"
  BOOT_GRUB_INSTALL_LABEL="Install EluvixOS Minimal Edition (Reduced Attack Surface)"
  BOOT_LIVE_LABEL="^Live Minimal Mode (Web UI on 192.168.1.1:2966)"
  BOOT_GRUB_LIVE_LABEL="EluvixOS Minimal Live Mode (Reduced Attack Surface)"
  EDITION_KARG="axonwall.edition=minimal "
  ISO_VOL_ID="ELUVIXOS_MIN_ALP"
  ISO_APP_ID="EluvixOS Alpine Minimal Appliance (Reduced Attack Surface)"
else
  BOOT_MENU_TITLE="EluvixOS Next-Gen Appliance Boot Menu (Alpine Linux)"
  BOOT_INSTALL_LABEL="^Install EluvixOS — Next-Gen Branded TUI Installer (Recommended)"
  BOOT_GRUB_INSTALL_LABEL="Install EluvixOS — Next-Gen Branded TUI Installer (Recommended)"
  BOOT_LIVE_LABEL="^Live Appliance Mode (Evaluate & Web UI on 192.168.1.1:2966)"
  BOOT_GRUB_LIVE_LABEL="EluvixOS Live Appliance Mode (Evaluate & Web UI)"
  EDITION_KARG=""
  ISO_VOL_ID="ELUVIXOS_ALPINE"
  ISO_APP_ID="EluvixOS Alpine Firewall & Router Appliance"
fi

mkdir -p "${WORK_DIR}/iso/boot/syslinux" "${WORK_DIR}/iso/boot/grub/themes/axonwall"
if [[ -f "${REPO_ROOT}/packaging/iso/branding/splash.png" ]]; then
  cp "${REPO_ROOT}/packaging/iso/branding/splash.png" "${WORK_DIR}/iso/boot/syslinux/splash.png"
  cp "${REPO_ROOT}/packaging/iso/branding/splash.png" "${WORK_DIR}/iso/boot/grub/splash.png"
  cp "${REPO_ROOT}/packaging/iso/branding/splash.png" "${WORK_DIR}/iso/boot/grub/themes/axonwall/splash.png"
fi
if [[ -f "${REPO_ROOT}/packaging/iso/config/bootloaders/grub-pc/live-theme/theme.txt" ]]; then
  cp "${REPO_ROOT}/packaging/iso/config/bootloaders/grub-pc/live-theme/theme.txt" "${WORK_DIR}/iso/boot/grub/themes/axonwall/theme.txt"
fi

# Fail closed if the mapped kernel/initramfs are not in the extracted
# base ISO (e.g. Alpine renames a kernel flavor): a bootloader entry
# pointing at a missing file is a BIOS-boot brick, not a warning.
for _boot_file in "vmlinuz-${ALPINE_KERNEL_FLAVOR}" "initramfs-${ALPINE_KERNEL_FLAVOR}"; do
  if [[ ! -f "${WORK_DIR}/iso/boot/${_boot_file}" ]]; then
    echo "[!] ERROR: base ISO '${ISO_FILE}' has no /boot/${_boot_file}; refusing to write bootloader entries that point at a missing kernel." >&2
    exit 1
  fi
done

if [[ "${EDITION}" == "vault" ]]; then
  # The vault overrides the edition-derived boot labels (set in the
  # EDITION block above): its menu entries name the vault, not the
  # firewall appliance. EDITION_KARG is left as set — the vault is an
  # axonwall edition, so it is empty here.
  BOOT_INSTALL_LABEL="Install EluvixOS Vault to Storage Disk"
  BOOT_GRUB_INSTALL_LABEL="Install EluvixOS Vault to Storage Disk"
  BOOT_LIVE_LABEL="EluvixOS Vault (Live Mode)"
  BOOT_GRUB_LIVE_LABEL="EluvixOS Vault (Live Mode)"
fi

cat << SYSLINUX_EOF > "${WORK_DIR}/iso/boot/syslinux/syslinux.cfg"
SERIAL 0 9600
UI vesamenu.c32
TIMEOUT 50
PROMPT 0
DEFAULT install

MENU BACKGROUND splash.png
MENU TITLE ${BOOT_MENU_TITLE}
MENU COLOR screen       37;40      #80ffffff #00000000 std
MENU COLOR border       30;44      #4010b981 #00000000 std
MENU COLOR title        1;36;44    #ff34d399 #00000000 std
MENU COLOR sel          7;37;40    #ff06101e #ff10b981 all
MENU COLOR unsel        37;44      #ffe2e8f0 #00000000 std

LABEL install
  MENU LABEL ${BOOT_INSTALL_LABEL}
  MENU DEFAULT
  KERNEL /boot/vmlinuz-${ALPINE_KERNEL_FLAVOR}
  INITRD /boot/initramfs-${ALPINE_KERNEL_FLAVOR}
  APPEND modules=${STORAGE_MODULES} ${EDITION_KARG}axonwall_install=1 quiet console=tty0 console=ttyS0,9600
SYSLINUX_EOF

if [[ "${EDITION}" == "axonwall" ]]; then
  cat << 'SYSLINUX_MINIMAL_EOF' >> "${WORK_DIR}/iso/boot/syslinux/syslinux.cfg"

LABEL install-minimal
  MENU LABEL Install EluvixOS ^Minimal Edition (Reduced Attack Surface)
  KERNEL /boot/vmlinuz-virt
  INITRD /boot/initramfs-virt
  APPEND modules=loop,squashfs,sd-mod,usb-storage,sr_mod,cdrom,isofs,virtio_blk,virtio_scsi,virtio_pci,nvme,ata_piix,ahci axonwall_edition=minimal axonwall_install=1 quiet console=tty0 console=ttyS0,9600
SYSLINUX_MINIMAL_EOF
  # R5-E-M1: no Vault menu entry on Alpine. This builder never stages
  # the SeaweedFS payload (weed binary, seaweedfs.service, vault
  # firstboot), so a Vault entry could never install a working vault;
  # Vault is offered from the Debian ISO only. The old entry was gated
  # on a weed binary nothing in this script ever stages (dead code) and
  # would silently become live if a weed binary ever landed in the
  # overlay without the rest of the payload.
  if [[ -x "${OVL}/var/lib/eluvixos/core-k3s/bin/k3s" ]]; then
    cat << 'SYSLINUX_K3S_EOF' >> "${WORK_DIR}/iso/boot/syslinux/syslinux.cfg"

LABEL install-k3s-storage
  MENU LABEL Install EluvixOS ^K3s + ZFS Storage Host (Minimal)
  KERNEL /boot/vmlinuz-virt
  INITRD /boot/initramfs-virt
  APPEND modules=loop,squashfs,sd-mod,usb-storage,sr_mod,cdrom,isofs,virtio_blk,virtio_scsi,virtio_pci,nvme,ata_piix,ahci axonwall_edition=k3s-storage axonwall_install=1 quiet console=tty0 console=ttyS0,9600
SYSLINUX_K3S_EOF
  fi
  sed -i "s|/boot/vmlinuz-virt|/boot/vmlinuz-${ALPINE_KERNEL_FLAVOR}|g; s|/boot/initramfs-virt|/boot/initramfs-${ALPINE_KERNEL_FLAVOR}|g; s|modules=loop,[^ ]*|modules=${STORAGE_MODULES}|g" "${WORK_DIR}/iso/boot/syslinux/syslinux.cfg"
fi

cat << SYSLINUX_REST_EOF >> "${WORK_DIR}/iso/boot/syslinux/syslinux.cfg"

LABEL live
  MENU LABEL ${BOOT_LIVE_LABEL}
  KERNEL /boot/vmlinuz-${ALPINE_KERNEL_FLAVOR}
  INITRD /boot/initramfs-${ALPINE_KERNEL_FLAVOR}
  APPEND modules=${STORAGE_MODULES} ${EDITION_KARG}quiet console=tty0 console=ttyS0,9600

LABEL unattended
  MENU LABEL ^Zero-Touch Unattended Install (Cloud-Init / NoCloud Seed)
  KERNEL /boot/vmlinuz-${ALPINE_KERNEL_FLAVOR}
  INITRD /boot/initramfs-${ALPINE_KERNEL_FLAVOR}
  APPEND modules=${STORAGE_MODULES} ${EDITION_KARG}axonwall.unattended=1 quiet console=tty0 console=ttyS0,9600
SYSLINUX_REST_EOF

cat << GRUB_EOF > "${WORK_DIR}/iso/boot/grub/grub.cfg"
set default=0
set timeout=5

insmod all_video
insmod gfxterm
insmod png
insmod gfxmenu
insmod serial
set gfxmode=640x480,800x600,auto

if [ -f /boot/grub/themes/axonwall/theme.txt ]; then
  set theme=/boot/grub/themes/axonwall/theme.txt
  export theme
elif [ -f /boot/grub/splash.png ]; then
  background_image /boot/grub/splash.png
fi

set color_normal=light-gray/black
set color_highlight=light-green/dark-gray
if serial --unit=0 --speed=9600 --word=8 --parity=no --stop=1; then
  terminal_input console serial
  terminal_output gfxterm serial
else
  terminal_output gfxterm
fi

menuentry "${BOOT_GRUB_INSTALL_LABEL}" {
  linux /boot/vmlinuz-${ALPINE_KERNEL_FLAVOR} modules=${STORAGE_MODULES} ${EDITION_KARG}axonwall_install=1 quiet console=tty0 console=ttyS0,9600
  initrd /boot/initramfs-${ALPINE_KERNEL_FLAVOR}
}
GRUB_EOF

if [[ "${EDITION}" == "axonwall" ]]; then
  cat << GRUB_MINIMAL_EOF >> "${WORK_DIR}/iso/boot/grub/grub.cfg"

menuentry "Install EluvixOS Minimal Edition (Reduced Attack Surface)" {
  linux /boot/vmlinuz-${ALPINE_KERNEL_FLAVOR} modules=${STORAGE_MODULES} axonwall_edition=minimal axonwall_install=1 quiet console=tty0 console=ttyS0,9600
  initrd /boot/initramfs-${ALPINE_KERNEL_FLAVOR}
}
GRUB_MINIMAL_EOF
  # R5-E-M1: no Vault menu entry on Alpine — see the syslinux note
  # above. The Alpine builder stages no SeaweedFS payload; Vault is
  # offered from the Debian ISO only.
  if [[ -x "${OVL}/var/lib/eluvixos/core-k3s/bin/k3s" ]]; then
    cat << GRUB_K3S_EOF >> "${WORK_DIR}/iso/boot/grub/grub.cfg"

menuentry "Install EluvixOS K3s + ZFS Storage Host (Minimal)" {
  linux /boot/vmlinuz-${ALPINE_KERNEL_FLAVOR} modules=${STORAGE_MODULES} axonwall_edition=k3s-storage axonwall_install=1 quiet console=tty0 console=ttyS0,9600
  initrd /boot/initramfs-${ALPINE_KERNEL_FLAVOR}
}
GRUB_K3S_EOF
  fi
fi

cat << GRUB_REST_EOF >> "${WORK_DIR}/iso/boot/grub/grub.cfg"

menuentry "${BOOT_GRUB_LIVE_LABEL}" {
  linux /boot/vmlinuz-${ALPINE_KERNEL_FLAVOR} modules=${STORAGE_MODULES} ${EDITION_KARG}quiet console=tty0 console=ttyS0,9600
  initrd /boot/initramfs-${ALPINE_KERNEL_FLAVOR}
}

menuentry "Zero-Touch Unattended Install (Cloud-Init / NoCloud Seed)" {
  linux /boot/vmlinuz-${ALPINE_KERNEL_FLAVOR} modules=${STORAGE_MODULES} ${EDITION_KARG}axonwall.unattended=1 quiet console=tty0 console=ttyS0,9600
  initrd /boot/initramfs-${ALPINE_KERNEL_FLAVOR}
}
GRUB_REST_EOF

# 6. Assemble bootable BIOS + UEFI Hybrid ISO
echo "[+] Generating hybrid BIOS/UEFI ISO image: ${ISO_NAME}..."
MBR_BIN="/usr/share/syslinux/isohdpfx.bin"
if [[ "${EDITION}" == "vault" ]]; then
  # Override the edition-derived volume/app IDs (set in the EDITION
  # block above) so the vault ISO identifies itself as the vault.
  ISO_VOL_ID="AXONWALL_VAULT"
  ISO_APP_ID="EluvixOS Alpine Vault Appliance"
fi
XORRISO_ARGS=(
  -as mkisofs
  -o "${OUTPUT_DIR}/${ISO_NAME}"
  -V "${ISO_VOL_ID}"
  -A "${ISO_APP_ID}"
  -p "EluvixOS Core Team"
  -J -R -l
)

if [[ -f "${MBR_BIN}" ]]; then
  XORRISO_ARGS+=(-isohybrid-mbr "${MBR_BIN}")
fi

if [[ -f "${WORK_DIR}/iso/boot/syslinux/isolinux.bin" ]]; then
  XORRISO_ARGS+=(
    -b boot/syslinux/isolinux.bin
    -c boot/syslinux/boot.cat
    -no-emul-boot
    -boot-load-size 4
    -boot-info-table
  )
fi

if [[ -f "${WORK_DIR}/iso/boot/grub/efi.img" ]]; then
  XORRISO_ARGS+=(
    -eltorito-alt-boot
    -e boot/grub/efi.img
    -no-emul-boot
    -isohybrid-gpt-basdat
  )
fi

XORRISO_ARGS+=("${WORK_DIR}/iso")

xorriso "${XORRISO_ARGS[@]}"

(cd "${OUTPUT_DIR}" && sha256sum "${ISO_NAME}" > "${ISO_NAME}.sha256")
ISO_SIZE="$(du -sh "${OUTPUT_DIR}/${ISO_NAME}" | awk '{print $1}')"

echo "================================================================================"
echo "[✓] Successfully built EluvixOS Alpine Appliance ISO!"
echo "    Path : ${OUTPUT_DIR}/${ISO_NAME}"
echo "    Size : ${ISO_SIZE}"
echo "    SHA256: $(cat "${OUTPUT_DIR}/${ISO_NAME}.sha256")"
echo "================================================================================"
