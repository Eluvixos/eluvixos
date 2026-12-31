#!/usr/bin/env bash
# ==============================================================================
# EluvixOS Debian 13 (Trixie) Appliance ISO Builder
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
WORK_DIR="${WORK_DIR:-${SCRIPT_DIR}/build}"
OUTPUT_DIR="${OUTPUT_DIR:-${SCRIPT_DIR}/output}"

# Audit M-09 (2026-12-14): the ISO payload must come from a dated
# snapshot.debian.org timestamp so the build is reproducible — the same
# pattern already used for the Ubuntu host deps in build-iso.yml
# (SNAP_TS=20261207T000000Z there). Override with
# AXONWALL_DEBIAN_SNAPSHOT_TIMESTAMP. The timestamp must exist on
# snapshot.debian.org (verified: 20261201T000000Z serves trixie); a bad
# timestamp fails the build closed at `apt-get update` time (set -e).
# Recorded in ${OUTPUT_DIR}/build-info.txt at the end of the build.
SNAPSHOT_TIMESTAMP="${AXONWALL_DEBIAN_SNAPSHOT_TIMESTAMP:-20261201T000000Z}"
SNAPSHOT_BASE="${AXONWALL_DEBIAN_MIRROR:-https://snapshot.debian.org/archive/debian/${SNAPSHOT_TIMESTAMP}}"
SNAPSHOT_SECURITY_BASE="${AXONWALL_DEBIAN_SECURITY_MIRROR:-https://snapshot.debian.org/archive/debian-security/${SNAPSHOT_TIMESTAMP}}"

# Appliance flavor: "axonwall" (the firewall, default), "minimal"
# (Reduced Attack Surface Host), "vault" (Vault Edition: SeaweedFS
# immutable-backup appliance), "beaver" (Log Server: full EluvixOS +
# TLS syslog ingest/Loki/immutable archive pack seeded), or
# "k3s-storage" (Barebones K3s + OpenZFS + OpenEBS Storage Host;
# firewall/UI stack absent).
FLAVOR="${AXONWALL_FLAVOR:-axonwall}"
case "${FLAVOR}" in
  axonwall)
    ISO_NAME="eluvixos-debian13-amd64.iso"
    ISO_APPLICATION="EluvixOS Firewall & Router Appliance"
    ISO_VOLUME="ELUVIXOS_D13"
    LIVE_HOSTNAME="axonwall"
    ;;
  minimal)
    ISO_NAME="eluvixos-minimal-debian13-amd64.iso"
    ISO_APPLICATION="EluvixOS Minimal Appliance"
    ISO_VOLUME="ELUVIXOS_MIN"
    LIVE_HOSTNAME="axonwall-minimal"
    ;;
  vault)
    ISO_NAME="eluvixos-vault-debian13-amd64.iso"
    ISO_APPLICATION="EluvixOS Vault Appliance"
    ISO_VOLUME="ELUVIXOS_VAULT"
    LIVE_HOSTNAME="axonwall-vault"
    ;;
  beaver)
    ISO_NAME="eluvixos-beaver-debian13-amd64.iso"
    ISO_APPLICATION="EluvixOS Beaver Log Server"
    ISO_VOLUME="ELUVIXOS_BEAVER"
    LIVE_HOSTNAME="axonwall-beaver"
    ;;
  k3s-storage)
    ISO_NAME="eluvixos-k3s-storage-debian13-amd64.iso"
    ISO_APPLICATION="EluvixOS K3s + ZFS Storage Host"
    ISO_VOLUME="ELUVIXOS_K3S"
    LIVE_HOSTNAME="axonwall-storage"
    ;;
  *)
    echo "[!] Unknown AXONWALL_FLAVOR '${FLAVOR}' (expected axonwall, minimal, vault, beaver, or k3s-storage)" >&2
    exit 1
    ;;
esac

echo "=== EluvixOS Appliance ISO Builder ==="

if [[ $EUID -ne 0 ]]; then
   echo "[!] This script must be run as root (or via sudo / in a root container) to build chroot/ISO."
   echo "    In CI/CD, this executes inside an unprivileged Docker container with CAP_SYS_ADMIN."
fi

# Hunt S4 suspected: WORK_DIR comes from the environment and is
# recursively deleted below as root. Refuse system directories,
# shallow paths, and anything at/above the script or repo tree.
case "${WORK_DIR}" in
  /*) ;;
  *)
    echo "[!] ERROR: WORK_DIR must be an absolute path (got '${WORK_DIR}')." >&2
    exit 1
    ;;
esac
_WORK_DIR_CANON="$(readlink -m "${WORK_DIR}")"
# The default ${SCRIPT_DIR}/build is always allowed, even when the
# checkout lives under /home (CI runners); it is a dedicated build
# directory inside the builder tree, not a system directory.
if [[ "${_WORK_DIR_CANON}" != "$(readlink -m "${SCRIPT_DIR}/build")" ]]; then
  case "${_WORK_DIR_CANON}" in
    /|/etc|/etc/*|/usr|/usr/*|/var|/var/*|/home|/home/*|/root|/root/*|/boot|/boot/*|/bin|/sbin|/lib|/lib64|/proc|/proc/*|/sys|/sys/*|/dev|/dev/*)
      echo "[!] ERROR: refusing WORK_DIR '${_WORK_DIR_CANON}' (system directory; it is recursively deleted)." >&2
      exit 1
      ;;
  esac
fi
case "${SCRIPT_DIR}/" in
  "${_WORK_DIR_CANON}/"*)
    echo "[!] ERROR: refusing WORK_DIR '${_WORK_DIR_CANON}' (contains the builder script tree; it is recursively deleted)." >&2
    exit 1
    ;;
esac
WORK_DIR="${_WORK_DIR_CANON}"

mkdir -p "${WORK_DIR}" "${OUTPUT_DIR}"
if [[ -d "${WORK_DIR}" ]]; then
  (cd "${WORK_DIR}" && lb clean 2>/dev/null || true)
fi
find "${WORK_DIR}" -mindepth 1 -not -path "${WORK_DIR}/cache*" -delete 2>/dev/null || true

# 1. Install prerequisites if missing
if ! command -v lb &>/dev/null; then
  echo "[+] Installing live-build & xorriso dependencies..."
  apt-get update && apt-get install -y --no-install-recommends \
    live-build \
    debootstrap \
    debian-archive-keyring \
    xorriso \
    isolinux \
    syslinux-efi \
    syslinux-common \
    grub-pc-bin \
    grub-efi-amd64-bin \
    mtools \
    curl \
    ca-certificates \
    dosfstools
fi

cd "${WORK_DIR}"

# 2. Configure live-build for Debian 13 (Trixie)
echo "[+] Configuring live-build for Debian 13 (Trixie)..."
echo "[+] Debian snapshot timestamp: ${SNAPSHOT_TIMESTAMP} (audit M-09)"
lb config \
  --mode debian \
  --distribution trixie \
  --mirror-bootstrap "${SNAPSHOT_BASE}" \
  --mirror-chroot "${SNAPSHOT_BASE}" \
  --mirror-chroot-security "${SNAPSHOT_SECURITY_BASE}" \
  --mirror-binary "${SNAPSHOT_BASE}" \
  --mirror-binary-security "${SNAPSHOT_SECURITY_BASE}" \
  --mirror-debian-installer "${SNAPSHOT_BASE}" \
  --keyring-packages debian-archive-keyring \
  --architectures amd64 \
  --linux-flavours amd64 \
  --archive-areas "main contrib non-free non-free-firmware" \
  --apt-recommends false \
  --apt-options "--yes -o Acquire::Check-Valid-Until=false" \
  --firmware-chroot false \
  --firmware-binary false \
  --chroot-squashfs-compression-type xz \
  --binary-images iso-hybrid \
  --bootloaders "syslinux,grub-efi" \
  --bootappend-live "boot=live components quiet splash plymouth.ignore-serial-consoles loglevel=3 systemd.show_status=0 lsm=landlock,lockdown,yama,integrity,apparmor,bpf hostname=${LIVE_HOSTNAME} username=axonwall live-config.user-default-groups=sudo,adm,dialout live-config.nottyautologin console=ttyS0,9600 console=tty0" \
  --bootappend-install "auto=true priority=critical preseed/file=/preseed.cfg" \
  --debian-installer live \
  --debian-installer-distribution trixie \
  --debian-installer-gui false \
  --iso-application "${ISO_APPLICATION}" \
  --iso-publisher "EluvixOS Core Team <ops@eluvix.com>" \
  --iso-volume "${ISO_VOLUME}" \
  --memtest none \
  --system live

# Ensure all live-build chroot_apt invocations (including lb installer, where
# live-build 1:20250814's installer_debian-installer runs bare `apt-get update`
# without $APT_OPTIONS in a fresh chroot copied from cache/bootstrap) ignore
# Valid-Until expiry on pinned historical snapshots. lb chroot_apt copies
# config/apt/apt.conf -> chroot/etc/apt/apt.conf and removes it on teardown.
mkdir -p config/apt
printf 'Acquire::Check-Valid-Until "false";\n' > config/apt/apt.conf

# 3. Copy customized overlays (sysctl, firstboot service, systemd units, hooks)
echo "[+] Copying EluvixOS system includes, overlays & chroot hooks..."
mkdir -p config/includes.chroot
if [[ -d "${SCRIPT_DIR}/config/includes.chroot" ]]; then
  cp -r "${SCRIPT_DIR}/config/includes.chroot/"* config/includes.chroot/
fi

mkdir -p config/includes.installer
if [[ -d "${SCRIPT_DIR}/config/includes.installer" ]]; then
  cp -r "${SCRIPT_DIR}/config/includes.installer/"* config/includes.installer/
fi

mkdir -p config/includes.binary
if [[ -d "${SCRIPT_DIR}/config/includes.binary" ]]; then
  cp -r "${SCRIPT_DIR}/config/includes.binary/"* config/includes.binary/
fi

mkdir -p config/hooks/live config/hooks/normal
if [[ -d "${SCRIPT_DIR}/config/hooks" ]]; then
  cp -r "${SCRIPT_DIR}/config/hooks/"* config/hooks/
fi
chmod +x config/hooks/live/* config/hooks/normal/* 2>/dev/null || true

# Copy branded GRUB2 & ISOLINUX bootloader templates and splash artwork
mkdir -p config/bootloaders/isolinux config/bootloaders/grub-pc/live-theme config/includes.chroot/etc/eluvixos/branding config/includes.chroot/boot/grub/themes/axonwall config/includes.chroot/etc/default/grub.d
if [[ -d "${SCRIPT_DIR}/config/bootloaders" ]]; then
  cp -r "${SCRIPT_DIR}/config/bootloaders/"* config/bootloaders/
fi
SPLASH_SRC="${SCRIPT_DIR}/branding/splash.png"
SPLASH_BMP="${SCRIPT_DIR}/branding/splash.bmp"
if [[ "${FLAVOR}" == "vault" && -f "${SCRIPT_DIR}/branding/splash-vault.png" ]]; then
  SPLASH_SRC="${SCRIPT_DIR}/branding/splash-vault.png"
  SPLASH_BMP="${SCRIPT_DIR}/branding/splash-vault.bmp"
fi
if [[ ( ! -f "${SPLASH_SRC}" || ! -f "${SPLASH_BMP}" ) ]] && command -v python3 &>/dev/null && [[ -f "${SCRIPT_DIR}/branding/generate-splash.py" ]]; then
  python3 "${SCRIPT_DIR}/branding/generate-splash.py" "${SCRIPT_DIR}/branding" || true
fi
if [[ -f "${SPLASH_SRC}" ]]; then
  cp "${SPLASH_SRC}" config/includes.chroot/etc/eluvixos/branding/splash.png
  cp "${SPLASH_SRC}" config/includes.chroot/boot/grub/themes/axonwall/splash.png
  cp "${SPLASH_SRC}" config/includes.chroot/boot/grub/splash.png
  cp "${SPLASH_SRC}" config/bootloaders/isolinux/splash.png
  cp "${SPLASH_SRC}" config/bootloaders/grub-pc/live-theme/splash.png
fi
if [[ -f "${SPLASH_BMP}" ]]; then
  mkdir -p config/includes.chroot/etc/eluvixos/branding config/includes.chroot/etc/zfsbootmenu
  cp "${SPLASH_BMP}" config/includes.chroot/etc/eluvixos/branding/splash.bmp
  cp "${SPLASH_BMP}" config/includes.chroot/etc/zfsbootmenu/splash.bmp
fi
if [[ -f "${SCRIPT_DIR}/config/bootloaders/grub-pc/live-theme/theme.txt" ]]; then
  cp "${SCRIPT_DIR}/config/bootloaders/grub-pc/live-theme/theme.txt" config/includes.chroot/boot/grub/themes/axonwall/theme.txt
  cp "${SCRIPT_DIR}/config/bootloaders/grub-pc/live-theme/theme.txt" config/includes.chroot/etc/eluvixos/branding/theme.txt
fi
if [[ -d "${SCRIPT_DIR}/branding/plymouth/axonwall" ]]; then
  mkdir -p config/includes.chroot/usr/share/plymouth/themes/axonwall
  cp -a "${SCRIPT_DIR}/branding/plymouth/axonwall/." config/includes.chroot/usr/share/plymouth/themes/axonwall/
fi

# Stage detect-cloudinit into Live chroot so unattended/live installer can discover NoCloud seeds
if [[ -f "${SCRIPT_DIR}/config/includes.installer/usr/lib/eluvixos/detect-cloudinit" ]]; then
  mkdir -p config/includes.chroot/usr/lib/eluvixos
  cp "${SCRIPT_DIR}/config/includes.installer/usr/lib/eluvixos/detect-cloudinit" config/includes.chroot/usr/lib/eluvixos/detect-cloudinit
  chmod +x config/includes.chroot/usr/lib/eluvixos/detect-cloudinit
fi

if [[ "${FLAVOR}" == "vault" ]]; then
  echo "[+] Applying Vault Edition overlay (firewall payload removed)..."
  # The firewall stack is ABSENT from a vault image, not disabled:
  # drop its firstboot, CLIs, service drop-ins and leftover config
  # from the copied tree before anything else consumes them.
  rm -f config/includes.chroot/etc/systemd/system/axonwall-firstboot.service \
        config/includes.chroot/usr/local/bin/axonwall-firstboot \
        config/includes.chroot/usr/local/bin/axonwallctl \
        config/includes.chroot/usr/local/bin/axonwall-tui \
        config/includes.chroot/usr/local/bin/axonwall-ha-notify \
        config/includes.chroot/usr/local/bin/axonwall-cloud-init \
        config/includes.chroot/usr/local/bin/axonwall-import \
        config/includes.chroot/etc/headscale/config.yaml
  # No k3s on a vault image, in either location: the chroot tree
  # persists across builds, so a staged core-k3s plugin dir left by
  # an earlier axonwall-flavor build must go, not just the binaries
  # the vault branch never downloads.
  rm -rf config/includes.chroot/var/lib/eluvixos/core-k3s
  rm -rf config/includes.chroot/etc/systemd/system/suricata.service.d
  rm -f config/includes.chroot/usr/lib/sysusers.d/axonwall.conf \
        config/includes.chroot/usr/lib/tmpfiles.d/axonwall.conf
  rmdir config/includes.chroot/etc/headscale 2>/dev/null || true
  # Vault markers: .vault-edition tells shared hooks (e.g. the
  # installer's credentials step) to stand down; .vault-firstboot
  # gates the vault firstboot service.
  mkdir -p config/includes.chroot/etc/eluvixos/
  touch config/includes.chroot/etc/eluvixos/.vault-firstboot
  touch config/includes.chroot/etc/eluvixos/.vault-edition
  # Static vault firewall ruleset + vault preseeds.
  cp "${SCRIPT_DIR}/../vault/nftables.conf" config/includes.chroot/etc/nftables.conf
  cp "${SCRIPT_DIR}/../vault/preseed-vault.cfg" config/includes.installer/preseed.cfg
  cp "${SCRIPT_DIR}/../vault/preseed-vault-binary.cfg" config/includes.binary/preseed.cfg
elif [[ "${FLAVOR}" == "beaver" ]]; then
  echo "[+] Applying Beaver Log Server overlay (full stack + log pack seeded)..."
  # Beaver is a variant preset, not a stripped edition: the full
  # EluvixOS payload stays (mix-and-match after install); only the
  # marker, preseed, and seeded starter pack differ.
  mkdir -p config/includes.chroot/etc/eluvixos/ \
           config/includes.chroot/var/log/eluvixos-beaver \
           config/includes.chroot/var/lib/eluvixos/beaver/spool
  touch config/includes.chroot/etc/eluvixos/.beaver-edition
  touch config/includes.chroot/etc/eluvixos/.firstboot
  printf 'beaver-log-server\n' > config/includes.chroot/etc/eluvixos/starter-packs.seed
  cp "${SCRIPT_DIR}/../beaver/preseed-beaver.cfg" config/includes.installer/preseed.cfg
  cp "${SCRIPT_DIR}/../beaver/preseed-beaver-binary.cfg" config/includes.binary/preseed.cfg
elif [[ "${FLAVOR}" == "k3s-storage" ]]; then
  echo "[+] Applying K3s + ZFS Storage Host overlay (firewall/UI payload removed)..."
  rm -f config/includes.chroot/etc/systemd/system/axonwall-firstboot.service \
        config/includes.chroot/usr/local/bin/axonwall-firstboot \
        config/includes.chroot/usr/local/bin/axonwallctl \
        config/includes.chroot/usr/local/bin/axonwall-tui \
        config/includes.chroot/usr/local/bin/axonwall-ha-notify \
        config/includes.chroot/usr/local/bin/axonwall-cloud-init \
        config/includes.chroot/usr/local/bin/axonwall-import \
        config/includes.chroot/etc/headscale/config.yaml
  rm -rf config/includes.chroot/etc/systemd/system/suricata.service.d
  rm -f config/includes.chroot/usr/lib/sysusers.d/axonwall.conf \
        config/includes.chroot/usr/lib/tmpfiles.d/axonwall.conf
  rmdir config/includes.chroot/etc/headscale 2>/dev/null || true
  mkdir -p config/includes.chroot/etc/eluvixos/ \
           config/includes.chroot/etc/sysctl.d/ \
           config/includes.chroot/etc/modules-load.d/ \
           config/includes.chroot/usr/share/eluvixos/k3s/
  touch config/includes.chroot/etc/eluvixos/.k3s-firstboot
  touch config/includes.chroot/etc/eluvixos/.k3s-edition
  cp "${SCRIPT_DIR}/../k3s-storage/nftables.conf" config/includes.chroot/etc/nftables.conf
  cp "${SCRIPT_DIR}/../k3s-storage/90-k3s-storage.conf" config/includes.chroot/etc/sysctl.d/90-k3s-storage.conf
  cp "${SCRIPT_DIR}/../k3s-storage/k3s-storage.modules.conf" config/includes.chroot/etc/modules-load.d/k3s-storage.conf
  cp "${SCRIPT_DIR}/../k3s-storage/zfs-operator.yaml" config/includes.chroot/usr/share/eluvixos/k3s/zfs-operator.yaml
  cp "${SCRIPT_DIR}/../k3s-storage/preseed-k3s-storage.cfg" config/includes.installer/preseed.cfg
  cp "${SCRIPT_DIR}/../k3s-storage/preseed-k3s-storage-binary.cfg" config/includes.binary/preseed.cfg
elif [[ "${FLAVOR}" == "minimal" ]]; then
  echo "[+] Applying Minimal Edition overlay (stripping optional payloads)..."
  rm -rf config/includes.chroot/usr/local/bin/axonwall-ha-notify \
         config/includes.chroot/usr/local/bin/axonwall-import \
         config/includes.chroot/usr/local/bin/axonwall-hunt-rootkits \
         config/includes.chroot/usr/local/bin/hunt-io-uring-implants.sh \
         config/includes.chroot/usr/local/bin/hunt-ebpf-rootkits.sh \
         config/includes.chroot/usr/local/bin/audit_hidden_bpf_prog_idr.py \
         config/includes.chroot/etc/headscale \
         config/includes.chroot/etc/systemd/system/suricata.service.d \
         config/includes.chroot/etc/rkhunter.conf.local \
         config/includes.chroot/etc/eluvixos/starship.toml \
         config/includes.chroot/etc/eluvixos/yara \
         config/includes.chroot/etc/zsh \
         config/includes.chroot/etc/skel/.zshrc \
         config/includes.chroot/etc/vim/vimrc.local \
         config/includes.chroot/etc/tmux.conf \
         config/includes.chroot/usr/share/oh-my-zsh \
         config/includes.chroot/usr/share/dns/root.key \
         config/includes.chroot/var/lib/unbound \
         config/includes.chroot/var/lib/eluvixos/core-k3s \
         config/includes.chroot/var/lib/eluvixos/cli-workstation
  if [[ -f config/includes.chroot/usr/lib/sysusers.d/axonwall.conf ]]; then
    sed -i '/headscale/d' config/includes.chroot/usr/lib/sysusers.d/axonwall.conf
  fi
  if [[ -f config/includes.chroot/usr/lib/tmpfiles.d/axonwall.conf ]]; then
    sed -i '/headscale/d' config/includes.chroot/usr/lib/tmpfiles.d/axonwall.conf
  fi
  if [[ -f config/includes.chroot/etc/cloud/cloud.cfg.d/90_axonwall.cfg ]]; then
    sed -i 's|shell:[[:space:]]*/usr/bin/zsh|shell: /bin/bash|g' config/includes.chroot/etc/cloud/cloud.cfg.d/90_axonwall.cfg
  fi
  cp "${SCRIPT_DIR}/config/includes.installer/preseed-minimal.cfg" config/includes.installer/preseed.cfg
  cp "${SCRIPT_DIR}/config/includes.installer/preseed-minimal.cfg" config/includes.binary/preseed.cfg
  mkdir -p config/includes.chroot/etc/eluvixos config/includes.chroot/var/lib/eluvixos
  touch config/includes.chroot/etc/eluvixos/.minimal-edition
  touch config/includes.chroot/etc/eluvixos/.firstboot
  printf 'disabled=true\n' > config/includes.chroot/etc/eluvixos/workstation.disabled
  printf '{"core-firewall":true,"core-nas":true,"core-k3s":true,"core-virt":true,"core-vigilante":true,"cli-workstation":true,"host-malware-rootkit":true,"coroot-ebpf-apm":true}\n' > config/includes.chroot/var/lib/eluvixos/plugins-disabled.json
fi

# D-M9 (marker): the canonical edition file for the live installer
# environment (and, via this chroot, for the cloud image and every
# install the TUI/d-i paths perform from this ISO). FLAVOR is the
# builder's edition axis, validated to axonwall|minimal|vault|beaver|k3s-storage.
mkdir -p config/includes.chroot/etc/eluvixos/
printf '%s\n' "${FLAVOR}" > config/includes.chroot/etc/eluvixos/edition
printf 'stable\n' > config/includes.chroot/etc/eluvixos/release-channel
chmod 0644 config/includes.chroot/etc/eluvixos/release-channel

# Ensure firstboot marker directory and service enable symlink exist
if [[ "${FLAVOR}" == "axonwall" || "${FLAVOR}" == "minimal" || "${FLAVOR}" == "beaver" ]]; then
  touch config/includes.chroot/etc/eluvixos/.firstboot
fi
mkdir -p config/includes.chroot/etc/systemd/system/multi-user.target.wants/
if [[ -f config/includes.chroot/etc/systemd/system/axonwall-firstboot.service ]]; then
  ln -sf /etc/systemd/system/axonwall-firstboot.service config/includes.chroot/etc/systemd/system/multi-user.target.wants/axonwall-firstboot.service
fi

# Copy systemd units for the flavor
# R4-D-L1: these are core payloads, not optional ones -- a failed copy
# must fail the build, not ship an ISO with a dangling enable symlink.
# Each copy below is bare (no `|| true`); the enable symlink that
# follows it is only created when its target file actually landed.
mkdir -p config/includes.chroot/etc/systemd/system/multi-user.target.wants/
# Appliance console & Next-Gen TUI Installer unit ships in BOTH flavors
cp "${SCRIPT_DIR}/../debian/axonwall-console.service" config/includes.chroot/etc/systemd/system/
ln -sf /etc/systemd/system/axonwall-console.service config/includes.chroot/etc/systemd/system/multi-user.target.wants/axonwall-console.service
if [[ "${FLAVOR}" == "axonwall" || "${FLAVOR}" == "beaver" ]]; then
  cp "${SCRIPT_DIR}/../debian/axonwalld.service" config/includes.chroot/etc/systemd/system/
  ln -sf /etc/systemd/system/axonwalld.service config/includes.chroot/etc/systemd/system/multi-user.target.wants/axonwalld.service
  cp "${SCRIPT_DIR}/../debian/axonwall-controller.service" config/includes.chroot/etc/systemd/system/
  ln -sf /etc/systemd/system/axonwall-controller.service config/includes.chroot/etc/systemd/system/multi-user.target.wants/axonwall-controller.service
  cp "${SCRIPT_DIR}/../debian/axonwall-ui.service" config/includes.chroot/etc/systemd/system/
  ln -sf /etc/systemd/system/axonwall-ui.service config/includes.chroot/etc/systemd/system/multi-user.target.wants/axonwall-ui.service
  cp "${SCRIPT_DIR}/../debian/headscale.service" config/includes.chroot/etc/systemd/system/
  cp "${SCRIPT_DIR}/../debian/k3s.service" config/includes.chroot/etc/systemd/system/
  rm -f config/includes.chroot/etc/systemd/system/multi-user.target.wants/headscale.service \
        config/includes.chroot/etc/systemd/system/multi-user.target.wants/k3s.service
  mkdir -p config/includes.chroot/usr/local/bin
  cp "${SCRIPT_DIR}/../k3s-storage/axonwall-k3s-sync-staged" config/includes.chroot/usr/local/bin/axonwall-k3s-sync-staged
  cp "${SCRIPT_DIR}/../k3s-storage/axonwall-k3s-pair" config/includes.chroot/usr/local/bin/axonwall-k3s-pair
  chmod +x config/includes.chroot/usr/local/bin/axonwall-k3s-sync-staged \
           config/includes.chroot/usr/local/bin/axonwall-k3s-pair

  mkdir -p config/includes.chroot/etc/headscale
  cp "${SCRIPT_DIR}/../debian/headscale-config.yaml" config/includes.chroot/etc/headscale/config.yaml

  # Copy default baseline lockdown ruleset
  mkdir -p config/includes.chroot/usr/share/eluvixos/
  cp "${SCRIPT_DIR}/../debian/lockdown.nft" config/includes.chroot/usr/share/eluvixos/
elif [[ "${FLAVOR}" == "minimal" ]]; then
  cp "${SCRIPT_DIR}/../debian/axonwalld.service" config/includes.chroot/etc/systemd/system/
  ln -sf /etc/systemd/system/axonwalld.service config/includes.chroot/etc/systemd/system/multi-user.target.wants/axonwalld.service
  cp "${SCRIPT_DIR}/../debian/axonwall-controller.service" config/includes.chroot/etc/systemd/system/
  ln -sf /etc/systemd/system/axonwall-controller.service config/includes.chroot/etc/systemd/system/multi-user.target.wants/axonwall-controller.service
  cp "${SCRIPT_DIR}/../debian/axonwall-ui.service" config/includes.chroot/etc/systemd/system/
  ln -sf /etc/systemd/system/axonwall-ui.service config/includes.chroot/etc/systemd/system/multi-user.target.wants/axonwall-ui.service

  # Copy default baseline lockdown ruleset
  mkdir -p config/includes.chroot/usr/share/eluvixos/
  cp "${SCRIPT_DIR}/../debian/lockdown.nft" config/includes.chroot/usr/share/eluvixos/
elif [[ "${FLAVOR}" == "k3s-storage" ]]; then
  # K3s + OpenZFS Storage Host units & CLI helpers
  for kunit in k3s.service k3s-agent.service axonwall-k3s-firstboot.service axonwall-k3s-verify.service; do
    cp "${SCRIPT_DIR}/../k3s-storage/${kunit}" "config/includes.chroot/etc/systemd/system/${kunit}"
    ln -sf "/etc/systemd/system/${kunit}" "config/includes.chroot/etc/systemd/system/multi-user.target.wants/${kunit}"
  done
  ln -sf /lib/systemd/system/nftables.service config/includes.chroot/etc/systemd/system/multi-user.target.wants/nftables.service
  mkdir -p config/includes.chroot/usr/local/bin
  for kbin in axonwall-k3s-firstboot axonwall-k3s-verify axonwall-k3s-status axonwall-k3s-sync-staged axonwall-k3s-pair; do
    cp "${SCRIPT_DIR}/../k3s-storage/${kbin}" "config/includes.chroot/usr/local/bin/${kbin}"
    chmod +x "config/includes.chroot/usr/local/bin/${kbin}"
  done
else
  # Vault Edition units, tools and identity files.
  for _vunit in seaweedfs.service axonwall-vault-firstboot.service axonwall-vault-provision.service axonwall-vault-zfs-hold.service axonwall-vault-zfs-hold.timer axonwall-vault-ui.service axonwall-vault-ratchet.service axonwall-vault-ratchet.path axonwall-vault-status.service axonwall-vault-status.timer; do
    cp "${SCRIPT_DIR}/../vault/${_vunit}" config/includes.chroot/etc/systemd/system/
  done
  ln -sf /etc/systemd/system/axonwall-vault-firstboot.service config/includes.chroot/etc/systemd/system/multi-user.target.wants/axonwall-vault-firstboot.service
  ln -sf /etc/systemd/system/axonwall-vault-provision.service config/includes.chroot/etc/systemd/system/multi-user.target.wants/axonwall-vault-provision.service
  ln -sf /etc/systemd/system/axonwall-vault-ui.service config/includes.chroot/etc/systemd/system/multi-user.target.wants/axonwall-vault-ui.service
  ln -sf /etc/systemd/system/axonwall-vault-ratchet.path config/includes.chroot/etc/systemd/system/multi-user.target.wants/axonwall-vault-ratchet.path
  mkdir -p config/includes.chroot/etc/systemd/system/timers.target.wants/
  ln -sf /etc/systemd/system/axonwall-vault-zfs-hold.timer config/includes.chroot/etc/systemd/system/timers.target.wants/axonwall-vault-zfs-hold.timer
  ln -sf /etc/systemd/system/axonwall-vault-status.timer config/includes.chroot/etc/systemd/system/timers.target.wants/axonwall-vault-status.timer
  # seaweedfs is enabled but inert until firstboot writes its identity
  # config: the unit carries ConditionPathExists on that config and is
  # ordered after the firstboot unit.
  ln -sf /etc/systemd/system/seaweedfs.service config/includes.chroot/etc/systemd/system/multi-user.target.wants/seaweedfs.service
  # The stock nftables.service applies /etc/nftables.conf (vault ruleset).
  ln -sf /lib/systemd/system/nftables.service config/includes.chroot/etc/systemd/system/multi-user.target.wants/nftables.service
  mkdir -p config/includes.chroot/usr/lib/sysusers.d config/includes.chroot/usr/lib/tmpfiles.d
  cp "${SCRIPT_DIR}/../vault/axonwall-vault.sysusers" config/includes.chroot/usr/lib/sysusers.d/axonwall-vault.conf
  cp "${SCRIPT_DIR}/../vault/axonwall-vault.tmpfiles" config/includes.chroot/usr/lib/tmpfiles.d/axonwall-vault.conf
  for _vbin in axonwall-vault-provision axonwall-vault-status axonwall-vault-firstboot axonwall-vault-pbs axonwall-vault-zfs-hold axonwall-vault-firewall axonwall-vault-ratchet; do
    cp "${SCRIPT_DIR}/../vault/${_vbin}" config/includes.chroot/usr/local/bin/
    chmod +x "config/includes.chroot/usr/local/bin/${_vbin}"
  done
fi

# Hub certificate renewal (B-14) ships in BOTH flavors: the vault's S3
# endpoint serves the same CA-issued hub leaf and renews it the same way.
# R4-D-L1: core payloads -- a failed copy fails the build (no `|| true`).
cp "${SCRIPT_DIR}/../debian/axonwall-hub-cert-renew.service" config/includes.chroot/etc/systemd/system/
cp "${SCRIPT_DIR}/../debian/axonwall-hub-cert-renew.timer" config/includes.chroot/etc/systemd/system/
mkdir -p config/includes.chroot/etc/systemd/system/timers.target.wants/
ln -sf /etc/systemd/system/axonwall-hub-cert-renew.timer config/includes.chroot/etc/systemd/system/timers.target.wants/axonwall-hub-cert-renew.timer

if [[ -f config/includes.chroot/usr/local/bin/axonwall-firstboot ]]; then
  chmod +x config/includes.chroot/usr/local/bin/axonwall-firstboot
fi

if [[ -f config/includes.chroot/usr/local/bin/axonwall-ha-notify ]]; then
  chmod +x config/includes.chroot/usr/local/bin/axonwall-ha-notify
fi

if [[ -f config/includes.chroot/usr/local/bin/axonwall-update ]]; then
  chmod +x config/includes.chroot/usr/local/bin/axonwall-update
fi

if [[ -f config/includes.chroot/usr/local/bin/axonwall-opshell ]]; then
  chmod +x config/includes.chroot/usr/local/bin/axonwall-opshell
fi

if [[ -f config/includes.chroot/usr/local/bin/axonwall-config ]]; then
  chmod +x config/includes.chroot/usr/local/bin/axonwall-config
fi

if [[ -f config/includes.chroot/usr/local/bin/axonwall-install ]]; then
  chmod +x config/includes.chroot/usr/local/bin/axonwall-install
fi

if [[ -f config/includes.chroot/usr/local/bin/axonwall-cloud-init ]]; then
  chmod +x config/includes.chroot/usr/local/bin/axonwall-cloud-init
fi

if [[ -f config/includes.chroot/usr/local/bin/axonwall-zbm-theme ]]; then
  chmod +x config/includes.chroot/usr/local/bin/axonwall-zbm-theme
  ln -sf axonwall-zbm-theme config/includes.chroot/usr/local/bin/generate-zbm
  ln -sf axonwall-zbm-theme config/includes.chroot/usr/local/bin/zbm-kcl
fi

if [[ -f config/includes.chroot/usr/local/bin/axonwall-btrfs-grub ]]; then
  chmod +x config/includes.chroot/usr/local/bin/axonwall-btrfs-grub
fi

for rk_script in axonwall-hunt-rootkits hunt-io-uring-implants.sh hunt-ebpf-rootkits.sh audit_hidden_bpf_prog_idr.py; do
  if [[ -f "config/includes.chroot/usr/local/bin/${rk_script}" ]]; then
    chmod +x "config/includes.chroot/usr/local/bin/${rk_script}"
  fi
done

if [[ -f config/includes.chroot/etc/sudoers.d/axonwall ]]; then
  chmod 0440 config/includes.chroot/etc/sudoers.d/axonwall
fi

chmod +x config/includes.chroot/usr/local/bin/axonwall-import || true

VERSION=$(node -p "require('${SCRIPT_DIR}/../../package.json').version" 2>/dev/null || grep -m1 '"version"' "${SCRIPT_DIR}/../../package.json" 2>/dev/null | sed -E 's/.*"version": *"([^"]+)".*/\1/' || true)
if [ -z "$VERSION" ]; then
  echo "[-] ERROR: cannot determine release version (package.json missing or unreadable); refusing to stamp a hardcoded fallback version." >&2
  exit 1
fi
echo "${VERSION}" > config/includes.chroot/etc/eluvixos/version
AXONWALL_VERSION="$(tr -d 'v[:space:]' < "${SCRIPT_DIR}/../../AXONWALL_UKI_VERSION" 2>/dev/null || true)"
if [ -z "$AXONWALL_VERSION" ]; then
  echo "[-] ERROR: cannot determine Axonwall Edge UKI release version (AXONWALL_UKI_VERSION missing or empty)." >&2
  exit 1
fi
printf '%s\n' "${AXONWALL_VERSION}" > config/includes.chroot/etc/eluvixos/uki-version

# Copy compiled daemon binaries if present
mkdir -p config/includes.chroot/usr/sbin/

# Fetch ZFSBootMenu v3.1.0 Unified Kernel Image (UKI) for Root-on-ZFS installations (ships in both flavors)
ZBM_VERSION="3.1.0"
ZBM_KVER="linux6.12"
ZBM_SHA256="131d55c7b385df8cd319d267b6aa15d97f8c32c94f5149bd906556715fadf4e7"
ZBM_CACHE="${WORK_DIR}/cache/zfsbootmenu-release-x86_64-v${ZBM_VERSION}-${ZBM_KVER}.EFI"
mkdir -p "${WORK_DIR}/cache" config/includes.chroot/usr/lib/zfsbootmenu config/includes.chroot/usr/lib/eluvixos
if [[ ! -f "${ZBM_CACHE}" ]]; then
  echo "[+] Fetching ZFSBootMenu v${ZBM_VERSION} (${ZBM_KVER}) UKI..."
  curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 -o "${ZBM_CACHE}" "https://github.com/zbm-dev/zfsbootmenu/releases/download/v${ZBM_VERSION}/zfsbootmenu-release-x86_64-v${ZBM_VERSION}-${ZBM_KVER}.EFI"
fi
echo "${ZBM_SHA256}  ${ZBM_CACHE}" | sha256sum -c -

# Theme ZFSBootMenu UKI with EluvixOS splash bitmap, embedded initramfs hooks, and console parameters
if command -v python3 &>/dev/null && command -v objcopy &>/dev/null && [[ -f "${SCRIPT_DIR}/branding/theme-zbm-uki.py" && -f "${SPLASH_BMP}" ]]; then
  echo "[+] Theming ZFSBootMenu UKI (embedding branded .splash section and initramfs hooks)..."
  python3 "${SCRIPT_DIR}/branding/theme-zbm-uki.py" \
    "${ZBM_CACHE}" \
    -o config/includes.chroot/usr/lib/zfsbootmenu/vmlinuz.efi \
    -s "${SPLASH_BMP}"
else
  cp -f "${ZBM_CACHE}" config/includes.chroot/usr/lib/zfsbootmenu/vmlinuz.efi
fi
chmod 0644 config/includes.chroot/usr/lib/zfsbootmenu/vmlinuz.efi

if [[ -f "${SCRIPT_DIR}/branding/theme-zbm-uki.py" ]]; then
  cp -f "${SCRIPT_DIR}/branding/theme-zbm-uki.py" config/includes.chroot/usr/lib/eluvixos/theme-zbm-uki.py
  chmod +x config/includes.chroot/usr/lib/eluvixos/theme-zbm-uki.py
fi

# Plugin-bundled binaries (core-k3s): k3s + k9s live in the plugin
# dir <root>/var/lib/eluvixos/core-k3s/bin/ now, not /usr/local/bin.
# This chroot tree persists in the repo across builds, so drop any
# pre-migration copies at the old location: a stale /usr/local/bin
# binary would otherwise ship alongside the plugin dir, unreferenced
# by every unit/script but still shadowing it on PATH.
rm -f config/includes.chroot/usr/local/bin/k3s config/includes.chroot/usr/local/bin/k9s

# write_core_k3s_bundled_json writes the bundled.json verification
# record next to the pre-staged plugin binaries, in exactly the
# format axonwalld's installBundledBinaries writes (relative path +
# sha256 of the bytes on disk + manifest entry + kind), so the
# daemon's verifyBundledBinaries passes on the staged tree without
# a re-download. $1 = plugin dir. It records whichever of bin/k3s
# and bin/k9s are staged and executable, and fails the build when
# neither is — a plugin dir with no binaries must never ship a
# record blessing an empty tree.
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
    local _first_file=1
    if [[ -n "${_k3s_sum}" ]]; then
      printf '    {\n      "path": "bin/k3s",\n      "sha256": "%s",\n      "entry": "k3s",\n      "kind": "binary"\n    }' "${_k3s_sum}"
      _first_file=0
      for _sym in crictl ctr kubectl; do
        if [[ -L "${_dir}/bin/${_sym}" ]]; then
          printf ',\n    {\n      "path": "bin/%s",\n      "linkTarget": "k3s",\n      "entry": "k3s",\n      "kind": "generated"\n    }' "${_sym}"
        fi
      done
    fi
    if [[ -n "${_k9s_sum}" ]]; then
      if [[ "${_first_file}" -eq 0 ]]; then printf ',\n'; fi
      printf '    {\n      "path": "bin/k9s",\n      "sha256": "%s",\n      "entry": "k9s",\n      "kind": "archive"\n    }' "${_k9s_sum}"
    fi
    printf '\n  ]\n}\n'
  } > "${_dir}/bundled.json"
  chmod 0644 "${_dir}/bundled.json"
}

stage_pinned_k3s() {
  local dest_bin="$1"
  K3S_VERSION="${K3S_VERSION:-v1.32.3+k3s1}"
  local k3s_url_version="${K3S_VERSION//+/%2B}"
  case "${K3S_VERSION}" in
    v1.31.5+k3s1) K3S_SHA256="${K3S_SHA256:-399b87b432ce55013fa81adad572a8e4ecf56e0df97369cf02d4b8a41f039091}" ;;
    v1.32.3+k3s1) K3S_SHA256="${K3S_SHA256:-b19216803650b567bf980888dec39035edaf664339c55bc4462f7a003edbef83}" ;;
    *) K3S_SHA256="${K3S_SHA256:-}" ;;
  esac
  if [[ -z "${K3S_SHA256}" ]]; then
    echo "[!] ERROR: K3S_VERSION '${K3S_VERSION}' is not pinned; set an explicit K3S_SHA256 checksum (refusing same-origin TOFU sha256sum-amd64.txt)." >&2
    exit 1
  fi
  if [[ ! "${K3S_SHA256}" =~ ^[0-9a-fA-F]{64}$ ]]; then
    echo "[!] ERROR: Invalid K3S_SHA256 '${K3S_SHA256}' (expected 64-character hex SHA-256)." >&2
    exit 1
  fi
  mkdir -p "$(dirname "${dest_bin}")"
  if [[ -f "${dest_bin}" ]] && echo "${K3S_SHA256}  ${dest_bin}" | sha256sum -c - >/dev/null 2>&1; then
    echo "[+] K3s ${K3S_VERSION} already staged at ${dest_bin} and verified; keeping."
  else
    local tmp_bin
    tmp_bin="$(mktemp "$(dirname "${dest_bin}")/.k3s.XXXXXX")"
    echo "[+] Fetching K3s ${K3S_VERSION} -> ${dest_bin}..."
    if ! curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 -o "${tmp_bin}" "https://github.com/k3s-io/k3s/releases/download/${k3s_url_version}/k3s"; then
      rm -f "${tmp_bin}"
      exit 1
    fi
    if ! echo "${K3S_SHA256}  ${tmp_bin}" | sha256sum -c -; then
      rm -f "${tmp_bin}"
      exit 1
    fi
    chmod 0755 "${tmp_bin}"
    mv -f "${tmp_bin}" "${dest_bin}"
  fi
}

if [[ "${FLAVOR}" == "axonwall" || "${FLAVOR}" == "beaver" ]]; then
# Fetch Headscale binary
HEADSCALE_VERSION="0.29.4"
# Pinned SHA-256 of the upstream release binary (verified from the
# official GitHub release download, 2026-10-16). Bump with the version.
HEADSCALE_SHA256="212ed0a884c0d3541e094c4bebbe94397df6f4e01bd3d7f059c520cb55e0d757"
if [[ ! -f config/includes.chroot/usr/sbin/headscale ]]; then
  echo "[+] Fetching Headscale v${HEADSCALE_VERSION}..."
  curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 -o config/includes.chroot/usr/sbin/headscale "https://github.com/juanfont/headscale/releases/download/v${HEADSCALE_VERSION}/headscale_${HEADSCALE_VERSION}_linux_amd64"
  echo "${HEADSCALE_SHA256}  config/includes.chroot/usr/sbin/headscale" | sha256sum -c -
  chmod +x config/includes.chroot/usr/sbin/headscale
fi

# Fetch Litestream binary for distributed SQLite replication
LITESTREAM_VERSION="0.3.13"
# Pinned SHA-256 of the upstream release tarball (verified from the
# official GitHub release download, 2026-10-16). Bump with the version.
# A failed download or checksum mismatch now fails the build (set -e):
# this binary ships in /usr/sbin of every ISO, so silently shipping
# without it -- or with an unverified copy -- is not an option.
LITESTREAM_SHA256="eb75a3de5cab03875cdae9f5f539e6aedadd66607003d9b1e7a9077948818ba0"
if [[ ! -f config/includes.chroot/usr/sbin/litestream ]]; then
  echo "[+] Fetching Litestream v${LITESTREAM_VERSION}..."
  LITE_TAR="$(mktemp -t litestream-XXXXXX.tar.gz)"
  curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 -o "${LITE_TAR}" "https://github.com/benbjohnson/litestream/releases/download/v${LITESTREAM_VERSION}/litestream-v${LITESTREAM_VERSION}-linux-amd64.tar.gz"
  echo "${LITESTREAM_SHA256}  ${LITE_TAR}" | sha256sum -c -
  tar -xzf "${LITE_TAR}" -C config/includes.chroot/usr/sbin/ litestream
  chmod +x config/includes.chroot/usr/sbin/litestream
  rm -f "${LITE_TAR}"
fi

# Fetch Helm v3 binary for Kubernetes & Cloud-Native package management
HELM_VERSION="3.17.4"
HELM_SHA256="c91e3d7293849eff3b4dc4ea7994c338bcc92f914864d38b5789bab18a1d775d"
mkdir -p config/includes.chroot/usr/local/bin
if [[ ! -f config/includes.chroot/usr/local/bin/helm ]]; then
  echo "[+] Fetching Helm v${HELM_VERSION}..."
  HELM_TAR="$(mktemp -t helm-XXXXXX.tar.gz)"
  curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 -o "${HELM_TAR}" "https://get.helm.sh/helm-v${HELM_VERSION}-linux-amd64.tar.gz"
  echo "${HELM_SHA256}  ${HELM_TAR}" | sha256sum -c -
  tar -xzf "${HELM_TAR}" -C config/includes.chroot/usr/local/bin/ --strip-components=1 linux-amd64/helm
  chmod 0755 config/includes.chroot/usr/local/bin/helm
  rm -f "${HELM_TAR}"
fi

# Lean Core omits pre-staged kubectl/k3s/k9s (installed on demand when core-k3s is activated).
rm -rf config/includes.chroot/var/lib/eluvixos/core-k3s \
       config/includes.chroot/usr/local/bin/kubectl

# Stage Vault Edition payload into /usr/share/eluvixos/vault/ so the unified
# main ISO can install EITHER EluvixOS NGFW OR EluvixOS Vault Edition.
mkdir -p config/includes.chroot/usr/share/eluvixos/vault
WEED_VERSION="4.48"
WEED_SHA256="4a7d108384d044d95212d1342cdda9533fa55842c1c9b41f606ca3c8a9561124"
if [[ ! -f config/includes.chroot/usr/share/eluvixos/vault/weed ]]; then
  echo "[+] Fetching SeaweedFS v${WEED_VERSION} for unified Vault Edition installer support..."
  WEED_TAR="$(mktemp -t seaweedfs-XXXXXX.tar.gz)"
  curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 -o "${WEED_TAR}" "https://github.com/seaweedfs/seaweedfs/releases/download/${WEED_VERSION}/linux_amd64.tar.gz"
  echo "${WEED_SHA256}  ${WEED_TAR}" | sha256sum -c -
  tar -xzf "${WEED_TAR}" -C config/includes.chroot/usr/share/eluvixos/vault/ weed
  chmod +x config/includes.chroot/usr/share/eluvixos/vault/weed
  rm -f "${WEED_TAR}"
fi
cp "${SCRIPT_DIR}/../vault/seaweedfs.service" \
   "${SCRIPT_DIR}/../vault/axonwall-vault-firstboot.service" \
   "${SCRIPT_DIR}/../vault/axonwall-vault-provision.service" \
   "${SCRIPT_DIR}/../vault/axonwall-vault-zfs-hold.service" \
   "${SCRIPT_DIR}/../vault/axonwall-vault-zfs-hold.timer" \
   "${SCRIPT_DIR}/../vault/axonwall-vault-ui.service" \
   "${SCRIPT_DIR}/../vault/axonwall-vault-ratchet.service" \
   "${SCRIPT_DIR}/../vault/axonwall-vault-ratchet.path" \
   "${SCRIPT_DIR}/../vault/axonwall-vault-status.service" \
   "${SCRIPT_DIR}/../vault/axonwall-vault-status.timer" \
   "${SCRIPT_DIR}/../vault/axonwall-vault.sysusers" \
   "${SCRIPT_DIR}/../vault/axonwall-vault.tmpfiles" \
   "${SCRIPT_DIR}/../vault/axonwall-vault-provision" \
   "${SCRIPT_DIR}/../vault/axonwall-vault-status" \
   "${SCRIPT_DIR}/../vault/axonwall-vault-firstboot" \
   "${SCRIPT_DIR}/../vault/axonwall-vault-pbs" \
   "${SCRIPT_DIR}/../vault/axonwall-vault-zfs-hold" \
   "${SCRIPT_DIR}/../vault/axonwall-vault-firewall" \
   "${SCRIPT_DIR}/../vault/axonwall-vault-ratchet" \
   "${SCRIPT_DIR}/../vault/nftables.conf" \
   config/includes.chroot/usr/share/eluvixos/vault/
chmod +x config/includes.chroot/usr/share/eluvixos/vault/axonwall-vault-provision \
         config/includes.chroot/usr/share/eluvixos/vault/axonwall-vault-status \
         config/includes.chroot/usr/share/eluvixos/vault/axonwall-vault-firstboot \
         config/includes.chroot/usr/share/eluvixos/vault/axonwall-vault-pbs \
         config/includes.chroot/usr/share/eluvixos/vault/axonwall-vault-zfs-hold \
         config/includes.chroot/usr/share/eluvixos/vault/axonwall-vault-firewall \
         config/includes.chroot/usr/share/eluvixos/vault/axonwall-vault-ratchet
  if [[ -f "${SCRIPT_DIR}/branding/splash-vault.png" ]]; then
    cp "${SCRIPT_DIR}/branding/splash-vault.png" config/includes.chroot/usr/share/eluvixos/vault/splash-vault.png
  fi

  # Stage K3s + ZFS Storage Host payload (units/configs, but NO k3s
  # binary since 812155692) into /usr/share/eluvixos/k3s-storage/
  # and OpenEBS manifest into /usr/share/eluvixos/k3s/zfs-operator.yaml
  # while keeping NGFW Lean Core clean and staying under the 1.9 GiB
  # release asset limit. R5-C-M5: the unified ISO can NO LONGER install
  # k3s-storage — axonwall-install fails closed when the binary is
  # absent; use the dedicated k3s-storage flavor ISO for that edition.
  mkdir -p config/includes.chroot/usr/share/eluvixos/k3s-storage \
           config/includes.chroot/usr/share/eluvixos/k3s
  cp "${SCRIPT_DIR}/../k3s-storage/nftables.conf" \
     "${SCRIPT_DIR}/../k3s-storage/90-k3s-storage.conf" \
     "${SCRIPT_DIR}/../k3s-storage/k3s-storage.modules.conf" \
     "${SCRIPT_DIR}/../k3s-storage/k3s.service" \
     "${SCRIPT_DIR}/../k3s-storage/k3s-agent.service" \
     "${SCRIPT_DIR}/../k3s-storage/axonwall-k3s-firstboot.service" \
     "${SCRIPT_DIR}/../k3s-storage/axonwall-k3s-verify.service" \
     "${SCRIPT_DIR}/../k3s-storage/zfs-operator.yaml" \
     "${SCRIPT_DIR}/../k3s-storage/axonwall-k3s-firstboot" \
     "${SCRIPT_DIR}/../k3s-storage/axonwall-k3s-verify" \
     "${SCRIPT_DIR}/../k3s-storage/axonwall-k3s-status" \
     "${SCRIPT_DIR}/../k3s-storage/axonwall-k3s-sync-staged" \
     "${SCRIPT_DIR}/../k3s-storage/axonwall-k3s-pair" \
     config/includes.chroot/usr/share/eluvixos/k3s-storage/
  chmod +x config/includes.chroot/usr/share/eluvixos/k3s-storage/axonwall-k3s-firstboot \
           config/includes.chroot/usr/share/eluvixos/k3s-storage/axonwall-k3s-verify \
           config/includes.chroot/usr/share/eluvixos/k3s-storage/axonwall-k3s-status \
           config/includes.chroot/usr/share/eluvixos/k3s-storage/axonwall-k3s-sync-staged \
           config/includes.chroot/usr/share/eluvixos/k3s-storage/axonwall-k3s-pair
  cp "${SCRIPT_DIR}/../k3s-storage/zfs-operator.yaml" config/includes.chroot/usr/share/eluvixos/k3s/zfs-operator.yaml
elif [[ "${FLAVOR}" == "k3s-storage" ]]; then
  # Fetch K3s binary for Barebones K3s + OpenZFS Storage Host
  # Staged into the plugin dir, not /usr/local/bin (see the
  # axonwall-flavor block above for the layout). A pre-existing
  # staged binary is kept only if its sha256 still matches the
  # resolved pin.
  stage_pinned_k3s "config/includes.chroot/var/lib/eluvixos/core-k3s/bin/k3s"
  # A pre-existing staged k9s is always re-downloaded and
  # re-extracted: the pinned sha256 covers the tarball, not the
  # extracted binary, so there is no digest a staged binary could
  # be verified against.
  K9S_VERSION="0.51.0"
  K9S_SHA256="c3752ad51a5a4015a113819c4eeb6e55a4d0e4b8e652494797532f6fc8161dd7"
  rm -f config/includes.chroot/var/lib/eluvixos/core-k3s/bin/k9s
  echo "[+] Fetching K9s v${K9S_VERSION}..."
  K9S_TAR="$(mktemp -t k9s-XXXXXX.tar.gz)"
  curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 -o "${K9S_TAR}" "https://github.com/derailed/k9s/releases/download/v${K9S_VERSION}/k9s_Linux_amd64.tar.gz"
  echo "${K9S_SHA256}  ${K9S_TAR}" | sha256sum -c -
  tar -xzf "${K9S_TAR}" -C config/includes.chroot/var/lib/eluvixos/core-k3s/bin/ k9s
  chmod 0755 config/includes.chroot/var/lib/eluvixos/core-k3s/bin/k9s
  rm -f "${K9S_TAR}"
  # k3s multicall symlinks in the plugin bin dir (kubectl, crictl,
  # ctr -> k3s). The daemon recreates them on core-k3s reconfigure
  # if they are ever deleted; nothing is linked into /usr/local/bin.
  for _klink in kubectl crictl ctr; do
    ln -sf k3s "config/includes.chroot/var/lib/eluvixos/core-k3s/bin/${_klink}"
  done
  # Verification record for the staged tree (see the helper above).
  write_core_k3s_bundled_json config/includes.chroot/var/lib/eluvixos/core-k3s "${K3S_SHA256:-}" "${K9S_SHA256:-}"
elif [[ "${FLAVOR}" == "vault" ]]; then
# Fetch SeaweedFS binary (Vault Edition storage engine)
WEED_VERSION="4.48"
# Pinned SHA-256 of the upstream release tarball (verified from the
# official GitHub release download, 2026-10-23). Bump with the version.
# NOTE: pin 4.48, not 4.49 -- the 4.49 GitHub release is missing its
# linux binaries. A failed download or checksum mismatch fails the
# build (set -e): this binary IS the vault, so shipping without it --
# or with an unverified copy -- is not an option.
WEED_SHA256="4a7d108384d044d95212d1342cdda9533fa55842c1c9b41f606ca3c8a9561124"
if [[ ! -f config/includes.chroot/usr/sbin/weed ]]; then
  echo "[+] Fetching SeaweedFS v${WEED_VERSION}..."
  WEED_TAR="$(mktemp -t seaweedfs-XXXXXX.tar.gz)"
  curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 -o "${WEED_TAR}" "https://github.com/seaweedfs/seaweedfs/releases/download/${WEED_VERSION}/linux_amd64.tar.gz"
  echo "${WEED_SHA256}  ${WEED_TAR}" | sha256sum -c -
  tar -xzf "${WEED_TAR}" -C config/includes.chroot/usr/sbin/ weed
  chmod +x config/includes.chroot/usr/sbin/weed
  rm -f "${WEED_TAR}"
fi
fi

if [[ "${FLAVOR}" == "axonwall" || "${FLAVOR}" == "minimal" || "${FLAVOR}" == "beaver" ]]; then
  if [[ -f "${SCRIPT_DIR}/../../apps/eluvixd/bin/axonwalld" ]]; then
    cp "${SCRIPT_DIR}/../../apps/eluvixd/bin/axonwalld" config/includes.chroot/usr/sbin/
    chmod +x config/includes.chroot/usr/sbin/axonwalld
  else
    echo "[!] ERROR: apps/eluvixd/bin/axonwalld is missing; cannot build ISO without the daemon." >&2
    exit 1
  fi
fi

if command -v go &>/dev/null; then
  echo "[+] Compiling axonwall-console TUI & Next-Gen Installer..."
  (cd "${SCRIPT_DIR}/../../apps/eluvixos-console" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o bin/axonwall-console .)
fi
if [[ -f "${SCRIPT_DIR}/../../apps/eluvixos-console/bin/axonwall-console" ]]; then
  cp "${SCRIPT_DIR}/../../apps/eluvixos-console/bin/axonwall-console" config/includes.chroot/usr/sbin/
  chmod +x config/includes.chroot/usr/sbin/axonwall-console
else
  echo "[!] ERROR: apps/eluvixos-console/bin/axonwall-console is missing; cannot build ISO without Next-Gen Installer TUI." >&2
  exit 1
fi

if [[ "${FLAVOR}" == "vault" || "${FLAVOR}" == "axonwall" || "${FLAVOR}" == "beaver" ]]; then
  if command -v go &>/dev/null; then
    echo "[+] Compiling axonwall-vault-ui Permafrost Glass Console..."
    (cd "${SCRIPT_DIR}/../../apps/eluvixos-vault-ui" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o bin/axonwall-vault-ui .)
  fi
  if [[ ! -f "${SCRIPT_DIR}/../../apps/eluvixos-vault-ui/bin/axonwall-vault-ui" ]]; then
    echo "[!] ERROR: apps/eluvixos-vault-ui/bin/axonwall-vault-ui is missing; cannot build ISO without Permafrost Glass Console." >&2
    exit 1
  fi
  if [[ "${FLAVOR}" == "vault" ]]; then
    cp "${SCRIPT_DIR}/../../apps/eluvixos-vault-ui/bin/axonwall-vault-ui" config/includes.chroot/usr/sbin/axonwall-vault-ui
    chmod +x config/includes.chroot/usr/sbin/axonwall-vault-ui
    ln -sf axonwall-vault-ui config/includes.chroot/usr/sbin/eluvixos-vault-ui
  else
    cp "${SCRIPT_DIR}/../../apps/eluvixos-vault-ui/bin/axonwall-vault-ui" config/includes.chroot/usr/share/eluvixos/vault/axonwall-vault-ui
    chmod +x config/includes.chroot/usr/share/eluvixos/vault/axonwall-vault-ui
  fi
fi

# AXONWALL_VERSION is loaded from AXONWALL_UKI_VERSION above; bump SHA-256 pins in lockstep.
AXONWALL_AMD64_SHA256="abb2a7f06712b0af6ac0bcdeccf8cc2e8206e21f32bbbd523ae78f55be7da32c"
AXONWALL_UKI_VIRTIO_SHA256="4841cb1a2365f2a4ee92598bab8f48a2edef88e4e21d6bcb19889f2c10537e98"
if [[ "${FLAVOR}" == "axonwall" || "${FLAVOR}" == "beaver" || "${FLAVOR}" == "k3s-storage" ]]; then
  if [[ -f "${SCRIPT_DIR}/../../apps/axonwall-satellite/bin/axonwall-satellite-amd64" ]]; then
    cp "${SCRIPT_DIR}/../../apps/axonwall-satellite/bin/axonwall-satellite-amd64" config/includes.chroot/usr/sbin/axonwall-satellite
  elif [[ ! -f config/includes.chroot/usr/sbin/axonwall-satellite ]]; then
    echo "[+] Downloading Axonwall v${AXONWALL_VERSION} satellite binary..."
    curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 -o config/includes.chroot/usr/sbin/axonwall-satellite "https://github.com/axonwall/axonwall/releases/download/v${AXONWALL_VERSION}/axonwall-linux-amd64"
    echo "${AXONWALL_AMD64_SHA256}  config/includes.chroot/usr/sbin/axonwall-satellite" | sha256sum -c -
  fi
  chmod +x config/includes.chroot/usr/sbin/axonwall-satellite
fi

if [[ "${FLAVOR}" == "axonwall" || "${FLAVOR}" == "beaver" ]]; then
mkdir -p config/includes.chroot/usr/share/eluvixos/satellites/
if [[ -f config/includes.chroot/usr/sbin/axonwall-satellite ]]; then
  cp config/includes.chroot/usr/sbin/axonwall-satellite config/includes.chroot/usr/share/eluvixos/satellites/axonwall-satellite-amd64
  chmod 0755 config/includes.chroot/usr/share/eluvixos/satellites/axonwall-satellite-amd64
fi
mkdir -p config/includes.chroot/usr/lib/eluvixos/edge/slot-A
_uki_dst="config/includes.chroot/usr/lib/eluvixos/edge/slot-A/axonwall-edge-sku-vm-virtio.efi"
if [[ -f "${SCRIPT_DIR}/../edge-uki/output/axonwall-edge-sku-vm-virtio.efi" ]]; then
  cp "${SCRIPT_DIR}/../edge-uki/output/axonwall-edge-sku-vm-virtio.efi" "${_uki_dst}"
elif [[ ! -f "${_uki_dst}" ]]; then
  echo "[+] Downloading signed Axonwall Edge UKI v${AXONWALL_VERSION} (sku-vm-virtio)..."
  curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 -o "${_uki_dst}" "https://github.com/axonwall/axonwall/releases/download/v${AXONWALL_VERSION}/axonwall-edge-sku-vm-virtio.efi"
  echo "${AXONWALL_UKI_VIRTIO_SHA256}  ${_uki_dst}" | sha256sum -c -
fi
if [[ -n "${AXONWALL_UKI_SIGNING_CERT_FILE:-}" ]]; then
  sbverify --cert "${AXONWALL_UKI_SIGNING_CERT_FILE}" "${_uki_dst}"
elif [[ "${REQUIRE_SIGNED_UKI:-0}" == "1" ]]; then
  echo "[!] ERROR: Refusing to embed unverified Edge UKI (AXONWALL_UKI_SIGNING_CERT_FILE unset)." >&2
  exit 1
fi
chmod 0644 "${_uki_dst}"
# Stage bundled Vigilante Helm charts locally so K3s HelmChart deployments never rely on external charts.vigilante.local DNS
rm -rf config/includes.chroot/usr/share/eluvixos/vigilante/charts
for _vchart in "${SCRIPT_DIR}"/../../packages/vigilante_lib/src/modules/*/charts/*; do
  if [[ -d "${_vchart}" ]]; then
    _cname="$(basename "${_vchart}")"
    mkdir -p "config/includes.chroot/usr/share/eluvixos/vigilante/charts/${_cname}"
    cp -r "${_vchart}/." "config/includes.chroot/usr/share/eluvixos/vigilante/charts/${_cname}/"
  fi
done
fi

if [[ "${FLAVOR}" == "axonwall" || "${FLAVOR}" == "minimal" || "${FLAVOR}" == "beaver" ]]; then
# Bundle EluvixOS Web Console (Next.js standalone) and Controller into /opt/eluvixos/
echo "[+] Bundling EluvixOS Web Console & Controller into /opt/eluvixos..."
mkdir -p config/includes.chroot/opt/eluvixos/apps/eluvixos
mkdir -p config/includes.chroot/opt/eluvixos/apps/eluvixos-controller/dist

if [[ -d "${SCRIPT_DIR}/../../apps/eluvixos/.next/standalone" ]]; then
  cp -r "${SCRIPT_DIR}/../../apps/eluvixos/.next/standalone/"* config/includes.chroot/opt/eluvixos/
  mkdir -p config/includes.chroot/opt/eluvixos/apps/eluvixos/.next/
  mkdir -p config/includes.chroot/opt/eluvixos/.next/
  if [[ -d "${SCRIPT_DIR}/../../apps/eluvixos/.next/static" ]]; then
    cp -r "${SCRIPT_DIR}/../../apps/eluvixos/.next/static" config/includes.chroot/opt/eluvixos/apps/eluvixos/.next/
    cp -r "${SCRIPT_DIR}/../../apps/eluvixos/.next/static" config/includes.chroot/opt/eluvixos/.next/
  fi
  if [[ -d "${SCRIPT_DIR}/../../apps/eluvixos/public" ]]; then
    cp -r "${SCRIPT_DIR}/../../apps/eluvixos/public" config/includes.chroot/opt/eluvixos/apps/eluvixos/
    cp -r "${SCRIPT_DIR}/../../apps/eluvixos/public" config/includes.chroot/opt/eluvixos/
  fi
else
  echo "[!] ERROR: apps/eluvixos/.next/standalone is missing (run the Next.js production build first); cannot build ISO without the web console." >&2
  exit 1
fi

if [[ -f "${SCRIPT_DIR}/../../apps/eluvixos-controller/dist/index.js" ]]; then
  cp "${SCRIPT_DIR}/../../apps/eluvixos-controller/dist/index.js" config/includes.chroot/opt/eluvixos/apps/eluvixos-controller/dist/
  cp "${SCRIPT_DIR}/../../apps/eluvixos-controller/package.json" config/includes.chroot/opt/eluvixos/apps/eluvixos-controller/
else
  echo "[!] ERROR: apps/eluvixos-controller/dist/index.js is missing (run the controller build first); cannot build ISO without the controller." >&2
  exit 1
fi
for _cdist in axonwallctl.js axonwall-mcp.js axonwall-tui.js eluvixctl.js eluvixos-mcp.js eluvixos-tui.js headscale.js; do
  if [[ -f "${SCRIPT_DIR}/../../apps/eluvixos-controller/dist/${_cdist}" ]]; then
    cp "${SCRIPT_DIR}/../../apps/eluvixos-controller/dist/${_cdist}" config/includes.chroot/opt/eluvixos/apps/eluvixos-controller/dist/
  fi
done
# Stage opt-in unprivileged EluvixProviderAgent worker, unit, sysusers & env template (disabled by default)
if [[ -f "${SCRIPT_DIR}/../../apps/eluvixos-controller/dist/provider-agent.mjs" ]]; then
  mkdir -p config/includes.chroot/usr/lib/eluvixos/provider-agent \
           config/includes.chroot/etc/systemd/system \
           config/includes.chroot/usr/lib/sysusers.d \
           config/includes.chroot/etc/eluvixos
  cp "${SCRIPT_DIR}/../../apps/eluvixos-controller/dist/provider-agent.mjs" config/includes.chroot/usr/lib/eluvixos/provider-agent/agent.mjs
  chmod 0755 config/includes.chroot/usr/lib/eluvixos/provider-agent/agent.mjs
  cp "${SCRIPT_DIR}/../debian/eluvix-provider-agent.service" config/includes.chroot/etc/systemd/system/eluvix-provider-agent.service
  chmod 0644 config/includes.chroot/etc/systemd/system/eluvix-provider-agent.service
  cp "${SCRIPT_DIR}/../debian/eluvix-provider-agent.sysusers" config/includes.chroot/usr/lib/sysusers.d/eluvix-provider-agent.conf
  chmod 0644 config/includes.chroot/usr/lib/sysusers.d/eluvix-provider-agent.conf
  cp "${SCRIPT_DIR}/../debian/provider-agent.env.example" config/includes.chroot/etc/eluvixos/provider-agent.env.example
  chmod 0640 config/includes.chroot/etc/eluvixos/provider-agent.env.example
  _pa_exec_script="$(awk -F= '/^ExecStart=/{print $2}' config/includes.chroot/etc/systemd/system/eluvix-provider-agent.service | awk '{print $2}')"
  if [[ -z "${_pa_exec_script}" || ! -f "config/includes.chroot${_pa_exec_script}" ]]; then
    echo "[!] ERROR: eluvix-provider-agent.service ExecStart script '${_pa_exec_script}' is missing from staged ISO tree." >&2
    exit 1
  fi
else
  echo "[!] ERROR: apps/eluvixos-controller/dist/provider-agent.mjs is missing (run the controller build first)." >&2
  exit 1
fi
if [[ -f config/includes.chroot/usr/local/bin/axonwallctl ]]; then
  chmod +x config/includes.chroot/usr/local/bin/axonwallctl
fi
if [[ -f config/includes.chroot/usr/local/bin/axonwall-tui ]]; then
  chmod +x config/includes.chroot/usr/local/bin/axonwall-tui
fi
fi

# Refresh eluvix* brand-primary symlinks (pruning any stale links from prior flavor runs)
rm -f config/includes.chroot/usr/sbin/eluvixd \
      config/includes.chroot/usr/sbin/eluvixos-console \
      config/includes.chroot/usr/sbin/eluvixos-satellite \
      config/includes.chroot/usr/local/bin/eluvixctl \
      config/includes.chroot/usr/local/bin/eluvixos-*
[[ -f config/includes.chroot/usr/sbin/axonwalld ]] && ln -sf axonwalld config/includes.chroot/usr/sbin/eluvixd
[[ -f config/includes.chroot/usr/sbin/axonwall-console ]] && ln -sf axonwall-console config/includes.chroot/usr/sbin/eluvixos-console
[[ -f config/includes.chroot/usr/sbin/axonwall-satellite ]] && ln -sf axonwall-satellite config/includes.chroot/usr/sbin/eluvixos-satellite
[[ -f config/includes.chroot/usr/local/bin/axonwallctl ]] && ln -sf axonwallctl config/includes.chroot/usr/local/bin/eluvixctl
for _iso_bin in config/includes.chroot/usr/local/bin/axonwall-*; do
  [[ -f "${_iso_bin}" && ! -L "${_iso_bin}" ]] || continue
  _bn="$(basename "${_iso_bin}")"
  ln -sf "${_bn}" "config/includes.chroot/usr/local/bin/eluvixos-${_bn#axonwall-}"
done

# Myelin pure-Go disk provisioner, partitioner & Day-2 lifecycle engine (pinned v0.3.0)
MYELIN_VERSION="0.3.0"
MYELIN_SHA256="62eda0dd148cc1058952d5af1733703767b75dd3ddf260573fdb1c59527cfdd8"
mkdir -p config/includes.chroot/usr/sbin config/includes.chroot/etc/eluvixos/myelin
if [[ ! -f config/includes.chroot/usr/sbin/myelin ]]; then
  echo "[+] Downloading Myelin v${MYELIN_VERSION} binary..."
  curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 -o config/includes.chroot/usr/sbin/myelin "https://github.com/axonwall/myelin/releases/download/v${MYELIN_VERSION}/myelin-linux-amd64"
  echo "${MYELIN_SHA256}  config/includes.chroot/usr/sbin/myelin" | sha256sum -c -
  chmod 755 config/includes.chroot/usr/sbin/myelin
fi
if [[ -d "${SCRIPT_DIR}/../myelin" ]]; then
  cp "${SCRIPT_DIR}/../myelin/"*.manifest.yaml config/includes.chroot/etc/eluvixos/myelin/ 2>/dev/null || true
  chmod 0644 config/includes.chroot/etc/eluvixos/myelin/*.manifest.yaml 2>/dev/null || true
fi

# NOTE: TLS certificates are intentionally NOT generated here. A key baked into the
# ISO would be identical on every appliance. axonwall-firstboot generates a unique one.
rm -rf config/includes.chroot/etc/eluvixos/certs

# Ensure post-base-installer and finish-install hooks in installer are executable
find config/includes.installer/ -type f -path "*.d/*" -exec chmod +x {} + 2>/dev/null || true
chmod +x config/includes.installer/usr/lib/eluvixos/* 2>/dev/null || true

# Pre-cache bootloader packages so debian-installer offline installations succeed without network/disc prompts
# R4-D-M5: this block exists so offline d-i installs have GRUB cached. A
# failed apt-get or an empty copy used to be swallowed (`|| true` +
# stderr to /dev/null), so the ISO still printed "[✓] Successfully
# built…" with no cached GRUB packages and the failure only surfaced at
# install time. Fail the build loudly instead, and verify the expected
# bootloader .debs actually landed before continuing.
echo "[+] Pre-caching offline bootloader packages for BIOS & UEFI..."
mkdir -p config/includes.chroot/var/cache/apt/archives/
TMP_GRUB_CACHE="$(mktemp -d)"
mkdir -p "${TMP_GRUB_CACHE}/partial"
trap 'rm -rf "${TMP_GRUB_CACHE}"' EXIT
apt-get update -qq || { echo "[!] ERROR: apt-get update failed; cannot pre-cache offline bootloader packages." >&2; exit 1; }
apt-get -o Dir::Cache::Archives="${TMP_GRUB_CACHE}" install -d --reinstall -y --no-install-recommends \
  grub-pc \
  grub-pc-bin \
  grub2-common \
  grub-common \
  ucf \
  os-prober || { echo "[!] ERROR: failed to download BIOS bootloader packages (grub-pc set) for the offline pre-cache." >&2; exit 1; }
_uefi_pkgs=(
  grub-efi-amd64
  grub-efi-amd64-bin
  grub-efi-amd64-signed
  shim-signed
  efibootmgr
)
for _opt_uefi_pkg in shim-helpers-amd64-signed shim-unsigned; do
  if apt-cache show "${_opt_uefi_pkg}" >/dev/null 2>&1; then
    _uefi_pkgs+=("${_opt_uefi_pkg}")
  fi
done
apt-get -o Dir::Cache::Archives="${TMP_GRUB_CACHE}" install -d --reinstall -y --no-install-recommends "${_uefi_pkgs[@]}" || { echo "[!] ERROR: failed to download UEFI bootloader packages (grub-efi-amd64 set) for the offline pre-cache." >&2; exit 1; }
cp "${TMP_GRUB_CACHE}"/*.deb config/includes.chroot/var/cache/apt/archives/ || { echo "[!] ERROR: failed to copy downloaded bootloader .debs into config/includes.chroot/var/cache/apt/archives/." >&2; exit 1; }
rm -rf "${TMP_GRUB_CACHE}"
for _req_boot_deb in "grub-pc_" "grub-efi-amd64_"; do
  if ! compgen -G "config/includes.chroot/var/cache/apt/archives/${_req_boot_deb}*.deb" >/dev/null; then
    echo "[!] ERROR: expected bootloader package '${_req_boot_deb}*.deb' is missing from config/includes.chroot/var/cache/apt/archives/ -- offline d-i installs would have no GRUB cached." >&2
    exit 1
  fi
done

mkdir -p config/preseed
cat << 'CONSOLE_PRESEED_EOF' > config/preseed/console-setup.cfg.chroot
keyboard-configuration keyboard-configuration/layoutcode string us
keyboard-configuration keyboard-configuration/variantcode string
keyboard-configuration keyboard-configuration/modelcode string pc105
console-setup console-setup/charmap47 select UTF-8
console-setup console-setup/codeset47 select # Latin1 and Latin5 - western Europe and Turkic languages
console-setup console-setup/fontface47 select Fixed
console-setup console-setup/fontsize-fb47 select 8x16
CONSOLE_PRESEED_EOF

if [[ "${FLAVOR}" == "axonwall" || "${FLAVOR}" == "minimal" || "${FLAVOR}" == "beaver" ]]; then
# Preseed slapd in live-build chroot so package installation does not prompt or create unconfigured DB
cat << 'PRESEED_EOF' > config/preseed/slapd.cfg.chroot
slapd slapd/no_configuration boolean true
PRESEED_EOF
fi

# 4. Define package list to install in image
mkdir -p config/package-lists
if [[ "${FLAVOR}" == "vault" ]]; then
# Vault Edition package set: base OS + storage + admin tooling only.
# The firewall service stack (suricata, kea, unbound, frr, strongswan,
# openvpn, conntrackd, keepalived, wireguard-tools, samba, nfs, iscsi)
# and the LDAP/SSSD stack are absent -- there is nothing to disable.
cat << 'EOF' > config/package-lists/axonwall.list.chroot
linux-image-amd64
live-boot
live-boot-initramfs-tools
live-config
live-config-systemd
user-setup
sudo
firmware-linux-free
firmware-realtek
firmware-atheros
firmware-bnx2
firmware-bnx2x
firmware-iwlwifi
intel-microcode
amd64-microcode
systemd
systemd-sysv
console-setup
plymouth
plymouth-label
fontconfig
fontconfig-config
fonts-dejavu-core
grub-pc
grub-pc-bin
grub-efi-amd64-bin
efibootmgr
dosfstools
mtools
e2fsprogs
squashfs-tools
ucf
os-prober
isolinux
syslinux
syslinux-common
extlinux
nftables
iproute2
ethtool
pciutils
tcpdump
curl
wget
jq
ca-certificates
net-tools
dnsutils
bind9-host
nmap
kubectl
mkcert
zsh
vim
neovim
less
binutils
zstd
xz-utils
bzip2
unzip
btop
htop
sysstat
iotop
iftop
slurm
starship
zoxide
zsh-autosuggestions
zsh-syntax-highlighting
tmux
fzf
ripgrep
fd-find
bat
mtr-tiny
openssl
kmod
procps
iputils-ping
nano
locales
rsync
python3
mdadm
gdisk
parted
smartmontools
linux-headers-amd64
zfs-dkms
zfsutils-linux
zfs-zed
zfs-initramfs
cryptsetup
systemd-cryptsetup
tpm2-tools
xfsprogs
btrfs-progs
snapper
dbus
etckeeper
git
openssh-server
openssh-client
libpam-modules
chrony
rkhunter
chkrootkit
yara
unhide
lynis
debsums
bpftool
python3-drgn
linux-perf
EOF
elif [[ "${FLAVOR}" == "k3s-storage" ]]; then
# K3s + OpenZFS Storage Host package set: lean Vault base OS + OpenZFS +
# wireguard-tools + bridge-utils + iptables for K3s Flannel WireGuard & CNI.
cat << 'EOF' > config/package-lists/axonwall.list.chroot
linux-image-amd64
live-boot
live-boot-initramfs-tools
live-config
live-config-systemd
user-setup
sudo
firmware-linux-free
firmware-realtek
firmware-atheros
firmware-bnx2
firmware-bnx2x
firmware-iwlwifi
intel-microcode
amd64-microcode
systemd
systemd-sysv
console-setup
plymouth
plymouth-label
fontconfig
fontconfig-config
fonts-dejavu-core
grub-pc
grub-pc-bin
grub-efi-amd64-bin
efibootmgr
dosfstools
mtools
e2fsprogs
squashfs-tools
ucf
os-prober
isolinux
syslinux
syslinux-common
extlinux
nftables
iptables
wireguard-tools
bridge-utils
iproute2
ethtool
pciutils
tcpdump
curl
wget
jq
ca-certificates
net-tools
dnsutils
bind9-host
nmap
kubectl
mkcert
zsh
vim
neovim
less
binutils
zstd
xz-utils
bzip2
unzip
btop
htop
sysstat
iotop
iftop
slurm
starship
zoxide
zsh-autosuggestions
zsh-syntax-highlighting
tmux
fzf
ripgrep
fd-find
bat
mtr-tiny
openssl
kmod
procps
iputils-ping
nano
locales
rsync
python3
mdadm
gdisk
parted
smartmontools
linux-headers-amd64
zfs-dkms
zfsutils-linux
zfs-zed
zfs-initramfs
cloud-init
cloud-guest-utils
cryptsetup
systemd-cryptsetup
tpm2-tools
xfsprogs
btrfs-progs
snapper
dbus
etckeeper
git
openssh-server
openssh-client
libpam-modules
chrony
rkhunter
chkrootkit
yara
unhide
lynis
debsums
bpftool
python3-drgn
linux-perf
EOF
elif [[ "${FLAVOR}" == "minimal" ]]; then
# Minimal Edition package set: zero-role control plane + OpenZFS +
# EluvixOS control plane, Web UI, local POSIX auth, and base system tooling.
cat << 'EOF' > config/package-lists/axonwall.list.chroot
linux-image-amd64
live-boot
live-boot-initramfs-tools
live-config
live-config-systemd
user-setup
sudo
firmware-linux-free
firmware-realtek
firmware-atheros
firmware-bnx2
firmware-bnx2x
firmware-iwlwifi
intel-microcode
amd64-microcode
systemd
systemd-sysv
console-setup
plymouth
plymouth-label
fontconfig
fontconfig-config
fonts-dejavu-core
grub-pc
grub-pc-bin
grub-efi-amd64-bin
efibootmgr
dosfstools
mtools
e2fsprogs
squashfs-tools
ucf
os-prober
isolinux
syslinux
syslinux-common
extlinux
nftables
iproute2
sqlite3
conntrack
ethtool
pciutils
curl
wget
jq
ca-certificates
nodejs
less
binutils
zstd
xz-utils
bzip2
unzip
openssl
kmod
procps
iputils-ping
nano
locales
rsync
python3
mdadm
gdisk
parted
smartmontools
linux-headers-amd64
zfs-dkms
zfsutils-linux
zfs-zed
zfs-initramfs
cloud-init
cloud-guest-utils
cryptsetup
systemd-cryptsetup
tpm2-tools
xfsprogs
btrfs-progs
snapper
dbus
openssh-server
openssh-client
libpam-modules
chrony
EOF
else
cat << 'EOF' > config/package-lists/axonwall.list.chroot
linux-image-amd64
live-boot
live-boot-initramfs-tools
live-config
live-config-systemd
user-setup
sudo
firmware-linux-free
firmware-realtek
firmware-atheros
firmware-bnx2
firmware-bnx2x
firmware-iwlwifi
intel-microcode
amd64-microcode
systemd
systemd-sysv
console-setup
plymouth
plymouth-label
fontconfig
fontconfig-config
fonts-dejavu-core
grub-pc
grub-pc-bin
grub-efi-amd64-bin
efibootmgr
dosfstools
mtools
e2fsprogs
squashfs-tools
ucf
os-prober
isolinux
syslinux
syslinux-common
extlinux
nftables
iproute2
wireguard-tools
sqlite3
kea-dhcp4-server
unbound
dns-root-data
conntrack
ethtool
pciutils
curl
wget
jq
ca-certificates
nodejs
less
binutils
zstd
xz-utils
bzip2
unzip
openssl
kmod
procps
iputils-ping
nano
locales
rsync
python3
mdadm
gdisk
parted
smartmontools
linux-headers-amd64
zfs-dkms
zfsutils-linux
zfs-zed
zfs-initramfs
cloud-init
cloud-guest-utils
cryptsetup
systemd-cryptsetup
tpm2-tools
xfsprogs
btrfs-progs
snapper
dbus
openssh-server
openssh-client
libpam-modules
chrony
EOF
fi

if [[ "${FLAVOR}" == "beaver" ]]; then
  # Beaver ingest daemon packages on top of the full EluvixOS list.
  printf '%s\n' rsyslog rsyslog-gnutls rsyslog-omhttp >> config/package-lists/axonwall.list.chroot
fi

# Stage EluvixOS Custom Hardened Kernel Builder onto deployed hosts
if [[ "${FLAVOR}" == "axonwall" || "${FLAVOR}" == "beaver" || "${FLAVOR}" == "k3s-storage" ]]; then
  if [[ -d "${SCRIPT_DIR}/../kernel/fragments" && -f "${SCRIPT_DIR}/../kernel/build-kernel.sh" ]]; then
    echo "[+] Staging EluvixOS Hardened Kernel Builder (/usr/share/eluvixos/kernel-builder)..."
    mkdir -p config/includes.chroot/usr/share/eluvixos/kernel-builder/fragments
    cp "${SCRIPT_DIR}/../kernel/build-kernel.sh" config/includes.chroot/usr/share/eluvixos/kernel-builder/build-kernel.sh
    cp "${SCRIPT_DIR}/../kernel/README.md" config/includes.chroot/usr/share/eluvixos/kernel-builder/README.md || true
    cp "${SCRIPT_DIR}/../kernel/fragments/"* config/includes.chroot/usr/share/eluvixos/kernel-builder/fragments/
    chmod 0755 config/includes.chroot/usr/share/eluvixos/kernel-builder/build-kernel.sh
  fi
fi

# Include prebuilt EluvixOS custom hardened kernel .deb packages when available
# R4-D-M3: refuse to stage a host-CPU-locked (--march native) kernel .deb.
# build-kernel.sh refuses --march native outright; this is the second line
# of defence for a .deb built by an older builder version, whose manifest
# records "march": "native".
if [[ -f "${SCRIPT_DIR}/../kernel/output/build-manifest.json" ]] && grep -q '"march": "native"' "${SCRIPT_DIR}/../kernel/output/build-manifest.json"; then
  echo "[!] ERROR: packaging/kernel/output/build-manifest.json records \"march\": \"native\" -- the prebuilt kernel .deb is locked to the build host's CPU and must not be staged into the ISO. Rebuild it with a named baseline (e.g. --march x86-64-v3)." >&2
  exit 1
fi
if compgen -G "${SCRIPT_DIR}/../kernel/output/linux-image-*axonwall*.deb" >/dev/null; then
  echo "[+] Installing prebuilt EluvixOS custom hardened kernel .deb packages into chroot..."
  mkdir -p config/packages.chroot
  cp "${SCRIPT_DIR}/../kernel/output/linux-image-"*axonwall*.deb config/packages.chroot/
  if compgen -G "${SCRIPT_DIR}/../kernel/output/linux-headers-*axonwall*.deb" >/dev/null; then
    cp "${SCRIPT_DIR}/../kernel/output/linux-headers-"*axonwall*.deb config/packages.chroot/
  fi
fi

# Stage sovereign Node.js 24.24.0 LTS from apt.eluvix.com (Debian 13 ships Node 20.x)
echo "[+] Staging Node.js 24.24.0 LTS .deb from apt.eluvix.com..."
mkdir -p config/packages.chroot
_node_deb="config/packages.chroot/nodejs_24.24.0-1eluvix1_amd64.deb"
curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 \
  -o "${_node_deb}" \
  "https://apt.eluvix.com/pool/nodejs-v24.24.0-1/nodejs_24.24.0-1eluvix1_amd64.deb"
echo "4a45c813f2a02a6ad0b3a296a5ef409f1fdd5a3d8324d3b2e655391e5c109fe6  ${_node_deb}" | sha256sum -c -

# 5. Build ISO (stage-by-stage so snapshot Valid-Until override covers lb installer too without leaking into squashfs)
echo "[+] Executing lb bootstrap/chroot/installer/binary..."
mkdir -p config/includes.chroot/etc/apt/apt.conf.d
printf 'Acquire::Check-Valid-Until "false";\n' > config/includes.chroot/etc/apt/apt.conf.d/99axonwall-build-snapshot.conf
lb bootstrap
lb chroot
lb installer
rm -f config/includes.chroot/etc/apt/apt.conf.d/99axonwall-build-snapshot.conf \
      chroot/etc/apt/apt.conf.d/99axonwall-build-snapshot.conf
lb binary

# 6. Move output image
if [[ -f live-image-amd64.hybrid.iso ]]; then
  mv live-image-amd64.hybrid.iso "${OUTPUT_DIR}/${ISO_NAME}"
  chmod 0755 "${OUTPUT_DIR}"
  chmod 0644 "${OUTPUT_DIR}/${ISO_NAME}"
  (cd "${OUTPUT_DIR}" && sha256sum "${ISO_NAME}" > "${ISO_NAME}.sha256")
  if [[ -x "${REPO_ROOT}/scripts/stamp-myelin-manifests.sh" && -f binary/live/filesystem.squashfs ]]; then
    "${REPO_ROOT}/scripts/stamp-myelin-manifests.sh" binary/live/filesystem.squashfs "${OUTPUT_DIR}"
  fi
  # Audit M-09: record the snapshot timestamp (and flavor) the ISO payload
  # was built from, so any ISO can be traced back to its package set.
  {
    echo "iso=${ISO_NAME}"
    echo "flavor=${FLAVOR}"
    echo "debian_snapshot_timestamp=${SNAPSHOT_TIMESTAMP}"
    echo "debian_snapshot_base=${SNAPSHOT_BASE}"
    echo "debian_security_snapshot_base=${SNAPSHOT_SECURITY_BASE}"
    echo "built_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  } > "${OUTPUT_DIR}/build-info.txt"
  echo "=================================================="
  echo "[✓] Successfully built EluvixOS Appliance ISO:"
  echo "    ${OUTPUT_DIR}/${ISO_NAME}"
  echo "    Debian snapshot: ${SNAPSHOT_TIMESTAMP}"
  echo "=================================================="
else
  echo "[!] Error: live-image-amd64.hybrid.iso was not generated in $(pwd)"
  exit 1
fi
