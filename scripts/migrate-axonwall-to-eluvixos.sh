#!/usr/bin/env bash
set -euo pipefail

# migrate-axonwall-to-eluvixos.sh
# Reusable, idempotent, non-rebooting bridge script to migrate legacy Axonwall
# appliances (/etc/axonwall, /var/lib/axonwall, github.com/axonwall/axonwall)
# to EluvixOS (/etc/eluvixos, /var/lib/eluvixos, github.com/Eluvixos/eluvixos).
#
# On ZFSBootMenu (ZBM) hosts where zroot/data/axonwall is mounted on
# /var/lib/axonwall, this script temporarily bind-mounts /var/lib/axonwall onto
# /var/lib/eluvixos during the update so axonwall-update writes LDAP backups and
# slot_versions.json to zroot/data/axonwall rather than the root BE, then updates
# /etc/fstab ONLY inside the newly staged BE so the old BE remains untouched
# for instant rollback.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEFAULT_TARGET_VER="0.34.2"
if [ -s "${SCRIPT_DIR}/../VERSION" ]; then
  DEFAULT_TARGET_VER="$(tr -d 'v[:space:]' < "${SCRIPT_DIR}/../VERSION")"
fi
TARGET_VER="${DEFAULT_TARGET_VER}"
PUBKEY_SRC=""
UPDATER_SRC=""
DRY_RUN=0
DID_BIND_VAR=0

cleanup() {
  local rc=$?
  if [ "$DID_BIND_VAR" -eq 1 ]; then
    umount /var/lib/eluvixos 2>/dev/null || true
  fi
  if [ -n "${TMPDIR_CHK:-}" ] && [ -d "${TMPDIR_CHK:-}" ]; then
    rm -rf "$TMPDIR_CHK"
  fi
  if [ -d /tmp/mnt-eluvixos-be ]; then
    umount /tmp/mnt-eluvixos-be 2>/dev/null || true
    rmdir /tmp/mnt-eluvixos-be 2>/dev/null || true
  fi
  exit "$rc"
}
trap cleanup EXIT

usage() {
  cat <<EOF
Usage: migrate-axonwall-to-eluvixos.sh [options]

Options:
  --version <ver>    Target EluvixOS version (default: ${DEFAULT_TARGET_VER})
  --pubkey <path>    Path to EluvixOS release-signing.pub (required)
  --updater <path>   Path to EluvixOS axonwall-update script (required)
  --dry-run          Run pre-flight checks, backups, directory migration, and
                     cryptographic signature verification, then exit without
                     invoking axonwall-update.
  -h, --help         Show this help message.
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --version)
      TARGET_VER="${2:-}"; shift 2 ;;
    --pubkey)
      PUBKEY_SRC="${2:-}"; shift 2 ;;
    --updater)
      UPDATER_SRC="${2:-}"; shift 2 ;;
    --dry-run)
      DRY_RUN=1; shift ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      echo "[-] ERROR: Unknown option: $1" >&2
      usage >&2
      exit 1 ;;
  esac
done

TARGET_VER="${TARGET_VER#v}"

# 1. Pre-flight checks
if [ "$(id -u)" -ne 0 ]; then
  echo "[-] ERROR: This script must be run as root." >&2
  exit 1
fi

if [ -z "$PUBKEY_SRC" ] || [ ! -r "$PUBKEY_SRC" ]; then
  echo "[-] ERROR: --pubkey must point to a readable file (got: '${PUBKEY_SRC}')." >&2
  exit 1
fi

if [ -z "$UPDATER_SRC" ] || [ ! -r "$UPDATER_SRC" ]; then
  echo "[-] ERROR: --updater must point to a readable file (got: '${UPDATER_SRC}')." >&2
  exit 1
fi

if [ ! -d /etc/axonwall ]; then
  echo "[-] ERROR: Legacy /etc/axonwall directory not found." >&2
  exit 1
fi

ROOT_FSTYPE="$(findmnt -no FSTYPE / 2>/dev/null || true)"
ROOT_SOURCE="$(findmnt -no SOURCE / 2>/dev/null || true)"
MODE=""
if [ -f /etc/axonwall/install-mode ]; then
  MODE="$(tr -d ' \t\r\n' < /etc/axonwall/install-mode 2>/dev/null || true)"
fi
if [ -z "$MODE" ]; then
  case "$ROOT_FSTYPE" in
    btrfs) MODE="btrfs" ;;
    zfs)   MODE="zbm" ;;
    *)     MODE="$ROOT_FSTYPE" ;;
  esac
fi

AVAIL_GB="$(df -BG --output=avail / | tail -n 1 | tr -dc '0-9')"
if [ -z "$AVAIL_GB" ] || [ "$AVAIL_GB" -lt 4 ]; then
  echo "[-] ERROR: Insufficient free space on / (${AVAIL_GB:-0}G available; >= 4G required)." >&2
  exit 1
fi

if [ "$ROOT_FSTYPE" = "zfs" ] && command -v zpool >/dev/null 2>&1; then
  POOL_HEALTH="$(zpool status -x 2>&1 || true)"
  echo "[*] ZFS pool check: ${POOL_HEALTH}"
  if ! printf '%s' "$POOL_HEALTH" | grep -qi "all pools are healthy"; then
    echo "[-] ERROR: ZFS pool is not healthy: ${POOL_HEALTH}" >&2
    exit 1
  fi
fi

echo "[*] Pre-flight OK: host=$(hostname) fstype=${ROOT_FSTYPE} source=${ROOT_SOURCE} mode=${MODE} avail=${AVAIL_GB}G target=v${TARGET_VER}"

# 2. Pre-migration backups (idempotent)
TS="$(date +%Y%m%d%H%M%S)"
mkdir -p /var/backups
TAR_PATH="/var/backups/axonwall-etc-pre-eluvixos-${TS}.tar.gz"
tar -czf "$TAR_PATH" -C /etc axonwall
echo "[+] Backed up /etc/axonwall -> ${TAR_PATH}"

if [ "$ROOT_FSTYPE" = "btrfs" ] && command -v snapper >/dev/null 2>&1; then
  SNAP_ID="$(snapper -c root create --print-number --description "Pre-EluvixOS-${TARGET_VER} migration" 2>/dev/null || true)"
  echo "[+] Created Snapper pre-migration snapshot: #${SNAP_ID:-unknown}"
fi

if [ "$ROOT_FSTYPE" = "zfs" ] && command -v zfs >/dev/null 2>&1 && [ -n "$ROOT_SOURCE" ]; then
  SNAP_NAME="${ROOT_SOURCE}@pre-eluvixos-${TARGET_VER}"
  if zfs list -t snapshot "$SNAP_NAME" >/dev/null 2>&1; then
    echo "[*] ZFS snapshot already exists: ${SNAP_NAME}"
  else
    zfs snapshot -r "$SNAP_NAME"
    echo "[+] Created ZFS snapshot: ${SNAP_NAME}"
  fi
fi

# 3. Migrate config & state directories (non-destructive copy)
# Quiesce background auto-updater on the live legacy host FIRST so it cannot
# stage a competing Boot Environment or overwrite zpool bootfs mid-migration.
printf '{"enabled":false,"rebootPolicy":"stage-only"}\n' > /etc/axonwall/auto-update.json
chmod 0644 /etc/axonwall/auto-update.json

if [ ! -f /etc/eluvixos/firewall.yaml ]; then
  mkdir -p /etc/eluvixos
  cp -a /etc/axonwall/. /etc/eluvixos/
  echo "[+] Copied /etc/axonwall/. -> /etc/eluvixos/"
else
  echo "[*] /etc/eluvixos/firewall.yaml already present; preserving existing /etc/eluvixos"
fi

printf '{"enabled":false,"rebootPolicy":"stage-only"}\n' > /etc/eluvixos/auto-update.json
chmod 0644 /etc/eluvixos/auto-update.json
echo "[+] Quiesced auto-update on /etc/axonwall and /etc/eluvixos (stage-only, enabled=false)"

# Rewrite legacy /run/axonwall, /run/eluvixosd, /etc/axonwall, and /var/lib/axonwall
# socket/config paths atomically (preserving mode & ownership, never following symlinks).
rewrite_legacy_paths_in_file() {
  local target="$1"
  [ -f "$target" ] && [ ! -L "$target" ] || return 0
  grep -qE '/(run|etc|var/lib)/(axonwall|eluvixosd)/' "$target" 2>/dev/null || return 0
  local dir base tmp mode owner
  dir="$(dirname "$target")"
  base="$(basename "$target")"
  mode="$(stat -c '%a' "$target" 2>/dev/null || echo '0600')"
  owner="$(stat -c '%u:%g' "$target" 2>/dev/null || echo '0:0')"
  tmp="$(mktemp "${dir}/.${base}.XXXXXX")"
  sed \
    -e 's|/run/axonwall/|/run/eluvixos/|g' \
    -e 's|/run/eluvixosd/|/run/eluvixos/|g' \
    -e 's|/etc/axonwall/|/etc/eluvixos/|g' \
    -e 's|/var/lib/axonwall/|/var/lib/eluvixos/|g' \
    "$target" > "$tmp"
  chown "$owner" "$tmp" 2>/dev/null || true
  chmod "$mode" "$tmp" 2>/dev/null || true
  mv -f "$tmp" "$target"
  echo "[+] Rewrote legacy Axonwall runtime paths in ${target}"
}

for _cfg in /etc/eluvixos/axonwall.env /etc/eluvixos/controller.env /etc/eluvixos/haproxy.cfg; do
  rewrite_legacy_paths_in_file "$_cfg"
done
if [ -d /etc/eluvixos/managed ]; then
  while IFS= read -r -d '' _mfile; do
    rewrite_legacy_paths_in_file "$_mfile"
  done < <(find /etc/eluvixos/managed -type f \( -name '*.json' -o -name '*.yaml' -o -name '*.yml' -o -name '*.cfg' -o -name '*.conf' -o -name '*.env' \) -print0 2>/dev/null)
fi

# Preserve any legacy /usr/lib/axonwall/edge UKI images and live /run/libvirt/qemu/axonwall-edge-100 assets
if [ -d /usr/lib/axonwall/edge ]; then
  mkdir -p /usr/lib/eluvixos/edge
  cp -rn /usr/lib/axonwall/edge/. /usr/lib/eluvixos/edge/ 2>/dev/null || true
  echo "[+] Preserved /usr/lib/axonwall/edge -> /usr/lib/eluvixos/edge"
fi
if [ -d /run/libvirt/qemu/axonwall-edge-100 ] && [ -n "$(ls -A /run/libvirt/qemu/axonwall-edge-100 2>/dev/null || true)" ]; then
  mkdir -p /var/lib/axonwall/hosted-edge-100
  cp -af /run/libvirt/qemu/axonwall-edge-100/. /var/lib/axonwall/hosted-edge-100/
  chmod 0700 /var/lib/axonwall/hosted-edge-100 2>/dev/null || true
  echo "[+] Persisted live Hosted Edge VM 100 boot assets -> /var/lib/axonwall/hosted-edge-100"
fi

mkdir -p /etc/eluvixos/release-signing.d
if [ -f /etc/axonwall/release-signing.pub ] && [ ! -f /etc/eluvixos/release-signing.d/axonwall-legacy.pub ]; then
  cp -a /etc/axonwall/release-signing.pub /etc/eluvixos/release-signing.d/axonwall-legacy.pub
  echo "[+] Preserved legacy pubkey -> /etc/eluvixos/release-signing.d/axonwall-legacy.pub"
fi

install -m 0644 -o root -g root "$PUBKEY_SRC" /etc/eluvixos/release-signing.pub
echo "[+] Installed EluvixOS release signing pubkey -> /etc/eluvixos/release-signing.pub"

# Detect separate ZFS dataset mounted on /var/lib/axonwall
HAS_SEPARATE_VAR_DS=0
if [ "$ROOT_FSTYPE" = "zfs" ] && findmnt -no SOURCE /var/lib/axonwall >/dev/null 2>&1; then
  VAR_SRC="$(findmnt -no SOURCE /var/lib/axonwall)"
  if [ "$VAR_SRC" != "$ROOT_SOURCE" ]; then
    HAS_SEPARATE_VAR_DS=1
    echo "[*] Detected separate /var/lib/axonwall dataset: ${VAR_SRC}"
  fi
fi

if [ "$HAS_SEPARATE_VAR_DS" -eq 1 ]; then
  mkdir -p /var/lib/eluvixos
  if ! findmnt /var/lib/eluvixos >/dev/null 2>&1; then
    mount --bind /var/lib/axonwall /var/lib/eluvixos
    DID_BIND_VAR=1
    echo "[+] Temporarily bind-mounted /var/lib/axonwall -> /var/lib/eluvixos"
  fi
elif [ -d /var/lib/axonwall ]; then
  if [ ! -d /var/lib/eluvixos ] || [ -z "$(ls -A /var/lib/eluvixos 2>/dev/null || true)" ]; then
    mkdir -p /var/lib/eluvixos
    cp -a /var/lib/axonwall/. /var/lib/eluvixos/
    echo "[+] Copied /var/lib/axonwall/. -> /var/lib/eluvixos/"
  else
    echo "[*] /var/lib/eluvixos already populated; leaving as-is"
  fi
fi

mkdir -p /var/log/eluvixos

if [ ! -s /etc/eluvixos/edition ]; then
  if [ -s /etc/axonwall/edition ]; then
    cp -a /etc/axonwall/edition /etc/eluvixos/edition
  else
    printf 'axonwall\n' > /etc/eluvixos/edition
    chmod 0644 /etc/eluvixos/edition
  fi
fi

if [ ! -s /etc/eluvixos/install-mode ]; then
  printf '%s\n' "$MODE" > /etc/eluvixos/install-mode
  chmod 0644 /etc/eluvixos/install-mode
fi

if [ ! -s /etc/eluvixos/release-channel ]; then
  if [ -s /etc/axonwall/release-channel ]; then
    cp -a /etc/axonwall/release-channel /etc/eluvixos/release-channel
  else
    printf 'stable\n' > /etc/eluvixos/release-channel
    chmod 0644 /etc/eluvixos/release-channel
  fi
fi

# 4. Install EluvixOS axonwall-update (preserving backup of legacy updater)
if [ -f /usr/local/bin/axonwall-update ] && [ ! -f /usr/local/bin/axonwall-update.pre-eluvixos ]; then
  cp -a /usr/local/bin/axonwall-update /usr/local/bin/axonwall-update.pre-eluvixos
  echo "[+] Backed up legacy updater -> /usr/local/bin/axonwall-update.pre-eluvixos"
fi

install -m 0755 -o root -g root "$UPDATER_SRC" /usr/local/bin/axonwall-update
echo "[+] Installed EluvixOS updater -> /usr/local/bin/axonwall-update"

# 5. Cryptographic Pre-Check against Eluvixos/eluvixos release metadata
TMPDIR_CHK="$(mktemp -d /tmp/eluvixos-sigcheck.XXXXXX)"

BASE_URL="https://github.com/Eluvixos/eluvixos/releases/download/v${TARGET_VER}"
SHA_FILE="${TMPDIR_CHK}/eluvixos_${TARGET_VER}_amd64.deb.sha256"
SIG_FILE="${TMPDIR_CHK}/eluvixos_${TARGET_VER}_amd64.deb.sha256.sig"

echo "[*] Fetching release checksum & signature from ${BASE_URL}..."
CURL_HARDENED=(--proto '=https' --proto-redir '=https' --tlsv1.2 --retry 3 --connect-timeout 15 --max-time 60)
curl -fsSL "${CURL_HARDENED[@]}" -o "$SHA_FILE" "${BASE_URL}/eluvixos_${TARGET_VER}_amd64.deb.sha256"
curl -fsSL "${CURL_HARDENED[@]}" -o "$SIG_FILE" "${BASE_URL}/eluvixos_${TARGET_VER}_amd64.deb.sha256.sig"

openssl dgst -sha256 -verify /etc/eluvixos/release-signing.pub -signature "$SIG_FILE" "$SHA_FILE"
echo "[+] Cryptographic signature verified for eluvixos_${TARGET_VER}_amd64.deb.sha256"
echo "    $(cat "$SHA_FILE")"

# 6. Run updater (NO reboot)
if [ "$DRY_RUN" -eq 1 ]; then
  echo "[+] Dry-run complete. Pre-flight checks, backups, directory migration, updater install, and signature verification ALL PASSED."
  echo "    Re-run without --dry-run to stage EluvixOS v${TARGET_VER} (will NOT reboot automatically)."
  exit 0
fi

echo "[*] Running /usr/local/bin/axonwall-update --version ${TARGET_VER} (no automatic reboot)..."
/usr/local/bin/axonwall-update --version "${TARGET_VER}"

# 7. ZBM Post-Stage Fixup: unmount temporary bind-mount on live host, then
#    patch /etc/fstab + empty /var/lib/eluvixos mountpoint ONLY inside the new BE.
if [ "$DID_BIND_VAR" -eq 1 ]; then
  umount /var/lib/eluvixos
  DID_BIND_VAR=0
  echo "[+] Unmounted temporary /var/lib/eluvixos bind-mount on live root"
fi

if [ "$ROOT_FSTYPE" = "zfs" ] && [ "$HAS_SEPARATE_VAR_DS" -eq 1 ]; then
  TARGET_BE="$(zpool get -H -o value bootfs zroot)"
  echo "[*] Verifying and patching staged Boot Environment: ${TARGET_BE}"
  mkdir -p /tmp/mnt-eluvixos-be
  mount -t zfs -o zfsutil "$TARGET_BE" /tmp/mnt-eluvixos-be

  # Ensure /var/lib/eluvixos in the new BE is an EMPTY mountpoint directory
  rm -rf /tmp/mnt-eluvixos-be/var/lib/eluvixos
  mkdir -p /tmp/mnt-eluvixos-be/var/lib/eluvixos
  chmod 1775 /tmp/mnt-eluvixos-be/var/lib/eluvixos
  mkdir -p /tmp/mnt-eluvixos-be/var/lib/axonwall

  # Update /etc/fstab ONLY inside the staged BE (old BE untouched for rollback)
  sed -i 's|zroot/data/axonwall /var/lib/axonwall|zroot/data/axonwall /var/lib/eluvixos|g; s|/var/lib/axonwall/home /home|/var/lib/eluvixos/home /home|g' /tmp/mnt-eluvixos-be/etc/fstab
  if ! grep -q '/var/lib/eluvixos /var/lib/axonwall ' /tmp/mnt-eluvixos-be/etc/fstab; then
    printf '/var/lib/eluvixos /var/lib/axonwall none bind,nofail 0 0\n' >> /tmp/mnt-eluvixos-be/etc/fstab
  fi
  if [ -f /tmp/mnt-eluvixos-be/etc/rancher/k3s/config.yaml ]; then
    sed -i 's|/var/lib/axonwall/|/var/lib/eluvixos/|g' /tmp/mnt-eluvixos-be/etc/rancher/k3s/config.yaml
  fi

  # Quiesce auto-update inside staged BE and arm kernel/hardware + userspace deadman rollback watchdogs
  printf '{"enabled":false,"rebootPolicy":"stage-only"}\n' > /tmp/mnt-eluvixos-be/etc/eluvixos/auto-update.json
  chmod 0644 /tmp/mnt-eluvixos-be/etc/eluvixos/auto-update.json

  mkdir -p /tmp/mnt-eluvixos-be/etc/sysctl.d
  printf 'kernel.panic = 10\n' > /tmp/mnt-eluvixos-be/etc/sysctl.d/99-eluvixos-panic-reboot.conf
  chmod 0644 /tmp/mnt-eluvixos-be/etc/sysctl.d/99-eluvixos-panic-reboot.conf

  if [ -e /dev/watchdog0 ]; then
    mkdir -p /tmp/mnt-eluvixos-be/etc/systemd/system.conf.d
    cat > /tmp/mnt-eluvixos-be/etc/systemd/system.conf.d/99-eluvixos-hw-watchdog.conf <<'HWEOF'
[Manager]
RuntimeWatchdogSec=60s
RebootWatchdogSec=2min
HWEOF
    chmod 0644 /tmp/mnt-eluvixos-be/etc/systemd/system.conf.d/99-eluvixos-hw-watchdog.conf
  fi

  mkdir -p /tmp/mnt-eluvixos-be/usr/local/sbin
  cat > /tmp/mnt-eluvixos-be/usr/local/sbin/eluvixos-upgrade-deadman <<DEADMAN_EOF
#!/usr/bin/env bash
set -u

TARGET_BE="${TARGET_BE}"
FALLBACK_BE="${ROOT_SOURCE}"
LOG_DIR="/var/log/eluvixos"
LOG_FILE="\${LOG_DIR}/deadman-rollback.log"

CUR_ROOT="\$(findmnt -no SOURCE / 2>/dev/null || echo "")"
if [ "\$CUR_ROOT" != "\$TARGET_BE" ]; then
  exit 0
fi

mkdir -p "\$LOG_DIR" 2>/dev/null || true
echo "[\$(date -Is)] Starting post-upgrade deadman check on \${CUR_ROOT} (deadline=150s, fallback=\${FALLBACK_BE})" | tee -a "\$LOG_FILE"

HE_ENABLED="false"
WAN_IFACE=""
WAN_BR="br-wan"
VM_WAN_MAC=""
LAN_BR="br-lan"
EDGE_CIDR=""
if [ -f /etc/eluvixos/virt.yaml ]; then
  eval "\$(awk '
    /^hostedEdge:/ { in_he=1; subsec=""; next }
    in_he && /^[^[:space:]#]/ { in_he=0 }
    in_he && /^[[:space:]]{2}[a-zA-Z0-9_]+:/ {
      line=\$0; sub(/^[[:space:]]+/, "", line)
      key=line; sub(/:.*/, "", key)
      val=line; sub(/^[^:]+:[[:space:]]*/, "", val); sub(/[[:space:]]*(#.*)?\$/, "", val)
      gsub(/^["\047]|["\047]\$/, "", val)
      if (key == "enabled") print "HE_ENABLED=\\"" val "\\""
      subsec=key; next
    }
    in_he && /^[[:space:]]{4}[a-zA-Z0-9_]+:/ {
      line=\$0; sub(/^[[:space:]]+/, "", line)
      key=line; sub(/:.*/, "", key)
      val=line; sub(/^[^:]+:[[:space:]]*/, "", val); sub(/[[:space:]]*(#.*)?\$/, "", val)
      gsub(/^["\047]|["\047]\$/, "", val)
      if (subsec == "wan" && key == "hostDevice") print "WAN_IFACE=\\"" val "\\""
      if (subsec == "wan" && key == "bridgeName") print "WAN_BR=\\"" val "\\""
      if (subsec == "wan" && key == "macAddress") print "VM_WAN_MAC=\\"" tolower(val) "\\""
      if (subsec == "lan" && key == "bridgeName") print "LAN_BR=\\"" val "\\""
      if (subsec == "lan" && key == "edgeAddress") print "EDGE_CIDR=\\"" val "\\""
    }
  ' /etc/eluvixos/virt.yaml 2>/dev/null)"
fi
EDGE_GW="\${EDGE_CIDR%%/*}"

PASS_STREAK=0
for attempt in \$(seq 1 30); do
  SSH_OK=0
  HE_OK=1
  systemctl is-active --quiet ssh && SSH_OK=1

  if [ "\$HE_ENABLED" = "true" ]; then
    HE_OK=0
    if [ -n "\$VM_WAN_MAC" ] && [ "\${#VM_WAN_MAC}" -eq 17 ]; then
      b0="\${VM_WAN_MAC%%:*}"; rest="\${VM_WAN_MAC#*:}"
      nic_laa="\$(printf '%02x:%s' \$(( ( (16#\${b0} ^ 0x02) | 0x02 ) & 0xfe )) "\$rest")"
      br_laa="\$(printf '%02x:%s' \$(( ( (16#\${b0} ^ 0x06) | 0x02 ) & 0xfe )) "\$rest")"
      [ -n "\$WAN_IFACE" ] && [ "\$(cat "/sys/class/net/\${WAN_IFACE}/address" 2>/dev/null || true)" = "\$VM_WAN_MAC" ] && ip link set "\$WAN_IFACE" address "\$nic_laa" 2>/dev/null || true
      [ "\$(cat "/sys/class/net/\${WAN_BR}/address" 2>/dev/null || true)" = "\$VM_WAN_MAC" ] && ip link set "\$WAN_BR" address "\$br_laa" 2>/dev/null || true
    fi
    [ -d /sys/class/net/vnet0 ] && [ ! -e "/sys/class/net/\${WAN_BR}/brif/vnet0" ] && { ip link set vnet0 master "\$WAN_BR" 2>/dev/null || true; ip link set vnet0 up 2>/dev/null || true; }
    [ -n "\$EDGE_GW" ] && ip route replace default via "\$EDGE_GW" dev "\$LAN_BR" 2>/dev/null || true

    if [ "\$(virsh -c qemu:///system domstate axonwall-vm-100 2>/dev/null | tr -d '[:space:]')" = "running" ]; then
      if { [ -z "\$EDGE_GW" ] || ping -c 1 -W 2 "\$EDGE_GW" >/dev/null 2>&1; } && \\
         { ping -c 1 -W 2 1.1.1.1 >/dev/null 2>&1 || ping -c 1 -W 2 8.8.8.8 >/dev/null 2>&1 || ping -c 1 -W 2 9.9.9.9 >/dev/null 2>&1; }; then
        HE_OK=1
      fi
    fi
  fi

  if [ "\$SSH_OK" -eq 1 ] && [ "\$HE_OK" -eq 1 ]; then
    PASS_STREAK=\$(( PASS_STREAK + 1 ))
    echo "[\$(date -Is)] Health check PASS (\${PASS_STREAK}/3) at attempt \${attempt}/30" | tee -a "\$LOG_FILE"
    if [ "\$PASS_STREAK" -ge 3 ]; then
      zfs set org.axonwall:bootcount=0 zroot/ROOT 2>/dev/null || true
      echo "[\$(date -Is)] SUCCESS: Sustained post-upgrade connectivity verified (3/3). Disarming deadman rollback." | tee -a "\$LOG_FILE"
      exit 0
    fi
  else
    PASS_STREAK=0
    echo "[\$(date -Is)] Attempt \${attempt}/30 incomplete: SSH=\${SSH_OK} HOSTED_EDGE=\${HE_OK}" | tee -a "\$LOG_FILE"
  fi
  sleep 5
done

{
  echo "================================================================================"
  echo "[\$(date -Is)] CRITICAL: Deadman timeout (150s) exceeded! Rolling back -> \${FALLBACK_BE}"
  ip -br link 2>&1 || true
  ip -br addr 2>&1 || true
  ip route 2>&1 || true
  virsh -c qemu:///system list --all 2>&1 || true
  dmesg | tail -n 50 2>&1 || true
  echo "================================================================================"
} >> "\$LOG_FILE" 2>&1

zpool set bootfs="\${FALLBACK_BE}" zroot || true
zfs set org.axonwall:active_be="\${FALLBACK_BE}" zroot/ROOT || true
zfs set org.axonwall:bootcount=0 zroot/ROOT || true
sync
systemctl --no-block reboot >/dev/null 2>&1 || true
sleep 6
reboot -f
DEADMAN_EOF
  chmod 0755 /tmp/mnt-eluvixos-be/usr/local/sbin/eluvixos-upgrade-deadman

  cat > /tmp/mnt-eluvixos-be/etc/systemd/system/eluvixos-upgrade-deadman.service <<'UNIT_EOF'
[Unit]
Description=Autonomous Post-Upgrade Self-Healing & Deadman ZFS Rollback Watchdog
DefaultDependencies=no
After=systemd-remount-fs.service

[Service]
Type=simple
Environment="PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
ExecStart=/usr/local/sbin/eluvixos-upgrade-deadman

[Install]
WantedBy=multi-user.target emergency.target rescue.target
UNIT_EOF
  chmod 0644 /tmp/mnt-eluvixos-be/etc/systemd/system/eluvixos-upgrade-deadman.service
  for _tgt in multi-user.target.wants emergency.target.wants rescue.target.wants; do
    mkdir -p "/tmp/mnt-eluvixos-be/etc/systemd/system/${_tgt}"
    ln -sf /etc/systemd/system/eluvixos-upgrade-deadman.service "/tmp/mnt-eluvixos-be/etc/systemd/system/${_tgt}/eluvixos-upgrade-deadman.service"
  done
  bash -n /tmp/mnt-eluvixos-be/usr/local/sbin/eluvixos-upgrade-deadman

  # Hard verification gates inside the staged BE before declaring success
  [ -f /tmp/mnt-eluvixos-be/usr/share/eluvixos/lockdown.nft ] || { echo "[-] FAIL: missing lockdown.nft in staged BE" >&2; exit 1; }
  nft -c -f /tmp/mnt-eluvixos-be/usr/share/eluvixos/lockdown.nft || { echo "[-] FAIL: lockdown.nft syntax check failed" >&2; exit 1; }
  [ "$(tr -d ' \t\r\n' < /tmp/mnt-eluvixos-be/etc/eluvixos/version)" = "$TARGET_VER" ] || { echo "[-] FAIL: staged version mismatch" >&2; exit 1; }
  [ -f /tmp/mnt-eluvixos-be/etc/eluvixos/firewall.yaml ] || { echo "[-] FAIL: missing firewall.yaml in staged BE" >&2; exit 1; }
  [ -f /tmp/mnt-eluvixos-be/etc/eluvixos/interfaces.yaml ] || { echo "[-] FAIL: missing interfaces.yaml in staged BE" >&2; exit 1; }
  grep -q '/var/lib/eluvixos' /tmp/mnt-eluvixos-be/etc/fstab || { echo "[-] FAIL: /etc/fstab not updated in staged BE" >&2; exit 1; }
  [ -z "$(ls -A /tmp/mnt-eluvixos-be/var/lib/eluvixos)" ] || { echo "[-] FAIL: /var/lib/eluvixos is not empty in staged BE" >&2; exit 1; }

  echo "[+] Staged BE verification PASSED:"
  grep -E 'axonwall|eluvixos|/home' /tmp/mnt-eluvixos-be/etc/fstab
  umount /tmp/mnt-eluvixos-be
  rmdir /tmp/mnt-eluvixos-be

  # Synchronize both zpool bootfs and ZBM watchdog properties right at exit
  zpool set bootfs="${TARGET_BE}" zroot
  zfs set org.axonwall:active_be="${TARGET_BE}" zroot/ROOT
  zfs set org.axonwall:fallback_be="${ROOT_SOURCE}" zroot/ROOT
  zfs set org.axonwall:bootlimit=2 zroot/ROOT
  zfs set org.axonwall:bootcount=1 zroot/ROOT
  [ "$(zpool get -H -o value bootfs zroot)" = "$TARGET_BE" ] || { echo "[-] FAIL: bootfs mismatch after arming" >&2; exit 1; }
  [ "$(zfs get -H -o value org.axonwall:active_be zroot/ROOT)" = "$TARGET_BE" ] || { echo "[-] FAIL: org.axonwall:active_be mismatch after arming" >&2; exit 1; }
  echo "[+] Confirmed bootfs=${TARGET_BE} active_be=${TARGET_BE} fallback_be=${ROOT_SOURCE} (deadman watchdog armed)"
fi

echo "[+] Staging complete for EluvixOS v${TARGET_VER}. Ready for verified reboot."
