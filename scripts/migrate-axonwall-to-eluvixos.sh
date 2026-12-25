#!/usr/bin/env bash
set -euo pipefail

# migrate-axonwall-to-eluvixos.sh
# Reusable, idempotent, non-rebooting bridge script to migrate legacy Axonwall
# appliances (/etc/axonwall, /var/lib/axonwall, github.com/axonwall/axonwall)
# to EluvixOS (/etc/eluvixos, /var/lib/eluvixos, github.com/Eluvixos/eluvixos).

TARGET_VER="0.30.0"
PUBKEY_SRC=""
UPDATER_SRC=""
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: migrate-axonwall-to-eluvixos.sh [options]

Options:
  --version <ver>    Target EluvixOS version (default: 0.30.0)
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
if [ ! -f /etc/eluvixos/firewall.yaml ]; then
  mkdir -p /etc/eluvixos
  cp -a /etc/axonwall/. /etc/eluvixos/
  echo "[+] Copied /etc/axonwall/. -> /etc/eluvixos/"
else
  echo "[*] /etc/eluvixos/firewall.yaml already present; preserving existing /etc/eluvixos"
fi

mkdir -p /etc/eluvixos/release-signing.d
if [ -f /etc/axonwall/release-signing.pub ] && [ ! -f /etc/eluvixos/release-signing.d/axonwall-legacy.pub ]; then
  cp -a /etc/axonwall/release-signing.pub /etc/eluvixos/release-signing.d/axonwall-legacy.pub
  echo "[+] Preserved legacy pubkey -> /etc/eluvixos/release-signing.d/axonwall-legacy.pub"
fi

install -m 0644 -o root -g root "$PUBKEY_SRC" /etc/eluvixos/release-signing.pub
echo "[+] Installed EluvixOS release signing pubkey -> /etc/eluvixos/release-signing.pub"

if [ -d /var/lib/axonwall ]; then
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

# 4. Install v0.30.0 axonwall-update (preserving backup of legacy updater)
if [ -f /usr/local/bin/axonwall-update ] && [ ! -f /usr/local/bin/axonwall-update.pre-eluvixos ]; then
  cp -a /usr/local/bin/axonwall-update /usr/local/bin/axonwall-update.pre-eluvixos
  echo "[+] Backed up legacy updater -> /usr/local/bin/axonwall-update.pre-eluvixos"
fi

install -m 0755 -o root -g root "$UPDATER_SRC" /usr/local/bin/axonwall-update
echo "[+] Installed EluvixOS updater -> /usr/local/bin/axonwall-update"

# 5. Cryptographic Pre-Check against Eluvixos/eluvixos release metadata
TMPDIR_CHK="$(mktemp -d /tmp/eluvixos-sigcheck.XXXXXX)"
trap 'rm -rf "$TMPDIR_CHK"' EXIT

BASE_URL="https://github.com/Eluvixos/eluvixos/releases/download/v${TARGET_VER}"
SHA_FILE="${TMPDIR_CHK}/eluvixos_${TARGET_VER}_amd64.deb.sha256"
SIG_FILE="${TMPDIR_CHK}/eluvixos_${TARGET_VER}_amd64.deb.sha256.sig"

echo "[*] Fetching release checksum & signature from ${BASE_URL}..."
curl -fsSL -o "$SHA_FILE" "${BASE_URL}/eluvixos_${TARGET_VER}_amd64.deb.sha256"
curl -fsSL -o "$SIG_FILE" "${BASE_URL}/eluvixos_${TARGET_VER}_amd64.deb.sha256.sig"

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
echo "[+] Staging complete for EluvixOS v${TARGET_VER}. Verify host state BEFORE rebooting."
