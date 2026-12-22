#!/usr/bin/env bash
# ==============================================================================
# Axonwall Super-Slim Edge NGFW — Hardware-SKU Kernel & EFI UKI Builder
# Produces:
#   1. Zero-Shell Static Go PID 1 Initramfs (axonwall-edge-<sku>-initramfs.cpio.gz)
#   2. Merged Monolithic Kernel Config (axonwall-edge-<sku>.kernel.config)
#   3. Single-File UEFI Unified Kernel Image (axonwall-edge-<sku>.efi / BOOTX64.EFI)
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
PROFILES_DIR="${SCRIPT_DIR}/profiles"
FEATURES_DIR="${PROFILES_DIR}/features"
OUTPUT_DIR="${SCRIPT_DIR}/output"
OUTPUT_NAME=""

SKU="sku-vm-virtio"
MODE="initramfs-only"
KERNEL_VERSION="6.12.15"
# Pinned upstream kernel.org tarball SHA-256 for Linux 6.12.15 LTS
KERNEL_SHA256="5ff5bd84ea0e22c53437302db5d394d0a92d8b8b1a88ce20d1098298e9f7630a"
EXTRA_CMDLINE=""
HUB_URL="wss://axonwall.local:2966/ws/satellite"
KEXEC_SIGN_CERT="${AXONWALL_UKI_SIGN_CERT:-}"
KEXEC_SIGN_KEY="${AXONWALL_UKI_SIGN_KEY:-}"
RELEASE_PUBKEY="${AXONWALL_RELEASE_PUBKEY:-}"
RELEASE_PUBKEY_EXPLICIT=0
OVERRIDE_GOAMD64=""
OVERRIDE_KCFLAGS=""
ALLOW_DYNAMIC_LIBS=0
RECIPE_JSON=""

declare -a FEATURE_PACKS=()
declare -a WITH_PLUGINS=()
declare -a EXTRA_KCONFIG_LINES=()
declare -a EXTRA_KCONFIG_FRAGS=()
declare -a EXTRA_BINS=()
declare -a EXTRA_FILES=()

usage() {
  cat <<EOF
Usage: $(basename "$0") [options]

Options:
  --sku <profile>              Hardware SKU profile name (default: sku-vm-virtio)
                               Available SKUs:
                                 - sku-vm-virtio (default — KVM/QEMU/Proxmox/Cloud VirtIO)
                                 - sku-x86-intel-n100-i226
                                 - sku-x86-enterprise-10g-25g
                                 - sku-arm64-router
  --mode <mode>                Build mode: 'initramfs-only' (fast) or 'full-uki' (compiles kernel)
  --output-dir <dir>           Output directory for generated artifacts (default: ${OUTPUT_DIR})
  --output-name <name>         Artifact base filename (default: axonwall-edge-<sku>)
  --goamd64 <v1|v2|v3|v4>      Override GOAMD64 baseline microarchitecture level
  --kcflags <flags>            Override compiler KCFLAGS for full kernel builds
  --feature <preset>           Include modular kernel feature fragment (repeatable)
  --list-features              List available modular kernel feature presets
  --with-plugin <id>           Include opt-in Edge UKI plugin (repeatable; e.g. ebpf-threat-harvester)
  --kconfig <CONFIG_SYM=y>     Append single Kconfig symbol line (repeatable; loadable =m forbidden)
  --kconfig-fragment <path>    Append Kconfig fragment file (repeatable; security-validated)
  --include-bin <src:dest>     Embed static companion binary under /usr/bin/ or /usr/libexec/axonwall/
  --include-file <src:dest[:m]> Embed data/config file under /etc/ or /usr/share/
  --allow-dynamic-libs         Permit ELF dynamic binaries by auto-copying ld/so deps (static preferred)
  --recipe-json <path>         JSON build recipe (features, plugins, binaries, files, services, kconfig)
  --hub <wss-url>              Default Axonwall Core Hub WebSocket URL
  --cmdline <args>             Additional kernel command-line arguments baked into UKI
  --kexec-sign-cert <pem>      X.509 PEM cert embedded in CONFIG_SYSTEM_TRUSTED_KEYS for signed kexec_file_load
  --kexec-sign-key <key>       Private key PEM paired with --kexec-sign-cert to PE-sign full-uki with sbsign
  --release-pubkey <pem>       Release signing public key PEM packaged at /etc/axonwall/certs/release-signing.pub
  --list-skus                  List available hardware manufacturing SKU profiles
  -h, --help                   Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --sku)
      SKU="${2:-}"
      shift 2
      ;;
    --mode)
      MODE="${2:-initramfs-only}"
      shift 2
      ;;
    --output-dir)
      OUTPUT_DIR="${2:-}"
      shift 2
      ;;
    --output-name)
      OUTPUT_NAME="${2:-}"
      shift 2
      ;;
    --goamd64)
      OVERRIDE_GOAMD64="${2:-}"
      shift 2
      ;;
    --kcflags)
      OVERRIDE_KCFLAGS="${2:-}"
      shift 2
      ;;
    --feature)
      FEATURE_PACKS+=("${2:-}")
      shift 2
      ;;
    --with-plugin)
      WITH_PLUGINS+=("${2:-}")
      shift 2
      ;;
    --list-features)
      if [[ -d "${FEATURES_DIR}" ]]; then
        for f in "${FEATURES_DIR}"/*.config; do
          [[ -e "$f" ]] && basename "${f}" .config
        done
      fi
      exit 0
      ;;
    --kconfig)
      EXTRA_KCONFIG_LINES+=("${2:-}")
      shift 2
      ;;
    --kconfig-fragment)
      EXTRA_KCONFIG_FRAGS+=("${2:-}")
      shift 2
      ;;
    --include-bin)
      EXTRA_BINS+=("${2:-}")
      shift 2
      ;;
    --include-file)
      EXTRA_FILES+=("${2:-}")
      shift 2
      ;;
    --allow-dynamic-libs)
      ALLOW_DYNAMIC_LIBS=1
      shift
      ;;
    --recipe-json)
      RECIPE_JSON="${2:-}"
      shift 2
      ;;
    --hub)
      HUB_URL="${2:-}"
      shift 2
      ;;
    --cmdline)
      EXTRA_CMDLINE="${2:-}"
      shift 2
      ;;
    --kexec-sign-cert)
      KEXEC_SIGN_CERT="${2:-}"
      shift 2
      ;;
    --kexec-sign-key)
      KEXEC_SIGN_KEY="${2:-}"
      shift 2
      ;;
    --release-pubkey)
      RELEASE_PUBKEY="${2:-}"
      RELEASE_PUBKEY_EXPLICIT=1
      shift 2
      ;;
    --list-skus)
      for f in "${PROFILES_DIR}"/sku-*.config; do
        basename "${f}" .config
      done
      exit 0
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[!] Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

# Pre-parse scalar overrides from --recipe-json if provided so SKU/output/goamd64 apply before Go compile
if [[ -n "${RECIPE_JSON}" ]]; then
  if [[ ! -f "${RECIPE_JSON}" ]]; then
    echo "[!] ERROR: Missing --recipe-json file: ${RECIPE_JSON}" >&2
    exit 1
  fi
  eval "$(python3 - "${RECIPE_JSON}" << 'PY'
import json, shlex, sys
with open(sys.argv[1], 'r', encoding='utf-8') as f:
    r = json.load(f)
def emit(var, val):
    if val:
        print(f"{var}={shlex.quote(str(val))}")
emit("SKU", r.get("skuProfile"))
emit("OUTPUT_NAME", r.get("name"))
emit("HUB_URL", r.get("hubUrl"))
emit("EXTRA_CMDLINE", r.get("extraCmdline"))
emit("OVERRIDE_GOAMD64", r.get("goamd64"))
emit("OVERRIDE_KCFLAGS", r.get("kcflags"))
for feat in (r.get("features") or []):
    print(f"FEATURE_PACKS+=({shlex.quote(str(feat))})")
for pid in (r.get("pluginIds") or []):
    print(f"WITH_PLUGINS+=({shlex.quote(str(pid))})")
for kline in (r.get("customKconfig") or []):
    print(f"EXTRA_KCONFIG_LINES+=({shlex.quote(str(kline))})")
PY
)"
fi

# Hunt S4 suspected: SKU/HUB_URL/EXTRA_CMDLINE can come from
# --recipe-json. Validate them before they reach filesystem paths
# (SKU_CONFIG, OUTPUT_NAME) or the baked CONFIG_CMDLINE string,
# where traversal or a quote breakout would corrupt the UKI config.
if [[ ! "${SKU}" =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$ ]] || [[ "${SKU}" == *".."* ]]; then
  echo "[!] ERROR: Invalid --sku '${SKU}'" >&2
  exit 1
fi
case "${HUB_URL}" in
  wss://*[[:space:]]*|wss://*'"'*|wss://*"'"*|wss://*'\'*|"")
    echo "[!] ERROR: Invalid --hub '${HUB_URL}' (must be a wss:// URL without whitespace or quotes)" >&2
    exit 1
    ;;
  wss://?*) ;;
  *)
    echo "[!] ERROR: Invalid --hub '${HUB_URL}' (must be a wss:// URL without whitespace or quotes)" >&2
    exit 1
    ;;
esac
case "${EXTRA_CMDLINE}" in
  *'"'*|*"'"*|*'\'*|*$'\n'*|*$'\r'*)
    echo "[!] ERROR: Invalid --cmdline (quotes, backslashes and newlines are not allowed)" >&2
    exit 1
    ;;
esac

if [[ -n "${OUTPUT_NAME}" ]]; then
  if [[ ! "${OUTPUT_NAME}" =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$ ]]; then
    echo "[!] ERROR: Invalid --output-name '${OUTPUT_NAME}'" >&2
    exit 1
  fi
else
  OUTPUT_NAME="axonwall-edge-${SKU}"
fi

BASE_CONFIG="${PROFILES_DIR}/base-hardened-ngfw.config"
SKU_CONFIG="${PROFILES_DIR}/${SKU}.config"

if [[ ! -f "${BASE_CONFIG}" ]]; then
  echo "[!] ERROR: Missing base kernel config: ${BASE_CONFIG}" >&2
  exit 1
fi
if [[ ! -f "${SKU_CONFIG}" ]]; then
  echo "[!] ERROR: Unknown hardware SKU profile '${SKU}' (expected ${SKU_CONFIG})" >&2
  exit 1
fi

# Extract compiler target metadata from SKU profile header
SKU_ARCH="$(sed -n 's/^# AXONWALL_SKU_ARCH=//p' "${SKU_CONFIG}" | head -n 1 | tr -d '[:space:]')"
SKU_GOAMD64="$(sed -n 's/^# AXONWALL_GOAMD64=//p' "${SKU_CONFIG}" | head -n 1 | tr -d '[:space:]')"
SKU_KCFLAGS="$(sed -n 's/^# AXONWALL_KCFLAGS=//p' "${SKU_CONFIG}" | head -n 1)"
SKU_ARCH="${SKU_ARCH:-amd64}"
[[ -n "${OVERRIDE_GOAMD64}" ]] && SKU_GOAMD64="${OVERRIDE_GOAMD64}"
[[ -n "${OVERRIDE_KCFLAGS}" ]] && SKU_KCFLAGS="${OVERRIDE_KCFLAGS}"

# D-M10: the kernel build is arch-aware. SKU_ARCH=amd64 builds a native
# x86_64 kernel (bzImage); SKU_ARCH=arm64 cross-compiles with
# aarch64-linux-gnu- (Image). Before this, every full-uki build ran
# host-arch make, required the x86 CONFIG_64BIT symbol, and copied
# arch/x86/boot/bzImage — so the arm64 SKU could never build (the x86
# compiler rejects its -mcpu=cortex-a73 KCFLAGS outright).
case "${SKU_ARCH}" in
  amd64)
    KERNEL_ARCH="x86_64"
    CROSS_COMPILE=""
    KERNEL_IMAGE="bzImage"
    KERNEL_IMAGE_PATH="arch/x86/boot/bzImage"
    ;;
  arm64)
    KERNEL_ARCH="arm64"
    CROSS_COMPILE="aarch64-linux-gnu-"
    KERNEL_IMAGE="Image"
    KERNEL_IMAGE_PATH="arch/arm64/boot/Image"
    ;;
  *)
    echo "[!] ERROR: Unsupported SKU arch '${SKU_ARCH}' (expected amd64 or arm64)" >&2
    exit 1
    ;;
esac

mkdir -p "${OUTPUT_DIR}"
WORK_DIR="$(mktemp -d /tmp/axonwall-edge-uki.XXXXXX)"
trap 'rm -rf "${WORK_DIR}"' EXIT

echo "================================================================================"
echo "=== Axonwall Super-Slim Edge NGFW Builder                                    ==="
echo "=== Hardware SKU : ${SKU} (arch=${SKU_ARCH}, GOAMD64=${SKU_GOAMD64:-default})"
echo "=== Build Mode   : ${MODE}"
echo "================================================================================"

# 1. Compile static Go PID 1 binary (CGO_ENABLED=0)
INITRAMFS_ROOT="${WORK_DIR}/initramfs"
mkdir -p \
  "${INITRAMFS_ROOT}/dev" \
  "${INITRAMFS_ROOT}/proc" \
  "${INITRAMFS_ROOT}/sys" \
  "${INITRAMFS_ROOT}/run" \
  "${INITRAMFS_ROOT}/tmp" \
  "${INITRAMFS_ROOT}/sbin" \
  "${INITRAMFS_ROOT}/etc/axonwall/certs" \
  "${INITRAMFS_ROOT}/etc/ssl/certs" \
  "${INITRAMFS_ROOT}/etc/wireguard"

VERSION="$(cat "${REPO_ROOT}/VERSION" 2>/dev/null | tr -d '[:space:]' || true)"
if [ -z "$VERSION" ]; then
  VERSION="$(grep -m1 '"version"' "${REPO_ROOT}/package.json" 2>/dev/null | sed -E 's/.*"version": *"([^"]+)".*/\1/' || true)"
fi
if [ -z "$VERSION" ]; then
  echo "[-] ERROR: cannot determine release version (VERSION file and package.json both missing or unreadable); refusing to stamp a hardcoded fallback version." >&2
  exit 1
fi
echo "[+] Compiling static Go PID 1 binary (/init) for ${SKU}..."
SATELLITE_GO_TAGS=""
for pid in "${WITH_PLUGINS[@]}"; do
  [[ -n "${pid}" ]] || continue
  if [[ ! "${pid}" =~ ^[a-z0-9][a-z0-9._-]{0,63}$ ]]; then
    echo "[!] ERROR: Invalid --with-plugin id '${pid}'" >&2
    exit 1
  fi
  if [[ "${pid}" == "ebpf-threat-harvester" ]]; then
    SATELLITE_GO_TAGS="threat_harvester"
    if [[ " ${FEATURE_PACKS[*]+"${FEATURE_PACKS[*]}"} " != *" threat-harvester "* ]]; then
      FEATURE_PACKS+=("threat-harvester")
    fi
  fi
done
declare -a GO_BUILD_ARGS=(-trimpath -ldflags="-s -w -X main.Version=${VERSION}")
if [[ -n "${SATELLITE_GO_TAGS}" ]]; then
  echo "[+] Enabling opt-in satellite build tags: ${SATELLITE_GO_TAGS}"
  GO_BUILD_ARGS+=(-tags "${SATELLITE_GO_TAGS}")
fi
(
  cd "${REPO_ROOT}/apps/axonwall-satellite"
  if [[ -n "${SKU_GOAMD64}" ]]; then
    CGO_ENABLED=0 GOOS=linux GOARCH="${SKU_ARCH}" GOAMD64="${SKU_GOAMD64}" \
      go build "${GO_BUILD_ARGS[@]}" \
      -o "${INITRAMFS_ROOT}/init" main.go
  else
    CGO_ENABLED=0 GOOS=linux GOARCH="${SKU_ARCH}" \
      go build "${GO_BUILD_ARGS[@]}" \
      -o "${INITRAMFS_ROOT}/init" main.go
  fi
)
chmod 0755 "${INITRAMFS_ROOT}/init"

# 2. Populate minimal certificates & fail-closed baseline nftables ruleset
if [[ -f /etc/ssl/certs/ca-certificates.crt ]]; then
  cp /etc/ssl/certs/ca-certificates.crt "${INITRAMFS_ROOT}/etc/ssl/certs/ca-certificates.crt"
fi
DEFAULT_RELEASE_PUBKEY="${REPO_ROOT}/packaging/iso/config/includes.chroot/etc/axonwall/release-signing.pub"
if [[ "${RELEASE_PUBKEY_EXPLICIT}" -eq 1 || -n "${RELEASE_PUBKEY}" ]]; then
  if [[ ! -s "${RELEASE_PUBKEY}" ]]; then
    echo "[!] ERROR: Missing or empty release signing public key: ${RELEASE_PUBKEY}" >&2
    exit 1
  fi
  cp "${RELEASE_PUBKEY}" "${INITRAMFS_ROOT}/etc/axonwall/certs/release-signing.pub"
  chmod 0644 "${INITRAMFS_ROOT}/etc/axonwall/certs/release-signing.pub"
elif [[ -s "${DEFAULT_RELEASE_PUBKEY}" ]]; then
  cp "${DEFAULT_RELEASE_PUBKEY}" "${INITRAMFS_ROOT}/etc/axonwall/certs/release-signing.pub"
  chmod 0644 "${INITRAMFS_ROOT}/etc/axonwall/certs/release-signing.pub"
else
  # Hunt S4-8: fail the build. A UKI without the release anchor
  # cannot verify signed kexec updates (the satellite now refuses
  # unsigned kexec), so shipping one silently bricks that path.
  echo "[!] ERROR: release-signing.pub not found at ${DEFAULT_RELEASE_PUBKEY}; refusing to build an edge UKI without the release trust anchor. Pass --release-pubkey <pem>." >&2
  exit 1
fi
if [[ -f "${REPO_ROOT}/packaging/debian/lockdown.nft" ]]; then
  cp "${REPO_ROOT}/packaging/debian/lockdown.nft" "${INITRAMFS_ROOT}/etc/nftables.conf"
fi

cat <<EOF > "${INITRAMFS_ROOT}/etc/axonwall/sku-profile"
SKU=${SKU}
ARCH=${SKU_ARCH}
GOAMD64=${SKU_GOAMD64:-baseline}
VERSION=${VERSION}
BUILD_NAME=${OUTPUT_NAME}
EOF

# 2b. Stage modular binaries, data files, plugin assets & generate /etc/axonwall/uki-manifest.json
MANIFEST_OUT="${OUTPUT_DIR}/${OUTPUT_NAME}.manifest.json"
python3 - "${INITRAMFS_ROOT}" "${MANIFEST_OUT}" "${SKU}" "${SKU_ARCH}" "${VERSION}" "${OUTPUT_NAME}" "${ALLOW_DYNAMIC_LIBS}" "${RECIPE_JSON:-}" "${EXTRA_BINS[@]+"${EXTRA_BINS[@]}"}" "--files-sep--" "${EXTRA_FILES[@]+"${EXTRA_FILES[@]}"}" "--features-sep--" "${FEATURE_PACKS[@]+"${FEATURE_PACKS[@]}"}" "--plugins-sep--" "${WITH_PLUGINS[@]+"${WITH_PLUGINS[@]}"}" << 'PY'
import datetime, hashlib, json, os, re, shutil, stat, subprocess, sys

initramfs_root = sys.argv[1]
manifest_out = sys.argv[2]
sku = sys.argv[3]
arch = sys.argv[4]
version = sys.argv[5]
build_name = sys.argv[6]
allow_dynamic = sys.argv[7] == "1"
recipe_path = sys.argv[8]

rest = sys.argv[9:]
f_idx = rest.index("--files-sep--")
p_idx = rest.index("--features-sep--")
pl_idx = rest.index("--plugins-sep--")
cli_bins = [x for x in rest[:f_idx] if x]
cli_files = [x for x in rest[f_idx + 1:p_idx] if x]
cli_features = []
for f in rest[p_idx + 1:pl_idx]:
    if f and f not in cli_features:
        cli_features.append(f)
cli_plugins = []
for p in rest[pl_idx + 1:]:
    if p and p not in cli_plugins:
        cli_plugins.append(p)

FORBIDDEN_SHELLS = {"sh", "bash", "ash", "dash", "zsh", "busybox"}

def validate_dest(dest: str, allowed_prefixes):
    if not dest.startswith("/") or "\\" in dest or "\x00" in dest:
        raise ValueError(f"unsafe initramfs destination path: {dest}")
    parts = [p for p in dest.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        raise ValueError(f"path traversal in destination: {dest}")
    if parts[-1] in FORBIDDEN_SHELLS:
        raise ValueError(f"shell binaries are forbidden in Edge UKI initramfs: {dest}")
    if not any(dest.startswith(pre) and len(dest) > len(pre) for pre in allowed_prefixes):
        raise ValueError(f"destination {dest} must reside under {allowed_prefixes}")

def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()

def copy_elf_binary(src: str, dest: str, expected_sha: str = ""):
    validate_dest(dest, ["/usr/bin/", "/usr/libexec/axonwall/"])
    if not os.path.isfile(src):
        raise ValueError(f"missing source binary: {src}")
    actual_sha = sha256_file(src)
    if expected_sha and actual_sha.lower() != expected_sha.lower():
        raise ValueError(f"sha256 mismatch for {src}: expected {expected_sha}, got {actual_sha}")

    # Check dynamic interpreter via readelf if available
    if not allow_dynamic and shutil.which("readelf"):
        proc = subprocess.run(["readelf", "-l", src], capture_output=True, text=True)
        if proc.returncode == 0 and "INTERP" in proc.stdout:
            raise ValueError(f"binary {src} is dynamically linked (PT_INTERP detected); build statically or pass --allow-dynamic-libs")

    out_path = os.path.join(initramfs_root, dest.lstrip("/"))
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    shutil.copy2(src, out_path)
    os.chmod(out_path, 0o755)
    return actual_sha

def stage_file(dest: str, mode_str: str = "0644", src: str = "", content=None):
    validate_dest(dest, ["/etc/", "/usr/share/"])
    out_path = os.path.join(initramfs_root, dest.lstrip("/"))
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    if src:
        if not os.path.isfile(src):
            raise ValueError(f"missing source file: {src}")
        shutil.copy2(src, out_path)
    elif content is not None:
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(str(content))
    else:
        raise ValueError(f"file {dest} has neither src nor content")
    mode = int(mode_str or "0644", 8)
    os.chmod(out_path, mode)

manifest_bins = []
manifest_services = []
manifest_plugins = []

if recipe_path:
    with open(recipe_path, "r", encoding="utf-8") as rf:
        recipe = json.load(rf)
    manifest_plugins = [str(p) for p in (recipe.get("pluginIds") or [])]
    for feat in (recipe.get("features") or []):
        if feat not in cli_features:
            cli_features.append(str(feat))
    for b in (recipe.get("binaries") or []):
        src = b.get("hostPath") or ""
        dest = b.get("destPath") or ""
        if not src:
            raise ValueError(f"recipe binary {b.get('name')} missing hostPath")
        digest = copy_elf_binary(src, dest, b.get("sha256") or "")
        manifest_bins.append({
            "name": b.get("name") or os.path.basename(dest),
            "destPath": dest,
            "sha256": digest,
            **({"pluginId": b["pluginId"]} if b.get("pluginId") else {}),
        })
    for fi in (recipe.get("files") or []):
        stage_file(fi.get("destPath") or "", fi.get("mode") or "0644", fi.get("hostPath") or "", fi.get("content"))
    for svc in (recipe.get("services") or []):
        validate_dest(svc.get("binary") or "", ["/usr/bin/", "/usr/libexec/axonwall/"])
        manifest_services.append(svc)

for p in cli_plugins:
    if p not in manifest_plugins:
        manifest_plugins.append(p)

for spec in cli_bins:
    parts = spec.split(":", 1)
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise ValueError(f"invalid --include-bin format '{spec}' (expected <host_path>:<initramfs_dest>)")
    src, dest = parts[0], parts[1]
    digest = copy_elf_binary(src, dest)
    manifest_bins.append({"name": os.path.basename(dest), "destPath": dest, "sha256": digest})

for spec in cli_files:
    parts = spec.split(":")
    if len(parts) < 2 or len(parts) > 3:
        raise ValueError(f"invalid --include-file format '{spec}' (expected <host_path>:<initramfs_dest>[:mode])")
    src, dest = parts[0], parts[1]
    mode = parts[2] if len(parts) == 3 else "0644"
    stage_file(dest, mode, src=src)

manifest = {
    "schemaVersion": 1,
    "sku": sku,
    "arch": arch,
    "version": version,
    "buildName": build_name,
    "builtAt": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "features": cli_features,
    "plugins": manifest_plugins,
    "binaries": manifest_bins,
    "services": manifest_services,
}

uki_manifest_in_root = os.path.join(initramfs_root, "etc", "axonwall", "uki-manifest.json")
with open(uki_manifest_in_root, "w", encoding="utf-8") as mf:
    json.dump(manifest, mf, indent=2)
    mf.write("\n")
os.chmod(uki_manifest_in_root, 0o644)

with open(manifest_out, "w", encoding="utf-8") as mf:
    json.dump(manifest, mf, indent=2)
    mf.write("\n")
PY

# Verify that NO shell (/bin/sh, /bin/bash, busybox, etc.) exists anywhere inside the initramfs
if find "${INITRAMFS_ROOT}" \( -type f -o -type l \) \( -name sh -o -name bash -o -name busybox -o -name dash -o -name ash -o -name zsh \) | grep -q .; then
  echo "[!] SECURITY VIOLATION: Shell binary detected inside Super-Slim Edge NGFW initramfs!" >&2
  exit 1
fi

# 3. Pack initramfs cpio.gz archive with root:root ownership and essential /dev nodes
INITRAMFS_OUT="${OUTPUT_DIR}/${OUTPUT_NAME}-initramfs.cpio.gz"
echo "[+] Packing zero-shell initramfs archive: ${INITRAMFS_OUT}..."
(
  cd "${INITRAMFS_ROOT}"
  {
    python3 - << 'PY'
def cpio_entry(name: str, mode: int, rdev_maj: int = 0, rdev_min: int = 0) -> bytes:
    nb = name.encode("ascii") + b"\x00"
    nlink = 2 if (mode & 0o170000) == 0o040000 else 1
    hdr = (
        f"070701"
        f"{0:08x}{mode:08x}{0:08x}{0:08x}"
        f"{nlink:08x}{0:08x}{0:08x}"
        f"{0:08x}{0:08x}{rdev_maj:08x}{rdev_min:08x}"
        f"{len(nb):08x}{0:08x}"
    ).encode("ascii")
    rec = hdr + nb
    if len(rec) % 4:
        rec += b"\x00" * (4 - len(rec) % 4)
    return rec

import sys
sys.stdout.buffer.write(b"".join([
    cpio_entry("dev", 0o040755),
    cpio_entry("dev/console", 0o020600, 5, 1),
    cpio_entry("dev/null", 0o020666, 1, 3),
    cpio_entry("TRAILER!!!", 0, 0, 0),
]))
PY
    find . -print0 | cpio --null -o --format=newc --owner=0:0 2>/dev/null
  } | gzip -9 > "${INITRAMFS_OUT}"
)

# 4. Generate merged monolithic kernel configuration (base + SKU + modular features + recipe + custom fragments/lines)
MERGED_KCONFIG="${OUTPUT_DIR}/${OUTPUT_NAME}.kernel.config"
DEFAULT_CMDLINE="quiet lsm=lockdown,yama,integrity,bpf console=ttyS0,9600 console=tty0 axonwall.sku=${SKU} axonwall.hub=${HUB_URL} ${EXTRA_CMDLINE}"
cat "${BASE_CONFIG}" "${SKU_CONFIG}" > "${MERGED_KCONFIG}"

for feat in "${FEATURE_PACKS[@]}"; do
  [[ -n "${feat}" ]] || continue
  if [[ ! "${feat}" =~ ^[a-z0-9-]+$ ]]; then
    echo "[!] ERROR: Invalid --feature name '${feat}'" >&2
    exit 1
  fi
  FEAT_FILE="${FEATURES_DIR}/${feat}.config"
  if [[ ! -f "${FEAT_FILE}" ]]; then
    echo "[!] ERROR: Unknown kernel feature pack '${feat}' (expected ${FEAT_FILE})" >&2
    exit 1
  fi
  printf '\n# Feature Pack: %s\n' "${feat}" >> "${MERGED_KCONFIG}"
  cat "${FEAT_FILE}" >> "${MERGED_KCONFIG}"
done

for frag in "${EXTRA_KCONFIG_FRAGS[@]}"; do
  [[ -n "${frag}" ]] || continue
  if [[ ! -f "${frag}" ]]; then
    echo "[!] ERROR: Missing --kconfig-fragment file: ${frag}" >&2
    exit 1
  fi
  printf '\n# Custom Kconfig Fragment: %s\n' "$(basename "${frag}")" >> "${MERGED_KCONFIG}"
  cat "${frag}" >> "${MERGED_KCONFIG}"
done

if [[ -n "${RECIPE_JSON}" ]]; then
  RECIPE_KCFG="${WORK_DIR}/recipe-plugins.config"
  python3 - "${RECIPE_JSON}" "${RECIPE_KCFG}" << 'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as rf:
    recipe = json.load(rf)
lines = list(recipe.get("pluginKconfig") or []) + list(recipe.get("customKconfig") or [])
with open(sys.argv[2], "w", encoding="utf-8") as out:
    out.write("# Plugin & Recipe Kconfig Contributions\n")
    for line in lines:
        s = str(line).strip()
        if s:
            out.write(s + "\n")
PY
  cat "${RECIPE_KCFG}" >> "${MERGED_KCONFIG}"
fi

if [[ ${#EXTRA_KCONFIG_LINES[@]} -gt 0 ]]; then
  printf '\n# Inline Custom Kconfig Overrides\n' >> "${MERGED_KCONFIG}"
  for kline in "${EXTRA_KCONFIG_LINES[@]}"; do
    [[ -n "${kline}" ]] && echo "${kline}" >> "${MERGED_KCONFIG}"
  done
fi
cat <<EOF >> "${MERGED_KCONFIG}"

# Baked-in UKI Initramfs & Command Line
CONFIG_BLK_DEV_INITRD=y
CONFIG_INITRAMFS_SOURCE="${INITRAMFS_OUT}"
CONFIG_INITRAMFS_ROOT_UID=0
CONFIG_INITRAMFS_ROOT_GID=0
CONFIG_RD_GZIP=y
CONFIG_INITRAMFS_COMPRESSION_GZIP=y
CONFIG_CMDLINE_BOOL=y
CONFIG_CMDLINE="${DEFAULT_CMDLINE}"
EOF

if [[ -n "${KEXEC_SIGN_CERT}" ]]; then
  if [[ ! -f "${KEXEC_SIGN_CERT}" ]]; then
    echo "[!] ERROR: Missing kexec signing certificate: ${KEXEC_SIGN_CERT}" >&2
    exit 1
  fi
  KEXEC_SIGN_CERT="$(readlink -f "${KEXEC_SIGN_CERT}")"
  echo "CONFIG_SYSTEM_TRUSTED_KEYS=\"${KEXEC_SIGN_CERT}\"" >> "${MERGED_KCONFIG}"
fi

echo "[✓] Generated merged monolithic kernel config: ${MERGED_KCONFIG}"
(cd "${OUTPUT_DIR}" && sha256sum "$(basename "${INITRAMFS_OUT}")" > "$(basename "${INITRAMFS_OUT}").sha256")

# Verify critical security invariants in merged config
if grep -qE '^CONFIG_MODULES=y$' "${MERGED_KCONFIG}" || ! grep -q "^CONFIG_MODULES=n$" "${MERGED_KCONFIG}"; then
  echo "[!] SECURITY VIOLATION: CONFIG_MODULES=n required and CONFIG_MODULES=y forbidden!" >&2
  exit 1
fi
if grep -qE '^CONFIG_[A-Z0-9_]+=m$' "${MERGED_KCONFIG}"; then
  echo "[!] SECURITY VIOLATION: Loadable kernel module (=m) detected in monolithic Edge UKI config!" >&2
  exit 1
fi
if ! grep -q "^CONFIG_EFI_STUB=y$" "${MERGED_KCONFIG}"; then
  echo "[!] ERROR: CONFIG_EFI_STUB=y missing from merged kernel config!" >&2
  exit 1
fi
if ! grep -q "^CONFIG_KEXEC_FILE=y$" "${MERGED_KCONFIG}"; then
  echo "[!] ERROR: CONFIG_KEXEC_FILE=y missing from merged kernel config!" >&2
  exit 1
fi
for forbidden_sym in CONFIG_KEXEC CONFIG_DEVMEM CONFIG_PROC_KCORE CONFIG_DEVKMEM; do
  if grep -qE "^${forbidden_sym}=y$" "${MERGED_KCONFIG}"; then
    echo "[!] SECURITY VIOLATION: Forbidden symbol ${forbidden_sym}=y detected in Edge UKI config!" >&2
    exit 1
  fi
done

# 5. Optional Full Linux Kernel + Single-File EFI UKI compilation
if [[ "${MODE}" == "full-uki" ]]; then
  # Hunt S6-1: cert-only is allowed (and is what CI now does): the
  # public cert is embedded via CONFIG_SYSTEM_TRUSTED_KEYS at kernel
  # build time, while PE-signing with the private key happens later
  # in an isolated signing job. A key without its cert is still an
  # error. Local builds may still pass both to sign in one step.
  if [[ -z "${KEXEC_SIGN_CERT}" && -n "${KEXEC_SIGN_KEY}" ]]; then
    echo "[!] ERROR: --kexec-sign-key requires --kexec-sign-cert." >&2
    exit 1
  fi
  if [[ -n "${KEXEC_SIGN_CERT}" && -z "${KEXEC_SIGN_KEY}" ]]; then
    echo "[!] WARNING: cert-only build: UKI will be UNSIGNED until PE-signed externally (CI sign-uki job). Do not publish it as-is." >&2
  fi
  if [[ -n "${KEXEC_SIGN_KEY}" ]]; then
    if [[ ! -f "${KEXEC_SIGN_KEY}" ]]; then
      echo "[!] ERROR: Missing kexec signing key: ${KEXEC_SIGN_KEY}" >&2
      exit 1
    fi
    if ! command -v sbsign >/dev/null 2>&1; then
      echo "[!] ERROR: sbsign is required to sign axonwall-edge-${SKU}.efi when --kexec-sign-key is set!" >&2
      exit 1
    fi
  fi
  # D-M10: fail fast when the cross toolchain is absent, before spending
  # time downloading the kernel tarball.
  if [[ -n "${CROSS_COMPILE}" ]] && ! command -v "${CROSS_COMPILE}gcc" >/dev/null 2>&1; then
    echo "[!] ERROR: SKU '${SKU}' needs the ${CROSS_COMPILE} cross toolchain (${CROSS_COMPILE}gcc not found in PATH). On Debian: apt install gcc-aarch64-linux-gnu." >&2
    exit 1
  fi
  CACHE_DIR="${SCRIPT_DIR}/.cache"
  mkdir -p "${CACHE_DIR}"
  TARBALL="${CACHE_DIR}/linux-${KERNEL_VERSION}.tar.xz"
  if [[ ! -f "${TARBALL}" ]]; then
    echo "[+] Downloading Linux ${KERNEL_VERSION} LTS source for full UKI compilation..."
    curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 -o "${TARBALL}" "https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-${KERNEL_VERSION}.tar.xz"
  fi
  echo "${KERNEL_SHA256}  ${TARBALL}" | sha256sum -c -
  echo "[+] Extracting Linux ${KERNEL_VERSION} source tree..."
  tar -xf "${TARBALL}" -C "${WORK_DIR}"
  KSRC="${WORK_DIR}/linux-${KERNEL_VERSION}"

  echo "[+] Configuring minimalist monolithic kernel for ${SKU} (tinyconfig + SKU fragment)..."
  # D-M10: make is always invoked with the target ARCH (and CROSS_COMPILE
  # when cross-building); merge_config.sh picks them up from the
  # environment.
  _kmake=(make -C "${KSRC}" "ARCH=${KERNEL_ARCH}")
  [[ -n "${CROSS_COMPILE}" ]] && _kmake+=("CROSS_COMPILE=${CROSS_COMPILE}")
  "${_kmake[@]}" tinyconfig >/dev/null
  ARCH="${KERNEL_ARCH}" CROSS_COMPILE="${CROSS_COMPILE}" KCONFIG_CONFIG="${KSRC}/.config" "${KSRC}/scripts/kconfig/merge_config.sh" -m "${KSRC}/.config" "${MERGED_KCONFIG}" >/dev/null
  "${_kmake[@]}" olddefconfig >/dev/null

  # D-M10: the 64-bit symbol is arch-specific (CONFIG_64BIT on x86_64,
  # CONFIG_ARM64 on arm64); the rest are arch-neutral.
  _required_syms=(
    CONFIG_EFI_STUB=y
    CONFIG_BLK_DEV_INITRD=y
    CONFIG_NF_TABLES=y
    CONFIG_WIREGUARD=y
    CONFIG_KEXEC_FILE=y
    CONFIG_KEXEC_SIG=y
    CONFIG_KEXEC_SIG_FORCE=y
    CONFIG_SIGNED_PE_FILE_VERIFICATION=y
    CONFIG_SYSTEM_TRUSTED_KEYRING=y
    CONFIG_CRYPTO_SHA256=y
  )
  if [[ "${KERNEL_ARCH}" == "arm64" ]]; then
    _required_syms+=(CONFIG_ARM64=y CONFIG_KEXEC_IMAGE_VERIFY_SIG=y)
  else
    _required_syms+=(CONFIG_64BIT=y CONFIG_KEXEC_BZIMAGE_VERIFY_SIG=y)
  fi
  for sym in "${_required_syms[@]}"; do
    if ! grep -q "^${sym}$" "${KSRC}/.config"; then
      echo "[!] ERROR: Required kernel symbol ${sym} was dropped after olddefconfig!" >&2
      exit 1
    fi
  done
  if [[ -n "${KEXEC_SIGN_CERT}" ]]; then
    if ! grep -qE '^CONFIG_SYSTEM_TRUSTED_KEYS="[^"]+"$' "${KSRC}/.config"; then
      echo "[!] ERROR: Non-empty CONFIG_SYSTEM_TRUSTED_KEYS was dropped after olddefconfig!" >&2
      exit 1
    fi
  fi

  echo "[+] Compiling Single-File EFI UKI (${KERNEL_IMAGE} with embedded PID 1 /init) using $(nproc) cores..."
  "${_kmake[@]}" -j"$(nproc)" KCFLAGS="${SKU_KCFLAGS}" "${KERNEL_IMAGE}"

  UKI_OUT="${OUTPUT_DIR}/${OUTPUT_NAME}.efi"
  cp "${KSRC}/${KERNEL_IMAGE_PATH}" "${UKI_OUT}"
  if [[ -n "${KEXEC_SIGN_CERT}" && -n "${KEXEC_SIGN_KEY}" ]]; then
    if [[ ! -f "${KEXEC_SIGN_KEY}" ]]; then
      echo "[!] ERROR: Missing kexec signing key: ${KEXEC_SIGN_KEY}" >&2
      exit 1
    fi
    if ! command -v sbsign >/dev/null 2>&1; then
      echo "[!] ERROR: sbsign is required to sign ${UKI_OUT} when --kexec-sign-key is set!" >&2
      exit 1
    fi
    echo "[+] PE-signing UKI with ${KEXEC_SIGN_CERT} for signed kexec_file_load..."
    SIGNED_TMP="${WORK_DIR}/$(basename "${UKI_OUT}").signed"
    sbsign --key "${KEXEC_SIGN_KEY}" --cert "${KEXEC_SIGN_CERT}" --output "${SIGNED_TMP}" "${UKI_OUT}"
    if command -v sbverify >/dev/null 2>&1; then
      sbverify --cert "${KEXEC_SIGN_CERT}" "${SIGNED_TMP}"
    fi
    mv -f "${SIGNED_TMP}" "${UKI_OUT}"
  fi
  (cd "${OUTPUT_DIR}" && sha256sum "$(basename "${UKI_OUT}")" > "$(basename "${UKI_OUT}").sha256")
  (cd "${OUTPUT_DIR}" && sha256sum "$(basename "${INITRAMFS_OUT}")" > "$(basename "${INITRAMFS_OUT}").sha256")
  echo "[✓] Built Single-File UEFI Unified Kernel Image: ${UKI_OUT} ($(du -sh "${UKI_OUT}" | awk '{print $1}'))"
fi

INITRAMFS_SIZE="$(du -sh "${INITRAMFS_OUT}" | awk '{print $1}')"
echo "================================================================================"
echo "[✓] Axonwall Super-Slim Edge NGFW Artifacts Ready:"
echo "    Initramfs : ${INITRAMFS_OUT} (${INITRAMFS_SIZE})"
echo "    Kconfig   : ${MERGED_KCONFIG}"
echo "================================================================================"
