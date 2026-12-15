#!/bin/sh
# Regression test for SELECTIVE_PARTITIONS=1 (dual-boot) validation in
# axonwall-install. Extracts the selective helper functions verbatim and
# stubs blkid + partition sizes with a triximo-like layout: Windows
# ESP/MSR/NTFS/WinRE preserved, pre-labeled axon_* partitions erased.
# No block device is touched.
#
# Usage: sh packaging/iso/tests/test-selective-partitions.sh
set -u

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SRC="${SCRIPT_DIR}/../config/includes.chroot/usr/local/bin/axonwall-install"
ALT="${SCRIPT_DIR}/../../alpine/overlay/usr/local/bin/axonwall-install"
[ -f "$SRC" ] || { echo "FAIL: source not found: $SRC" >&2; exit 1; }

FAILURES=0
fail() { FAILURES=$((FAILURES + 1)); printf 'FAIL: %s\n' "$*" >&2; }
ok() { printf 'ok: %s\n' "$*"; }

# The ISO and Alpine copies of the engine must stay byte-identical.
if cmp -s "$SRC" "$ALT"; then ok "iso/alpine engine copies identical"; else fail "iso/alpine engine copies differ"; fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
sed -n '/^# BEGIN selective-partition/,/^# END selective-partition/p' "$SRC" > "$TMP/helpers.sh"
[ -s "$TMP/helpers.sh" ] || { echo "FAIL: selective helpers not found" >&2; exit 1; }

# Stub blkid: selective_dev_field calls `blkid -s FIELD -o value DEV`.
mkdir -p "$TMP/bin"
cat > "$TMP/bin/blkid" <<'STUB'
#!/bin/sh
field=""; dev=""
while [ $# -gt 0 ]; do
  case "$1" in
    -s) field="$2"; shift 2 ;;
    -o) shift 2 ;;
    *) dev="$1"; shift ;;
  esac
done
case "$dev:$field" in
  /dev/sdb1:PARTTYPE) echo "c12a7328-f81f-11d2-ba4b-00a0c93ec93b" ;;
  /dev/sdb1:TYPE) echo "vfat" ;;
  /dev/sdb1:LABEL) echo "SYSTEM" ;;
  /dev/sdb1:UUID) echo "26EA-FF33" ;;
  /dev/sdb1:PARTUUID) echo "9f5244cb-89e1-4d95-beca-d9ad51278d46" ;;
  /dev/sdb18:PARTUUID) echo "11111111-2222-3333-4444-555555555555" ;;
  /dev/sdb2:PARTTYPE) echo "e3c9e316-0b5c-4db8-817d-f92df00215ae" ;;
  /dev/sdb3:TYPE) echo "ntfs" ;;
  /dev/sdb3:LABEL) echo "Windows" ;;
  /dev/sdb4:PARTTYPE) echo "de94bba4-06d1-4d40-a16a-bfd50179d6ac" ;;
  /dev/sdb4:TYPE) echo "ntfs" ;;
  /dev/sdb13:LABEL) echo "axon_root_a" ;;
  /dev/sdb14:LABEL) echo "axon_root_b" ;;
  /dev/sdb15:LABEL) echo "axon_data" ;;
  /dev/sdb16:LABEL) echo "axon_zfs_1" ;;
  /dev/sdb16:TYPE) echo "zfs_member" ;;
  /dev/sdb17:TYPE) echo "zfs_member" ;;
  /dev/sdb17:LABEL) echo "nixmirror" ;;
  *) echo "" ;;
esac
STUB
chmod +x "$TMP/bin/blkid"
PATH="$TMP/bin:$PATH"

ui_echo() { printf '%s\n' "$*"; }
# shellcheck disable=SC1091
. "$TMP/helpers.sh"
# Stub sizes (MiB) after sourcing so the real /sys lookup is replaced.
selective_size_mb() {
  case "$1" in
    /dev/sdb1) echo 100 ;; /dev/sdb2) echo 16 ;; /dev/sdb3) echo 364544 ;;
    /dev/sdb4) echo 886 ;; /dev/sdb13|/dev/sdb14) echo 8192 ;;
    /dev/sdb15) echo 32768 ;; /dev/sdb16) echo 65536 ;; /dev/sdb17) echo 648806 ;;
    *) echo 0 ;;
  esac
}

setup_valid() {
  PRIMARY_DISK=/dev/sdb SYS_DISK_COUNT=1 INSTALL_MODE=ab
  ZFS_EXTRA_DISKS="" ZFS_SLOG_DISKS="" ZFS_L2ARC_DISKS="" ZFS_SPARE_DISKS=""
  ESP_MODE=reuse ESP_PARTITION=/dev/sdb1
  TARGET_ROOT_A_PARTITION=/dev/sdb13 TARGET_ROOT_B_PARTITION=/dev/sdb14
  TARGET_DATA_PARTITION=/dev/sdb15 TARGET_LOGS_PARTITION="" TARGET_ZFS_PARTITION=/dev/sdb16
  SELECTIVE_ALLOW_UNLABELED=0
}

setup_valid
if selective_validate_plan >"$TMP/out" 2>&1; then ok "valid dual-boot plan accepted"; else fail "valid plan rejected: $(cat "$TMP/out")"; fi
[ "$SELECTIVE_CONFIRM_EXPECTED" = "ERASE /dev/sdb13 /dev/sdb14 /dev/sdb15 /dev/sdb16" ] \
  && ok "exact-erase phrase" || fail "phrase: $SELECTIVE_CONFIRM_EXPECTED"

# Each refusal: mutate one thing, expect validation failure naming it.
expect_refuse() {
  desc="$1"; needle="$2"
  if selective_validate_plan >"$TMP/out" 2>&1; then
    fail "$desc: plan accepted"
  elif grep -q "$needle" "$TMP/out"; then
    ok "$desc refused"
  else
    fail "$desc: refused without '$needle': $(cat "$TMP/out")"
  fi
  setup_valid
}

setup_valid; TARGET_DATA_PARTITION=/dev/sdb3; expect_refuse "Windows NTFS as data" "protected filesystem"
setup_valid; TARGET_DATA_PARTITION=/dev/sdb2; expect_refuse "MSR as data" "Microsoft Reserved"
setup_valid; TARGET_DATA_PARTITION=/dev/sdb4; expect_refuse "WinRE as data" "Windows Recovery"
setup_valid; TARGET_DATA_PARTITION=/dev/sdb1; expect_refuse "reused ESP as data" "reused ESP"
setup_valid; TARGET_DATA_PARTITION=/dev/sdb;  expect_refuse "whole disk target" "whole disk"
setup_valid; TARGET_DATA_PARTITION=/dev/sda2; expect_refuse "other-disk partition" "not a partition of"
setup_valid; TARGET_DATA_PARTITION=/dev/sdb17; expect_refuse "existing ZFS pool member" "ZFS pool member"
setup_valid; TARGET_ROOT_B_PARTITION="";      expect_refuse "missing root_b" "requires TARGET_ROOT_B_PARTITION"
setup_valid; SYS_DISK_COUNT=2;                expect_refuse "two system disks" "exactly one system disk"
setup_valid; ZFS_EXTRA_DISKS=/dev/sdc;        expect_refuse "whole-disk ZFS extra" "whole ZFS"
setup_valid; ESP_MODE=create;                 expect_refuse "format Windows ESP" "no axon_\* label"
setup_valid; TARGET_DATA_PARTITION=/dev/sdb14; expect_refuse "duplicate target" "duplicate"

# Unlabeled target refused by default, allowed only with explicit override.
setup_valid; TARGET_DATA_PARTITION=/dev/sdb17; SELECTIVE_ALLOW_UNLABELED=1
# sdb17 is a zfs_member: still refused even with override.
expect_refuse "zfs member with override" "ZFS pool member"


# --- Bug A: fstab /boot/efi source on a reused ESP ---
# The reused Windows ESP keeps label SYSTEM; LABEL=AXON_EFI never
# resolves and the installed system drops to emergency mode.
setup_valid; SELECTIVE_PARTITIONS=1
_src="$(esp_fstab_src)"
[ "$_src" = "UUID=26EA-FF33" ] \
  && ok "reused ESP fstab source is its UUID (case preserved)" \
  || fail "reused ESP fstab source: $_src"
_src="$(esp_fstab_src /dev/sdb18)"
[ "$_src" = "PARTUUID=11111111-2222-3333-4444-555555555555" ] \
  && ok "reused ESP without UUID falls back to PARTUUID" \
  || fail "PARTUUID fallback: $_src"
_src="$(esp_fstab_src /dev/sdb19 2>/dev/null)"
[ "$_src" = "/dev/sdb19" ] \
  && ok "reused ESP without UUID/PARTUUID uses device path, never AXON_EFI" \
  || fail "device-path fallback: $_src"
setup_valid; SELECTIVE_PARTITIONS=1; ESP_MODE=create
_src="$(esp_fstab_src)"
[ "$_src" = "LABEL=AXON_EFI" ] \
  && ok "selective-create ESP (formatted AXON_EFI) keeps label source" \
  || fail "selective-create fstab source: $_src"
setup_valid; SELECTIVE_PARTITIONS=0
_src="$(esp_fstab_src)"
[ "$_src" = "LABEL=AXON_EFI" ] \
  && ok "whole-disk install keeps label source" \
  || fail "whole-disk fstab source: $_src"
# Every install mode's fstab (zbm, btrfs, ab/rolling) must use the
# computed source; no hardcoded LABEL=AXON_EFI /boot/efi may remain.
_n="$(grep -c 'ESP_FSTAB_SRC}.*/boot/efi' "$SRC")"
[ "$_n" = "3" ] && ok "all 3 fstab modes use ESP_FSTAB_SRC" \
  || fail "ESP_FSTAB_SRC fstab lines: $_n (want 3)"
if grep -q 'LABEL=AXON_EFI.*/boot/efi' "$SRC"; then
  fail "hardcoded LABEL=AXON_EFI /boot/efi fstab line remains"
else
  ok "no hardcoded LABEL=AXON_EFI /boot/efi fstab line"
fi
if grep -q 'zbm.hookroot=LABEL=AXON_EFI' "$SRC"; then
  fail "hardcoded LABEL=AXON_EFI zbm hookroot remains"
else
  ok "zbm hookroot uses ESP_FSTAB_SRC"
fi

# --- Bug B: non-squashfs fallback boot copy must skip efi/ ---
# Installer /boot/efi is the mounted installer ESP; copying it would
# overwrite the reused ESP's EFI/Boot/bootx64.efi and add EFI/debian/.
mkdir -p "$TMP/srcboot/efi/EFI/Boot" "$TMP/srcboot/efi/EFI/debian" \
         "$TMP/srcboot/EFI/Boot" "$TMP/srcboot/grub" \
         "$TMP/dstboot/efi/EFI/Boot" "$TMP/dstboot/efi/EFI/Microsoft/Boot"
echo kernel > "$TMP/srcboot/vmlinuz-6.12"
echo initrd > "$TMP/srcboot/initrd.img-6.12"
echo installer-bootx64 > "$TMP/srcboot/efi/EFI/Boot/bootx64.efi"
echo installer-debian > "$TMP/srcboot/efi/EFI/debian/grubx64.efi"
echo installer-EFI > "$TMP/srcboot/EFI/Boot/bootx64.efi"
echo grubcfg > "$TMP/srcboot/grub/grub.cfg"
echo windows-bootx64 > "$TMP/dstboot/efi/EFI/Boot/bootx64.efi"
echo bootmgfw > "$TMP/dstboot/efi/EFI/Microsoft/Boot/bootmgfw.efi"
copy_boot_without_efi "$TMP/srcboot" "$TMP/dstboot"
[ -f "$TMP/dstboot/vmlinuz-6.12" ] && [ -f "$TMP/dstboot/initrd.img-6.12" ] \
  && [ -f "$TMP/dstboot/grub/grub.cfg" ] \
  && ok "fallback copy still copies kernel/initrd/grub" \
  || fail "fallback copy missing kernel/initrd/grub"
[ "$(cat "$TMP/dstboot/efi/EFI/Boot/bootx64.efi")" = "windows-bootx64" ] \
  && ok "fallback copy leaves target EFI/Boot/bootx64.efi untouched" \
  || fail "fallback copy overwrote bootx64.efi"
[ ! -e "$TMP/dstboot/efi/EFI/debian" ] && [ ! -e "$TMP/dstboot/EFI" ] \
  && ok "fallback copy adds no EFI/debian or EFI tree" \
  || fail "fallback copy added foreign EFI tree"
[ "$(cat "$TMP/dstboot/efi/EFI/Microsoft/Boot/bootmgfw.efi")" = "bootmgfw" ] \
  && ok "fallback copy leaves Windows bootmgfw.efi untouched" \
  || fail "fallback copy touched bootmgfw.efi"
if grep -q 'cp -a "$boot_src"' "$SRC"; then
  fail "fallback still copies boot_src wholesale (efi/ included)"
else
  ok "fallback boot copy goes through copy_boot_without_efi"
fi

if [ "$FAILURES" -eq 0 ]; then
  echo "PASS: selective-partition validation"
  exit 0
fi
echo "FAIL: $FAILURES failure(s)" >&2
exit 1
