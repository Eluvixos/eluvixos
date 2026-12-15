# Selective-Partition (Dual-Boot) Install

Status: implemented in the live installer path (TUI + `axonwall-install`
engine), 2026-12-15. The Debian-installer (preseed/partman) path does **not**
support selective installs yet; its manual mode is an escape hatch only.

## Why

Multi-use machines (e.g. a GPU workstation that also boots Windows for
gaming) must install Axonwall into select partitions **without erasing the
rest of the disk**. Previously every path assumed whole-disk ownership:

- Live TUI assigned whole-disk roles; content probing (Windows/Axonwall/data)
  only warned, and confirmation was typing `yes`.
- `KEEP_PARTITIONS=1` preserved the GPT but *guessed* partition numbers when
  labels were absent and unconditionally formatted the ESP — on a Windows
  disk it would format the Windows ESP.
- GRUB installed MBR boot code plus `--removable` EFI
  (`EFI/BOOT/BOOTX64.EFI` overwrite), with no Windows chainload entry.
- d-i autopartition applied the `axonwall-ab` recipe to the whole disk.

## Model

The operator pre-creates partitions and labels them (filesystem or GPT
partition label): `axon_root_a`, `axon_root_b`, `axon_data`, optionally
`axon_logs`, `axon_zfs_1`. The label is the explicit selection. The existing
ESP on the same disk is reused.

Config (apply-config / emitted by the TUI):

```
SELECTIVE_PARTITIONS=1
ESP_MODE=reuse            # or create (format an AXON_EFI-labeled partition)
ESP_PARTITION=/dev/sdb1
TARGET_ROOT_A_PARTITION=/dev/sdb13
TARGET_ROOT_B_PARTITION=/dev/sdb14
TARGET_DATA_PARTITION=/dev/sdb15
TARGET_ZFS_PARTITION=/dev/sdb16   # optional
SELECTIVE_CONFIRM='ERASE /dev/sdb13 /dev/sdb14 /dev/sdb15 /dev/sdb16'
DRY_RUN=1                 # optional: validate + print plan, zero writes
```

In the TUI, Step 2 `[Y]` discovers labeled partitions + ESP on the cursor
disk and validates; problems are listed verbatim.

## Safeguards (Go validator + engine, kept in sync)

- Single system disk; no whole-disk ZFS extra/slog/l2arc/spare erasure.
- Targets must be partitions of that disk, unmounted, not swap, minimum
  sizes per role, required roles per mode (`ab`: root_a+root_b+data;
  `rolling`: root_a+data; `zbm`/`btrfs`: zfs).
- Refused outright: ESP-as-erase (reuse mode), Microsoft Reserved, WinRE,
  and — without an `axon_*` label — NTFS/BitLocker/LUKS/LVM/RAID/APFS/VMFS
  and existing ZFS pool members. Unlabeled targets need the explicit
  `SELECTIVE_ALLOW_UNLABELED=1` override (protected filesystems and ZFS
  members are still refused).
- Exact-erase confirmation: `SELECTIVE_CONFIRM` must equal
  `ERASE <sorted target paths>`. `ALLOW_WIPE_EXISTING` / typing `yes` does
  not authorize a selective install.
- `DRY_RUN=1` prints the validated erase-vs-preserve plan and exits 0
  before any write.
- Execution skips: `wipefs`, disk zeroing, `parted mklabel`, GRUB i386-pc
  MBR install, ZBM legacy syslinux/gptmbr writes, ESP formatting (reuse),
  `EFI/BOOT/BOOTX64.EFI` overwrite, and deletion of other OSes' EFI dirs.

## Bootloader coexistence

- Reuse ESP: GRUB installs to `EFI/axonwall/` with `--bootloader-id=axonwall`
  (no `--removable`), a distinct `Axonwall` UEFI entry is registered via
  `efibootmgr`, a GPT backup is written to `EFI/axonwall/gpt-backup.bin`,
  and a Windows Boot Manager chainload menuentry is added when
  `EFI/Microsoft/Boot/bootmgfw.efi` exists. ZBM installs to `EFI/ZBM/` with
  its own entry. Windows/Debian/NixOS entries are untouched.
- Create ESP: only an `AXON_EFI`-labeled partition is formatted.
- Rollback/removal: delete the Axonwall partitions, `EFI/axonwall/` (or
  `EFI/ZBM/`), and the `Axonwall` NVRAM entry. Nothing else was modified.

## ZFS

ZFS-on-partition was already the layout for system disks (`axon_zfs_N`
vdevs); selective mode points `zroot`/`tank` creation at
`TARGET_ZFS_PARTITION` only. Existing pools are never imported or erased;
a `zfs_member` target is refused unless labeled `axon_zfs_1` for the zfs
role.

## Not yet (post-release candidates)

- TUI picker for arbitrary unlabeled partitions; in-installer shrink/resize.
- d-i preseed/partman selective recipe.
- Selective RAID-1 mirror / multi-disk selective, selective UKI layouts.
- BitLocker-aware Windows shrink guidance.

## Operator recipe (dual-boot host)

1. Back up. In Windows, disable Fast Startup; shrink the Windows volume (or
   free a partition) to make room: root_a + root_b ≥ 2 GiB each (8 GiB
   recommended), data ≥ 2 GiB (32 GiB+ recommended), optional zfs ≥ 4 GiB.
2. Create partitions in the freed space and label them `axon_root_a`,
   `axon_root_b`, `axon_data` (, `axon_zfs_1`). Do not touch ESP/MSR/WinRE.
3. Boot the Axonwall ISO (UEFI), pick the disk in Step 2, press `[Y]`,
   review the erase/preserve plan, and type the exact `ERASE ...` phrase
   at confirmation.
4. After install, verify Windows still boots from firmware menu / GRUB
   chainload before relying on the box.
