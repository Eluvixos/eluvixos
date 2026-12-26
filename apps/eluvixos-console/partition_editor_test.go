package main

import (
	"strings"
	"testing"
)

func TestLargeDiskZbmAndBtrfsSplitDefaults(t *testing.T) {
	// 1 TiB disk, 32 GiB RAM -> EFI 512M + Swap 16G + System 64G + Remainder ZFS tank
	disk1T := 1024 * 1024
	zbmCfg := DefaultInstallerConfig()
	zbmCfg.InstallMode = "zbm"
	zbmCfg.HostRAMMB = 32768

	zbmLayout := ComputePartitionLayout(disk1T, zbmCfg)
	if zbmLayout.EfiMB != 512 || zbmLayout.SwapMB != 16384 || zbmLayout.ZfsMB != 65536 || zbmLayout.TankMB <= 900000 {
		t.Fatalf("unexpected 1TiB zbm split layout: %+v", zbmLayout)
	}
	bar := RenderPartitionBar(zbmLayout, zbmCfg, 64)
	for _, want := range []string{"ZBM-EFI", "Swap", "ZFS:zroot", "ZFS:tank"} {
		if !strings.Contains(bar, want) {
			t.Fatalf("expected %q in zbm 1TiB bar, got:\n%s", want, bar)
		}
	}

	btrfsCfg := DefaultInstallerConfig()
	btrfsCfg.InstallMode = "btrfs"
	btrfsCfg.HostRAMMB = 8192
	btrfsLayout := ComputePartitionLayout(disk1T, btrfsCfg)
	if btrfsLayout.EfiMB != 512 || btrfsLayout.SwapMB != 8192 || btrfsLayout.BtrfsMB != 65536 || btrfsLayout.TankMB <= 900000 {
		t.Fatalf("unexpected 1TiB btrfs split layout: %+v", btrfsLayout)
	}
	bBar := RenderPartitionBar(btrfsLayout, btrfsCfg, 64)
	for _, want := range []string{"EFI", "Swap", "Btrfs:@+Snapper", "ZFS:tank"} {
		if !strings.Contains(bBar, want) {
			t.Fatalf("expected %q in btrfs 1TiB bar, got:\n%s", want, bBar)
		}
	}

	// Switching Btrfs tail to btrfs-data and disabling swap (-1)
	btrfsCfg.TailMode = "btrfs-data"
	btrfsCfg.SwapGB = -1
	btrfsLayout2 := ComputePartitionLayout(disk1T, btrfsCfg)
	if btrfsLayout2.SwapMB != 0 || btrfsLayout2.TankMB <= 900000 {
		t.Fatalf("expected swap=0 and large btrfs tank, got %+v", btrfsLayout2)
	}
	if !strings.Contains(RenderPartitionBar(btrfsLayout2, btrfsCfg, 64), "Btrfs:/mnt/tank") {
		t.Fatalf("expected Btrfs:/mnt/tank label in partition bar")
	}
}

func TestBuildValidateAndSerializeCustomPartitions(t *testing.T) {
	disk1T := 1024 * 1024
	cfg := DefaultInstallerConfig()
	cfg.InstallMode = "zbm"
	cfg.HostRAMMB = 16384

	parts := BuildDefaultCustomPartitions(disk1T, cfg)
	if len(parts) != 4 {
		t.Fatalf("expected 4 default zbm partitions (esp, swap, zroot, tank), got %+v", parts)
	}
	if parts[0].Role != "esp" || parts[1].Role != "swap" || parts[2].Role != "zroot" || parts[3].Role != "tank" {
		t.Fatalf("unexpected partition order: %+v", parts)
	}
	if err := ValidateCustomPartitions(disk1T, "zbm", parts); err != nil {
		t.Fatalf("default zbm custom partitions failed validation: %v", err)
	}

	// Resize zroot to 96G and insert an extra 32G xfs /srv partition before remainder tank
	parts[2].SizeMB = 96 * 1024
	extra := CustomPartitionEntry{Role: "extra", Label: "axon_srv", FSType: "xfs", MountPoint: "/srv", SizeMB: 32 * 1024}
	parts = renumberCustomPartitions([]CustomPartitionEntry{parts[0], parts[1], parts[2], extra, parts[3]})
	if err := ValidateCustomPartitions(disk1T, "zbm", parts); err != nil {
		t.Fatalf("edited custom partitions failed validation: %v", err)
	}

	cfg.CustomPartitions = parts
	serialized := FormatInstallerConfig(cfg)
	for _, want := range []string{
		"CUSTOM_PARTITIONS_ENABLED=1",
		"CUSTOM_PARTITION_SPEC='esp:vfat:512:ZBM-EFI:/boot/efi;swap:swap:16384:axon_swap:;zroot:zfs:98304:axon_zroot_1:;extra:xfs:32768:axon_srv:/srv;tank:zfs:remainder:axon_zfs_1:'",
		"TAIL_POOL_MODE='zfs-pool'",
	} {
		if !strings.Contains(serialized, want) {
			t.Fatalf("expected %q in serialized config:\n%s", want, serialized)
		}
	}

	// Reject unsafe label and duplicate mount points
	bad := renumberCustomPartitions(parts)
	bad[3].Label = "bad;rm -rf /"
	if err := ValidateCustomPartitions(disk1T, "zbm", bad); err == nil {
		t.Fatalf("expected unsafe label to be rejected")
	}
	bad2 := renumberCustomPartitions(parts)
	bad2[3].MountPoint = "/boot/efi"
	if err := ValidateCustomPartitions(disk1T, "zbm", bad2); err == nil {
		t.Fatalf("expected duplicate mount point to be rejected")
	}
}

func TestParseCustomSizeMB(t *testing.T) {
	if mb, rem, err := ParseCustomSizeMB("64G"); err != nil || rem || mb != 65536 {
		t.Fatalf("64G -> (%d, %v, %v)", mb, rem, err)
	}
	if mb, rem, err := ParseCustomSizeMB("512M"); err != nil || rem || mb != 512 {
		t.Fatalf("512M -> (%d, %v, %v)", mb, rem, err)
	}
	if _, rem, err := ParseCustomSizeMB("remainder"); err != nil || !rem {
		t.Fatalf("remainder -> (%v, %v)", rem, err)
	}
	if _, _, err := ParseCustomSizeMB("-5G"); err == nil {
		t.Fatalf("expected negative size to fail")
	}
}
