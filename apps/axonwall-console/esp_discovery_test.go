package main

import "testing"

// util-linux blkid never emits PARTTYPE, so on real hardware ESP
// partitions arrive with empty PartType. Discovery must still find
// the pre-created AXON_EFI ESP by label, and prefer a typed ESP.
func TestPickSelectiveESP(t *testing.T) {
	noType := []ExistingPartition{
		{Path: "/dev/sda2", FSType: "ext4", Label: "axon_root_a"},
		{Path: "/dev/sda11", FSType: "vfat", Label: "AXON_EFI", PartLabel: "axon_esp"},
	}
	if got := pickSelectiveESP(noType); got != "/dev/sda11" {
		t.Fatalf("label fallback: got %q want /dev/sda11", got)
	}
	typed := []ExistingPartition{
		{Path: "/dev/sda1", FSType: "vfat", Label: "SYSTEM", PartType: "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"},
		{Path: "/dev/sda11", FSType: "vfat", Label: "AXON_EFI"},
	}
	if got := pickSelectiveESP(typed); got != "/dev/sda1" {
		t.Fatalf("typed ESP preferred: got %q want /dev/sda1", got)
	}
	none := []ExistingPartition{{Path: "/dev/sda2", FSType: "ext4", Label: "axon_root_a"}}
	if got := pickSelectiveESP(none); got != "" {
		t.Fatalf("no ESP: got %q want empty", got)
	}
}
