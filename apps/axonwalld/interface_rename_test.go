package main

import "testing"

func TestResolveSpecsByMACGandalfFlip(t *testing.T) {
	// Configured under Debian predictable naming; stripped kernel boot
	// presents the same NIC as eth1.
	specs := []bootIfaceSpec{{Name: "lan", Role: "lan", Device: "enp2s0f1", Mode: "dhcp"}}
	present := map[string]string{"eth0": "00:23:7d:de:8f:59", "eth1": "00:23:7d:de:8f:5a"}
	learned := map[string]string{"enp2s0f1": "00:23:7d:de:8f:5a"}
	out, updated, renames := resolveSpecsByMAC(specs, present, learned)
	if out[0].Device != "eth1" || len(renames) != 1 {
		t.Fatalf("expected enp2s0f1->eth1, got %+v renames=%v", out, renames)
	}
	if updated["eth1"] != "00:23:7d:de:8f:5a" {
		t.Fatalf("map not updated: %v", updated)
	}
	// Flip back: learned eth1, present enp2s0f1.
	out2, _, _ := resolveSpecsByMAC(out, map[string]string{"enp2s0f1": "00:23:7d:de:8f:5a"}, updated)
	if out2[0].Device != "enp2s0f1" {
		t.Fatalf("expected flip back, got %+v", out2)
	}
}

func TestResolveSpecsByMACHardwareMacPrecedenceAndAmbiguity(t *testing.T) {
	specs := []bootIfaceSpec{{Name: "wan", Device: "eth0", HardwareMAC: "AA:BB:CC:DD:EE:01"}}
	out, _, _ := resolveSpecsByMAC(specs,
		map[string]string{"enp1s0": "aa:bb:cc:dd:ee:01"},
		map[string]string{"eth0": "aa:bb:cc:dd:ee:99"})
	if out[0].Device != "enp1s0" {
		t.Fatalf("hardwareMac should win over learned map: %+v", out)
	}
	// Duplicate MAC present: never guess.
	out, _, renames := resolveSpecsByMAC(specs,
		map[string]string{"enp1s0": "aa:bb:cc:dd:ee:01", "enp2s0": "aa:bb:cc:dd:ee:01"}, nil)
	if out[0].Device != "eth0" || len(renames) != 0 {
		t.Fatalf("ambiguous MAC must not resolve: %+v %v", out, renames)
	}
	// Present device: learned, not renamed.
	out, updated, _ := resolveSpecsByMAC(
		[]bootIfaceSpec{{Name: "lan", Device: "enp2s0f1"}},
		map[string]string{"enp2s0f1": "00:23:7d:de:8f:5a"}, nil)
	if out[0].Device != "enp2s0f1" || updated["enp2s0f1"] == "" {
		t.Fatalf("present device should be learned: %+v %v", out, updated)
	}
}

func TestNormalizeMAC(t *testing.T) {
	if normalizeMAC(" 00:23:7D:DE:8F:5A ") != "00:23:7d:de:8f:5a" {
		t.Fatal("normalize failed")
	}
	if normalizeMAC("00:00:00:00:00:00") != "" || normalizeMAC("nope") != "" {
		t.Fatal("invalid MAC accepted")
	}
}
