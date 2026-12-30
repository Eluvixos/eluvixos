package main

import (
	"strings"
	"testing"
)

func TestAllowStaticBootDefaultRouteForGeneratedInterfaces(t *testing.T) {
	// Single-NIC LAN host (k3s-storage / vault without WAN): gateway MUST be emitted.
	lanOnly := []bootIfaceSpec{
		{Name: "lan", Role: "lan", Device: "eth0", Mode: "static", IPv4: "10.80.0.213/24", Gateway: "10.80.0.1"},
	}
	hasWan := specsHaveWan(lanOnly)
	hasHostWan := specsHaveHostWan(lanOnly)
	if hasWan || hasHostWan {
		t.Fatalf("expected hasWan=false hasHostWan=false for single-NIC LAN host, got %v/%v", hasWan, hasHostWan)
	}
	if !allowStaticBootDefaultRoute(lanOnly[0], hasWan, hasHostWan) {
		t.Fatal("expected single-NIC static LAN host to emit gateway in /etc/network/interfaces")
	}

	// Dual-NIC router (WAN + LAN): gateway MUST be emitted ONLY on WAN, never on LAN.
	// Use explicit booleans (and lo-backed check) so the test does not depend on host eth1 existing.
	routerSpecs := []bootIfaceSpec{
		{Name: "wan", Role: "wan", Device: "lo", Mode: "static", IPv4: "148.135.193.202/27", Gateway: "148.135.193.193"},
		{Name: "lan", Role: "lan", Device: "lo", Mode: "static", IPv4: "10.80.0.202/24", Gateway: "10.80.0.1"},
	}
	hasWan = specsHaveWan(routerSpecs)
	hasHostWan = specsHaveHostWan(routerSpecs)
	if !hasWan || !hasHostWan {
		t.Fatalf("expected hasWan=true hasHostWan=true for dual-NIC router, got %v/%v", hasWan, hasHostWan)
	}
	if !allowStaticBootDefaultRoute(routerSpecs[0], hasWan, hasHostWan) {
		t.Fatal("expected WAN interface on dual-NIC router to emit gateway")
	}
	if allowStaticBootDefaultRoute(routerSpecs[1], hasWan, hasHostWan) {
		t.Fatal("expected LAN interface on dual-NIC router NOT to emit gateway")
	}

	// Ensure mask rendering matches expectation for /24 and /27.
	if got := cidrMaskToDotted("10.80.0.213/24"); strings.TrimSpace(got) != "255.255.255.0" {
		t.Fatalf("cidrMaskToDotted(/24) = %q, want 255.255.255.0", got)
	}
	if got := cidrMaskToDotted("148.135.193.202/27"); strings.TrimSpace(got) != "255.255.255.224" {
		t.Fatalf("cidrMaskToDotted(/27) = %q, want 255.255.255.224", got)
	}
}
