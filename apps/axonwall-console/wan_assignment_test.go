package main

import (
	"path/filepath"
	"testing"
)

// A leftover WAN=eth0 on a host whose NICs are enp2s0f0/enp2s0f1 must not
// survive the assignment flow: the phantom WAN suppressed the real LAN
// interface's DHCP gateway and left lab hosts with no default route.
func TestResolveInterfaceInputRejectsPhantomDevices(t *testing.T) {
	ifaces := []InterfaceInfo{
		{Name: "enp2s0f0", Carrier: "DOWN"},
		{Name: "enp2s0f1", Carrier: "UP"},
	}
	cases := []struct {
		name    string
		input   string
		current string
		want    string
	}{
		{"phantom current dropped on enter", "", "eth0", ""},
		{"phantom typed name dropped", "eth0", "", ""},
		{"none stays unassigned", "none", "enp2s0f1", ""},
		{"detected current kept on enter", "", "enp2s0f1", "enp2s0f1"},
		{"detected typed name kept", "enp2s0f0", "", "enp2s0f0"},
		{"number selection", "2", "", "enp2s0f1"},
		{"out of range number dropped", "9", "", ""},
	}
	for _, tc := range cases {
		if got := resolveInterfaceInput(tc.input, tc.current, ifaces); got != tc.want {
			t.Errorf("%s: resolveInterfaceInput(%q, %q) = %q, want %q", tc.name, tc.input, tc.current, got, tc.want)
		}
	}
}

func TestReadCurrentNetworkConfigNoPhantomDefaults(t *testing.T) {
	cfg := readCurrentNetworkConfigForEdition("axonwall", filepath.Join(t.TempDir(), "missing.conf"))
	if cfg.WanDevice != "" || cfg.LanDevice != "" {
		t.Fatalf("expected no phantom eth0/eth1 defaults, got WAN=%q LAN=%q", cfg.WanDevice, cfg.LanDevice)
	}
}
