package main

import "testing"

// A WAN assignment naming a device that does not exist on the host (the
// classic leftover eth0 on enp2s0f0/enp2s0f1 hardware) can never lease or
// route, so it must not count as a WAN for default-route suppression:
// the LAN DHCP/static gateway is then allowed to install the default
// route instead of the box coming up with none.
func TestPhantomWanDoesNotSuppressLanDefaultRoute(t *testing.T) {
	orig := bootNetdevExists
	defer func() { bootNetdevExists = orig }()
	bootNetdevExists = func(dev string) bool {
		return dev == "enp2s0f1" // eth0 and enp2s0f0 absent
	}

	specs := []bootIfaceSpec{
		{Name: "wan", Role: "wan", Device: "eth0", Mode: "dhcp"},
		{Name: "lan", Role: "lan", Device: "enp2s0f1", Mode: "dhcp"},
	}
	if specsHaveWan(specs) || specsHaveHostWan(specs) {
		t.Fatal("phantom WAN eth0 must not count as a usable WAN")
	}
	if !allowStaticBootDefaultRoute(specs[1], specsHaveWan(specs), specsHaveHostWan(specs)) {
		t.Fatal("LAN must be allowed the default route when the only WAN is phantom")
	}

	// A WAN device that exists (even with no carrier yet) still owns the
	// default route and suppresses the LAN gateway.
	bootNetdevExists = func(dev string) bool { return dev == "enp2s0f0" || dev == "enp2s0f1" }
	specs[0].Device = "enp2s0f0"
	if !specsHaveWan(specs) || !specsHaveHostWan(specs) {
		t.Fatal("existing WAN device must count as a usable WAN")
	}
	if allowStaticBootDefaultRoute(specs[1], specsHaveWan(specs), specsHaveHostWan(specs)) {
		t.Fatal("LAN gateway must stay suppressed behind a real host WAN")
	}

	// Bridges/bonds/VLANs may be created during apply, so absence at
	// boot-apply time does not make them phantom.
	bootNetdevExists = func(dev string) bool { return false }
	for _, dev := range []string{"br-wan", "bond0", "enp2s0f0.100"} {
		if !specDeviceUsableAtBoot(bootIfaceSpec{Name: "wan", Role: "wan", Device: dev}) {
			t.Errorf("virtual device %s must count as usable before creation", dev)
		}
	}
	if specDeviceUsableAtBoot(bootIfaceSpec{Name: "wan", Role: "wan", Device: "eth0"}) {
		t.Error("absent physical device eth0 must not count as usable")
	}
}
