package engine

import (
	"encoding/binary"
	"strings"
	"testing"
)

func TestValidateL7DomainName(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"Example.COM.", "example.com"},
		{"sub.c2-node_1.axonwall.com", "sub.c2-node_1.axonwall.com"},
		{"localhost", "localhost"},
	}
	for _, tc := range valid {
		got, err := ValidateL7DomainName(tc.in)
		if err != nil {
			t.Fatalf("ValidateL7DomainName(%q) failed unexpectedly: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("ValidateL7DomainName(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	invalid := []string{
		"",
		"   ",
		"*.example.com",
		"bad..domain.com",
		"-leading.com",
		"trailing-.com",
		"has space.com",
		"bad;cmd.com",
		strings.Repeat("a", 64),
		// Bughunt 2026-12-21 F3: 63 chars but 65-66 wire bytes -- the
		// eBPF DNS parser (63-step loop) cannot consume the full qname.
		strings.Repeat("a", 63),
		"a." + strings.Repeat("b", 61),
		strings.Repeat("a", 62),
	}
	// Bughunt 2026-12-21 F3: wire length exactly 63 stays valid.
	if got, err := ValidateL7DomainName(strings.Repeat("a", 61)); err != nil {
		t.Fatalf("ValidateL7DomainName(61-char label) failed unexpectedly: %v (got %q)", err, got)
	}
	for _, raw := range invalid {
		if got, err := ValidateL7DomainName(raw); err == nil {
			t.Fatalf("ValidateL7DomainName(%q) succeeded with %q, expected error", raw, got)
		}
	}
}

func TestBuildSyntheticEthernetPacket_PresetsAndValidation(t *testing.T) {
	tlsPkt, hexPrev, err := BuildSyntheticEthernetPacket(XdpPacketSimRequest{
		Family:   4,
		Protocol: "tcp",
		L7Preset: "tls_sni",
		L7Target: "Beacon.Evil.Example",
		VlanID:   100,
	})
	if err != nil {
		t.Fatalf("BuildSyntheticEthernetPacket(tls_sni) failed: %v", err)
	}
	if hexPrev == "" || len(tlsPkt) < 60 {
		t.Fatalf("unexpected TLS packet len=%d preview=%q", len(tlsPkt), hexPrev)
	}
	if binary.BigEndian.Uint16(tlsPkt[12:14]) != 0x8100 || binary.BigEndian.Uint16(tlsPkt[16:18]) != 0x0800 {
		t.Fatalf("expected 802.1Q VLAN tag + IPv4 ethertype")
	}
	if !strings.Contains(strings.ToLower(string(tlsPkt)), "beacon.evil.example") {
		t.Fatalf("expected lowercase SNI target embedded in TLS ClientHello wire bytes")
	}

	dnsAnyPkt, _, err := BuildSyntheticEthernetPacket(XdpPacketSimRequest{
		Family:   6,
		Protocol: "udp",
		L7Preset: "dns_any",
		L7Target: "isc.org",
	})
	if err != nil {
		t.Fatalf("BuildSyntheticEthernetPacket(dns_any ipv6) failed: %v", err)
	}
	if binary.BigEndian.Uint16(dnsAnyPkt[12:14]) != 0x86DD {
		t.Fatalf("expected IPv6 ethertype 0x86DD")
	}

	quicPkt, _, err := BuildSyntheticEthernetPacket(XdpPacketSimRequest{
		Family:   4,
		Protocol: "udp",
		L7Preset: "quic_initial",
	})
	if err != nil {
		t.Fatalf("BuildSyntheticEthernetPacket(quic_initial) failed: %v", err)
	}
	if quicPkt[42]&0xF0 != 0xC0 || binary.BigEndian.Uint32(quicPkt[43:47]) != 0x00000001 {
		t.Fatalf("expected QUIC v1 Initial header at UDP payload start")
	}

	badReqs := []XdpPacketSimRequest{
		{Family: 5, Protocol: "tcp"},
		{Family: 4, Protocol: "sctp"},
		{Family: 4, SrcIP: "2001:db8::1", DstIP: "192.0.2.1", Protocol: "tcp"},
		{Family: 4, Protocol: "tcp", VlanID: 4095},
		{Family: 4, Protocol: "udp", L7Preset: "dns_query", L7Target: "*.bad.com"},
		{Family: 4, Protocol: "udp", L7Preset: "unknown_preset"},
	}
	for _, r := range badReqs {
		if _, _, err := BuildSyntheticEthernetPacket(r); err == nil {
			t.Fatalf("expected error for invalid request %+v", r)
		}
	}
}

func TestEBPFManager_L7FailClosedAndSimulation(t *testing.T) {
	mgr := NewEBPFManager()

	if err := mgr.AddL7DomainBlock("malware.example", 60, "test"); err == nil {
		t.Fatalf("expected AddL7DomainBlock to fail closed when XDP dataplane is not enforcing")
	}

	if err := mgr.SetL7GuardPolicy(RustL7PolicyConfig{
		Enabled:        true,
		BlockDnsAny:    true,
		BlockDnsTunnel: true,
		EmitEvents:     true,
		DnsMaxLabelLen: 5,  // out of range -> clamped to 44
		DnsEntropyMin:  99, // out of range -> clamped to 20
	}); err != nil {
		t.Fatalf("SetL7GuardPolicy failed: %v", err)
	}
	l7Snap := mgr.GetL7GuardSnapshot()
	if l7Snap.Language != "rust-no-std" || l7Snap.Policy.DnsMaxLabelLen != 44 || l7Snap.Policy.DnsEntropyMin != 20 {
		t.Fatalf("unexpected L7 snapshot policy: %+v", l7Snap)
	}

	// Verify snapshot caching and invalidation
	s1 := mgr.GetDataplaneSnapshot(25)
	s2 := mgr.GetDataplaneSnapshot(10)
	if s1.Timestamp != s2.Timestamp {
		t.Fatalf("expected cached snapshot timestamp match, got %s vs %s", s1.Timestamp, s2.Timestamp)
	}
	mgr.InvalidateSnapshotCache()

	simRes, err := mgr.RunXdpPacketSimulation(XdpPacketSimRequest{
		Family:   4,
		Protocol: "udp",
		L7Preset: "dns_any",
		L7Target: "axonwall.com",
		Repeat:   5,
	})
	if err != nil {
		t.Fatalf("RunXdpPacketSimulation returned unexpected error: %v", err)
	}
	if !simRes.SandboxIsolated || simRes.PacketBytes < 42 || simRes.PacketHexPreview == "" {
		t.Fatalf("unexpected simulation result: %+v", simRes)
	}
}
