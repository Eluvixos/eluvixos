package engine

import (
	"testing"
	"time"
)

// Axonwall as NetFlow exporter (192.168.10.254 -> collector :2055):
// v5 self-export must round-trip through our own v5 decoder, which is
// the same wire format nfcapd consumes.
func TestEncodeNetFlowV5PacketRoundTrip(t *testing.T) {
	now := time.Now()
	flows := []FlowRecord{
		{
			SrcIP: "192.168.10.50", DstIP: "203.0.113.50",
			SrcPort: 49152, DstPort: 443, Protocol: 6, TCPFlags: 0x18,
			Packets: 40, Bytes: 60000,
			FlowStartMs: now.Add(-2500 * time.Millisecond).UnixMilli(),
			TimestampMs: now.UnixMilli(),
			InIfIndex:   2, OutIfIndex: 3,
		},
		{
			SrcIP: "192.168.10.50", DstIP: "1.1.1.1",
			SrcPort: 53000, DstPort: 53, Protocol: 17,
			Packets: 2, Bytes: 180,
			FlowStartMs: now.Add(-100 * time.Millisecond).UnixMilli(),
			TimestampMs: now.UnixMilli(),
		},
		{ // IPv6 must be skipped, not mangled into v4 fields
			SrcIP: "fd00::1", DstIP: "2606:4700:4700::1111",
			SrcPort: 53000, DstPort: 53, Protocol: 17,
			Packets: 2, Bytes: 180,
			FlowStartMs: now.UnixMilli(), TimestampMs: now.UnixMilli(),
		},
	}
	pkt := EncodeNetFlowV5Packet(7, 1, flows)
	if len(pkt) != 24+2*48 {
		t.Fatalf("packet len = %d, want %d (IPv6 skipped)", len(pkt), 24+2*48)
	}
	dec := NewFlowDecoder()
	version, records, _, err := dec.DecodePacket("192.168.10.254", pkt, now)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if version != "netflow5" {
		t.Fatalf("version = %q, want netflow5", version)
	}
	if len(records) != 2 {
		t.Fatalf("records = %d, want 2", len(records))
	}
	r := records[0]
	if r.SrcIP != "192.168.10.50" || r.DstIP != "203.0.113.50" || r.DstPort != 443 {
		t.Fatalf("record mismatch: %+v", r)
	}
	if r.Packets != 40 || r.Bytes != 60000 || r.Protocol != 6 {
		t.Fatalf("counters mismatch: %+v", r)
	}
	if records[1].DstPort != 53 || records[1].Protocol != 17 {
		t.Fatalf("dns record mismatch: %+v", records[1])
	}
}
