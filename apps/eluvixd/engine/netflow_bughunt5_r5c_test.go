package engine

// Round-5 slice-C regression tests (R5-C-H1, R5-C-M1/M2/M3/M4,
// R5-C-L1/L2/L3/L4/L5, R5-C-S1). Each test re-adds a hunt repro as a
// permanent regression test.

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// r5cAlertMgr builds a NetFlowManager whose alerting bundle carries the
// given rules (and an optional non-nil eBPF manager so xdp_block
// attempts are observable as xdp_blocked/xdp_block_err in ActionsTaken).
func r5cAlertMgr(t *testing.T, ebpf *EBPFManager, rules []NetFlowAlertRulePayload) *NetFlowManager {
	t.Helper()
	mgr := NewNetFlowManager(t.TempDir(), ebpf, nil, nil, nil, nil)
	bundle := &NetFlowRuntimeBundle{
		Enabled: true,
		Config: NetFlowConfigPayload{
			Enabled: true,
			Alerting: NetFlowAlertingPayload{
				Enabled: true,
				Rules:   rules,
			},
		},
	}
	mgr.mu.Lock()
	mgr.bundle = bundle
	mgr.mu.Unlock()
	return mgr
}

// r5cListener builds a listenerRuntime whose allowlist is the given
// CIDRs (empty = allow all for collection, never trusted for blocking).
func r5cListener(t *testing.T, cidrs ...string) *listenerRuntime {
	t.Helper()
	rt := &listenerRuntime{cfg: NetFlowListenerPayload{ID: "r5c-test", Protocol: "auto"}}
	for _, c := range cidrs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			t.Fatalf("bad test CIDR %q: %v", c, err)
		}
		rt.allowedCidrs = append(rt.allowedCidrs, p)
	}
	return rt
}

func r5cVolumetricRule() NetFlowAlertRulePayload {
	return NetFlowAlertRulePayload{
		ID: "r-vol", Name: "Volumetric", Enabled: true,
		Kind: "volumetric_bps", Severity: "high",
		Threshold: 1000, WindowSec: 60, CooldownSec: 300,
		Actions: []string{"xdp_block"}, XdpBlockTTLSec: 900,
	}
}

func r5cAlertHasAction(alert FlowAlertEvent, want string) bool {
	for _, a := range alert.ActionsTaken {
		if strings.Contains(a, want) {
			return true
		}
	}
	return false
}

// TestR5C_H1_BlockingRequiresAllowlistedExporter re-adds the hunt
// repro: a spoofed NetFlow v5 datagram from UDP source 10.9.9.9 with
// record SrcIP 192.168.1.53 and 500,000,000 octets trips a volumetric
// rule. The alert must still fire (alert_log), but the xdp_block
// action must be refused unless the exporter is on an explicit
// allowlist.
func TestR5C_H1_BlockingRequiresAllowlistedExporter(t *testing.T) {
	flow := FlowRecord{
		FlowStartMs: time.Now().Add(-2 * time.Second).UnixMilli(),
		TimestampMs: time.Now().UnixMilli(),
		SrcIP:       "192.168.1.53",
		DstIP:       "8.8.8.8",
		SrcPort:     51234,
		DstPort:     443,
		Protocol:    6,
		Bytes:       500_000_000,
		Packets:     1000,
	}
	pkt := encodeSyntheticNetFlowV5([]FlowRecord{flow})

	t.Run("empty allowlist refuses the block", func(t *testing.T) {
		mgr := r5cAlertMgr(t, NewEBPFManager(), []NetFlowAlertRulePayload{r5cVolumetricRule()})
		mgr.processPacket(r5cListener(t), "10.9.9.9", pkt)
		alerts := mgr.ListAlerts()
		if len(alerts) == 0 {
			t.Fatalf("expected the volumetric alert to fire (log-only), got none")
		}
		if alerts[0].CulpritIP != "192.168.1.53" {
			t.Fatalf("expected culprit 192.168.1.53, got %q", alerts[0].CulpritIP)
		}
		if !r5cAlertHasAction(alerts[0], "xdp_block_refused") {
			t.Fatalf("expected xdp_block_refused, got actions %v", alerts[0].ActionsTaken)
		}
		if r5cAlertHasAction(alerts[0], "xdp_blocked") || r5cAlertHasAction(alerts[0], "xdp_block_err") {
			t.Fatalf("block must not be attempted for a non-allowlisted exporter, got actions %v", alerts[0].ActionsTaken)
		}
	})

	t.Run("non-allowlisted exporter refuses the block", func(t *testing.T) {
		mgr := r5cAlertMgr(t, NewEBPFManager(), []NetFlowAlertRulePayload{r5cVolumetricRule()})
		mgr.processPacket(r5cListener(t, "10.0.0.5/32"), "10.9.9.9", pkt)
		alerts := mgr.ListAlerts()
		if len(alerts) == 0 {
			t.Fatalf("expected the volumetric alert to fire (log-only), got none")
		}
		if !r5cAlertHasAction(alerts[0], "xdp_block_refused") {
			t.Fatalf("expected xdp_block_refused, got actions %v", alerts[0].ActionsTaken)
		}
	})

	t.Run("allowlisted exporter attempts the block", func(t *testing.T) {
		mgr := r5cAlertMgr(t, NewEBPFManager(), []NetFlowAlertRulePayload{r5cVolumetricRule()})
		mgr.processPacket(r5cListener(t, "10.9.9.9/32"), "10.9.9.9", pkt)
		alerts := mgr.ListAlerts()
		if len(alerts) == 0 {
			t.Fatalf("expected the volumetric alert to fire, got none")
		}
		if r5cAlertHasAction(alerts[0], "refused") {
			t.Fatalf("allowlisted exporter must not be refused, got actions %v", alerts[0].ActionsTaken)
		}
		// No live XDP dataplane in the test sandbox, so AddXdpBlock
		// fails loudly — but the attempt itself proves the gate let
		// the trusted exporter through.
		if !r5cAlertHasAction(alerts[0], "xdp_block_err") && !r5cAlertHasAction(alerts[0], "xdp_blocked") {
			t.Fatalf("expected a block attempt (xdp_block_err/xdp_blocked), got actions %v", alerts[0].ActionsTaken)
		}
	})

	t.Run("untrusted flow taints the window for a later trusted exporter", func(t *testing.T) {
		mgr := r5cAlertMgr(t, NewEBPFManager(), []NetFlowAlertRulePayload{r5cVolumetricRule()})
		small := FlowRecord{
			FlowStartMs: time.Now().Add(-2 * time.Second).UnixMilli(),
			TimestampMs: time.Now().UnixMilli(),
			SrcIP:       "192.168.1.53", DstIP: "8.8.8.8",
			SrcPort: 51234, DstPort: 443, Protocol: 6,
			Bytes: 1000, Packets: 10,
		}
		// Untrusted exporter contributes first (below threshold, so
		// no alert fires yet — but the window is now tainted).
		mgr.processPacket(r5cListener(t, "10.0.0.5/32"), "10.9.9.9", encodeSyntheticNetFlowV5([]FlowRecord{small}))
		// Trusted exporter pushes the same victim's aggregate over
		// the threshold. The block must still be refused: the window
		// aggregate was partly built by the untrusted exporter.
		mgr.processPacket(r5cListener(t, "10.0.0.5/32"), "10.0.0.5", pkt)
		alerts := mgr.ListAlerts()
		if len(alerts) == 0 {
			t.Fatalf("expected the volumetric alert to fire (log-only), got none")
		}
		if !r5cAlertHasAction(alerts[0], "xdp_block_refused") {
			t.Fatalf("expected xdp_block_refused for a tainted window, got actions %v", alerts[0].ActionsTaken)
		}
	})
}

// r5cIPFIXWithdrawal builds an IPFIX message carrying a single
// template-set entry with fieldCount 0 (RFC 7011 §8.1 withdrawal).
func r5cIPFIXWithdrawal(domainID uint32, seq uint32, tid uint16) []byte {
	buf := make([]byte, 16)
	binary.BigEndian.PutUint16(buf[0:2], 10)
	binary.BigEndian.PutUint16(buf[2:4], 24)
	binary.BigEndian.PutUint32(buf[4:8], uint32(time.Now().Unix()))
	binary.BigEndian.PutUint32(buf[8:12], seq)
	binary.BigEndian.PutUint32(buf[12:16], domainID)
	set := []byte{0, 2, 0, 8}
	var tmp [4]byte
	binary.BigEndian.PutUint16(tmp[0:2], tid)
	binary.BigEndian.PutUint16(tmp[2:4], 0)
	set = append(set, tmp[:]...)
	return append(buf, set...)
}

// r5cV9TemplateFlood builds a NetFlow v9 message with a single
// template flowset carrying n template definitions (one field each).
func r5cV9TemplateFlood(sourceID uint32, seq uint32, n int) []byte {
	bodyLen := 4 + n*8
	buf := make([]byte, 20)
	binary.BigEndian.PutUint16(buf[0:2], 9)
	binary.BigEndian.PutUint16(buf[2:4], 1)
	binary.BigEndian.PutUint32(buf[12:16], seq)
	binary.BigEndian.PutUint32(buf[16:20], sourceID)
	fs := make([]byte, bodyLen)
	binary.BigEndian.PutUint16(fs[0:2], 0)
	binary.BigEndian.PutUint16(fs[2:4], uint16(bodyLen))
	for i := 0; i < n; i++ {
		off := 4 + i*8
		binary.BigEndian.PutUint16(fs[off:off+2], uint16(256+i))
		binary.BigEndian.PutUint16(fs[off+2:off+4], 1)
		binary.BigEndian.PutUint16(fs[off+4:off+6], 1) // octetDeltaCount
		binary.BigEndian.PutUint16(fs[off+6:off+8], 4)
	}
	return append(buf, fs...)
}

func r5cTemplateExporterIDs(dec *FlowDecoder, exporterIP string) int {
	n := 0
	for _, tmpl := range dec.GetTemplates() {
		if tmpl.ExporterIP == exporterIP {
			n++
		}
	}
	return n
}

func TestR5C_M1_TemplateWithdrawalAndEviction(t *testing.T) {
	sample := []FlowRecord{{
		TimestampMs: time.Now().UnixMilli(),
		SrcIP:       "10.80.0.10", DstIP: "1.1.1.1",
		SrcPort: 1234, DstPort: 443, Protocol: 6,
		Bytes: 500, Packets: 5,
	}}

	t.Run("withdrawal with a replayed sequence is rejected", func(t *testing.T) {
		dec := NewFlowDecoder()
		seed := EncodeIPFIXPacket(10, 1, true, sample)
		if _, flows, _, err := dec.DecodePacket("10.0.0.5", seed, time.Now()); err != nil || len(flows) != 1 {
			t.Fatalf("seed packet failed: err=%v flows=%d", err, len(flows))
		}
		if got := len(dec.GetTemplates()); got != 1 {
			t.Fatalf("expected 1 cached template, got %d", got)
		}
		// Same sequence as the seed packet: a replayed/spoofed copy.
		if _, _, _, err := dec.DecodePacket("10.0.0.5", r5cIPFIXWithdrawal(10, 1, 256), time.Now()); err == nil {
			t.Fatalf("expected a replayed-sequence withdrawal to be rejected")
		}
		if got := len(dec.GetTemplates()); got != 1 {
			t.Fatalf("replayed withdrawal must not delete the template, got %d remaining", got)
		}
		// The template still decodes data (fresh sequence).
		data := EncodeIPFIXPacket(10, 2, false, sample)
		if _, flows, _, err := dec.DecodePacket("10.0.0.5", data, time.Now()); err != nil || len(flows) != 1 {
			t.Fatalf("data after rejected withdrawal failed: err=%v flows=%d", err, len(flows))
		}
	})

	t.Run("withdrawal from another exporter is ignored", func(t *testing.T) {
		dec := NewFlowDecoder()
		seed := EncodeIPFIXPacket(10, 1, true, sample)
		if _, _, _, err := dec.DecodePacket("10.0.0.5", seed, time.Now()); err != nil {
			t.Fatalf("seed packet failed: %v", err)
		}
		// Fresh sequence, but a different (non-originating) exporter:
		// the withdrawal key never matches the legit template.
		if _, _, _, err := dec.DecodePacket("10.9.9.9", r5cIPFIXWithdrawal(10, 5, 256), time.Now()); err != nil {
			t.Fatalf("cross-exporter withdrawal packet failed to decode: %v", err)
		}
		if got := len(dec.GetTemplates()); got != 1 {
			t.Fatalf("cross-exporter withdrawal must not delete the template, got %d remaining", got)
		}
	})

	t.Run("legit withdrawal with a fresh sequence still works", func(t *testing.T) {
		dec := NewFlowDecoder()
		seed := EncodeIPFIXPacket(10, 1, true, sample)
		if _, _, _, err := dec.DecodePacket("10.0.0.5", seed, time.Now()); err != nil {
			t.Fatalf("seed packet failed: %v", err)
		}
		if _, _, _, err := dec.DecodePacket("10.0.0.5", r5cIPFIXWithdrawal(10, 2, 256), time.Now()); err != nil {
			t.Fatalf("legit withdrawal failed: %v", err)
		}
		if got := len(dec.GetTemplates()); got != 0 {
			t.Fatalf("expected legit withdrawal to delete the template, got %d remaining", got)
		}
		// The O(1) per-exporter count (R5-C-S1) must track the delete.
		if got := dec.templateCountByExporter["10.0.0.5"]; got != 0 {
			t.Fatalf("expected per-exporter template count to drop to 0 after withdrawal, got %d", got)
		}
	})

	t.Run("template flood cannot evict another exporter's template", func(t *testing.T) {
		dec := NewFlowDecoder()
		seed := EncodeIPFIXPacket(10, 1, true, sample)
		if _, _, _, err := dec.DecodePacket("10.0.0.5", seed, time.Now()); err != nil {
			t.Fatalf("seed packet failed: %v", err)
		}
		// One spoofed v9 packet carrying 5000 template definitions.
		if _, _, _, err := dec.DecodePacket("10.9.9.9", r5cV9TemplateFlood(0, 1, 5000), time.Now()); err != nil {
			t.Fatalf("flood packet failed to decode: %v", err)
		}
		if got := r5cTemplateExporterIDs(dec, "10.0.0.5"); got != 1 {
			t.Fatalf("legit exporter's template was evicted, got %d templates for 10.0.0.5", got)
		}
		if got := r5cTemplateExporterIDs(dec, "10.9.9.9"); got > maxTemplatesPerExporter {
			t.Fatalf("attacker holds %d templates, above the per-exporter quota %d", got, maxTemplatesPerExporter)
		}
		// The O(1) per-exporter count (R5-C-S1) must agree with the map.
		if got := dec.templateCountByExporter["10.9.9.9"]; got != r5cTemplateExporterIDs(dec, "10.9.9.9") {
			t.Fatalf("per-exporter template count %d disagrees with the map %d", got, r5cTemplateExporterIDs(dec, "10.9.9.9"))
		}
		if got := dec.templateCountByExporter["10.0.0.5"]; got != 1 {
			t.Fatalf("expected per-exporter template count 1 for 10.0.0.5, got %d", got)
		}
		if got := len(dec.GetTemplates()); got > maxDecoderTemplates {
			t.Fatalf("template cache exceeded the global cap: %d", got)
		}
		// Legit data still decodes after the flood.
		data := EncodeIPFIXPacket(10, 2, false, sample)
		if _, flows, _, err := dec.DecodePacket("10.0.0.5", data, time.Now()); err != nil || len(flows) != 1 {
			t.Fatalf("legit data after flood failed: err=%v flows=%d", err, len(flows))
		}
	})
}

// r5cIPFIXSamplingPacket builds an IPFIX message whose template 256
// carries an 8-byte octetDeltaCount, an 8-byte packetDeltaCount and a
// 4-byte samplingInterval, followed by one data record.
func r5cIPFIXSamplingPacket(domainID uint32, seq uint32, octets, packets uint64, sampling uint32) []byte {
	buf := make([]byte, 16)
	binary.BigEndian.PutUint16(buf[0:2], 10)
	binary.BigEndian.PutUint32(buf[4:8], uint32(time.Now().Unix()))
	binary.BigEndian.PutUint32(buf[8:12], seq)
	binary.BigEndian.PutUint32(buf[12:16], domainID)
	// Template set: id=2, one template (256) with 5 fields.
	tmpl := []byte{0, 2, 0, 28, 1, 0, 0, 5}
	for _, f := range [][2]uint16{{8, 4}, {12, 4}, {1, 8}, {2, 8}, {34, 4}} {
		var tmp [4]byte
		binary.BigEndian.PutUint16(tmp[0:2], f[0])
		binary.BigEndian.PutUint16(tmp[2:4], f[1])
		tmpl = append(tmpl, tmp[:]...)
	}
	buf = append(buf, tmpl...)
	// Data set: id=256, one 28-byte record.
	data := make([]byte, 4+28)
	binary.BigEndian.PutUint16(data[0:2], 256)
	binary.BigEndian.PutUint16(data[2:4], uint16(len(data)))
	copy(data[4:8], net.ParseIP("10.0.0.1").To4())
	copy(data[8:12], net.ParseIP("1.1.1.1").To4())
	binary.BigEndian.PutUint64(data[12:20], octets)
	binary.BigEndian.PutUint64(data[20:28], packets)
	binary.BigEndian.PutUint32(data[28:32], sampling)
	buf = append(buf, data...)
	binary.BigEndian.PutUint16(buf[2:4], uint16(len(buf)))
	return buf
}

func TestR5C_M2_SamplingMultiplicationSaturates(t *testing.T) {
	// Hunt repro: Bytes = 2^62, sampling = 4 must not decode as 0.
	dec := NewFlowDecoder()
	pkt := r5cIPFIXSamplingPacket(10, 1, 1<<62, 1<<62, 4)
	ver, flows, _, err := dec.DecodePacket("10.0.0.5", pkt, time.Now())
	if err != nil || ver != "ipfix" || len(flows) != 1 {
		t.Fatalf("sampling packet failed: ver=%q flows=%d err=%v", ver, len(flows), err)
	}
	if flows[0].Bytes != ^uint64(0) {
		t.Fatalf("expected saturated Bytes=%d, got %d", ^uint64(0), flows[0].Bytes)
	}
	if flows[0].Packets != ^uint64(0) {
		t.Fatalf("expected saturated Packets=%d, got %d", ^uint64(0), flows[0].Packets)
	}
	if flows[0].Bps <= 0 {
		t.Fatalf("expected Bps > 0 for a saturated counter, got %v", flows[0].Bps)
	}

	// Same overflow through the operator-configured
	// SamplingRateOverride path in processPacket.
	mgr := NewNetFlowManager(t.TempDir(), nil, nil, nil, nil, nil)
	bundle := &NetFlowRuntimeBundle{
		Enabled: true,
		Config: NetFlowConfigPayload{
			Enabled: true,
			ExporterProfiles: []NetFlowExporterProfilePayload{
				{ID: "p1", IP: "10.80.0.1", Enabled: true, SamplingRateOverride: 4},
			},
		},
	}
	mgr.mu.Lock()
	mgr.bundle = bundle
	mgr.mu.Unlock()
	sample := []FlowRecord{{
		FlowStartMs: time.Now().Add(-time.Second).UnixMilli(),
		TimestampMs: time.Now().UnixMilli(),
		SrcIP:       "10.80.0.10", DstIP: "1.1.1.1",
		SrcPort: 1234, DstPort: 443, Protocol: 6,
		Bytes: 1 << 62, Packets: 1 << 62,
	}}
	mgr.processPacket(r5cListener(t), "10.80.0.1", EncodeIPFIXPacket(1, 1, true, sample))
	if got := mgr.totalBytesIngest.Load(); got != ^uint64(0) {
		t.Fatalf("expected saturated totalBytesIngest=%d, got %d", ^uint64(0), got)
	}
}

func TestR5C_M3_AlertWindowMapsCapped(t *testing.T) {
	mgr := r5cAlertMgr(t, nil, []NetFlowAlertRulePayload{{
		ID: "r-vol", Name: "Volumetric", Enabled: true,
		Kind: "volumetric_bps", Severity: "high",
		Threshold: 1e12, WindowSec: 60, CooldownSec: 300,
		Actions: []string{"alert_log"},
	}})
	// Hunt repro: 20,000 flows with distinct spoofed SrcIPs.
	flows := make([]FlowRecord, 0, 20000)
	now := time.Now()
	for i := 0; i < 20000; i++ {
		flows = append(flows, FlowRecord{
			FlowStartMs: now.Add(-time.Second).UnixMilli(),
			TimestampMs: now.UnixMilli(),
			SrcIP:       fmt.Sprintf("10.%d.%d.%d", (i>>16)&0xff, (i>>8)&0xff, i&0xff),
			DstIP:       "8.8.8.8",
			SrcPort:     51234,
			DstPort:     443,
			Protocol:    6,
			Bytes:       1000,
			Packets:     10,
		})
	}
	mgr.evaluateAlerts(flows, "10.0.0.5", true)
	mgr.alertMu.Lock()
	defer mgr.alertMu.Unlock()
	tr := mgr.alertWindows["r-vol"]
	if tr == nil {
		t.Fatalf("expected an alert window for rule r-vol")
	}
	for name, got := range map[string]int{
		"bytesByIP":   len(tr.bytesByIP),
		"pktsByIP":    len(tr.pktsByIP),
		"portsByIP":   len(tr.portsByIP),
		"dstsByIP":    len(tr.dstsByIP),
		"flowsByPair": len(tr.flowsByPair),
	} {
		if got > maxAlertWindowEntries {
			t.Fatalf("window map %s has %d entries, above the cap %d", name, got, maxAlertWindowEntries)
		}
	}
	if got := mgr.alertWindowDropped.Load(); got == 0 {
		t.Fatalf("expected capped-out flows to be counted in alertWindowDropped")
	}
}

func TestR5C_L2_SFlowAttributedToUDPSource(t *testing.T) {
	sample := []FlowRecord{{
		FlowStartMs: time.Now().Add(-time.Second).UnixMilli(),
		TimestampMs: time.Now().UnixMilli(),
		SrcIP:       "10.80.0.10", DstIP: "1.1.1.1",
		SrcPort: 51234, DstPort: 443, Protocol: 6,
		Bytes: 128000, Packets: 96,
	}}
	// encodeSyntheticSFlowV5 stamps agent IP 127.0.0.1 inside the
	// datagram. Sent from UDP source 10.9.9.9, the flows must be
	// attributed to the UDP source, not the packet-claimed agent.
	mgr := NewNetFlowManager(t.TempDir(), nil, nil, nil, nil, nil)
	mgr.processPacket(r5cListener(t), "10.9.9.9", encodeSyntheticSFlowV5(sample))
	res := mgr.store.Query(FlowQueryRequest{RangeMinutes: 10})
	foundSource, foundAgent := false, false
	for _, e := range res.TopExporters {
		if e.Key == "10.9.9.9" {
			foundSource = true
		}
		if e.Key == "127.0.0.1" {
			foundAgent = true
		}
	}
	if !foundSource {
		t.Fatalf("expected flows attributed to UDP source 10.9.9.9, TopExporters=%v", res.TopExporters)
	}
	if foundAgent {
		t.Fatalf("flows must not be attributed to the packet-claimed agent 127.0.0.1, TopExporters=%v", res.TopExporters)
	}

	// Positive control: when the UDP source IS allowlisted, the agent
	// field is trusted and kept.
	mgr2 := NewNetFlowManager(t.TempDir(), nil, nil, nil, nil, nil)
	mgr2.processPacket(r5cListener(t, "10.9.9.9/32"), "10.9.9.9", encodeSyntheticSFlowV5(sample))
	res2 := mgr2.store.Query(FlowQueryRequest{RangeMinutes: 10})
	foundAgent = false
	for _, e := range res2.TopExporters {
		if e.Key == "127.0.0.1" {
			foundAgent = true
		}
	}
	if !foundAgent {
		t.Fatalf("allowlisted exporter should keep the agent attribution, TopExporters=%v", res2.TopExporters)
	}
}

func TestR5C_L3_SpoofTargetResolutionCached(t *testing.T) {
	mgr := NewNetFlowManager(t.TempDir(), nil, nil, nil, nil, nil)
	tgt := NetFlowReplicatorTargetPayload{ID: "t1", Name: "sink", Enabled: true, DestinationHost: "localhost", DestinationPort: 9999}
	// The send itself may fail in the sandbox (no raw-socket
	// privilege); the cache behaviour is what this test observes.
	_ = mgr.sendSpoofedUDPForTarget("10.0.0.5", tgt, []byte("probe"))
	mgr.spoofMu.Lock()
	ent := mgr.spoofCache["t1"]
	mgr.spoofMu.Unlock()
	if ent == nil {
		t.Fatalf("expected the spoof target resolution to be cached after the first send attempt")
	}
	if ent.dstIP == nil || ent.dstIP.String() != "127.0.0.1" {
		t.Fatalf("expected cached localhost resolution to be 127.0.0.1, got %v", ent.dstIP)
	}
	firstResolvedAt := ent.resolvedAt
	_ = mgr.sendSpoofedUDPForTarget("10.0.0.5", tgt, []byte("probe2"))
	mgr.spoofMu.Lock()
	ent2 := mgr.spoofCache["t1"]
	mgr.spoofMu.Unlock()
	if ent2 != ent || !ent2.resolvedAt.Equal(firstResolvedAt) {
		t.Fatalf("expected the second send to reuse the cached resolution, not re-resolve")
	}
	// Expired entries are re-resolved.
	mgr.spoofMu.Lock()
	ent.resolvedAt = time.Now().Add(-6 * time.Minute)
	mgr.spoofMu.Unlock()
	_ = mgr.sendSpoofedUDPForTarget("10.0.0.5", tgt, []byte("probe3"))
	mgr.spoofMu.Lock()
	ent3 := mgr.spoofCache["t1"]
	mgr.spoofMu.Unlock()
	if ent3 == nil || ent3 == ent || time.Since(ent3.resolvedAt) > time.Minute {
		t.Fatalf("expected an expired entry to be re-resolved, got %+v", ent3)
	}
}

func TestR5C_L5_StatsEnabledFollowsKnobOnly(t *testing.T) {
	// R5-C-L5: CollectKernelBpfInventory must report statsEnabled from
	// the /proc/sys/kernel/bpf_stats_enabled knob alone — never from
	// historical per-program run counts. In this sandbox no BPF
	// programs are enumerable, so this locks the knob-equality
	// behaviour; the code path that inferred true from RunCount is
	// deleted, not merely bypassed here.
	raw, err := os.ReadFile("/proc/sys/kernel/bpf_stats_enabled")
	if err != nil {
		t.Skipf("kernel BPF stats knob unreadable: %v", err)
	}
	knob := strings.TrimSpace(string(raw)) == "1"
	inv := CollectKernelBpfInventory()
	if inv.StatsEnabled != knob {
		t.Fatalf("expected statsEnabled=%v from the kernel knob, got %v", knob, inv.StatsEnabled)
	}
}

// BenchmarkR5C_S1_FloodDecodeCost measures the in-process cost of one
// 5000-definition template-flood datagram on the decode path. The UDP
// read loop decodes synchronously, so this per-packet cost is what a
// flood spends of the loop's budget. Run: go test ./engine/ -run=^$ -bench R5C_S1 -count=1
func BenchmarkR5C_S1_FloodDecodeCost(b *testing.B) {
	dec := NewFlowDecoder()
	pkts := make([][]byte, 16)
	for i := range pkts {
		pkts[i] = r5cV9TemplateFlood(0, uint32(i+1), 5000)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _, _, _ = dec.DecodePacket("10.9.9.9", pkts[i%len(pkts)], time.Now())
	}
}

// r5cUDPProbe reports whether this sandbox permits UDP loopback
// traffic (sendto). Some sandboxes block it with EPERM, which makes
// any live-UDP repro impossible there.
func r5cUDPProbe() error {
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = c.WriteTo([]byte{0}, c.LocalAddr())
	return err
}

func TestR5C_S1_TemplateFloodStarvesLegitFlows(t *testing.T) {
	// R5-C-S1: a template-heavy flood from one exporter must not
	// starve legitimate flows from another exporter. The fix is a
	// bounded ingest queue with per-exporter fairness and shedding
	// (serveUDP enqueues, N workers decode round-robin, per-exporter
	// queue caps shed the flooder first). Phase A is the control
	// (the flood sender burns the same CPU sending to a blackhole
	// port, so only receiver-side work differs in phase B).
	//
	// This test failed on CI (run 46446499942: 4/s vs 550/s control)
	// even after the queue fix and the Phase 4 worker fix, for two
	// reasons, both fixed here — read them before touching the
	// flood shape or the sender setup:
	//   (a) Both senders were on 127.0.0.1, and extractRemoteIP keys
	//       the ingest queue by IP only, so flood and legit shared
	//       ONE 128-slot queue and legit was shed at enqueue — the
	//       fairness mechanism never engaged. The flood sender now
	//       binds 127.0.0.2, so the exporters are distinct
	//       (measured in-process: 16% of legit ingested with a
	//       shared IP vs 100% with distinct IPs —
	//       TestR5C_S1_SustainedFloodDistinctIPs).
	//   (b) ieName rebuilt its 38-entry map on every call, so one
	//       5000-definition flood packet cost ~20ms of worker
	//       decode and the flood consumed half the decode capacity
	//       even with fairness. Hoisting the map to package scope
	//       cut it to ~1.5ms (BenchmarkR5C_S1_FloodDecodeCost).
	// The flood is 500 template definitions per packet, not 5000:
	// a 5000-definition (40KB) packet at full send speed offers
	// ~9GB/s through one socket whose test buffer holds ~5 such
	// packets, so the kernel drops legit before the reader sees
	// it — that measures the loopback socket buffer, not the
	// product's queue fairness. 500 definitions (4KB) is still
	// ~50x a realistic template count and is sustained at full
	// speed, so the 50% threshold below still proves the property.
	//
	// Sandbox note: this sandbox blocks UDP sendto entirely
	// (EPERM on loopback), so the end-to-end behaviour cannot be
	// observed here and the test skips. The queue/fairness half is
	// covered in-process, without a UDP socket, by
	// TestR5C_S1_IngestQueueBound,
	// TestR5C_S1_ShedCounterAndWarning,
	// TestR5C_S1_PerExporterFairness,
	// TestR5C_S1_FloodDoesNotStarveLegitIngest and
	// TestR5C_S1_SustainedFloodDistinctIPs
	// (netflow_bughunt5_r5c_s1_test.go). What remains unverified is
	// the live behaviour: a real UDP flood against a live collector
	// on a real box (see the PR body).
	if err := r5cUDPProbe(); err != nil {
		t.Skipf("UDP loopback is blocked in this sandbox (%v); S1 end-to-end repro cannot run here", err)
	}
	mgr := NewNetFlowManager(t.TempDir(), nil, nil, nil, nil, nil)
	rt := r5cListener(t)
	rt.stopCh = make(chan struct{})
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen UDP: %v", err)
	}
	defer func() {
		close(rt.stopCh)
		_ = conn.Close()
		rt.closeIngest()
	}()
	mgr.wg.Add(1)
	go mgr.serveUDP(rt, conn)
	// The production listener path starts the ingest workers after
	// serveUDP; without them, serveUDP enqueues datagrams nobody
	// drains, so totalPktsRecv/totalFlowsIngest stay 0 and the
	// control phase fails with 0/s. Same call as the in-process
	// S1 tests (netflow_bughunt5_r5c_s1_test.go).
	mgr.startIngestWorkers(rt, 2)
	target := conn.LocalAddr().(*net.UDPAddr)
	blackhole := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 1}

	// Flood variants: 16 pre-built 500-definition v9 packets with
	// distinct sequences, cycled so the replay guard never trips.
	floodPkts := make([][]byte, 16)
	for i := range floodPkts {
		floodPkts[i] = r5cV9TemplateFlood(0, uint32(i+1), 500)
	}

	legitConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen legit UDP: %v", err)
	}
	defer legitConn.Close()
	// The flood sender binds 127.0.0.2, NOT 127.0.0.1: the ingest
	// queue is keyed by exporter IP (extractRemoteIP strips the
	// port), so both senders on 127.0.0.1 shared one 128-slot queue
	// and legit was shed at enqueue — see the test header comment.
	floodConn, err := net.ListenPacket("udp", "127.0.0.2:0")
	if err != nil {
		t.Fatalf("listen flood UDP: %v", err)
	}
	defer floodConn.Close()

	// Legit sender: one 1-flow v5 datagram every 2ms (~500/s), with
	// a fresh sequence per packet (the replay guard would drop
	// repeats of sequence 0).
	legitStop := make(chan struct{})
	var legitSent, legitErrs atomic.Int64
	var firstLegitErr atomic.Value
	go func() {
		seq := uint32(0)
		tick := time.NewTicker(2 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-legitStop:
				return
			case <-tick.C:
				seq++
				pkt := encodeSyntheticNetFlowV5([]FlowRecord{{
					SrcIP: "10.0.0.5", DstIP: "8.8.8.8",
					SrcPort: 12345, DstPort: 443, Protocol: 6,
					Bytes: 100, Packets: 1,
				}})
				binary.BigEndian.PutUint32(pkt[16:20], seq)
				if _, err := legitConn.WriteTo(pkt, target); err == nil {
					legitSent.Add(1)
				} else {
					legitErrs.Add(1)
					firstLegitErr.CompareAndSwap(nil, err)
				}
			}
		}
	}()
	defer close(legitStop)

	// Flood sender: tight loop at full speed. Its destination is an
	// atomic pointer the phase driver swaps between the blackhole
	// (control) and the real listener (flood).
	var floodDst atomic.Pointer[net.UDPAddr]
	floodDst.Store(blackhole)
	floodStop := make(chan struct{})
	defer close(floodStop)
	var floodSent atomic.Int64
	go func() {
		i := 0
		for {
			select {
			case <-floodStop:
				return
			default:
			}
			if _, err := floodConn.WriteTo(floodPkts[i%len(floodPkts)], floodDst.Load()); err == nil {
				floodSent.Add(1)
			}
			i++
		}
	}()

	// Measure legit flows ingested per second over d.
	phase := func(d time.Duration) float64 {
		before := mgr.totalFlowsIngest.Load()
		sentBefore := legitSent.Load()
		time.Sleep(d)
		// Drain: give the loop a moment to ingest what is buffered.
		time.Sleep(200 * time.Millisecond)
		got := mgr.totalFlowsIngest.Load() - before
		sent := legitSent.Load() - sentBefore
		t.Logf("phase %v: sent %d legit (%d errs, first %v), ingested %d (%.0f/s), flood sent %d, pktsRecv %d", d, sent, legitErrs.Load(), firstLegitErr.Load(), got, float64(got)/d.Seconds(), floodSent.Load(), mgr.totalPktsRecv.Load())
		return float64(got) / d.Seconds()
	}

	rateControl := phase(2 * time.Second)
	floodDst.Store(target)
	rateFlood := phase(2 * time.Second)
	floodDst.Store(blackhole)
	rateRecover := phase(time.Second)

	t.Logf("S1 rates: control=%.0f/s flood=%.0f/s recover=%.0f/s", rateControl, rateFlood, rateRecover)
	if rateControl < 100 {
		t.Fatalf("control phase too slow to judge starvation (%.0f/s); sender or receiver saturated without any flood", rateControl)
	}
	if rateFlood < 0.5*rateControl {
		t.Fatalf("legit throughput collapsed under the template flood: %.0f/s vs %.0f/s control (%.0f%%)", rateFlood, rateControl, 100*rateFlood/rateControl)
	}
}
func TestR5C_L1_AttachErrorsSurfacedInStatus(t *testing.T) {
	// Live BPF attach cannot run in this sandbox, so this test covers
	// the recording + status plumbing: a tolerated attach failure is
	// recorded and visible in SnapshotStatus instead of vanishing.
	mgr := &ThreatHarvesterManager{}
	mgr.mu.Lock()
	mgr.recordAttachErrorLocked(fmt.Errorf("tracepoint sched/sched_process_exec: failed to attach"))
	mgr.mu.Unlock()
	snap := mgr.SnapshotStatus()
	if len(snap.AttachErrors) != 1 {
		t.Fatalf("expected 1 recorded attach error in status, got %v", snap.AttachErrors)
	}
	if !strings.Contains(snap.AttachErrors[0], "sched_process_exec") {
		t.Fatalf("expected the tracepoint failure in status, got %v", snap.AttachErrors)
	}
	// A missing interface is a hard attach error, not a silent nil.
	if err := mgr.attachTcxLocked("does-not-exist-r5c0"); err == nil {
		t.Fatalf("expected attachTcxLocked to fail for a missing interface")
	}
}
