package engine

import (
	"encoding/binary"
	"strings"
	"testing"

	axebpf "github.com/axonwall/axonwall/apps/axonwalld/ebpf"
)

// Feature-enrichment regression tests: SNI was 100% missing and
// JA4T was a fabricated string from non-SYN packets, because TLS
// payloads were never captured for non-escalated flows and nothing
// parsed them. Ordinary DNS likewise only got dns_entropy when
// the long-label hint escalated it.

func TestFormatJA4T(t *testing.T) {
	syn := harvesterJa4tSynSeen | harvesterJa4tMssPresent | harvesterJa4tWscalePresent
	cases := []struct {
		name    string
		window  uint16
		options []byte
		mss     uint16
		wscale  uint8
		flags   uint8
		want    string
	}{
		{"linux syn", 64240, []byte{2, 4, 8, 1, 3}, 1460, 7, syn, "64240_2-4-8-1-3_1460_7"},
		{"windows syn", 65535, []byte{2, 1, 3, 1, 1, 4}, 1460, 8, syn, "65535_2-1-3-1-1-4_1460_8"},
		{"no options", 29200, nil, 0, 0, harvesterJa4tSynSeen, "29200_00_00_00"},
		{"mss only", 29200, []byte{2}, 536, 0,
			harvesterJa4tSynSeen | harvesterJa4tMssPresent, "29200_2_536_00"},
		{"wscale zero present", 29200, []byte{3}, 0, 0,
			harvesterJa4tSynSeen | harvesterJa4tWscalePresent, "29200_3_00_0"},
		// No client SYN seen (mid-stream / SYN-ACK only): no JA4T,
		// never fabricated from a data packet's window.
		{"no syn", 64240, []byte{2, 4, 8, 1, 3}, 1460, 7,
			harvesterJa4tMssPresent | harvesterJa4tWscalePresent, ""},
		{"nothing", 0, nil, 0, 0, 0, ""},
	}
	for _, tc := range cases {
		if got := formatJA4T(tc.window, tc.options, tc.mss, tc.wscale, tc.flags); got != tc.want {
			t.Errorf("%s: formatJA4T = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestParseTlsClientHelloSNI(t *testing.T) {
	hello := buildTlsClientHelloPayload("Www.Example.COM.")
	sni, complete, valid := parseTlsClientHelloSNI(hello)
	if sni != "www.example.com" || !complete || !valid {
		t.Fatalf("got sni=%q complete=%v valid=%v", sni, complete, valid)
	}
	// Truncated hello: plausible, incomplete.
	if _, complete, valid := parseTlsClientHelloSNI(hello[:40]); complete || !valid {
		t.Fatalf("truncated: complete=%v valid=%v, want false/true", complete, valid)
	}
	// Not TLS / ServerHello / garbage: invalid, stop buffering.
	for _, payload := range [][]byte{
		[]byte("GET / HTTP/1.1\r\n\r\n"),
		{0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00}, // ServerHello
		{0x17, 0x03, 0x03, 0x00, 0x04, 1, 2, 3, 4},             // app data
	} {
		if _, _, valid := parseTlsClientHelloSNI(payload); valid {
			t.Fatalf("payload %v must be invalid ClientHello", payload)
		}
	}
}

func TestParseTlsClientHelloSNIMultiRecordAndNoSNI(t *testing.T) {
	hello := buildTlsClientHelloPayload("split.example.org")
	// Re-wrap the handshake message in two TLS records.
	hs := hello[5:]
	mid := len(hs) / 2
	var wrapped []byte
	for _, part := range [][]byte{hs[:mid], hs[mid:]} {
		rec := []byte{0x16, 0x03, 0x01, 0, 0}
		binary.BigEndian.PutUint16(rec[3:5], uint16(len(part)))
		wrapped = append(wrapped, rec...)
		wrapped = append(wrapped, part...)
	}
	sni, complete, valid := parseTlsClientHelloSNI(wrapped)
	if sni != "split.example.org" || !complete || !valid {
		t.Fatalf("multi-record: sni=%q complete=%v valid=%v", sni, complete, valid)
	}

	// Hello with an empty server_name extension value parses
	// complete with no SNI (IP-literal / ECH-style hellos).
	noSni := buildTlsClientHelloPayload("")
	if sni, complete, valid := parseTlsClientHelloSNI(noSni); sni != "" || !complete || !valid {
		t.Fatalf("no-sni: sni=%q complete=%v valid=%v", sni, complete, valid)
	}
	// Malformed SNI bytes are dropped, not stored as a feature.
	bad := buildTlsClientHelloPayload("bad host!.example")
	if sni, _, _ := parseTlsClientHelloSNI(bad); sni != "" {
		t.Fatalf("malformed SNI must be dropped, got %q", sni)
	}
}

func TestObserveTlsPayloadSlowDripReassembly(t *testing.T) {
	// Adversarial slow-drip: ClientHello delivered a few bytes at
	// a time must still yield the SNI.
	hello := buildTlsClientHelloPayload("drip.canary.example")
	rec := &pendingFlowRecord{}
	for i := 0; i < len(hello); i += 3 {
		end := i + 3
		if end > len(hello) {
			end = len(hello)
		}
		rec.observeTlsPayload(hello[i:end])
	}
	if rec.sni != "drip.canary.example" {
		t.Fatalf("slow-drip SNI = %q", rec.sni)
	}
	if rec.tlsHelloBuf != nil {
		t.Fatalf("hello buffer must be dropped after parse")
	}
	// Non-TLS payload first: no buffering, later hello still works
	// only if it starts a record (here it does, after junk).
	rec2 := &pendingFlowRecord{}
	rec2.observeTlsPayload([]byte("SSH-2.0-OpenSSH\r\n"))
	if len(rec2.tlsHelloBuf) != 0 || rec2.tlsHelloDone {
		t.Fatalf("non-TLS payload must not start reassembly")
	}
	rec2.observeTlsPayload(hello)
	if rec2.sni != "drip.canary.example" {
		t.Fatalf("SNI after junk = %q", rec2.sni)
	}
}

func TestObserveTlsPayloadRetransmittedSegmentDeduped(t *testing.T) {
	// Hunt S3 retransmit dedupe must survive the slow-drip fix:
	// a realistic (segment-sized) chunk resent verbatim — first
	// segment or a later one — must not corrupt reassembly.
	hello := buildTlsClientHelloPayload("drip.canary.example")
	mid := len(hello) / 2
	// First segment retransmitted before the rest arrives.
	rec := &pendingFlowRecord{}
	rec.observeTlsPayload(hello[:mid])
	rec.observeTlsPayload(hello[:mid])
	rec.observeTlsPayload(hello[mid:])
	if rec.sni != "drip.canary.example" {
		t.Fatalf("SNI after first-segment retransmit = %q", rec.sni)
	}
	// Later segment retransmitted (identical to last chunk);
	// 3-way split so the repeat lands mid-reassembly.
	third := len(hello) / 3
	rec2 := &pendingFlowRecord{}
	rec2.observeTlsPayload(hello[:third])
	rec2.observeTlsPayload(hello[third : 2*third])
	rec2.observeTlsPayload(hello[third : 2*third])
	rec2.observeTlsPayload(hello[2*third:])
	if rec2.sni != "drip.canary.example" {
		t.Fatalf("SNI after mid-segment retransmit = %q", rec2.sni)
	}
}

func ingestFeatureEvent(t *testing.T, mgr *ThreatHarvesterManager, cookie uint64,
	srcIP string, srcPort uint16, dstIP string, dstPort uint16, proto uint8,
	anom uint8, payload []byte, syn bool) {
	t.Helper()
	ev := axebpf.ThreatHarvesterHarvesterRingEvent{
		SocketCookie: cookie,
		ByteCount:    uint64(len(payload) + 54),
		SrcV4:        ipv4Raw(t, srcIP),
		DstV4:        ipv4Raw(t, dstIP),
		SrcPort:      srcPort,
		DstPort:      dstPort,
		Proto:        proto,
		PktCount:     3,
		EventType:    harvesterEvtNetPayload,
		AnomalyFlags: anom,
		PayloadLen:   uint16(len(payload)),
	}
	if syn {
		ev.TcpWindow = 64240
		ev.TcpMss = 1460
		ev.TcpWscale = 7
		ev.TcpOptions = [40]uint8{2, 4, 8, 1, 3}
		ev.TcpOptionsLen = 5
		ev.TcpOptionFlags = harvesterJa4tSynSeen | harvesterJa4tMssPresent | harvesterJa4tWscalePresent
	}
	copy(ev.Payload[:], payload)
	mgr.ingestRingEvent(&ev)
}

func TestHarvesterBenignTlsEpisodeGetsSNIAndJA4T(t *testing.T) {
	mgr := dnsTestManager(t) // benignSampleRate=1.0
	hello := buildTlsClientHelloPayload("portal.example.com")
	// SYN sketch first (JA4T inputs), then the feature payload.
	ingestFeatureEvent(t, mgr, 21, "10.11.5.100", 51000, "93.184.216.34", 443, 6,
		0, nil, true)
	ingestFeatureEvent(t, mgr, 21, "10.11.5.100", 51000, "93.184.216.34", 443, 6,
		harvesterAnomTlsHello|harvesterAnomFeaturePayload, hello, true)
	eps := flushedEpisodes(t, mgr)
	if len(eps) != 1 {
		t.Fatalf("expected 1 episode, got %d", len(eps))
	}
	ep := eps[0]
	if ep.SNI != "portal.example.com" {
		t.Fatalf("SNI = %q, want portal.example.com", ep.SNI)
	}
	if ep.JA4T != "64240_2-4-8-1-3_1460_7" {
		t.Fatalf("JA4T = %q", ep.JA4T)
	}
	if ep.LabelTier != "benign_sampled" {
		t.Fatalf("label = %q, want benign_sampled", ep.LabelTier)
	}
	// Feature payload is parsed and discarded, never stored.
	if ep.ScrubbedPayload != "" {
		t.Fatalf("feature payload must not be stored, got %q", ep.ScrubbedPayload)
	}
	if !strings.Contains(ep.CausalDsl, "ja4t=64240_2-4-8-1-3_1460_7") ||
		!strings.Contains(ep.CausalDsl, "sni=portal.example.com") {
		t.Fatalf("DSL missing features:\n%s", ep.CausalDsl)
	}
}

func TestHarvesterOrdinaryDnsFeaturePayloadEntropyAndDiscard(t *testing.T) {
	mgr := dnsTestManager(t)
	// Ordinary query: feature payload only (no DNS hint flag).
	// Entropy must still be populated; payload must not be stored;
	// flow must not be labelled malicious.
	ingestFeatureEvent(t, mgr, 22, "10.11.5.100", 53001, "10.11.5.12", 53, 17,
		harvesterAnomFeaturePayload, buildDnsQueryPayload("www.google.com", 1), false)
	// Response direction likewise.
	resp := buildDnsQueryPayload("api.github.com", 1)
	resp[2], resp[3] = 0x81, 0x80
	ingestFeatureEvent(t, mgr, 23, "10.11.5.12", 53, "10.11.5.100", 53001, 17,
		harvesterAnomFeaturePayload, resp, false)
	eps := flushedEpisodes(t, mgr)
	if len(eps) != 2 {
		t.Fatalf("expected 2 episodes, got %d", len(eps))
	}
	for _, ep := range eps {
		assertNotSilverDns(t, ep)
		if ep.DnsEntropy <= 0 {
			t.Fatalf("dnsEntropy must be populated for ordinary DNS, got %v (%+v)", ep.DnsEntropy, ep)
		}
		if ep.ScrubbedPayload != "" {
			t.Fatalf("feature payload must not be stored, got %q", ep.ScrubbedPayload)
		}
		if !strings.Contains(ep.CausalDsl, "dns_entropy=") {
			t.Fatalf("DSL missing dns_entropy:\n%s", ep.CausalDsl)
		}
		if ep.JA4T != "" {
			t.Fatalf("UDP episode must have empty JA4T, got %q", ep.JA4T)
		}
	}
}

func TestHarvesterEscalatedPayloadStillStored(t *testing.T) {
	mgr := dnsTestManager(t)
	// Dark-port (canary) flow: payload is Tier-1 evidence and is
	// stored scrubbed, feature flag or not. Labelling is the
	// #318 hunt S3-2/S3-9 hardening, not #313's gold: a dark-port
	// hit alone is spoofable wire-only evidence, so it earns
	// silver (never pinned gold) and no containment tool may be
	// recommended against its unverified source — gold and
	// blackhole require host/honeypot corroboration.
	ingestFeatureEvent(t, mgr, 24, "198.51.100.9", 44444, "10.11.5.100", 6379, 6,
		harvesterAnomDarkPort|harvesterAnomFeaturePayload,
		[]byte("PING\r\n"), true)
	eps := flushedEpisodes(t, mgr)
	if len(eps) != 1 || eps[0].LabelTier != "silver_malicious" {
		t.Fatalf("expected 1 silver episode, got %+v", eps)
	}
	if eps[0].Pinned {
		t.Fatalf("unverified dark-port episode must not be pinned: %+v", eps[0])
	}
	if len(eps[0].OracleSources) != 1 || eps[0].OracleSources[0] != "canary_dark_port" {
		t.Fatalf("oracle sources = %v, want [canary_dark_port]", eps[0].OracleSources)
	}
	if !strings.HasPrefix(eps[0].RecommendedMcpTool, "none (unverified wire-only dark-port") {
		t.Fatalf("unverified dark-port source must get no containment tool, got %q",
			eps[0].RecommendedMcpTool)
	}
	if !strings.Contains(eps[0].ScrubbedPayload, "PING") {
		t.Fatalf("escalated payload must be stored, got %q", eps[0].ScrubbedPayload)
	}
	if eps[0].JA4T != "64240_2-4-8-1-3_1460_7" {
		t.Fatalf("canary JA4T = %q", eps[0].JA4T)
	}
}

func TestHarvesterMidStreamTcpHasNoJA4T(t *testing.T) {
	mgr := dnsTestManager(t)
	// Data packet with window/MSS values but no SYN seen: the old
	// code fabricated a JA4T from these.
	ev := axebpf.ThreatHarvesterHarvesterRingEvent{
		SocketCookie: 25,
		SrcV4:        ipv4Raw(t, "10.11.5.100"),
		DstV4:        ipv4Raw(t, "93.184.216.34"),
		SrcPort:      51001,
		DstPort:      443,
		Proto:        6,
		PktCount:     9,
		EventType:    harvesterEvtNetSketch,
		TcpWindow:    501,
		TcpMss:       1460,
		TcpWscale:    7,
	}
	mgr.ingestRingEvent(&ev)
	eps := flushedEpisodes(t, mgr)
	if len(eps) != 1 {
		t.Fatalf("expected 1 episode, got %d", len(eps))
	}
	if eps[0].JA4T != "" {
		t.Fatalf("mid-stream JA4T must be empty, got %q", eps[0].JA4T)
	}
}
