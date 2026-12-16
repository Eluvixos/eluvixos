package engine

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"

	axebpf "github.com/axonwall/axonwall/apps/axonwalld/ebpf"
)

// Regression tests for the harvester DNS oracle: the eBPF
// dns-entropy hint flag used to label ~93% of episodes
// silver_malicious (ordinary DNS to the lab resolver / 1.1.1.1 /
// 8.8.8.8, dnsEntropy=0, blackhole-the-resolver recommendation).
// The oracle now requires userspace-parsed tunneling evidence.

func dnsTestManager(t *testing.T) *ThreatHarvesterManager {
	t.Helper()
	t.Setenv("AXONWALL_RUNTIME_MODE", "dev")
	mgr := NewThreatHarvesterManager(nil, nil, nil, nil)
	cfg := DefaultThreatHarvesterConfig()
	cfg.Enabled = true
	cfg.SpoolDir = t.TempDir()
	cfg.BenignSampleRate = 1.0 // record benign flows so tests can inspect them
	if err := mgr.UpdateConfig(cfg); err != nil {
		t.Fatalf("UpdateConfig failed: %v", err)
	}
	return mgr
}

func ipv4Raw(t *testing.T, s string) uint32 {
	t.Helper()
	ip := net.ParseIP(s).To4()
	if ip == nil {
		t.Fatalf("bad test IP %q", s)
	}
	return binary.LittleEndian.Uint32(ip)
}

func ingestDnsEvent(t *testing.T, mgr *ThreatHarvesterManager, cookie uint64, srcIP string, srcPort uint16, dstIP string, dstPort uint16, payload []byte) {
	t.Helper()
	ev := axebpf.ThreatHarvesterHarvesterRingEvent{
		SocketCookie: cookie,
		ByteCount:    uint64(len(payload) + 42),
		SrcV4:        ipv4Raw(t, srcIP),
		DstV4:        ipv4Raw(t, dstIP),
		SrcPort:      srcPort,
		DstPort:      dstPort,
		Proto:        17,
		PktCount:     1,
		EventType:    harvesterEvtNetPayload,
		// The buggy in-kernel hint fires on all of these flows;
		// userspace verification must sort out which are real.
		AnomalyFlags: harvesterAnomDnsEntropy,
		PayloadLen:   uint16(len(payload)),
	}
	copy(ev.Payload[:], payload)
	mgr.ingestRingEvent(&ev)
}

func flushedEpisodes(t *testing.T, mgr *ThreatHarvesterManager) []ThreatEpisode {
	t.Helper()
	created, failed := mgr.FlushReadyFlows(true)
	if failed != 0 {
		t.Fatalf("FlushReadyFlows failures: created=%d failed=%d", created, failed)
	}
	mgr.mu.RLock()
	defer mgr.mu.RUnlock()
	return append([]ThreatEpisode{}, mgr.episodes...)
}

func assertNotSilverDns(t *testing.T, ep ThreatEpisode) {
	t.Helper()
	if ep.LabelTier == "silver_malicious" || ep.LabelTier == "gold_malicious" {
		t.Fatalf("ordinary DNS labelled %s: %+v", ep.LabelTier, ep)
	}
	for _, oracle := range ep.OracleSources {
		if oracle == "ebpf_dns_entropy" {
			t.Fatalf("ebpf_dns_entropy oracle fired on ordinary DNS: %+v", ep)
		}
	}
	for _, tag := range ep.MitreAttack {
		if tag == "T1071.004" {
			t.Fatalf("T1071.004 tagged on ordinary DNS: %+v", ep)
		}
	}
	if strings.Contains(ep.RecommendedMcpTool, "blackhole") {
		t.Fatalf("ordinary DNS recommends blackhole: %q", ep.RecommendedMcpTool)
	}
}

func TestHarvesterOrdinaryDnsToLabResolverNotSilver(t *testing.T) {
	mgr := dnsTestManager(t)
	// Single ordinary query host -> lab DNS, eBPF flag set.
	ingestDnsEvent(t, mgr, 1, "10.11.5.100", 53000, "10.11.5.12", 53,
		buildDnsQueryPayload("www.google.com", 1))
	eps := flushedEpisodes(t, mgr)
	if len(eps) != 1 {
		t.Fatalf("expected 1 episode, got %d", len(eps))
	}
	assertNotSilverDns(t, eps[0])
	if eps[0].LabelTier != "benign_sampled" {
		t.Fatalf("expected benign_sampled, got %q", eps[0].LabelTier)
	}
	// Entropy is actually computed now (longest label "google").
	if eps[0].DnsEntropy < 1.8 || eps[0].DnsEntropy > 2.0 {
		t.Fatalf("expected computed dnsEntropy ~1.92, got %v", eps[0].DnsEntropy)
	}
}

func TestHarvesterDnsResponseFromPublicResolverNotSilver(t *testing.T) {
	mgr := dnsTestManager(t)
	// Response flow: source is the resolver itself. This is the
	// flow that used to recommend blackholing 1.1.1.1 / 8.8.8.8.
	for i, resolver := range []string{"1.1.1.1", "8.8.8.8", "10.11.5.12"} {
		resp := buildDnsQueryPayload("www.google.com", 1)
		resp[2] = 0x81
		resp[3] = 0x80 // QR=1 response
		ingestDnsEvent(t, mgr, uint64(10+i), resolver, 53, "10.11.5.100", uint16(53000+i), resp)
	}
	eps := flushedEpisodes(t, mgr)
	if len(eps) != 3 {
		t.Fatalf("expected 3 episodes, got %d", len(eps))
	}
	for _, ep := range eps {
		assertNotSilverDns(t, ep)
	}
}

func TestHarvesterDnsFlagWithoutPayloadNotSilver(t *testing.T) {
	mgr := dnsTestManager(t)
	// Sketch-only flow: flag set, no payload captured, entropy
	// unavailable. The flag alone must never fire the oracle.
	ingestDnsEvent(t, mgr, 2, "10.11.5.100", 53100, "8.8.8.8", 53, nil)
	eps := flushedEpisodes(t, mgr)
	if len(eps) != 1 {
		t.Fatalf("expected 1 episode, got %d", len(eps))
	}
	assertNotSilverDns(t, eps[0])
	if eps[0].DnsEntropy != 0 {
		t.Fatalf("expected dnsEntropy 0 (unavailable), got %v", eps[0].DnsEntropy)
	}
}

func TestHarvesterOrdinaryDnsVolumeToResolverNotSilver(t *testing.T) {
	mgr := dnsTestManager(t)
	// Sustained ordinary lookups to the lab resolver, including
	// long service names and reverse lookups, are still ordinary.
	names := []string{
		"www.google.com", "api.github.com", "kubernetes.default.svc.cluster.local",
		"12.5.11.10.in-addr.arpa", "time.cloudflare.com", "ocsp.pki.goog",
		"updates.example.org", "pool.ntp.org", "a.root-servers.net", "dns.google",
	}
	for _, name := range names {
		ingestDnsEvent(t, mgr, 3, "10.11.5.100", 53200, "10.11.5.12", 53,
			buildDnsQueryPayload(name, 1))
	}
	eps := flushedEpisodes(t, mgr)
	if len(eps) != 1 {
		t.Fatalf("expected 1 episode, got %d", len(eps))
	}
	assertNotSilverDns(t, eps[0])
}

func TestHarvesterSingleSuspiciousQueryNotSilver(t *testing.T) {
	mgr := dnsTestManager(t)
	// One high-entropy TXT query is not enough: a single
	// query/response must not be silver_malicious.
	ingestDnsEvent(t, mgr, 4, "10.11.5.100", 53300, "198.51.100.77", 53,
		buildDnsQueryPayload("a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8.exfil.example", 16))
	eps := flushedEpisodes(t, mgr)
	if len(eps) != 1 {
		t.Fatalf("expected 1 episode, got %d", len(eps))
	}
	assertNotSilverDns(t, eps[0])
	if eps[0].DnsEntropy < dnsTunnelMinEntropy {
		t.Fatalf("expected high computed entropy, got %v", eps[0].DnsEntropy)
	}
}

func TestHarvesterDnsTunnelingFiresSilverWithSinkhole(t *testing.T) {
	mgr := dnsTestManager(t)
	labels := []string{
		"a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8",
		"b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a1",
		"c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a1b2",
		"d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a1b2c3",
	}
	for _, label := range labels {
		ingestDnsEvent(t, mgr, 5, "10.11.5.100", 53400, "198.51.100.77", 53,
			buildDnsQueryPayload(label+".exfil.example", 16))
	}
	eps := flushedEpisodes(t, mgr)
	if len(eps) != 1 {
		t.Fatalf("expected 1 episode, got %d", len(eps))
	}
	ep := eps[0]
	if ep.LabelTier != "silver_malicious" {
		t.Fatalf("expected silver_malicious for DNS tunneling, got %q (%+v)", ep.LabelTier, ep)
	}
	foundOracle, foundMitre := false, false
	for _, o := range ep.OracleSources {
		foundOracle = foundOracle || o == "ebpf_dns_entropy"
	}
	for _, m := range ep.MitreAttack {
		foundMitre = foundMitre || m == "T1071.004"
	}
	if !foundOracle || !foundMitre {
		t.Fatalf("expected ebpf_dns_entropy oracle + T1071.004, got oracles=%v mitre=%v", ep.OracleSources, ep.MitreAttack)
	}
	if ep.DnsEntropy < dnsTunnelMinEntropy {
		t.Fatalf("expected dnsEntropy >= %v, got %v", dnsTunnelMinEntropy, ep.DnsEntropy)
	}
	// Source is RFC1918: contain by sinkholing the exfil domain,
	// never by blackholing the internal host.
	if !strings.Contains(ep.RecommendedMcpTool, `sinkhole_dns({"domain":"exfil.example"`) {
		t.Fatalf("expected sinkhole_dns for exfil.example, got %q", ep.RecommendedMcpTool)
	}
	if strings.Contains(ep.RecommendedMcpTool, "blackhole") || strings.Contains(ep.RecommendedMcpTool, "10.11.5.100") {
		t.Fatalf("tool must not blackhole internal source: %q", ep.RecommendedMcpTool)
	}
}

func TestHarvesterDnsTunnelingViaPublicResolverNeverBlackholesResolver(t *testing.T) {
	mgr := dnsTestManager(t)
	// Sustained TXT tunneling through 8.8.8.8 clears the higher
	// resolver bar, but containment is still the domain sinkhole.
	for i := 0; i < 8; i++ {
		label := "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0" // 40-char encoded label
		label = label[i:] + label[:i]
		ingestDnsEvent(t, mgr, 6, "10.11.5.100", 53500, "8.8.8.8", 53,
			buildDnsQueryPayload(label+".exfil.example", 16))
	}
	eps := flushedEpisodes(t, mgr)
	if len(eps) != 1 {
		t.Fatalf("expected 1 episode, got %d", len(eps))
	}
	if eps[0].LabelTier != "silver_malicious" {
		t.Fatalf("expected silver_malicious, got %q", eps[0].LabelTier)
	}
	if strings.Contains(eps[0].RecommendedMcpTool, "8.8.8.8") ||
		strings.Contains(eps[0].RecommendedMcpTool, "blackhole") {
		t.Fatalf("tool must never target the resolver: %q", eps[0].RecommendedMcpTool)
	}
	if !strings.Contains(eps[0].RecommendedMcpTool, "sinkhole_dns") {
		t.Fatalf("expected sinkhole_dns recommendation, got %q", eps[0].RecommendedMcpTool)
	}
}

func TestParseDnsMessageAndEntropy(t *testing.T) {
	ev, ok := parseDnsMessage(buildDnsQueryPayload("www.google.com", 1), 17)
	if !ok || ev.isResponse || ev.qname != "www.google.com" || ev.qtype != 1 || ev.maxLabelLen != 6 {
		t.Fatalf("unexpected parse: %+v ok=%v", ev, ok)
	}
	if ev.entropy < 1.8 || ev.entropy > 2.0 {
		t.Fatalf("expected entropy ~1.92, got %v", ev.entropy)
	}
	// Case randomization (0x20) must not inflate entropy.
	upper, ok := parseDnsMessage(buildDnsQueryPayload("WwW.GoOgLe.CoM", 1), 17)
	if !ok || upper.entropy != ev.entropy {
		t.Fatalf("case must not change entropy: %+v vs %+v", upper, ev)
	}
	// Compression pointer / garbage / truncated payloads are not evidence.
	for _, payload := range [][]byte{
		{0, 1, 2},
		buildDnsQueryPayload("www.google.com", 1)[:16],
		append([]byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0x0C}, 0, 1, 0, 1),
	} {
		if _, ok := parseDnsMessage(payload, 17); ok {
			t.Fatalf("payload %v must not parse as DNS evidence", payload)
		}
	}
	if shannonEntropyBits("") != 0 || shannonEntropyBits("aaaa") != 0 {
		t.Fatalf("degenerate entropy must be 0")
	}
}

func TestHarvesterContainmentTargetSafe(t *testing.T) {
	for _, unsafe := range []string{
		"10.11.5.12", "10.0.0.1", "192.168.1.1", "172.16.0.5", // RFC1918 / lab DNS
		"127.0.0.1", "169.254.1.1", "100.64.1.1", "0.0.0.0", "224.0.0.1",
		"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", // public resolvers
		"::1", "fe80::1", "fd00::1", "2606:4700:4700::1111",
		"not-an-ip", "",
	} {
		if harvesterContainmentTargetSafe(unsafe) {
			t.Errorf("%q must never be a containment target", unsafe)
		}
	}
	for _, safe := range []string{"203.0.113.55", "198.51.100.44", "45.155.204.10"} {
		if !harvesterContainmentTargetSafe(safe) {
			t.Errorf("%q should be a safe containment target", safe)
		}
	}
}

func TestSanitizeRecommendedMcpTool(t *testing.T) {
	for _, unsafeTool := range []string{
		`blackhole_traffic({"target":"1.1.1.1","mode":"nft_drop"})`,
		`blackhole_traffic({"target":"10.11.5.12/32"})`,
		`shape_traffic({"target":"192.168.1.1/32","rateKbps":32})`,
		`blackhole_traffic({"target":"::1"})`,
		`blackhole_traffic({"target":"fe80::1"})`,
	} {
		if got := sanitizeRecommendedMcpTool(unsafeTool); !strings.HasPrefix(got, "none (") {
			t.Errorf("unsafe teacher tool %q not stripped, got %q", unsafeTool, got)
		}
	}
	for _, safeTool := range []string{
		`blackhole_traffic({"target":"203.0.113.55/32","mode":"nft_drop"})`,
		`sinkhole_dns({"domain":"exfil.example","ttlSeconds":3600})`,
		"blackhole_traffic",
		"none (benign baseline verified)",
	} {
		if got := sanitizeRecommendedMcpTool(safeTool); got != safeTool {
			t.Errorf("safe teacher tool %q altered to %q", safeTool, got)
		}
	}
}
