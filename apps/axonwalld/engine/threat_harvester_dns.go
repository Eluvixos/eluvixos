package engine

import (
	"encoding/binary"
	"fmt"
	"math"
	"net"
	"regexp"
	"strings"
)

// DNS oracle verification for the threat harvester.
//
// The eBPF HARVESTER_ANOM_DNS_ENTROPY flag is only a cheap in-kernel
// hint (a digit/punctuation density count over the first bytes of
// the DNS payload). It is NOT evidence of tunneling: it fires on
// ordinary resolver traffic, and the harvester previously promoted
// every flagged flow to silver_malicious/T1071.004 with
// dnsEntropy=0 (the entropy was never actually computed) and a
// blackhole recommendation against the flow source — which for a
// DNS response flow is the resolver itself (lab DNS, 1.1.1.1,
// 8.8.8.8, ...). That labelled ~93% of harvested episodes
// silver_malicious and taught the corpus to blackhole its own
// resolvers.
//
// The oracle therefore re-derives the evidence in userspace from
// the raw payload captured at ingest: the query name is parsed,
// its Shannon entropy is computed for real, and the oracle only
// fires on combined tunneling signals (long + high-entropy label,
// TXT/NULL qtypes, query volume). A single ordinary query/response
// to a known or internal resolver can never fire it. When no
// payload was captured the entropy is unavailable (0) and the
// oracle does not fire — the eBPF flag alone is never sufficient.

const (
	// A tunneling payload label is encoded data (hex/base32/base64),
	// so it is both long and high-entropy. Ordinary long labels
	// ("kubernetes", "in-addr", service names) stay well under the
	// entropy bar; a 32-char hex label scores ~3.9 bits/char and
	// base32/base64 labels score higher.
	dnsTunnelMinLabelLen = 32
	dnsTunnelMinEntropy  = 3.8
	dnsTunnelMinQNameLen = 60
	dnsTunnelMinQueries  = 3
	dnsTunnelResolverBar = 8
	dnsQTypeTXT          = 16
	dnsQTypeNULL         = 10
	dnsPort              = 53
	harvesterProtoUDP    = 17
	harvesterProtoTCP    = 6
)

// knownPublicResolvers are well-known public recursive resolvers.
// They must never be a containment target, and ordinary DNS to
// them must never be labelled malicious; real tunneling through
// them has to clear a higher volume bar (see dnsTunnelingOracle)
// and is contained by sinkholing the domain, not the resolver.
var knownPublicResolvers = map[string]bool{
	"1.1.1.1": true, "1.0.0.1": true, // Cloudflare
	"8.8.8.8": true, "8.8.4.4": true, // Google
	"9.9.9.9": true, "149.112.112.112": true, // Quad9
	"208.67.222.222": true, "208.67.220.220": true, // OpenDNS
	"94.140.14.14": true, "94.140.15.15": true, // AdGuard
	"185.228.168.9": true, "185.228.169.9": true, // CleanBrowsing
	"76.76.2.0": true, "76.76.10.0": true, // Control D
	"2606:4700:4700::1111": true, "2606:4700:4700::1001": true,
	"2001:4860:4860::8888": true, "2001:4860:4860::8844": true,
	"2620:fe::fe": true, "2620:fe::9": true,
}

type dnsMessageEvidence struct {
	txID        uint16
	qname       string
	qtype       uint16
	isResponse  bool
	entropy     float64 // Shannon entropy (bits/char) of the longest label
	maxLabelLen int
}

// shannonEntropyBits returns the Shannon entropy of s in bits per
// character, case-insensitively (DNS labels are case-insensitive;
// 0x20 case randomization must not inflate the score).
func shannonEntropyBits(s string) float64 {
	if s == "" {
		return 0
	}
	var counts [256]int
	n := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		counts[c]++
		n++
	}
	entropy := 0.0
	for _, count := range counts {
		if count == 0 {
			continue
		}
		p := float64(count) / float64(n)
		entropy -= p * math.Log2(p)
	}
	return entropy
}

// parseDnsMessage parses the question section of a DNS message
// (RFC 1035 §4.1). It rejects compression pointers and non-LDH
// label bytes in the question name: a name we cannot parse cleanly
// is not evidence. TCP payloads carry a 2-byte length prefix.
func parseDnsMessage(payload []byte, proto uint8) (dnsMessageEvidence, bool) {
	var ev dnsMessageEvidence
	if proto == harvesterProtoTCP {
		if len(payload) < 2 {
			return ev, false
		}
		// Hunt S3 suspected: validate the TCP length prefix. A
		// declared length below a DNS header is not a message;
		// bytes past the declared message are the next message,
		// not part of this one. A declared length beyond the
		// captured slice is a segmented message — the question
		// section may still be complete, so parse what we have.
		declared := int(binary.BigEndian.Uint16(payload[0:2]))
		if declared < 12 {
			return ev, false
		}
		payload = payload[2:]
		if declared < len(payload) {
			payload = payload[:declared]
		}
	}
	if len(payload) < 12 {
		return ev, false
	}
	ev.txID = binary.BigEndian.Uint16(payload[0:2])
	flags := binary.BigEndian.Uint16(payload[2:4])
	ev.isResponse = flags&0x8000 != 0
	qdCount := binary.BigEndian.Uint16(payload[4:6])
	if qdCount == 0 {
		return ev, false
	}
	off := 12
	var labels []string
	for {
		if off >= len(payload) {
			return ev, false
		}
		labelLen := int(payload[off])
		off++
		if labelLen == 0 {
			break
		}
		// 0xC0.. is a compression pointer, illegal in the question
		// name; labels are at most 63 bytes.
		if labelLen > 63 || off+labelLen > len(payload) {
			return ev, false
		}
		label := payload[off : off+labelLen]
		for _, c := range label {
			isLDH := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
				(c >= '0' && c <= '9') || c == '-' || c == '_'
			if !isLDH {
				return ev, false
			}
		}
		labels = append(labels, string(label))
		if labelLen > ev.maxLabelLen {
			ev.maxLabelLen = labelLen
			ev.entropy = shannonEntropyBits(string(label))
		}
		off += labelLen
		if len(labels) > 32 {
			return ev, false
		}
	}
	if len(labels) == 0 || off+4 > len(payload) {
		return ev, false
	}
	ev.qname = strings.ToLower(strings.Join(labels, "."))
	ev.qtype = binary.BigEndian.Uint16(payload[off : off+2])
	return ev, true
}

// observeDnsPayload folds one captured payload into the flow's DNS
// evidence. Only query-direction payloads (dst port 53, QR=0)
// count as queries; a response flow's source is the resolver, so
// it can contribute entropy for the record but never query volume.
func (rec *pendingFlowRecord) observeDnsPayload(payload []byte) {
	if rec.key.Proto != harvesterProtoUDP && rec.key.Proto != harvesterProtoTCP {
		return
	}
	if rec.key.DstPort != dnsPort && rec.key.SrcPort != dnsPort {
		return
	}
	ev, ok := parseDnsMessage(payload, rec.key.Proto)
	if !ok {
		return
	}
	if ev.entropy > rec.dnsEntropy {
		rec.dnsEntropy = ev.entropy
	}
	if ev.maxLabelLen > rec.dnsMaxLabelLen {
		rec.dnsMaxLabelLen = ev.maxLabelLen
		rec.dnsQName = ev.qname
	}
	if ev.isResponse || rec.key.DstPort != dnsPort {
		return
	}
	// Hunt S3 suspected: an exact retransmit (same txid, qname,
	// qtype as the last counted query) is one query, not volume
	// toward the tunneling oracle.
	if ev.txID == rec.dnsLastTxID && ev.qname == rec.dnsLastQName && ev.qtype == rec.dnsLastQType && rec.dnsQueries > 0 {
		return
	}
	rec.dnsLastTxID = ev.txID
	rec.dnsLastQName = ev.qname
	rec.dnsLastQType = ev.qtype
	rec.dnsQueries++
	if ev.qtype == dnsQTypeTXT || ev.qtype == dnsQTypeNULL {
		rec.dnsTxtNullQueries++
	}
}

// dnsSuspiciousName reports whether the parsed query name itself
// looks like encoded payload: a long label with high entropy.
// Both halves are required — long ordinary names and short random
// names (CDN/shard hostnames) are not tunneling.
func (rec *pendingFlowRecord) dnsSuspiciousName() bool {
	return rec.dnsQueries > 0 &&
		rec.dnsMaxLabelLen >= dnsTunnelMinLabelLen &&
		rec.dnsEntropy >= dnsTunnelMinEntropy
}

// dnsTunnelingOracle decides whether a flow earns the
// ebpf_dns_entropy silver oracle. batchSuspiciousQueries is the
// total suspicious-query count for the same src->dst pair across
// the flows being flushed together (tunneling tools often open a
// fresh socket per query, so volume may span flow records).
//
// Rules:
//   - Parsed query evidence is mandatory. No payload / entropy 0 /
//     response-direction flow => no fire, whatever the eBPF flag
//     said.
//   - The name must be long + high-entropy (dnsSuspiciousName).
//   - A single query never fires; volume is required.
//   - Queries to a known public resolver or an internal
//     (RFC1918/loopback/link-local) resolver — the ordinary-DNS
//     case — must clear a higher bar: sustained volume plus a
//     TXT/NULL qtype or a very long query name.
func dnsTunnelingOracle(rec *pendingFlowRecord, dstIP string, batchSuspiciousQueries int) bool {
	if rec.key.DstPort != dnsPort || !rec.dnsSuspiciousName() {
		return false
	}
	queries := rec.dnsQueries
	if batchSuspiciousQueries > queries {
		queries = batchSuspiciousQueries
	}
	if queries < dnsTunnelMinQueries {
		return false
	}
	if isResolverDst(dstIP) {
		if queries < dnsTunnelResolverBar {
			return false
		}
		if rec.dnsTxtNullQueries == 0 && len(rec.dnsQName) < dnsTunnelMinQNameLen {
			return false
		}
	}
	return true
}

// isResolverDst reports whether dst is a known public resolver or
// an internal address that plausibly hosts the LAN/lab resolver.
func isResolverDst(dstIP string) bool {
	if knownPublicResolvers[dstIP] {
		return true
	}
	ip := net.ParseIP(dstIP)
	if ip == nil {
		return false
	}
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()
}

// harvesterContainmentTargetSafe reports whether ipStr may ever be
// named as a blackhole/shape target in a recommended MCP tool.
// Own appliance/gateway IPs, RFC1918 and other non-public ranges,
// and known public resolvers are never safe targets: containing
// them is self-harm, and teaching the corpus to recommend it is
// how the DNS oracle bug would have blackholed the lab resolver.
func harvesterContainmentTargetSafe(ipStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(strings.Split(ipStr, "/")[0]))
	if ip == nil {
		return false
	}
	if knownPublicResolvers[ip.String()] {
		return false
	}
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	// CGNAT shared address space (RFC 6598) is not a public target.
	if _, cgnat, err := net.ParseCIDR("100.64.0.0/10"); err == nil && cgnat.Contains(ip) {
		return false
	}
	posture := DiscoverProtectedPosture()
	for _, protected := range append(posture.ApplianceIPs, posture.GatewayAndHaIPs...) {
		if protectedIP := net.ParseIP(protected); protectedIP != nil && protectedIP.Equal(ip) {
			return false
		}
	}
	return true
}

// harvesterRecommendedTool builds the containment recommendation
// for a malicious episode. The flow source is blackholed only
// when it is a safe public target; a DNS-tunneling episode whose
// source is internal is contained by sinkholing the exfil domain
// instead; anything else gets an explicit operator-review "none"
// rather than a self-harmful target.
func harvesterRecommendedTool(rec *pendingFlowRecord, srcIP, mitreTag string, oracles []string) string {
	// Hunt S3-9: a canary dark-port hit alone is spoofable
	// wire-only evidence; recommending blackhole_traffic against
	// its source lets an attacker aim containment at a victim.
	// Require at least one corroborating oracle.
	corroborated := false
	for _, oracle := range oracles {
		if oracle != "canary_dark_port" {
			corroborated = true
			break
		}
	}
	if !corroborated {
		return "none (unverified wire-only dark-port source; operator review required before containment)"
	}
	if harvesterContainmentTargetSafe(srcIP) {
		return fmt.Sprintf(`blackhole_traffic({"target":%q,"mode":"nft_drop","direction":"inbound","ttlSeconds":3600,"reason":"Autonomous Blackbox threat correlation (%s)"})`, srcIP, mitreTag)
	}
	for _, oracle := range oracles {
		if oracle == "ebpf_dns_entropy" && rec.dnsQName != "" {
			domain := rec.dnsQName
			if labels := strings.Split(domain, "."); len(labels) > 2 {
				// Drop the encoded payload label; sinkhole the
				// parent exfil domain.
				domain = strings.Join(labels[1:], ".")
			}
			return fmt.Sprintf(`sinkhole_dns({"domain":%q,"ttlSeconds":3600,"reason":"High-entropy DNS tunneling (%s); internal source, sinkhole the exfil domain"})`, domain, mitreTag)
		}
	}
	return "none (containment target is internal, protected, or a known resolver; operator review required)"
}

// sanitizeRecommendedMcpTool strips a teacher-LLM recommendation
// that names an unsafe containment target. The teacher output is
// stored as training label, so an unsafe target there teaches the
// same self-harm as a locally generated one.
var harvesterToolIPv4Regex = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)

func sanitizeRecommendedMcpTool(tool string) string {
	unsafe := "none (teacher-recommended target is internal, protected, or a known resolver; operator review required)"
	trimmed := strings.TrimSpace(tool)
	// Hunt S3 suspected: the teacher output is a training label,
	// so only known containment tools may pass — an arbitrary
	// tool name, a hostname blackhole target, or a sinkhole of an
	// internal domain must not be taught as ground truth.
	toolName := trimmed
	if idx := strings.IndexAny(toolName, "({ \t"); idx >= 0 {
		toolName = toolName[:idx]
	}
	switch toolName {
	case "blackhole_traffic", "shape_traffic", "sinkhole_dns", "none":
	default:
		return unsafe
	}
	if toolName == "blackhole_traffic" || toolName == "shape_traffic" {
		if target, ok := extractToolStringArg(trimmed, "target"); ok {
			ip := net.ParseIP(strings.Split(target, "/")[0])
			if ip == nil || !harvesterContainmentTargetSafe(ip.String()) {
				return unsafe
			}
		}
	}
	if toolName == "sinkhole_dns" {
		if domain, ok := extractToolStringArg(trimmed, "domain"); ok {
			d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
			if d == "" || d == "localhost" || strings.HasSuffix(d, ".localhost") ||
				strings.HasSuffix(d, ".local") || strings.HasSuffix(d, ".internal") ||
				strings.HasSuffix(d, ".lan") || strings.HasSuffix(d, ".home") ||
				strings.HasSuffix(d, ".corp") || strings.HasSuffix(d, ".intranet") ||
				net.ParseIP(d) != nil {
				return unsafe
			}
		}
	}
	for _, match := range harvesterToolIPv4Regex.FindAllString(tool, -1) {
		if ip := net.ParseIP(match); ip != nil && !harvesterContainmentTargetSafe(ip.String()) {
			return unsafe
		}
	}
	// IPv6 literals (the IPv4 regex above cannot see them).
	for _, field := range strings.FieldsFunc(tool, func(r rune) bool {
		switch r {
		case ' ', '\t', '\n', '"', '\'', '(', ')', '{', '}', '[', ']', ',', ';', '=':
			return true
		}
		return false
	}) {
		if !strings.Contains(field, ":") {
			continue
		}
		candidate := strings.Split(field, "/")[0]
		if ip := net.ParseIP(candidate); ip != nil && ip.To4() == nil && !harvesterContainmentTargetSafe(ip.String()) {
			return unsafe
		}
	}
	return tool
}

// extractToolStringArg pulls a "key":"value" string argument out of
// a recommended-tool call without trusting it as JSON.
func extractToolStringArg(tool, key string) (string, bool) {
	needle := `"` + key + `"`
	idx := strings.Index(tool, needle)
	if idx < 0 {
		return "", false
	}
	rest := tool[idx+len(needle):]
	colon := strings.Index(rest, ":")
	if colon < 0 {
		return "", false
	}
	rest = strings.TrimSpace(rest[colon+1:])
	if len(rest) < 2 || rest[0] != '"' {
		return "", false
	}
	end := strings.Index(rest[1:], `"`)
	if end < 0 {
		return "", false
	}
	return rest[1 : 1+end], true
}
