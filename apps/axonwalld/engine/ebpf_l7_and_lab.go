package engine

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"

	"github.com/axonwall/axonwall/apps/axonwalld/ebpf"
)

const (
	maxRecentRingEvents   = 64
	l7ReasonDnsAny        = 101
	l7ReasonDnsTunnel     = 102
	l7ReasonDomainBlock   = 103
	maxSimulationRepeat   = 1000
	defaultSimRepeatCount = 1
)

type RustL7PolicyConfig struct {
	Enabled         bool   `json:"enabled"`
	BlockDnsAny     bool   `json:"blockDnsAny"`
	BlockDnsTunnel  bool   `json:"blockDnsTunnel"`
	EmitEvents      bool   `json:"emitEvents"`
	DnsMaxLabelLen  uint8  `json:"dnsMaxLabelLen"`
	DnsEntropyMin   uint8  `json:"dnsEntropyMin"`
	MaxEventsPerSec uint16 `json:"maxEventsPerSec"`
}

func DefaultRustL7PolicyConfig() RustL7PolicyConfig {
	return RustL7PolicyConfig{
		Enabled:         true,
		BlockDnsAny:     true,
		BlockDnsTunnel:  false,
		EmitEvents:      true,
		DnsMaxLabelLen:  44,
		DnsEntropyMin:   20,
		MaxEventsPerSec: 64,
	}
}

type RustL7StatsSummary struct {
	InspectedPackets uint64 `json:"inspectedPackets"`
	DnsQueries       uint64 `json:"dnsQueries"`
	DnsAnyDrops      uint64 `json:"dnsAnyDrops"`
	DnsTunnelDrops   uint64 `json:"dnsTunnelDrops"`
	DnsDomainDrops   uint64 `json:"dnsDomainDrops"`
	TlsClientHellos  uint64 `json:"tlsClientHellos"`
	TlsSniDrops      uint64 `json:"tlsSniDrops"`
	QuicInitials     uint64 `json:"quicInitials"`
	HttpRequests     uint64 `json:"httpRequests"`
	MalformedL7Drops uint64 `json:"malformedL7Drops"`
	RingbufEvents    uint64 `json:"ringbufEvents"`
	RingbufDrops     uint64 `json:"ringbufDrops"`
	XdpPass          uint64 `json:"xdpPass"`
}

type RustL7DomainBlockEntry struct {
	Domain      string `json:"domain"`
	DropPackets uint64 `json:"dropPackets"`
	DropBytes   uint64 `json:"dropBytes"`
	ReasonCode  uint32 `json:"reasonCode"`
	Reason      string `json:"reason"`
	ExpiresAt   string `json:"expiresAt,omitempty"`
}

type RustL7RingEvent struct {
	Timestamp  string `json:"timestamp"`
	EventType  string `json:"eventType"`
	Verdict    string `json:"verdict"`
	Family     int    `json:"family"`
	Protocol   string `json:"protocol"`
	SrcIP      string `json:"srcIp"`
	DstIP      string `json:"dstIp"`
	SrcPort    uint16 `json:"srcPort"`
	DstPort    uint16 `json:"dstPort"`
	Qtype      uint16 `json:"qtype,omitempty"`
	PktLen     uint16 `json:"pktLen"`
	ReasonCode uint32 `json:"reasonCode,omitempty"`
	Domain     string `json:"domain,omitempty"`
}

type XdpDropRingEvent struct {
	Timestamp  string `json:"timestamp"`
	Family     int    `json:"family"`
	Protocol   string `json:"protocol"`
	SrcIP      string `json:"srcIp"`
	DstIP      string `json:"dstIp,omitempty"`
	SrcPort    uint16 `json:"srcPort,omitempty"`
	DstPort    uint16 `json:"dstPort,omitempty"`
	VlanID     uint16 `json:"vlanId,omitempty"`
	PktLen     uint32 `json:"pktLen"`
	ReasonCode uint32 `json:"reasonCode"`
	Reason     string `json:"reason"`
}

type XdpFastPathTelemetry struct {
	ActiveFlags      uint32             `json:"activeFlags"`
	BlockV4Active    bool               `json:"blockV4Active"`
	CidrV4Active     bool               `json:"cidrV4Active"`
	BlockV6Active    bool               `json:"blockV6Active"`
	CidrV6Active     bool               `json:"cidrV6Active"`
	SynFloodActive   bool               `json:"synFloodActive"`
	RingbufActive    bool               `json:"ringbufActive"`
	L7TailCallActive bool               `json:"l7TailCallActive"`
	RecentDropEvents []XdpDropRingEvent `json:"recentDropEvents"`
}

type EbpfRustL7Snapshot struct {
	Loaded          bool                     `json:"loaded"`
	TailCallChained bool                     `json:"tailCallChained"`
	Language        string                   `json:"language"`
	Policy          RustL7PolicyConfig       `json:"policy"`
	Stats           RustL7StatsSummary       `json:"stats"`
	BlockedDomains  []RustL7DomainBlockEntry `json:"blockedDomains"`
	RecentEvents    []RustL7RingEvent        `json:"recentEvents"`
}

type l7DomainMeta struct {
	expiresAt time.Time
	reason    string
}

type XdpPacketSimRequest struct {
	Family           int    `json:"family"`
	SrcIP            string `json:"srcIp"`
	DstIP            string `json:"dstIp"`
	Protocol         string `json:"protocol"`
	SrcPort          uint16 `json:"srcPort"`
	DstPort          uint16 `json:"dstPort"`
	VlanID           uint16 `json:"vlanId,omitempty"`
	TcpFlags         string `json:"tcpFlags,omitempty"`
	L7Preset         string `json:"l7Preset,omitempty"`
	L7Target         string `json:"l7Target,omitempty"`
	Repeat           int    `json:"repeat,omitempty"`
	ApplyActiveRules *bool  `json:"applyActiveRules,omitempty"`
}

type XdpPacketSimStageResult struct {
	Name       string `json:"name"`
	Language   string `json:"language"`
	Executed   bool   `json:"executed"`
	Verdict    string `json:"verdict"`
	ReturnCode uint32 `json:"returnCode"`
	DurationNs uint64 `json:"durationNs"`
	Note       string `json:"note,omitempty"`
}

type XdpPacketSimResult struct {
	Timestamp        string                    `json:"timestamp"`
	Privileged       bool                      `json:"privileged"`
	SandboxIsolated  bool                      `json:"sandboxIsolated"`
	PacketBytes      int                       `json:"packetBytes"`
	PacketHexPreview string                    `json:"packetHexPreview"`
	Repeat           int                       `json:"repeat"`
	AppliedRules     bool                      `json:"appliedActiveRules"`
	CombinedVerdict  string                    `json:"combinedVerdict"`
	TotalDurationNs  uint64                    `json:"totalDurationNs"`
	Stages           []XdpPacketSimStageResult `json:"stages"`
	Error            string                    `json:"error,omitempty"`
}

// ValidateL7DomainName normalizes and validates an RFC-1035 domain/SNI target (1..63 ASCII bytes).
func ValidateL7DomainName(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimSuffix(s, ".")
	if len(s) == 0 || len(s) > 63 {
		return "", fmt.Errorf("domain must be 1..63 characters")
	}
	// Bughunt 2026-12-21 F3: the eBPF DNS parser (rust_l7_guard) walks
	// the qname with a 63-step loop, so it can only consume a qname
	// whose wire encoding is at most 63 bytes. A 63-character domain
	// is longer on the wire (one length octet per label plus the root
	// zero, e.g. a 63-char label encodes to 65 bytes) and would evade
	// the blocklist -- the parser stops mid-name and never matches it.
	// Reject such names here so a blocklist entry is never admitted
	// that the data plane cannot enforce. (Raising the Rust loop bound
	// is deferred: it needs eBPF verifier care and no cargo toolchain
	// exists in this VM to build/verify it.)
	labels := strings.Split(s, ".")
	wireLen := len(s) + len(labels) + 1
	if wireLen > 63 {
		return "", fmt.Errorf("domain %q encodes to %d DNS wire bytes, exceeding the 63-byte limit the eBPF parser can consume", s, wireLen)
	}
	if strings.Contains(s, "*") || strings.Contains(s, "..") {
		return "", fmt.Errorf("wildcards and empty labels are not allowed")
	}
	if strings.HasPrefix(s, ".") {
		return "", fmt.Errorf("invalid leading dot in domain %q", s)
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 {
			return "", fmt.Errorf("invalid label length in domain %q", s)
		}
		if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return "", fmt.Errorf("invalid leading/trailing hyphen in domain label %q", label)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
				continue
			}
			return "", fmt.Errorf("invalid character %q in domain", c)
		}
	}
	return s, nil
}

func l7DomainKeyFromString(domain string) ebpf.L7GuardDomainKey {
	var k ebpf.L7GuardDomainKey
	copy(k.Domain[:], domain)
	return k
}

func l7DomainStringFromKey(arr [64]uint8) string {
	n := bytes.IndexByte(arr[:], 0)
	if n < 0 {
		n = len(arr)
	}
	return string(arr[:n])
}

func l7EventTypeLabel(t uint8) string {
	switch t {
	case 1:
		return "DNS_QUERY"
	case 2:
		return "DNS_ANY_DROP"
	case 3:
		return "DNS_TUNNEL_DROP"
	case 4:
		return "DNS_DOMAIN_DROP"
	case 5:
		return "TLS_CLIENT_HELLO"
	case 6:
		return "TLS_SNI_DROP"
	case 7:
		return "QUIC_INITIAL"
	default:
		return fmt.Sprintf("L7_EVT_%d", t)
	}
}

func xdpVerdictName(code uint32) string {
	switch code {
	case 0:
		return "XDP_ABORTED"
	case 1:
		return "XDP_DROP"
	case 2:
		return "XDP_PASS"
	case 3:
		return "XDP_TX"
	case 4:
		return "XDP_REDIRECT"
	default:
		return fmt.Sprintf("XDP_%d", code)
	}
}

func l7ReasonLabel(code uint32, custom string) string {
	if custom != "" {
		return custom
	}
	switch code {
	case l7ReasonDnsAny:
		return "RFC 8482 DNS ANY Amplification Drop"
	case l7ReasonDnsTunnel:
		return "DNS Exfiltration / Tunnel Heuristic Drop"
	case l7ReasonDomainBlock:
		return "Rust L7 SNI / DNS Domain Blocklist"
	default:
		return "Rust L7 XDP Guard"
	}
}

func (m *EBPFManager) applyL7PolicyToMapLocked() {
	if m.l7Objs.L7CfgMap == nil {
		return
	}
	m.l7Mu.Lock()
	pol := m.l7Policy
	m.l7Mu.Unlock()

	cfg := ebpf.L7GuardCfg{
		Initialized:     1,
		DnsMaxLabelLen:  pol.DnsMaxLabelLen,
		DnsEntropyMin:   pol.DnsEntropyMin,
		MaxEventsPerSec: pol.MaxEventsPerSec,
	}
	if pol.Enabled {
		cfg.Enabled = 1
	}
	if pol.BlockDnsAny {
		cfg.BlockDnsAny = 1
	}
	if pol.BlockDnsTunnel {
		cfg.BlockDnsTunnel = 1
	}
	if pol.EmitEvents {
		cfg.EmitEvents = 1
	}
	_ = m.l7Objs.L7CfgMap.Put(uint32(0), cfg)
}

func (m *EBPFManager) startRingbufReaders() {
	m.objsMu.RLock()
	var xdpRd, l7Rd *ringbuf.Reader
	if m.objs.XdpEventsRb != nil {
		if rd, err := ringbuf.NewReader(m.objs.XdpEventsRb); err == nil {
			xdpRd = rd
		} else {
			log.Printf("Warning: could not open xdp_events_rb ringbuf: %v", err)
		}
	}
	if m.l7Loaded.Load() && m.l7Objs.L7EventsRb != nil {
		if rd, err := ringbuf.NewReader(m.l7Objs.L7EventsRb); err == nil {
			l7Rd = rd
		} else {
			log.Printf("Warning: could not open l7_events_rb ringbuf: %v", err)
		}
	}
	m.objsMu.RUnlock()

	m.eventsMu.Lock()
	m.xdpRbReader = xdpRd
	m.l7RbReader = l7Rd
	m.eventsMu.Unlock()

	if xdpRd != nil {
		m.rbWg.Add(1)
		go m.runXdpDropRingbufReader(xdpRd)
	}
	if l7Rd != nil {
		m.rbWg.Add(1)
		go m.runL7RingbufReader(l7Rd)
	}
}

func (m *EBPFManager) stopRingbufReaders() {
	m.eventsMu.Lock()
	xdpRd := m.xdpRbReader
	l7Rd := m.l7RbReader
	m.xdpRbReader = nil
	m.l7RbReader = nil
	m.eventsMu.Unlock()

	if xdpRd != nil {
		_ = xdpRd.Close()
	}
	if l7Rd != nil {
		_ = l7Rd.Close()
	}
	m.rbWg.Wait()
}

func (m *EBPFManager) runXdpDropRingbufReader(rd *ringbuf.Reader) {
	defer m.rbWg.Done()
	for {
		rec, err := rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) || errors.Is(err, os.ErrClosed) {
				return
			}
			continue
		}
		var raw ebpf.FlowTrackerXdpDropEvent
		if err := binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &raw); err != nil {
			continue
		}
		ev := XdpDropRingEvent{
			Timestamp:  time.Now().UTC().Format(time.RFC3339Nano),
			Family:     int(raw.Family),
			Protocol:   protocolName(raw.Protocol),
			SrcPort:    raw.SrcPort,
			DstPort:    raw.DstPort,
			VlanID:     raw.VlanId,
			PktLen:     raw.PktLen,
			ReasonCode: raw.ReasonCode,
			Reason:     xdpReasonLabel(raw.ReasonCode, ""),
		}
		if raw.Family == 6 {
			ev.SrcIP = ipv6ArrToString(raw.SrcIp6)
		} else {
			ev.SrcIP = ipv4Uint32ToString(raw.SrcV4)
			ev.DstIP = ipv4Uint32ToString(raw.DstV4)
		}

		m.eventsMu.Lock()
		m.recentXdpDrops = prependCapped(m.recentXdpDrops, ev, maxRecentRingEvents)
		m.eventsMu.Unlock()
	}
}

func (m *EBPFManager) runL7RingbufReader(rd *ringbuf.Reader) {
	defer m.rbWg.Done()
	for {
		rec, err := rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) || errors.Is(err, os.ErrClosed) {
				return
			}
			continue
		}
		var raw ebpf.L7GuardEvent
		if err := binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &raw); err != nil {
			continue
		}
		ev := RustL7RingEvent{
			Timestamp:  time.Now().UTC().Format(time.RFC3339Nano),
			EventType:  l7EventTypeLabel(raw.EventType),
			Verdict:    xdpVerdictName(uint32(raw.Verdict)),
			Family:     int(raw.Family),
			Protocol:   protocolName(raw.Protocol),
			SrcPort:    raw.SrcPort,
			DstPort:    raw.DstPort,
			Qtype:      raw.Qtype,
			PktLen:     raw.PktLen,
			ReasonCode: raw.ReasonCode,
			Domain:     l7DomainStringFromKey(raw.Domain),
		}
		if raw.Family == 6 {
			ev.SrcIP = ipv6ArrToString(raw.SrcIp6)
		} else {
			ev.SrcIP = ipv4Uint32ToString(raw.SrcV4)
			ev.DstIP = ipv4Uint32ToString(raw.DstV4)
		}

		m.eventsMu.Lock()
		m.recentL7Events = prependCapped(m.recentL7Events, ev, maxRecentRingEvents)
		m.eventsMu.Unlock()
	}
}

func prependCapped[T any](items []T, item T, limit int) []T {
	out := make([]T, 0, min(len(items)+1, limit))
	out = append(out, item)
	for i := 0; i < len(items) && len(out) < limit; i++ {
		out = append(out, items[i])
	}
	return out
}

func (m *EBPFManager) GetFastPathSummary() XdpFastPathTelemetry {
	out := XdpFastPathTelemetry{
		RecentDropEvents: []XdpDropRingEvent{},
	}
	if m == nil {
		return out
	}
	flags := m.activeCfgFlags.Load()
	out.ActiveFlags = flags
	out.BlockV4Active = (flags & xdpCfgBlockV4) != 0
	out.CidrV4Active = (flags & xdpCfgCidrV4) != 0
	out.BlockV6Active = (flags & xdpCfgBlockV6) != 0
	out.CidrV6Active = (flags & xdpCfgCidrV6) != 0
	out.SynFloodActive = (flags & xdpCfgSynFlood) != 0
	out.RingbufActive = (flags & xdpCfgRingbufDrops) != 0
	out.L7TailCallActive = (flags & xdpCfgTailcallL7) != 0

	m.eventsMu.Lock()
	if len(m.recentXdpDrops) > 0 {
		out.RecentDropEvents = append([]XdpDropRingEvent(nil), m.recentXdpDrops...)
	}
	m.eventsMu.Unlock()
	return out
}

func (m *EBPFManager) GetL7GuardSnapshot() EbpfRustL7Snapshot {
	snap := EbpfRustL7Snapshot{
		Language:       "rust-no-std",
		Policy:         DefaultRustL7PolicyConfig(),
		BlockedDomains: []RustL7DomainBlockEntry{},
		RecentEvents:   []RustL7RingEvent{},
	}
	if m == nil {
		return snap
	}

	m.l7Mu.Lock()
	snap.Policy = m.l7Policy
	domainCopy := make(map[string]l7DomainMeta, len(m.l7BlockedDomains))
	for k, v := range m.l7BlockedDomains {
		domainCopy[k] = v
	}
	m.l7Mu.Unlock()

	snap.Loaded = m.l7Loaded.Load()
	snap.TailCallChained = m.l7TailCallLinked.Load()

	m.objsMu.RLock()
	if snap.Loaded && m.l7Objs.L7StatsMap != nil {
		var perCpu []ebpf.L7GuardStats
		if err := m.l7Objs.L7StatsMap.Lookup(uint32(0), &perCpu); err == nil {
			for _, st := range perCpu {
				snap.Stats.InspectedPackets += st.InspectedPackets
				snap.Stats.DnsQueries += st.DnsQueries
				snap.Stats.DnsAnyDrops += st.DnsAnyDrops
				snap.Stats.DnsTunnelDrops += st.DnsTunnelDrops
				snap.Stats.DnsDomainDrops += st.DnsDomainDrops
				snap.Stats.TlsClientHellos += st.TlsClientHellos
				snap.Stats.TlsSniDrops += st.TlsSniDrops
				snap.Stats.QuicInitials += st.QuicInitials
				snap.Stats.HttpRequests += st.HttpRequests
				snap.Stats.MalformedL7Drops += st.MalformedL7Drops
				snap.Stats.RingbufEvents += st.RingbufEvents
				snap.Stats.RingbufDrops += st.RingbufDrops
				snap.Stats.XdpPass += st.XdpPass
			}
		}
	}
	if snap.Loaded && m.l7Objs.L7DomainBlockMap != nil {
		iter := m.l7Objs.L7DomainBlockMap.Iterate()
		var dk ebpf.L7GuardDomainKey
		var dv ebpf.L7GuardDomainVal
		seen := make(map[string]bool)
		now := time.Now()
		for iter.Next(&dk, &dv) {
			if dv.Active == 0 {
				continue
			}
			dom := l7DomainStringFromKey(dk.Domain)
			seen[dom] = true
			meta := domainCopy[dom]
			expStr := ""
			if !meta.expiresAt.IsZero() {
				if now.After(meta.expiresAt) {
					continue
				}
				expStr = meta.expiresAt.UTC().Format(time.RFC3339)
			}
			snap.BlockedDomains = append(snap.BlockedDomains, RustL7DomainBlockEntry{
				Domain:      dom,
				DropPackets: dv.DropPackets,
				DropBytes:   dv.DropBytes,
				ReasonCode:  dv.ReasonCode,
				Reason:      l7ReasonLabel(dv.ReasonCode, meta.reason),
				ExpiresAt:   expStr,
			})
		}
		for dom, meta := range domainCopy {
			if seen[dom] || (!meta.expiresAt.IsZero() && now.After(meta.expiresAt)) {
				continue
			}
			snap.BlockedDomains = append(snap.BlockedDomains, RustL7DomainBlockEntry{
				Domain:     dom,
				ReasonCode: l7ReasonDomainBlock,
				Reason:     l7ReasonLabel(l7ReasonDomainBlock, meta.reason),
				ExpiresAt:  meta.expiresAt.UTC().Format(time.RFC3339),
			})
		}
	}
	m.objsMu.RUnlock()

	sort.Slice(snap.BlockedDomains, func(i, j int) bool { return snap.BlockedDomains[i].Domain < snap.BlockedDomains[j].Domain })

	m.eventsMu.Lock()
	if len(m.recentL7Events) > 0 {
		snap.RecentEvents = append([]RustL7RingEvent(nil), m.recentL7Events...)
	}
	m.eventsMu.Unlock()

	return snap
}

func (m *EBPFManager) SetL7GuardPolicy(pol RustL7PolicyConfig) error {
	if m == nil {
		return errors.New("eBPF manager is not initialized")
	}
	if pol.DnsMaxLabelLen < 16 || pol.DnsMaxLabelLen > 63 {
		pol.DnsMaxLabelLen = 44
	}
	if pol.DnsEntropyMin < 8 || pol.DnsEntropyMin > 60 {
		pol.DnsEntropyMin = 20
	}
	if pol.MaxEventsPerSec == 0 || pol.MaxEventsPerSec > 512 {
		pol.MaxEventsPerSec = 64
	}

	m.l7Mu.Lock()
	m.l7Policy = pol
	m.l7Mu.Unlock()

	m.objsMu.RLock()
	defer m.objsMu.RUnlock()
	if m.l7Loaded.Load() {
		m.applyL7PolicyToMapLocked()
		if m.objs.XdpNextProgMap != nil && m.l7Objs.XdpL7Guard != nil {
			if pol.Enabled {
				if err := m.objs.XdpNextProgMap.Put(uint32(0), uint32(m.l7Objs.XdpL7Guard.FD())); err == nil {
					m.l7TailCallLinked.Store(true)
				}
			} else {
				_ = m.objs.XdpNextProgMap.Delete(uint32(0))
				m.l7TailCallLinked.Store(false)
			}
		}
		m.blockMu.Lock()
		m.syncRuntimeCfgLocked()
		m.blockMu.Unlock()
	}
	m.invalidateSnapshotCache()
	return nil
}

func (m *EBPFManager) AddL7DomainBlock(rawDomain string, ttlSeconds int, reason string) error {
	if m == nil {
		return errors.New("eBPF manager is not initialized")
	}
	domain, err := ValidateL7DomainName(rawDomain)
	if err != nil {
		return err
	}
	if ttlSeconds < 10 {
		ttlSeconds = 10
	}
	if ttlSeconds > 604800 {
		ttlSeconds = 604800
	}
	if err := m.requireXdpEnforcing(); err != nil {
		return err
	}

	now := time.Now()
	expAt := now.Add(time.Duration(ttlSeconds) * time.Second)
	nowKtime := ktimeMonotonicNs()
	expNs := uint64(0)
	if nowKtime > 0 {
		expNs = nowKtime + uint64(ttlSeconds)*1_000_000_000
	}

	m.objsMu.RLock()
	defer m.objsMu.RUnlock()
	if !m.l7Loaded.Load() || m.l7Objs.L7DomainBlockMap == nil {
		return fmt.Errorf("Rust L7 guard domain blocklist map is not loaded; cannot enforce block for %q", domain)
	}
	key := l7DomainKeyFromString(domain)
	val := ebpf.L7GuardDomainVal{
		ExpiresNs:  expNs,
		ReasonCode: l7ReasonDomainBlock,
		Active:     1,
	}
	if err := m.l7Objs.L7DomainBlockMap.Put(key, val); err != nil {
		return fmt.Errorf("failed to insert %q into l7_domain_block_map: %w", domain, err)
	}

	m.l7Mu.Lock()
	m.l7BlockedDomains[domain] = l7DomainMeta{expiresAt: expAt, reason: reason}
	m.l7Mu.Unlock()
	m.invalidateSnapshotCache()
	return nil
}

func (m *EBPFManager) RemoveL7DomainBlock(rawDomain string) error {
	if m == nil {
		return errors.New("eBPF manager is not initialized")
	}
	domain, err := ValidateL7DomainName(rawDomain)
	if err != nil {
		return err
	}
	m.objsMu.RLock()
	defer m.objsMu.RUnlock()
	if m.l7Loaded.Load() && m.l7Objs.L7DomainBlockMap != nil {
		_ = m.l7Objs.L7DomainBlockMap.Delete(l7DomainKeyFromString(domain))
	}
	m.l7Mu.Lock()
	delete(m.l7BlockedDomains, domain)
	m.l7Mu.Unlock()
	m.invalidateSnapshotCache()
	return nil
}

func (m *EBPFManager) expireL7DomainBlocksLocked(now time.Time) {
	if !m.l7Loaded.Load() || m.l7Objs.L7DomainBlockMap == nil {
		return
	}
	var expired []string
	m.l7Mu.Lock()
	for dom, meta := range m.l7BlockedDomains {
		if !meta.expiresAt.IsZero() && now.After(meta.expiresAt) {
			expired = append(expired, dom)
		}
	}
	for _, dom := range expired {
		_ = m.l7Objs.L7DomainBlockMap.Delete(l7DomainKeyFromString(dom))
		delete(m.l7BlockedDomains, dom)
	}
	m.l7Mu.Unlock()
}

// BuildSyntheticEthernetPacket validates simulation parameters and constructs a wire-accurate
// Ethernet (+ optional 802.1Q VLAN) + IPv4/IPv6 + TCP/UDP/ICMP + L7 payload frame bounded to 1500 bytes.
func BuildSyntheticEthernetPacket(req XdpPacketSimRequest) ([]byte, string, error) {
	fam := req.Family
	if fam == 0 {
		fam = 4
	}
	if fam != 4 && fam != 6 {
		return nil, "", fmt.Errorf("invalid IP family %d (want 4 or 6)", fam)
	}

	protoStr := strings.ToLower(strings.TrimSpace(req.Protocol))
	if protoStr == "" {
		protoStr = "tcp"
	}
	var protoNum uint8
	switch protoStr {
	case "tcp":
		protoNum = 6
	case "udp":
		protoNum = 17
	case "icmp":
		if fam == 6 {
			protoNum = 58
		} else {
			protoNum = 1
		}
	default:
		return nil, "", fmt.Errorf("unsupported protocol %q (want tcp, udp, or icmp)", req.Protocol)
	}

	srcRaw := strings.TrimSpace(req.SrcIP)
	dstRaw := strings.TrimSpace(req.DstIP)
	if srcRaw == "" {
		if fam == 4 {
			srcRaw = "198.51.100.10"
		} else {
			srcRaw = "2001:db8::10"
		}
	}
	if dstRaw == "" {
		if fam == 4 {
			dstRaw = "192.0.2.1"
		} else {
			dstRaw = "2001:db8::1"
		}
	}
	srcAddr, err := netip.ParseAddr(srcRaw)
	if err != nil {
		return nil, "", fmt.Errorf("invalid srcIp %q: %w", srcRaw, err)
	}
	dstAddr, err := netip.ParseAddr(dstRaw)
	if err != nil {
		return nil, "", fmt.Errorf("invalid dstIp %q: %w", dstRaw, err)
	}
	if (fam == 4 && (!srcAddr.Is4() || !dstAddr.Is4())) || (fam == 6 && (!srcAddr.Is6() || !dstAddr.Is6())) {
		return nil, "", fmt.Errorf("srcIp/dstIp address family mismatch for IPv%d", fam)
	}

	if req.VlanID > 4094 {
		return nil, "", fmt.Errorf("vlanId %d out of bounds (0..4094)", req.VlanID)
	}

	preset := strings.ToLower(strings.TrimSpace(req.L7Preset))
	target := strings.TrimSpace(req.L7Target)
	if target == "" {
		switch preset {
		case "dns_tunnel":
			// Bughunt 2026-12-21 F3: kept under the 63-byte DNS wire limit
			// (40-char label -> 55 chars, 59 wire bytes).
			target = "0123456789abcdef0123456789abcdef01234567.exfil.example"
		default:
			target = "axonwall.com"
		}
	}
	if preset == "tls_sni" || preset == "dns_query" || preset == "dns_any" || preset == "dns_tunnel" {
		if target, err = ValidateL7DomainName(target); err != nil {
			return nil, "", fmt.Errorf("invalid l7Target: %w", err)
		}
	} else if len(target) > 63 {
		return nil, "", fmt.Errorf("l7Target exceeds 63 characters")
	}

	var payload []byte
	switch preset {
	case "", "none":
		payload = []byte("AXONWALL-XDP-LAB")
	case "dns_query":
		payload = buildDnsQueryPayload(target, 1)
	case "dns_any":
		payload = buildDnsQueryPayload(target, 255)
	case "dns_tunnel":
		payload = buildDnsQueryPayload(target, 16)
	case "tls_sni":
		payload = buildTlsClientHelloPayload(target)
	case "quic_initial":
		payload = make([]byte, 32)
		payload[0] = 0xC3 // Long Header + Fixed + Initial
		binary.BigEndian.PutUint32(payload[1:5], 0x00000001)
	case "http_get":
		payload = []byte(fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\n\r\n", target))
	default:
		return nil, "", fmt.Errorf("unsupported l7Preset %q", req.L7Preset)
	}

	var l4 []byte
	srcPort := req.SrcPort
	dstPort := req.DstPort
	if srcPort == 0 {
		srcPort = 49152
	}
	if dstPort == 0 {
		switch preset {
		case "dns_query", "dns_any", "dns_tunnel":
			dstPort = 53
		case "http_get":
			dstPort = 80
		default:
			dstPort = 443
		}
	}

	switch protoNum {
	case 6: // TCP
		l4 = make([]byte, 20+len(payload))
		binary.BigEndian.PutUint16(l4[0:2], srcPort)
		binary.BigEndian.PutUint16(l4[2:4], dstPort)
		binary.BigEndian.PutUint32(l4[4:8], 0x11223344)
		l4[12] = 5 << 4
		l4[13] = parseTcpFlagString(req.TcpFlags, preset)
		binary.BigEndian.PutUint16(l4[14:16], 29200)
		copy(l4[20:], payload)
	case 17: // UDP
		l4 = make([]byte, 8+len(payload))
		binary.BigEndian.PutUint16(l4[0:2], srcPort)
		binary.BigEndian.PutUint16(l4[2:4], dstPort)
		binary.BigEndian.PutUint16(l4[4:6], uint16(8+len(payload)))
		copy(l4[8:], payload)
	default: // ICMP / ICMPv6
		l4 = make([]byte, 8+len(payload))
		if fam == 6 {
			l4[0] = 128 // Echo Request
		} else {
			l4[0] = 8
		}
		copy(l4[8:], payload)
	}

	l2Len := 14
	if req.VlanID > 0 {
		l2Len += 4
	}
	var l3 []byte
	var etherType uint16
	if fam == 4 {
		etherType = 0x0800
		ipTotal := 20 + len(l4)
		if l2Len+ipTotal > 1500 {
			return nil, "", fmt.Errorf("packet size exceeds 1500B MTU")
		}
		l3 = make([]byte, 20)
		l3[0] = 0x45
		binary.BigEndian.PutUint16(l3[2:4], uint16(ipTotal))
		l3[8] = 64
		l3[9] = protoNum
		s4 := srcAddr.As4()
		d4 := dstAddr.As4()
		copy(l3[12:16], s4[:])
		copy(l3[16:20], d4[:])
	} else {
		etherType = 0x86DD
		if l2Len+40+len(l4) > 1500 {
			return nil, "", fmt.Errorf("packet size exceeds 1500B MTU")
		}
		l3 = make([]byte, 40)
		l3[0] = 0x60
		binary.BigEndian.PutUint16(l3[4:6], uint16(len(l4)))
		l3[6] = protoNum
		l3[7] = 64
		s6 := srcAddr.As16()
		d6 := dstAddr.As16()
		copy(l3[8:24], s6[:])
		copy(l3[24:40], d6[:])
	}

	pkt := make([]byte, l2Len+len(l3)+len(l4))
	pkt[0], pkt[5] = 0x02, 0x01
	pkt[6], pkt[11] = 0x02, 0x02
	if req.VlanID > 0 {
		binary.BigEndian.PutUint16(pkt[12:14], 0x8100)
		binary.BigEndian.PutUint16(pkt[14:16], req.VlanID&0x0FFF)
		binary.BigEndian.PutUint16(pkt[16:18], etherType)
	} else {
		binary.BigEndian.PutUint16(pkt[12:14], etherType)
	}
	copy(pkt[l2Len:], l3)
	copy(pkt[l2Len+len(l3):], l4)

	// Pad tiny frames up to Ethernet 60B minimum for realistic XDP driver RX behavior
	if len(pkt) < 60 && preset != "dns_query" && preset != "dns_any" && preset != "dns_tunnel" && preset != "tls_sni" {
		padded := make([]byte, 60)
		copy(padded, pkt)
		pkt = padded
	}

	previewLen := min(len(pkt), 96)
	return pkt, hex.EncodeToString(pkt[:previewLen]), nil
}

func parseTcpFlagString(raw, preset string) uint8 {
	upper := strings.ToUpper(strings.TrimSpace(raw))
	if upper == "" {
		if preset == "tls_sni" || preset == "http_get" {
			return 0x18 // PSH|ACK
		}
		return 0x02 // SYN
	}
	var flags uint8
	if strings.Contains(upper, "SYN") {
		flags |= 0x02
	}
	if strings.Contains(upper, "ACK") {
		flags |= 0x10
	}
	if strings.Contains(upper, "FIN") {
		flags |= 0x01
	}
	if strings.Contains(upper, "RST") {
		flags |= 0x04
	}
	if strings.Contains(upper, "PSH") {
		flags |= 0x08
	}
	if flags == 0 {
		flags = 0x02
	}
	return flags
}

func buildDnsQueryPayload(qname string, qtype uint16) []byte {
	var labels []byte
	for _, seg := range strings.Split(qname, ".") {
		if seg == "" || len(seg) > 63 {
			continue
		}
		labels = append(labels, byte(len(seg)))
		labels = append(labels, seg...)
	}
	labels = append(labels, 0)
	out := make([]byte, 12+len(labels)+4)
	binary.BigEndian.PutUint16(out[0:2], 0xA1B2)
	binary.BigEndian.PutUint16(out[2:4], 0x0100)
	binary.BigEndian.PutUint16(out[4:6], 1)
	copy(out[12:], labels)
	binary.BigEndian.PutUint16(out[12+len(labels):12+len(labels)+2], qtype)
	binary.BigEndian.PutUint16(out[12+len(labels)+2:12+len(labels)+4], 1)
	return out
}

func buildTlsClientHelloPayload(sni string) []byte {
	sniBytes := []byte(sni)
	extSniLen := 5 + len(sniBytes)
	extBlockLen := 4 + extSniLen
	hsBodyLen := 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + extBlockLen
	recLen := 4 + hsBodyLen
	tls := make([]byte, 5+recLen)
	tls[0] = 0x16
	tls[1] = 0x03
	tls[2] = 0x01
	binary.BigEndian.PutUint16(tls[3:5], uint16(recLen))
	tls[5] = 0x01
	tls[8] = byte(hsBodyLen)
	tls[9] = 0x03
	tls[10] = 0x03
	off := 5 + 4 + 2 + 32
	tls[off] = 0
	off++
	binary.BigEndian.PutUint16(tls[off:off+2], 2)
	binary.BigEndian.PutUint16(tls[off+2:off+4], 0x1301)
	off += 4
	tls[off] = 1
	tls[off+1] = 0
	off += 2
	binary.BigEndian.PutUint16(tls[off:off+2], uint16(extBlockLen))
	off += 2
	binary.BigEndian.PutUint16(tls[off:off+2], 0x0000)
	binary.BigEndian.PutUint16(tls[off+2:off+4], uint16(extSniLen))
	binary.BigEndian.PutUint16(tls[off+4:off+6], uint16(3+len(sniBytes)))
	tls[off+6] = 0x00
	binary.BigEndian.PutUint16(tls[off+7:off+9], uint16(len(sniBytes)))
	copy(tls[off+9:], sniBytes)
	return tls
}

// RunXdpPacketSimulation runs a synthetic packet through ISOLATED ephemeral kernel
// C xdp_flow_tracker and Rust xdp_l7_guard instances via BPF_PROG_TEST_RUN without
// mutating or polluting any live NIC-attached eBPF maps.
func (m *EBPFManager) RunXdpPacketSimulation(req XdpPacketSimRequest) (XdpPacketSimResult, error) {
	pkt, hexPreview, err := BuildSyntheticEthernetPacket(req)
	if err != nil {
		return XdpPacketSimResult{}, err
	}
	repeat := req.Repeat
	if repeat <= 0 {
		repeat = defaultSimRepeatCount
	}
	if repeat > maxSimulationRepeat {
		repeat = maxSimulationRepeat
	}
	applyRules := true
	if req.ApplyActiveRules != nil {
		applyRules = *req.ApplyActiveRules
	}

	res := XdpPacketSimResult{
		Timestamp:        time.Now().UTC().Format(time.RFC3339),
		SandboxIsolated:  true,
		PacketBytes:      len(pkt),
		PacketHexPreview: hexPreview,
		Repeat:           repeat,
		AppliedRules:     applyRules,
		CombinedVerdict:  "UNEXECUTED",
		Stages:           []XdpPacketSimStageResult{},
	}

	if m == nil {
		return res, errors.New("eBPF manager is not initialized")
	}

	// Copy active blocklists/policies BEFORE loading ephemeral sandbox BPF objects (fast, lock-safe).
	var snapV4 []uint32
	var snapV6 [][16]uint8
	var snapCidr4 []ebpf.FlowTrackerLpmV4Key
	var snapCidr6 []ebpf.FlowTrackerLpmV6Key
	var snapSynLimit uint64
	var snapL7Pol RustL7PolicyConfig
	var snapDomains []string
	if applyRules {
		now := time.Now()
		m.blockMu.Lock()
		for k, meta := range m.blockMetaV4 {
			if meta.expiresAt.IsZero() || now.Before(meta.expiresAt) {
				snapV4 = append(snapV4, k)
			}
		}
		for k, meta := range m.blockMetaV6 {
			if meta.expiresAt.IsZero() || now.Before(meta.expiresAt) {
				snapV6 = append(snapV6, k)
			}
		}
		for k, meta := range m.cidrMetaV4 {
			if meta.expiresAt.IsZero() || now.Before(meta.expiresAt) {
				snapCidr4 = append(snapCidr4, k)
			}
		}
		for k, meta := range m.cidrMetaV6 {
			if meta.expiresAt.IsZero() || now.Before(meta.expiresAt) {
				snapCidr6 = append(snapCidr6, k)
			}
		}
		m.blockMu.Unlock()
		snapSynLimit = m.synFloodLimitPps.Load()

		m.l7Mu.Lock()
		snapL7Pol = m.l7Policy
		for dom, meta := range m.l7BlockedDomains {
			if meta.expiresAt.IsZero() || now.Before(meta.expiresAt) {
				snapDomains = append(snapDomains, dom)
			}
		}
		m.l7Mu.Unlock()
	} else {
		snapL7Pol = DefaultRustL7PolicyConfig()
	}

	m.simMu.Lock()
	defer m.simMu.Unlock()

	var simC ebpf.FlowTrackerObjects
	if err := ebpf.LoadFlowTrackerObjects(&simC, nil); err != nil {
		if os.Geteuid() != 0 || errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.ENOSYS) {
			res.Privileged = false
			res.Error = fmt.Sprintf("Kernel BPF_PROG_TEST_RUN requires CAP_BPF/root (euid=%d): %v", os.Geteuid(), err)
			return res, nil
		}
		return res, fmt.Errorf("loading isolated FlowTracker sandbox: %w", err)
	}
	defer simC.Close()

	var simRust ebpf.L7GuardObjects
	if err := ebpf.LoadL7GuardObjects(&simRust, nil); err != nil {
		if os.Geteuid() != 0 || errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.ENOSYS) {
			res.Privileged = false
			res.Error = fmt.Sprintf("Kernel BPF_PROG_TEST_RUN requires CAP_BPF/root (euid=%d): %v", os.Geteuid(), err)
			return res, nil
		}
		return res, fmt.Errorf("loading isolated Rust L7 sandbox: %w", err)
	}
	defer simRust.Close()

	res.Privileged = true

	// Populate Stage 1 runtime config WITHOUT tail-call so Stage 1 and Stage 2 benchmark independently!
	var simFlags uint32
	if applyRules {
		bv := ebpf.FlowTrackerXdpBlockVal{Active: 1, ReasonCode: XdpReasonMcpTactical}
		for _, k := range snapV4 {
			_ = simC.BlocklistMap.Put(k, bv)
		}
		if len(snapV4) > 0 {
			simFlags |= xdpCfgBlockV4
		}
		for _, k6 := range snapV6 {
			_ = simC.Blocklist6Map.Put(ebpf.FlowTrackerIpv6AddrKey{Addr: k6}, bv)
		}
		if len(snapV6) > 0 {
			simFlags |= xdpCfgBlockV6
		}
		bvCidr := ebpf.FlowTrackerXdpBlockVal{Active: 1, ReasonCode: XdpReasonLpmCidrDrop}
		for _, ck4 := range snapCidr4 {
			_ = simC.CidrBlock4Map.Put(ck4, bvCidr)
		}
		if len(snapCidr4) > 0 {
			simFlags |= xdpCfgCidrV4
		}
		for _, ck6 := range snapCidr6 {
			_ = simC.CidrBlock6Map.Put(ck6, bvCidr)
		}
		if len(snapCidr6) > 0 {
			simFlags |= xdpCfgCidrV6
		}
		if snapSynLimit > 0 {
			_ = simC.SynFloodCfgMap.Put(uint32(0), ebpf.FlowTrackerSynFloodCfg{MaxSynPps: snapSynLimit, Enabled: 1})
			simFlags |= xdpCfgSynFlood
		}
	}
	_ = simC.XdpRuntimeCfgMap.Put(uint32(0), ebpf.FlowTrackerXdpRuntimeCfg{
		Initialized: 1,
		ActiveFlags: simFlags,
	})

	l7Cfg := ebpf.L7GuardCfg{
		Initialized:     1,
		Enabled:         1,
		DnsMaxLabelLen:  snapL7Pol.DnsMaxLabelLen,
		DnsEntropyMin:   snapL7Pol.DnsEntropyMin,
		MaxEventsPerSec: snapL7Pol.MaxEventsPerSec,
	}
	if !snapL7Pol.Enabled && applyRules {
		l7Cfg.Enabled = 0
	}
	if snapL7Pol.BlockDnsAny {
		l7Cfg.BlockDnsAny = 1
	}
	if snapL7Pol.BlockDnsTunnel {
		l7Cfg.BlockDnsTunnel = 1
	}
	_ = simRust.L7CfgMap.Put(uint32(0), l7Cfg)
	for _, dom := range snapDomains {
		_ = simRust.L7DomainBlockMap.Put(l7DomainKeyFromString(dom), ebpf.L7GuardDomainVal{
			Active:     1,
			ReasonCode: l7ReasonDomainBlock,
		})
	}

	cRet, cDur, err := simC.XdpFlowTracker.Benchmark(pkt, repeat, nil)
	if err != nil {
		return res, fmt.Errorf("C Stage-1 BPF_PROG_TEST_RUN failed: %w", err)
	}
	stage1 := XdpPacketSimStageResult{
		Name:       "xdp_flow_tracker",
		Language:   "C",
		Executed:   true,
		Verdict:    xdpVerdictName(cRet),
		ReturnCode: cRet,
		DurationNs: uint64(cDur.Nanoseconds()),
		Note:       fmt.Sprintf("fast_path_flags=0x%x", simFlags),
	}
	res.Stages = append(res.Stages, stage1)
	res.TotalDurationNs += stage1.DurationNs

	if cRet != 2 { // Dropped before Stage 2 tail-call
		res.Stages = append(res.Stages, XdpPacketSimStageResult{
			Name:     "xdp_l7_guard",
			Language: "Rust (#![no_std])",
			Executed: false,
			Verdict:  "SKIPPED",
			Note:     fmt.Sprintf("Short-circuited by C Stage-1 %s before tail-call", stage1.Verdict),
		})
		res.CombinedVerdict = stage1.Verdict
		return res, nil
	}

	rRet, rDur, err := simRust.XdpL7Guard.Benchmark(pkt, repeat, nil)
	if err != nil {
		return res, fmt.Errorf("Rust Stage-2 BPF_PROG_TEST_RUN failed: %w", err)
	}
	stage2 := XdpPacketSimStageResult{
		Name:       "xdp_l7_guard",
		Language:   "Rust (#![no_std])",
		Executed:   true,
		Verdict:    xdpVerdictName(rRet),
		ReturnCode: rRet,
		DurationNs: uint64(rDur.Nanoseconds()),
		Note:       fmt.Sprintf("blocked_domains=%d", len(snapDomains)),
	}
	res.Stages = append(res.Stages, stage2)
	res.TotalDurationNs += stage2.DurationNs
	res.CombinedVerdict = stage2.Verdict
	return res, nil
}
