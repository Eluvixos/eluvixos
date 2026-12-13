//go:build 386 || amd64 || arm || arm64 || loong64 || mips64le || mipsle || ppc64le || riscv64 || wasm

package ebpf

import (
	"bytes"
	_ "embed"
	"fmt"
	"io"
	"structs"

	"github.com/cilium/ebpf"
)

//go:embed l7guard_bpfel.o
var _L7GuardBytes []byte

const (
	L7GuardMapCfg         = "l7_cfg_map"
	L7GuardMapStats       = "l7_stats_map"
	L7GuardMapDomainBlock = "l7_domain_block_map"
	L7GuardMapRbRate      = "l7_rb_rate_map"
	L7GuardMapScratch     = "l7_scratch_map"
	L7GuardMapEventsRb    = "l7_events_rb"
	L7GuardProgXdp        = "xdp_l7_guard"
)

type L7GuardCfg struct {
	_               structs.HostLayout
	Initialized     uint8
	Enabled         uint8
	BlockDnsAny     uint8
	BlockDnsTunnel  uint8
	EmitEvents      uint8
	DnsMaxLabelLen  uint8
	DnsEntropyMin   uint8
	Pad0            uint8
	MaxEventsPerSec uint16
	Pad1            [6]uint8
}

type L7GuardStats struct {
	_                structs.HostLayout
	InspectedPackets uint64
	DnsQueries       uint64
	DnsAnyDrops      uint64
	DnsTunnelDrops   uint64
	DnsDomainDrops   uint64
	TlsClientHellos  uint64
	TlsSniDrops      uint64
	QuicInitials     uint64
	HttpRequests     uint64
	MalformedL7Drops uint64
	RingbufEvents    uint64
	RingbufDrops     uint64
	XdpPass          uint64
}

type L7GuardDomainKey struct {
	_      structs.HostLayout
	Domain [64]uint8
}

type L7GuardDomainVal struct {
	_           structs.HostLayout
	DropPackets uint64
	DropBytes   uint64
	ExpiresNs   uint64
	ReasonCode  uint32
	Active      uint32
}

type L7GuardEvent struct {
	_          structs.HostLayout
	TsNs       uint64
	SrcV4      uint32
	DstV4      uint32
	SrcIp6     [16]uint8
	SrcPort    uint16
	DstPort    uint16
	Qtype      uint16
	PktLen     uint16
	ReasonCode uint32
	EventType  uint8
	Verdict    uint8
	Family     uint8
	Protocol   uint8
	Domain     [64]uint8
}

type L7GuardMaps struct {
	L7CfgMap         *ebpf.Map `ebpf:"l7_cfg_map"`
	L7StatsMap       *ebpf.Map `ebpf:"l7_stats_map"`
	L7DomainBlockMap *ebpf.Map `ebpf:"l7_domain_block_map"`
	L7RbRateMap      *ebpf.Map `ebpf:"l7_rb_rate_map"`
	L7ScratchMap     *ebpf.Map `ebpf:"l7_scratch_map"`
	L7EventsRb       *ebpf.Map `ebpf:"l7_events_rb"`
}

func (m *L7GuardMaps) Close() error {
	return closeClosers(
		m.L7CfgMap,
		m.L7StatsMap,
		m.L7DomainBlockMap,
		m.L7RbRateMap,
		m.L7ScratchMap,
		m.L7EventsRb,
	)
}

type L7GuardPrograms struct {
	XdpL7Guard *ebpf.Program `ebpf:"xdp_l7_guard"`
}

func (p *L7GuardPrograms) Close() error {
	return closeClosers(p.XdpL7Guard)
}

type L7GuardObjects struct {
	L7GuardPrograms
	L7GuardMaps
}

func (o *L7GuardObjects) Close() error {
	return closeClosers(&o.L7GuardPrograms, &o.L7GuardMaps)
}

func closeClosers(closers ...io.Closer) error {
	var firstErr error
	for _, c := range closers {
		if c == nil {
			continue
		}
		if err := c.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func LoadL7Guard() (*ebpf.CollectionSpec, error) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(_L7GuardBytes))
	if err != nil {
		return nil, fmt.Errorf("can't load L7Guard: %w", err)
	}
	return spec, nil
}

func LoadL7GuardObjects(obj any, opts *ebpf.CollectionOptions) error {
	spec, err := LoadL7Guard()
	if err != nil {
		return err
	}
	return spec.LoadAndAssign(obj, opts)
}
