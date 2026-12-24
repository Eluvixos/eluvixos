package ebpf

import (
	"encoding/binary"
	"testing"
	"unsafe"

	"github.com/cilium/ebpf"
)

func TestRustL7GuardStructLayouts(t *testing.T) {
	if got := unsafe.Sizeof(L7GuardCfg{}); got != 16 {
		t.Fatalf("L7GuardCfg size=%d, want 16", got)
	}
	if got := unsafe.Sizeof(L7GuardStats{}); got != 104 {
		t.Fatalf("L7GuardStats size=%d, want 104", got)
	}
	if got := unsafe.Sizeof(L7GuardDomainVal{}); got != 32 {
		t.Fatalf("L7GuardDomainVal size=%d, want 32", got)
	}
	if got := unsafe.Sizeof(L7GuardEvent{}); got != 112 {
		t.Fatalf("L7GuardEvent size=%d, want 112", got)
	}
}

func TestRustL7GuardBytecodeAndMaps(t *testing.T) {
	assertSpec := func(source string, spec *ebpf.CollectionSpec) {
		progSpec, ok := spec.Programs[L7GuardProgXdp]
		if !ok {
			t.Fatalf("%s: missing expected program %q", source, L7GuardProgXdp)
		}
		if progSpec == nil || len(progSpec.Instructions) == 0 {
			t.Fatalf("%s: program %q has 0 instructions", source, L7GuardProgXdp)
		}
		if progSpec.Type != ebpf.XDP {
			t.Fatalf("%s: program %q type=%v, want XDP", source, L7GuardProgXdp, progSpec.Type)
		}

		wantMaps := map[string]struct {
			typ       ebpf.MapType
			keySize   uint32
			valueSize uint32
		}{
			L7GuardMapCfg:         {ebpf.Array, 4, 16},
			L7GuardMapStats:       {ebpf.PerCPUArray, 4, 104},
			L7GuardMapDomainBlock: {ebpf.Hash, 64, 32},
			L7GuardMapRbRate:      {ebpf.PerCPUArray, 4, 16},
			L7GuardMapScratch:     {ebpf.PerCPUArray, 4, 64},
			L7GuardMapEventsRb:    {ebpf.RingBuf, 0, 0},
		}
		for name, want := range wantMaps {
			ms, ok := spec.Maps[name]
			if !ok {
				t.Fatalf("%s: missing expected map %q", source, name)
			}
			if ms.Type != want.typ || ms.KeySize != want.keySize || ms.ValueSize != want.valueSize {
				t.Errorf("%s: map %q got type=%v key=%d val=%d, want type=%v key=%d val=%d",
					source, name, ms.Type, ms.KeySize, ms.ValueSize, want.typ, want.keySize, want.valueSize)
			}
		}
	}

	fileSpec, err := ebpf.LoadCollectionSpec("l7guard_bpfel.o")
	if err != nil {
		t.Fatalf("ebpf.LoadCollectionSpec(l7guard_bpfel.o) failed: %v", err)
	}
	assertSpec("l7guard_bpfel.o", fileSpec)

	embeddedSpec, err := LoadL7Guard()
	if err != nil {
		t.Fatalf("LoadL7Guard() failed: %v", err)
	}
	assertSpec("embedded LoadL7Guard()", embeddedSpec)
}

func buildTestDnsPacket(qname string, qtype uint16) []byte {
	var labels []byte
	start := 0
	for i := 0; i <= len(qname); i++ {
		if i == len(qname) || qname[i] == '.' {
			seg := qname[start:i]
			if len(seg) > 0 {
				labels = append(labels, byte(len(seg)))
				labels = append(labels, seg...)
			}
			start = i + 1
		}
	}
	labels = append(labels, 0)

	udpPayloadLen := 12 + len(labels) + 4
	udpLen := 8 + udpPayloadLen
	ipTotal := 20 + udpLen
	pkt := make([]byte, 14+ipTotal)
	binary.BigEndian.PutUint16(pkt[12:14], 0x0800)
	ip := pkt[14:34]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipTotal))
	ip[8] = 64
	ip[9] = 17
	copy(ip[12:16], []byte{192, 0, 2, 10})
	copy(ip[16:20], []byte{1, 1, 1, 1})

	udp := pkt[34:42]
	binary.BigEndian.PutUint16(udp[0:2], 54321)
	binary.BigEndian.PutUint16(udp[2:4], 53)
	binary.BigEndian.PutUint16(udp[4:6], uint16(udpLen))

	dns := pkt[42:]
	binary.BigEndian.PutUint16(dns[0:2], 0x1337)
	binary.BigEndian.PutUint16(dns[2:4], 0x0100) // Standard query
	binary.BigEndian.PutUint16(dns[4:6], 1)      // QDCOUNT = 1
	copy(dns[12:], labels)
	binary.BigEndian.PutUint16(dns[12+len(labels):12+len(labels)+2], qtype)
	binary.BigEndian.PutUint16(dns[12+len(labels)+2:12+len(labels)+4], 1) // IN
	return pkt
}

func buildTestTlsClientHelloPacket(sni string) []byte {
	sniBytes := []byte(sni)
	extSniLen := 5 + len(sniBytes)
	extBlockLen := 4 + extSniLen
	hsBodyLen := 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + extBlockLen
	recLen := 4 + hsBodyLen
	tcpLen := 20
	ipTotal := 20 + tcpLen + 5 + recLen
	pkt := make([]byte, 14+ipTotal)
	binary.BigEndian.PutUint16(pkt[12:14], 0x0800)

	ip := pkt[14:34]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipTotal))
	ip[8] = 64
	ip[9] = 6
	copy(ip[12:16], []byte{192, 0, 2, 11})
	copy(ip[16:20], []byte{198, 51, 100, 44})

	tcp := pkt[34:54]
	binary.BigEndian.PutUint16(tcp[0:2], 49152)
	binary.BigEndian.PutUint16(tcp[2:4], 443)
	tcp[12] = 5 << 4
	tcp[13] = 0x18

	tls := pkt[54:]
	tls[0] = 0x16
	tls[1] = 0x03
	tls[2] = 0x01
	binary.BigEndian.PutUint16(tls[3:5], uint16(recLen))
	tls[5] = 0x01
	tls[8] = byte(hsBodyLen)
	tls[9] = 0x03
	tls[10] = 0x03
	off := 5 + 4 + 2 + 32
	tls[off] = 0 // session_id_len = 0
	off++
	binary.BigEndian.PutUint16(tls[off:off+2], 2) // cipher_suites_len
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
	return pkt
}

func TestRustL7Guard_ProgTestRun_DnsTlsQuicAndBlocks(t *testing.T) {
	var objs L7GuardObjects
	if err := LoadL7GuardObjects(&objs, nil); err != nil {
		skipIfBpfUnprivileged(t, err)
	}
	defer objs.Close()

	cfg := L7GuardCfg{
		Initialized:     1,
		Enabled:         1,
		BlockDnsAny:     1,
		BlockDnsTunnel:  1,
		EmitEvents:      1,
		DnsMaxLabelLen:  44,
		DnsEntropyMin:   20,
		MaxEventsPerSec: 64,
	}
	if err := objs.L7CfgMap.Put(uint32(0), cfg); err != nil {
		t.Fatalf("L7CfgMap.Put failed: %v", err)
	}

	var domKey L7GuardDomainKey
	copy(domKey.Domain[:], "c2.evil-beacon.example")
	if err := objs.L7DomainBlockMap.Put(domKey, L7GuardDomainVal{Active: 1, ReasonCode: 103}); err != nil {
		t.Fatalf("L7DomainBlockMap.Put failed: %v", err)
	}

	if ret, _, err := objs.XdpL7Guard.Test(buildTestDnsPacket("axonwall.com", 1)); err != nil || ret != 2 {
		t.Fatalf("clean DNS A: ret=%d err=%v, want ret=2 (XDP_PASS)", ret, err)
	}
	if ret, _, err := objs.XdpL7Guard.Test(buildTestDnsPacket("isc.org", 255)); err != nil || ret != 1 {
		t.Fatalf("DNS ANY: ret=%d err=%v, want ret=1 (XDP_DROP)", ret, err)
	}
	if ret, _, err := objs.XdpL7Guard.Test(buildTestDnsPacket("C2.EVIL-BEACON.EXAMPLE", 16)); err != nil || ret != 1 {
		t.Fatalf("blocked DNS domain: ret=%d err=%v, want ret=1 (XDP_DROP)", ret, err)
	}
	if ret, _, err := objs.XdpL7Guard.Test(buildTestDnsPacket("0123456789abcdef0123456789abcdef0123456789abcdef.exfil.example", 16)); err != nil || ret != 1 {
		t.Fatalf("DNS tunnel: ret=%d err=%v, want ret=1 (XDP_DROP)", ret, err)
	}
	if ret, _, err := objs.XdpL7Guard.Test(buildTestTlsClientHelloPacket("axonwall.com")); err != nil || ret != 2 {
		t.Fatalf("clean TLS SNI: ret=%d err=%v, want ret=2 (XDP_PASS)", ret, err)
	}
	if ret, _, err := objs.XdpL7Guard.Test(buildTestTlsClientHelloPacket("C2.EVIL-BEACON.EXAMPLE")); err != nil || ret != 1 {
		t.Fatalf("blocked TLS SNI: ret=%d err=%v, want ret=1 (XDP_DROP)", ret, err)
	}
}
