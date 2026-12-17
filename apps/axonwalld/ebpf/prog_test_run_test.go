package ebpf

import (
	"encoding/binary"
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func ipv4ToLittleEndianUint32(ip [4]byte) uint32 {
	return uint32(ip[0]) | uint32(ip[1])<<8 | uint32(ip[2])<<16 | uint32(ip[3])<<24
}

func htons16(v uint16) uint16 {
	return (v << 8) | (v >> 8)
}

func buildEthIPv4TCPSyn(srcIP, dstIP [4]byte, srcPort, dstPort uint16, fragOff uint16, optLen int, payloadLen int) []byte {
	tcpLen := 20 + optLen
	ipTotalLen := 20 + tcpLen + payloadLen
	pkt := make([]byte, 14+ipTotalLen)

	// Ethernet header (14B)
	pkt[0], pkt[5] = 0x02, 0x01
	pkt[6], pkt[11] = 0x02, 0x02
	binary.BigEndian.PutUint16(pkt[12:14], 0x0800)

	// IPv4 header (20B)
	ip := pkt[14 : 14+20]
	ip[0] = 0x45 // v4, ihl=5
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipTotalLen))
	binary.BigEndian.PutUint16(ip[4:6], 0x1234)
	binary.BigEndian.PutUint16(ip[6:8], fragOff)
	ip[8] = 64
	ip[9] = 6 // IPPROTO_TCP
	copy(ip[12:16], srcIP[:])
	copy(ip[16:20], dstIP[:])

	// TCP header (20B + optLen)
	tcp := pkt[34 : 34+tcpLen]
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], 0x01020304)
	tcp[12] = uint8((tcpLen/4)<<4) & 0xF0
	tcp[13] = 0x02 // SYN
	binary.BigEndian.PutUint16(tcp[14:16], 29200)

	// Place MSS=1460 + WScale=7 at the tail of options (checks >32B truncation bugs)
	if optLen >= 8 {
		opts := tcp[20 : 20+optLen]
		tail := optLen - 7
		for i := 0; i < tail; i++ {
			opts[i] = 0x01 // NOP
		}
		// MSS = 1460 (0x05B4)
		opts[tail] = 2
		opts[tail+1] = 4
		opts[tail+2] = 0x05
		opts[tail+3] = 0xB4
		// WScale = 7
		opts[tail+4] = 3
		opts[tail+5] = 3
		opts[tail+6] = 7
	}

	for i := 34 + tcpLen; i < len(pkt); i++ {
		pkt[i] = 'A'
	}
	return pkt
}

func buildEthIPv4NonInitialFrag(srcIP, dstIP [4]byte, proto uint8, fragOff uint16, fakeSrcPort, fakeDstPort uint16, fakeTcpFlags uint8) []byte {
	pkt := make([]byte, 14+20+20)
	binary.BigEndian.PutUint16(pkt[12:14], 0x0800)

	ip := pkt[14:34]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], 40)
	binary.BigEndian.PutUint16(ip[6:8], fragOff)
	ip[8] = 64
	ip[9] = proto
	copy(ip[12:16], srcIP[:])
	copy(ip[16:20], dstIP[:])

	l4 := pkt[34:54]
	binary.BigEndian.PutUint16(l4[0:2], fakeSrcPort)
	binary.BigEndian.PutUint16(l4[2:4], fakeDstPort)
	l4[12] = 5 << 4
	l4[13] = fakeTcpFlags
	return pkt
}

func buildEthIPv6ExtTCP(srcIP, dstIP [16]byte, srcPort, dstPort uint16, extHdr uint8, fragOff uint16, tcpFlags uint8) []byte {
	extLen := 0
	switch extHdr {
	case 44: // NEXTHDR_FRAGMENT
		extLen = 8
	case 51: // NEXTHDR_AUTH (hdrlen=1 -> (1+2)*4 = 12 bytes)
		extLen = 12
	}
	payloadLen := extLen + 20
	pkt := make([]byte, 14+40+payloadLen)
	binary.BigEndian.PutUint16(pkt[12:14], 0x86DD)

	ip6 := pkt[14:54]
	ip6[0] = 0x60
	binary.BigEndian.PutUint16(ip6[4:6], uint16(payloadLen))
	if extHdr != 0 {
		ip6[6] = extHdr
	} else {
		ip6[6] = 6
	}
	ip6[7] = 64
	copy(ip6[8:24], srcIP[:])
	copy(ip6[24:40], dstIP[:])

	l4Start := 54 + extLen
	if extHdr == 44 {
		frag := pkt[54:62]
		frag[0] = 6 // TCP
		frag[1] = 0
		binary.BigEndian.PutUint16(frag[2:4], fragOff)
		binary.BigEndian.PutUint32(frag[4:8], 0xABCDEF01)
	} else if extHdr == 51 {
		ah := pkt[54:66]
		ah[0] = 6 // TCP
		ah[1] = 1 // (1 + 2) * 4 = 12 bytes
	}

	tcp := pkt[l4Start : l4Start+20]
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	tcp[12] = 5 << 4
	tcp[13] = tcpFlags
	return pkt
}

func skipIfBpfUnprivileged(t *testing.T, err error) {
	t.Helper()
	if os.Geteuid() != 0 || errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.ENOSYS) {
		t.Skipf("BPF_PROG_TEST_RUN requires CAP_BPF/root (euid=%d): %v", os.Geteuid(), err)
	}
	t.Fatalf("eBPF load failed unexpectedly: %v", err)
}

func TestPacketFixturesWireOffsets(t *testing.T) {
	src4 := [4]byte{10, 99, 0, 10}
	dst4 := [4]byte{198, 51, 100, 20}
	for _, optLen := range []int{0, 20, 32, 36, 40} {
		pkt := buildEthIPv4TCPSyn(src4, dst4, uint16(40000+optLen), 443, 0x4000, optLen, 16)
		if wantLen := 14 + 20 + 20 + optLen + 16; len(pkt) != wantLen {
			t.Fatalf("optLen=%d: pkt len=%d, want %d", optLen, len(pkt), wantLen)
		}
		if doff := pkt[14+20+12] >> 4; int(doff)*4 != 20+optLen {
			t.Fatalf("optLen=%d: tcp doff=%d bytes, want %d", optLen, int(doff)*4, 20+optLen)
		}
		if optLen >= 8 {
			tail := 14 + 20 + 20 + optLen - 7
			if pkt[tail] != 2 || pkt[tail+2] != 0x05 || pkt[tail+3] != 0xB4 || pkt[tail+4] != 3 || pkt[tail+6] != 7 {
				t.Fatalf("optLen=%d: unexpected MSS/WScale tail bytes %x", optLen, pkt[tail:tail+7])
			}
		}
	}

	frag4 := buildEthIPv4NonInitialFrag(src4, dst4, 6, 0x00B9, 44444, 2323, 0x02)
	if binary.BigEndian.Uint16(frag4[14+6:14+8])&0x1FFF == 0 {
		t.Fatal("IPv4 non-initial fragment fixture must have non-zero offset")
	}

	var src6, dst6 [16]byte
	copy(src6[:], []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})
	copy(dst6[:], []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2})

	init6 := buildEthIPv6ExtTCP(src6, dst6, 51001, 443, 44, 0x0001, 0x02)
	if binary.BigEndian.Uint16(init6[56:58])&0xFFF8 != 0 {
		t.Fatal("IPv6 initial fragment (M=1, off=0) must mask to 0 with 0xFFF8")
	}
	trail6 := buildEthIPv6ExtTCP(src6, dst6, 51002, 444, 44, 0xE000, 0x06)
	if binary.BigEndian.Uint16(trail6[56:58])&0xFFF8 == 0 {
		t.Fatal("IPv6 trailing fragment 0xE000 must be non-zero under 0xFFF8")
	}
	ah6 := buildEthIPv6ExtTCP(src6, dst6, 51003, 8443, 51, 0, 0x02)
	if ah6[54+1] != 1 || binary.BigEndian.Uint16(ah6[54+12:54+14]) != 51003 {
		t.Fatal("IPv6 AH (hdrlen=1 -> 12B) L4 offset mismatch")
	}
}

func TestFlowTracker_ProgTestRun_FragmentsAndAuthHdr(t *testing.T) {
	var objs FlowTrackerObjects
	if err := LoadFlowTrackerObjects(&objs, nil); err != nil {
		skipIfBpfUnprivileged(t, err)
	}
	defer objs.Close()

	src4 := [4]byte{198, 51, 100, 55}
	dst4 := [4]byte{192, 0, 2, 10}
	frag4 := buildEthIPv4NonInitialFrag(src4, dst4, 6, 0x00B9, 44444, 2323, 0x02)
	ret, _, err := objs.XdpFlowTracker.Test(frag4)
	if err != nil {
		t.Fatalf("XdpFlowTracker.Test(frag4): %v", err)
	}
	if ret != 2 { // XDP_PASS
		t.Fatalf("frag4 ret=%d, want 2 (XDP_PASS)", ret)
	}

	// Verify L3 bytes were counted without L4 port/flag spoofing
	key4 := FlowTrackerFlowKey{
		SrcIp:          ipv4ToLittleEndianUint32(src4),
		DstIp:          ipv4ToLittleEndianUint32(dst4),
		Protocol:       6,
		IngressIfindex: 1,
	}
	var val4 FlowTrackerFlowVal
	if err := objs.FlowMap.Lookup(&key4, &val4); err != nil {
		// IngressIfindex may vary under bpf_prog_test_run; iterate fallback check
		it := objs.FlowMap.Iterate()
		var k FlowTrackerFlowKey
		var v FlowTrackerFlowVal
		found := false
		for it.Next(&k, &v) {
			if k.SrcIp == key4.SrcIp && k.DstIp == key4.DstIp {
				val4 = v
				key4 = k
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("frag4 flow not recorded in flow_map: %v", err)
		}
	}
	if key4.SrcPort != 0 || key4.DstPort != 0 || val4.SynPackets != 0 {
		t.Fatalf("non-initial IPv4 fragment spoofed L4 state: key=%+v val=%+v", key4, val4)
	}

	// IPv6 tests: initial M=1 (off=0), trailing 0xE000, and NEXTHDR_AUTH
	var src6, dst6 [16]byte
	copy(src6[:], []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11})
	copy(dst6[:], []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x22})

	for _, tc := range []struct {
		name      string
		extHdr    uint8
		fragOff   uint16
		srcPort   uint16
		dstPort   uint16
		wantPorts bool
	}{
		{"ipv6_init_frag_m1", 44, 0x0001, 51001, 443, true},
		{"ipv6_trailing_frag_0xe000", 44, 0xE000, 51002, 444, false},
		{"ipv6_auth_hdr", 51, 0, 51003, 8443, true},
	} {
		pkt := buildEthIPv6ExtTCP(src6, dst6, tc.srcPort, tc.dstPort, tc.extHdr, tc.fragOff, 0x02)
		if _, _, err := objs.XdpFlowTracker.Test(pkt); err != nil {
			t.Fatalf("%s XdpFlowTracker.Test: %v", tc.name, err)
		}
	}

	it6 := objs.Flow6Map.Iterate()
	var k6 FlowTrackerFlow6Key
	var v6 FlowTrackerFlowVal
	seenInit := false
	seenTrail := false
	seenAH := false
	for it6.Next(&k6, &v6) {
		if k6.SrcIp6 != src6 || k6.DstIp6 != dst6 {
			continue
		}
		if k6.SrcPort == htons16(51001) && k6.DstPort == htons16(443) && v6.SynPackets >= 1 {
			seenInit = true
		}
		if k6.SrcPort == 0 && k6.DstPort == 0 && v6.SynPackets == 0 {
			seenTrail = true
		}
		if k6.SrcPort == htons16(51003) && k6.DstPort == htons16(8443) && v6.SynPackets >= 1 {
			seenAH = true
		}
		if k6.SrcPort == htons16(51002) || k6.DstPort == htons16(444) {
			t.Fatalf("IPv6 trailing fragment 0xE000 parsed fake L4 ports: %+v", k6)
		}
	}
	if !seenInit || !seenTrail || !seenAH {
		t.Fatalf("missing expected IPv6 flow records: init=%v trail=%v ah=%v", seenInit, seenTrail, seenAH)
	}
}

func TestThreatHarvester_ProgTestRun_TcpOptionsFragmentsAndCgroup(t *testing.T) {
	var objs ThreatHarvesterObjects
	if err := LoadThreatHarvesterObjects(&objs, nil); err != nil {
		skipIfBpfUnprivileged(t, err)
	}
	defer objs.Close()

	zero := uint32(0)
	rtCfg := ThreatHarvesterHarvesterRuntimeCfg{
		Enabled:             1,
		FirehoseMode:        1,
		MaxFlowPayloadBytes: 4096,
		BenignSampleMod:     1,
	}
	if err := objs.HarvesterCfgMap.Put(&zero, &rtCfg); err != nil {
		t.Fatalf("HarvesterCfgMap.Put: %v", err)
	}
	darkPort := uint16(2323)
	one8 := uint8(1)
	if err := objs.HarvesterDarkPorts.Put(&darkPort, &one8); err != nil {
		t.Fatalf("HarvesterDarkPorts.Put: %v", err)
	}

	src4 := [4]byte{10, 99, 0, 10}
	dst4 := [4]byte{198, 51, 100, 20}

	// 1. Verify TCP options 0, 20, 32, 36, 40 bytes preserve MSS=1460 & WScale=7 without 32..39 truncation
	for _, optLen := range []int{0, 20, 32, 36, 40} {
		srcPort := uint16(40000 + optLen)
		pkt := buildEthIPv4TCPSyn(src4, dst4, srcPort, 443, 0x4000, optLen, 16)
		if _, _, err := objs.TcHarvesterEgress.Test(pkt); err != nil {
			t.Fatalf("TcHarvesterEgress.Test(optLen=%d): %v", optLen, err)
		}
		fkey := ThreatHarvesterHarvesterFlowKey{
			SrcV4:   ipv4ToLittleEndianUint32(src4),
			DstV4:   ipv4ToLittleEndianUint32(dst4),
			SrcPort: srcPort,
			DstPort: 443,
			Proto:   6,
			Family:  4,
		}
		var fval ThreatHarvesterHarvesterFlowVal
		if err := objs.HarvesterFlowState.Lookup(&fkey, &fval); err != nil {
			t.Fatalf("optLen=%d Lookup failed: %v", optLen, err)
		}
		if optLen == 0 {
			if fval.Ja4tMss != 0 {
				t.Fatalf("optLen=0: expected Ja4tMss=0, got %d", fval.Ja4tMss)
			}
		} else if fval.Ja4tMss != 1460 || fval.Ja4tWscale != 7 {
			t.Fatalf("optLen=%d: got Ja4tMss=%d Ja4tWscale=%d, want 1460 / 7", optLen, fval.Ja4tMss, fval.Ja4tWscale)
		}
	}

	// 2. Non-initial IPv4 fragment carrying fake dark-port 2323 SYN must not trigger watchlist
	fragSrc := [4]byte{203, 0, 113, 99}
	frag4 := buildEthIPv4NonInitialFrag(fragSrc, dst4, 6, 0x00B9, 44444, 2323, 0x02)
	if _, _, err := objs.TcHarvesterIngress.Test(frag4); err != nil {
		t.Fatalf("TcHarvesterIngress.Test(frag4): %v", err)
	}
	fragSrcU := ipv4ToLittleEndianUint32(fragSrc)
	var watch ThreatHarvesterHarvesterWatchEntry
	if err := objs.HarvesterWatchlistV4.Lookup(&fragSrcU, &watch); err == nil {
		t.Fatalf("non-initial IPv4 fragment erroneously triggered dark-port watchlist entry: %+v", watch)
	}

	// 3. Pre-populated egress cgroup correlation backfills TC ingress flow metadata (skb->sk == NULL)
	egKey := ThreatHarvesterHarvesterFlowKey{
		SrcV4:   ipv4ToLittleEndianUint32(src4),
		DstV4:   ipv4ToLittleEndianUint32(dst4),
		SrcPort: 50001,
		DstPort: 443,
		Proto:   6,
		Family:  4,
	}
	sockMeta := ThreatHarvesterHarvesterSockMeta{
		CgroupId:     0xCAFEBABE1234,
		SocketCookie: 0x99887766,
	}
	if err := objs.HarvesterSockCgroup.Put(&egKey, &sockMeta); err != nil {
		t.Fatalf("HarvesterSockCgroup.Put: %v", err)
	}
	inPkt := buildEthIPv4TCPSyn(dst4, src4, 443, 50001, 0x4000, 0, 16)
	if _, _, err := objs.TcHarvesterIngress.Test(inPkt); err != nil {
		t.Fatalf("TcHarvesterIngress.Test(cgroup correlation): %v", err)
	}
	inKey := ThreatHarvesterHarvesterFlowKey{
		SrcV4:   ipv4ToLittleEndianUint32(dst4),
		DstV4:   ipv4ToLittleEndianUint32(src4),
		SrcPort: 443,
		DstPort: 50001,
		Proto:   6,
		Family:  4,
	}
	var inVal ThreatHarvesterHarvesterFlowVal
	if err := objs.HarvesterFlowState.Lookup(&inKey, &inVal); err != nil {
		t.Fatalf("inbound Lookup failed: %v", err)
	}
	if inVal.CgroupId != 0xCAFEBABE1234 || inVal.SocketCookie != 0x99887766 {
		t.Fatalf("ingress cgroup correlation failed: got cgroup=0x%x cookie=0x%x", inVal.CgroupId, inVal.SocketCookie)
	}
}

// JA4T inputs come from the client SYN only, with option-kind
// order; a SYN-ACK must not stamp the server's fingerprint onto
// the flow. (Skips unprivileged, like the other prog tests.)
func TestThreatHarvester_ProgTestRun_Ja4tSynOnly(t *testing.T) {
	var objs ThreatHarvesterObjects
	if err := LoadThreatHarvesterObjects(&objs, nil); err != nil {
		skipIfBpfUnprivileged(t, err)
	}
	defer objs.Close()

	zero := uint32(0)
	rtCfg := ThreatHarvesterHarvesterRuntimeCfg{
		Enabled:             1,
		MaxFlowPayloadBytes: 4096,
		BenignSampleMod:     1,
	}
	if err := objs.HarvesterCfgMap.Put(&zero, &rtCfg); err != nil {
		t.Fatalf("HarvesterCfgMap.Put: %v", err)
	}
	src4 := [4]byte{10, 99, 0, 11}
	dst4 := [4]byte{198, 51, 100, 21}

	// Client SYN with 20 option bytes: 13 NOPs, MSS, WScale.
	syn := buildEthIPv4TCPSyn(src4, dst4, 41000, 443, 0x4000, 20, 0)
	if _, _, err := objs.TcHarvesterEgress.Test(syn); err != nil {
		t.Fatalf("TcHarvesterEgress.Test(syn): %v", err)
	}
	fkey := ThreatHarvesterHarvesterFlowKey{
		SrcV4: ipv4ToLittleEndianUint32(src4), DstV4: ipv4ToLittleEndianUint32(dst4),
		SrcPort: 41000, DstPort: 443, Proto: 6, Family: 4,
	}
	var fval ThreatHarvesterHarvesterFlowVal
	if err := objs.HarvesterFlowState.Lookup(&fkey, &fval); err != nil {
		t.Fatalf("Lookup syn flow: %v", err)
	}
	// SYN_SEEN|MSS_PRESENT|WSCALE_PRESENT = 0b111.
	if fval.Ja4tFlags != 0x7 || fval.Ja4tWindow != 29200 || fval.Ja4tMss != 1460 || fval.Ja4tWscale != 7 {
		t.Fatalf("JA4T state flags=%#x win=%d mss=%d ws=%d", fval.Ja4tFlags, fval.Ja4tWindow, fval.Ja4tMss, fval.Ja4tWscale)
	}
	if fval.Ja4tOptionsLen != 15 || fval.Ja4tOptions[13] != 2 || fval.Ja4tOptions[14] != 3 {
		t.Fatalf("JA4T options len=%d opts=%v", fval.Ja4tOptionsLen, fval.Ja4tOptions[:fval.Ja4tOptionsLen])
	}

	// SYN-ACK on a fresh tuple: no JA4T state at all.
	synAck := buildEthIPv4TCPSyn(dst4, src4, 443, 41001, 0x4000, 20, 0)
	synAck[34+13] = 0x12 // SYN+ACK
	if _, _, err := objs.TcHarvesterIngress.Test(synAck); err != nil {
		t.Fatalf("TcHarvesterIngress.Test(syn-ack): %v", err)
	}
	rkey := ThreatHarvesterHarvesterFlowKey{
		SrcV4: ipv4ToLittleEndianUint32(dst4), DstV4: ipv4ToLittleEndianUint32(src4),
		SrcPort: 443, DstPort: 41001, Proto: 6, Family: 4,
	}
	var rval ThreatHarvesterHarvesterFlowVal
	if err := objs.HarvesterFlowState.Lookup(&rkey, &rval); err != nil {
		t.Fatalf("Lookup syn-ack flow: %v", err)
	}
	if rval.Ja4tFlags != 0 || rval.Ja4tWindow != 0 || rval.Ja4tOptionsLen != 0 {
		t.Fatalf("SYN-ACK must not set JA4T: flags=%#x win=%d optsLen=%d",
			rval.Ja4tFlags, rval.Ja4tWindow, rval.Ja4tOptionsLen)
	}
}
