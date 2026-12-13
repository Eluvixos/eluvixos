package engine

import (
	"bytes"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	vrrpProtoNumber = 112
	vrrpMcastAddrV4 = "224.0.0.18"
	vrrpVersion2    = 2
	vrrpTypeAdvert  = 1
	vrrpAuthNone    = 0
	vrrpAuthPass    = 1
)

// EdgeVrrpSpec configures RFC 3768 VRRPv2 election on an Edge NGFW UKI interface.
type EdgeVrrpSpec struct {
	Enabled      bool     `json:"enabled"`
	VRID         int      `json:"vrid"`
	Interface    string   `json:"interface"`
	Priority     int      `json:"priority"`
	NoPreempt    bool     `json:"nopreempt,omitempty"`
	AdvertIntSec int      `json:"advertIntSec,omitempty"`
	AuthPassword string   `json:"authPassword,omitempty"`
	VirtualIPs   []string `json:"virtualIps"`
}

// ParsedVrrpPacket represents a validated VRRPv2 advertisement payload.
type ParsedVrrpPacket struct {
	Version   uint8
	Type      uint8
	VRID      uint8
	Priority  uint8
	CountIPv4 uint8
	AuthType  uint8
	AdvertInt uint8
	Checksum  uint16
	VIPs      []net.IP
	AuthData  [8]byte
}

func vrrpChecksum(pkt []byte) uint16 {
	var sum uint32
	n := len(pkt)
	for i := 0; i+1 < n; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(pkt[i : i+2]))
	}
	if n%2 == 1 {
		sum += uint32(pkt[n-1]) << 8
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func encodeVrrpAuthPass(pass string) [8]byte {
	var out [8]byte
	trimmed := strings.TrimSpace(pass)
	copy(out[:], []byte(trimmed))
	return out
}

// BuildVrrpV2Packet constructs a wire-format RFC 3768 / keepalived-compatible VRRPv2 advertisement.
func BuildVrrpV2Packet(vrid, priority, advertInt uint8, authPass string, vips []net.IP) ([]byte, error) {
	if vrid == 0 {
		return nil, errors.New("vrid must be 1..255")
	}
	if advertInt == 0 {
		advertInt = 1
	}
	var ipv4s []net.IP
	for _, ip := range vips {
		if ip4 := ip.To4(); ip4 != nil {
			ipv4s = append(ipv4s, ip4)
		}
	}
	if len(ipv4s) == 0 || len(ipv4s) > 255 {
		return nil, fmt.Errorf("vrrp requires 1..255 IPv4 VIPs, got %d", len(ipv4s))
	}

	pktLen := 8 + len(ipv4s)*4 + 8
	pkt := make([]byte, pktLen)
	pkt[0] = (vrrpVersion2 << 4) | vrrpTypeAdvert
	pkt[1] = vrid
	pkt[2] = priority
	pkt[3] = uint8(len(ipv4s))
	if strings.TrimSpace(authPass) != "" {
		pkt[4] = vrrpAuthPass
	} else {
		pkt[4] = vrrpAuthNone
	}
	pkt[5] = advertInt
	for i, ip4 := range ipv4s {
		copy(pkt[8+i*4:8+(i+1)*4], ip4)
	}
	if pkt[4] == vrrpAuthPass {
		authBytes := encodeVrrpAuthPass(authPass)
		copy(pkt[8+len(ipv4s)*4:], authBytes[:])
	}
	csum := vrrpChecksum(pkt)
	binary.BigEndian.PutUint16(pkt[6:8], csum)
	return pkt, nil
}

// ParseVrrpV2Packet validates and decodes a raw VRRPv2 payload (without the IPv4 header).
func ParseVrrpV2Packet(pkt []byte) (*ParsedVrrpPacket, error) {
	if len(pkt) < 20 {
		return nil, fmt.Errorf("vrrp packet too short: %d bytes", len(pkt))
	}
	ver := pkt[0] >> 4
	typ := pkt[0] & 0x0f
	if ver != vrrpVersion2 {
		return nil, fmt.Errorf("unsupported vrrp version %d", ver)
	}
	if typ != vrrpTypeAdvert {
		return nil, fmt.Errorf("unsupported vrrp type %d", typ)
	}
	vrid := pkt[1]
	if vrid == 0 {
		return nil, errors.New("invalid vrid 0")
	}
	cnt := pkt[3]
	expectedLen := 8 + int(cnt)*4 + 8
	if cnt == 0 || len(pkt) < expectedLen {
		return nil, fmt.Errorf("invalid vrrp length %d for count %d", len(pkt), cnt)
	}
	frame := pkt[:expectedLen]
	if vrrpChecksum(frame) != 0 {
		return nil, errors.New("vrrp checksum mismatch")
	}
	out := &ParsedVrrpPacket{
		Version:   ver,
		Type:      typ,
		VRID:      vrid,
		Priority:  pkt[2],
		CountIPv4: cnt,
		AuthType:  pkt[4],
		AdvertInt: pkt[5],
		Checksum:  binary.BigEndian.Uint16(pkt[6:8]),
		VIPs:      make([]net.IP, 0, cnt),
	}
	for i := 0; i < int(cnt); i++ {
		ip4 := net.IPv4(frame[8+i*4], frame[8+i*4+1], frame[8+i*4+2], frame[8+i*4+3])
		out.VIPs = append(out.VIPs, ip4)
	}
	copy(out.AuthData[:], frame[8+int(cnt)*4:expectedLen])
	return out, nil
}

func vrrpAuthMatches(parsed *ParsedVrrpPacket, expectedPass string) bool {
	trimmed := strings.TrimSpace(expectedPass)
	if trimmed == "" {
		return parsed.AuthType == vrrpAuthNone
	}
	if parsed.AuthType != vrrpAuthPass {
		return false
	}
	expected := encodeVrrpAuthPass(trimmed)
	return subtle.ConstantTimeCompare(parsed.AuthData[:], expected[:]) == 1
}

func stripIPv4Header(raw []byte) (srcIP net.IP, ttl uint8, payload []byte, err error) {
	if len(raw) < 20 {
		return nil, 0, nil, errors.New("short ipv4 packet")
	}
	if raw[0]>>4 != 4 {
		return nil, 0, nil, errors.New("not ipv4")
	}
	ihl := int(raw[0]&0x0f) * 4
	if ihl < 20 || len(raw) < ihl {
		return nil, 0, nil, fmt.Errorf("invalid ipv4 header length %d", ihl)
	}
	src := make(net.IP, 4)
	copy(src, raw[12:16])
	return src, raw[8], raw[ihl:], nil
}

func vrrpSpecEqual(a, b EdgeVrrpSpec) bool {
	if a.Enabled != b.Enabled || a.VRID != b.VRID || a.Interface != b.Interface ||
		a.Priority != b.Priority || a.NoPreempt != b.NoPreempt ||
		a.AdvertIntSec != b.AdvertIntSec || a.AuthPassword != b.AuthPassword ||
		len(a.VirtualIPs) != len(b.VirtualIPs) {
		return false
	}
	for i := range a.VirtualIPs {
		if a.VirtualIPs[i] != b.VirtualIPs[i] {
			return false
		}
	}
	return true
}

// EdgeVrrpEngine runs a single-instance RFC 3768 VRRPv2 state machine over raw IPPROTO_VRRP sockets.
type EdgeVrrpEngine struct {
	mu       sync.RWMutex
	running  bool
	spec     EdgeVrrpSpec
	state    string // "DISABLED" | "BACKUP" | "MASTER"
	masterIP string
	stopCh   chan struct{}
	doneCh   chan struct{}
}

func NewEdgeVrrpEngine() *EdgeVrrpEngine {
	return &EdgeVrrpEngine{
		state: "DISABLED",
	}
}

func (e *EdgeVrrpEngine) Status() (state string, masterIP string) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.state == "" {
		return "DISABLED", ""
	}
	return e.state, e.masterIP
}

func (e *EdgeVrrpEngine) Stop() {
	e.mu.Lock()
	if !e.running {
		e.state = "DISABLED"
		e.masterIP = ""
		e.mu.Unlock()
		return
	}
	stopCh := e.stopCh
	doneCh := e.doneCh
	e.running = false
	e.mu.Unlock()

	close(stopCh)
	if doneCh != nil {
		<-doneCh
	}
	e.mu.Lock()
	e.state = "DISABLED"
	e.masterIP = ""
	e.mu.Unlock()
}

func (e *EdgeVrrpEngine) Apply(netEngine *EdgeNetworkEngine, spec EdgeVrrpSpec) error {
	spec.Interface = strings.TrimSpace(spec.Interface)
	if spec.Interface == "" {
		spec.Interface = "eth1"
	}
	if spec.AdvertIntSec <= 0 {
		spec.AdvertIntSec = 1
	} else if spec.AdvertIntSec > 10 {
		spec.AdvertIntSec = 10
	}
	if !spec.Enabled {
		e.Stop()
		if netEngine != nil {
			for _, vip := range spec.VirtualIPs {
				if strings.TrimSpace(vip) != "" {
					_ = netEngine.RemoveAddress(spec.Interface, vip)
				}
			}
		}
		return nil
	}
	if spec.VRID < 1 || spec.VRID > 255 {
		return fmt.Errorf("invalid VRRP VRID %d (must be 1..255)", spec.VRID)
	}
	if spec.Priority < 1 || spec.Priority > 254 {
		return fmt.Errorf("invalid VRRP priority %d (must be 1..254)", spec.Priority)
	}
	if len(spec.VirtualIPs) == 0 {
		return errors.New("VRRP enabled with empty virtualIps")
	}
	var vipIPs []net.IP
	for _, vipCIDR := range spec.VirtualIPs {
		ip, _, err := net.ParseCIDR(strings.TrimSpace(vipCIDR))
		if err != nil || ip.To4() == nil {
			return fmt.Errorf("invalid IPv4 CIDR VIP %q", vipCIDR)
		}
		vipIPs = append(vipIPs, ip.To4())
	}

	e.mu.RLock()
	alreadySame := e.running && vrrpSpecEqual(e.spec, spec)
	e.mu.RUnlock()
	if alreadySame {
		return nil
	}

	e.Stop()

	// Fail closed on startup: remove floating VIPs before joining election.
	if netEngine != nil {
		for _, vipCIDR := range spec.VirtualIPs {
			_ = netEngine.RemoveAddress(spec.Interface, vipCIDR)
		}
	}

	fd, primaryIP, err := openVrrpSocket(spec.Interface)
	if err != nil {
		return fmt.Errorf("vrrp socket setup on %s failed: %w", spec.Interface, err)
	}

	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	e.mu.Lock()
	e.running = true
	e.spec = spec
	e.state = "BACKUP"
	e.masterIP = ""
	e.stopCh = stopCh
	e.doneCh = doneCh
	e.mu.Unlock()

	go e.runLoop(fd, netEngine, spec, vipIPs, primaryIP, stopCh, doneCh)
	return nil
}

type ipMreqn struct {
	Multiaddr [4]byte
	Address   [4]byte
	Ifindex   int32
}

func openVrrpSocket(dev string) (int, net.IP, error) {
	iface, err := net.InterfaceByName(dev)
	if err != nil {
		return -1, nil, err
	}
	_, primaryIP := currentInterfaceGlobalIPv4(dev)
	if primaryIP == nil {
		primaryIP = net.IPv4zero
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, vrrpProtoNumber)
	if err != nil {
		return -1, nil, err
	}
	cleanup := func(e error) (int, net.IP, error) {
		_ = syscall.Close(fd)
		return -1, nil, e
	}

	if err := syscall.SetsockoptString(fd, syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, dev); err != nil {
		return cleanup(fmt.Errorf("SO_BINDTODEVICE %s: %w", dev, err))
	}
	if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_MULTICAST_TTL, 255); err != nil {
		return cleanup(fmt.Errorf("IP_MULTICAST_TTL: %w", err))
	}
	if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_MULTICAST_LOOP, 0); err != nil {
		return cleanup(fmt.Errorf("IP_MULTICAST_LOOP: %w", err))
	}

	mreq := ipMreqn{
		Multiaddr: [4]byte{224, 0, 0, 18},
		Ifindex:   int32(iface.Index),
	}
	if err := setsockoptMreqn(fd, syscall.IP_MULTICAST_IF, &mreq); err != nil {
		return cleanup(fmt.Errorf("IP_MULTICAST_IF: %w", err))
	}
	if err := setsockoptMreqn(fd, syscall.IP_ADD_MEMBERSHIP, &mreq); err != nil {
		return cleanup(fmt.Errorf("IP_ADD_MEMBERSHIP 224.0.0.18: %w", err))
	}
	return fd, primaryIP.To4(), nil
}

func setsockoptMreqn(fd int, opt int, mreq *ipMreqn) error {
	_, _, errno := syscall.Syscall6(
		syscall.SYS_SETSOCKOPT,
		uintptr(fd),
		uintptr(syscall.IPPROTO_IP),
		uintptr(opt),
		uintptr(unsafe.Pointer(mreq)),
		uintptr(unsafe.Sizeof(*mreq)),
		0,
	)
	if errno != 0 {
		return errno
	}
	return nil
}

func comparePeerGreater(peerPrio uint8, peerIP net.IP, myPrio uint8, myIP net.IP) bool {
	if peerPrio > myPrio {
		return true
	}
	if peerPrio < myPrio {
		return false
	}
	return bytes.Compare(peerIP.To4(), myIP.To4()) > 0
}

func (e *EdgeVrrpEngine) runLoop(
	fd int,
	netEngine *EdgeNetworkEngine,
	spec EdgeVrrpSpec,
	vipIPs []net.IP,
	primaryIP net.IP,
	stopCh <-chan struct{},
	doneCh chan<- struct{},
) {
	defer close(doneCh)
	defer syscall.Close(fd)

	mcastSockaddr := &syscall.SockaddrInet4{
		Addr: [4]byte{224, 0, 0, 18},
	}

	advertPkt, err := BuildVrrpV2Packet(uint8(spec.VRID), uint8(spec.Priority), uint8(spec.AdvertIntSec), spec.AuthPassword, vipIPs)
	if err != nil {
		slog.Error("VRRP failed building advertisement packet", "error", err)
		return
	}
	releasePkt, _ := BuildVrrpV2Packet(uint8(spec.VRID), 0, uint8(spec.AdvertIntSec), spec.AuthPassword, vipIPs)

	type rxMsg struct {
		srcIP net.IP
		pkt   *ParsedVrrpPacket
	}
	rxCh := make(chan rxMsg, 32)
	go func() {
		buf := make([]byte, 2048)
		for {
			_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Sec: 1})
			n, _, rErr := syscall.Recvfrom(fd, buf, 0)
			if rErr != nil {
				select {
				case <-stopCh:
					return
				default:
				}
				if errors.Is(rErr, syscall.EAGAIN) || errors.Is(rErr, syscall.EWOULDBLOCK) || errors.Is(rErr, syscall.EINTR) {
					continue
				}
				return
			}
			srcIP, ttl, vrrpPayload, pErr := stripIPv4Header(buf[:n])
			if pErr != nil || ttl != 255 {
				continue
			}
			if primaryIP != nil && srcIP.Equal(primaryIP) {
				continue
			}
			parsed, pErr := ParseVrrpV2Packet(vrrpPayload)
			if pErr != nil || parsed.VRID != uint8(spec.VRID) {
				continue
			}
			if !vrrpAuthMatches(parsed, spec.AuthPassword) {
				continue
			}
			select {
			case rxCh <- rxMsg{srcIP: srcIP, pkt: parsed}:
			default:
			}
		}
	}()

	skew := time.Duration(256-spec.Priority) * time.Second / 256
	masterDownDur := time.Duration(3*spec.AdvertIntSec)*time.Second + skew
	advertDur := time.Duration(spec.AdvertIntSec) * time.Second

	isMaster := false
	hasSeenMaster := false
	masterDownTimer := time.NewTimer(masterDownDur)
	advertTicker := time.NewTicker(advertDur)
	garpTicker := time.NewTicker(60 * time.Second)
	defer masterDownTimer.Stop()
	defer advertTicker.Stop()
	defer garpTicker.Stop()

	resetTimer := func(t *time.Timer, d time.Duration) {
		if !t.Stop() {
			select {
			case <-t.C:
			default:
			}
		}
		t.Reset(d)
	}

	becomeMaster := func() {
		if isMaster {
			return
		}
		slog.Info("VRRP transitioning to MASTER", "interface", spec.Interface, "vrid", spec.VRID, "priority", spec.Priority, "vips", spec.VirtualIPs)
		for _, vipCIDR := range spec.VirtualIPs {
			if aErr := addInterfaceAddressNetlink(spec.Interface, vipCIDR); aErr != nil {
				slog.Error("VRRP failed to assign VIP", "interface", spec.Interface, "vip", vipCIDR, "error", aErr)
			}
		}
		isMaster = true
		e.mu.Lock()
		e.state = "MASTER"
		if primaryIP != nil {
			e.masterIP = primaryIP.String()
		}
		e.mu.Unlock()

		_ = syscall.Sendto(fd, advertPkt, 0, mcastSockaddr)
		for round := 0; round < 3; round++ {
			for _, vipIP := range vipIPs {
				_ = SendGratuitousARP(spec.Interface, vipIP)
			}
			if round < 2 {
				time.Sleep(150 * time.Millisecond)
			}
		}
	}

	becomeBackup := func(peerSrc string) {
		if isMaster {
			slog.Info("VRRP yielding to higher-priority peer (BACKUP)", "interface", spec.Interface, "vrid", spec.VRID, "master", peerSrc)
			if netEngine != nil {
				for _, vipCIDR := range spec.VirtualIPs {
					if rErr := netEngine.RemoveAddress(spec.Interface, vipCIDR); rErr != nil {
						slog.Warn("VRRP failed removing VIP on demotion", "interface", spec.Interface, "vip", vipCIDR, "error", rErr)
					}
				}
			}
		}
		isMaster = false
		hasSeenMaster = true
		e.mu.Lock()
		e.state = "BACKUP"
		e.masterIP = peerSrc
		e.mu.Unlock()
		resetTimer(masterDownTimer, masterDownDur)
	}

	for {
		select {
		case <-stopCh:
			if isMaster {
				if len(releasePkt) > 0 {
					_ = syscall.Sendto(fd, releasePkt, 0, mcastSockaddr)
				}
				if netEngine != nil {
					for _, vipCIDR := range spec.VirtualIPs {
						_ = netEngine.RemoveAddress(spec.Interface, vipCIDR)
					}
				}
			}
			return

		case rx := <-rxCh:
			if rx.pkt.Priority == 0 {
				if !isMaster {
					resetTimer(masterDownTimer, skew)
				}
				continue
			}
			peerHigher := comparePeerGreater(rx.pkt.Priority, rx.srcIP, uint8(spec.Priority), primaryIP)
			if isMaster {
				if peerHigher {
					becomeBackup(rx.srcIP.String())
				} else {
					_ = syscall.Sendto(fd, advertPkt, 0, mcastSockaddr)
				}
			} else {
				if peerHigher || (spec.NoPreempt && hasSeenMaster) {
					becomeBackup(rx.srcIP.String())
				}
			}

		case <-masterDownTimer.C:
			if !isMaster {
				becomeMaster()
			}

		case <-advertTicker.C:
			if isMaster {
				_ = syscall.Sendto(fd, advertPkt, 0, mcastSockaddr)
			}

		case <-garpTicker.C:
			if isMaster {
				for _, vipIP := range vipIPs {
					_ = SendGratuitousARP(spec.Interface, vipIP)
				}
			}
		}
	}
}
