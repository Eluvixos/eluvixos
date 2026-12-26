package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// makeProbeInterfaceNames returns unique netns and host/peer veth names so
// `ip link add ... peer name ...` never collides with physical `eth0` on hosts
// booted with `net.ifnames=0`.
func makeProbeInterfaceNames(nowNs int64) (nsName, vethHost, vethPeer string) {
	if nowNs < 0 {
		nowNs = -nowNs
	}
	suffix := nowNs % 100000
	nsName = fmt.Sprintf("axprobe-%d", nowNs%1000000)
	vethHost = fmt.Sprintf("axpv%d", suffix)
	vethPeer = fmt.Sprintf("axpp%d", suffix)
	return nsName, vethHost, vethPeer
}

// ForwardingProbeCheck captures the result of one LAN-client probe step.
type ForwardingProbeCheck struct {
	Name      string `json:"name"`
	Passed    bool   `json:"passed"`
	Detail    string `json:"detail,omitempty"`
	LatencyMs int64  `json:"latencyMs"`
}

// ForwardingProbeReport summarizes a synthetic LAN-client netns forwarding test.
type ForwardingProbeReport struct {
	Passed     bool                   `json:"passed"`
	Bridge     string                 `json:"bridge"`
	ProbeIP    string                 `json:"probeIp,omitempty"`
	Gateway    string                 `json:"gateway,omitempty"`
	DNSServer  string                 `json:"dnsServer,omitempty"`
	Error      string                 `json:"error,omitempty"`
	Checks     []ForwardingProbeCheck `json:"checks"`
	DurationMs int64                  `json:"durationMs"`
	Timestamp  string                 `json:"timestamp"`
}

// ForwardingProbeOptions configures a throwaway netns client probe attached to a bridge.
type ForwardingProbeOptions struct {
	Bridge      string
	Gateway     string
	DNSServer   string
	ExecTimeout time.Duration
}

var (
	lastForwardingProbeMu     sync.Mutex
	lastForwardingProbeReport *ForwardingProbeReport
)

// GetLastForwardingProbeReport returns the most recent cached probe report, if any.
func GetLastForwardingProbeReport() *ForwardingProbeReport {
	lastForwardingProbeMu.Lock()
	defer lastForwardingProbeMu.Unlock()
	if lastForwardingProbeReport == nil {
		return nil
	}
	cp := *lastForwardingProbeReport
	cp.Checks = append([]ForwardingProbeCheck(nil), lastForwardingProbeReport.Checks...)
	return &cp
}

func storeLastForwardingProbeReport(r ForwardingProbeReport) {
	lastForwardingProbeMu.Lock()
	defer lastForwardingProbeMu.Unlock()
	cp := r
	cp.Checks = append([]ForwardingProbeCheck(nil), r.Checks...)
	lastForwardingProbeReport = &cp
}

func stripProxyEnv(environ []string) []string {
	out := make([]string, 0, len(environ))
	for _, entry := range environ {
		key, _, _ := strings.Cut(entry, "=")
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "http_proxy", "https_proxy", "all_proxy", "no_proxy":
			continue
		}
		out = append(out, entry)
	}
	return out
}

func parseBridgeIPv4CIDR(ipAddrOutput string) (netip.Prefix, error) {
	for _, line := range strings.Split(ipAddrOutput, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) >= 2 && fields[0] == "inet" {
			pfx, err := netip.ParsePrefix(fields[1])
			if err == nil && pfx.Addr().Is4() {
				return pfx, nil
			}
		}
	}
	return netip.Prefix{}, fmt.Errorf("no IPv4 address found on bridge")
}

func pickUnusedBridgeProbeIP(bridgePfx netip.Prefix, gatewayIP string, usedIPs map[string]bool, isIPReachable func(string) bool) (netip.Addr, error) {
	if !bridgePfx.IsValid() || !bridgePfx.Addr().Is4() {
		return netip.Addr{}, fmt.Errorf("invalid IPv4 bridge prefix %q", bridgePfx.String())
	}
	b4 := bridgePfx.Masked().Addr().As4()
	hostStr := bridgePfx.Addr().String()
	for lastOctet := 254; lastOctet >= 180; lastOctet-- {
		cand := netip.AddrFrom4([4]byte{b4[0], b4[1], b4[2], byte(lastOctet)})
		if !bridgePfx.Contains(cand) {
			continue
		}
		candStr := cand.String()
		if candStr == hostStr || candStr == gatewayIP || (usedIPs != nil && usedIPs[candStr]) {
			continue
		}
		// Skip .3 (common Hosted Edge management IP) if prefix happens to overlap
		if lastOctet == 3 {
			continue
		}
		if isIPReachable != nil && isIPReachable(candStr) {
			continue
		}
		return cand, nil
	}
	return netip.Addr{}, fmt.Errorf("no free probe IP found in %s", bridgePfx.String())
}

func parseKeaDNSServer(keaConfPath, fallback string) string {
	data, err := os.ReadFile(keaConfPath)
	if err != nil {
		return fallback
	}
	var parsed struct {
		Dhcp4 struct {
			Subnet4 []struct {
				OptionData []struct {
					Name string `json:"name"`
					Data string `json:"data"`
				} `json:"option-data"`
			} `json:"subnet4"`
		} `json:"Dhcp4"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		return fallback
	}
	for _, sub := range parsed.Dhcp4.Subnet4 {
		for _, opt := range sub.OptionData {
			if opt.Name == "domain-name-servers" && strings.TrimSpace(opt.Data) != "" {
				first := strings.TrimSpace(strings.Split(opt.Data, ",")[0])
				if addr, err := netip.ParseAddr(first); err == nil && addr.Is4() {
					return addr.String()
				}
			}
		}
	}
	return fallback
}

func parseDefaultGatewayFromRoutes(routeOut string, bridge string) string {
	for _, line := range strings.Split(routeOut, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 5 && fields[0] == "default" && fields[1] == "via" && fields[3] == "dev" && fields[4] == bridge {
			if addr, err := netip.ParseAddr(fields[2]); err == nil && addr.Is4() {
				return addr.String()
			}
		}
	}
	return ""
}

// RunBridgeClientForwardingProbe creates a temporary network namespace attached via
// veth to `opts.Bridge` (default "br-lan") and runs real LAN-client ICMP, DNS, HTTP,
// and HTTPS forwarding checks through the default gateway.
func RunBridgeClientForwardingProbe(ctx context.Context, opts ForwardingProbeOptions) (report ForwardingProbeReport, err error) {
	start := time.Now()
	bridge := strings.TrimSpace(opts.Bridge)
	if bridge == "" {
		bridge = "br-lan"
	}
	report = ForwardingProbeReport{
		Bridge:    bridge,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Checks:    []ForwardingProbeCheck{},
	}
	defer func() {
		report.DurationMs = time.Since(start).Milliseconds()
		storeLastForwardingProbeReport(report)
	}()

	if !ValidNetdevName(bridge) {
		report.Error = fmt.Sprintf("invalid bridge name %q", bridge)
		return report, fmt.Errorf("%s", report.Error)
	}

	ipAddrOut, err := exec.CommandContext(ctx, "ip", "-4", "addr", "show", "dev", bridge).CombinedOutput()
	if err != nil {
		report.Error = fmt.Sprintf("failed inspecting bridge %s: %v", bridge, err)
		return report, fmt.Errorf("%s", report.Error)
	}
	bridgePfx, err := parseBridgeIPv4CIDR(string(ipAddrOut))
	if err != nil {
		report.Error = err.Error()
		return report, err
	}

	gateway := strings.TrimSpace(opts.Gateway)
	if gateway == "" {
		routeOut, _ := exec.CommandContext(ctx, "ip", "-4", "route", "show", "default").CombinedOutput()
		gateway = parseDefaultGatewayFromRoutes(string(routeOut), bridge)
	}
	if gateway == "" {
		gateway = bridgePfx.Addr().String()
	}
	report.Gateway = gateway

	dnsServer := strings.TrimSpace(opts.DNSServer)
	if dnsServer == "" {
		dnsServer = parseKeaDNSServer("/etc/kea/kea-dhcp4.conf", "1.1.1.1")
	}
	report.DNSServer = dnsServer

	// Audit 2026-12-14 (L-10): Gateway and DNSServer are interpolated
	// into `sh -c` strings below (setupScript, dns probe). Validate
	// them as literal IP addresses here and fail the probe before any
	// shell interpolation, so a crafted value can never break out of
	// the command. (In-repo callers pass only Bridge and rely on the
	// validated defaults, so this is defence in depth.)
	if _, err := netip.ParseAddr(gateway); err != nil {
		report.Error = fmt.Sprintf("invalid gateway IP %q: %v", gateway, err)
		return report, fmt.Errorf("%s", report.Error)
	}
	if _, err := netip.ParseAddr(dnsServer); err != nil {
		report.Error = fmt.Sprintf("invalid DNS server IP %q: %v", dnsServer, err)
		return report, fmt.Errorf("%s", report.Error)
	}

	usedIPs := map[string]bool{}
	neighOut, _ := exec.CommandContext(ctx, "ip", "-4", "neigh", "show", "dev", bridge).CombinedOutput()
	for _, line := range strings.Split(string(neighOut), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 {
			state := strings.ToUpper(fields[len(fields)-1])
			if state == "FAILED" || state == "INCOMPLETE" {
				continue
			}
			if a, aErr := netip.ParseAddr(fields[0]); aErr == nil {
				usedIPs[a.String()] = true
			}
		}
	}
	// Reserve typical edge management (.3) on the bridge subnet
	b4 := bridgePfx.Masked().Addr().As4()
	usedIPs[netip.AddrFrom4([4]byte{b4[0], b4[1], b4[2], 3}).String()] = true

	probeIP, err := pickUnusedBridgeProbeIP(bridgePfx, gateway, usedIPs, func(cand string) bool {
		return exec.CommandContext(ctx, "ping", "-c", "1", "-W", "1", cand).Run() == nil
	})
	if err != nil {
		report.Error = err.Error()
		return report, err
	}
	report.ProbeIP = probeIP.String()

	nowNs := time.Now().UnixNano()
	nsName, vethHost, vethNs := makeProbeInterfaceNames(nowNs)
	netnsEtcDir := filepath.Join("/etc/netns", nsName)

	cleanup := func() {
		_ = exec.Command("ip", "link", "del", vethHost).Run()
		_ = exec.Command("ip", "link", "del", vethNs).Run()
		_ = exec.Command("ip", "netns", "del", nsName).Run()
		_ = exec.Command("ip", "-4", "neigh", "del", probeIP.String(), "dev", bridge).Run()
		_ = os.RemoveAll(netnsEtcDir)
	}
	defer cleanup()

	if out, err := exec.CommandContext(ctx, "ip", "netns", "add", nsName).CombinedOutput(); err != nil {
		report.Error = fmt.Sprintf("ip netns add failed: %s (%v)", strings.TrimSpace(string(out)), err)
		return report, fmt.Errorf("%s", report.Error)
	}
	if err := os.MkdirAll(netnsEtcDir, 0755); err == nil {
		_ = os.WriteFile(filepath.Join(netnsEtcDir, "resolv.conf"), []byte(fmt.Sprintf("nameserver %s\n", dnsServer)), 0644)
	}
	if out, err := exec.CommandContext(ctx, "ip", "link", "add", vethHost, "type", "veth", "peer", "name", vethNs).CombinedOutput(); err != nil {
		report.Error = fmt.Sprintf("ip link add veth failed: %s (%v)", strings.TrimSpace(string(out)), err)
		return report, fmt.Errorf("%s", report.Error)
	}
	if out, err := exec.CommandContext(ctx, "ip", "link", "set", vethNs, "netns", nsName).CombinedOutput(); err != nil {
		report.Error = fmt.Sprintf("move veth to netns failed: %s (%v)", strings.TrimSpace(string(out)), err)
		return report, fmt.Errorf("%s", report.Error)
	}
	if out, err := exec.CommandContext(ctx, "ip", "link", "set", vethHost, "master", bridge).CombinedOutput(); err != nil {
		report.Error = fmt.Sprintf("enslave %s to %s failed: %s (%v)", vethHost, bridge, strings.TrimSpace(string(out)), err)
		return report, fmt.Errorf("%s", report.Error)
	}
	_ = exec.CommandContext(ctx, "ip", "link", "set", vethHost, "up").Run()

	probeCIDR := fmt.Sprintf("%s/%d", probeIP.String(), bridgePfx.Bits())
	setupScript := fmt.Sprintf("ip link set lo up && ip link set %s up && ip addr add %s dev %s && ip route replace default via %s dev %s",
		vethNs, probeCIDR, vethNs, gateway, vethNs)
	if out, err := exec.CommandContext(ctx, "ip", "netns", "exec", nsName, "sh", "-c", setupScript).CombinedOutput(); err != nil {
		report.Error = fmt.Sprintf("netns interface setup failed: %s (%v)", strings.TrimSpace(string(out)), err)
		return report, fmt.Errorf("%s", report.Error)
	}

	stepTimeout := opts.ExecTimeout
	if stepTimeout <= 0 {
		stepTimeout = 4 * time.Second
	}
	cleanEnv := stripProxyEnv(os.Environ())

	runInNs := func(name string, shellCmd string) ForwardingProbeCheck {
		cStart := time.Now()
		cCtx, cCancel := context.WithTimeout(ctx, stepTimeout)
		defer cCancel()
		cmd := exec.CommandContext(cCtx, "ip", "netns", "exec", nsName, "sh", "-c", shellCmd)
		cmd.Env = cleanEnv
		out, cErr := cmd.CombinedOutput()
		detail := strings.TrimSpace(string(out))
		if len(detail) > 220 {
			detail = detail[:220]
		}
		if cErr != nil && detail == "" {
			detail = cErr.Error()
		}
		return ForwardingProbeCheck{
			Name:      name,
			Passed:    cErr == nil,
			Detail:    detail,
			LatencyMs: time.Since(cStart).Milliseconds(),
		}
	}

	dnsCmd := fmt.Sprintf(`if command -v dig >/dev/null 2>&1; then dig +short +time=2 example.com @%s | grep -E '[0-9]+\.[0-9]+'; else python3 -c "import socket,struct; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(2); s.sendto(b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01',('%s',53)); d,_=s.recvfrom(512); assert len(d)>=12 and (d[3]&0x0f)==0 and struct.unpack('!H',d[6:8])[0]>=1; print('dns_ok')"; fi`, dnsServer, dnsServer)

	checks := []ForwardingProbeCheck{
		runInNs("gateway_lan", fmt.Sprintf("ping -c 2 -i 0.2 -W 1 %s >/dev/null && echo gw_ok", gateway)),
		runInNs("icmp", "(ping -c 1 -W 1 1.1.1.1 >/dev/null || ping -c 1 -W 1 8.8.8.8 >/dev/null) && echo ok"),
		runInNs("dns", dnsCmd),
		runInNs("http", "curl -4 -fsS --max-time 4 http://example.com | head -c 128 | grep -qiE 'html|example' && echo http_ok"),
		runInNs("https", "curl -4 -fsSI --max-time 4 --cacert /etc/ssl/certs/ca-certificates.crt https://cloudflare.com | head -n 1"),
	}
	report.Checks = checks
	byName := map[string]bool{}
	allPass := true
	for _, c := range checks {
		byName[c.Name] = c.Passed
		if !c.Passed {
			allPass = false
		}
	}
	// Do not fail a working router when end-to-end LAN gateway + DNS + HTTP + HTTPS all
	// succeed and only upstream public ICMP echo is rate-limited/filtered by the ISP.
	if !allPass && byName["gateway_lan"] && byName["dns"] && byName["http"] && byName["https"] {
		allPass = true
	}
	report.Passed = allPass
	if !allPass {
		return report, fmt.Errorf("one or more forwarding probe checks failed on %s", bridge)
	}
	return report, nil
}

// IsUpstreamISPOutageOnly returns true when the local LAN bridge -> Hosted Edge UKI gateway
// check ("gateway_lan") succeeded, while external internet checks failed purely because the
// UKI subordinate currently has no upstream WAN IPv4 lease or no WAN default route (e.g. ISP
// modem unplugged). This prevents rolling back valid local LAN/firewall changes during an ISP outage.
func IsUpstreamISPOutageOnly(rep ForwardingProbeReport, sub SubordinateActionResult) bool {
	if rep.Passed {
		return false
	}
	gwLanPassed := false
	for _, c := range rep.Checks {
		if c.Name == "gateway_lan" && c.Passed {
			gwLanPassed = true
			break
		}
	}
	if !gwLanPassed || !sub.Connected || sub.Diagnostics == nil {
		return false
	}
	hasWan, okWan := sub.Diagnostics["hasWanIpv4"].(bool)
	hasDef, okDef := sub.Diagnostics["hasDefaultRoute"].(bool)
	nftAct, _ := sub.Diagnostics["nftActive"].(bool)
	ipFwd, _ := sub.Diagnostics["ipv4Forwarding"].(bool)
	if !nftAct || !ipFwd {
		return false
	}
	if (okWan && !hasWan) || (okDef && !hasDef) {
		return true
	}
	return false
}
