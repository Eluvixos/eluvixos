package engine

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

const lookingGlassTimeout = 15 * time.Second
const lookingGlassMaxOutputBytes = 512 * 1024

var (
	lgHostnameRe      = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$`)
	lgAsPathRe        = regexp.MustCompile(`^[0-9_^$*()|+?.\[\]-]{1,64}$`)
	lgCommunityRe     = regexp.MustCompile(`^(?:[0-9]{1,5}:[0-9]{1,5}|no-export|no-advertise|local-AS|graceful-shutdown)$`)
	lgCgnatPrefix     = netip.MustParsePrefix("100.64.0.0/10")
	lgBenchmarkPrefix = netip.MustParsePrefix("198.18.0.0/15")
)

type limitedOutputWriter struct {
	mu       sync.Mutex
	buf      []byte
	max      int
	exceeded bool
	onExceed func()
}

func (w *limitedOutputWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.buf) < w.max {
		remain := w.max - len(w.buf)
		if len(p) > remain {
			w.buf = append(w.buf, p[:remain]...)
			w.exceeded = true
			if w.onExceed != nil {
				w.onExceed()
			}
		} else {
			w.buf = append(w.buf, p...)
		}
	} else if len(p) > 0 && !w.exceeded {
		w.exceeded = true
		if w.onExceed != nil {
			w.onExceed()
		}
	}
	return len(p), nil
}

// LookingGlassRequest defines a read-only BGP Looking Glass or diagnostic probe query.
type LookingGlassRequest struct {
	Query        string `json:"query"`
	Family       string `json:"family,omitempty"`
	Target       string `json:"target,omitempty"`
	NeighborView string `json:"neighborView,omitempty"`
	JsonOutput   bool   `json:"jsonOutput,omitempty"`
	PublicOrigin bool   `json:"publicOrigin,omitempty"`
}

// LookingGlassResponse holds the output and timing metadata of a Looking Glass query.
type LookingGlassResponse struct {
	OK         bool   `json:"ok"`
	Query      string `json:"query"`
	Family     string `json:"family"`
	Target     string `json:"target,omitempty"`
	Output     string `json:"output"`
	DurationMs int64  `json:"durationMs"`
	Error      string `json:"error,omitempty"`
}

func normalizeLookingGlassFamily(raw string) (string, error) {
	f := strings.ToLower(strings.TrimSpace(raw))
	if f == "" {
		return "ipv4", nil
	}
	if f != "ipv4" && f != "ipv6" {
		return "", fmt.Errorf("invalid address family %q: must be ipv4 or ipv6", raw)
	}
	return f, nil
}

func hasControlOrSpace(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c == 0x7f {
			return true
		}
	}
	return false
}

func rejectZoneOr4In6(a netip.Addr) error {
	if a.Zone() != "" || a.Is4In6() {
		return fmt.Errorf("IPv6 zone IDs and IPv4-mapped IPv6 addresses are not permitted")
	}
	return nil
}

func isDisallowedPublicProbeAddr(a netip.Addr) bool {
	if a.Zone() != "" || a.Is4In6() {
		return true
	}
	a = a.Unmap()
	if !a.IsValid() || a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() ||
		a.IsLinkLocalMulticast() || a.IsMulticast() || a.IsUnspecified() || !a.IsGlobalUnicast() {
		return true
	}
	if a.Is4() && (lgCgnatPrefix.Contains(a) || lgBenchmarkPrefix.Contains(a)) {
		return true
	}
	if ifAddrs, err := net.InterfaceAddrs(); err == nil {
		for _, ia := range ifAddrs {
			var pfx netip.Prefix
			if ipNet, ok := ia.(*net.IPNet); ok {
				if addr, ok := netip.AddrFromSlice(ipNet.IP); ok {
					ones, _ := ipNet.Mask.Size()
					pfx = netip.PrefixFrom(addr.Unmap(), ones)
				}
			}
			if pfx.IsValid() && pfx.Bits() > 0 && pfx.Contains(a) {
				return true
			}
		}
	}
	return false
}

func validateLookingGlassPrefixOrIP(raw, family string) (string, error) {
	t := strings.TrimSpace(raw)
	if t == "" || strings.HasPrefix(t, "-") || hasControlOrSpace(t) {
		return "", fmt.Errorf("invalid IP or prefix target")
	}
	if p, err := netip.ParsePrefix(t); err == nil {
		if err := rejectZoneOr4In6(p.Addr()); err != nil {
			return "", err
		}
		if family == "ipv4" && !p.Addr().Is4() {
			return "", fmt.Errorf("prefix %q is not IPv4", t)
		}
		if family == "ipv6" && !p.Addr().Is6() {
			return "", fmt.Errorf("prefix %q is not IPv6", t)
		}
		return p.String(), nil
	}
	if a, err := netip.ParseAddr(t); err == nil {
		if err := rejectZoneOr4In6(a); err != nil {
			return "", err
		}
		if family == "ipv4" && !a.Is4() {
			return "", fmt.Errorf("address %q is not IPv4", t)
		}
		if family == "ipv6" && !a.Is6() {
			return "", fmt.Errorf("address %q is not IPv6", t)
		}
		return a.String(), nil
	}
	return "", fmt.Errorf("invalid IP address or CIDR prefix %q", raw)
}

func validateLookingGlassIP(raw, family string) (string, error) {
	t := strings.TrimSpace(raw)
	if t == "" || strings.HasPrefix(t, "-") || hasControlOrSpace(t) {
		return "", fmt.Errorf("invalid neighbor IP address")
	}
	a, err := netip.ParseAddr(t)
	if err != nil {
		return "", fmt.Errorf("invalid neighbor IP address %q", raw)
	}
	if err := rejectZoneOr4In6(a); err != nil {
		return "", err
	}
	if family == "ipv4" && !a.Is4() {
		return "", fmt.Errorf("neighbor IP %q is not IPv4", t)
	}
	if family == "ipv6" && !a.Is6() {
		return "", fmt.Errorf("neighbor IP %q is not IPv6", t)
	}
	return a.String(), nil
}

func validateLookingGlassProbeTarget(raw, family string, publicOrigin bool) (string, error) {
	t := strings.TrimSpace(raw)
	if t == "" || len(t) > 253 || strings.HasPrefix(t, "-") || hasControlOrSpace(t) {
		return "", fmt.Errorf("invalid probe target %q", raw)
	}
	if a, err := netip.ParseAddr(t); err == nil {
		if err := rejectZoneOr4In6(a); err != nil {
			return "", err
		}
		if family == "ipv4" && !a.Is4() {
			return "", fmt.Errorf("target %q is not an IPv4 address", t)
		}
		if family == "ipv6" && !a.Is6() {
			return "", fmt.Errorf("target %q is not an IPv6 address", t)
		}
		if publicOrigin && isDisallowedPublicProbeAddr(a) {
			return "", fmt.Errorf("probe target %q is in a restricted internal/private range", a.String())
		}
		return a.String(), nil
	}
	if lgHostnameRe.MatchString(t) {
		if !publicOrigin {
			return t, nil
		}
		lower := strings.ToLower(t)
		if !strings.Contains(lower, ".") ||
			lower == "localhost" ||
			strings.HasSuffix(lower, ".localhost") ||
			strings.HasSuffix(lower, ".local") ||
			strings.HasSuffix(lower, ".internal") ||
			strings.HasSuffix(lower, ".lan") ||
			strings.HasSuffix(lower, ".home") ||
			strings.HasSuffix(lower, ".home.arpa") {
			return "", fmt.Errorf("internal hostnames are not permitted on public Looking Glass")
		}
		network := "ip4"
		if family == "ipv6" {
			network = "ip6"
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		addrs, err := net.DefaultResolver.LookupNetIP(ctx, network, t)
		if err != nil || len(addrs) == 0 {
			return "", fmt.Errorf("could not resolve public %s address for %q", family, t)
		}
		for _, a := range addrs {
			if isDisallowedPublicProbeAddr(a) {
				return "", fmt.Errorf("resolved address for %q is in a restricted internal/private range", t)
			}
		}
		return addrs[0].Unmap().String(), nil
	}
	return "", fmt.Errorf("invalid probe target %q: must be a valid IP or hostname", raw)
}

func validateLookingGlassAsPath(raw string) (string, error) {
	t := strings.TrimSpace(raw)
	if t == "" || !lgAsPathRe.MatchString(t) {
		return "", fmt.Errorf("invalid AS-path regex %q", raw)
	}
	// Reject consecutive or nested quantifiers that trigger catastrophic backtracking in FRR bgpd.
	parenDepth := 0
	groupHadQuantifier := make([]bool, 1, 8)
	prevQuantifiableQuantified := false
	for i := 0; i < len(t); i++ {
		ch := t[i]
		switch ch {
		case '(':
			parenDepth++
			groupHadQuantifier = append(groupHadQuantifier, false)
			prevQuantifiableQuantified = false
		case ')':
			if parenDepth == 0 {
				return "", fmt.Errorf("unbalanced parentheses in AS-path regex %q", raw)
			}
			hadInnerQ := groupHadQuantifier[parenDepth]
			groupHadQuantifier = groupHadQuantifier[:parenDepth]
			parenDepth--
			prevQuantifiableQuantified = hadInnerQ
		case '*', '+', '?':
			if i == 0 || t[i-1] == '(' || t[i-1] == '|' || prevQuantifiableQuantified {
				return "", fmt.Errorf("nested or redundant quantifiers are not permitted in AS-path regex")
			}
			groupHadQuantifier[parenDepth] = true
			prevQuantifiableQuantified = true
		case '|':
			prevQuantifiableQuantified = false
		default:
			prevQuantifiableQuantified = false
		}
	}
	if parenDepth != 0 {
		return "", fmt.Errorf("unbalanced parentheses in AS-path regex %q", raw)
	}
	return t, nil
}

func validateLookingGlassCommunity(raw string) (string, error) {
	t := strings.TrimSpace(raw)
	if t == "" || !lgCommunityRe.MatchString(t) {
		return "", fmt.Errorf("invalid BGP community %q", raw)
	}
	return t, nil
}

// BuildLookingGlassCommand validates input strictly and builds an argv-only command without shell interpolation.
func BuildLookingGlassCommand(req LookingGlassRequest) (string, []string, error) {
	query := strings.ToLower(strings.TrimSpace(req.Query))
	family, err := normalizeLookingGlassFamily(req.Family)
	if err != nil {
		return "", nil, err
	}
	jsonSuffix := ""
	if req.JsonOutput {
		jsonSuffix = " json"
	}

	switch query {
	case "bgp_summary":
		return "vtysh", []string{"-c", fmt.Sprintf("show bgp %s unicast summary%s", family, jsonSuffix)}, nil

	case "bgp_prefix":
		target, err := validateLookingGlassPrefixOrIP(req.Target, family)
		if err != nil {
			return "", nil, err
		}
		return "vtysh", []string{"-c", fmt.Sprintf("show bgp %s unicast %s%s", family, target, jsonSuffix)}, nil

	case "bgp_as_path":
		regex, err := validateLookingGlassAsPath(req.Target)
		if err != nil {
			return "", nil, err
		}
		return "vtysh", []string{"-c", fmt.Sprintf("show bgp %s unicast regexp %s", family, regex)}, nil

	case "bgp_community":
		comm, err := validateLookingGlassCommunity(req.Target)
		if err != nil {
			return "", nil, err
		}
		return "vtysh", []string{"-c", fmt.Sprintf("show bgp %s unicast community %s", family, comm)}, nil

	case "bgp_neighbor":
		ip, err := validateLookingGlassIP(req.Target, family)
		if err != nil {
			return "", nil, err
		}
		view := strings.ToLower(strings.TrimSpace(req.NeighborView))
		if view == "" {
			view = "routes"
		}
		switch view {
		case "routes", "advertised-routes", "received-routes":
		default:
			return "", nil, fmt.Errorf("invalid neighbor view %q: must be routes, advertised-routes, or received-routes", req.NeighborView)
		}
		return "vtysh", []string{"-c", fmt.Sprintf("show bgp %s unicast neighbors %s %s", family, ip, view)}, nil

	case "rpki_status":
		return "vtysh", []string{"-c", "show rpki cache-connection", "-c", "show rpki prefix-table"}, nil

	case "ping":
		target, err := validateLookingGlassProbeTarget(req.Target, family, req.PublicOrigin)
		if err != nil {
			return "", nil, err
		}
		flag := "-4"
		if family == "ipv6" {
			flag = "-6"
		}
		return "ping", []string{"-n", "-c", "4", "-W", "2", flag, "--", target}, nil

	case "traceroute":
		target, err := validateLookingGlassProbeTarget(req.Target, family, req.PublicOrigin)
		if err != nil {
			return "", nil, err
		}
		flag := "-4"
		if family == "ipv6" {
			flag = "-6"
		}
		return "traceroute", []string{"-n", "-m", "20", "-w", "2", flag, "--", target}, nil

	case "mtr":
		target, err := validateLookingGlassProbeTarget(req.Target, family, req.PublicOrigin)
		if err != nil {
			return "", nil, err
		}
		flag := "-4"
		if family == "ipv6" {
			flag = "-6"
		}
		return "mtr", []string{"-n", "-r", "-c", "5", flag, "--", target}, nil

	default:
		return "", nil, fmt.Errorf("unsupported looking glass query %q", req.Query)
	}
}

// RunLookingGlassQuery executes a validated read-only Looking Glass command with a 15s timeout.
func RunLookingGlassQuery(ctx context.Context, req LookingGlassRequest) LookingGlassResponse {
	start := time.Now()
	family, _ := normalizeLookingGlassFamily(req.Family)
	resp := LookingGlassResponse{
		Query:  strings.ToLower(strings.TrimSpace(req.Query)),
		Family: family,
		Target: strings.TrimSpace(req.Target),
	}

	bin, args, err := BuildLookingGlassCommand(req)
	if err != nil {
		resp.DurationMs = time.Since(start).Milliseconds()
		resp.Error = err.Error()
		return resp
	}

	qCtx, cancel := context.WithTimeout(ctx, lookingGlassTimeout)
	defer cancel()

	cmd := exec.CommandContext(qCtx, bin, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	cmd.WaitDelay = 2 * time.Second

	outWriter := &limitedOutputWriter{
		max: lookingGlassMaxOutputBytes + 1,
		onExceed: func() {
			cancel()
		},
	}
	cmd.Stdout = outWriter
	cmd.Stderr = outWriter

	runErr := cmd.Run()
	outWriter.mu.Lock()
	rawOut := append([]byte(nil), outWriter.buf...)
	truncated := outWriter.exceeded || len(rawOut) > lookingGlassMaxOutputBytes
	outWriter.mu.Unlock()
	if truncated {
		if len(rawOut) > lookingGlassMaxOutputBytes {
			rawOut = rawOut[:lookingGlassMaxOutputBytes]
		}
		rawOut = append(rawOut, []byte("\n... [output truncated at 512 KiB] ...")...)
	}

	resp.Output = strings.TrimRight(string(rawOut), "\r\n")
	resp.DurationMs = time.Since(start).Milliseconds()

	if truncated {
		resp.OK = true
		return resp
	}
	if runErr != nil {
		if qCtx.Err() == context.DeadlineExceeded {
			resp.Error = fmt.Sprintf("%s timed out after %s", bin, lookingGlassTimeout)
		} else {
			resp.Error = runErr.Error()
		}
		return resp
	}

	resp.OK = true
	return resp
}
