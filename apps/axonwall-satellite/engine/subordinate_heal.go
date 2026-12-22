package engine

import (
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// EdgeInterfaceDiag summarizes the live kernel state of one network interface on the UKI.
type EdgeInterfaceDiag struct {
	Device  string   `json:"device"`
	Up      bool     `json:"up"`
	Running bool     `json:"running"`
	MTU     int      `json:"mtu"`
	MAC     string   `json:"mac,omitempty"`
	IPv4    []string `json:"ipv4,omitempty"`
	IPv6    []string `json:"ipv6,omitempty"`
}

// EdgeRouteDiag summarizes one IPv4 kernel route entry from /proc/net/route.
type EdgeRouteDiag struct {
	Destination string `json:"destination"`
	Gateway     string `json:"gateway"`
	Device      string `json:"device"`
}

// EdgeDiagnosticReport is returned over the mTLS control channel in response to
// DIAGNOSE_EDGE or REPAIR_EDGE so the Axonwall Host can inspect and verify its UKI subordinate.
type EdgeDiagnosticReport struct {
	Timestamp       int64               `json:"timestamp"`
	Hostname        string              `json:"hostname,omitempty"`
	Pid1Mode        bool                `json:"pid1Mode"`
	HaRole          string              `json:"haRole"`
	IPv4Forwarding  bool                `json:"ipv4Forwarding"`
	IPv6Forwarding  bool                `json:"ipv6Forwarding"`
	NftActive       bool                `json:"nftActive"`
	NftConfirmed    bool                `json:"nftConfirmed"`
	NftScriptBytes  int                 `json:"nftScriptBytes"`
	HasWanIPv4      bool                `json:"hasWanIpv4"`
	HasLanIPv4      bool                `json:"hasLanIpv4"`
	HasDefaultRoute bool                `json:"hasDefaultRoute"`
	DefaultGateway  string              `json:"defaultGateway,omitempty"`
	ActiveUkiSlot   string              `json:"activeUkiSlot,omitempty"`
	PendingEspSlot  string              `json:"pendingEspSlot,omitempty"`
	EspDevice       string              `json:"espDevice,omitempty"`
	Interfaces      []EdgeInterfaceDiag `json:"interfaces,omitempty"`
	Routes                 []EdgeRouteDiag     `json:"routes,omitempty"`
	HarvesterSupported     bool                `json:"harvesterSupported"`
	HarvesterActive        bool                `json:"harvesterActive"`
	HarvesterError         string              `json:"harvesterError,omitempty"`
	HarvesterEventsShipped uint64              `json:"harvesterEventsShipped,omitempty"`
	HarvesterEventsDropped uint64              `json:"harvesterEventsDropped,omitempty"`
	Healthy                bool                `json:"healthy"`
	Issues                 []string            `json:"issues,omitempty"`
}

// EdgeRepairPayload instructs the UKI subordinate to deterministically repair its
// forwarding dataplane, interfaces, WAN DHCPv4 lease, routes, and nftables ruleset.
type EdgeRepairPayload struct {
	NftScript      string              `json:"nftScript,omitempty"`
	ConfirmNft     bool                `json:"confirmNft,omitempty"`
	ForceWanDhcp   bool                `json:"forceWanDhcp,omitempty"`
	WanDevice      string              `json:"wanDevice,omitempty"`
	LanDevice      string              `json:"lanDevice,omitempty"`
	Interfaces     []EdgeInterfaceSpec `json:"interfaces,omitempty"`
	Routes         []EdgeRouteSpec     `json:"routes,omitempty"`
	RoutesToDelete []EdgeRouteSpec     `json:"routesToDelete,omitempty"`
}

// ParseProcNetRoutes parses Linux /proc/net/route hex entries into EdgeRouteDiag records.
func ParseProcNetRoutes(raw string) []EdgeRouteDiag {
	lines := strings.Split(raw, "\n")
	var out []EdgeRouteDiag
	for idx, line := range lines {
		if idx == 0 {
			continue // header
		}
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 8 {
			continue
		}
		iface := fields[0]
		dstIP, ok1 := parseProcHexIPv4(fields[1])
		gwIP, ok2 := parseProcHexIPv4(fields[2])
		flagsVal, fErr := strconv.ParseUint(fields[3], 16, 32)
		maskIP, ok3 := parseProcHexIPv4(fields[7])
		if !ok1 || !ok2 || !ok3 || fErr != nil {
			continue
		}
		// RTF_UP = 0x0001
		if flagsVal&0x0001 == 0 {
			continue
		}
		ones, _ := net.IPMask(maskIP.To4()).Size()
		destStr := fmt.Sprintf("%s/%d", dstIP.String(), ones)
		if dstIP.Equal(net.IPv4zero) && ones == 0 {
			destStr = "default"
		}
		out = append(out, EdgeRouteDiag{
			Destination: destStr,
			Gateway:     gwIP.String(),
			Device:      iface,
		})
	}
	return out
}

func parseProcHexIPv4(hexStr string) (net.IP, bool) {
	if len(hexStr) != 8 {
		return nil, false
	}
	b, err := hex.DecodeString(hexStr)
	if err != nil || len(b) != 4 {
		return nil, false
	}
	// /proc/net/route stores IPv4 addresses in host (little-endian on x86/arm64) byte order.
	return net.IPv4(b[3], b[2], b[1], b[0]), true
}

// HasActiveIPv4AndDefaultRoute reports whether `dev` currently holds a non-loopback,
// non-link-local IPv4 address AND an active default route in /proc/net/route.
func HasActiveIPv4AndDefaultRoute(dev string, procNetRoutePath string) bool {
	if strings.TrimSpace(dev) == "" {
		return false
	}
	if procNetRoutePath == "" {
		procNetRoutePath = "/proc/net/route"
	}
	iface, err := net.InterfaceByName(dev)
	if err != nil || iface.Flags&net.FlagUp == 0 {
		return false
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return false
	}
	hasGlobalV4 := false
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet.IP == nil {
			continue
		}
		ip4 := ipNet.IP.To4()
		if ip4 == nil || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() || ip4.IsUnspecified() {
			continue
		}
		hasGlobalV4 = true
		break
	}
	if !hasGlobalV4 {
		return false
	}
	rawRoutes, err := os.ReadFile(procNetRoutePath)
	if err != nil {
		return false
	}
	for _, r := range ParseProcNetRoutes(string(rawRoutes)) {
		if r.Destination == "default" && r.Device == dev && r.Gateway != "" && r.Gateway != "0.0.0.0" {
			return true
		}
	}
	return false
}

func readSysctlBool(path string) bool {
	b, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(b)) == "1"
}

// CollectEdgeDiagnostics gathers a live health snapshot of the UKI subordinate's
// kernel interfaces, routes, forwarding sysctls, nftables engine, HA role, and ESP slot.
func CollectEdgeDiagnostics(nftEngine *NftablesEngine, haEngine *EdgeHAEngine, wanDev, lanDev string) EdgeDiagnosticReport {
	if strings.TrimSpace(wanDev) == "" {
		wanDev = "eth0"
	}
	if strings.TrimSpace(lanDev) == "" {
		lanDev = "eth1"
	}
	hostname, _ := os.Hostname()
	haRole := "active"
	if haEngine != nil {
		haRole = haEngine.Role()
	}

	var nftActive, nftConfirmed bool
	var nftBytes int
	if nftEngine != nil {
		nftActive, nftConfirmed, nftBytes = nftEngine.Status()
	}

	rep := EdgeDiagnosticReport{
		Timestamp:      time.Now().Unix(),
		Hostname:       hostname,
		Pid1Mode:       IsPID1(),
		HaRole:         haRole,
		IPv4Forwarding: readSysctlBool("/proc/sys/net/ipv4/ip_forward"),
		IPv6Forwarding: readSysctlBool("/proc/sys/net/ipv6/conf/all/forwarding"),
		NftActive:      nftActive,
		NftConfirmed:   nftConfirmed,
		NftScriptBytes: nftBytes,
		EspDevice:      DetectHardwareESPDevice(),
		PendingEspSlot: ReadPendingESPSlotHint(),
	}
	if cmdline, err := os.ReadFile("/proc/cmdline"); err == nil {
		rep.ActiveUkiSlot = ParseKernelCmdline(string(cmdline)).UkiSlot
	}

	if sysIfaces, err := net.Interfaces(); err == nil {
		for _, nif := range sysIfaces {
			d := EdgeInterfaceDiag{
				Device:  nif.Name,
				Up:      nif.Flags&net.FlagUp != 0,
				Running: nif.Flags&net.FlagRunning != 0,
				MTU:     nif.MTU,
				MAC:     nif.HardwareAddr.String(),
			}
			if addrs, aErr := nif.Addrs(); aErr == nil {
				for _, a := range addrs {
					s := a.String()
					if strings.Contains(s, ":") {
						d.IPv6 = append(d.IPv6, s)
					} else {
						d.IPv4 = append(d.IPv4, s)
						if nif.Name == wanDev && !strings.HasPrefix(s, "169.254.") && !strings.HasPrefix(s, "127.") {
							rep.HasWanIPv4 = true
						}
						if nif.Name == lanDev && !strings.HasPrefix(s, "169.254.") && !strings.HasPrefix(s, "127.") {
							rep.HasLanIPv4 = true
						}
					}
				}
			}
			rep.Interfaces = append(rep.Interfaces, d)
		}
	}

	if rawRoutes, err := os.ReadFile("/proc/net/route"); err == nil {
		rep.Routes = ParseProcNetRoutes(string(rawRoutes))
		for _, r := range rep.Routes {
			if r.Destination == "default" && r.Gateway != "" && r.Gateway != "0.0.0.0" {
				rep.HasDefaultRoute = true
				if rep.DefaultGateway == "" {
					rep.DefaultGateway = r.Gateway
				}
			}
		}
	}

	var issues []string
	if !rep.NftActive {
		issues = append(issues, "no active nftables ruleset loaded")
	}
	if haRole == "active" {
		if !rep.IPv4Forwarding {
			issues = append(issues, "net.ipv4.ip_forward is disabled (0)")
		}
		if !rep.HasWanIPv4 {
			issues = append(issues, fmt.Sprintf("WAN interface %s has no IPv4 address", wanDev))
		}
		if !rep.HasLanIPv4 {
			issues = append(issues, fmt.Sprintf("LAN interface %s has no IPv4 address", lanDev))
		}
		if !rep.HasDefaultRoute {
			issues = append(issues, "kernel routing table has no IPv4 default gateway")
		}
	}
	rep.Issues = issues
	rep.Healthy = len(issues) == 0
	return rep
}

// RepairEdgeSubordinate executes an atomic self-repair sequence inside the UKI subordinate:
//  1. Brings up loopback
//  2. Re-applies (or applies fresh) nftables ruleset + restores fleet blocks + confirms LKG
//  3. Reconciles WAN/LAN interfaces (forcing fresh WAN DHCPv4 DORA if WAN lease/route is missing or requested)
//  4. Reconciles kernel return routes
//  5. Enables IPv4/IPv6 kernel forwarding (when HA role is active)
//  6. Returns a fresh EdgeDiagnosticReport verifying dataplane health.
func RepairEdgeSubordinate(
	netEngine *EdgeNetworkEngine,
	nftEngine *NftablesEngine,
	haEngine *EdgeHAEngine,
	payload EdgeRepairPayload,
) (EdgeDiagnosticReport, error) {
	var errs []error
	wanDev := strings.TrimSpace(payload.WanDevice)
	if wanDev == "" {
		wanDev = "eth0"
	}
	lanDev := strings.TrimSpace(payload.LanDevice)
	if lanDev == "" {
		lanDev = "eth1"
	}

	slog.Info("Executing subordinate UKI self-repair sequence", "wan", wanDev, "lan", lanDev, "forceWanDhcp", payload.ForceWanDhcp)

	if netEngine != nil {
		if err := netEngine.BringUpLoopback(); err != nil {
			errs = append(errs, fmt.Errorf("loopback bringup: %w", err))
		}
	}

	if nftEngine != nil {
		if strings.TrimSpace(payload.NftScript) != "" {
			if err := nftEngine.Apply(payload.NftScript); err != nil {
				errs = append(errs, fmt.Errorf("nftables apply: %w", err))
			} else {
				nftEngine.RestoreFleetBlocks()
				if payload.ConfirmNft {
					nftEngine.Confirm()
				}
			}
		} else {
			if err := nftEngine.ReapplyBestKnown(); err != nil {
				errs = append(errs, fmt.Errorf("nftables reapply: %w", err))
			} else if payload.ConfirmNft {
				nftEngine.Confirm()
			}
		}
	}

	if netEngine != nil {
		for _, iface := range payload.Interfaces {
			if strings.EqualFold(strings.TrimSpace(iface.Address), "dhcp") {
				if payload.ForceWanDhcp || !HasActiveIPv4AndDefaultRoute(iface.Device, "/proc/net/route") {
					iface.ForceDHCP = true
				}
			}
			var err error
			if haEngine != nil {
				err = haEngine.ApplySyncedInterface(netEngine, iface)
			} else {
				err = netEngine.ConfigureInterface(iface)
			}
			if err != nil {
				errs = append(errs, fmt.Errorf("interface %s (%s): %w", iface.Name, iface.Device, err))
			}
		}

		for _, rt := range payload.Routes {
			if err := netEngine.AddRoute(rt); err != nil {
				errs = append(errs, fmt.Errorf("add route %s: %w", rt.Destination, err))
			}
		}
		for _, rt := range payload.RoutesToDelete {
			if err := netEngine.RemoveRoute(rt); err != nil {
				errs = append(errs, fmt.Errorf("remove route %s: %w", rt.Destination, err))
			}
		}
	}

	haRole := "active"
	if haEngine != nil {
		haRole = haEngine.Role()
	}
	if haRole == "active" {
		if err := SetForwarding("", true); err != nil {
			errs = append(errs, fmt.Errorf("enable IP forwarding: %w", err))
		}
	}

	report := CollectEdgeDiagnostics(nftEngine, haEngine, wanDev, lanDev)
	if !report.Healthy && len(errs) == 0 {
		errs = append(errs, fmt.Errorf("post-repair diagnostics still report issues: %s", strings.Join(report.Issues, "; ")))
	}
	return report, errors.Join(errs...)
}
