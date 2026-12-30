package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/mdp/qrterminal/v3"
	"golang.org/x/crypto/scrypt"
	"gopkg.in/yaml.v3"
)

var currentSessionUser = "admin"

// Audit C4: progressive console lockout state. Single-threaded console
// loop, so no mutex is needed. Failures reset on a successful login.
var (
	consoleLoginFailures   int
	consoleLockoutUntil    time.Time
	consoleMaxFailures     = 5
	consoleLockoutBase     = 5 * time.Minute
	consoleLockoutMax      = 60 * time.Minute
	consoleLockoutLoaded   bool
)

// Hunt S4 suspected: the lockout was in-memory only, so restarting the
// console (or rebooting) reset it and physical-access brute force got
// a fresh budget. Persist failures + lockout deadline to a root-only
// state file (atomic rename, 0600); load once per process. A corrupt
// or unreadable state file keeps the in-memory values (fail-safe: the
// in-process lockout still applies).
const consoleLockoutStatePath = "/var/lib/eluvixos/.console-lockout.json"

type consoleLockoutState struct {
	Failures     int       `json:"failures"`
	LockoutUntil time.Time `json:"lockoutUntil"`
}

func loadConsoleLockoutState() {
	if consoleLockoutLoaded {
		return
	}
	consoleLockoutLoaded = true
	raw, err := os.ReadFile(consoleLockoutStatePath)
	if err != nil {
		return
	}
	var st consoleLockoutState
	if err := json.Unmarshal(raw, &st); err != nil || st.Failures < 0 {
		return
	}
	consoleLoginFailures = st.Failures
	consoleLockoutUntil = st.LockoutUntil
}

func saveConsoleLockoutState() {
	raw, err := json.Marshal(consoleLockoutState{
		Failures:     consoleLoginFailures,
		LockoutUntil: consoleLockoutUntil,
	})
	if err != nil {
		return
	}
	dir := filepath.Dir(consoleLockoutStatePath)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return
	}
	tmp, err := os.CreateTemp(dir, ".console-lockout-*.tmp")
	if err != nil {
		return
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return
	}
	if err := tmp.Close(); err != nil {
		return
	}
	_ = os.Rename(tmpName, consoleLockoutStatePath)
}

func consoleLockoutDelay() time.Duration {
	if consoleLoginFailures <= consoleMaxFailures {
		return consoleLockoutBase
	}
	extra := consoleLoginFailures - consoleMaxFailures
	d := consoleLockoutBase
	for i := 0; i < extra; i++ {
		if d >= consoleLockoutMax || d > consoleLockoutMax/2 {
			return consoleLockoutMax
		}
		d *= 2
	}
	if d > consoleLockoutMax {
		d = consoleLockoutMax
	}
	return d
}

// ANSI color escape codes for terminal styling
const (
	colorReset  = "\033[0m"
	colorBold   = "\033[1m"
	colorDim    = "\033[2m"
	colorRed    = "\033[31m"
	colorGreen  = "\033[32m"
	colorYellow = "\033[33m"
	colorBlue   = "\033[34m"
	colorCyan   = "\033[36m"
	colorWhite  = "\033[37m"
)

type InterfaceInfo struct {
	Name    string
	MAC     string
	Carrier string
	Speed   string
	IPs     []string
}

func getSystemInfo() (hostname, osName, kernel, uptime, loadAvg, memStr string) {
	hostname, _ = os.Hostname()
	if hostname == "" {
		hostname = "axonwall"
	}

	// OS Pretty Name
	if data, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "PRETTY_NAME=") {
				osName = strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), "\"")
				break
			}
		}
	}
	if osName == "" {
		osName = "Linux"
	}

	// Kernel version
	if data, err := os.ReadFile("/proc/version"); err == nil {
		fields := strings.Fields(string(data))
		if len(fields) >= 3 {
			kernel = fields[2]
		}
	}
	if kernel == "" {
		kernel = "Linux"
	}

	// Uptime
	if data, err := os.ReadFile("/proc/uptime"); err == nil {
		fields := strings.Fields(string(data))
		if len(fields) > 0 {
			if sec, err := strconv.ParseFloat(fields[0], 64); err == nil {
				d := time.Duration(sec) * time.Second
				days := int(d.Hours()) / 24
				hours := int(d.Hours()) % 24
				mins := int(d.Minutes()) % 60
				if days > 0 {
					uptime = fmt.Sprintf("%dd %dh %dm", days, hours, mins)
				} else {
					uptime = fmt.Sprintf("%dh %dm", hours, mins)
				}
			}
		}
	}
	if uptime == "" {
		uptime = "Active"
	}

	// Load Average
	if data, err := os.ReadFile("/proc/loadavg"); err == nil {
		fields := strings.Fields(string(data))
		if len(fields) >= 3 {
			loadAvg = fmt.Sprintf("%s, %s, %s", fields[0], fields[1], fields[2])
		}
	}

	// Memory Usage
	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		var memTotal, memAvailable uint64
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "MemTotal:") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					memTotal, _ = strconv.ParseUint(fields[1], 10, 64)
				}
			} else if strings.HasPrefix(line, "MemAvailable:") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					memAvailable, _ = strconv.ParseUint(fields[1], 10, 64)
				}
			}
		}
		if memTotal > 0 {
			memUsed := memTotal - memAvailable
			memPct := (float64(memUsed) / float64(memTotal)) * 100.0
			memStr = fmt.Sprintf("%.1f%% (%d / %d MB)", memPct, memUsed/1024, memTotal/1024)
		}
	}

	return
}

func getInterfaces() []InterfaceInfo {
	var list []InterfaceInfo
	ifaces, err := net.Interfaces()
	if err != nil {
		return list
	}

	for _, iface := range ifaces {
		// Ignore loopback
		if (iface.Flags & net.FlagLoopback) != 0 {
			continue
		}

		info := InterfaceInfo{
			Name: iface.Name,
			MAC:  iface.HardwareAddr.String(),
		}

		// Carrier link status
		carrierFile := filepath.Join("/sys/class/net", iface.Name, "carrier")
		if data, err := os.ReadFile(carrierFile); err == nil && strings.TrimSpace(string(data)) == "1" {
			info.Carrier = "UP"
		} else {
			info.Carrier = "DOWN"
		}

		// Speed
		speedFile := filepath.Join("/sys/class/net", iface.Name, "speed")
		if data, err := os.ReadFile(speedFile); err == nil {
			sp := strings.TrimSpace(string(data))
			if sp != "" && sp != "-1" {
				info.Speed = sp + " Mbps"
			} else {
				info.Speed = "-"
			}
		} else {
			info.Speed = "-"
		}

		// IPs
		addrs, _ := iface.Addrs()
		for _, addr := range addrs {
			info.IPs = append(info.IPs, addr.String())
		}

		list = append(list, info)
	}

	return list
}

var validIfNameRe = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,15}$`)

func normalizeAssignedDevice(dev string) string {
	dev = strings.TrimSpace(dev)
	switch strings.ToLower(dev) {
	case "", "none", "-", "<none>", "unassigned", "disabled", "null", "auto":
		return ""
	}
	if !validIfNameRe.MatchString(dev) {
		return ""
	}
	return dev
}

func getInterfaceAssignments() (wan, lan, opt1, opt2 string) {
	// No eth0/eth1 defaults: on hosts whose NICs use predictable names
	// (enp2s0f0, ens18, ...) a phantom default assignment suppresses the
	// real interface's DHCP gateway and leaves the box with no default
	// route. Unconfigured means unassigned until a real device is picked.
	hasConf := false
	if data, err := os.ReadFile("/etc/eluvixos/interfaces.conf"); err == nil {
		hasConf = true
		lan = ""
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "WAN_INTERFACE=") {
				wan = normalizeAssignedDevice(strings.TrimPrefix(line, "WAN_INTERFACE="))
			} else if strings.HasPrefix(line, "LAN_INTERFACE=") {
				lan = normalizeAssignedDevice(strings.TrimPrefix(line, "LAN_INTERFACE="))
			} else if strings.HasPrefix(line, "OPT1_INTERFACE=") {
				opt1 = normalizeAssignedDevice(strings.TrimPrefix(line, "OPT1_INTERFACE="))
			} else if strings.HasPrefix(line, "OPT2_INTERFACE=") {
				opt2 = normalizeAssignedDevice(strings.TrimPrefix(line, "OPT2_INTERFACE="))
			}
		}
	}
	// Fallback to state.json if interfaces.conf was not present
	if !hasConf && (opt1 == "" || opt2 == "") {
		for _, p := range []string{"/var/lib/eluvixos/state.json", "/etc/eluvixos/state.json"} {
			if data, err := os.ReadFile(p); err == nil {
				var st map[string]interface{}
				if err := json.Unmarshal(data, &st); err == nil {
					if ifaces, ok := st["interfaces"].([]interface{}); ok {
						for _, item := range ifaces {
							if m, ok := item.(map[string]interface{}); ok {
								n, _ := m["name"].(string)
								rawDev, _ := m["device"].(string)
								enabled, hasEnabled := m["enabled"].(bool)
								if hasEnabled && !enabled {
									continue
								}
								d := normalizeAssignedDevice(rawDev)
								if d != "" {
									if n == "opt1" && opt1 == "" {
										opt1 = d
									} else if n == "opt2" && opt2 == "" {
										opt2 = d
									} else if n == "lan" && lan == "" {
										lan = d
									} else if n == "wan" && wan == "" {
										wan = d
									}
								}
							}
						}
					}
				}
				break
			}
		}
	}
	// Fallback to detecting physical interfaces if interfaces.conf was not present
	if !hasConf && (opt1 == "" || opt2 == "") {
		allIfaces := getInterfaces()
		var unassigned []string
		for _, ifc := range allIfaces {
			if ifc.Name != wan && ifc.Name != lan {
				unassigned = append(unassigned, ifc.Name)
			}
		}
		if opt1 == "" && len(unassigned) > 0 {
			opt1 = unassigned[0]
		}
		if opt2 == "" && len(unassigned) > 1 {
			opt2 = unassigned[1]
		}
	}
	return
}

func triggerDhcpClient(dev string, roles ...string) {
	dev = normalizeAssignedDevice(dev)
	if dev == "" {
		return
	}
	role := "wan"
	if len(roles) > 0 && strings.TrimSpace(roles[0]) != "" {
		role = strings.ToLower(strings.TrimSpace(roles[0]))
	}
	_ = exec.Command("ip", "link", "set", dev, "up").Run()
	if dhcpcdPath, err := exec.LookPath("dhcpcd"); err == nil {
		if role != "wan" {
			_ = exec.Command(dhcpcdPath, "-4", "-G", "-C", "resolv.conf", dev).Run()
		} else {
			_ = exec.Command(dhcpcdPath, "-4", dev).Run()
		}
		return
	}
	if udhcpcPath, err := exec.LookPath("udhcpc"); err == nil {
		pidFile := "/var/run/udhcpc." + dev + ".pid"
		_ = exec.Command(udhcpcPath, "-b", "-i", dev, "-p", pidFile).Run()
		return
	}
	if dhclientPath, err := exec.LookPath("dhclient"); err == nil {
		_ = exec.Command(dhclientPath, "-1", "-v", dev).Run()
		return
	}
}

func releaseDhcpLease(dev string) {
	if dev == "" {
		return
	}
	if dhcpcdPath, err := exec.LookPath("dhcpcd"); err == nil {
		_ = exec.Command(dhcpcdPath, "-k", dev).Run()
		_ = exec.Command(dhcpcdPath, "-x", dev).Run()
	}
	if dhclientPath, err := exec.LookPath("dhclient"); err == nil {
		_ = exec.Command(dhclientPath, "-r", dev).Run()
	}
	// Signal the recorded pid directly instead of interpolating dev
	// into a root `sh -c` string.
	pidFile := "/var/run/udhcpc." + dev + ".pid"
	if data, err := os.ReadFile(pidFile); err == nil {
		if pid, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil && pid > 0 {
			if proc, err := os.FindProcess(pid); err == nil {
				_ = proc.Signal(syscall.SIGTERM)
			}
		}
	}
}

// guessGateway calculates a recommended default gateway IPv4 address given a host IP and CIDR prefix.
// It fills the first three octets based upon the static IP and guesses the 4th octet based upon the subnet mask:
// - In standard /24 through /30 subnets, it selects the first usable IP (net+1); if the host is already net+1, it selects the last usable IP.
// - In /31 point-to-point subnets (RFC 3021), it selects the other paired host (even->odd, odd->even).
// - In larger networks (e.g. /16, /8), it preserves the first three octets of the host IP and defaults to .1 (or .254 if host is .1).
func guessGateway(ipStr string, cidr int) string {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return ""
	}
	ipv4 := ip.To4()
	if ipv4 == nil {
		return ""
	}

	b0, b1, b2, b3 := ipv4[0], ipv4[1], ipv4[2], ipv4[3]

	// RFC 3021 /31 point-to-point link
	if cidr == 31 {
		if b3%2 == 0 {
			return fmt.Sprintf("%d.%d.%d.%d", b0, b1, b2, b3+1)
		}
		return fmt.Sprintf("%d.%d.%d.%d", b0, b1, b2, b3-1)
	}

	// For subnets with cidr in [24, 30]
	if cidr >= 24 && cidr <= 30 {
		blockSize := 1 << (32 - cidr)
		maskByte := byte(256 - blockSize)
		netStart := b3 & maskByte
		firstUsable := netStart + 1
		lastUsable := netStart + byte(blockSize) - 2

		// If user configured the first usable IP as their host IP, guess the last usable IP
		if b3 == firstUsable {
			return fmt.Sprintf("%d.%d.%d.%d", b0, b1, b2, lastUsable)
		}
		// Otherwise, default to the first usable IP
		return fmt.Sprintf("%d.%d.%d.%d", b0, b1, b2, firstUsable)
	}

	// For larger subnets (e.g. /16, /8) or fallback, keep first 3 octets and guess .1 (or .254 if IP ends in .1)
	if b3 == 1 {
		return fmt.Sprintf("%d.%d.%d.254", b0, b1, b2)
	}
	return fmt.Sprintf("%d.%d.%d.1", b0, b1, b2)
}

func cidrToNetmask(cidr int) string {
	if cidr < 0 || cidr > 32 {
		return "255.255.255.0"
	}
	mask := net.CIDRMask(cidr, 32)
	return fmt.Sprintf("%d.%d.%d.%d", mask[0], mask[1], mask[2], mask[3])
}

func computeDefaultSubnetAndPool(cidrStr string) (subnetCIDR, poolStart, poolEnd, routerIP string, ok bool) {
	trimmed := strings.TrimSpace(cidrStr)
	if trimmed == "" {
		return "", "", "", "", false
	}
	if !strings.Contains(trimmed, "/") {
		trimmed += "/24"
	}
	ip, ipNet, err := net.ParseCIDR(trimmed)
	if err != nil || ip == nil || ipNet == nil {
		return "", "", "", "", false
	}
	ip4 := ip.To4()
	ones, bits := ipNet.Mask.Size()
	if ip4 == nil || bits != 32 || ones < 8 || ones > 30 {
		return "", "", "", "", false
	}
	ipToUint32 := func(b net.IP) uint32 {
		v := b.To4()
		return uint32(v[0])<<24 | uint32(v[1])<<16 | uint32(v[2])<<8 | uint32(v[3])
	}
	uint32ToIP := func(n uint32) string {
		return fmt.Sprintf("%d.%d.%d.%d", byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	}
	routerInt := ipToUint32(ip4)
	netInt := ipToUint32(ipNet.IP)
	hostBits := uint(32 - ones)
	bcastInt := netInt | ((uint32(1) << hostBits) - 1)
	firstHost := netInt + 1
	lastHost := bcastInt - 1

	var startInt, endInt uint32
	if ones <= 24 {
		startInt = netInt + 100
		endInt = netInt + 200
		if routerInt >= startInt && routerInt <= endInt {
			if routerInt-firstHost >= 50 {
				startInt = netInt + 10
				endInt = netInt + 90
			} else {
				startInt = routerInt + 1
				endInt = netInt + 250
			}
		}
	} else {
		totalHosts := lastHost - firstHost + 1
		if totalHosts <= 2 {
			startInt = firstHost
			if routerInt == firstHost {
				startInt = lastHost
			}
			endInt = startInt
		} else {
			halfStart := firstHost + totalHosts/2
			if routerInt < halfStart {
				startInt = halfStart
				endInt = lastHost
			} else if routerInt > firstHost+1 {
				startInt = firstHost + 1
				endInt = routerInt - 1
			} else {
				startInt = routerInt + 1
				endInt = lastHost
			}
		}
	}
	return ipNet.String(), uint32ToIP(startInt), uint32ToIP(endInt), ip4.String(), true
}

func deterministicSubnetUUID(ifName string) string {
	switch ifName {
	case "lan":
		return "00000000-0000-4000-8000-000000000001"
	case "opt1":
		return "00000000-0000-4000-8000-000000000002"
	case "opt2":
		return "00000000-0000-4000-8000-000000000003"
	default:
		return "00000000-0000-4000-8000-000000000009"
	}
}

type NetworkConfig struct {
	WanDevice  string
	WanMode    string // "dhcp" or "static"
	WanIP      string // e.g. "203.0.113.10/24"
	WanGateway string // e.g. "203.0.113.1"
	WanDNS1    string
	WanDNS2    string

	LanDevice string
	LanMode   string // "static" or "dhcp"
	LanIP     string // e.g. "192.168.1.1/24"
	LanDHCP   bool

	Opt1Device string
	Opt1Mode   string // "dhcp", "static", or ""
	Opt1IP     string
	Opt1DHCP   bool

	Opt2Device string
	Opt2Mode   string // "dhcp", "static", or ""
	Opt2IP     string
	Opt2DHCP   bool
}

func readCurrentNetworkConfig() NetworkConfig {
	return readCurrentNetworkConfigForEdition(detectInstalledEdition(), "/etc/eluvixos/interfaces.conf")
}

func readCurrentNetworkConfigForEdition(edition, confPath string) NetworkConfig {
	cfg := NetworkConfig{
		WanMode: "dhcp",
		LanMode: "static",
		LanIP:   "192.168.1.1/24",
		LanDHCP: edition != "minimal",
		WanDNS1: "1.1.1.1",
		WanDNS2: "8.8.8.8",
	}

	if data, err := os.ReadFile(confPath); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "#") || !strings.Contains(line, "=") {
				continue
			}
			parts := strings.SplitN(line, "=", 2)
			k, v := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
			switch k {
			case "WAN_INTERFACE":
				cfg.WanDevice = normalizeAssignedDevice(v)
			case "WAN_MODE":
				if v != "" {
					cfg.WanMode = v
				}
			case "WAN_IPV4_ADDRESS":
				cfg.WanIP = v
			case "WAN_IPV4_GATEWAY":
				cfg.WanGateway = v
			case "WAN_DNS1":
				if v != "" {
					cfg.WanDNS1 = v
				}
			case "WAN_DNS2":
				if v != "" {
					cfg.WanDNS2 = v
				}
			case "LAN_INTERFACE":
				cfg.LanDevice = normalizeAssignedDevice(v)
			case "LAN_MODE":
				if v != "" {
					cfg.LanMode = v
				}
			case "LAN_IPV4_ADDRESS":
				if v != "" {
					cfg.LanIP = v
				}
			case "LAN_DHCP_ENABLED", "IFACE_LAN_DHCP_SERVER":
				cfg.LanDHCP = strings.ToLower(v) == "true" || v == "1"
			case "OPT1_INTERFACE":
				cfg.Opt1Device = normalizeAssignedDevice(v)
			case "OPT1_MODE":
				cfg.Opt1Mode = v
			case "OPT1_IPV4_ADDRESS":
				cfg.Opt1IP = v
			case "OPT1_DHCP_ENABLED", "IFACE_OPT1_DHCP_SERVER":
				cfg.Opt1DHCP = strings.ToLower(v) == "true" || v == "1"
			case "OPT2_INTERFACE":
				cfg.Opt2Device = normalizeAssignedDevice(v)
			case "OPT2_MODE":
				cfg.Opt2Mode = v
			case "OPT2_IPV4_ADDRESS":
				cfg.Opt2IP = v
			case "OPT2_DHCP_ENABLED", "IFACE_OPT2_DHCP_SERVER":
				cfg.Opt2DHCP = strings.ToLower(v) == "true" || v == "1"
			}
		}
	}
	return cfg
}

// resolveIfaceMtu implements the C27 rule for updateStateJSON's
// setIface closure: an existing entry keeps its MTU (whatever JSON
// decoded it as), and only a brand-new entry defaults to 1500.
func parseValidIfaceMtu(raw interface{}) (int, bool) {
	var val int
	switch v := raw.(type) {
	case int:
		val = v
	case int64:
		val = int(v)
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) || v != math.Trunc(v) {
			return 0, false
		}
		val = int(v)
	case json.Number:
		n, err := v.Int64()
		if err != nil {
			return 0, false
		}
		val = int(n)
	default:
		return 0, false
	}
	if val < 576 || val > 65535 {
		return 0, false
	}
	return val, true
}

func resolveIfaceMtuInt(entry map[string]interface{}) int {
	if entry != nil {
		if mtu, ok := entry["mtu"]; ok && mtu != nil {
			if parsed, valid := parseValidIfaceMtu(mtu); valid {
				return parsed
			}
		}
	}
	return 1500
}

func resolveIfaceMtu(entry map[string]interface{}) interface{} {
	return resolveIfaceMtuInt(entry)
}

var validExtraIfaceNameRoleRe = regexp.MustCompile(`^[a-z0-9_-]{1,15}$`)

type validatedExtraIface struct {
	Name        string
	Role        string
	Device      string
	YamlDevice  string
	Type        string
	Enabled     bool
	DHCPServer  bool
	IPv4Address string
	IPv4IP      string
	IPv4Netmask string
	IPv4Gateway string
	MTU         int
	Description string
}

func hasControlOrWhitespace(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return true
		}
	}
	return false
}

func rawExtraIfaceNameForLog(entry map[string]interface{}) string {
	if entry == nil {
		return "<nil>"
	}
	name, ok := entry["name"].(string)
	if !ok {
		return "<non-string>"
	}
	if len(name) > 64 {
		return name[:64] + "..."
	}
	return name
}

func validateExtraInterface(entry map[string]interface{}) (validatedExtraIface, string, bool) {
	if entry == nil {
		return validatedExtraIface{}, "nil interface entry", false
	}

	name, ok := entry["name"].(string)
	if !ok || !validExtraIfaceNameRoleRe.MatchString(name) {
		return validatedExtraIface{}, "invalid interface name", false
	}

	var roleStr string
	if rawRole, hasRole := entry["role"]; hasRole && rawRole != nil {
		rs, ok := rawRole.(string)
		if !ok || !validExtraIfaceNameRoleRe.MatchString(rs) {
			return validatedExtraIface{}, "invalid interface role", false
		}
		roleStr = rs
	} else if strings.HasPrefix(name, "wan") {
		roleStr = "wan"
	} else {
		roleStr = "lan"
	}

	typeStr := "dhcp"
	if rawType, hasType := entry["type"]; hasType && rawType != nil {
		ts, ok := rawType.(string)
		if !ok || (ts != "dhcp" && ts != "static") {
			return validatedExtraIface{}, "invalid interface type (must be dhcp or static)", false
		}
		typeStr = ts
	}

	devStr := ""
	if rawDev, hasDev := entry["device"]; hasDev && rawDev != nil {
		ds, ok := rawDev.(string)
		if !ok {
			return validatedExtraIface{}, "device must be a string", false
		}
		if hasControlOrWhitespace(ds) {
			return validatedExtraIface{}, "device contains whitespace or control characters", false
		}
		if ds != "" && !strings.EqualFold(ds, "none") {
			if !validIfNameRe.MatchString(ds) || ds == "." || ds == ".." || strings.Contains(ds, "..") {
				return validatedExtraIface{}, "invalid device identifier", false
			}
			devStr = ds
		}
	}
	yamlDev := devStr
	if yamlDev == "" {
		yamlDev = "none"
	}

	enabled := devStr != ""
	if rawEn, hasEn := entry["enabled"]; hasEn && rawEn != nil {
		en, ok := rawEn.(bool)
		if !ok {
			return validatedExtraIface{}, "enabled must be a boolean", false
		}
		enabled = en && devStr != ""
	}

	dhcpSrv := false
	if rawDhcp, hasDhcp := entry["dhcpServer"]; hasDhcp && rawDhcp != nil {
		b, ok := rawDhcp.(bool)
		if !ok {
			return validatedExtraIface{}, "dhcpServer must be a boolean", false
		}
		dhcpSrv = b
	}

	var ipStr, ipAddr, netmask string
	if rawIP, hasIP := entry["ipv4Address"]; hasIP && rawIP != nil {
		s, ok := rawIP.(string)
		if !ok {
			return validatedExtraIface{}, "ipv4Address must be a string", false
		}
		if s != "" {
			if hasControlOrWhitespace(s) || strings.Contains(s, ":") {
				return validatedExtraIface{}, "invalid ipv4Address characters", false
			}
			ip, ipNet, err := net.ParseCIDR(s)
			if err != nil || ip == nil || ipNet == nil {
				return validatedExtraIface{}, "invalid ipv4Address CIDR", false
			}
			ip4 := ip.To4()
			ones, bits := ipNet.Mask.Size()
			if ip4 == nil || bits != 32 {
				return validatedExtraIface{}, "ipv4Address must be IPv4 CIDR", false
			}
			ipAddr = ip4.String()
			netmask = cidrToNetmask(ones)
			ipStr = fmt.Sprintf("%s/%d", ipAddr, ones)
		}
	}

	var gwStr string
	if rawGW, hasGW := entry["ipv4Gateway"]; hasGW && rawGW != nil {
		s, ok := rawGW.(string)
		if !ok {
			return validatedExtraIface{}, "ipv4Gateway must be a string", false
		}
		if s != "" {
			if hasControlOrWhitespace(s) || strings.Contains(s, ":") {
				return validatedExtraIface{}, "invalid ipv4Gateway characters", false
			}
			gw := net.ParseIP(s)
			if gw == nil || gw.To4() == nil {
				return validatedExtraIface{}, "invalid ipv4Gateway IP", false
			}
			gwStr = gw.To4().String()
		}
	}

	mtu := 1500
	if rawMtu, hasMtu := entry["mtu"]; hasMtu && rawMtu != nil {
		parsedMtu, valid := parseValidIfaceMtu(rawMtu)
		if !valid {
			return validatedExtraIface{}, "invalid mtu", false
		}
		mtu = parsedMtu
	}

	desc := ""
	if rawDesc, hasDesc := entry["description"]; hasDesc && rawDesc != nil {
		s, ok := rawDesc.(string)
		if !ok {
			return validatedExtraIface{}, "description must be a string", false
		}
		if len(s) > 255 || strings.ContainsRune(s, '\x00') {
			return validatedExtraIface{}, "invalid description", false
		}
		desc = s
	}
	if desc == "" {
		desc = strings.ToUpper(name) + " Network"
	}

	return validatedExtraIface{
		Name:        name,
		Role:        roleStr,
		Device:      devStr,
		YamlDevice:  yamlDev,
		Type:        typeStr,
		Enabled:     enabled,
		DHCPServer:  dhcpSrv,
		IPv4Address: ipStr,
		IPv4IP:      ipAddr,
		IPv4Netmask: netmask,
		IPv4Gateway: gwStr,
		MTU:         mtu,
		Description: desc,
	}, "", true
}

func consoleDesiredStateLockPath(etcDir, varDir string) string {
	if p := strings.TrimSpace(os.Getenv("AXONWALL_DESIRED_STATE_LOCK_PATH")); p != "" {
		return p
	}
	if _, err := os.Stat(etcDir); err == nil {
		return filepath.Join(etcDir, "state.json.lock")
	}
	return filepath.Join(varDir, "state.json.lock")
}

func acquireConsoleLockFile(lockPath string, timeout time.Duration) (func(), error) {
	_ = os.MkdirAll(filepath.Dir(lockPath), 0775)
	deadline := time.Now().Add(timeout)
	pidPayload := []byte(fmt.Sprintf(`{"pid":%d,"createdAt":%d}`, os.Getpid(), time.Now().UnixMilli()))
	for {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0660)
		if err == nil {
			_, _ = f.Write(pidPayload)
			_ = f.Close()
			return func() {
				_ = os.Remove(lockPath)
			}, nil
		}
		if !os.IsExist(err) {
			return nil, err
		}
		if fi, statErr := os.Stat(lockPath); statErr == nil {
			raw, _ := os.ReadFile(lockPath)
			var meta struct {
				PID int `json:"pid"`
			}
			_ = json.Unmarshal(raw, &meta)
			deadPid := false
			if meta.PID > 0 && meta.PID != os.Getpid() {
				if kerr := syscall.Kill(meta.PID, 0); kerr == syscall.ESRCH {
					deadPid = true
				}
			}
			if deadPid || (meta.PID <= 0 && time.Since(fi.ModTime()) > 10*time.Second) {
				_ = os.Remove(lockPath)
				continue
			}
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("timed out waiting for lock %s", lockPath)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func updateStateJSON(cfg NetworkConfig) []map[string]interface{} {
	return updateStateJSONWithPaths(cfg, "/etc/eluvixos", "/var/lib/eluvixos", consoleDesiredStateLockPath("/etc/eluvixos", "/var/lib/eluvixos"))
}

func updateStateJSONWithPaths(cfg NetworkConfig, etcDir, varDir, lockPath string) []map[string]interface{} {
	cfg.WanDevice = normalizeAssignedDevice(cfg.WanDevice)
	cfg.LanDevice = normalizeAssignedDevice(cfg.LanDevice)
	cfg.Opt1Device = normalizeAssignedDevice(cfg.Opt1Device)
	cfg.Opt2Device = normalizeAssignedDevice(cfg.Opt2Device)
	if cfg.WanMode == "" {
		cfg.WanMode = "dhcp"
	}
	if cfg.LanMode == "" {
		cfg.LanMode = "dhcp"
	}
	if cfg.Opt1Device != "" && cfg.Opt1Mode == "" {
		cfg.Opt1Mode = "dhcp"
	}
	if cfg.Opt2Device != "" && cfg.Opt2Mode == "" {
		cfg.Opt2Mode = "dhcp"
	}

	canonicalStatePath := filepath.Join(varDir, "state.json")
	etcStatePath := filepath.Join(etcDir, "state.json")
	_ = os.MkdirAll(etcDir, 0775)
	_ = os.MkdirAll(varDir, 0775)

	var releaseLock func()
	if rel, err := acquireConsoleLockFile(lockPath, 10*time.Second); err == nil {
		releaseLock = rel
	}
	if releaseLock != nil {
		defer releaseLock()
	}

	var state map[string]interface{}
	if dataVar, errVar := os.ReadFile(canonicalStatePath); errVar == nil {
		_ = json.Unmarshal(dataVar, &state)
	} else if data, err := os.ReadFile(etcStatePath); err == nil {
		_ = json.Unmarshal(data, &state)
	}
	if state == nil {
		state = make(map[string]interface{})
	}
	if _, ok := state["version"]; !ok {
		state["version"] = 1
	}

	rawIfaces, _ := state["interfaces"].([]interface{})
	ifacesMap := make(map[string]map[string]interface{})
	var originalOrder []string
	for _, raw := range rawIfaces {
		if ifaceMap, ok := raw.(map[string]interface{}); ok {
			if name, ok := ifaceMap["name"].(string); ok {
				ifacesMap[name] = ifaceMap
				originalOrder = append(originalOrder, name)
			} else {
				log.Printf("[!] Warning: dropping extra interface entry with non-string name")
			}
		}
	}

	setIface := func(name, role, device, ifType string, enabled, dhcpSrv bool, ipAddr, gw, desc string) {
		if ifType == "" {
			ifType = "dhcp"
		}
		entry, exists := ifacesMap[name]
		if !exists {
			entry = make(map[string]interface{})
		}
		storedDev := device
		if storedDev == "" {
			storedDev = "none"
			enabled = false
		}
		entry["name"] = name
		entry["role"] = role
		entry["device"] = storedDev
		entry["type"] = ifType
		entry["enabled"] = enabled
		entry["dhcpServer"] = dhcpSrv
		entry["description"] = desc
		// C27: any console interface action that rewrote state.json
		// used to reset every interface MTU to 1500, silently
		// discarding a custom MTU (e.g. 9000 jumbo frames) set from
		// the web UI. Preserve the existing entry's MTU when present;
		// only default to 1500 for brand-new entries.
		entry["mtu"] = resolveIfaceMtu(entry)
		if ifType == "static" && ipAddr != "" {
			entry["ipv4Address"] = ipAddr
		} else {
			delete(entry, "ipv4Address")
		}
		if ifType == "static" && gw != "" {
			entry["ipv4Gateway"] = gw
		} else {
			delete(entry, "ipv4Gateway")
		}
		ifacesMap[name] = entry
	}

	setIface("wan", "wan", cfg.WanDevice, cfg.WanMode, cfg.WanDevice != "", false, cfg.WanIP, cfg.WanGateway, "WAN Gateway")
	setIface("lan", "lan", cfg.LanDevice, cfg.LanMode, cfg.LanDevice != "", cfg.LanMode == "static" && cfg.LanDHCP, cfg.LanIP, "", "LAN Network")
	if cfg.Opt1Device != "" {
		opt1Dhcp := cfg.Opt1Mode == "static" && cfg.Opt1DHCP
		opt1Desc := "OPT1 (Joined Network / Non-authoritative)"
		if opt1Dhcp {
			opt1Desc = "OPT1 (Authoritative Network)"
		}
		setIface("opt1", "lan", cfg.Opt1Device, cfg.Opt1Mode, true, opt1Dhcp, cfg.Opt1IP, "", opt1Desc)
	} else {
		delete(ifacesMap, "opt1")
	}
	if cfg.Opt2Device != "" {
		opt2Dhcp := cfg.Opt2Mode == "static" && cfg.Opt2DHCP
		opt2Desc := "OPT2 (Joined Network / Non-authoritative)"
		if opt2Dhcp {
			opt2Desc = "OPT2 (Authoritative Network)"
		}
		setIface("opt2", "lan", cfg.Opt2Device, cfg.Opt2Mode, true, opt2Dhcp, cfg.Opt2IP, "", opt2Desc)
	} else {
		delete(ifacesMap, "opt2")
	}

	var updatedList []interface{}
	var extraIfaces []map[string]interface{}
	seen := make(map[string]bool)
	assignedCoreDevs := make(map[string]bool)
	for _, name := range []string{"wan", "lan", "opt1", "opt2"} {
		if entry, ok := ifacesMap[name]; ok {
			updatedList = append(updatedList, entry)
			seen[name] = true
			if devStr, _ := entry["device"].(string); devStr != "" {
				normDev := strings.ToLower(strings.TrimSpace(devStr))
				if normDev != "" && normDev != "none" {
					assignedCoreDevs[normDev] = true
				}
			}
		}
	}
	var validExtras []validatedExtraIface
	for _, name := range originalOrder {
		if !seen[name] {
			seen[name] = true
			if entry, ok := ifacesMap[name]; ok {
				if devStr, _ := entry["device"].(string); devStr != "" {
					normDev := strings.ToLower(strings.TrimSpace(devStr))
					if assignedCoreDevs[normDev] {
						// Drop stale extra interface (e.g. opt3..opt6) whose physical device
						// was reassigned to wan/lan/opt1/opt2 so two logical interfaces never
						// contend on one NIC.
						continue
					}
				}
				validated, reason, valid := validateExtraInterface(entry)
				if !valid {
					log.Printf("[!] Warning: dropping invalid extra interface %q from state.json: %s", rawExtraIfaceNameForLog(entry), reason)
					continue
				}
				updatedList = append(updatedList, entry)
				extraIfaces = append(extraIfaces, entry)
				validExtras = append(validExtras, validated)
			}
		}
	}
	state["interfaces"] = updatedList

	// Reconcile state["dhcp"]["subnets"] for lan, opt1, opt2
	dhcpMap, _ := state["dhcp"].(map[string]interface{})
	if dhcpMap == nil {
		dhcpMap = map[string]interface{}{
			"enabled": cfg.LanDHCP || cfg.Opt1DHCP || cfg.Opt2DHCP,
			"subnets": []interface{}{},
		}
	}
	rawSubnets, _ := dhcpMap["subnets"].([]interface{})
	for _, dhcpSpec := range []struct {
		name    string
		enabled bool
		ip      string
	}{
		{"lan", cfg.LanDevice != "" && cfg.LanMode == "static" && cfg.LanDHCP, cfg.LanIP},
		{"opt1", cfg.Opt1Device != "" && cfg.Opt1Mode == "static" && cfg.Opt1DHCP, cfg.Opt1IP},
		{"opt2", cfg.Opt2Device != "" && cfg.Opt2Mode == "static" && cfg.Opt2DHCP, cfg.Opt2IP},
	} {
		if dhcpSpec.enabled {
			subnetCIDR, poolStart, poolEnd, routerIP, ok := computeDefaultSubnetAndPool(dhcpSpec.ip)
			if !ok {
				continue
			}
			foundIdx := -1
			for idx, rawSub := range rawSubnets {
				if sMap, ok := rawSub.(map[string]interface{}); ok {
					if ifStr, _ := sMap["interface"].(string); ifStr == dhcpSpec.name {
						foundIdx = idx
						break
					}
				}
			}
			if foundIdx >= 0 {
				sMap := rawSubnets[foundIdx].(map[string]interface{})
				prevSub, _ := sMap["subnet"].(string)
				sMap["subnet"] = subnetCIDR
				if prevSub != subnetCIDR || sMap["poolStart"] == nil || sMap["poolEnd"] == nil {
					sMap["poolStart"] = poolStart
					sMap["poolEnd"] = poolEnd
				}
				sMap["routers"] = []interface{}{routerIP}
				sMap["dnsServers"] = []interface{}{routerIP}
				rawSubnets[foundIdx] = sMap
			} else {
				rawSubnets = append(rawSubnets, map[string]interface{}{
					"id":             deterministicSubnetUUID(dhcpSpec.name),
					"interface":      dhcpSpec.name,
					"subnet":         subnetCIDR,
					"poolStart":      poolStart,
					"poolEnd":        poolEnd,
					"routers":        []interface{}{routerIP},
					"dnsServers":     []interface{}{routerIP},
					"domainName":     "local",
					"leaseTime":      86400,
					"staticMappings": []interface{}{},
				})
			}
		} else {
			var filtered []interface{}
			for _, rawSub := range rawSubnets {
				if sMap, ok := rawSub.(map[string]interface{}); ok {
					if ifStr, _ := sMap["interface"].(string); ifStr == dhcpSpec.name {
						continue
					}
				}
				filtered = append(filtered, rawSub)
			}
			rawSubnets = filtered
		}
	}
	if rawSubnets == nil {
		rawSubnets = []interface{}{}
	}
	// When any interface has Authoritative DHCP enabled, ensure state.dhcp.enabled is true
	// even if an existing state.json previously had dhcp.enabled=false (e.g. Minimal edition).
	for _, dhcpSpec := range []bool{
		cfg.LanDevice != "" && cfg.LanMode == "static" && cfg.LanDHCP,
		cfg.Opt1Device != "" && cfg.Opt1Mode == "static" && cfg.Opt1DHCP,
		cfg.Opt2Device != "" && cfg.Opt2Mode == "static" && cfg.Opt2DHCP,
	} {
		if dhcpSpec {
			dhcpMap["enabled"] = true
			break
		}
	}
	dhcpMap["subnets"] = rawSubnets
	state["dhcp"] = dhcpMap

	// Preserve existing system.antiLockout.interfaces / ports / enabled while pruning removed or WAN interfaces.
	validInternal := map[string]bool{"lan": true}
	if cfg.Opt1Device != "" {
		validInternal["opt1"] = true
	}
	if cfg.Opt2Device != "" {
		validInternal["opt2"] = true
	}
	for _, v := range validExtras {
		if v.Enabled && v.Role != "wan" && v.Role != "wan-delegated" && !strings.HasPrefix(v.Name, "wan") {
			validInternal[strings.ToLower(v.Name)] = true
		}
	}
	sysMap, _ := state["system"].(map[string]interface{})
	if sysMap == nil {
		sysMap = make(map[string]interface{})
	}
	alMap, _ := sysMap["antiLockout"].(map[string]interface{})
	if alMap == nil {
		alMap = make(map[string]interface{})
	}
	alEnabled, allowedIfaces, alPorts := extractAntiLockoutSettings(alMap, validInternal)
	alMap["enabled"] = alEnabled
	if len(allowedIfaces) > 0 {
		alMap["interface"] = allowedIfaces[0]
	} else {
		alMap["interface"] = "lan"
	}
	alIfaceList := make([]interface{}, 0, len(allowedIfaces))
	for _, it := range allowedIfaces {
		alIfaceList = append(alIfaceList, it)
	}
	alMap["interfaces"] = alIfaceList
	alPortList := make([]interface{}, 0, len(alPorts))
	for _, p := range alPorts {
		alPortList = append(alPortList, p)
	}
	alMap["ports"] = alPortList
	sysMap["antiLockout"] = alMap
	state["system"] = sysMap

	if _, hasRules := state["rules"]; !hasRules && cfg.LanDevice != "" {
		state["rules"] = []interface{}{
			map[string]interface{}{
				"id":              "00000000-0000-4000-8000-000000000001",
				"action":          "pass",
				"direction":       "in",
				"interface":       "lan",
				"quick":           true,
				"protocol":        "any",
				"source":          "any",
				"sourcePort":      "",
				"destination":     "any",
				"destinationPort": "",
				"log":             false,
				"enabled":         true,
				"description":     "Default Allow LAN to Any",
				"sortOrder":       100,
			},
		}
	}

	if out, err := json.MarshalIndent(state, "", "  "); err == nil {
		writeSharedConfigFile(canonicalStatePath, out, 0660)
		writeSharedConfigFile(etcStatePath, out, 0660)
		writeSharedConfigFile(filepath.Join(varDir, "etc-axonwall", "state.json"), out, 0660)
	}

	if etcDir == "/etc/eluvixos" && varDir == "/var/lib/eluvixos" {
		writeSystemYamlAntiLockoutWithOptions(allowedIfaces, alPorts, alEnabled)
	}

	yamlEntries := buildInterfacesYamlEntries(cfg, validExtras, ifacesMap)
	yamlPaths := []string{
		filepath.Join(etcDir, "interfaces.yaml"),
		filepath.Join(varDir, "etc-axonwall", "interfaces.yaml"),
	}
	writeInterfacesYamlToPaths(yamlPaths, yamlEntries)

	// Defense-in-depth: seed default firewall.yaml alongside interfaces.yaml on
	// non-minimal installs when absent, so partial YAML never drops LAN forwarding.
	if cfg.LanDevice != "" && !isMinimalEditionDir(etcDir) {
		fwPaths := []string{
			filepath.Join(etcDir, "firewall.yaml"),
			filepath.Join(varDir, "etc-axonwall", "firewall.yaml"),
		}
		fwExists := false
		for _, p := range fwPaths {
			if _, err := os.Stat(p); err == nil {
				fwExists = true
				break
			}
		}
		if !fwExists {
			for _, p := range fwPaths {
				writeSharedConfigFile(p, []byte(defaultFirewallYaml), 0660)
			}
		}
	}

	return extraIfaces
}

const defaultFirewallYaml = "# ============================================================================\n" +
	"# EluvixOS Stateful Firewall, NAT & Traffic Shaper — /etc/eluvixos/firewall.yaml\n" +
	"# ============================================================================\n\n" +
	"aliases: []\n" +
	"rules:\n" +
	"  - id: 00000000-0000-4000-8000-000000000001\n" +
	"    action: pass\n" +
	"    direction: in\n" +
	"    interface: lan\n" +
	"    quick: true\n" +
	"    protocol: any\n" +
	"    source: any\n" +
	"    invertSource: false\n" +
	"    sourcePort: \"\"\n" +
	"    destination: any\n" +
	"    invertDestination: false\n" +
	"    destinationPort: \"\"\n" +
	"    log: false\n" +
	"    enabled: true\n" +
	"    description: Default Allow LAN to Any\n" +
	"    sortOrder: 100\n" +
	"nat: []\n"

func isMinimalEditionDir(etcDir string) bool {
	if _, err := os.Stat(filepath.Join(etcDir, ".minimal-edition")); err == nil {
		return true
	}
	if data, err := os.ReadFile(filepath.Join(etcDir, "edition")); err == nil {
		return strings.TrimSpace(string(data)) == "minimal"
	}
	return false
}

const interfacesYamlHeader = "# ============================================================================\n" +
	"# EluvixOS Firewall Configuration — /etc/eluvixos/interfaces.yaml\n" +
	"# Physical & Logical Interfaces, VLANs, Bridges, and LACP Bonds\n" +
	"# ============================================================================\n\n"

type yamlInterfaceConfigEntry struct {
	Name        string `yaml:"name"`
	Role        string `yaml:"role"`
	Device      string `yaml:"device"`
	Type        string `yaml:"type"`
	Enabled     bool   `yaml:"enabled"`
	DHCPServer  bool   `yaml:"dhcpServer"`
	IPv4Address string `yaml:"ipv4Address,omitempty"`
	IPv4Gateway string `yaml:"ipv4Gateway,omitempty"`
	MTU         int    `yaml:"mtu"`
	Description string `yaml:"description"`
}

func makeCoreYamlIfaceEntry(name, role, device, ifType string, dhcpSrv bool, ipAddr, gw, desc string, mtu int) yamlInterfaceConfigEntry {
	if ifType == "" {
		ifType = "dhcp"
	}
	if mtu < 576 || mtu > 65535 {
		mtu = 1500
	}
	enabled := device != "" && device != "none"
	storedDev := device
	if storedDev == "" {
		storedDev = "none"
	}
	entry := yamlInterfaceConfigEntry{
		Name:        name,
		Role:        role,
		Device:      storedDev,
		Type:        ifType,
		Enabled:     enabled,
		DHCPServer:  dhcpSrv,
		MTU:         mtu,
		Description: desc,
	}
	if ifType == "static" && ipAddr != "" {
		entry.IPv4Address = ipAddr
	}
	if ifType == "static" && gw != "" {
		entry.IPv4Gateway = gw
	}
	return entry
}

func buildInterfacesYamlEntries(cfg NetworkConfig, validExtras []validatedExtraIface, ifacesMap map[string]map[string]interface{}) []yamlInterfaceConfigEntry {
	entries := []yamlInterfaceConfigEntry{
		makeCoreYamlIfaceEntry("wan", "wan", cfg.WanDevice, cfg.WanMode, false, cfg.WanIP, cfg.WanGateway, "WAN Gateway", resolveIfaceMtuInt(ifacesMap["wan"])),
		makeCoreYamlIfaceEntry("lan", "lan", cfg.LanDevice, cfg.LanMode, cfg.LanMode == "static" && cfg.LanDHCP, cfg.LanIP, "", "LAN Network", resolveIfaceMtuInt(ifacesMap["lan"])),
	}
	if cfg.Opt1Device != "" {
		opt1Dhcp := cfg.Opt1Mode == "static" && cfg.Opt1DHCP
		opt1Desc := "OPT1 (Joined Network / Non-authoritative)"
		if opt1Dhcp {
			opt1Desc = "OPT1 (Authoritative Network)"
		}
		entries = append(entries, makeCoreYamlIfaceEntry("opt1", "lan", cfg.Opt1Device, cfg.Opt1Mode, opt1Dhcp, cfg.Opt1IP, "", opt1Desc, resolveIfaceMtuInt(ifacesMap["opt1"])))
	}
	if cfg.Opt2Device != "" {
		opt2Dhcp := cfg.Opt2Mode == "static" && cfg.Opt2DHCP
		opt2Desc := "OPT2 (Joined Network / Non-authoritative)"
		if opt2Dhcp {
			opt2Desc = "OPT2 (Authoritative Network)"
		}
		entries = append(entries, makeCoreYamlIfaceEntry("opt2", "lan", cfg.Opt2Device, cfg.Opt2Mode, opt2Dhcp, cfg.Opt2IP, "", opt2Desc, resolveIfaceMtuInt(ifacesMap["opt2"])))
	}
	for _, v := range validExtras {
		entry := yamlInterfaceConfigEntry{
			Name:        v.Name,
			Role:        v.Role,
			Device:      v.YamlDevice,
			Type:        v.Type,
			Enabled:     v.Enabled,
			DHCPServer:  v.DHCPServer,
			MTU:         v.MTU,
			Description: v.Description,
		}
		if v.Type == "static" && v.IPv4Address != "" {
			entry.IPv4Address = v.IPv4Address
		}
		if v.Type == "static" && v.IPv4Gateway != "" {
			entry.IPv4Gateway = v.IPv4Gateway
		}
		entries = append(entries, entry)
	}
	return entries
}

func marshalInterfacesYaml(entries []yamlInterfaceConfigEntry, existingYaml []byte) ([]byte, error) {
	var ifacesNode yaml.Node
	if err := ifacesNode.Encode(entries); err != nil {
		return nil, err
	}
	ifacesPtr := &ifacesNode
	if ifacesNode.Kind == yaml.DocumentNode && len(ifacesNode.Content) > 0 {
		ifacesPtr = ifacesNode.Content[0]
	}

	var doc yaml.Node
	hasExistingHeader := false
	parsedExisting := false
	if len(bytes.TrimSpace(existingYaml)) > 0 {
		if err := yaml.Unmarshal(existingYaml, &doc); err == nil && doc.Kind == yaml.DocumentNode && len(doc.Content) > 0 && doc.Content[0].Kind == yaml.MappingNode {
			parsedExisting = true
			rootMap := doc.Content[0]
			if findYamlMappingVal(rootMap, "interfaces") != nil {
				setYamlMappingKey(rootMap, "interfaces", ifacesPtr)
			} else {
				rootMap.Content = append([]*yaml.Node{buildYamlScalar("!!str", "interfaces"), ifacesPtr}, rootMap.Content...)
			}
			hasExistingHeader = strings.HasPrefix(strings.TrimSpace(string(existingYaml)), "#")
		}
	}

	if !parsedExisting {
		doc = yaml.Node{
			Kind: yaml.DocumentNode,
			Content: []*yaml.Node{
				{
					Kind: yaml.MappingNode,
					Tag:  "!!map",
					Content: []*yaml.Node{
						buildYamlScalar("!!str", "interfaces"), ifacesPtr,
						buildYamlScalar("!!str", "vlans"), {Kind: yaml.SequenceNode, Tag: "!!seq", Style: yaml.FlowStyle},
						buildYamlScalar("!!str", "bridges"), {Kind: yaml.SequenceNode, Tag: "!!seq", Style: yaml.FlowStyle},
						buildYamlScalar("!!str", "laggs"), {Kind: yaml.SequenceNode, Tag: "!!seq", Style: yaml.FlowStyle},
					},
				},
			},
		}
	}

	var buf bytes.Buffer
	if !hasExistingHeader {
		buf.WriteString(interfacesYamlHeader)
	}
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		_ = enc.Close()
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeInterfacesYamlToPaths(yamlPaths []string, entries []yamlInterfaceConfigEntry) {
	var existingYaml []byte
	for _, p := range yamlPaths {
		if data, err := os.ReadFile(p); err == nil && len(bytes.TrimSpace(data)) > 0 {
			existingYaml = data
			break
		}
	}
	yamlBytes, err := marshalInterfacesYaml(entries, existingYaml)
	if err != nil {
		log.Printf("[!] Warning: failed to marshal interfaces.yaml: %v", err)
		return
	}
	for _, p := range yamlPaths {
		writeSharedConfigFile(p, yamlBytes, 0660)
	}
}

func writeAtomicFile(path string, data []byte, dirMode, fileMode os.FileMode, groupName string) {
	dir := filepath.Dir(path)
	if dfi, err := os.Lstat(dir); err == nil && (dfi.Mode()&os.ModeSymlink) != 0 {
		return
	}
	_ = os.MkdirAll(dir, dirMode)
	if fi, err := os.Lstat(path); err == nil && (fi.Mode()&os.ModeSymlink) != 0 {
		return
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return
	}
	tmpPath := tmp.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return
	}
	_ = tmp.Sync()
	_ = tmp.Chmod(fileMode)
	if err := tmp.Close(); err != nil {
		return
	}
	if groupName != "" {
		if grp, err := user.LookupGroup(groupName); err == nil {
			if gid, err := strconv.Atoi(grp.Gid); err == nil {
				_ = os.Lchown(dir, -1, gid)
				_ = os.Lchown(tmpPath, -1, gid)
			}
		}
	}
	if fi, err := os.Lstat(path); err == nil && (fi.Mode()&os.ModeSymlink) != 0 {
		return
	}
	if err := os.Rename(tmpPath, path); err == nil {
		renamed = true
	}
}

func writeSharedConfigFile(path string, data []byte, mode os.FileMode) {
	writeAtomicFile(path, data, 0775, mode, "axonwall-api")
}

func sanitizeConfKey(name string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(name) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	return b.String()
}

type networkPersistPaths struct {
	etcDir                string
	varDir                string
	lockPath              string
	networkInterfacesPath string
	legacyIfacesDropin    string
	lockdownNftPath       string
}

func defaultNetworkPersistPaths() networkPersistPaths {
	return networkPersistPaths{
		etcDir:                "/etc/eluvixos",
		varDir:                "/var/lib/eluvixos",
		lockPath:              consoleDesiredStateLockPath("/etc/eluvixos", "/var/lib/eluvixos"),
		networkInterfacesPath: "/etc/network/interfaces",
		legacyIfacesDropin:    "/etc/network/interfaces.d/axonwall",
		lockdownNftPath:       "/usr/share/eluvixos/lockdown.nft",
	}
}

func normalizeNetworkConfig(cfg NetworkConfig) NetworkConfig {
	cfg.WanDevice = normalizeAssignedDevice(cfg.WanDevice)
	cfg.LanDevice = normalizeAssignedDevice(cfg.LanDevice)
	cfg.Opt1Device = normalizeAssignedDevice(cfg.Opt1Device)
	cfg.Opt2Device = normalizeAssignedDevice(cfg.Opt2Device)
	if cfg.WanMode == "" {
		cfg.WanMode = "dhcp"
	}
	if cfg.LanMode == "" {
		cfg.LanMode = "dhcp"
	}
	if cfg.Opt1Device != "" && cfg.Opt1Mode == "" {
		cfg.Opt1Mode = "dhcp"
	}
	if cfg.Opt2Device != "" && cfg.Opt2Mode == "" {
		cfg.Opt2Mode = "dhcp"
	}
	return cfg
}

func filterAndValidateExtraInterfaces(entries []map[string]interface{}) ([]validatedExtraIface, []map[string]interface{}) {
	var valid []validatedExtraIface
	var kept []map[string]interface{}
	for _, entry := range entries {
		v, reason, ok := validateExtraInterface(entry)
		if !ok {
			log.Printf("[!] Warning: dropping invalid extra interface %q: %s", rawExtraIfaceNameForLog(entry), reason)
			continue
		}
		valid = append(valid, v)
		kept = append(kept, entry)
	}
	return valid, kept
}

func persistNetworkInterfaces(cfg NetworkConfig) {
	persistNetworkInterfacesWithPaths(cfg, defaultNetworkPersistPaths())
}

func persistNetworkInterfacesWithPaths(cfg NetworkConfig, paths networkPersistPaths) {
	cfg = normalizeNetworkConfig(cfg)

	// 1. Update Web UI state first so we also retrieve any 5th+ interfaces from state.json
	extraIfaces := updateStateJSONWithPaths(cfg, paths.etcDir, paths.varDir, paths.lockPath)

	writePersistedNetworkFiles(cfg, extraIfaces, paths)
}

func writePersistedNetworkFiles(cfg NetworkConfig, extraIfaces []map[string]interface{}, paths networkPersistPaths) {
	cfg = normalizeNetworkConfig(cfg)
	validExtras, keptRawExtras := filterAndValidateExtraInterfaces(extraIfaces)

	// 2. Write interfaces.conf to both /etc/eluvixos and /var/lib/eluvixos/etc-axonwall
	var conf strings.Builder
	conf.WriteString(fmt.Sprintf("WAN_INTERFACE=%s\n", cfg.WanDevice))
	conf.WriteString(fmt.Sprintf("WAN_MODE=%s\n", cfg.WanMode))
	conf.WriteString(fmt.Sprintf("WAN_IPV4_ADDRESS=%s\n", cfg.WanIP))
	conf.WriteString(fmt.Sprintf("WAN_IPV4_GATEWAY=%s\n", cfg.WanGateway))
	conf.WriteString(fmt.Sprintf("WAN_DNS1=%s\n", cfg.WanDNS1))
	conf.WriteString(fmt.Sprintf("WAN_DNS2=%s\n", cfg.WanDNS2))
	conf.WriteString(fmt.Sprintf("LAN_INTERFACE=%s\n", cfg.LanDevice))
	conf.WriteString(fmt.Sprintf("LAN_MODE=%s\n", cfg.LanMode))
	conf.WriteString(fmt.Sprintf("LAN_IPV4_ADDRESS=%s\n", cfg.LanIP))
	conf.WriteString(fmt.Sprintf("LAN_DHCP_ENABLED=%t\n", cfg.LanDevice != "" && cfg.LanMode == "static" && cfg.LanDHCP))
	conf.WriteString(fmt.Sprintf("OPT1_INTERFACE=%s\n", cfg.Opt1Device))
	conf.WriteString(fmt.Sprintf("OPT1_MODE=%s\n", cfg.Opt1Mode))
	conf.WriteString(fmt.Sprintf("OPT1_IPV4_ADDRESS=%s\n", cfg.Opt1IP))
	conf.WriteString(fmt.Sprintf("OPT1_DHCP_ENABLED=%t\n", cfg.Opt1Device != "" && cfg.Opt1Mode == "static" && cfg.Opt1DHCP))
	conf.WriteString(fmt.Sprintf("OPT2_INTERFACE=%s\n", cfg.Opt2Device))
	conf.WriteString(fmt.Sprintf("OPT2_MODE=%s\n", cfg.Opt2Mode))
	conf.WriteString(fmt.Sprintf("OPT2_IPV4_ADDRESS=%s\n", cfg.Opt2IP))
	conf.WriteString(fmt.Sprintf("OPT2_DHCP_ENABLED=%t\n", cfg.Opt2Device != "" && cfg.Opt2Mode == "static" && cfg.Opt2DHCP))

	var allNames []string
	writeIfaceConf := func(name, role, dev, mode, ip, gw string, dhcpSrv bool) {
		if dev == "" {
			return
		}
		allNames = append(allNames, name)
		key := sanitizeConfKey(name)
		conf.WriteString(fmt.Sprintf("IFACE_%s_NAME=%s\n", key, name))
		conf.WriteString(fmt.Sprintf("IFACE_%s_DEVICE=%s\n", key, dev))
		conf.WriteString(fmt.Sprintf("IFACE_%s_ROLE=%s\n", key, role))
		conf.WriteString(fmt.Sprintf("IFACE_%s_MODE=%s\n", key, mode))
		conf.WriteString(fmt.Sprintf("IFACE_%s_IPV4_ADDRESS=%s\n", key, ip))
		conf.WriteString(fmt.Sprintf("IFACE_%s_IPV4_GATEWAY=%s\n", key, gw))
		conf.WriteString(fmt.Sprintf("IFACE_%s_DHCP_SERVER=%t\n", key, dhcpSrv))
	}
	writeIfaceConf("wan", "wan", cfg.WanDevice, cfg.WanMode, cfg.WanIP, cfg.WanGateway, false)
	writeIfaceConf("lan", "lan", cfg.LanDevice, cfg.LanMode, cfg.LanIP, "", cfg.LanMode == "static" && cfg.LanDHCP)
	writeIfaceConf("opt1", "lan", cfg.Opt1Device, cfg.Opt1Mode, cfg.Opt1IP, "", cfg.Opt1Mode == "static" && cfg.Opt1DHCP)
	writeIfaceConf("opt2", "lan", cfg.Opt2Device, cfg.Opt2Mode, cfg.Opt2IP, "", cfg.Opt2Mode == "static" && cfg.Opt2DHCP)
	for _, v := range validExtras {
		if !v.Enabled || v.Device == "" {
			continue
		}
		writeIfaceConf(v.Name, v.Role, v.Device, v.Type, v.IPv4Address, v.IPv4Gateway, v.DHCPServer)
	}
	conf.WriteString(fmt.Sprintf("AXONWALL_INTERFACES=%s\n", strings.Join(allNames, ",")))

	writeSharedConfigFile(filepath.Join(paths.etcDir, "interfaces.conf"), []byte(conf.String()), 0664)
	writeSharedConfigFile(filepath.Join(paths.varDir, "etc-axonwall", "interfaces.conf"), []byte(conf.String()), 0664)
	configuredStamp := []byte(time.Now().UTC().Format(time.RFC3339) + "\n")
	writeSharedConfigFile(filepath.Join(paths.etcDir, ".interfaces_configured"), configuredStamp, 0664)
	writeSharedConfigFile(filepath.Join(paths.varDir, "etc-axonwall", ".interfaces_configured"), configuredStamp, 0664)

	// 3. Write /etc/network/interfaces
	var ifaces strings.Builder
	ifaces.WriteString("# /etc/network/interfaces -- Generated by EluvixOS\n")
	ifaces.WriteString("# This file is managed by EluvixOS. Manual changes will be overwritten.\n\n")
	ifaces.WriteString("auto lo\n")
	ifaces.WriteString("iface lo inet loopback\n\n")

	writtenDevs := make(map[string]bool)

	// WAN
	if cfg.WanDevice != "" {
		writtenDevs[cfg.WanDevice] = true
		ifaces.WriteString(fmt.Sprintf("# WAN Interface\nauto %s\n", cfg.WanDevice))
		if cfg.WanMode == "static" && cfg.WanIP != "" {
			ipParts := strings.Split(cfg.WanIP, "/")
			ipAddr := ipParts[0]
			netmask := "255.255.255.0"
			if len(ipParts) > 1 {
				if c, err := strconv.Atoi(ipParts[1]); err == nil {
					netmask = cidrToNetmask(c)
				}
			}
			ifaces.WriteString(fmt.Sprintf("iface %s inet static\n", cfg.WanDevice))
			ifaces.WriteString(fmt.Sprintf("    address %s\n", ipAddr))
			ifaces.WriteString(fmt.Sprintf("    netmask %s\n", netmask))
			if cfg.WanGateway != "" {
				ifaces.WriteString(fmt.Sprintf("    gateway %s\n", cfg.WanGateway))
			}
			if cfg.WanDNS1 != "" || cfg.WanDNS2 != "" {
				dnsList := []string{}
				if cfg.WanDNS1 != "" {
					dnsList = append(dnsList, cfg.WanDNS1)
				}
				if cfg.WanDNS2 != "" {
					dnsList = append(dnsList, cfg.WanDNS2)
				}
				ifaces.WriteString(fmt.Sprintf("    dns-nameservers %s\n", strings.Join(dnsList, " ")))
			}
		} else {
			ifaces.WriteString(fmt.Sprintf("iface %s inet dhcp\n", cfg.WanDevice))
		}
		ifaces.WriteString("\n")
	}

	// LAN
	if cfg.LanDevice != "" && !writtenDevs[cfg.LanDevice] {
		writtenDevs[cfg.LanDevice] = true
		ifaces.WriteString(fmt.Sprintf("# LAN Interface\nauto %s\n", cfg.LanDevice))
		if cfg.LanMode == "dhcp" {
			ifaces.WriteString(fmt.Sprintf("iface %s inet dhcp\n", cfg.LanDevice))
		} else {
			ipAddr := "192.168.1.1"
			netmask := "255.255.255.0"
			if cfg.LanIP != "" {
				ipParts := strings.Split(cfg.LanIP, "/")
				ipAddr = ipParts[0]
				if len(ipParts) > 1 {
					if c, err := strconv.Atoi(ipParts[1]); err == nil {
						netmask = cidrToNetmask(c)
					}
				}
			}
			ifaces.WriteString(fmt.Sprintf("iface %s inet static\n", cfg.LanDevice))
			ifaces.WriteString(fmt.Sprintf("    address %s\n", ipAddr))
			ifaces.WriteString(fmt.Sprintf("    netmask %s\n", netmask))
		}
		ifaces.WriteString("\n")
	}

	// OPT1
	if cfg.Opt1Device != "" && !writtenDevs[cfg.Opt1Device] {
		writtenDevs[cfg.Opt1Device] = true
		ifaces.WriteString(fmt.Sprintf("# OPT1 Interface\nauto %s\n", cfg.Opt1Device))
		if cfg.Opt1Mode == "static" && cfg.Opt1IP != "" {
			ipParts := strings.Split(cfg.Opt1IP, "/")
			ipAddr := ipParts[0]
			netmask := "255.255.255.0"
			if len(ipParts) > 1 {
				if c, err := strconv.Atoi(ipParts[1]); err == nil {
					netmask = cidrToNetmask(c)
				}
			}
			ifaces.WriteString(fmt.Sprintf("iface %s inet static\n", cfg.Opt1Device))
			ifaces.WriteString(fmt.Sprintf("    address %s\n", ipAddr))
			ifaces.WriteString(fmt.Sprintf("    netmask %s\n", netmask))
		} else {
			ifaces.WriteString(fmt.Sprintf("iface %s inet dhcp\n", cfg.Opt1Device))
		}
		ifaces.WriteString("\n")
	}

	// OPT2
	if cfg.Opt2Device != "" && !writtenDevs[cfg.Opt2Device] {
		writtenDevs[cfg.Opt2Device] = true
		ifaces.WriteString(fmt.Sprintf("# OPT2 Interface\nauto %s\n", cfg.Opt2Device))
		if cfg.Opt2Mode == "static" && cfg.Opt2IP != "" {
			ipParts := strings.Split(cfg.Opt2IP, "/")
			ipAddr := ipParts[0]
			netmask := "255.255.255.0"
			if len(ipParts) > 1 {
				if c, err := strconv.Atoi(ipParts[1]); err == nil {
					netmask = cidrToNetmask(c)
				}
			}
			ifaces.WriteString(fmt.Sprintf("iface %s inet static\n", cfg.Opt2Device))
			ifaces.WriteString(fmt.Sprintf("    address %s\n", ipAddr))
			ifaces.WriteString(fmt.Sprintf("    netmask %s\n", netmask))
		} else {
			ifaces.WriteString(fmt.Sprintf("iface %s inet dhcp\n", cfg.Opt2Device))
		}
		ifaces.WriteString("\n")
	}

	// 5th+ interfaces from state.json
	for _, v := range validExtras {
		if !v.Enabled || v.Device == "" || writtenDevs[v.Device] {
			continue
		}
		writtenDevs[v.Device] = true
		ifaces.WriteString(fmt.Sprintf("# %s Interface\nauto %s\n", strings.ToUpper(v.Name), v.Device))
		if v.Type == "static" && v.IPv4Address != "" {
			ifaces.WriteString(fmt.Sprintf("iface %s inet static\n", v.Device))
			ifaces.WriteString(fmt.Sprintf("    address %s\n", v.IPv4IP))
			ifaces.WriteString(fmt.Sprintf("    netmask %s\n", v.IPv4Netmask))
			if v.IPv4Gateway != "" {
				ifaces.WriteString(fmt.Sprintf("    gateway %s\n", v.IPv4Gateway))
			}
		} else {
			ifaces.WriteString(fmt.Sprintf("iface %s inet dhcp\n", v.Device))
		}
		ifaces.WriteString("\n")
	}

	writeAtomicFile(paths.networkInterfacesPath, []byte(ifaces.String()), 0755, 0644, "")
	if paths.legacyIfacesDropin != "" {
		_ = os.Remove(paths.legacyIfacesDropin)
	}

	// 4. Sync /usr/share/eluvixos/lockdown.nft and live nftables anti-lockout rules so configured LAN/OPT interfaces are immediately reachable
	alEnabled, allowedIfaces, alPorts := readAntiLockoutFromStatePaths(paths.etcDir, paths.varDir)
	reconcileConsoleAntiLockoutNftWithPaths(cfg, keptRawExtras, allowedIfaces, alPorts, alEnabled, paths.lockdownNftPath)
}

func extractAntiLockoutSettings(alMap map[string]interface{}, validInternal map[string]bool) (bool, []string, []int) {
	enabled := true
	if alMap != nil {
		if b, ok := alMap["enabled"].(bool); ok {
			enabled = b
		}
	}

	var ifaces []string
	seen := make(map[string]bool)
	addIface := func(raw string) {
		norm := strings.ToLower(strings.TrimSpace(raw))
		if norm == "" || seen[norm] {
			return
		}
		if validInternal != nil && !validInternal[norm] {
			return
		}
		seen[norm] = true
		ifaces = append(ifaces, norm)
	}
	if alMap != nil {
		if rawList, ok := alMap["interfaces"].([]interface{}); ok {
			for _, item := range rawList {
				if s, ok := item.(string); ok {
					addIface(s)
				}
			}
		} else if rawStrList, ok := alMap["interfaces"].([]string); ok {
			for _, s := range rawStrList {
				addIface(s)
			}
		}
		if len(ifaces) == 0 {
			if single, ok := alMap["interface"].(string); ok {
				addIface(single)
			}
		}
	}
	if len(ifaces) == 0 {
		ifaces = []string{"lan"}
	}

	var ports []int
	seenPort := make(map[int]bool)
	addPort := func(p int) {
		if p >= 1 && p <= 65535 && !seenPort[p] {
			seenPort[p] = true
			ports = append(ports, p)
		}
	}
	if alMap != nil {
		switch rawPorts := alMap["ports"].(type) {
		case []interface{}:
			for _, item := range rawPorts {
				switch v := item.(type) {
				case float64:
					addPort(int(v))
				case int:
					addPort(v)
				case int64:
					addPort(int(v))
				}
			}
		case []int:
			for _, p := range rawPorts {
				addPort(p)
			}
		}
	}
	if len(ports) == 0 {
		ports = []int{22, 80, 443, 2966, 3000}
	}
	return enabled, ifaces, ports
}

func readAntiLockoutFromStatePaths(etcDir, varDir string) (bool, []string, []int) {
	var state map[string]interface{}
	if dataVar, errVar := os.ReadFile(filepath.Join(varDir, "state.json")); errVar == nil {
		_ = json.Unmarshal(dataVar, &state)
	} else if data, err := os.ReadFile(filepath.Join(etcDir, "state.json")); err == nil {
		_ = json.Unmarshal(data, &state)
	}
	if state != nil {
		if sysMap, ok := state["system"].(map[string]interface{}); ok {
			if alMap, ok := sysMap["antiLockout"].(map[string]interface{}); ok {
				return extractAntiLockoutSettings(alMap, nil)
			}
		}
	}
	return extractAntiLockoutSettings(nil, nil)
}

func writeSystemYamlAntiLockout(allowedIfaces []string) {
	writeSystemYamlAntiLockoutWithOptions(allowedIfaces, []int{22, 80, 443, 2966, 3000}, true)
}

func writeSystemYamlAntiLockoutWithOptions(allowedIfaces []string, ports []int, enabled bool) {
	writeSystemYamlAntiLockoutToPaths(
		[]string{"/etc/eluvixos/system.yaml", "/var/lib/eluvixos/etc-axonwall/system.yaml"},
		allowedIfaces,
		ports,
		enabled,
	)
}

func buildYamlScalar(tag, val string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: val}
}

func setYamlMappingKey(m *yaml.Node, key string, val *yaml.Node) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content[i+1] = val
			return
		}
	}
	m.Content = append(m.Content, buildYamlScalar("!!str", key), val)
}

func findYamlMappingVal(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func buildAntiLockoutYamlNode(enabled bool, allowedIfaces []string, ports []int) *yaml.Node {
	if len(allowedIfaces) == 0 {
		allowedIfaces = []string{"lan"}
	}
	if len(ports) == 0 {
		ports = []int{22, 80, 443, 2966, 3000}
	}
	enabledVal := "false"
	if enabled {
		enabledVal = "true"
	}
	ifacesSeq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for _, it := range allowedIfaces {
		ifacesSeq.Content = append(ifacesSeq.Content, buildYamlScalar("!!str", it))
	}
	portsSeq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for _, p := range ports {
		portsSeq.Content = append(portsSeq.Content, buildYamlScalar("!!int", strconv.Itoa(p)))
	}
	return &yaml.Node{
		Kind: yaml.MappingNode,
		Tag:  "!!map",
		Content: []*yaml.Node{
			buildYamlScalar("!!str", "enabled"), buildYamlScalar("!!bool", enabledVal),
			buildYamlScalar("!!str", "interface"), buildYamlScalar("!!str", allowedIfaces[0]),
			buildYamlScalar("!!str", "interfaces"), ifacesSeq,
			buildYamlScalar("!!str", "ports"), portsSeq,
		},
	}
}

func writeSystemYamlAntiLockoutToPaths(paths []string, allowedIfaces []string, ports []int, enabled bool) {
	if len(allowedIfaces) == 0 {
		allowedIfaces = []string{"lan"}
	}
	if len(ports) == 0 {
		ports = []int{22, 80, 443, 2966, 3000}
	}

	for _, yamlPath := range paths {
		_ = os.MkdirAll(filepath.Dir(yamlPath), 0755)
		yamlData, readErr := os.ReadFile(yamlPath)
		var doc yaml.Node
		if readErr == nil && len(strings.TrimSpace(string(yamlData))) > 0 {
			if unmarshalErr := yaml.Unmarshal(yamlData, &doc); unmarshalErr != nil {
				// Never wipe an existing system.yaml if it fails to parse; leave user file intact.
				continue
			}
		} else {
			hostname, _ := os.Hostname()
			if hostname == "" {
				hostname = "axonwall"
			}
			defaultSeed := fmt.Sprintf("# ============================================================================\n# EluvixOS Firewall Configuration — /etc/eluvixos/system.yaml\n# ============================================================================\n\nsystem:\n  hostname: %s\n  domain: local\n  timezone: UTC\n  flowtableOffload: true\n  dnsServers:\n    - 1.1.1.1\n    - 8.8.8.8\n", hostname)
			_ = yaml.Unmarshal([]byte(defaultSeed), &doc)
		}

		if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
			doc = yaml.Node{
				Kind: yaml.DocumentNode,
				Content: []*yaml.Node{
					{Kind: yaml.MappingNode, Tag: "!!map"},
				},
			}
		}
		rootMap := doc.Content[0]
		sysNode := findYamlMappingVal(rootMap, "system")
		if sysNode == nil || sysNode.Kind != yaml.MappingNode {
			sysNode = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			setYamlMappingKey(rootMap, "system", sysNode)
		}
		setYamlMappingKey(sysNode, "antiLockout", buildAntiLockoutYamlNode(enabled, allowedIfaces, ports))

		var buf bytes.Buffer
		enc := yaml.NewEncoder(&buf)
		enc.SetIndent(2)
		if encErr := enc.Encode(&doc); encErr != nil {
			_ = enc.Close()
			continue
		}
		_ = enc.Close()
		writeSharedConfigFile(yamlPath, buf.Bytes(), 0660)
	}
}

func formatNftPortSet(ports []int) string {
	if len(ports) == 0 {
		ports = []int{22, 80, 443, 2966, 3000}
	}
	parts := make([]string, 0, len(ports))
	for _, p := range ports {
		if p >= 1 && p <= 65535 {
			parts = append(parts, strconv.Itoa(p))
		}
	}
	if len(parts) == 0 {
		return "{ 22, 80, 443, 2966, 3000 }"
	}
	return "{ " + strings.Join(parts, ", ") + " }"
}

func isNftIdentChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func skipNftSpaceAndComments(s string, i int) int {
	for i < len(s) {
		switch s[i] {
		case ' ', '\t', '\r', '\n':
			i++
		case '#':
			for i < len(s) && s[i] != '\n' {
				i++
			}
		default:
			return i
		}
	}
	return i
}

func skipNftString(s string, i int) int {
	i++
	for i < len(s) {
		if s[i] == '\\' && i+1 < len(s) {
			i += 2
			continue
		}
		if s[i] == '"' {
			return i + 1
		}
		i++
	}
	return i
}

func findNftMatchingBrace(s string, openIdx int) int {
	depth := 1
	i := openIdx + 1
	for i < len(s) {
		switch s[i] {
		case '#':
			for i < len(s) && s[i] != '\n' {
				i++
			}
		case '"':
			i = skipNftString(s, i)
		case '{':
			depth++
			i++
		case '}':
			depth--
			if depth == 0 {
				return i
			}
			i++
		default:
			i++
		}
	}
	return -1
}

// updateLockdownWanInterfaces updates ONLY the `set wan_interfaces` block in
// lockdown.nft, leaving all other sets/chains and their `elements = { ... }`
// declarations completely untouched.
func updateLockdownWanInterfaces(content string, elems []string) (string, bool) {
	blockStart, blockEnd := -1, -1
	for i := 0; i < len(content); {
		switch content[i] {
		case '#':
			for i < len(content) && content[i] != '\n' {
				i++
			}
			continue
		case '"':
			i = skipNftString(content, i)
			continue
		}
		if strings.HasPrefix(content[i:], "set") &&
			(i == 0 || !isNftIdentChar(content[i-1])) &&
			i+3 < len(content) && !isNftIdentChar(content[i+3]) {
			p := skipNftSpaceAndComments(content, i+3)
			if p > i+3 && strings.HasPrefix(content[p:], "wan_interfaces") &&
				(p+len("wan_interfaces") == len(content) || !isNftIdentChar(content[p+len("wan_interfaces")])) {
				openPos := skipNftSpaceAndComments(content, p+len("wan_interfaces"))
				if openPos < len(content) && content[openPos] == '{' {
					closePos := findNftMatchingBrace(content, openPos)
					if closePos != -1 {
						blockStart = openPos + 1
						blockEnd = closePos
						break
					}
				}
			}
		}
		i++
	}
	if blockStart == -1 || blockEnd == -1 {
		return content, false
	}

	body := content[blockStart:blockEnd]
	newElements := fmt.Sprintf("elements = { %s }", strings.Join(elems, ", "))
	for j := 0; j < len(body); {
		switch body[j] {
		case '#':
			for j < len(body) && body[j] != '\n' {
				j++
			}
			continue
		case '"':
			j = skipNftString(body, j)
			continue
		}
		if strings.HasPrefix(body[j:], "elements") &&
			(j == 0 || !isNftIdentChar(body[j-1])) &&
			(j+8 == len(body) || !isNftIdentChar(body[j+8])) {
			k := skipNftSpaceAndComments(body, j+8)
			if k < len(body) && body[k] == '=' {
				k = skipNftSpaceAndComments(body, k+1)
				if k < len(body) && body[k] == '{' {
					elemClose := findNftMatchingBrace(body, k)
					if elemClose != -1 {
						updatedBody := body[:j] + newElements + body[elemClose+1:]
						return content[:blockStart] + updatedBody + content[blockEnd:], true
					}
				}
			}
		}
		j++
	}

	if nlIdx := strings.LastIndexByte(body, '\n'); nlIdx != -1 {
		indent := "        "
		for _, line := range strings.Split(body, "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
				indent = line[:len(line)-len(strings.TrimLeft(line, " \t"))]
				break
			}
		}
		updatedBody := body[:nlIdx+1] + indent + newElements + "\n" + body[nlIdx+1:]
		return content[:blockStart] + updatedBody + content[blockEnd:], true
	}
	trimmed := strings.TrimSpace(body)
	var updatedBody string
	if trimmed == "" {
		updatedBody = " " + newElements + " "
	} else if strings.HasSuffix(trimmed, ";") {
		updatedBody = strings.TrimRight(body, " \t") + " " + newElements + " "
	} else {
		updatedBody = strings.TrimRight(body, " \t") + "; " + newElements + " "
	}
	return content[:blockStart] + updatedBody + content[blockEnd:], true
}

func reconcileConsoleAntiLockoutNft(cfg NetworkConfig, extraIfaces []map[string]interface{}) {
	alEnabled, allowedIfaces, alPorts := readAntiLockoutFromStatePaths("/etc/eluvixos", "/var/lib/eluvixos")
	reconcileConsoleAntiLockoutNftWithConfig(cfg, extraIfaces, allowedIfaces, alPorts, alEnabled)
}

func reconcileConsoleAntiLockoutNftWithConfig(cfg NetworkConfig, extraIfaces []map[string]interface{}, allowedIfaces []string, ports []int, alEnabled bool) {
	reconcileConsoleAntiLockoutNftWithPaths(cfg, extraIfaces, allowedIfaces, ports, alEnabled, "/usr/share/eluvixos/lockdown.nft")
}

func reconcileConsoleAntiLockoutNftWithPaths(cfg NetworkConfig, extraIfaces []map[string]interface{}, allowedIfaces []string, ports []int, alEnabled bool, lockdownPath string) {
	cfg.WanDevice = normalizeAssignedDevice(cfg.WanDevice)
	cfg.LanDevice = normalizeAssignedDevice(cfg.LanDevice)
	cfg.Opt1Device = normalizeAssignedDevice(cfg.Opt1Device)
	cfg.Opt2Device = normalizeAssignedDevice(cfg.Opt2Device)

	internalDevs := []struct {
		role string
		dev  string
	}{
		{"lan", cfg.LanDevice},
		{"opt1", cfg.Opt1Device},
		{"opt2", cfg.Opt2Device},
	}
	wanDevs := []string{}
	if cfg.WanDevice != "" {
		wanDevs = append(wanDevs, cfg.WanDevice)
	}
	validExtras, _ := filterAndValidateExtraInterfaces(extraIfaces)
	for _, v := range validExtras {
		if !v.Enabled || v.Device == "" {
			continue
		}
		if v.Role == "wan" || v.Role == "wan-delegated" {
			wanDevs = append(wanDevs, v.Device)
		} else {
			internalDevs = append(internalDevs, struct {
				role string
				dev  string
			}{v.Name, v.Device})
		}
	}

	internalSet := make(map[string]bool)
	for _, item := range internalDevs {
		if item.dev == "" {
			continue
		}
		internalSet[item.dev] = true
	}
	wanSet := make(map[string]bool)
	for _, wDev := range wanDevs {
		if wDev != "" {
			wanSet[wDev] = true
		}
	}

	if lData, lErr := os.ReadFile(lockdownPath); lErr == nil {
		content := string(lData)
		elemList := []string{`"wan0"`}
		if len(internalSet) > 0 {
			seenWan := map[string]bool{"wan0": true}
			for _, wDev := range wanDevs {
				if wDev != "" && !seenWan[wDev] && !internalSet[wDev] {
					elemList = append(elemList, fmt.Sprintf("%q", wDev))
					seenWan[wDev] = true
				}
			}
		}
		if updated, ok := updateLockdownWanInterfaces(content, elemList); ok && updated != content {
			writeAtomicFile(lockdownPath, []byte(updated), 0755, 0644, "")
		}
	}

	// Ensure wan_interfaces set in live nftables does not block LAN/OPT interfaces
	for _, item := range internalDevs {
		if item.dev != "" {
			_ = exec.Command("nft", "delete", "element", "inet", "axonwall", "wan_interfaces", fmt.Sprintf("{ %q }", item.dev)).Run()
		}
	}

	allowedSet := make(map[string]bool, len(allowedIfaces))
	for _, name := range allowedIfaces {
		if norm := strings.ToLower(strings.TrimSpace(name)); norm != "" {
			allowedSet[norm] = true
		}
	}
	portSet := formatNftPortSet(ports)

	// Inspect live chain rules (with handles) so we remove stale anti-lockout-* rules
	// for interfaces no longer permitted, and only insert rules for allowedIfaces.
	currentRulesOut, _ := exec.Command("nft", "-a", "list", "chain", "inet", "axonwall", "input").CombinedOutput()
	currentRules := string(currentRulesOut)
	reCommentHandle := regexp.MustCompile(`comment\s+"(anti-lockout(?:-[^"]+)?)"\s+#\s+handle\s+(\d+)`)
	for _, line := range strings.Split(currentRules, "\n") {
		m := reCommentHandle.FindStringSubmatch(line)
		if len(m) != 3 {
			continue
		}
		commentTag, handle := m[1], m[2]
		roleName := "lan"
		if commentTag != "anti-lockout" {
			roleName = strings.ToLower(strings.TrimPrefix(commentTag, "anti-lockout-"))
		}
		if !alEnabled || !allowedSet[roleName] {
			_ = exec.Command("nft", "delete", "rule", "inet", "axonwall", "input", "handle", handle).Run()
		}
	}

	if !alEnabled {
		return
	}

	// Re-read chain output after pruning stale rules so insertion check reflects current rules.
	if strings.Contains(currentRules, "anti-lockout") {
		if freshOut, err := exec.Command("nft", "list", "chain", "inet", "axonwall", "input").CombinedOutput(); err == nil {
			currentRules = string(freshOut)
		}
	}
	for _, entry := range internalDevs {
		if entry.dev == "" || wanSet[entry.dev] {
			continue
		}
		if !allowedSet[strings.ToLower(strings.TrimSpace(entry.role))] {
			continue
		}
		if !strings.Contains(currentRules, fmt.Sprintf(`iifname %q tcp dport`, entry.dev)) {
			_ = exec.Command(
				"nft", "insert", "rule", "inet", "axonwall", "input",
				"iifname", entry.dev,
				"tcp", "dport", portSet,
				"accept", "comment", fmt.Sprintf("\"anti-lockout-%s\"", entry.role),
			).Run()
		}
	}
}

func getWanIP() (string, string) {
	wan, _, _, _ := getInterfaceAssignments()
	ifaces := getInterfaces()
	for _, iface := range ifaces {
		if iface.Name == wan {
			for _, ip := range iface.IPs {
				if strings.Contains(ip, ".") && !strings.HasPrefix(ip, "127.") {
					return wan, strings.Split(ip, "/")[0]
				}
			}
			return wan, ""
		}
	}
	return wan, ""
}

func getPrimaryManagementIP() string {
	wan, lan, opt1, opt2 := getInterfaceAssignments()
	ifaces := getInterfaces()

	extractIPv4 := func(info InterfaceInfo) string {
		for _, ip := range info.IPs {
			if strings.Contains(ip, ".") && !strings.HasPrefix(ip, "127.") {
				return strings.Split(ip, "/")[0]
			}
		}
		return ""
	}

	// 1. Search LAN interface first (management is strictly allowed on LAN)
	for _, iface := range ifaces {
		if iface.Name == lan {
			if ip := extractIPv4(iface); ip != "" {
				return ip
			}
		}
	}

	// 2. Search OPT1 or OPT2 interfaces if assigned and UP
	for _, target := range []string{opt1, opt2} {
		if target == "" {
			continue
		}
		for _, iface := range ifaces {
			if iface.Name == target && iface.Carrier == "UP" {
				if ip := extractIPv4(iface); ip != "" {
					return ip
				}
			}
		}
	}

	// 3. Fallback to any non-WAN interface with an IPv4 address
	for _, iface := range ifaces {
		if iface.Name != wan && iface.Carrier == "UP" {
			if ip := extractIPv4(iface); ip != "" {
				return ip
			}
		}
	}

	// 4. Default LAN IP when no interface has an active lease/address yet
	return "192.168.1.1"
}

func clearScreen() {
	fmt.Print("\033[H\033[2J")
}

// generateRandomAdminPassword returns a fresh per-install admin password:
// 16 random bytes, hex-encoded (32 chars). Audit C4: the factory default
// "axonwall" is gone; a password must either be provisioned (admin.env /
// initial-admin-password, e.g. by the installer) or set interactively.
func generateRandomAdminPassword() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func getAdminCredentials() (string, string) {
	adminUser := "admin"
	adminPass := ""
	foundPass := false

	// 1. Check persistent and system admin.env / axonwall.env configuration files
	envCandidates := []string{
		"/var/lib/eluvixos/etc-axonwall/admin.env",
		"/etc/eluvixos/admin.env",
		"/var/lib/eluvixos/etc-axonwall/axonwall.env",
		"/etc/eluvixos/axonwall.env",
	}

	for _, envFile := range envCandidates {
		if data, err := os.ReadFile(envFile); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				line = strings.TrimSpace(line)
				if strings.HasPrefix(line, "ADMIN_USER=") {
					adminUser = strings.TrimPrefix(line, "ADMIN_USER=")
				} else if strings.HasPrefix(line, "LOCAL_ADMIN_USER=") {
					adminUser = strings.TrimPrefix(line, "LOCAL_ADMIN_USER=")
				} else if strings.HasPrefix(line, "ADMIN_PASSWORD_HASH=") {
					adminPass = strings.TrimPrefix(line, "ADMIN_PASSWORD_HASH=")
					foundPass = true
				} else if strings.HasPrefix(line, "LOCAL_ADMIN_PASSWORD=") && !foundPass {
					adminPass = strings.TrimPrefix(line, "LOCAL_ADMIN_PASSWORD=")
					foundPass = true
				}
			}
			if foundPass {
				return adminUser, adminPass
			}
		}
	}

	// 2. Check initial generated random password files if not yet changed
	seedCandidates := []string{
		"/var/lib/eluvixos/etc-axonwall/initial-admin-password",
		"/etc/eluvixos/initial-admin-password",
	}
	for _, seedFile := range seedCandidates {
		if data, err := os.ReadFile(seedFile); err == nil {
			p := strings.TrimSpace(string(data))
			if p != "" {
				adminPass = p
				return adminUser, adminPass
			}
		}
	}

	// 3. No configured password: fail closed. Audit C4: there is no
	// factory-default password any more. Callers (authenticateConsole)
	// must force the operator to set one. On live/installer media a
	// random per-install password is provisioned instead, below.
	if adminPass == "" && isLiveMode() {
		if randomPass, err := generateRandomAdminPassword(); err == nil {
			for _, seedFile := range []string{
				"/etc/eluvixos/initial-admin-password",
				"/var/lib/eluvixos/etc-axonwall/initial-admin-password",
			} {
				if err := os.MkdirAll(filepath.Dir(seedFile), 0700); err == nil {
					if err := os.WriteFile(seedFile, []byte(randomPass+"\n"), 0600); err == nil {
						return adminUser, randomPass
					}
				}
			}
		}
	}

	return adminUser, adminPass
}

func hashPassword(pass string) (string, error) {
	saltBytes := make([]byte, 16)
	if _, err := rand.Read(saltBytes); err != nil {
		return "", err
	}
	saltHex := hex.EncodeToString(saltBytes)
	// scrypt N=16384, r=8, p=1, keyLen=64 to match Node.js crypto.scryptSync(pass, salt, 64)
	dk, err := scrypt.Key([]byte(pass), []byte(saltHex), 16384, 8, 1, 64)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("scrypt$%s$%s", saltHex, hex.EncodeToString(dk)), nil
}

func verifyPassword(inputPass, expectedPassOrHash string) bool {
	if strings.HasPrefix(expectedPassOrHash, "scrypt$") {
		parts := strings.Split(expectedPassOrHash, "$")
		if len(parts) == 3 {
			salt := parts[1]
			expectedHash := parts[2]
			dk, err := scrypt.Key([]byte(inputPass), []byte(salt), 16384, 8, 1, 64)
			if err != nil {
				return false
			}
			derivedHex := hex.EncodeToString(dk)
			return subtle.ConstantTimeCompare([]byte(derivedHex), []byte(expectedHash)) == 1
		}
		return false
	}
	return subtle.ConstantTimeCompare([]byte(inputPass), []byte(expectedPassOrHash)) == 1
}

// Lab 2026-12-15 (SSHA512 trap): audit H-04 minted {SSHA512}, but
// slapd cannot verify it without the contrib pw-sha2 module, which
// bootstrap never loaded and the directory-ldap package set does
// not install — binds failed Invalid credentials (49) live. Mint
// only {SSHA} (SHA-1, 16-byte salt), the same scheme the daemon
// uses (apps/eluvixd/engine/slapd_bootstrap.go), until pw-sha2 is
// packaged + loaded + reconciled. verifySSHA still accepts
// {SSHA512} entries for recognition/re-hash. Constant-time compare.
func hashSSHA(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("failed to generate salt: %w", err)
	}
	h := sha1.New()
	h.Write([]byte(password))
	h.Write(salt)
	digest := append(h.Sum(nil), salt...)
	return "{SSHA}" + base64.StdEncoding.EncodeToString(digest), nil
}

func verifySSHA(password, sshaHash string) bool {
	switch {
	case strings.HasPrefix(sshaHash, "{SSHA512}"):
		raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(sshaHash, "{SSHA512}"))
		if err != nil || len(raw) <= sha512.Size {
			return false
		}
		digest := raw[:sha512.Size]
		salt := raw[sha512.Size:]
		h := sha512.New()
		h.Write([]byte(password))
		h.Write(salt)
		return subtle.ConstantTimeCompare(h.Sum(nil), digest) == 1
	case strings.HasPrefix(sshaHash, "{SSHA}"):
		// Current scheme: the only one stock slapd verifies.
		raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(sshaHash, "{SSHA}"))
		if err != nil || len(raw) <= sha1.Size {
			return false
		}
		digest := raw[:sha1.Size]
		salt := raw[sha1.Size:]
		h := sha1.New()
		h.Write([]byte(password))
		h.Write(salt)
		return subtle.ConstantTimeCompare(h.Sum(nil), digest) == 1
	default:
		return false
	}
}

func readPassword(reader *bufio.Reader, prompt string) (string, error) {
	fmt.Print(prompt)
	cmd := exec.Command("stty", "-echo")
	cmd.Stdin = os.Stdin
	_ = cmd.Run()

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
	stopSig := make(chan struct{})
	defer func() {
		close(stopSig)
		signal.Stop(sigChan)
		restore := exec.Command("stty", "echo")
		restore.Stdin = os.Stdin
		_ = restore.Run()
		fmt.Println()
	}()

	go func() {
		select {
		case <-sigChan:
			restore := exec.Command("stty", "echo")
			restore.Stdin = os.Stdin
			_ = restore.Run()
			fmt.Println()
			os.Exit(130)
		case <-stopSig:
			return
		}
	}()

	line, err := reader.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

func detectInstalledEdition() string {
	// D-M9 (marker): the canonical edition file first, then the legacy
	// markers — same order as axonwall-update.
	if edition := readEditionFile(); edition != "" {
		return edition
	}
	if _, err := os.Stat("/etc/eluvixos/.k3s-edition"); err == nil {
		return "k3s-storage"
	}
	if _, err := os.Stat("/etc/eluvixos/.vault-edition"); err == nil {
		return "vault"
	}
	if _, err := os.Stat("/etc/eluvixos/.minimal-edition"); err == nil {
		return "minimal"
	}
	if _, err := os.Stat("/etc/eluvixos/.beaver-edition"); err == nil {
		return "beaver"
	}
	return "axonwall"
}

func isNastyMapMenuAvailable() bool {
	if !isAxonwallFirewallMenuAvailable() {
		return false
	}
	if detectInstalledEdition() != "minimal" {
		return true
	}
	_, err := exec.LookPath("nmap")
	return err == nil
}

func isAxonwallFirewallMenuAvailable() bool {
	ed := detectInstalledEdition()
	return ed == "axonwall" || ed == "minimal" || ed == "beaver" || isLiveMode()
}

func isK3sAgentHost() bool {
	if _, err := os.Stat("/etc/rancher/k3s/agent-mode"); err == nil {
		return true
	}
	for _, envPath := range []string{"/etc/eluvixos/.k3s-edition", "/etc/eluvixos/k3s-storage.env"} {
		if data, err := os.ReadFile(envPath); err == nil {
			s := string(data)
			if strings.Contains(s, "K3S_ROLE=agent") || strings.Contains(s, "K3S_ROLE='agent'") || strings.Contains(s, `K3S_ROLE="agent"`) {
				return true
			}
		}
	}
	return unitExistsAny([]string{"/etc/systemd/system/k3s-agent.service", "/usr/lib/systemd/system/k3s-agent.service"}) &&
		!unitExistsAny([]string{"/etc/systemd/system/k3s.service", "/usr/lib/systemd/system/k3s.service"})
}

func authenticateConsole(reader *bufio.Reader) (string, bool) {
	clearScreen()
	hostname, osName, _, _, _, _ := getSystemInfo()
	primaryIP := getPrimaryManagementIP()
	edition := detectInstalledEdition()

	loginTitle := "                       EluvixOS Appliance Console Login                         "
	switch edition {
	case "minimal":
		loginTitle = "                   EluvixOS Minimal Appliance Console Login                     "
	case "k3s-storage":
		loginTitle = "               EluvixOS K3s + ZFS Storage Host Console Login                    "
	case "vault":
		loginTitle = "             EluvixOS Permafrost Vault Appliance Console Login                  "
	case "beaver":
		loginTitle = "                  EluvixOS Beaver Log Server Console Login                     "
	}

	fmt.Printf("%s%s", colorCyan, colorBold)
	fmt.Println("================================================================================")
	fmt.Println(loginTitle)
	fmt.Println("================================================================================")
	fmt.Printf("%s", colorReset)
	fmt.Printf(" Hostname: %s\n", hostname)
	fmt.Printf(" Platform: %s\n", osName)
	switch edition {
	case "k3s-storage":
		fmt.Printf(" K3s API Endpoint (LAN): https://%s:6443  (SSH: port 22)\n", primaryIP)
	case "vault":
		for _, line := range vaultLoginEndpointLines(primaryIP, "/etc/eluvixos") {
			fmt.Println(line)
		}
	case "beaver":
		fmt.Printf(" Log Ingest (TLS): %s:6514  Loki: https://logs.axonwall.local\n", primaryIP)
	default:
		fmt.Printf(" Web Management Console (LAN): https://%s:2966\n", primaryIP)
		wanDev, wanIP := getWanIP()
		if wanIP != "" {
			fmt.Printf(" WAN Status (%s): %s (Web/SSH Inbound Blocked)\n", wanDev, wanIP)
		}
	}
	fmt.Println("--------------------------------------------------------------------------------")
	fmt.Println(" Authentication required. Please enter appliance credentials to proceed.")
	// Audit C4: progressive lockout after 5 failed attempts. The lockout
	// is checked before any prompt so a locked-out console cannot be
	// brute-forced, and the delay doubles after each further failure
	// (5m, 10m, 20m, 40m, capped at 60m).
	loadConsoleLockoutState()
	if time.Now().Before(consoleLockoutUntil) {
		fmt.Printf(" %s[!] Console locked after repeated failed logins. Try again after %s.%s\n", colorRed, consoleLockoutUntil.Format(time.RFC3339), colorReset)
		time.Sleep(2 * time.Second)
		return "", false
	}
	hasChanged := false
	for _, f := range []string{"/var/lib/eluvixos/.password_changed", "/etc/eluvixos/.password_changed"} {
		if _, err := os.Stat(f); err == nil {
			hasChanged = true
			break
		}
	}
	// Audit C4: no default password is ever printed here. A first-boot
	// password is a random per-install value provisioned by the
	// installer, and it must be changed on first login (below).
	if !hasChanged {
		fmt.Printf(" %s[First login: the initial admin password must be changed after login.]%s\n", colorYellow, colorReset)
	}
	fmt.Println("--------------------------------------------------------------------------------")
	fmt.Println()

	expectedUser, expectedPass := getAdminCredentials()
	if expectedPass == "" {
		fmt.Printf("%s[!] No appliance administrator password configured or discovered in persistent storage.%s\n", colorYellow, colorBold)
		fmt.Println("    An administrator password must be set before accessing the console.")
		fmt.Println()
		actionResetAdminPassword(reader)
		expectedUser, expectedPass = getAdminCredentials()
		if expectedPass != "" {
			fmt.Printf("\n%s[✓] Administrator credentials configured successfully. Entering console session...%s\n", colorGreen, colorReset)
			time.Sleep(500 * time.Millisecond)
			return expectedUser, true
		}
		fmt.Printf("\n%s[!] Administrator password configuration was not completed.%s\n", colorRed, colorReset)
		pause(reader)
		return "", false
	}

	fmt.Print(" Username: ")
	username, err := reader.ReadString('\n')
	if err != nil {
		if err == io.EOF {
			os.Exit(0)
		}
		time.Sleep(1 * time.Second)
		return "", false
	}
	username = strings.TrimSpace(username)
	if username == "" {
		return "", false
	}

	password, err := readPassword(reader, " Password: ")
	if err != nil {
		if err == io.EOF {
			os.Exit(0)
		}
		time.Sleep(1 * time.Second)
		return "", false
	}

	// Verify constant-time match for configured administrator account
	// (only permit root/admin alias when the configured admin user is still "admin").
	userMatches := subtle.ConstantTimeCompare([]byte(username), []byte(expectedUser)) == 1 ||
		(expectedUser == "admin" && subtle.ConstantTimeCompare([]byte(username), []byte("root")) == 1)
	passMatches := verifyPassword(password, expectedPass)

	if userMatches && passMatches {
		consoleLoginFailures = 0
		consoleLockoutUntil = time.Time{}
		saveConsoleLockoutState()
		// Audit C4: force a password change on first login. The initial
		// (installer-provisioned, random) password is single-use: the
		// operator must set their own password before any console
		// session is granted, and must log in again with it.
		if !hasChanged {
			fmt.Printf("\n%s[!] First login with the initial password: you must set a new admin password before proceeding.%s\n", colorYellow, colorReset)
			actionResetAdminPassword(reader)
			// actionResetAdminPassword returns void, so confirm via the
			// .password_changed marker it writes on success before
			// claiming the change happened.
			changed := false
			for _, f := range []string{"/var/lib/eluvixos/.password_changed", "/etc/eluvixos/.password_changed"} {
				if _, err := os.Stat(f); err == nil {
					changed = true
					break
				}
			}
			if changed {
				fmt.Printf("\n%s[!] Password changed. Please log in again with the new password.%s\n", colorYellow, colorReset)
			} else {
				fmt.Printf("\n%s[!] Password was not changed. Please log in again to retry.%s\n", colorYellow, colorReset)
			}
			time.Sleep(1 * time.Second)
			return "", false
		}
		fmt.Printf("\n%s[✓] Access granted. Initializing console session...%s\n", colorGreen, colorReset)
		time.Sleep(300 * time.Millisecond)
		return username, true
	}

	// Audit C4: progressive lockout. The fixed 1.5s sleep stays as a
	// minimum throttle; after 5 failures the console locks out for
	// 5 minutes, doubling thereafter (capped at 60 minutes).
	consoleLoginFailures++
	if consoleLoginFailures >= consoleMaxFailures {
		consoleLockoutUntil = time.Now().Add(consoleLockoutDelay())
	}
	saveConsoleLockoutState()
	time.Sleep(1500 * time.Millisecond) // Throttling brute-force attempts
	fmt.Printf("\n%s[!] Login incorrect.%s\n\n", colorRed, colorReset)
	time.Sleep(1 * time.Second)
	return "", false
}

func detectLiveMode(cmdline string, statExists func(string) bool) bool {
	if strings.Contains(cmdline, "slot=A") || strings.Contains(cmdline, "slot=B") || strings.Contains(cmdline, "root=LABEL=axon_root") || strings.Contains(cmdline, "root=LABEL=axon_btrfs") || strings.Contains(cmdline, "rootfstype=btrfs") || strings.Contains(cmdline, "root=ZFS=") {
		return false
	}
	if strings.Contains(cmdline, "boot=live") || strings.Contains(cmdline, "axonwall_install=1") || strings.Contains(cmdline, "axonwall.install=1") || strings.Contains(cmdline, "axonwall.unattended=1") {
		return true
	}
	if statExists("/run/live/medium") {
		return true
	}
	if statExists("/etc/eluvixos/install-mode") || statExists("/var/lib/eluvixos/install-mode") {
		return false
	}
	// Audit C5: live mode is decided ONLY by live-media markers above.
	// The old heuristic — the mere presence of /usr/local/bin/axonwall-install
	// — misclassified an installed system as live media and skipped console
	// authentication entirely (full menu, including a root shell). The
	// installer binary may legitimately remain on an installed system, so
	// its presence proves nothing about the boot medium.
	return false
}

func isLiveMode() bool {
	cmdline := ""
	if data, err := os.ReadFile("/proc/cmdline"); err == nil {
		cmdline = string(data)
	}
	return detectLiveMode(cmdline, func(path string) bool {
		_, err := os.Stat(path)
		return err == nil
	})
}

func readInstalledMode() string {
	for _, path := range []string{"/etc/eluvixos/install-mode", "/var/lib/eluvixos/install-mode"} {
		if data, err := os.ReadFile(path); err == nil {
			mode := strings.TrimSpace(string(data))
			if mode != "" {
				return mode
			}
		}
	}
	if data, err := os.ReadFile("/proc/cmdline"); err == nil {
		cmd := string(data)
		switch {
		case strings.Contains(cmd, "slot=A") || strings.Contains(cmd, "slot=B"):
			return "ab"
		case strings.Contains(cmd, "root=ZFS="):
			return "zbm"
		case strings.Contains(cmd, "axon_btrfs") || strings.Contains(cmd, "rootfstype=btrfs"):
			return "btrfs"
		case strings.Contains(cmd, "root=LABEL=axon_root"):
			return "rolling"
		}
	}
	return "installed"
}

func printHeader() {
	clearScreen()
	hostname, osName, kernel, uptime, loadAvg, memStr := getSystemInfo()
	primaryIP := getPrimaryManagementIP()
	edition := detectInstalledEdition()

	fmt.Printf("%s%s", colorCyan, colorBold)
	fmt.Println("  █████╗ ██╗  ██╗ ██████╗ ███╗   ██╗██╗    ██╗ █████╗ ██╗     ██╗     ")
	fmt.Println(" ██╔══██╗╚██╗██╔╝██╔═══██╗████╗  ██║██║    ██║██╔══██╗██║     ██║     ")
	fmt.Println(" ███████║ ╚███╔╝ ██║   ██║██╔██╗ ██║██║ █╗ ██║███████║██║     ██║     ")
	fmt.Println(" ██╔══██║ ██╔██╗ ██║   ██║██║╚██╗██║██║███╗██║██╔══██║██║     ██║     ")
	fmt.Println(" ██║  ██║██╔╝ ██╗╚██████╔╝██║ ╚████║╚███╔███╔╝██║  ██║███████╗███████╗")
	fmt.Println(" ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝ ╚══╝╚══╝ ╚═╝  ╚═╝╚══════╝╚══════╝")
	fmt.Printf("%s", colorReset)
	switch edition {
	case "minimal":
		fmt.Printf("         %sHardened Minimal EluvixOS Appliance (Reduced Attack Surface)%s\n\n", colorBold, colorReset)
	case "k3s-storage":
		fmt.Printf("       %sBarebones K3s + OpenZFS + OpenEBS ZFS-LocalPV Storage Host%s\n\n", colorBold, colorReset)
	case "vault":
		fmt.Printf("        %sHardened Immutable WORM Backup Appliance (Eluvix Permafrost)%s\n\n", colorBold, colorReset)
	case "beaver":
		fmt.Printf("        %sBeaver Log Server (TLS Syslog + Loki + Immutable Archive)%s\n\n", colorBold, colorReset)
	default:
		fmt.Printf("           %sEnterprise Linux Next-Generation Firewall%s\n\n", colorBold, colorReset)
	}

	fmt.Printf(" %sHost:%s %-18s %sOS:%s %-25s %sUptime:%s %s\n",
		colorDim, colorReset, hostname,
		colorDim, colorReset, osName,
		colorDim, colorReset, uptime)

	fmt.Printf(" %sKernel:%s %-16s %sLoad:%s %-23s %sMemory:%s %s\n",
		colorDim, colorReset, kernel,
		colorDim, colorReset, loadAvg,
		colorDim, colorReset, memStr)

	fmt.Println("--------------------------------------------------------------------------------")
	switch edition {
	case "k3s-storage":
		fmt.Printf(" %sK3s API Endpoint :%s %shttps://%s:6443%s  (OpenZFS Pool: %stank%s)\n",
			colorBold, colorReset,
			colorGreen+colorBold, primaryIP, colorReset,
			colorCyan+colorBold, colorReset)
	case "vault":
		fmt.Printf(" %sVault S3 Endpoint :%s %shttps://%s:8333%s\n",
			colorBold, colorReset,
			colorGreen+colorBold, primaryIP, colorReset)
		fmt.Printf(" %sPermafrost Console:%s %shttps://%s:8443%s\n",
			colorBold, colorReset,
			colorCyan+colorBold, primaryIP, colorReset)
		if isVaultPbsEnabled("/etc/eluvixos") {
			fmt.Printf(" %sPBS Datastore API :%s %shttps://%s:8007%s\n",
				colorBold, colorReset,
				colorGreen+colorBold, primaryIP, colorReset)
		}
	default:
		fmt.Printf(" %sWeb Console (LAN):%s %shttps://%s:2966%s\n",
			colorBold, colorReset,
			colorGreen+colorBold, primaryIP, colorReset)
		wanDev, wanIP := getWanIP()
		if wanIP != "" {
			fmt.Printf(" %sWAN Interface (%s):%s %s  %s[Inbound Web/SSH Blocked]%s\n",
				colorBold, wanDev, colorReset,
				wanIP,
				colorRed+colorBold, colorReset)
		}
	}
	fmt.Printf(" %sConsole User:%s %s%s%s (Authenticated)\n",
		colorBold, colorReset,
		colorCyan+colorBold, currentSessionUser, colorReset)
	fmt.Println("--------------------------------------------------------------------------------")
	if isLiveMode() {
		fmt.Printf(" %s⚡ LIVE INSTALLATION MEDIA — PRE-INSTALL PREPARATION & CLI CHOOSER%s\n", colorYellow+colorBold, colorReset)
		fmt.Printf(" %s• Use [2] Assign Interfaces, [3] Configure IP/DHCP, or [9] Root Shell (Partition Disks)%s\n", colorDim, colorReset)
		fmt.Printf(" %s• When ready to install EluvixOS to permanent storage, select [12] or press [I]%s\n", colorCyan+colorBold, colorReset)
		fmt.Println("--------------------------------------------------------------------------------")
	}

	// Interfaces Summary Table
	fmt.Printf(" %s%-14s %-10s %-12s %-19s %s%s\n",
		colorDim, "INTERFACE", "CARRIER", "SPEED", "MAC ADDRESS", "IP ADDRESSES", colorReset)

	wan, lan, opt1, opt2 := getInterfaceAssignments()
	ifaces := getInterfaces()
	for _, iface := range ifaces {
		carrierTag := colorRed + "[DOWN]" + colorReset
		if iface.Carrier == "UP" {
			carrierTag = colorGreen + "[ UP ]" + colorReset
		}

		ipDisplay := "-"
		if len(iface.IPs) > 0 {
			ipDisplay = strings.Join(iface.IPs, ", ")
		}

		role := ""
		switch iface.Name {
		case wan:
			role = " (WAN)"
		case lan:
			role = " (LAN)"
		case opt1:
			role = " (OPT1)"
		case opt2:
			role = " (OPT2)"
		}

		ifaceLabel := fmt.Sprintf("%-14s", iface.Name+role)
		fmt.Printf(" %s %-19s %-12s %-19s %s\n",
			colorBold+ifaceLabel+colorReset,
			carrierTag,
			iface.Speed,
			iface.MAC,
			colorCyan+ipDisplay+colorReset,
		)
	}

	fmt.Println("================================================================================")
	fmt.Println("  1) Interfaces Overview & Physical Link Status")
	fmt.Println("  2) Assign Network Interfaces (WAN, LAN, OPT1, OPT2)")
	fmt.Println("  3) Configure Interface IP & DHCP (WAN, LAN, OPT1, OPT2)")
	fmt.Println("  4) Reset the Admin Password")
	if isAxonwallFirewallMenuAvailable() {
		fmt.Println("  5) Break-Glass Disable / Reset TOTP MFA")
	}
	fmt.Println("  6) Network Diagnostics (Ping, DNS Lookup)")
	if isAxonwallFirewallMenuAvailable() {
		fmt.Println("  7) Display Web Console Scannable QR Code")
	}
	switch edition {
	case "k3s-storage":
		fmt.Println("  8) Restart K3s & OpenZFS Storage Services")
	case "vault":
		fmt.Println("  8) Restart Permafrost Vault (S3, :8443 UI & PBS) Services")
	case "beaver":
		fmt.Println("  8) Restart Beaver Log Ingest & Loki Services")
	default:
		fmt.Println("  8) Restart EluvixOS Core Services")
	}
	if isLiveMode() {
		fmt.Println("  9) Drop to Root Shell (Partition Disks & Preparatory Tasks)")
	} else {
		fmt.Println("  9) Drop to Root Shell")
	}
	fmt.Println(" 10) Reboot Appliance")
	fmt.Println(" 11) Power Off System")
	if isLiveMode() {
		fmt.Printf(" %s12) Install EluvixOS to Storage Disk (A/B + RAID + OpenZFS) [Press I]%s\n", colorGreen+colorBold, colorReset)
	} else {
		fmt.Println(" 12) Advanced & Recovery Menu")
	}
	switch edition {
	case "k3s-storage":
		fmt.Printf("  %sS) K3s Cluster, OpenZFS Pool & OpenEBS ZFS-LocalPV Status (axonwall-k3s-status)%s\n", colorGreen+colorBold, colorReset)
	case "vault":
		fmt.Printf("  %sS) Vault S3 Object-Lock & Storage Status (axonwall-vault-status)%s\n", colorGreen+colorBold, colorReset)
	}
	showNastyMap := isNastyMapMenuAvailable()
	if isAxonwallFirewallMenuAvailable() {
		fmt.Printf("  %sT) Launch Interactive Ink Web-Console & NastyMap TUI (axonwall-tui)%s\n", colorGreen+colorBold, colorReset)
		if showNastyMap {
			fmt.Printf("  %sN) Launch NastyMap Interactive Nmap Scanner & Topology TUI%s\n", colorCyan+colorBold, colorReset)
		}
		fmt.Printf("  %sA) Manage Anti-Lockout / Allowed Management Interfaces (LAN, OPT1, OPT2)%s\n", colorYellow, colorReset)
	}
	fmt.Printf("  %sE) Edit / Validate / Apply /etc/eluvixos/*.yaml Configuration Files%s\n", colorCyan, colorReset)
	fmt.Println("  0) Logout / Lock Console")
	fmt.Println("================================================================================")
	if isLiveMode() {
		if showNastyMap {
			fmt.Print(" Enter option [0-12, T, N, A, E, or I]: ")
		} else {
			fmt.Print(" Enter option [0-12, T, A, E, or I]: ")
		}
	} else if edition == "k3s-storage" || edition == "vault" {
		fmt.Print(" Enter option [0-12, S, or E]: ")
	} else if showNastyMap {
		fmt.Print(" Enter option [0-12, T, N, A, or E]: ")
	} else {
		fmt.Print(" Enter option [0-12, T, A, or E]: ")
	}
}

func actionInstallToDisk(reader *bufio.Reader) {
	RunNextGenInstallerTUI(reader)
}

func actionAdvancedMenu(reader *bufio.Reader) {
	for {
		clearScreen()
		hostname, _, _, _, _, _ := getSystemInfo()
		edition := detectInstalledEdition()
		mode := readInstalledMode()
		_, instErr := os.Stat("/usr/local/bin/axonwall-install")
		hasInstaller := instErr == nil

		fmt.Println("================================================================================")
		fmt.Printf("  %s=== Advanced & Recovery Menu ===%s\n", colorBold, colorReset)
		fmt.Printf("  Host: %s | Edition: %s | Mode: %s\n", hostname, edition, mode)
		fmt.Println("================================================================================")
		if hasInstaller {
			fmt.Printf("  %s1) Run EluvixOS Disk Installer Utility (WARNING: Active Installed System)%s\n", colorYellow+colorBold, colorReset)
		}
		fmt.Println("  2) View Last Installation Log (/var/log/eluvixos-install.log)")
		fmt.Println("  0) Return to Main Console Menu")
		fmt.Println("--------------------------------------------------------------------------------")
		fmt.Print(" Enter option [0-2]: ")

		choice, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		switch strings.ToUpper(strings.TrimSpace(choice)) {
		case "1", "I", "INSTALL":
			if hasInstaller {
				actionInstallToDisk(reader)
			} else {
				fmt.Printf("\n%s[!] Installer utility '/usr/local/bin/axonwall-install' is not present on this system.%s\n", colorRed, colorReset)
				pause(reader)
			}
		case "2", "L", "LOG":
			clearScreen()
			fmt.Println("=== Last Installation Log (/var/log/eluvixos-install.log) ===")
			if data, readErr := os.ReadFile("/var/log/eluvixos-install.log"); readErr != nil {
				fmt.Printf("\n%sNo installation log found at /var/log/eluvixos-install.log (%v).%s\n", colorYellow, readErr, colorReset)
			} else {
				lines := strings.Split(strings.TrimRight(string(data), "\r\n"), "\n")
				start := 0
				if len(lines) > 60 {
					start = len(lines) - 60
					fmt.Printf("%s(Showing last 60 of %d lines)%s\n\n", colorDim, len(lines), colorReset)
				}
				for _, line := range lines[start:] {
					fmt.Println(line)
				}
			}
			pause(reader)
		case "0", "B", "Q", "":
			return
		default:
			fmt.Println("Invalid selection. Press [Enter] to continue...")
			_, _ = reader.ReadString('\n')
		}
	}
}

func pause(reader *bufio.Reader) {
	fmt.Printf("\n%sPress [Enter] to return to the menu...%s", colorDim, colorReset)
	_, _ = reader.ReadString('\n')
}

func actionInterfacesOverview(reader *bufio.Reader) {
	clearScreen()
	fmt.Println("=== Network Interfaces Detailed Diagnostic ===")
	cmd := exec.Command("ip", "-br", "-c", "addr")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	_ = cmd.Run()

	fmt.Println("\n--- Routing Table ---")
	cmdRoute := exec.Command("ip", "route", "show")
	cmdRoute.Stdout = os.Stdout
	cmdRoute.Stderr = os.Stderr
	_ = cmdRoute.Run()

	pause(reader)
}

func actionAssignInterfaces(reader *bufio.Reader) {
	clearScreen()
	fmt.Println("=== Assign Network Interfaces (WAN, LAN, OPT1, OPT2) ===")
	fmt.Println("Detecting physical network devices...")
	fmt.Println()

	ifaces := getInterfaces()
	for i, iface := range ifaces {
		carrierTag := colorRed + "NO LINK" + colorReset
		if iface.Carrier == "UP" {
			carrierTag = colorGreen + "CARRIER UP (" + iface.Speed + ")" + colorReset
		}
		fmt.Printf(" [%d] %s (%s) - %s\n", i+1, iface.Name, iface.MAC, carrierTag)
	}

	currentWan := ""
	currentLan := ""
	currentOpt1 := ""
	currentOpt2 := ""
	if data, err := os.ReadFile("/etc/eluvixos/interfaces.conf"); err == nil {
		currentLan = ""
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "WAN_INTERFACE=") {
				currentWan = normalizeAssignedDevice(strings.TrimPrefix(line, "WAN_INTERFACE="))
			} else if strings.HasPrefix(line, "LAN_INTERFACE=") {
				currentLan = normalizeAssignedDevice(strings.TrimPrefix(line, "LAN_INTERFACE="))
			} else if strings.HasPrefix(line, "OPT1_INTERFACE=") {
				currentOpt1 = normalizeAssignedDevice(strings.TrimPrefix(line, "OPT1_INTERFACE="))
			} else if strings.HasPrefix(line, "OPT2_INTERFACE=") {
				currentOpt2 = normalizeAssignedDevice(strings.TrimPrefix(line, "OPT2_INTERFACE="))
			}
		}
	}

	wanPrompt := "none"
	if currentWan != "" {
		wanPrompt = currentWan
	}
	fmt.Printf("\nEnter WAN interface name [%s]: ", wanPrompt)
	wanIface, _ := reader.ReadString('\n')
	wanIface = resolveInterfaceInput(wanIface, currentWan, ifaces)

	lanPrompt := "none"
	if currentLan != "" {
		lanPrompt = currentLan
	}
	fmt.Printf("Enter LAN interface name [%s]: ", lanPrompt)
	lanIface, _ := reader.ReadString('\n')
	lanIface = resolveInterfaceInput(lanIface, currentLan, ifaces)

	opt1Prompt := "none"
	if currentOpt1 != "" {
		opt1Prompt = currentOpt1
	}
	fmt.Printf("Enter OPT1 interface name (Attached / Non-authoritative) [%s]: ", opt1Prompt)
	opt1Iface, _ := reader.ReadString('\n')
	opt1Iface = resolveInterfaceInput(opt1Iface, currentOpt1, ifaces)

	opt2Prompt := "none"
	if currentOpt2 != "" {
		opt2Prompt = currentOpt2
	}
	fmt.Printf("Enter OPT2 interface name (Attached / Non-authoritative) [%s]: ", opt2Prompt)
	opt2Iface, _ := reader.ReadString('\n')
	opt2Iface = resolveInterfaceInput(opt2Iface, currentOpt2, ifaces)

	fmt.Printf("\n%sSaving interface assignments...%s\n", colorYellow, colorReset)
	cfg := readCurrentNetworkConfig()
	cfg.WanDevice = wanIface
	cfg.LanDevice = lanIface
	cfg.Opt1Device = opt1Iface
	if cfg.Opt1Device != "" && cfg.Opt1Mode == "" {
		cfg.Opt1Mode = "dhcp"
	}
	cfg.Opt2Device = opt2Iface
	if cfg.Opt2Device != "" && cfg.Opt2Mode == "" {
		cfg.Opt2Mode = "dhcp"
	}
	persistNetworkInterfaces(cfg)

	fmt.Printf("%s[✓] Successfully assigned interfaces.%s\n", colorGreen, colorReset)
	fmt.Printf("    WAN:  %s\n    LAN:  %s\n    OPT1: %s\n    OPT2: %s\n",
		valueOrNone(wanIface), valueOrNone(lanIface), valueOrNone(opt1Iface), valueOrNone(opt2Iface))

	pause(reader)
}

// resolveInterfaceInput maps an assignment answer to a device that
// actually exists on this host. A typed or previously-saved name that is
// not in the detected list (the classic leftover "eth0" on an
// enp2s0f0/enp2s0f1 host) resolves to unassigned instead of persisting a
// phantom assignment that suppresses the real interface's DHCP gateway.
func resolveInterfaceInput(input, current string, ifaces []InterfaceInfo) string {
	detected := func(dev string) bool {
		for _, iface := range ifaces {
			if iface.Name == dev {
				return true
			}
		}
		return false
	}
	input = strings.TrimSpace(input)
	if input == "" {
		if detected(current) {
			return current
		}
		return ""
	}
	if idx, err := strconv.Atoi(input); err == nil && idx >= 1 && idx <= len(ifaces) {
		return normalizeAssignedDevice(ifaces[idx-1].Name)
	}
	dev := normalizeAssignedDevice(input)
	if dev == "" || !detected(dev) {
		return ""
	}
	return dev
}

func detectedInterfaceNames(ifaces []InterfaceInfo) string {
	names := make([]string, 0, len(ifaces))
	for _, iface := range ifaces {
		names = append(names, iface.Name)
	}
	if len(names) == 0 {
		return "(none detected)"
	}
	return strings.Join(names, ", ")
}

func clearCollidingInterfaceRole(cfg *NetworkConfig, activeRole, iface string) {
	if cfg == nil || iface == "" {
		return
	}
	if activeRole != "wan" && cfg.WanDevice == iface {
		cfg.WanDevice = ""
	}
	if activeRole != "lan" && cfg.LanDevice == iface {
		cfg.LanDevice = ""
	}
	if activeRole != "opt1" && cfg.Opt1Device == iface {
		cfg.Opt1Device = ""
	}
	if activeRole != "opt2" && cfg.Opt2Device == iface {
		cfg.Opt2Device = ""
	}
}

func valueOrNone(s string) string {
	if s == "" {
		return "<none>"
	}
	return s
}

func parseAndValidateIPv4AndCIDR(rawIP, defaultCIDR string, reader *bufio.Reader) (string, string, bool) {
	extractedCIDR := ""
	if strings.Contains(rawIP, "/") {
		parts := strings.SplitN(rawIP, "/", 2)
		rawIP = strings.TrimSpace(parts[0])
		extractedCIDR = strings.TrimSpace(parts[1])
	}
	parsedIP := net.ParseIP(rawIP)
	if parsedIP == nil || parsedIP.To4() == nil {
		fmt.Printf("%s[!] Invalid IPv4 address: %s%s\n", colorRed, rawIP, colorReset)
		return "", "", false
	}

	promptDefault := defaultCIDR
	if extractedCIDR != "" {
		promptDefault = extractedCIDR
	}
	fmt.Printf("Enter Subnet Mask in CIDR notation [%s]: ", promptDefault)
	cidr, _ := reader.ReadString('\n')
	cidr = strings.TrimSpace(cidr)
	if cidr == "" {
		cidr = promptDefault
	}
	cidrNum, err := strconv.Atoi(cidr)
	if err != nil || cidrNum < 1 || cidrNum > 32 {
		fmt.Printf("%s[!] Invalid CIDR prefix length (must be 1..32): %s%s\n", colorRed, cidr, colorReset)
		return "", "", false
	}
	return parsedIP.To4().String(), strconv.Itoa(cidrNum), true
}

func actionConfigureInterfaceIP(reader *bufio.Reader) {
	clearScreen()
	fmt.Println("=== Configure Interface IP Address & DHCP ===")

	currentIP := getPrimaryManagementIP()
	fmt.Printf("Current Primary Management IP: %s\n\n", currentIP)

	fmt.Println("Select interface to configure:")
	fmt.Println("  1) WAN  (Internet Uplink - DHCP Client or Static IPv4 & Default Gateway)")
	fmt.Println("  2) LAN  (Primary Internal Network with Authoritative DHCP)")
	fmt.Println("  3) OPT1 (Attached Network - NON-authoritative DHCP client/static)")
	fmt.Println("  4) OPT2 (Attached Network - NON-authoritative DHCP client/static)")
	fmt.Print("\nEnter choice [1-4] (default 1): ")
	ifChoice, _ := reader.ReadString('\n')
	ifChoice = strings.TrimSpace(ifChoice)

	ifName := "wan"
	defaultDevice := ""
	isWan := true
	isOpt := false
	if ifChoice == "2" {
		ifName = "lan"
		isWan = false
	} else if ifChoice == "3" {
		ifName = "opt1"
		isWan = false
		isOpt = true
	} else if ifChoice == "4" {
		ifName = "opt2"
		isWan = false
		isOpt = true
	}

	// Try reading device mapping from interfaces.conf. Normalize so a
	// saved "none" (or other placeholder) never becomes a device name.
	if data, err := os.ReadFile("/etc/eluvixos/interfaces.conf"); err == nil {
		confKey := strings.ToUpper(ifName) + "_INTERFACE="
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, confKey) {
				defaultDevice = normalizeAssignedDevice(strings.TrimPrefix(line, confKey))
			}
		}
	}

	detectedIfaces := getInterfaces()
	if defaultDevice != "" && resolveInterfaceInput("", defaultDevice, detectedIfaces) == "" {
		// Saved device does not exist on this host (e.g. leftover eth0);
		// do not offer it as the default.
		defaultDevice = ""
	}
	if defaultDevice == "" {
		// Offer the first detected device with carrier (else the first
		// detected device) instead of guessing eth0/eth1/eth2/eth3.
		for _, info := range detectedIfaces {
			if info.Carrier == "UP" {
				defaultDevice = info.Name
				break
			}
		}
		if defaultDevice == "" && len(detectedIfaces) > 0 {
			defaultDevice = detectedIfaces[0].Name
		}
	}

	fmt.Printf("\nEnter %s physical network device [%s]: ", strings.ToUpper(ifName), valueOrNone(defaultDevice))
	iface, _ := reader.ReadString('\n')
	iface = resolveInterfaceInput(iface, defaultDevice, detectedIfaces)
	if iface == "" {
		fmt.Printf("%s[!] No such network interface on this host. Detected: %s%s\n", colorRed, detectedInterfaceNames(detectedIfaces), colorReset)
		pause(reader)
		return
	}

	if isWan {
		fmt.Printf("\n%s=== Configure WAN Interface (%s) ===%s\n", colorCyan, iface, colorReset)
		fmt.Println("Select IPv4 configuration mode:")
		fmt.Println("  1) DHCP Client (Dynamic IP from ISP / upstream router - Default)")
		fmt.Println("  2) Static IPv4 (Fixed IP, Subnet Mask, Gateway & DNS)")
		fmt.Print("\nEnter mode [1-2] (default 1): ")
		modeChoice, _ := reader.ReadString('\n')
		modeChoice = strings.TrimSpace(modeChoice)

		if modeChoice != "2" {
			// DHCP Client
			fmt.Printf("\nConfiguring WAN (%s) as DHCP client...\n", iface)
			triggerDhcpClient(iface, "wan")
			cfg := readCurrentNetworkConfig()
			cfg.WanDevice = iface
			cfg.WanMode = "dhcp"
			cfg.WanIP = ""
			cfg.WanGateway = ""
			clearCollidingInterfaceRole(&cfg, "wan", iface)
			persistNetworkInterfaces(cfg)
			fmt.Printf("%s[✓] WAN interface %s set to UP in DHCP client mode (configuration persisted).%s\n", colorGreen, iface, colorReset)
			pause(reader)
			return
		}

		// Static IPv4 for WAN
		fmt.Print("\nEnter Static WAN IPv4 Address (e.g. 203.0.113.10): ")
		wanIPInput, _ := reader.ReadString('\n')
		wanIPInput = strings.TrimSpace(wanIPInput)
		if wanIPInput == "" {
			fmt.Println("IP address cannot be empty.")
			pause(reader)
			return
		}

		wanIP, cidr, ok := parseAndValidateIPv4AndCIDR(wanIPInput, "24", reader)
		if !ok {
			pause(reader)
			return
		}

		cidrNum, _ := strconv.Atoi(cidr)
		guessedGw := guessGateway(wanIP, cidrNum)

		fmt.Printf("Enter Upstream Default Gateway IPv4 [%s]: ", guessedGw)
		gateway, _ := reader.ReadString('\n')
		gateway = strings.TrimSpace(gateway)
		if gateway == "" {
			gateway = guessedGw
		} else if !strings.Contains(gateway, ".") {
			// User entered only the last octet (e.g. "1" or "254")
			parts := strings.Split(wanIP, ".")
			if len(parts) == 4 {
				gateway = fmt.Sprintf("%s.%s.%s.%s", parts[0], parts[1], parts[2], gateway)
			}
		} else if strings.HasPrefix(gateway, ".") {
			// User entered e.g. ".1" or ".254"
			parts := strings.Split(wanIP, ".")
			if len(parts) == 4 {
				gateway = fmt.Sprintf("%s.%s.%s%s", parts[0], parts[1], parts[2], gateway)
			}
		}

		if gateway != "" {
			if gwIP := net.ParseIP(gateway); gwIP == nil || gwIP.To4() == nil {
				fmt.Printf("%s[!] Invalid Gateway IPv4 address: %s%s\n", colorRed, gateway, colorReset)
				pause(reader)
				return
			}
		}

		fmt.Print("Enter Primary DNS Server [1.1.1.1]: ")
		dns1, _ := reader.ReadString('\n')
		dns1 = strings.TrimSpace(dns1)
		if dns1 == "" {
			dns1 = "1.1.1.1"
		}
		if net.ParseIP(dns1) == nil {
			fmt.Printf("%s[!] Invalid Primary DNS IP address: %s%s\n", colorRed, dns1, colorReset)
			pause(reader)
			return
		}

		fmt.Print("Enter Secondary DNS Server [8.8.8.8]: ")
		dns2, _ := reader.ReadString('\n')
		dns2 = strings.TrimSpace(dns2)
		if dns2 == "" {
			dns2 = "8.8.8.8"
		}
		if net.ParseIP(dns2) == nil {
			fmt.Printf("%s[!] Invalid Secondary DNS IP address: %s%s\n", colorRed, dns2, colorReset)
			pause(reader)
			return
		}

		cidrFull := fmt.Sprintf("%s/%s", wanIP, cidr)
		fmt.Printf("\nApplying Static WAN %s with Gateway %s to %s...\n", cidrFull, gateway, iface)

		releaseDhcpLease(iface)
		_ = exec.Command("ip", "link", "set", iface, "up").Run()
		_ = exec.Command("ip", "addr", "flush", "dev", iface).Run()
		cmd := exec.Command("ip", "addr", "add", cidrFull, "dev", iface)
		if out, err := cmd.CombinedOutput(); err != nil {
			fmt.Printf("%s[!] Failed to assign IP address: %s%s\n", colorRed, string(out), colorReset)
			pause(reader)
			return
		}

		if gateway != "" {
			_ = exec.Command("ip", "route", "del", "default", "dev", iface).Run()
			cmdGw := exec.Command("ip", "route", "add", "default", "via", gateway, "dev", iface)
			if _, err := cmdGw.CombinedOutput(); err != nil {
				_ = exec.Command("ip", "route", "replace", "default", "via", gateway, "dev", iface).Run()
			}
		}

		resolvContent := fmt.Sprintf("# Generated by EluvixOS Console\nnameserver %s\nnameserver %s\n", dns1, dns2)
		_ = os.WriteFile("/etc/resolv.conf", []byte(resolvContent), 0644)

		// Persist configuration across reboots
		cfg := readCurrentNetworkConfig()
		cfg.WanDevice = iface
		cfg.WanMode = "static"
		cfg.WanIP = cidrFull
		cfg.WanGateway = gateway
		cfg.WanDNS1 = dns1
		cfg.WanDNS2 = dns2
		clearCollidingInterfaceRole(&cfg, "wan", iface)
		persistNetworkInterfaces(cfg)

		fmt.Printf("%s[✓] Static WAN IP %s assigned to %s successfully.%s\n", colorGreen, cidrFull, iface, colorReset)
		if gateway != "" {
			fmt.Printf("%s[✓] Default gateway set to %s via %s.%s\n", colorGreen, gateway, iface, colorReset)
		}
		fmt.Printf("%s[✓] DNS resolvers configured: %s, %s.%s\n", colorGreen, dns1, dns2, colorReset)
		fmt.Printf("%s[✓] Configuration persisted to /etc/network/interfaces and /etc/eluvixos/interfaces.conf.%s\n", colorGreen, colorReset)
		fmt.Printf("%s[✓] DHCP Server is DISABLED on WAN interface.%s\n", colorGreen, colorReset)
		pause(reader)
		return
	}

	fmt.Printf("\n%s=== Configure %s Interface (%s) ===%s\n", colorCyan, strings.ToUpper(ifName), iface, colorReset)
	fmt.Println("Select Network Participation & DHCP Authority Mode:")
	fmt.Println("  1) Authoritative Network — Static IPv4 + Authoritative DHCP Server")
	fmt.Println("  2) Join Existing Network — DHCP Client (Non-authoritative)")
	fmt.Println("  3) Join Existing Network — Static IPv4 (Non-authoritative)")
	defaultModeChoice := "1"
	if isOpt {
		defaultModeChoice = "2"
	}
	fmt.Printf("Enter mode [1-3] (default %s): ", defaultModeChoice)
	modeChoice, _ := reader.ReadString('\n')
	modeChoice = strings.TrimSpace(modeChoice)
	if modeChoice == "" {
		modeChoice = defaultModeChoice
	}

	if modeChoice == "2" {
		// Join Existing Network via DHCP Client (Non-authoritative)
		fmt.Printf("\nConfiguring %s (%s) to join existing network via DHCP client (Non-authoritative)...\n", strings.ToUpper(ifName), iface)
		triggerDhcpClient(iface, ifName)
		cfg := readCurrentNetworkConfig()
		if ifName == "lan" {
			cfg.LanDevice = iface
			cfg.LanMode = "dhcp"
			cfg.LanIP = ""
			cfg.LanDHCP = false
		} else if ifName == "opt1" {
			cfg.Opt1Device = iface
			cfg.Opt1Mode = "dhcp"
			cfg.Opt1IP = ""
			cfg.Opt1DHCP = false
		} else {
			cfg.Opt2Device = iface
			cfg.Opt2Mode = "dhcp"
			cfg.Opt2IP = ""
			cfg.Opt2DHCP = false
		}
		clearCollidingInterfaceRole(&cfg, ifName, iface)
		persistNetworkInterfaces(cfg)
		fmt.Printf("%s[✓] Interface %s set to UP in DHCP client mode (configuration persisted).%s\n", colorGreen, iface, colorReset)
		fmt.Printf("%s[✓] Authoritative DHCP Server is DISABLED for %s.%s\n", colorGreen, strings.ToUpper(ifName), colorReset)
		pause(reader)
		return
	}

	enableDHCP := modeChoice == "1"

	defaultIP := "192.168.1.1"
	if isOpt {
		defaultIP = "10.0.50.1"
	}

	fmt.Printf("Enter new IPv4 Address [%s]: ", defaultIP)
	newIPInput, _ := reader.ReadString('\n')
	newIPInput = strings.TrimSpace(newIPInput)
	if newIPInput == "" {
		newIPInput = defaultIP
	}

	newIP, cidr, ok := parseAndValidateIPv4AndCIDR(newIPInput, "24", reader)
	if !ok {
		pause(reader)
		return
	}

	cidrFull := fmt.Sprintf("%s/%s", newIP, cidr)
	fmt.Printf("\nApplying %s to interface %s...\n", cidrFull, iface)

	// Release any DHCP lease, flush old address, and assign new address
	releaseDhcpLease(iface)
	_ = exec.Command("ip", "link", "set", iface, "up").Run()
	_ = exec.Command("ip", "addr", "flush", "dev", iface).Run()
	cmd := exec.Command("ip", "addr", "add", cidrFull, "dev", iface)
	if out, err := cmd.CombinedOutput(); err == nil {
		cfg := readCurrentNetworkConfig()
		if ifName == "lan" {
			cfg.LanDevice = iface
			cfg.LanMode = "static"
			cfg.LanIP = cidrFull
			cfg.LanDHCP = enableDHCP
		} else if ifName == "opt1" {
			cfg.Opt1Device = iface
			cfg.Opt1Mode = "static"
			cfg.Opt1IP = cidrFull
			cfg.Opt1DHCP = enableDHCP
		} else if ifName == "opt2" {
			cfg.Opt2Device = iface
			cfg.Opt2Mode = "static"
			cfg.Opt2IP = cidrFull
			cfg.Opt2DHCP = enableDHCP
		}
		clearCollidingInterfaceRole(&cfg, ifName, iface)
		persistNetworkInterfaces(cfg)

		fmt.Printf("%s[✓] IP Address %s assigned to %s successfully.%s\n", colorGreen, cidrFull, iface, colorReset)
		fmt.Printf("%s[✓] Configuration persisted to /etc/network/interfaces and /etc/eluvixos/interfaces.conf.%s\n", colorGreen, colorReset)
		if enableDHCP {
			fmt.Printf("%s[✓] Authoritative DHCP Server ENABLED for %s.%s\n", colorGreen, iface, colorReset)
		} else {
			fmt.Printf("%s[✓] Authoritative DHCP Server is DISABLED for %s (Joined existing network).%s\n", colorGreen, strings.ToUpper(ifName), colorReset)
		}
	} else {
		fmt.Printf("%s[!] Failed to assign IP address: %s%s\n", colorRed, string(out), colorReset)
	}

	pause(reader)
}

func userExistsInPasswd(username string) bool {
	data, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return false
	}
	prefix := username + ":"
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, prefix) {
			return true
		}
	}
	return false
}

func updateLinuxUserPassword(username, password string) error {
	if strings.ContainsAny(username, ":\n\r\x00") || strings.ContainsAny(password, "\n\r\x00") {
		return fmt.Errorf("invalid characters in username or password")
	}
	chpasswdBin := "chpasswd"
	for _, p := range []string{"/usr/sbin/chpasswd", "/sbin/chpasswd", "/usr/bin/chpasswd"} {
		if _, err := os.Stat(p); err == nil {
			chpasswdBin = p
			break
		}
	}
	cmd := exec.Command(chpasswdBin)
	cmd.Stdin = strings.NewReader(fmt.Sprintf("%s:%s\n", username, password))
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("chpasswd failed for %s: %s (%w)", username, strings.TrimSpace(string(out)), err)
	}
	return nil
}

func updateAdminEnvPassword(path, adminUser, hashedPass string) {
	if strings.ContainsAny(adminUser, "\r\n\x00") || strings.ContainsAny(hashedPass, "\r\n\x00") {
		return
	}
	if fi, err := os.Lstat(path); err == nil && (fi.Mode()&os.ModeSymlink) != 0 {
		return
	}
	_ = os.MkdirAll(filepath.Dir(path), 0775)
	data, err := os.ReadFile(path)
	if err != nil {
		envContent := fmt.Sprintf("LOCAL_ADMIN_USER=%s\nLOCAL_ADMIN_PASSWORD=%s\n", adminUser, hashedPass)
		writeOwnedConfigFile(path, []byte(envContent), 0600, "axonwall", "axonwall")
		return
	}
	lines := strings.Split(string(data), "\n")
	foundUser := false
	foundPass := false
	outLines := make([]string, 0, len(lines)+2)
	for _, l := range lines {
		trimmed := strings.TrimSpace(l)
		if strings.HasPrefix(trimmed, "ADMIN_PASSWORD_HASH=") {
			continue
		}
		if strings.HasPrefix(trimmed, "LOCAL_ADMIN_PASSWORD=") {
			outLines = append(outLines, "LOCAL_ADMIN_PASSWORD="+hashedPass)
			foundPass = true
		} else if strings.HasPrefix(trimmed, "LOCAL_ADMIN_USER=") {
			outLines = append(outLines, "LOCAL_ADMIN_USER="+adminUser)
			foundUser = true
		} else {
			outLines = append(outLines, l)
		}
	}
	if !foundUser {
		outLines = append([]string{"LOCAL_ADMIN_USER=" + adminUser}, outLines...)
	}
	if !foundPass {
		outLines = append(outLines, "LOCAL_ADMIN_PASSWORD="+hashedPass)
	}
	out := strings.Join(outLines, "\n")
	if !strings.HasSuffix(out, "\n") {
		out += "\n"
	}
	writeOwnedConfigFile(path, []byte(out), 0600, "axonwall", "axonwall")
}

func updateAxonwallEnvPassword(path, hashedPass string) {
	if strings.ContainsAny(hashedPass, "\r\n\x00") {
		return
	}
	fi, err := os.Lstat(path)
	if err != nil || (fi.Mode()&os.ModeSymlink) != 0 {
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	lines := strings.Split(string(data), "\n")
	found := false
	for i, l := range lines {
		trimmed := strings.TrimSpace(l)
		if strings.HasPrefix(trimmed, "LOCAL_ADMIN_PASSWORD=") {
			lines[i] = "LOCAL_ADMIN_PASSWORD=" + hashedPass
			found = true
		}
	}
	if !found {
		lines = append(lines, "LOCAL_ADMIN_PASSWORD="+hashedPass)
	}
	out := strings.Join(lines, "\n")
	if !strings.HasSuffix(out, "\n") {
		out += "\n"
	}
	writeSharedConfigFile(path, []byte(out), fi.Mode().Perm())
}

func updateOpenLDAPAdminPassword(newPass string) (bool, error) {
	sshaHash, err := hashSSHA(newPass)
	if err != nil {
		return false, fmt.Errorf("failed to generate SSHA hash: %w", err)
	}

	ldapmodifyBin := "ldapmodify"
	for _, p := range []string{"/usr/bin/ldapmodify", "/bin/ldapmodify"} {
		if _, err := os.Stat(p); err == nil {
			ldapmodifyBin = p
			break
		}
	}

	// 1. Update olcRootPW in olcDatabase={1}mdb,cn=config
	ldifRoot := fmt.Sprintf("dn: olcDatabase={1}mdb,cn=config\nchangetype: modify\nreplace: olcRootPW\nolcRootPW: %s\n", sshaHash)
	cmdRoot := exec.Command(ldapmodifyBin, "-Y", "EXTERNAL", "-H", "ldapi:///")
	cmdRoot.Stdin = strings.NewReader(ldifRoot)
	outRoot, errRoot := cmdRoot.CombinedOutput()
	rootSuccess := (errRoot == nil)

	// 2. Discover baseDN from namingContexts
	baseDN := "dc=axonwall,dc=local"
	ldapsearchBin := "ldapsearch"
	for _, p := range []string{"/usr/bin/ldapsearch", "/bin/ldapsearch"} {
		if _, err := os.Stat(p); err == nil {
			ldapsearchBin = p
			break
		}
	}
	cmdSearch := exec.Command(ldapsearchBin, "-Y", "EXTERNAL", "-H", "ldapi:///", "-s", "base", "-b", "", "(objectClass=*)", "namingContexts")
	if outSearch, errSearch := cmdSearch.CombinedOutput(); errSearch == nil {
		for _, line := range strings.Split(string(outSearch), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "namingContexts:") {
				ctx := strings.TrimSpace(strings.TrimPrefix(line, "namingContexts:"))
				if ctx != "" {
					baseDN = ctx
					break
				}
			}
		}
	}

	// 3. Update uid=admin in LDAP if it exists
	ldifUser := fmt.Sprintf("dn: uid=admin,ou=users,%s\nchangetype: modify\nreplace: userPassword\nuserPassword: %s\n", baseDN, sshaHash)
	cmdUser := exec.Command(ldapmodifyBin, "-Y", "EXTERNAL", "-H", "ldapi:///")
	cmdUser.Stdin = strings.NewReader(ldifUser)
	outUser, errUser := cmdUser.CombinedOutput()
	userSuccess := (errUser == nil)

	// 4. Notify axonwalld via agent-api.sock if running
	updateDaemonAdminUser(newPass)

	if !rootSuccess && !userSuccess {
		if errRoot != nil {
			return false, fmt.Errorf("%s (%w)", strings.TrimSpace(string(outRoot)), errRoot)
		}
		return false, fmt.Errorf("%s (%w)", strings.TrimSpace(string(outUser)), errUser)
	}
	return true, nil
}

func updateDaemonAdminUser(newPass string) {
	sockPath := "/run/eluvixos/agent-api.sock"
	if _, err := os.Stat(sockPath); err != nil {
		return
	}

	token := ""
	if data, err := os.ReadFile("/etc/eluvixos/agent.token"); err == nil {
		token = strings.TrimSpace(string(data))
	}

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
		},
		Timeout: 4 * time.Second,
	}

	payload := map[string]string{"password": newPass}
	body, err := json.Marshal(payload)
	if err != nil {
		return
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPut, "http://unix/v1/system/users/admin", bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("X-Axonwall-Agent-Token", token)
	}

	resp, err := client.Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
}

func flushSSSDCache() {
	sssCacheBin := "sss_cache"
	for _, p := range []string{"/usr/sbin/sss_cache", "/sbin/sss_cache", "/usr/bin/sss_cache"} {
		if _, err := os.Stat(p); err == nil {
			sssCacheBin = p
			break
		}
	}
	_ = exec.Command(sssCacheBin, "-u", "admin").Run()
	_ = exec.Command(sssCacheBin, "-E").Run()
	_ = exec.Command("systemctl", "--no-ask-password", "try-restart", "sssd").Run()
}

func updateSambaUser(username, password string) bool {
	smbpasswdBin := ""
	for _, p := range []string{"/usr/bin/smbpasswd", "/bin/smbpasswd", "/usr/sbin/smbpasswd"} {
		if _, err := os.Stat(p); err == nil {
			smbpasswdBin = p
			break
		}
	}
	if smbpasswdBin == "" {
		if p, err := exec.LookPath("smbpasswd"); err == nil {
			smbpasswdBin = p
		}
	}
	if smbpasswdBin == "" {
		return false
	}
	if _, err := os.Stat("/etc/samba/smb.conf"); err != nil {
		return false
	}

	cmd := exec.Command(smbpasswdBin, "-s", username)
	cmd.Stdin = strings.NewReader(fmt.Sprintf("%s\n%s\n", password, password))
	if err := cmd.Run(); err == nil {
		return true
	}
	if userExistsInPasswd(username) {
		cmdAdd := exec.Command(smbpasswdBin, "-s", "-a", username)
		cmdAdd.Stdin = strings.NewReader(fmt.Sprintf("%s\n%s\n", password, password))
		if err := cmdAdd.Run(); err == nil {
			return true
		}
	}
	return false
}

func actionResetAdminPassword(reader *bufio.Reader) {
	clearScreen()
	fmt.Println("=== Reset the Admin Password ===")
	fmt.Println("This resets the administrator password across the appliance")
	fmt.Println("(Web UI, Linux OS accounts, and Directory).")

	newPass, err := readPassword(reader, "\nEnter new admin password: ")
	if err != nil {
		fmt.Printf("%s[!] Error reading password: %v%s\n", colorRed, err, colorReset)
		pause(reader)
		return
	}

	if len(newPass) < 8 {
		fmt.Printf("%s[!] Error: Password must be at least 8 characters long.%s\n", colorRed, colorReset)
		pause(reader)
		return
	}

	confirmPass, err := readPassword(reader, "Confirm new admin password: ")
	if err != nil {
		fmt.Printf("%s[!] Error reading confirmation password: %v%s\n", colorRed, err, colorReset)
		pause(reader)
		return
	}

	if newPass != confirmPass {
		fmt.Printf("%s[!] Error: Passwords do not match.%s\n", colorRed, colorReset)
		pause(reader)
		return
	}

	fmt.Println("\nUpdating administrator credentials...")

	hashed, err := hashPassword(newPass)
	if err != nil {
		fmt.Printf("%s[!] Error generating password hash: %v%s\n", colorRed, err, colorReset)
		pause(reader)
		return
	}

	adminUser, _ := getAdminCredentials()
	if adminUser == "" {
		adminUser = "admin"
	}

	// 1. Update Web UI & Local Break-Glass credentials
	updateAdminEnvPassword("/etc/eluvixos/admin.env", adminUser, hashed)
	updateAdminEnvPassword("/var/lib/eluvixos/etc-axonwall/admin.env", adminUser, hashed)
	updateAxonwallEnvPassword("/etc/eluvixos/axonwall.env", hashed)
	updateAxonwallEnvPassword("/var/lib/eluvixos/etc-axonwall/axonwall.env", hashed)

	_ = os.Remove("/etc/eluvixos/initial-admin-password")
	_ = os.Remove("/var/lib/eluvixos/etc-axonwall/initial-admin-password")

	nowTimestamp := []byte(time.Now().UTC().Format(time.RFC3339))
	writeSharedConfigFile("/etc/eluvixos/.password_changed", nowTimestamp, 0664)
	writeSharedConfigFile("/var/lib/eluvixos/.password_changed", nowTimestamp, 0664)

	epoch := []byte(strconv.FormatInt(time.Now().UnixMilli(), 10))
	writeOwnedConfigFile("/var/lib/eluvixos/session-epoch", epoch, 0640, "axonwall", "axonwall-api")
	writeOwnedConfigFile("/etc/eluvixos/session-epoch", epoch, 0640, "axonwall", "axonwall-api")

	fmt.Printf("%s[✓] Web UI & break-glass credentials updated (scrypt).%s\n", colorGreen, colorReset)

	// 2. Update Linux OS system accounts
	updatedOS := false
	if userExistsInPasswd("root") {
		if err := updateLinuxUserPassword("root", newPass); err == nil {
			fmt.Printf("%s[✓] Linux system password updated for root.%s\n", colorGreen, colorReset)
			updatedOS = true
		} else {
			fmt.Printf("%s[!] Warning: Failed to update root password: %v%s\n", colorYellow, err, colorReset)
		}
	}
	if userExistsInPasswd("admin") {
		if err := updateLinuxUserPassword("admin", newPass); err == nil {
			fmt.Printf("%s[✓] Linux system password updated for admin.%s\n", colorGreen, colorReset)
			updatedOS = true
		} else {
			fmt.Printf("%s[!] Warning: Failed to update admin password: %v%s\n", colorYellow, err, colorReset)
		}
	}
	if adminUser != "root" && adminUser != "admin" && userExistsInPasswd(adminUser) {
		if err := updateLinuxUserPassword(adminUser, newPass); err == nil {
			fmt.Printf("%s[✓] Linux system password updated for %s.%s\n", colorGreen, adminUser, colorReset)
			updatedOS = true
		}
	}
	if !updatedOS {
		_ = updateLinuxUserPassword("root", newPass)
	}

	// 3. Update OpenLDAP directory administrator & root passwords
	ldapUpdated, ldapErr := updateOpenLDAPAdminPassword(newPass)
	if ldapUpdated {
		fmt.Printf("%s[✓] OpenLDAP directory administrator password updated (SSHA).%s\n", colorGreen, colorReset)
	} else if ldapErr != nil {
		if _, err := exec.LookPath("ldapmodify"); err == nil {
			fmt.Printf("%s[!] Warning: OpenLDAP password update encountered: %v%s\n", colorYellow, ldapErr, colorReset)
		}
	}

	// 4. Invalidate SSSD cache
	flushSSSDCache()
	fmt.Printf("%s[✓] SSSD credentials cache invalidated.%s\n", colorGreen, colorReset)

	// 5. Update Samba if configured
	smbRoot := updateSambaUser("root", newPass)
	smbAdmin := updateSambaUser("admin", newPass)
	if smbRoot || smbAdmin {
		fmt.Printf("%s[✓] Samba user password updated.%s\n", colorGreen, colorReset)
	}

	// 6. Restart Web UI to apply new credentials
	fmt.Println("Restarting Web UI to apply new credentials...")
	_ = exec.Command("systemctl", "--no-ask-password", "restart", "axonwall-ui").Run()
	fmt.Printf("%s[✓] Web UI reloaded.%s\n", colorGreen, colorReset)

	pause(reader)
}

func actionResetMFA(reader *bufio.Reader) {
	clearScreen()
	fmt.Println("=== Break-Glass Disable / Reset TOTP MFA ===")
	fmt.Println("This will clear any active MFA secret for the local admin account,")
	fmt.Println("allowing direct password login in emergency lockout scenarios.")
	fmt.Print("\nAre you sure you want to disable MFA? (y/N): ")
	ans, _ := reader.ReadString('\n')
	if strings.ToLower(strings.TrimSpace(ans)) == "y" {
		disableLocalAdminMfaFile("/etc/eluvixos/mfa.env")
		disableLocalAdminMfaFile("/var/lib/eluvixos/etc-axonwall/mfa.env")

		stripMfaFromEnv := func(path string, isAdminEnv bool) {
			if fi, lerr := os.Lstat(path); lerr != nil || (fi.Mode()&os.ModeSymlink) != 0 {
				return
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return
			}
			var lines []string
			for _, l := range strings.Split(string(data), "\n") {
				if !strings.HasPrefix(strings.TrimSpace(l), "LOCAL_ADMIN_MFA_SECRET=") {
					lines = append(lines, l)
				}
			}
			outBytes := []byte(strings.Join(lines, "\n"))
			if isAdminEnv {
				writeOwnedConfigFile(path, outBytes, 0600, "axonwall", "axonwall")
			} else {
				writeOwnedConfigFilePreserve(path, outBytes, 0600)
			}
		}
		stripMfaFromEnv("/etc/eluvixos/admin.env", true)
		stripMfaFromEnv("/var/lib/eluvixos/etc-axonwall/admin.env", true)
		stripMfaFromEnv("/etc/eluvixos/axonwall.env", false)
		stripMfaFromEnv("/var/lib/eluvixos/etc-axonwall/axonwall.env", false)

		fmt.Printf("\n%s[✓] MFA enforcement removed. Admin login will now only require username/password.%s\n", colorGreen, colorReset)
		_ = exec.Command("systemctl", "--no-ask-password", "restart", "axonwall-ui").Run()
	} else {
		fmt.Println("Cancelled.")
	}

	pause(reader)
}

func disableLocalAdminMfaFile(path string) {
	if fi, lerr := os.Lstat(path); lerr == nil && (fi.Mode()&os.ModeSymlink) != 0 {
		return
	}
	var out []string
	if data, err := os.ReadFile(path); err == nil {
		for _, l := range strings.Split(string(data), "\n") {
			t := strings.TrimSpace(l)
			if t == "" || strings.HasPrefix(t, "LOCAL_ADMIN_MFA_SECRET=") ||
				strings.HasPrefix(t, "LOCAL_ADMIN_MFA_LAST_STEP=") ||
				strings.HasPrefix(t, "LOCAL_ADMIN_MFA_DISABLED=") {
				continue
			}
			out = append(out, l)
		}
	}
	out = append(out, "LOCAL_ADMIN_MFA_DISABLED=1")
	writeOwnedConfigFile(path, []byte(strings.Join(out, "\n")+"\n"), 0600, "axonwall", "axonwall")
}

func writeOwnedConfigFile(path string, data []byte, fileMode os.FileMode, userName, groupName string) {
	dir := filepath.Dir(path)
	if dfi, err := os.Lstat(dir); err != nil || !dfi.IsDir() || (dfi.Mode()&os.ModeSymlink) != 0 {
		return
	}
	if fi, err := os.Lstat(path); err == nil && (fi.Mode()&os.ModeSymlink) != 0 {
		return
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return
	}
	tmpPath := tmp.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return
	}
	_ = tmp.Sync()
	_ = tmp.Chmod(fileMode)
	if err := tmp.Close(); err != nil {
		return
	}
	uid, gid := -1, -1
	if userName != "" {
		if u, err := user.Lookup(userName); err == nil {
			if parsed, convErr := strconv.Atoi(u.Uid); convErr == nil {
				uid = parsed
			}
		}
	}
	if groupName != "" {
		if g, err := user.LookupGroup(groupName); err == nil {
			if parsed, convErr := strconv.Atoi(g.Gid); convErr == nil {
				gid = parsed
			}
		}
	}
	if uid >= 0 || gid >= 0 {
		_ = os.Lchown(tmpPath, uid, gid)
	}
	if fi, err := os.Lstat(path); err == nil && (fi.Mode()&os.ModeSymlink) != 0 {
		return
	}
	if err := os.Rename(tmpPath, path); err == nil {
		renamed = true
	}
}

func writeOwnedConfigFilePreserve(path string, data []byte, defaultMode os.FileMode) {
	fi, err := os.Lstat(path)
	if err != nil || (fi.Mode()&os.ModeSymlink) != 0 || !fi.Mode().IsRegular() {
		return
	}
	mode := fi.Mode().Perm()
	if mode == 0 {
		mode = defaultMode
	}
	uid, gid := -1, -1
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		uid = int(st.Uid)
		gid = int(st.Gid)
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return
	}
	tmpPath := tmp.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return
	}
	_ = tmp.Sync()
	_ = tmp.Chmod(mode)
	if err := tmp.Close(); err != nil {
		return
	}
	if uid >= 0 || gid >= 0 {
		_ = os.Lchown(tmpPath, uid, gid)
	}
	if err := os.Rename(tmpPath, path); err == nil {
		renamed = true
	}
}

// saveAntiLockoutSelectionWithPaths persists the operator's anti-lockout interface selection
// under the DesiredState lock while preserving configured ports.
func saveAntiLockoutSelectionWithPaths(etcDir, varDir, lockPath string, currentIfaces []string) ([]int, error) {
	if len(currentIfaces) == 0 {
		currentIfaces = []string{"lan"}
	}
	releaseLock, lockErr := acquireConsoleLockFile(lockPath, 10*time.Second)
	if lockErr != nil {
		return nil, lockErr
	}
	defer releaseLock()

	canonicalPath := filepath.Join(varDir, "state.json")
	etcStatePath := filepath.Join(etcDir, "state.json")
	_ = os.MkdirAll(etcDir, 0775)
	_ = os.MkdirAll(varDir, 0775)

	var state map[string]interface{}
	if data, err := os.ReadFile(canonicalPath); err == nil {
		_ = json.Unmarshal(data, &state)
	} else if data, err := os.ReadFile(etcStatePath); err == nil {
		_ = json.Unmarshal(data, &state)
	}
	if state == nil {
		state = make(map[string]interface{})
	}
	sys, ok := state["system"].(map[string]interface{})
	if !ok {
		sys = make(map[string]interface{})
	}
	al, ok := sys["antiLockout"].(map[string]interface{})
	if !ok {
		al = make(map[string]interface{})
	}
	_, _, preservedPorts := extractAntiLockoutSettings(al, nil)
	al["enabled"] = true
	al["interface"] = currentIfaces[0]
	ifaceInterfaces := make([]interface{}, 0, len(currentIfaces))
	for _, it := range currentIfaces {
		ifaceInterfaces = append(ifaceInterfaces, it)
	}
	al["interfaces"] = ifaceInterfaces
	alPorts := make([]interface{}, 0, len(preservedPorts))
	for _, p := range preservedPorts {
		alPorts = append(alPorts, p)
	}
	al["ports"] = alPorts
	sys["antiLockout"] = al
	state["system"] = sys

	out, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return nil, err
	}
	writeSharedConfigFile(canonicalPath, out, 0660)
	writeSharedConfigFile(etcStatePath, out, 0660)
	writeSharedConfigFile(filepath.Join(varDir, "etc-axonwall", "state.json"), out, 0660)

	if etcDir == "/etc/eluvixos" && varDir == "/var/lib/eluvixos" {
		writeSystemYamlAntiLockoutWithOptions(currentIfaces, preservedPorts, true)
	}
	return preservedPorts, nil
}

func actionManageAntiLockout(reader *bufio.Reader) {
	clearScreen()
	fmt.Printf("%s=== Manage Anti-Lockout Protected Interfaces ===%s\n\n", colorCyan+colorBold, colorReset)
	fmt.Println("Anti-Lockout ensures web GUI (2966/443/80) and SSH (22) management ports remain")
	fmt.Println("accessible to administrators regardless of restrictive user firewall rules.")
	fmt.Println()

	wan, lan, opt1, opt2 := getInterfaceAssignments()

	// Read current anti-lockout config from /var/lib/eluvixos/state.json (fallback /etc/eluvixos/state.json)
	currentIfaces := []string{"lan"}
	statePath := "/var/lib/eluvixos/state.json"
	var state map[string]interface{}
	if data, err := os.ReadFile(statePath); err == nil {
		_ = json.Unmarshal(data, &state)
	}
	if state == nil {
		if data, err := os.ReadFile("/etc/eluvixos/state.json"); err == nil {
			_ = json.Unmarshal(data, &state)
		}
	}
	if state != nil {
		if sys, ok := state["system"].(map[string]interface{}); ok {
			if al, ok := sys["antiLockout"].(map[string]interface{}); ok {
				_, currentIfaces, _ = extractAntiLockoutSettings(al, nil)
			}
		}
	}

	isAllowed := func(name string) bool {
		for _, item := range currentIfaces {
			if strings.EqualFold(item, name) {
				return true
			}
		}
		return false
	}

	fmt.Println("Current Anti-Lockout Interface Status:")
	formatStatus := func(name, role, dev string) {
		status := colorRed + "[BLOCKED]" + colorReset
		if isAllowed(role) {
			status = colorGreen + "[PERMITTED (Web: 2966 / SSH: 22)]" + colorReset
		}
		if dev == "" {
			dev = "unassigned"
		}
		fmt.Printf("  • %-6s (NIC: %-8s) : %s\n", strings.ToUpper(role), dev, status)
	}

	formatStatus("LAN", "lan", lan)
	formatStatus("OPT1", "opt1", opt1)
	formatStatus("OPT2", "opt2", opt2)
	fmt.Printf("  • WAN    (NIC: %-8s) : %s\n", wan, colorRed+"[BLOCKED - WAN access restricted]"+colorReset)
	fmt.Println()

	fmt.Println("Options:")
	fmt.Println("  1) Toggle OPT1 in Anti-Lockout")
	fmt.Println("  2) Toggle OPT2 in Anti-Lockout")
	fmt.Println("  3) Permit ALL Internal Interfaces (LAN + OPT1 + OPT2)")
	fmt.Println("  4) Reset to Default (LAN only)")
	fmt.Println("  Q) Return to Main Menu")
	fmt.Print("\nEnter choice [1-4, Q]: ")

	ans, _ := reader.ReadString('\n')
	ans = strings.TrimSpace(strings.ToUpper(ans))

	toggle := func(name string) {
		found := false
		var next []string
		for _, item := range currentIfaces {
			if strings.EqualFold(item, name) {
				found = true
			} else {
				next = append(next, item)
			}
		}
		if !found {
			next = append(next, name)
		}
		// Ensure LAN is always present as baseline safety
		hasLan := false
		for _, item := range next {
			if strings.EqualFold(item, "lan") {
				hasLan = true
				break
			}
		}
		if !hasLan {
			next = append([]string{"lan"}, next...)
		}
		currentIfaces = next
	}

	switch ans {
	case "1":
		toggle("opt1")
	case "2":
		toggle("opt2")
	case "3":
		currentIfaces = []string{"lan", "opt1", "opt2"}
	case "4":
		currentIfaces = []string{"lan"}
	default:
		return
	}

	lockPath := consoleDesiredStateLockPath("/etc/eluvixos", "/var/lib/eluvixos")
	preservedPorts, err := saveAntiLockoutSelectionWithPaths("/etc/eluvixos", "/var/lib/eluvixos", lockPath, currentIfaces)
	if err != nil {
		fmt.Printf("\n%s[!] Failed to save Anti-Lockout configuration (DesiredState locked): %v%s\n", colorRed, err, colorReset)
		pause(reader)
		return
	}

	// Ensure all current interfaces are present in NetworkConfig and persisted while preserving the updated antiLockout selection
	cfg := readCurrentNetworkConfig()
	if cfg.LanDevice == "" && lan != "" {
		cfg.LanDevice = lan
	}
	if cfg.Opt1Device == "" && opt1 != "" {
		cfg.Opt1Device = opt1
		if cfg.Opt1Mode == "" {
			cfg.Opt1Mode = "dhcp"
		}
	}
	if cfg.Opt2Device == "" && opt2 != "" {
		cfg.Opt2Device = opt2
		if cfg.Opt2Mode == "" {
			cfg.Opt2Mode = "dhcp"
		}
	}
	persistNetworkInterfaces(cfg)

	// Recompile and apply ruleset via axonwallctl (never send SIGHUP to axonwalld, which terminates it)
	fmt.Printf("\n%sApplying new Anti-Lockout ruleset...%s\n", colorCyan, colorReset)
	if out, applyErr := exec.Command("axonwallctl", "apply").CombinedOutput(); applyErr != nil {
		fmt.Printf("%s[!] Warning: 'axonwallctl apply' failed (%v): %s%s\n", colorYellow, applyErr, strings.TrimSpace(string(out)), colorReset)
		fmt.Printf("%s[i] Live nftables anti-lockout rules remain synchronized directly.%s\n", colorCyan, colorReset)
	} else {
		// Re-ensure immediate live nftables state aligns with preservedPorts & currentIfaces
		reconcileConsoleAntiLockoutNftWithConfig(cfg, nil, currentIfaces, preservedPorts, true)
	}

	fmt.Printf("\n%s[✓] Anti-Lockout updated successfully!%s\n", colorGreen, colorReset)
	fmt.Printf("Permitted Interfaces: %s%s%s\n", colorCyan+colorBold, strings.Join(currentIfaces, ", "), colorReset)
	pause(reader)
}

func actionDiagnostics(reader *bufio.Reader) {
	clearScreen()
	fmt.Println("=== Network Diagnostics ===")
	fmt.Print("Enter target IP or hostname to test [8.8.8.8]: ")
	target, _ := reader.ReadString('\n')
	target = strings.TrimSpace(target)
	if target == "" {
		target = "8.8.8.8"
	}
	if strings.HasPrefix(target, "-") || strings.ContainsAny(target, " \t;&|\\$*{}[]()<>\"'`\n\r") {
		fmt.Printf("%s[!] Invalid target hostname or IP address.%s\n", colorRed, colorReset)
		pause(reader)
		return
	}

	fmt.Printf("\n--- ICMP Ping (%s) ---\n", target)
	cmd := exec.Command("ping", "-c", "4", target)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	_ = cmd.Run()

	fmt.Printf("\n--- DNS Lookup (%s) ---\n", target)
	cmdDNS := exec.Command("host", "-W", "2", target)
	cmdDNS.Stdout = os.Stdout
	cmdDNS.Stderr = os.Stderr
	_ = cmdDNS.Run()

	pause(reader)
}

func actionDisplayQRCode(reader *bufio.Reader) {
	clearScreen()
	primaryIP := getPrimaryManagementIP()
	managementURL := fmt.Sprintf("https://%s:2966", primaryIP)

	fmt.Println("=== Web Console Management QR Code ===")
	fmt.Printf("Scan this QR code with a phone or tablet on the LAN to open the dashboard:\n\n")

	// Audit D20: qrterminal (maintained) replaces skip2/go-qrcode
	// (unmaintained since 2020). GenerateHalfBlock with Medium
	// matches the old ToSmallString(false) half-block rendering.
	// NOTE: go.sum must be regenerated with `go mod tidy` — see the
	// Slice D PR plan; the new module is github.com/mdp/qrterminal/v3.
	qrterminal.GenerateHalfBlock(managementURL, qrterminal.M, os.Stdout)

	fmt.Printf("Management URL: %s%s%s\n", colorGreen+colorBold, managementURL, colorReset)
	pause(reader)
}

func actionRestartServices(reader *bufio.Reader) {
	clearScreen()
	fmt.Println("=== Restart Core Services ===")
	edition := detectInstalledEdition()

	var services []string
	switch edition {
	case "k3s-storage":
		fmt.Println("Restarting K3s + OpenZFS Storage Host services...")
		k3sUnit := "k3s"
		if isK3sAgentHost() {
			k3sUnit = "k3s-agent"
		}
		services = []string{k3sUnit}
	case "vault":
		fmt.Println("Restarting EluvixOS Permafrost Vault services...")
		services = vaultRestartUnits("/etc/eluvixos", defaultSystemdUnitExists)
	case "beaver":
		fmt.Println("Restarting Beaver log ingest (rsyslog) and k3s (Loki)...")
		services = []string{"rsyslog", "k3s"}
	default:
		fmt.Println("Restarting axonwalld, axonwall-ui, and axonwall-controller...")
		services = []string{"axonwalld", "axonwall-ui", "axonwall-controller", "nftables", "slapd", "sssd"}
	}

	for _, s := range services {
		fmt.Printf("Restarting %s... ", s)
		cmd := exec.Command("systemctl", "--no-ask-password", "restart", s)
		if err := cmd.Run(); err == nil {
			fmt.Printf("%s[OK]%s\n", colorGreen, colorReset)
		} else {
			fmt.Printf("%s[FAILED]%s\n", colorRed, colorReset)
		}
	}

	pause(reader)
}

func actionApplianceEditionStatus(reader *bufio.Reader) {
	clearScreen()
	edition := detectInstalledEdition()
	switch edition {
	case "k3s-storage":
		fmt.Printf("%s=== K3s + OpenZFS Storage Host Status ===%s\n\n", colorCyan+colorBold, colorReset)
		statusBin := "/usr/local/bin/axonwall-k3s-status"
		if _, err := os.Stat(statusBin); err == nil {
			cmd := exec.Command(statusBin)
			cmd.Stdin = os.Stdin
			cmd.Stdout = os.Stdout
			cmd.Stderr = os.Stderr
			_ = cmd.Run()
		} else {
			fmt.Printf("%s[!] %s not found; running direct K3s & ZFS health probes...%s\n\n", colorYellow, statusBin, colorReset)
			for _, probe := range [][]string{
				{"zpool", "status"},
				{"zfs", "list"},
				{"k3s", "kubectl", "get", "nodes", "-o", "wide"},
				{"k3s", "kubectl", "get", "sc,pvc", "-A"},
			} {
				cmd := exec.Command(probe[0], probe[1:]...)
				cmd.Stdout = os.Stdout
				cmd.Stderr = os.Stderr
				_ = cmd.Run()
				fmt.Println()
			}
		}
	case "vault":
		fmt.Printf("%s=== EluvixOS Vault S3 Storage Status ===%s\n\n", colorCyan+colorBold, colorReset)
		statusBin := "/usr/local/bin/axonwall-vault-status"
		cmd := exec.Command(statusBin)
		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			fmt.Printf("%s[!] Failed to run %s: %v%s\n", colorYellow, statusBin, err, colorReset)
		}
	default:
		fmt.Println("Appliance edition status shortcut [S] is used on K3s Storage Host and Vault S3 editions.")
	}
	pause(reader)
}

func actionEditYamlConfigs(reader *bufio.Reader) {
	clearScreen()
	fmt.Printf("%s=== /etc/eluvixos/*.yaml Declarative Configuration ===%s\n\n", colorCyan+colorBold, colorReset)
	domains := []string{
		"system",
		"interfaces",
		"firewall",
		"routing",
		"services",
		"vpn",
		"security",
		"ha",
		"storage",
		"k3s",
		"virt",
		"vigilante",
	}
	for i, d := range domains {
		path := fmt.Sprintf("/etc/eluvixos/%s.yaml", d)
		statusStr := colorDim + "(not initialized yet)" + colorReset
		if info, err := os.Stat(path); err == nil {
			statusStr = fmt.Sprintf("%s(%d bytes, modified %s)%s", colorGreen, info.Size(), info.ModTime().Format("15:04:05"), colorReset)
		}
		fmt.Printf(" [%2d] %-28s %s\n", i+1, path, statusStr)
	}
	fmt.Println()
	fmt.Println("  [V] Run `axonwallctl validate`")
	fmt.Println("  [D] Run `axonwallctl diff`")
	fmt.Println("  [A] Run `axonwallctl apply`")
	fmt.Println("  [Q] Return to Console Menu")
	fmt.Printf("\nSelect file [1-%d] to edit or action [V/D/A/Q]: ", len(domains))

	choice, _ := reader.ReadString('\n')
	choice = strings.TrimSpace(choice)
	upper := strings.ToUpper(choice)

	switch upper {
	case "Q", "":
		return
	case "V":
		fmt.Println()
		cmd := exec.Command("axonwallctl", "validate")
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		_ = cmd.Run()
		pause(reader)
		return
	case "D":
		fmt.Println()
		cmd := exec.Command("axonwallctl", "diff")
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		_ = cmd.Run()
		pause(reader)
		return
	case "A":
		fmt.Println()
		cmd := exec.Command("axonwallctl", "apply")
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		_ = cmd.Run()
		pause(reader)
		return
	}

	idx, err := strconv.Atoi(choice)
	if err == nil && idx >= 1 && idx <= len(domains) {
		dom := domains[idx-1]
		ctlBin := "/usr/local/bin/axonwallctl"
		if _, statErr := os.Stat(ctlBin); statErr != nil {
			ctlBin = "axonwallctl"
		}
		cmd := exec.Command(ctlBin, "edit", dom)
		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			// Fallback to direct editor if axonwallctl is not in PATH
			editor := strings.TrimSpace(os.Getenv("EDITOR"))
			if editor == "" {
				editor = "vi"
			}
			edParts := strings.Fields(editor)
			edArgs := append(edParts[1:], fmt.Sprintf("/etc/eluvixos/%s.yaml", dom))
			edCmd := exec.Command(edParts[0], edArgs...)
			edCmd.Stdin = os.Stdin
			edCmd.Stdout = os.Stdout
			edCmd.Stderr = os.Stderr
			_ = edCmd.Run()
		}
		pause(reader)
	}
}

func ensureStandardPath() {
	required := []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"}
	cur := os.Getenv("PATH")
	parts := strings.Split(cur, ":")
	present := make(map[string]bool, len(parts))
	for _, p := range parts {
		if p != "" {
			present[p] = true
		}
	}
	for _, req := range required {
		if !present[req] {
			parts = append(parts, req)
		}
	}
	_ = os.Setenv("PATH", strings.Join(parts, ":"))
}

func launchRootShell() {
	clearScreen()
	fmt.Printf("%sDropping to root shell (ZSH/Bash). Type 'exit' to return to EluvixOS Console.%s\n\n", colorYellow, colorReset)
	shellPath := "/usr/bin/zsh"
	if _, err := os.Stat(shellPath); err != nil {
		shellPath = "/bin/zsh"
		if _, err := os.Stat(shellPath); err != nil {
			shellPath = "/bin/bash"
			if _, err := os.Stat(shellPath); err != nil {
				shellPath = "/bin/sh"
			}
		}
	}
	shell := exec.Command(shellPath)
	shell.Stdin = os.Stdin
	shell.Stdout = os.Stdout
	shell.Stderr = os.Stderr
	_ = shell.Run()
}

func main() {
	ensureStandardPath()
	suppressConsoleNoise()
	reader := bufio.NewReader(os.Stdin)

	for _, arg := range os.Args[1:] {
		switch arg {
		case "--install", "-i":
			RunNextGenInstallerTUI(reader)
			return
		case "--unattended":
			if err := RunUnattendedInstall(); err != nil {
				fmt.Fprintf(os.Stderr, "[!] Unattended installation failed: %v\n", err)
				os.Exit(1)
			}
			return
		}
	}

	autoInstallHandled := false

	for {
		var (
			user string
			ok   bool
		)
		// On Live / Installer media, check for unattended Cloud-Init boot first;
		// otherwise present the EluvixOS CLI chooser directly before installation so
		// the operator can assign interfaces (2), configure IPs/DHCP (3), or drop to a
		// root shell to partition disks and run preparatory tasks (9) before pressing
		// 12 / I to launch the installer.
		if !autoInstallHandled && isLiveMode() {
			autoInstallHandled = true
			if data, err := os.ReadFile("/proc/cmdline"); err == nil {
				cmd := string(data)
				if strings.Contains(cmd, "axonwall.unattended=1") {
					_ = RunUnattendedInstall()
				}
			}
			expectedUser, _ := getAdminCredentials()
			if expectedUser == "" {
				expectedUser = "admin"
			}
			user, ok = expectedUser, true
		} else {
			// Require authentication before entering console menu
			user, ok = authenticateConsole(reader)
			if !ok {
				continue
			}
		}
		currentSessionUser = user

		sessionActive := true
		for sessionActive {
			printHeader()
			choice, err := reader.ReadString('\n')
			if err != nil {
				if err == io.EOF {
					os.Exit(0)
				}
				time.Sleep(1 * time.Second)
				sessionActive = false
				break
			}
			choice = strings.TrimSpace(choice)

			switch strings.ToUpper(choice) {
			case "1":
				actionInterfacesOverview(reader)
			case "2":
				actionAssignInterfaces(reader)
			case "3":
				actionConfigureInterfaceIP(reader)
			case "4":
				actionResetAdminPassword(reader)
			case "5":
				if isAxonwallFirewallMenuAvailable() {
					actionResetMFA(reader)
				} else {
					fmt.Println("Invalid selection. Press [Enter] to continue...")
					_, _ = reader.ReadString('\n')
				}
			case "6":
				actionDiagnostics(reader)
			case "7":
				if isAxonwallFirewallMenuAvailable() {
					actionDisplayQRCode(reader)
				} else {
					fmt.Println("Invalid selection. Press [Enter] to continue...")
					_, _ = reader.ReadString('\n')
				}
			case "8":
				actionRestartServices(reader)
			case "9":
				launchRootShell()
			case "10":
				fmt.Print("\nAre you sure you want to reboot the appliance? (y/N): ")
				ans, _ := reader.ReadString('\n')
				if strings.ToLower(strings.TrimSpace(ans)) == "y" {
					fmt.Println("Rebooting appliance...")
					// Try OpenRC / systemctl / standard reboot
					_ = exec.Command("systemctl", "--no-ask-password", "reboot").Run()
					_ = exec.Command("/sbin/reboot").Run()
					_ = exec.Command("reboot").Run()
					// Block while system shuts down
					for {
						time.Sleep(1 * time.Second)
					}
				}
			case "11":
				fmt.Print("\nAre you sure you want to power off the appliance? (y/N): ")
				ans, _ := reader.ReadString('\n')
				if strings.ToLower(strings.TrimSpace(ans)) == "y" {
					fmt.Println("Powering off...")
					// Try OpenRC / systemctl / poweroff
					_ = exec.Command("systemctl", "--no-ask-password", "poweroff").Run()
					_ = exec.Command("/sbin/poweroff").Run()
					_ = exec.Command("poweroff").Run()
					_ = exec.Command("/sbin/halt", "-p").Run()
					_ = exec.Command("halt", "-p").Run()
					// Block while system halts
					for {
						time.Sleep(1 * time.Second)
					}
				}
			case "12":
				if isLiveMode() {
					actionInstallToDisk(reader)
				} else {
					actionAdvancedMenu(reader)
				}
			case "X", "ADV", "ADVANCED":
				if !isLiveMode() {
					actionAdvancedMenu(reader)
				} else {
					fmt.Println("Invalid selection. Press [Enter] to continue...")
					_, _ = reader.ReadString('\n')
				}
			case "I", "INSTALL":
				if isLiveMode() {
					actionInstallToDisk(reader)
				} else {
					fmt.Printf("\n%s[!] This system is currently booted into an installed EluvixOS instance.%s\n", colorYellow+colorBold, colorReset)
					fmt.Printf("    To access the Disk Installer Utility, open %s[12] Advanced & Recovery Menu%s.\n", colorBold, colorReset)
					pause(reader)
				}
			case "S", "STATUS":
				actionApplianceEditionStatus(reader)
			case "T", "TUI":
				if isAxonwallFirewallMenuAvailable() {
					clearScreen()
					cmd := exec.Command("/usr/local/bin/axonwall-tui")
					cmd.Stdin = os.Stdin
					cmd.Stdout = os.Stdout
					cmd.Stderr = os.Stderr
					_ = cmd.Run()
				} else {
					fmt.Println("Invalid selection. Press [Enter] to continue...")
					_, _ = reader.ReadString('\n')
				}
			case "N", "NASTYMAP":
				if isNastyMapMenuAvailable() {
					clearScreen()
					cmd := exec.Command("/usr/local/bin/axonwall-tui", "--tab", "nastymap")
					cmd.Stdin = os.Stdin
					cmd.Stdout = os.Stdout
					cmd.Stderr = os.Stderr
					_ = cmd.Run()
				} else {
					fmt.Println("Invalid selection. Press [Enter] to continue...")
					_, _ = reader.ReadString('\n')
				}
			case "A", "ANTILOCKOUT", "LOCKOUT":
				if isAxonwallFirewallMenuAvailable() {
					actionManageAntiLockout(reader)
				} else {
					fmt.Println("Invalid selection. Press [Enter] to continue...")
					_, _ = reader.ReadString('\n')
				}
			case "E", "YAML":
				actionEditYamlConfigs(reader)
			case "0":
				fmt.Printf("\n%s[✓] Logged out. Locking console...%s\n", colorYellow, colorReset)
				time.Sleep(500 * time.Millisecond)
				sessionActive = false
			default:
				fmt.Println("Invalid selection. Press [Enter] to continue...")
				_, _ = reader.ReadString('\n')
			}
		}
	}
}

func unitExistsAny(paths []string) bool {
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}
