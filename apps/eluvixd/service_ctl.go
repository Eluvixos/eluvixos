package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Eluvixos/eluvixos/apps/eluvixd/engine"
	"gopkg.in/yaml.v3"
)

// serviceCommandTimeout bounds every systemctl/service invocation made
// on behalf of bundle/API callers (A-M2). A hung unit must delay one
// operation, never wedge the agent API forever. Package variable so
// tests can shorten it.
var serviceCommandTimeout = 90 * time.Second

// managedServices is the allowlist of units the daemon may reload,
// restart, or stop on behalf of bundle/API callers (audit D-S03). Before
// this list existed, any name surviving a "/" check reached systemctl as
// argv, so a name like "--all" was parsed as a systemctl OPTION and any
// unit on the box could be bounced by a socket caller.
var managedServices = map[string]bool{
	"suricata": true, "crowdsec": true, "crowdsec-firewall-bouncer": true,
	"kea-dhcp4-server": true, "kea-dhcp6-server": true, "kea-dhcp-ddns-server": true,
	"kea-dhcp4": true, "kea-dhcp6": true, "kea-dhcp-ddns": true,
	"radvd": true, "avahi-daemon": true, "miniupnpd": true,
	"unbound": true, "frr": true, "caddy": true, "headscale": true,
	"keepalived": true, "conntrackd": true, "nftables": true,
	"ssh": true, "sshd": true,
	"slapd": true, "sssd": true, "chrony": true, "chronyd": true,
	"wg-quick@wg0": true, "rosenpass": true,
	"haproxy": true, "freeradius": true, "radiusd": true,
	"openvpn": true, "openvpn@server": true,
	"strongswan": true, "strongswan-starter": true,
	"smbd": true, "smb": true, "nmbd": true, "nmb": true, "wsdd": true, "minio": true,
	"nfs-server": true, "nfs-kernel-server": true, "tgt": true, "rtslib-fb-targetctl": true, "target": true,
	"k3s": true, "k3s-agent": true, "libvirtd": true, "nut-server": true, "nut-monitor": true, "nut-client": true, "snmpd": true,
	"tailscaled": true, "ntopng": true, "eluvix": true, "eluvix-brain": true,
	"clamav-freshclam": true, "clamav-daemon": true, "vector": true,
	"postfix": true, "rspamd": true, "redis-server": true, "redis": true,
	"squid": true, "tftpd-hpa": true, "tftp-hpa": true, "nginx": true,
	"bind9": true, "named": true, "decknexus": true, "rsyslog": true, "syslog-ng": true, "fail2ban": true, "dovecot": true,
	"lxc": true,
	"NetworkManager": true, "systemd-networkd": true, "systemd-resolved": true,
}

var distroServiceAliases = map[string][]string{
	"kea-dhcp4-server":     {"kea-dhcp4-server", "kea-dhcp4"},
	"kea-dhcp4":            {"kea-dhcp4", "kea-dhcp4-server"},
	"kea-dhcp6-server":     {"kea-dhcp6-server", "kea-dhcp6"},
	"kea-dhcp6":            {"kea-dhcp6", "kea-dhcp6-server"},
	"kea-dhcp-ddns-server": {"kea-dhcp-ddns-server", "kea-dhcp-ddns"},
	"kea-dhcp-ddns":        {"kea-dhcp-ddns", "kea-dhcp-ddns-server"},
	"smbd":                 {"smbd", "smb"},
	"smb":                  {"smb", "smbd"},
	"nmbd":                 {"nmbd", "nmb"},
	"nmb":                  {"nmb", "nmbd"},
	"chrony":               {"chrony", "chronyd"},
	"chronyd":              {"chronyd", "chrony"},
	"freeradius":           {"freeradius", "radiusd"},
	"radiusd":              {"radiusd", "freeradius"},
	"ssh":                  {"ssh", "sshd"},
	"sshd":                 {"sshd", "ssh"},
	"nfs-kernel-server":    {"nfs-kernel-server", "nfs-server"},
	"nfs-server":           {"nfs-server", "nfs-kernel-server"},
	"rtslib-fb-targetctl":  {"rtslib-fb-targetctl", "target", "tgt"},
	"target":               {"target", "rtslib-fb-targetctl", "tgt"},
	"tgt":                  {"tgt", "rtslib-fb-targetctl", "target"},
	"nut-client":           {"nut-client", "nut-monitor"},
	"nut-monitor":          {"nut-monitor", "nut-client"},
	"strongswan":           {"strongswan", "strongswan-starter"},
	"strongswan-starter":   {"strongswan-starter", "strongswan"},
	"bind9":                {"bind9", "named"},
	"named":                {"named", "bind9"},
}

func isSafeInstanceToken(tok string) bool {
	if tok == "" || len(tok) > 64 {
		return false
	}
	for _, r := range tok {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

func validServiceName(svc string) bool {
	unit := strings.TrimSuffix(svc, ".service")
	if managedServices[unit] {
		return true
	}
	if strings.HasPrefix(unit, "wg-quick@") && isSafeInstanceToken(strings.TrimPrefix(unit, "wg-quick@")) {
		return true
	}
	if strings.HasPrefix(unit, "openvpn@") && isSafeInstanceToken(strings.TrimPrefix(unit, "openvpn@")) {
		return true
	}
	if strings.HasPrefix(unit, "openvpn-server@") && isSafeInstanceToken(strings.TrimPrefix(unit, "openvpn-server@")) {
		return true
	}
	if strings.HasPrefix(unit, "openvpn-client@") && isSafeInstanceToken(strings.TrimPrefix(unit, "openvpn-client@")) {
		return true
	}
	return false
}

func systemdUnitFileExists(unit string) bool {
	base := strings.TrimSuffix(unit, ".service")
	candidates := []string{base + ".service"}
	if idx := strings.IndexByte(base, '@'); idx >= 0 {
		candidates = append(candidates, base[:idx+1]+".service")
	}
	dirs := []string{
		"/etc/systemd/system",
		"/run/systemd/system",
		"/usr/lib/systemd/system",
		"/lib/systemd/system",
	}
	for _, dir := range dirs {
		for _, c := range candidates {
			if _, err := os.Stat(filepath.Join(dir, c)); err == nil {
				return true
			}
		}
	}
	return false
}

func resolveDistroServiceUnit(svc string) string {
	hasSuffix := strings.HasSuffix(svc, ".service")
	unit := strings.TrimSuffix(svc, ".service")
	if systemdUnitFileExists(unit) {
		return svc
	}
	candidates := distroServiceAliases[unit]
	if engine.DetectOSFamily() == "arch" && len(candidates) > 0 {
		for _, c := range candidates {
			if c != unit && systemdUnitFileExists(c) {
				if hasSuffix {
					return c + ".service"
				}
				return c
			}
		}
	}
	for _, c := range candidates {
		if systemdUnitFileExists(c) {
			if hasSuffix {
				return c + ".service"
			}
			return c
		}
	}
	return svc
}

var openRCServiceAliases = map[string]string{
	"kea-dhcp4-server":     "kea-dhcp4",
	"kea-dhcp6-server":     "kea-dhcp6",
	"kea-dhcp-ddns-server": "kea-dhcp-ddns",
	"ssh":                  "sshd",
	"chrony":               "chronyd",
	"smbd":                 "samba",
	"nmbd":                 "samba",
	"nfs-kernel-server":    "nfs",
	"freeradius":           "radiusd",
}

func resolveOpenRCServiceName(unit string) string {
	base := strings.TrimSuffix(unit, ".service")
	for _, prefix := range []string{"openvpn-client@", "openvpn-server@", "openvpn@"} {
		if strings.HasPrefix(base, prefix) {
			inst := strings.TrimPrefix(base, prefix)
			if isSafeInstanceToken(inst) {
				return "openvpn." + inst
			}
		}
	}
	if strings.HasPrefix(base, "wg-quick@") {
		inst := strings.TrimPrefix(base, "wg-quick@")
		if isSafeInstanceToken(inst) {
			return "wg-quick." + inst
		}
	}
	if candidates, ok := distroServiceAliases[base]; ok {
		for _, c := range candidates {
			if _, err := os.Stat(filepath.Join("/etc/init.d", c)); err == nil {
				return c
			}
		}
	}
	if mapped, ok := openRCServiceAliases[base]; ok {
		return mapped
	}
	return base
}

func hasSystemdOrFakeSystemctl() bool {
	p, err := exec.LookPath("systemctl")
	if err != nil {
		return false
	}
	if engine.IsSystemdRunning() {
		return true
	}
	clean := filepath.Clean(p)
	return clean != "/usr/bin/systemctl" && clean != "/bin/systemctl"
}

func keaHasActiveInterfaces() bool {
	raw, err := os.ReadFile("/etc/kea/kea-dhcp4.conf")
	if err != nil {
		return false
	}
	var parsed struct {
		Dhcp4 struct {
			InterfacesConfig struct {
				Interfaces []string `json:"interfaces"`
			} `json:"interfaces-config"`
		} `json:"Dhcp4"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return false
	}
	return len(parsed.Dhcp4.InterfacesConfig.Interfaces) > 0
}

func keaHasActiveInterfaces6() bool {
	raw, err := os.ReadFile("/etc/kea/kea-dhcp6.conf")
	if err != nil {
		return false
	}
	var parsed struct {
		Dhcp6 struct {
			InterfacesConfig struct {
				Interfaces []string `json:"interfaces"`
			} `json:"interfaces-config"`
		} `json:"Dhcp6"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return false
	}
	return len(parsed.Dhcp6.InterfacesConfig.Interfaces) > 0
}

func unboundHasManagedConfig() bool {
	fi, err := os.Stat("/etc/unbound/unbound.conf.d/axonwall.conf")
	return err == nil && fi.Mode().IsRegular() && fi.Size() > 0
}

func isRealSystemctlBinary() bool {
	if !engine.IsSystemdRunning() {
		return false
	}
	p, err := exec.LookPath("systemctl")
	if err != nil {
		return false
	}
	clean := filepath.Clean(p)
	return clean == "/usr/bin/systemctl" || clean == "/bin/systemctl"
}

func shouldAutoManageServiceBootEnablement(unit string) bool {
	if strings.HasPrefix(unit, "wg-quick@") || strings.HasPrefix(unit, "openvpn-server@") {
		return true
	}
	switch unit {
	case "kea-dhcp4-server", "kea-dhcp4", "kea-dhcp6-server", "kea-dhcp6", "unbound":
		return true
	default:
		return false
	}
}

// wireguardConfDir and dhcpProcRoot are package variables so tests can
// redirect them into temp directories; production defaults are unchanged.
var (
	wireguardConfDir = "/etc/wireguard"
	dhcpProcRoot     = "/proc"
)

func normalizeCIDRList(raw []string) []string {
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		ip, ipNet, err := net.ParseCIDR(entry)
		if err != nil || ip == nil || ipNet == nil {
			continue
		}
		ones, _ := ipNet.Mask.Size()
		norm := fmt.Sprintf("%s/%d", ip.String(), ones)
		if !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	sort.Strings(out)
	return out
}

func parseWireGuardInterfaceAddrAndPort(confData []byte) (cidrs []string, listenPort string) {
	inInterface := false
	var rawAddrs []string
	for _, line := range strings.Split(string(confData), "\n") {
		line = strings.TrimSpace(line)
		if idx := strings.IndexAny(line, "#;"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			inInterface = strings.EqualFold(line, "[Interface]")
			continue
		}
		if !inInterface {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(parts[0]))
		val := strings.TrimSpace(parts[1])
		switch key {
		case "address":
			for _, part := range strings.Split(val, ",") {
				if trimmed := strings.TrimSpace(part); trimmed != "" {
					rawAddrs = append(rawAddrs, trimmed)
				}
			}
		case "listenport":
			listenPort = val
		}
	}
	return normalizeCIDRList(rawAddrs), listenPort
}

func trySyncLiveWireGuard(ctx context.Context, iface string) ([]byte, bool, error) {
	if !isSafeInstanceToken(iface) {
		return nil, false, nil
	}
	wgPath, err := exec.LookPath("wg")
	if err != nil {
		return nil, false, nil
	}
	wgQuickPath, err := exec.LookPath("wg-quick")
	if err != nil {
		return nil, false, nil
	}
	confPath := filepath.Join(wireguardConfDir, iface+".conf")
	confData, err := os.ReadFile(confPath)
	if err != nil {
		return nil, false, nil
	}
	portOut, err := exec.CommandContext(ctx, wgPath, "show", iface, "listen-port").Output()
	if err != nil {
		return nil, false, nil
	}
	livePort := strings.TrimSpace(string(portOut))

	addrOut, err := exec.CommandContext(ctx, "ip", "-j", "addr", "show", "dev", iface).Output()
	if err != nil {
		return nil, false, nil
	}
	trimmedAddr := bytes.TrimSpace(addrOut)
	if len(trimmedAddr) == 0 || trimmedAddr[0] != '[' {
		return nil, false, nil
	}
	var parsedIfaces []ipAddrShowEntry
	if err := json.Unmarshal(trimmedAddr, &parsedIfaces); err != nil {
		return nil, false, nil
	}
	var rawLiveCIDRs []string
	for _, entry := range parsedIfaces {
		for _, a := range entry.AddrInfo {
			if a.Local == "" || a.Scope == "link" || a.Scope == "host" {
				continue
			}
			rawLiveCIDRs = append(rawLiveCIDRs, fmt.Sprintf("%s/%d", a.Local, a.Prefixlen))
		}
	}
	liveCIDRs := normalizeCIDRList(rawLiveCIDRs)
	confCIDRs, confPort := parseWireGuardInterfaceAddrAndPort(confData)

	if confPort != livePort || !slices.Equal(confCIDRs, liveCIDRs) {
		return nil, false, nil
	}

	stripOut, stripErr := exec.CommandContext(ctx, wgQuickPath, "strip", confPath).CombinedOutput()
	if stripErr != nil {
		return stripOut, true, fmt.Errorf("wg-quick strip %s: %w (%s)", iface, stripErr, strings.TrimSpace(string(stripOut)))
	}
	tmpFile, tmpErr := os.CreateTemp("", "axonwall-wg-sync-*")
	if tmpErr != nil {
		return nil, true, fmt.Errorf("wg syncconf temp file for %s: %w", iface, tmpErr)
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)
	if _, wErr := tmpFile.Write(stripOut); wErr != nil {
		_ = tmpFile.Close()
		return nil, true, fmt.Errorf("wg syncconf temp write for %s: %w", iface, wErr)
	}
	_ = tmpFile.Chmod(0600)
	_ = tmpFile.Close()

	syncOut, syncErr := exec.CommandContext(ctx, wgPath, "syncconf", iface, tmpPath).CombinedOutput()
	if syncErr != nil {
		return syncOut, true, fmt.Errorf("wg syncconf %s: %w (%s)", iface, syncErr, strings.TrimSpace(string(syncOut)))
	}
	return syncOut, true, nil
}

func nutIsConfiguredAt(nutConfPath, upsmonConfPath string, requireMonitor bool) bool {
	data, err := os.ReadFile(nutConfPath)
	if err != nil {
		return false
	}
	modeConfigured := false
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, "MODE=") {
			mode := strings.Trim(strings.TrimPrefix(trimmed, "MODE="), `"' `)
			if mode != "" && !strings.EqualFold(mode, "none") {
				modeConfigured = true
				break
			}
		}
	}
	if !modeConfigured {
		return false
	}
	if !requireMonitor {
		return true
	}
	monData, err := os.ReadFile(upsmonConfPath)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(monData), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, "MONITOR ") || strings.HasPrefix(trimmed, "MONITOR\t") {
			return true
		}
	}
	return false
}

func nutIsConfigured() bool {
	return nutIsConfiguredAt("/etc/nut/nut.conf", "/etc/nut/upsmon.conf", false)
}

// syncZtpTokenFileFromControllerEnv extracts AXONWALL_ZTP_TOKEN from controller.env
// and writes a group axonwall-api readable copy at ztp.token so axonwall-ui, the TUI,
// and controller workers can read the ZTP token without sharing controller.env secrets.
func syncZtpTokenFileFromControllerEnv(etcDir, persistDir string, apiGid int) {
	if etcDir == "" {
		return
	}
	var token string
	for _, candidate := range []string{filepath.Join(etcDir, "controller.env"), filepath.Join(persistDir, "controller.env")} {
		data, err := os.ReadFile(candidate)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			clean := strings.TrimSpace(strings.TrimPrefix(trimmed, "export "))
			if !strings.HasPrefix(clean, "AXONWALL_ZTP_TOKEN=") {
				continue
			}
			val := strings.TrimSpace(strings.TrimPrefix(clean, "AXONWALL_ZTP_TOKEN="))
			val = strings.Trim(val, `"' `)
			if val != "" {
				token = val
			}
		}
		if token != "" {
			break
		}
	}
	if token == "" {
		return
	}
	desired := []byte(token + "\n")
	targets := []string{filepath.Join(etcDir, "ztp.token")}
	if persistDir != "" {
		if fi, err := os.Stat(persistDir); err == nil && fi.IsDir() {
			targets = append(targets, filepath.Join(persistDir, "ztp.token"))
		}
	}
	for _, dst := range targets {
		existing, err := os.ReadFile(dst)
		if err != nil || string(existing) != string(desired) {
			if err := os.WriteFile(dst, desired, 0640); err != nil {
				continue
			}
		}
		if apiGid >= 0 {
			_ = os.Lchown(dst, 0, apiGid)
		}
		_ = os.Chmod(dst, 0640)
	}
}

func suricataIsConfiguredAt(suricataConfPath, securityYamlPath, pluginsDisabledPath string) bool {
	if pdRaw, err := os.ReadFile(pluginsDisabledPath); err == nil {
		var disabledMap map[string]bool
		if json.Unmarshal(pdRaw, &disabledMap) == nil && disabledMap["suricata-ids"] {
			return false
		}
	}
	if secRaw, err := os.ReadFile(securityYamlPath); err == nil {
		var doc struct {
			Suricata struct {
				Enabled bool `yaml:"enabled"`
			} `yaml:"suricata"`
		}
		if yaml.Unmarshal(secRaw, &doc) == nil {
			return doc.Suricata.Enabled
		}
	}
	confRaw, err := os.ReadFile(suricataConfPath)
	if err != nil {
		return false
	}
	text := string(confRaw)
	return strings.Contains(text, "Axonwall Suricata") && !strings.Contains(text, "# Suricata IDS/IPS is disabled")
}

func suricataIsConfigured() bool {
	return suricataIsConfiguredAt(
		"/etc/suricata/suricata.yaml",
		"/etc/eluvixos/security.yaml",
		"/var/lib/eluvixos/plugins-disabled.json",
	)
}

func ensureNutConfigGroupOwnershipAt(nutDir string) {
	grp, err := user.LookupGroup("nut")
	if err != nil || grp == nil {
		return
	}
	gid, err := strconv.Atoi(grp.Gid)
	if err != nil || gid < 0 {
		return
	}
	for _, fname := range []string{"nut.conf", "ups.conf", "upsd.conf", "upsd.users", "upsmon.conf"} {
		fullPath := filepath.Join(nutDir, fname)
		if _, statErr := os.Stat(fullPath); statErr == nil {
			_ = os.Lchown(fullPath, 0, gid)
			_ = os.Chmod(fullPath, 0640)
		}
	}
}

func reloadOrRestartService(svc string) ([]byte, error) {
	if !validServiceName(svc) {
		return nil, fmt.Errorf("service %q is not in the managed-services allowlist", svc)
	}
	unit := strings.TrimSuffix(svc, ".service")
	resolvedSvc := resolveDistroServiceUnit(svc)
	if unit == "suricata" && isRealSystemctlBinary() && !suricataIsConfigured() {
		if systemdUnitFileExists(resolvedSvc) {
			_ = exec.Command("systemctl", "--no-ask-password", "disable", resolvedSvc).Run()
		}
		out, err := stopSystemService(svc)
		_ = exec.Command("systemctl", "--no-ask-password", "reset-failed", resolvedSvc).Run()
		return out, err
	}
	if (unit == "kea-dhcp4-server" || unit == "kea-dhcp4") && !keaHasActiveInterfaces() {
		if isRealSystemctlBinary() && systemdUnitFileExists(resolvedSvc) {
			_ = exec.Command("systemctl", "--no-ask-password", "disable", resolvedSvc).Run()
		}
		return stopSystemService(svc)
	}
	if (unit == "kea-dhcp6-server" || unit == "kea-dhcp6") && !keaHasActiveInterfaces6() {
		if isRealSystemctlBinary() && systemdUnitFileExists(resolvedSvc) {
			_ = exec.Command("systemctl", "--no-ask-password", "disable", resolvedSvc).Run()
		}
		return stopSystemService(svc)
	}
	if unit == "nut-client" || unit == "nut-monitor" || unit == "nut-server" {
		if !nutIsConfiguredAt("/etc/nut/nut.conf", "/etc/nut/upsmon.conf", unit == "nut-monitor" || unit == "nut-client") {
			if isRealSystemctlBinary() && systemdUnitFileExists(resolvedSvc) {
				_ = exec.Command("systemctl", "--no-ask-password", "disable", resolvedSvc).Run()
			}
			return stopSystemService(svc)
		}
		ensureNutConfigGroupOwnershipAt("/etc/nut")
	}
	cleanStaleKeaLeasePidFiles(unit)
	ctx, cancel := context.WithTimeout(context.Background(), serviceCommandTimeout)
	defer cancel()
	if unit == "lxc" || unit == "kea-dhcp4-server" || unit == "kea-dhcp4" || unit == "unbound" {
		maskAndStopLxcNet()
	}
	if hasSystemdOrFakeSystemctl() && shouldAutoManageServiceBootEnablement(unit) && isRealSystemctlBinary() && systemdUnitFileExists(resolvedSvc) {
		_ = exec.CommandContext(ctx, "systemctl", "--no-ask-password", "enable", resolvedSvc).Run()
	}
	if (unit == "unbound" || unit == "crowdsec" || unit == "crowdsec-firewall-bouncer") && hasSystemdOrFakeSystemctl() && isRealSystemctlBinary() {
		_ = exec.CommandContext(ctx, "systemctl", "--no-ask-password", "reset-failed", resolvedSvc).Run()
	}
	if unit == "unbound" {
		ensureUnboundRootKeyAt("/var/lib/unbound/root.key", "/usr/share/dns/root.key")
	}
	if unit == "crowdsec" || unit == "crowdsec-firewall-bouncer" {
		fixCrowdSecLapiAt("/etc/crowdsec/config.yaml", "/etc/crowdsec/local_api_credentials.yaml", "/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml")
	}
	if unit == "crowdsec-firewall-bouncer" {
		if hasSystemdOrFakeSystemctl() && isRealSystemctlBinary() && systemdUnitFileExists(resolvedSvc) {
			if ensureCrowdSecBouncerSystemdDropinAt("/etc/systemd/system/crowdsec-firewall-bouncer.service.d/10-axonwall-type-simple.conf") {
				_ = exec.CommandContext(ctx, "systemctl", "--no-ask-password", "daemon-reload").Run()
			}
			if exec.CommandContext(ctx, "systemctl", "--no-ask-password", "is-active", "--quiet", "crowdsec").Run() != nil {
				_ = exec.CommandContext(ctx, "systemctl", "--no-ask-password", "reset-failed", "crowdsec").Run()
				_, _ = exec.CommandContext(ctx, "systemctl", "--no-ask-password", "start", "crowdsec").CombinedOutput()
			}
		}
		ensureCrowdSecBouncerRegistered("/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml", "/var/lib/crowdsec/pending-registration")
	}
	if strings.HasPrefix(unit, "wg-quick@") {
		iface := strings.TrimPrefix(unit, "wg-quick@")
		if out, handled, err := trySyncLiveWireGuard(ctx, iface); handled {
			return out, err
		}
	}
	if hasSystemdOrFakeSystemctl() {
		out, err := exec.CommandContext(ctx, "systemctl", "--no-ask-password", "reload-or-restart", resolvedSvc).CombinedOutput()
		if err != nil && unit == "suricata" && isRealSystemctlBinary() {
			return exec.CommandContext(ctx, "systemctl", "--no-ask-password", "restart", resolvedSvc).CombinedOutput()
		}
		return out, err
	}
	rcUnit := resolveOpenRCServiceName(resolvedSvc)
	if _, err := exec.LookPath("rc-service"); err == nil {
		return exec.CommandContext(ctx, "rc-service", rcUnit, "restart").CombinedOutput()
	}
	return exec.CommandContext(ctx, "service", rcUnit, "restart").CombinedOutput()
}

func stopSystemService(svc string) ([]byte, error) {
	if !validServiceName(svc) {
		return nil, fmt.Errorf("service %q is not in the managed-services allowlist", svc)
	}
	unit := strings.TrimSuffix(svc, ".service")
	resolvedSvc := resolveDistroServiceUnit(svc)
	ctx, cancel := context.WithTimeout(context.Background(), serviceCommandTimeout)
	defer cancel()
	if (strings.HasPrefix(unit, "wg-quick@") || strings.HasPrefix(unit, "openvpn-server@")) && isRealSystemctlBinary() && systemdUnitFileExists(resolvedSvc) {
		_ = exec.CommandContext(ctx, "systemctl", "--no-ask-password", "disable", resolvedSvc).Run()
	}
	if hasSystemdOrFakeSystemctl() {
		return exec.CommandContext(ctx, "systemctl", "--no-ask-password", "stop", resolvedSvc).CombinedOutput()
	}
	rcUnit := resolveOpenRCServiceName(resolvedSvc)
	if _, err := exec.LookPath("rc-service"); err == nil {
		return exec.CommandContext(ctx, "rc-service", rcUnit, "stop").CombinedOutput()
	}
	return exec.CommandContext(ctx, "service", rcUnit, "stop").CombinedOutput()
}

// dhcpPidFilesForDev lists the pidfiles a DHCP client for one device
// writes. The daemon-global dhcpcd pidfiles are deliberately NOT in
// this list (M5): a dhcpcd daemon managing any interface at all used
// to make every later DHCP WAN look "already running", so the second
// WAN never got a client.
func dhcpPidFilesForDev(dev string) []string {
	return []string{
		"/var/run/dhclient." + dev + ".pid",
		"/run/dhclient." + dev + ".pid",
		"/var/run/dhcpcd/" + dev + ".pid",
		"/var/run/dhcpcd/" + dev + "-4.pid",
		"/var/run/dhcpcd-" + dev + ".pid",
		"/var/run/dhcpcd-" + dev + "-4.pid",
		"/run/dhcpcd/" + dev + ".pid",
		"/run/dhcpcd/" + dev + "-4.pid",
		"/run/dhcpcd-" + dev + ".pid",
		"/run/dhcpcd-" + dev + "-4.pid",
		"/var/run/udhcpc." + dev + ".pid",
		"/run/udhcpc." + dev + ".pid",
	}
}

// pidBelongsToDhcpClient reports whether pid is a live process whose
// command line names a DHCP client. A pidfile whose pid was recycled
// by an unrelated process must not count as a running client (M5).
// When the command line cannot be read, liveness (signal 0) alone is
// the verdict, matching the old behaviour.
func pidBelongsToDhcpClient(pid int) bool {
	proc, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	if err := proc.Signal(syscall.Signal(0)); err != nil {
		return false
	}
	cmdline, err := os.ReadFile(filepath.Join(dhcpProcRoot, strconv.Itoa(pid), "cmdline"))
	if err != nil {
		return true
	}
	return strings.Contains(strings.ToLower(string(cmdline)), "dhcp")
}

// dhcpProcessHasNoGateway inspects /proc/<pid>/cmdline to determine whether pid
// is a dhcpcd process and whether it was invoked with -G (no default route).
func dhcpProcessHasNoGateway(pid int) (isDhcpcd bool, hasNoGateway bool) {
	cmdline, err := os.ReadFile(filepath.Join(dhcpProcRoot, strconv.Itoa(pid), "cmdline"))
	if err != nil || len(cmdline) == 0 {
		return false, false
	}
	parts := strings.Split(string(cmdline), "\x00")
	var args []string
	for _, p := range parts {
		if p != "" {
			args = append(args, p)
		}
	}
	if len(args) == 0 {
		return false, false
	}
	for _, a := range args {
		if strings.Contains(strings.ToLower(filepath.Base(a)), "dhcpcd") {
			isDhcpcd = true
			break
		}
	}
	if !isDhcpcd {
		return false, false
	}
	return true, slices.Contains(args, "-G")
}

// dhcpClientRunningForDev reports whether a DHCP client started by
// the system is already alive for dev, based on the clients'
// per-device pidfiles. It is split out from dhcpClientRunning so
// tests can point it at temp pidfiles.
func dhcpClientRunningForDev(dev string, pidFiles []string) bool {
	for _, pidFile := range pidFiles {
		data, err := os.ReadFile(pidFile)
		if err != nil {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
		if err != nil || pid <= 0 {
			continue
		}
		if pidBelongsToDhcpClient(pid) {
			return true
		}
	}
	return false
}

// dhcpClientRunning reports whether a DHCP client started by the system
// networking path (ifup/dhcpcd, dhclient, udhcpc, or an earlier boot-apply) is
// already alive for dev, based on the clients' per-device pidfiles.
// A running dhcpcd daemon for ANOTHER device does not count: dhcpcd
// is asked to manage a new device with `dhcpcd -4 <dev>` even when
// the daemon already exists (M5).
func dhcpClientRunning(dev string) bool {
	return dhcpClientRunningForDev(dev, dhcpPidFilesForDev(dev))
}

type dhcpLaunchRecord struct {
	role              string
	allowDefaultRoute bool
	startedAt         time.Time
}

type dhcpDevController struct {
	opMu     sync.Mutex
	cancelMu sync.Mutex
	cancel   context.CancelFunc
	done     chan struct{}
}

var (
	dhcpLaunchMu       sync.Mutex
	dhcpRecentLaunch   = make(map[string]dhcpLaunchRecord)
	dhcpDevControllers = make(map[string]*dhcpDevController)
	dhcpRebindWindow   = 5 * time.Second
)

func getDhcpDevController(dev string) *dhcpDevController {
	dhcpLaunchMu.Lock()
	defer dhcpLaunchMu.Unlock()
	ctrl := dhcpDevControllers[dev]
	if ctrl == nil {
		ctrl = &dhcpDevController{}
		dhcpDevControllers[dev] = ctrl
	}
	return ctrl
}

func normalizeDhcpRole(role string) string {
	r := strings.ToLower(strings.TrimSpace(role))
	if r == "" {
		return "wan"
	}
	return r
}

func dhcpClientNeedsRebindForPidFiles(dev, role string, allowDefaultRoute bool, pidFiles []string) bool {
	role = normalizeDhcpRole(role)
	wantNoGateway := !allowDefaultRoute && role != "wan"

	for _, pidFile := range pidFiles {
		data, err := os.ReadFile(pidFile)
		if err != nil {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
		if err != nil || pid <= 0 || !pidBelongsToDhcpClient(pid) {
			continue
		}
		if isDhcpcd, hasNoGateway := dhcpProcessHasNoGateway(pid); isDhcpcd {
			return hasNoGateway != wantNoGateway
		}
	}

	dhcpLaunchMu.Lock()
	rec, ok := dhcpRecentLaunch[dev]
	dhcpLaunchMu.Unlock()
	if ok {
		recNoGateway := !rec.allowDefaultRoute && rec.role != "wan"
		return recNoGateway != wantNoGateway || rec.role != role
	}
	return false
}

func dhcpClientNeedsRebind(dev, role string, allowDefaultRoute bool) bool {
	return dhcpClientNeedsRebindForPidFiles(dev, role, allowDefaultRoute, dhcpPidFilesForDev(dev))
}

func cancelDhcpLaunch(ctrl *dhcpDevController) {
	ctrl.cancelMu.Lock()
	prevCancel := ctrl.cancel
	prevDone := ctrl.done
	ctrl.cancel = nil
	ctrl.done = nil
	ctrl.cancelMu.Unlock()

	if prevCancel != nil {
		prevCancel()
	}
	if prevDone != nil {
		<-prevDone
	}
}

func startDhcpClientProcess(dev, role string, allowDefaultRoute bool) {
	if !isValidNetdev(dev) {
		return
	}
	ctrl := getDhcpDevController(dev)
	ctrl.opMu.Lock()
	defer ctrl.opMu.Unlock()
	startDhcpClientProcessLocked(ctrl, dev, role, allowDefaultRoute)
}

func startDhcpClientProcessLocked(ctrl *dhcpDevController, dev, role string, allowDefaultRoute bool) {
	role = normalizeDhcpRole(role)
	cancelDhcpLaunch(ctrl)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	ctrl.cancelMu.Lock()
	ctrl.cancel = cancel
	ctrl.done = done
	ctrl.cancelMu.Unlock()

	dhcpLaunchMu.Lock()
	dhcpRecentLaunch[dev] = dhcpLaunchRecord{
		role:              role,
		allowDefaultRoute: allowDefaultRoute,
		startedAt:         time.Now(),
	}
	dhcpLaunchMu.Unlock()

	useNoGateway := !allowDefaultRoute && role != "wan"

	go func() {
		defer close(done)
		defer cancel()
		if dhcpcdPath, err := exec.LookPath("dhcpcd"); err == nil {
			var cmd *exec.Cmd
			if useNoGateway {
				cmd = exec.CommandContext(ctx, dhcpcdPath, "-4", "-G", "-C", "resolv.conf", dev)
			} else {
				cmd = exec.CommandContext(ctx, dhcpcdPath, "-4", dev)
			}
			cmd.WaitDelay = 500 * time.Millisecond
			_ = cmd.Run()
		} else if dhclientPath, err := exec.LookPath("dhclient"); err == nil {
			cmd := exec.CommandContext(ctx, dhclientPath, "-1", "-v", "-pf", "/run/dhclient."+dev+".pid", dev)
			cmd.WaitDelay = 500 * time.Millisecond
			_ = cmd.Run()
		}
		if ctx.Err() != nil {
			return
		}
		// After DHCP client negotiates lease, re-reconcile static routes
		if err := ReconcileStaticRoutes(); err != nil {
			log.Printf("[Agent] Post-DHCP static route reconciliation: %v", err)
		}
	}()
}

// stopDhcpClient stops the running DHCP daemon for dev cleanly without sending
// a DHCPRELEASE packet (`dhcpcd -x`), preserving the upstream ISP lease across
// unconfirmed Commit-Confirm applies and rollbacks.
func stopDhcpClient(dev string) {
	if !isValidNetdev(dev) {
		return
	}
	ctrl := getDhcpDevController(dev)
	ctrl.opMu.Lock()
	defer ctrl.opMu.Unlock()
	stopDhcpClientLocked(ctrl, dev)
}

func stopDhcpClientLocked(ctrl *dhcpDevController, dev string) {
	cancelDhcpLaunch(ctrl)

	dhcpLaunchMu.Lock()
	delete(dhcpRecentLaunch, dev)
	dhcpLaunchMu.Unlock()

	if dhcpcdPath, err := exec.LookPath("dhcpcd"); err == nil {
		for _, args := range [][]string{{"-4", "-x", dev}, {"-x", dev}} {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			cmd := exec.CommandContext(ctx, dhcpcdPath, args...)
			cmd.WaitDelay = 500 * time.Millisecond
			_ = cmd.Run()
			cancel()
		}
	}
	for _, pidFile := range []string{
		"/run/dhcpcd/" + dev + "-4.pid",
		"/run/dhcpcd/" + dev + "-6.pid",
		"/run/dhcpcd/" + dev + ".pid",
		"/var/run/dhclient." + dev + ".pid",
		"/run/dhclient." + dev + ".pid",
		"/var/run/udhcpc." + dev + ".pid",
		"/run/udhcpc." + dev + ".pid",
	} {
		data, err := os.ReadFile(pidFile)
		if err != nil {
			continue
		}
		pid, pErr := strconv.Atoi(strings.TrimSpace(string(data)))
		if pErr == nil && pid > 0 && pidBelongsToDhcpClient(pid) {
			if proc, fErr := os.FindProcess(pid); fErr == nil {
				_ = proc.Signal(syscall.SIGTERM)
			}
		}
	}
}

func triggerDhcpClient(dev, role string, allowDefaultRoute bool) {
	if !isValidNetdev(dev) {
		return
	}
	role = normalizeDhcpRole(role)
	ctrl := getDhcpDevController(dev)
	ctrl.opMu.Lock()
	defer ctrl.opMu.Unlock()

	needsRebind := dhcpClientNeedsRebind(dev, role, allowDefaultRoute)
	if !needsRebind {
		dhcpLaunchMu.Lock()
		rec, recentlyLaunched := dhcpRecentLaunch[dev]
		dhcpLaunchMu.Unlock()
		if recentlyLaunched && rec.role == role && rec.allowDefaultRoute == allowDefaultRoute && time.Since(rec.startedAt) < dhcpRebindWindow {
			return
		}
		if dhcpClientRunning(dev) {
			log.Printf("[Agent] DHCP client already running on %s; not starting another", dev)
			return
		}
	} else if dhcpClientRunning(dev) {
		stopDhcpClientLocked(ctrl, dev)
	}
	startDhcpClientProcessLocked(ctrl, dev, role, allowDefaultRoute)
}

// rebindOrStartDhcpClient forces DHCP acquisition/rebind for dev under the
// requested role and default-route policy, replacing any running DHCP client
// (whose -G / resolv.conf flags may reflect a previous role or topology) while
// deduplicating rapid back-to-back calls with identical effective options.
func rebindOrStartDhcpClient(dev, role string, allowDefaultRoute bool) {
	if !isValidNetdev(dev) {
		return
	}
	role = normalizeDhcpRole(role)
	ctrl := getDhcpDevController(dev)
	ctrl.opMu.Lock()
	defer ctrl.opMu.Unlock()

	needsRebind := dhcpClientNeedsRebind(dev, role, allowDefaultRoute)
	if !needsRebind {
		dhcpLaunchMu.Lock()
		rec, recentlyLaunched := dhcpRecentLaunch[dev]
		dhcpLaunchMu.Unlock()
		if recentlyLaunched && rec.role == role && rec.allowDefaultRoute == allowDefaultRoute && time.Since(rec.startedAt) < dhcpRebindWindow {
			return
		}
	}

	if dhcpClientRunning(dev) {
		stopDhcpClientLocked(ctrl, dev)
	}
	startDhcpClientProcessLocked(ctrl, dev, role, allowDefaultRoute)
}

func releaseDhcpLease(dev string) {
	if !isValidNetdev(dev) {
		return
	}
	ctrl := getDhcpDevController(dev)
	ctrl.opMu.Lock()
	defer ctrl.opMu.Unlock()

	cancelDhcpLaunch(ctrl)

	dhcpLaunchMu.Lock()
	delete(dhcpRecentLaunch, dev)
	dhcpLaunchMu.Unlock()
	if dhcpcdPath, err := exec.LookPath("dhcpcd"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = exec.CommandContext(ctx, dhcpcdPath, "-k", dev).Run()
		_ = exec.CommandContext(ctx, dhcpcdPath, "-x", dev).Run()
		cancel()
	}
	if dhclientPath, err := exec.LookPath("dhclient"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = exec.CommandContext(ctx, dhclientPath, "-r", dev).Run()
		cancel()
	}
}

// keaMissingRunningInterfaceSockets inspects Kea DHCPv4's configured interface
// list against /proc/net/udp (:67 == :0043) and live netlink interface flags/
// carrier state. It returns any configured interface that is UP, RUNNING,
// carrying link ("carrier" != "0"), and assigned a global IPv4 address yet has
// no bound UDP :67 socket (e.g. a port that finished auto-negotiating or was
// hot-plugged after kea-dhcp4 started).
func keaMissingRunningInterfaceSockets(
	keaConfPath, procNetUDPPath, sysfsNetRoot string,
	lookupIface func(string) (*net.Interface, []net.Addr, error),
) []string {
	rawConf, err := os.ReadFile(keaConfPath)
	if err != nil {
		return nil
	}
	var parsed struct {
		Dhcp4 struct {
			InterfacesConfig struct {
				Interfaces []string `json:"interfaces"`
			} `json:"interfaces-config"`
		} `json:"Dhcp4"`
	}
	if err := json.Unmarshal(rawConf, &parsed); err != nil {
		return nil
	}
	ifaces := parsed.Dhcp4.InterfacesConfig.Interfaces
	if len(ifaces) == 0 {
		return nil
	}

	rawUDP, err := os.ReadFile(procNetUDPPath)
	if err != nil {
		return nil
	}
	boundUDP67 := make(map[string]bool)
	for _, line := range strings.Split(string(rawUDP), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		localAddr := strings.ToUpper(strings.TrimSpace(fields[1]))
		if strings.HasSuffix(localAddr, ":0043") {
			boundUDP67[localAddr] = true
		}
	}
	if boundUDP67["00000000:0043"] && slices.Contains(ifaces, "*") {
		return nil
	}

	if lookupIface == nil {
		lookupIface = func(name string) (*net.Interface, []net.Addr, error) {
			ifi, lErr := net.InterfaceByName(name)
			if lErr != nil || ifi == nil {
				return nil, nil, lErr
			}
			addrs, aErr := ifi.Addrs()
			return ifi, addrs, aErr
		}
	}

	var missing []string
	seen := make(map[string]bool, len(ifaces))
	for _, rawDev := range ifaces {
		dev := strings.TrimSpace(rawDev)
		if dev == "" || seen[dev] {
			continue
		}
		seen[dev] = true

		ifi, addrs, lErr := lookupIface(dev)
		if lErr != nil || ifi == nil {
			continue
		}
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagRunning == 0 {
			continue
		}
		if sysfsNetRoot != "" {
			if rawCarrier, cErr := os.ReadFile(filepath.Join(sysfsNetRoot, dev, "carrier")); cErr == nil {
				if strings.TrimSpace(string(rawCarrier)) == "0" {
					continue
				}
			}
		}

		var hexKeys []string
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok || ipNet == nil {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 == nil || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() || ip4.IsMulticast() {
				continue
			}
			hexKeys = append(hexKeys, fmt.Sprintf("%02X%02X%02X%02X:0043", ip4[3], ip4[2], ip4[1], ip4[0]))
		}
		if len(hexKeys) == 0 {
			continue
		}

		bound := false
		for _, k := range hexKeys {
			if boundUDP67[k] {
				bound = true
				break
			}
		}
		if !bound {
			missing = append(missing, dev)
		}
	}
	return missing
}

func startKeaInterfaceSocketWatcher(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	consecMissing := 0
	var lastRestart time.Time

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}

		if currentRuntimeMode == engine.ModeDev || currentRuntimeMode == engine.ModeCollector {
			consecMissing = 0
			continue
		}
		if fwData, err := readManagedOrRootConfig(axonwallEtcDir(), "firewall_config.json"); err == nil {
			var fwCfg struct {
				Enabled bool `json:"enabled"`
			}
			if json.Unmarshal(fwData, &fwCfg) == nil && !fwCfg.Enabled {
				consecMissing = 0
				continue
			}
		} else {
			consecMissing = 0
			continue
		}

		missing := keaMissingRunningInterfaceSockets(
			"/etc/kea/kea-dhcp4.conf",
			"/proc/net/udp",
			engine.SysfsNetRoot,
			nil,
		)
		if len(missing) == 0 {
			consecMissing = 0
			continue
		}

		consecMissing++
		if consecMissing < 2 {
			continue
		}
		if !lastRestart.IsZero() && time.Since(lastRestart) < 30*time.Second {
			continue
		}
		if !isRealSystemctlBinary() {
			continue
		}
		resolvedUnit := resolveDistroServiceUnit("kea-dhcp4-server")
		if !systemdUnitFileExists(resolvedUnit) {
			continue
		}
		isActive := exec.Command("systemctl", "--no-ask-password", "is-active", "--quiet", resolvedUnit).Run() == nil
		isEnabled := exec.Command("systemctl", "--no-ask-password", "is-enabled", "--quiet", resolvedUnit).Run() == nil
		if !isActive && !isEnabled {
			continue
		}

		lastRestart = time.Now()
		consecMissing = 0
		cleanStaleKeaLeasePidFiles("kea-dhcp4-server")
		log.Printf("[Agent] Kea DHCPv4 missing bound :67 socket on running interface(s) %v; restarting %s", missing, resolvedUnit)
		rCtx, rCancel := context.WithTimeout(ctx, serviceCommandTimeout)
		if out, err := exec.CommandContext(rCtx, "systemctl", "--no-ask-password", "restart", resolvedUnit).CombinedOutput(); err != nil {
			log.Printf("[Agent] Kea DHCPv4 socket healer restart of %s failed: %s (%v)", resolvedUnit, strings.TrimSpace(string(out)), err)
		}
		rCancel()
	}
}

func defaultIsLiveKeaPid(pid int) bool {
	if pid <= 0 {
		return false
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	if err := proc.Signal(syscall.Signal(0)); err != nil {
		return false
	}
	cmdline, err := os.ReadFile(filepath.Join(dhcpProcRoot, strconv.Itoa(pid), "cmdline"))
	if err != nil {
		return false
	}
	return strings.Contains(strings.ToLower(string(cmdline)), "kea")
}

// cleanStaleKeaLeasePidFile removes a Kea memfile lease PID file if it is empty,
// malformed, or references a dead or non-Kea process, preventing Kea from
// failing on startup with DHCPSRV_MEMFILE_FAILED_TO_OPEN.
func cleanStaleKeaLeasePidFile(pidPath string, isLiveKea func(int) bool) {
	data, err := os.ReadFile(pidPath)
	if err != nil {
		return
	}
	if isLiveKea == nil {
		isLiveKea = defaultIsLiveKeaPid
	}
	pidStr := strings.TrimSpace(string(data))
	pid, err := strconv.Atoi(pidStr)
	if err != nil || pid <= 0 || !isLiveKea(pid) {
		if rmErr := os.Remove(pidPath); rmErr == nil {
			log.Printf("[Agent] Removed stale Kea lease PID file %s", pidPath)
		}
	}
}

func cleanStaleKeaLeasePidFiles(unit string) {
	switch unit {
	case "kea-dhcp4-server", "kea-dhcp4":
		cleanStaleKeaLeasePidFile("/var/lib/kea/kea-leases4.csv.pid", nil)
	case "kea-dhcp6-server", "kea-dhcp6":
		cleanStaleKeaLeasePidFile("/var/lib/kea/kea-leases6.csv.pid", nil)
	}
}

// ensureUnboundRootKeyAt repairs a truncated 0-byte DNSSEC trust-anchor file
// (for example after an out-of-space crash) by restoring the packaged seed
// root.key or removing the empty file so unbound-anchor can regenerate it.
func ensureUnboundRootKeyAt(varKeyPath, seedKeyPath string) bool {
	fi, err := os.Stat(varKeyPath)
	if err != nil || fi.Size() > 0 {
		return false
	}
	seedBytes, readErr := os.ReadFile(seedKeyPath)
	if readErr != nil || len(bytes.TrimSpace(seedBytes)) == 0 {
		if rmErr := os.Remove(varKeyPath); rmErr == nil {
			log.Printf("[Agent] Removed empty 0-byte %s (no non-empty seed at %s)", varKeyPath, seedKeyPath)
			return true
		}
		return false
	}
	tmpPath := varKeyPath + ".tmp"
	if wErr := os.WriteFile(tmpPath, seedBytes, 0644); wErr != nil {
		return false
	}
	if u, uErr := user.Lookup("unbound"); uErr == nil {
		uid, err1 := strconv.Atoi(u.Uid)
		gid, err2 := strconv.Atoi(u.Gid)
		if err1 == nil && err2 == nil {
			_ = os.Chown(tmpPath, uid, gid)
		}
	}
	if rErr := os.Rename(tmpPath, varKeyPath); rErr != nil {
		_ = os.Remove(tmpPath)
		return false
	}
	log.Printf("[Agent] Restored empty 0-byte %s from %s", varKeyPath, seedKeyPath)
	return true
}

// disableLxcNetBridgeAt ensures /etc/default/lxc-net sets USE_LXC_BRIDGE="false"
// when the file exists so lxc-net never launches a conflicting dnsmasq on UDP :67/:53.
func disableLxcNetBridgeAt(path string) bool {
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	content := string(raw)
	if strings.Contains(content, `USE_LXC_BRIDGE="false"`) && !strings.Contains(content, `USE_LXC_BRIDGE="true"`) {
		return false
	}
	var updated string
	if strings.Contains(content, `USE_LXC_BRIDGE="true"`) {
		updated = strings.ReplaceAll(content, `USE_LXC_BRIDGE="true"`, `USE_LXC_BRIDGE="false"`)
	} else {
		updated = strings.TrimRight(content, "\n") + "\nUSE_LXC_BRIDGE=\"false\"\n"
	}
	if err := os.WriteFile(path, []byte(updated), 0644); err != nil {
		return false
	}
	log.Printf("[Agent] Disabled USE_LXC_BRIDGE in %s (Axonwall Kea/Unbound owns lxcbr0 DHCP/DNS)", path)
	return true
}

// maskAndStopLxcNet permanently masks and stops lxc-net.service (required because
// Debian's lxc.service declares Wants=lxc-net.service, which starts a disabled unit).
func maskAndStopLxcNet() {
	disableLxcNetBridgeAt("/etc/default/lxc-net")
	if !isRealSystemctlBinary() || !systemdUnitFileExists("lxc-net") {
		return
	}
	// Fast path: already masked and inactive.
	if out, err := exec.Command("systemctl", "--no-ask-password", "is-enabled", "lxc-net.service").Output(); err == nil &&
		strings.TrimSpace(string(out)) == "masked" &&
		exec.Command("systemctl", "--no-ask-password", "is-active", "--quiet", "lxc-net.service").Run() != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_ = exec.CommandContext(ctx, "systemctl", "--no-ask-password", "mask", "--now", "lxc-net.service").Run()
}

func rewriteFileIfContains(path, oldStr, newStr string) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	content := string(raw)
	if !strings.Contains(content, oldStr) || strings.Contains(content, newStr) {
		return false
	}
	updated := strings.ReplaceAll(content, oldStr, newStr)
	if updated == content {
		return false
	}
	return os.WriteFile(path, []byte(updated), info.Mode().Perm()) == nil
}

// fixSuricataLogrotateAt guards Debian's unguarded `/bin/kill -HUP $(cat /var/run/suricata.pid)`
// postrotate line so logrotate does not exit non-zero and print kill usage when Suricata is stopped
// or has no pidfile.
func fixSuricataLogrotateAt(path string) {
	const unguardedLine = "/bin/kill -HUP $(cat /var/run/suricata.pid)"
	const guardedLine = `[ -s /var/run/suricata.pid ] && /bin/kill -HUP "$(cat /var/run/suricata.pid)" 2>/dev/null || true`
	if rewriteFileIfContains(path, unguardedLine, guardedLine) {
		log.Printf("[Agent] Hardened postrotate script in %s", path)
	}
}

// fixCrowdSecLapiAt moves CrowdSec's LAPI listener and local client/bouncer URLs
// off 127.0.0.1:8080 (which collides with Headscale) onto 127.0.0.1:8085.
func fixCrowdSecLapiAt(configPath, credsPath, bouncerPath string) {
	if rewriteFileIfContains(configPath, "listen_uri: 127.0.0.1:8080", "listen_uri: 127.0.0.1:8085") {
		log.Printf("[Agent] Updated CrowdSec LAPI listen_uri to 127.0.0.1:8085 in %s", configPath)
	}
	if rewriteFileIfContains(credsPath, "url: http://127.0.0.1:8080", "url: http://127.0.0.1:8085") {
		log.Printf("[Agent] Updated CrowdSec LAPI credentials URL to 127.0.0.1:8085 in %s", credsPath)
	}
	if rewriteFileIfContains(bouncerPath, "api_url: http://127.0.0.1:8080", "api_url: http://127.0.0.1:8085") {
		log.Printf("[Agent] Updated CrowdSec bouncer api_url to 127.0.0.1:8085 in %s", bouncerPath)
	}
}

func extractCrowdSecYamlValue(content, key string) string {
	prefix := key + ":"
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || !strings.HasPrefix(trimmed, prefix) {
			continue
		}
		val := strings.TrimSpace(strings.TrimPrefix(trimmed, prefix))
		val = strings.Trim(val, `"'`)
		return val
	}
	return ""
}

// syncCrowdSecBouncerLocalKeyAt ensures Debian's drop-in override file
// (<bouncerPath>.local) carries the exact same registered api_key as
// bouncerPath so it never overrides bouncerPath with an unregistered
// package-install token.
func syncCrowdSecBouncerLocalKeyAt(bouncerPath string) {
	raw, err := os.ReadFile(bouncerPath)
	if err != nil {
		return
	}
	key := extractCrowdSecYamlValue(string(raw), "api_key")
	if key == "" || key == "CROWDSEC_API_KEY_HERE" {
		return
	}
	localPath := bouncerPath + ".local"
	if localRaw, err := os.ReadFile(localPath); err == nil {
		if extractCrowdSecYamlValue(string(localRaw), "api_key") == key {
			return
		}
		desired := fmt.Sprintf("mode: nftables\napi_key: %s\n", key)
		if err := os.WriteFile(localPath, []byte(desired), 0600); err == nil {
			log.Printf("[Agent] Synced registered CrowdSec bouncer api_key into %s", localPath)
		}
	}
}

func ensureCrowdSecBouncerRegistered(bouncerPath, pendingRegPath string) {
	info, err := os.Stat(bouncerPath)
	if err != nil {
		return
	}
	raw, err := os.ReadFile(bouncerPath)
	if err != nil {
		return
	}
	content := string(raw)
	_, pendErr := os.Stat(pendingRegPath)
	if pendErr != nil && !strings.Contains(content, "CROWDSEC_API_KEY_HERE") {
		syncCrowdSecBouncerLocalKeyAt(bouncerPath)
		return
	}
	cscliPath, err := exec.LookPath("cscli")
	if err != nil {
		syncCrowdSecBouncerLocalKeyAt(bouncerPath)
		return
	}
	_ = exec.Command(cscliPath, "bouncers", "delete", "axonwall-firewall-bouncer").Run()
	out, err := exec.Command(cscliPath, "bouncers", "add", "axonwall-firewall-bouncer", "-o", "raw").Output()
	if err != nil {
		log.Printf("[Agent] CrowdSec bouncer registration failed: %v", err)
		return
	}
	key := strings.TrimSpace(string(out))
	if key == "" {
		return
	}
	lines := strings.Split(content, "\n")
	replaced := false
	for i, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "api_key:") {
			lines[i] = "api_key: " + key
			replaced = true
		}
	}
	if !replaced {
		return
	}
	if err := os.WriteFile(bouncerPath, []byte(strings.Join(lines, "\n")), info.Mode().Perm()); err != nil {
		return
	}
	syncCrowdSecBouncerLocalKeyAt(bouncerPath)
	if pendErr == nil {
		_ = os.Remove(pendingRegPath)
	}
	log.Printf("[Agent] Registered CrowdSec firewall bouncer in %s", bouncerPath)
}

func ensureCrowdSecBouncerSystemdDropinAt(dropinPath string) bool {
	const desired = "# Managed by Axonwall — prevent 90s Type=notify start timeout on Debian 13\n[Service]\nType=simple\n"
	if existing, err := os.ReadFile(dropinPath); err == nil && string(existing) == desired {
		return false
	}
	if err := os.MkdirAll(filepath.Dir(dropinPath), 0755); err != nil {
		return false
	}
	if err := os.WriteFile(dropinPath, []byte(desired), 0644); err != nil {
		return false
	}
	log.Printf("[Agent] Installed Type=simple systemd override at %s", dropinPath)
	return true
}

func hasExecutableOnPath(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// fixChkrootkitConfAt clears MAILTO="root" when no `mail` binary exists so
// Debian's chkrootkit-daily unit writes to the journal instead of exiting 127.
func fixChkrootkitConfAt(path string, hasMailBinary bool) {
	if hasMailBinary {
		return
	}
	if rewriteFileIfContains(path, `MAILTO="root"`, `MAILTO=""`) {
		log.Printf("[Agent] Cleared MAILTO in %s (no mail binary on PATH)", path)
	}
}
