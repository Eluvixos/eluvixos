package main

import (
	"encoding/json"
	"log"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Interface identity is the MAC address, not the kernel name. Names flip
// when the boot path changes naming policy (net.ifnames=0 eth* vs systemd
// predictable enp*/ens*): gandalf's LAN was enp2s0f1 under Debian and eth1
// under the stripped kernel, so interfaces.yaml pointed at a device that
// did not exist and the LAN never came up. The daemon therefore learns a
// device->MAC map while names are healthy and, on a later boot where a
// configured device is absent, resolves it by MAC to whatever name the
// kernel gave that NIC this time. An explicit hardwareMac in
// interfaces.yaml/state.json takes precedence over the learned map.

const interfaceMacMapFile = "interface-mac-map.json"

// presentNetdevMACs scans /sys/class/net for physical-ish devices.
// Variable so tests can stub the host's device set.
var presentNetdevMACs = func() map[string]string {
	out := map[string]string{}
	entries, err := os.ReadDir("/sys/class/net")
	if err != nil {
		return out
	}
	for _, e := range entries {
		name := e.Name()
		if name == "lo" || strings.HasPrefix(name, "br-") || strings.HasPrefix(name, "bond") ||
			strings.HasPrefix(name, "veth") || strings.HasPrefix(name, "wg") || strings.Contains(name, ".") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join("/sys/class/net", name, "address"))
		if err != nil {
			continue
		}
		if mac := normalizeMAC(string(raw)); mac != "" {
			out[name] = mac
		}
	}
	return out
}

func normalizeMAC(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" || s == "00:00:00:00:00:00" {
		return ""
	}
	if _, err := net.ParseMAC(s); err != nil {
		return ""
	}
	return s
}

func loadInterfaceMacMap(dir string) map[string]string {
	out := map[string]string{}
	raw, err := os.ReadFile(filepath.Join(dir, interfaceMacMapFile))
	if err != nil {
		return out
	}
	var parsed map[string]string
	if json.Unmarshal(raw, &parsed) == nil {
		for dev, mac := range parsed {
			if m := normalizeMAC(mac); m != "" {
				out[dev] = m
			}
		}
	}
	return out
}

func saveInterfaceMacMap(dir string, m map[string]string) {
	if dir == "" || len(m) == 0 {
		return
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		log.Printf("[Interfaces] failed to encode learned device->MAC map: %v", err)
		return
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		log.Printf("[Interfaces] failed to create state dir %s for device->MAC map: %v", dir, err)
		return
	}
	// Bughunt 2026-12-21 DI-16: the old fixed ".tmp" name with all
	// errors ignored silently lost the learned map on any persist
	// failure (and a pre-planted .tmp could redirect the write).
	// Use os.CreateTemp (O_EXCL) and log failures loudly: a lost
	// map silently degrades the next MAC-based rename to
	// unresolvable.
	tmp, err := os.CreateTemp(dir, ".interface-mac-map-*.tmp")
	if err != nil {
		log.Printf("[Interfaces] failed to create temp file for device->MAC map: %v", err)
		return
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(append(raw, '\n')); err != nil {
		_ = tmp.Close()
		log.Printf("[Interfaces] failed to write device->MAC map temp file: %v", err)
		return
	}
	if err := tmp.Close(); err != nil {
		log.Printf("[Interfaces] failed to close device->MAC map temp file: %v", err)
		return
	}
	if err := os.Rename(tmpName, filepath.Join(dir, interfaceMacMapFile)); err != nil {
		log.Printf("[Interfaces] failed to persist device->MAC map: %v", err)
		return
	}
}

// resolveSpecsByMAC renames specs whose configured device is absent to
// the present device carrying the same MAC (explicit hardwareMac first,
// then the learned map). It also returns the updated learned map from
// every spec device that is present. Ambiguous MACs (present on more
// than one device, e.g. spoofed) never resolve.
func resolveSpecsByMAC(specs []bootIfaceSpec, present, learned map[string]string) ([]bootIfaceSpec, map[string]string, []string) {
	byMAC := map[string][]string{}
	for dev, mac := range present {
		byMAC[mac] = append(byMAC[mac], dev)
	}
	updated := map[string]string{}
	for k, v := range learned {
		updated[k] = v
	}
	claimed := map[string]bool{}
	for _, s := range specs {
		if _, ok := present[s.Device]; ok {
			claimed[s.Device] = true
		}
	}
	var renames []string
	out := make([]bootIfaceSpec, len(specs))
	copy(out, specs)
	for i, s := range out {
		if mac, ok := present[s.Device]; ok {
			updated[s.Device] = mac
			continue
		}
		want := normalizeMAC(s.HardwareMAC)
		if want == "" {
			want = learned[s.Device]
		}
		if want == "" {
			continue
		}
		candidates := byMAC[want]
		if len(candidates) != 1 || claimed[candidates[0]] {
			continue
		}
		renames = append(renames, s.Device+"->"+candidates[0]+" ("+want+")")
		out[i].Device = candidates[0]
		claimed[candidates[0]] = true
		updated[candidates[0]] = want
	}
	sort.Strings(renames)
	return out, updated, renames
}

// applyInterfaceRenameMap is the boot-time hook: learn present MACs,
// resolve absent configured devices by MAC, persist the map.
func applyInterfaceRenameMap(specs []bootIfaceSpec) []bootIfaceSpec {
	present := presentNetdevMACs()
	if len(present) == 0 {
		return specs
	}
	dir := axonwallStateDir()
	resolved, updated, renames := resolveSpecsByMAC(specs, present, loadInterfaceMacMap(dir))
	for _, r := range renames {
		log.Printf("[Interfaces] device renamed by MAC identity: %s", r)
	}
	saveInterfaceMacMap(dir, updated)
	return resolved
}
