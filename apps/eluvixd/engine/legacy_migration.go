package engine

import (
	"net"
	"os"
	"path/filepath"
	"strings"
)

// hostedEdgePersistDir stores a persistent copy of Hosted Edge VM 100 direct-boot
// assets (UKI .efi, devnodes.cpio, user-data, meta-data) on /var/lib/eluvixos so
// /run tmpfs wipes across reboots or OTA upgrades never orphan axonwall-vm-100.
var hostedEdgePersistDir = "/var/lib/eluvixos/hosted-edge-100"

var legacyAxonwallRootPairs = [][2]string{
	{"/run/axonwall", "/run/eluvixos"},
	{"/var/lib/axonwall", "/var/lib/eluvixos"},
	{"/usr/lib/axonwall", "/usr/lib/eluvixos"},
	{"/etc/axonwall", "/etc/eluvixos"},
}

// rewriteLegacyAxonwallHostPath upgrades legacy pre-rename Axonwall host directory
// roots (/run/axonwall, /var/lib/axonwall, /usr/lib/axonwall, /etc/axonwall) to
// their EluvixOS equivalents before strict path-confinement validation runs.
func rewriteLegacyAxonwallHostPath(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return raw
	}
	for _, pair := range legacyAxonwallRootPairs {
		oldRoot, newRoot := pair[0], pair[1]
		if trimmed == oldRoot {
			return newRoot
		}
		if strings.HasPrefix(trimmed, oldRoot+"/") {
			return newRoot + trimmed[len(oldRoot):]
		}
	}
	return raw
}

// rewriteLegacyAxonwallQemuArg rewrites legacy Axonwall host filesystem paths in
// QEMU arguments (standalone paths, key=/path,..., and unix:/path,...) without
// altering guest fw_cfg option names such as name=opt/org.axonwall/user-data.
func rewriteLegacyAxonwallQemuArg(arg string) string {
	if direct := rewriteLegacyAxonwallHostPath(arg); direct != arg {
		return direct
	}
	if strings.HasPrefix(arg, "unix:") {
		rest := arg[len("unix:"):]
		parts := strings.SplitN(rest, ",", 2)
		rewritten := rewriteLegacyAxonwallHostPath(parts[0])
		if len(parts) == 2 {
			return "unix:" + rewritten + "," + parts[1]
		}
		return "unix:" + rewritten
	}
	if !strings.Contains(arg, "=") && !strings.Contains(arg, ",") {
		return arg
	}
	segments := strings.Split(arg, ",")
	changed := false
	for i, seg := range segments {
		eq := strings.IndexByte(seg, '=')
		if eq <= 0 {
			continue
		}
		key := seg[:eq]
		val := seg[eq+1:]
		var newVal string
		if strings.HasPrefix(val, "unix:") {
			newVal = "unix:" + rewriteLegacyAxonwallHostPath(strings.TrimPrefix(val, "unix:"))
		} else {
			newVal = rewriteLegacyAxonwallHostPath(val)
		}
		if newVal != val {
			segments[i] = key + "=" + newVal
			changed = true
		}
	}
	if !changed {
		return arg
	}
	return strings.Join(segments, ",")
}

func normalizeLegacyVMSpecPaths(spec CompiledVmSpec) CompiledVmSpec {
	if len(spec.Args) > 0 {
		args := make([]string, len(spec.Args))
		for i, a := range spec.Args {
			args[i] = rewriteLegacyAxonwallQemuArg(a)
		}
		spec.Args = args
	}
	spec.KernelPath = rewriteLegacyAxonwallHostPath(spec.KernelPath)
	spec.InitrdPath = rewriteLegacyAxonwallHostPath(spec.InitrdPath)
	spec.Iso = rewriteLegacyAxonwallHostPath(spec.Iso)
	if len(spec.FwCfg) > 0 {
		migrated := make(map[string]string, len(spec.FwCfg))
		for k, content := range spec.FwCfg {
			migrated[rewriteLegacyAxonwallHostPath(k)] = content
		}
		spec.FwCfg = migrated
	}
	if len(spec.FwCfgFiles) > 0 {
		files := make([]CompiledFwCfgFileSpec, len(spec.FwCfgFiles))
		for i, f := range spec.FwCfgFiles {
			f.Path = rewriteLegacyAxonwallHostPath(f.Path)
			files[i] = f
		}
		spec.FwCfgFiles = files
	}
	return spec
}

func normalizeLegacyCTSpecPaths(ct CompiledCtSpec) CompiledCtSpec {
	ct.RootfsPath = rewriteLegacyAxonwallHostPath(ct.RootfsPath)
	if ct.LxcConfig != "" {
		lines := strings.Split(ct.LxcConfig, "\n")
		for i, line := range lines {
			eq := strings.IndexByte(line, '=')
			if eq <= 0 {
				continue
			}
			k := strings.TrimSpace(line[:eq])
			v := strings.TrimSpace(line[eq+1:])
			switch k {
			case "lxc.rootfs.path":
				if strings.HasPrefix(v, "dir:") {
					lines[i] = k + " = dir:" + rewriteLegacyAxonwallHostPath(strings.TrimPrefix(v, "dir:"))
				} else {
					lines[i] = k + " = " + rewriteLegacyAxonwallHostPath(v)
				}
			case "lxc.mount.entry":
				fields := strings.Fields(v)
				if len(fields) >= 4 {
					fields[0] = rewriteLegacyAxonwallHostPath(fields[0])
					lines[i] = k + " = " + strings.Join(fields, " ")
				}
			}
		}
		ct.LxcConfig = strings.Join(lines, "\n")
	}
	return ct
}

// resolveHostedEdgeKernelPath locates the Hosted Edge UKI .efi image, falling
// back to /var/lib/eluvixos/hosted-edge-100/<basename> or /usr/lib/axonwall/edge/...
// when an OTA .deb upgrade did not bundle /usr/lib/eluvixos/edge/slot-A/*.efi.
func resolveHostedEdgeKernelPath(kernelPath string) string {
	trimmed := strings.TrimSpace(kernelPath)
	if trimmed == "" {
		return ""
	}
	if info, err := os.Stat(trimmed); err == nil && !info.IsDir() {
		return trimmed
	}
	base := filepath.Base(trimmed)
	if base != "" && base != "." && base != "/" && hostedEdgePersistDir != "" {
		cand := filepath.Join(hostedEdgePersistDir, base)
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand
		}
	}
	if strings.HasPrefix(trimmed, "/usr/lib/eluvixos/edge/") {
		legacyCand := "/usr/lib/axonwall/edge/" + strings.TrimPrefix(trimmed, "/usr/lib/eluvixos/edge/")
		if info, err := os.Stat(legacyCand); err == nil && !info.IsDir() {
			return legacyCand
		}
	}
	return trimmed
}

// macCollidesWithGuestOrLibvirtTap detects when a physical bridge member or
// the bridge device itself shares a MAC with a guest VM NIC — both when called
// with the exact guest MAC (e.g. 60:be:b4:08:9c:34) and when EnsureBridge
// inspects libvirt's host-side vnet* TAP MAC (which replaces byte 0 with 0xfe,
// e.g. fe:be:b4:08:9c:34, while keeping bytes 1..5 identical to the guest MAC).
func macCollidesWithGuestOrLibvirtTap(candidateMac, tapDev, vmOrTapMac string) bool {
	cand := strings.ToLower(strings.TrimSpace(candidateMac))
	target := strings.ToLower(strings.TrimSpace(vmOrTapMac))
	if cand == "" || target == "" {
		return false
	}
	if cand == target {
		return true
	}
	if strings.HasPrefix(strings.TrimSpace(tapDev), "vnet") &&
		strings.HasPrefix(target, "fe:") &&
		len(cand) == 17 && len(target) == 17 &&
		cand[2:] == target[2:] {
		hw, err := net.ParseMAC(cand)
		// Only match universally-administered burned-in MACs (bit 0x02 == 0) so
		// an already reassigned locally-administered MAC (e.g. 62:be:...) stays idempotent.
		if err == nil && len(hw) == 6 && (hw[0]&0x02) == 0 {
			return true
		}
	}
	return false
}

// distinctLocallyAdministeredBridgeMac derives a deterministic locally-administered
// unicast MAC for a Linux bridge (e.g. br-wan) that differs from both the colliding
// guest MAC and the reassigned physical member MAC (avoidMac).
func distinctLocallyAdministeredBridgeMac(curMac, avoidMac string) (string, bool) {
	hw, err := net.ParseMAC(strings.TrimSpace(curMac))
	if err != nil || len(hw) != 6 {
		return "", false
	}
	for _, mask := range []byte{0x06, 0x0a, 0x0e, 0x12} {
		alt := make(net.HardwareAddr, 6)
		copy(alt, hw)
		alt[0] = ((alt[0] ^ mask) | 0x02) &^ 0x01
		s := strings.ToLower(alt.String())
		if !strings.EqualFold(s, curMac) && !strings.EqualFold(s, avoidMac) {
			return s, true
		}
	}
	return "", false
}
