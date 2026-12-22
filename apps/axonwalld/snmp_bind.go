package main

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

// SNMP bind persistence (2026-12-21 regression: ichabod/klaxon bound
// 127.0.0.1:161 only after rebooting into v0.25.0, and no apply
// healed it).
//
// The compiled snmpd.conf was never the problem: compileSnmpd emits
// loopback+LAN for a static LAN and bind-all for a DHCP LAN, in
// v0.23.11 and v0.25.x alike. The socket stayed on loopback because
// of how the config reaches the daemon across reboots and applies:
//
//  1. Apply reloaded snmpd via reload-or-restart. The Debian unit's
//     ExecReload is SIGHUP, and net-snmp does not rebind
//     agentAddress listening sockets on SIGHUP (upstream confirmed
//     2024-01; fix only in 5.9.5.2). A snmpd started with the
//     distro-default loopback config therefore keeps that socket
//     forever, however correct /etc/snmp/snmpd.conf becomes.
//  2. Boot-apply restarted kea/unbound/WireGuard after interface
//     assignment but never snmpd, so a static-LAN bind that raced
//     interface setup was never healed.
//  3. /etc/snmp/snmpd.conf and /var/lib/snmp/snmpd.conf were not
//     mirrored to the persistent partition (only /etc/axonwall/*
//     was), so an A/B slot switch booted the standby slot's stale
//     or distro-default config. ZFS BE clones carry /etc/snmp;
//     A/B slots do not. Automatic updates make slot switches
//     routine, so this would propagate fleet-wide on A/B hosts.
//
// Fixes: restart (never reload) snmpd on apply and at boot-apply,
// mirror both snmp configs to persistent state on apply, and
// restore them at boot-apply when the live config is missing or is
// not Axonwall-managed (distro default / stale slot copy). A live
// managed config always wins, so operator tweaks survive.

// snmpManagedMarker is the header compileSnmpd /
// compileSnmpdPersistentUsers stamp on both managed files.
const snmpManagedMarker = "Managed by Axonwall SNMP Plugin"

// bundleServiceNeedsRestart reports whether a bundle reload service
// must be restarted rather than reload-or-restarted because a
// reload does not rebind its listening sockets (unbound: new
// interface IPs; snmpd: agentAddress).
func bundleServiceNeedsRestart(svc string) bool {
	switch svc {
	case "unbound", "snmpd", "snmpd.service":
		return true
	default:
		return false
	}
}

// snmpConfigMirrorPath maps a managed snmp config path to its
// persistent-partition mirror and file mode. ok is false for any
// other path.
func snmpConfigMirrorPath(stateDir, cleanPath string) (string, os.FileMode, bool) {
	switch cleanPath {
	case "/etc/snmp/snmpd.conf":
		return filepath.Join(stateDir, "external-config", "etc", "snmp", "snmpd.conf"), 0o640, true
	case "/var/lib/snmp/snmpd.conf":
		return filepath.Join(stateDir, "external-config", "var", "lib", "snmp", "snmpd.conf"), 0o600, true
	default:
		return "", 0, false
	}
}

func snmpConfIsManaged(content []byte) bool {
	return strings.Contains(string(content), snmpManagedMarker)
}

func snmpHasManagedConfigAt(path string) bool {
	data, err := os.ReadFile(path)
	return err == nil && len(data) > 0 && snmpConfIsManaged(data)
}

// restoreSnmpConfigAt copies the persistent mirror over the live
// config when the mirror is Axonwall-managed and the live config is
// missing or unmanaged. It refuses to follow a symlinked live path.
func restoreSnmpConfigAt(livePath, mirrorPath string, mode os.FileMode) (bool, error) {
	mirror, err := os.ReadFile(mirrorPath)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	if !snmpConfIsManaged(mirror) {
		return false, nil
	}
	if fi, lerr := os.Lstat(livePath); lerr == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return false, fmt.Errorf("refusing to restore %s: live path is a symlink", livePath)
		}
		if data, rerr := os.ReadFile(livePath); rerr == nil && snmpConfIsManaged(data) {
			return false, nil
		}
	} else if !os.IsNotExist(lerr) {
		return false, lerr
	}
	if err := os.MkdirAll(filepath.Dir(livePath), 0o755); err != nil {
		return false, err
	}
	f, err := os.OpenFile(livePath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, mode)
	if err != nil {
		return false, err
	}
	if _, err := f.Write(mirror); err != nil {
		f.Close()
		return false, err
	}
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return false, err
	}
	if err := f.Close(); err != nil {
		return false, err
	}
	return true, nil
}

// restoreManagedSnmpConfigs restores both managed snmp configs from
// the persistent mirror where needed and returns the restored live
// paths. Failures are logged, never fatal to boot.
func restoreManagedSnmpConfigs(stateDir string) []string {
	var restored []string
	for _, livePath := range []string{"/etc/snmp/snmpd.conf", "/var/lib/snmp/snmpd.conf"} {
		mirrorPath, mode, ok := snmpConfigMirrorPath(stateDir, livePath)
		if !ok {
			continue
		}
		did, err := restoreSnmpConfigAt(livePath, mirrorPath, mode)
		if err != nil {
			log.Printf("[Agent] Boot-apply: failed to restore %s from persistent mirror: %v", livePath, err)
			continue
		}
		if did {
			log.Printf("[Agent] Boot-apply: restored managed %s from persistent mirror (live config was missing or unmanaged)", livePath)
			restored = append(restored, livePath)
		}
	}
	return restored
}

// restartSnmpdService restarts snmpd (never reloads: SIGHUP does
// not rebind agentAddress sockets).
func restartSnmpdService() error {
	if hasSystemdOrFakeSystemctl() {
		out, err := exec.Command("systemctl", "--no-ask-password", "restart", "snmpd").CombinedOutput()
		if err != nil {
			return fmt.Errorf("failed to restart service snmpd: %w (%s)", err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	if _, err := exec.LookPath("rc-service"); err == nil {
		out, err := exec.Command("rc-service", "snmpd", "restart").CombinedOutput()
		if err != nil {
			return fmt.Errorf("failed to restart service snmpd: %w (%s)", err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	out, err := exec.Command("service", "snmpd", "restart").CombinedOutput()
	if err != nil {
		return fmt.Errorf("failed to restart service snmpd: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}
