package main

import (
	"os"
	"path/filepath"
	"testing"
)

// Regression (2026-12-21, ichabod/klaxon on v0.25.0): snmpd bound
// 127.0.0.1:161 only after rebooting into a new BE/slot, and no
// subsequent apply healed it. Three compounding defects:
//  1. reloadBundleServices used reload-or-restart for snmpd; the
//     Debian unit's ExecReload is SIGHUP, and net-snmp does not
//     rebind agentAddress listening sockets on SIGHUP.
//  2. Boot-apply restarted kea/unbound/WireGuard after interface
//     assignment but never snmpd.
//  3. /etc/snmp/snmpd.conf (and the USM persistent file) were not
//     mirrored to the persistent partition, so an A/B slot switch
//     booted the standby slot's distro-default loopback config.

func TestBundleServiceNeedsRestartSnmpd(t *testing.T) {
	for _, svc := range []string{"snmpd", "snmpd.service", "unbound"} {
		if !bundleServiceNeedsRestart(svc) {
			t.Errorf("bundleServiceNeedsRestart(%q) = false, want true (SIGHUP reload does not rebind listening sockets)", svc)
		}
	}
	for _, svc := range []string{"nginx", "kea-dhcp4-server", "caddy"} {
		if bundleServiceNeedsRestart(svc) {
			t.Errorf("bundleServiceNeedsRestart(%q) = true, want false", svc)
		}
	}
}

func TestSnmpConfigMirrorPath(t *testing.T) {
	state := "/var/lib/axonwall"
	p, mode, ok := snmpConfigMirrorPath(state, "/etc/snmp/snmpd.conf")
	if !ok || p != filepath.Join(state, "external-config", "etc", "snmp", "snmpd.conf") || mode != 0o640 {
		t.Errorf("etc mirror = %q %v %v", p, mode, ok)
	}
	p, mode, ok = snmpConfigMirrorPath(state, "/var/lib/snmp/snmpd.conf")
	if !ok || p != filepath.Join(state, "external-config", "var", "lib", "snmp", "snmpd.conf") || mode != 0o600 {
		t.Errorf("persistent mirror = %q %v %v", p, mode, ok)
	}
	if _, _, ok := snmpConfigMirrorPath(state, "/etc/unbound/unbound.conf.d/axonwall.conf"); ok {
		t.Error("non-snmp path must not mirror via snmp helper")
	}
}

const managedSnmpConf = "# /etc/snmp/snmpd.conf - Managed by Axonwall SNMP Plugin\nagentAddress udp:127.0.0.1:161,udp:10.11.5.2:161\n"
const distroSnmpConf = "#  Listen for connections from the local system only\nagentAddress  udp:127.0.0.1:161\n"

func TestRestoreSnmpConfigHealsDistroDefault(t *testing.T) {
	dir := t.TempDir()
	live := filepath.Join(dir, "etc", "snmp", "snmpd.conf")
	mirror := filepath.Join(dir, "external-config", "etc", "snmp", "snmpd.conf")
	if err := os.MkdirAll(filepath.Dir(live), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(mirror), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(live, []byte(distroSnmpConf), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mirror, []byte(managedSnmpConf), 0o640); err != nil {
		t.Fatal(err)
	}
	restored, err := restoreSnmpConfigAt(live, mirror, 0o640)
	if err != nil || !restored {
		t.Fatalf("restore = %v, %v; want true, nil", restored, err)
	}
	got, err := os.ReadFile(live)
	if err != nil || string(got) != managedSnmpConf {
		t.Fatalf("live conf = %q, %v", got, err)
	}
	fi, err := os.Stat(live)
	if err != nil || fi.Mode().Perm() != 0o640 {
		t.Fatalf("live mode = %v, %v", fi.Mode(), err)
	}
}

func TestRestoreSnmpConfigPreservesManagedLive(t *testing.T) {
	dir := t.TempDir()
	live := filepath.Join(dir, "snmpd.conf")
	mirror := filepath.Join(dir, "mirror.conf")
	liveConf := managedSnmpConf + "# operator tweak\n"
	if err := os.WriteFile(live, []byte(liveConf), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mirror, []byte(managedSnmpConf), 0o640); err != nil {
		t.Fatal(err)
	}
	restored, err := restoreSnmpConfigAt(live, mirror, 0o640)
	if err != nil || restored {
		t.Fatalf("restore = %v, %v; want false, nil (managed live conf wins)", restored, err)
	}
	got, _ := os.ReadFile(live)
	if string(got) != liveConf {
		t.Fatalf("live conf clobbered: %q", got)
	}
}

func TestRestoreSnmpConfigMissingLiveAndMirror(t *testing.T) {
	dir := t.TempDir()
	live := filepath.Join(dir, "etc", "snmp", "snmpd.conf")
	mirror := filepath.Join(dir, "mirror.conf")
	// No mirror: nothing to restore, no error, no file created.
	restored, err := restoreSnmpConfigAt(live, mirror, 0o640)
	if err != nil || restored {
		t.Fatalf("restore without mirror = %v, %v", restored, err)
	}
	if _, err := os.Stat(live); !os.IsNotExist(err) {
		t.Fatalf("live conf created without mirror: %v", err)
	}
	// Mirror present, live missing (fresh slot): restore creates it.
	if err := os.WriteFile(mirror, []byte(managedSnmpConf), 0o640); err != nil {
		t.Fatal(err)
	}
	restored, err = restoreSnmpConfigAt(live, mirror, 0o640)
	if err != nil || !restored {
		t.Fatalf("restore missing live = %v, %v", restored, err)
	}
	if !snmpHasManagedConfigAt(live) {
		t.Fatal("restored conf not recognised as managed")
	}
}

func TestRestoreSnmpConfigRefusesSymlinkLive(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.conf")
	live := filepath.Join(dir, "snmpd.conf")
	mirror := filepath.Join(dir, "mirror.conf")
	if err := os.WriteFile(target, []byte(distroSnmpConf), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, live); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mirror, []byte(managedSnmpConf), 0o640); err != nil {
		t.Fatal(err)
	}
	restored, err := restoreSnmpConfigAt(live, mirror, 0o640)
	if err == nil || restored {
		t.Fatalf("restore over symlink = %v, %v; want refusal", restored, err)
	}
	got, _ := os.ReadFile(target)
	if string(got) != distroSnmpConf {
		t.Fatalf("symlink target clobbered: %q", got)
	}
}
