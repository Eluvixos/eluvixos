package engine

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/axonwall/axonwall/apps/axonwalld/ebpf"
)

func TestKernelDevFromStat(t *testing.T) {
	stDev := unix.Mkdev(259, 3)
	got := KernelDevFromStat(stDev)
	want := (uint64(259) << 20) | uint64(3)
	if got != want {
		t.Fatalf("KernelDevFromStat(Mkdev(259,3)) = 0x%x, want 0x%x", got, want)
	}
}

func TestResolveExecutableID(t *testing.T) {
	tmpDir := t.TempDir()
	binPath := filepath.Join(tmpDir, "trusted-app")
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	linkPath := filepath.Join(tmpDir, "trusted-link")
	if err := os.Symlink(binPath, linkPath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}

	idDirect, err := ResolveExecutableID(binPath)
	if err != nil {
		t.Fatalf("ResolveExecutableID(binPath): %v", err)
	}
	idLink, err := ResolveExecutableID(linkPath)
	if err != nil {
		t.Fatalf("ResolveExecutableID(linkPath): %v", err)
	}

	if idDirect.Ino == 0 || idDirect.Dev == 0 {
		t.Fatalf("expected non-zero (dev, ino), got dev=%d ino=%d", idDirect.Dev, idDirect.Ino)
	}
	if idDirect != idLink {
		t.Fatalf("symlink resolution mismatch: direct=%+v link=%+v", idDirect, idLink)
	}
}

func TestEmbeddedLsmGuardCollectionSpec(t *testing.T) {
	spec, err := ebpf.LoadLsmGuard()
	if err != nil {
		t.Fatalf("LoadLsmGuard failed: %v", err)
	}

	wantProgs := []string{"copyfail_guard", "restrict_bpf_load", "block_uring_sqpoll"}
	for _, p := range wantProgs {
		if _, ok := spec.Programs[p]; !ok {
			t.Errorf("missing expected BPF-LSM program %q in embedded ELF", p)
		}
	}

	wantMaps := []string{"allowlist", "policy_config", "events"}
	for _, m := range wantMaps {
		if _, ok := spec.Maps[m]; !ok {
			t.Errorf("missing expected BPF-LSM map %q in embedded ELF", m)
		}
	}
}

func TestDecodeLsmEventAndAuditIntegration(t *testing.T) {
	raw := make([]byte, 112)
	binary.LittleEndian.PutUint32(raw[0:4], 4192)
	binary.LittleEndian.PutUint32(raw[4:8], 1000)
	binary.LittleEndian.PutUint32(raw[8:12], HookIDSocketBindAead)
	binary.LittleEndian.PutUint32(raw[12:16], 1)
	binary.LittleEndian.PutUint64(raw[16:24], (uint64(259)<<20)|2)
	binary.LittleEndian.PutUint64(raw[24:32], 987654)
	copy(raw[32:48], "try-bind\x00")
	copy(raw[48:112], "authencesn(hmac(sha256),cbc(aes))\x00")

	ts := time.Date(2026, 11, 6, 21, 0, 0, 0, time.UTC)
	ev, err := DecodeLsmEvent(raw, ts)
	if err != nil {
		t.Fatalf("DecodeLsmEvent: %v", err)
	}
	if ev.PID != 4192 || ev.UID != 1000 || !ev.Blocked {
		t.Fatalf("unexpected decoded metadata: %+v", ev)
	}
	if ev.Comm != "try-bind" {
		t.Fatalf("unexpected comm %q, want try-bind", ev.Comm)
	}
	if ev.Detail != "authencesn(hmac(sha256),cbc(aes))" {
		t.Fatalf("unexpected detail %q", ev.Detail)
	}
	if ev.MitreTechnique != "T1068" {
		t.Fatalf("unexpected mitre %q, want T1068", ev.MitreTechnique)
	}

	mgr := NewLsmGuardManager()
	defer mgr.Stop()
	mgr.RecordEvent(ev)

	audit := RunHostRootkitAudit()
	if len(audit.BpfLsmDenialEvents) != 1 {
		t.Fatalf("expected 1 BpfLsmDenialEvent in audit, got %d", len(audit.BpfLsmDenialEvents))
	}
	if audit.OverallVerdict != "COMPROMISED_CRITICAL" {
		t.Fatalf("expected verdict COMPROMISED_CRITICAL when LSM denial is recorded, got %s", audit.OverallVerdict)
	}
}

func TestLsmGuardTrustedContainerRuntimeAllowlistAndRefresh(t *testing.T) {
	cfg := DefaultLsmGuardPolicyConfig()
	for _, want := range []string{
		"/var/lib/rancher/k3s/data/current/bin/runc",
		"/var/lib/axonwall/core-k3s/bin/k3s",
		"/usr/bin/lxc-start",
	} {
		if !slices.Contains(cfg.TrustedBpfLoaderPaths, want) {
			t.Fatalf("DefaultLsmGuardPolicyConfig missing %q", want)
		}
	}

	tmpDir := t.TempDir()
	runcDir := filepath.Join(tmpDir, "9c5025828cb319", "bin")
	if err := os.MkdirAll(runcDir, 0755); err != nil {
		t.Fatal(err)
	}
	unpackedRunc := filepath.Join(runcDir, "runc")
	if err := os.WriteFile(unpackedRunc, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatal(err)
	}

	discovered := discoverDynamicBpfLoaderPaths([]string{"/usr/sbin/bpftool", "/usr/sbin/bpftool"}, filepath.Join(tmpDir, "*", "bin", "runc"))
	if !slices.Contains(discovered, unpackedRunc) {
		t.Fatalf("expected discoverDynamicBpfLoaderPaths to find %q, got %v", unpackedRunc, discovered)
	}
	if len(discovered) != 2 {
		t.Fatalf("expected deduplicated 2 paths, got %v", discovered)
	}

	var nilMgr *LsmGuardManager
	if got := nilMgr.RefreshAllowlist(); got != 0 {
		t.Fatalf("expected nilMgr.RefreshAllowlist() = 0, got %d", got)
	}
	unattached := NewLsmGuardManager()
	defer unattached.Stop()
	if got := unattached.RefreshAllowlist(); got != 0 {
		t.Fatalf("expected unattached RefreshAllowlist() = 0, got %d", got)
	}
}

func TestParseMountinfoSuperblockDevBtrfs(t *testing.T) {
	sample := `29 1 0:26 /@ / rw,noatime shared:1 - btrfs /dev/sda3 rw,subvol=/@
44 29 0:26 /@var_lib_rancher /var/lib/rancher rw,noatime shared:31 - btrfs /dev/sda3 rw,subvol=/@var_lib_rancher
51 29 0:31 / /mnt/other rw,relatime - ext4 /dev/sdb1 rw
55 29 0:42 / /mnt/with\040space rw - ext4 /dev/sdc1 rw
`
	if got, ok := parseMountinfoSuperblockDev(sample, "/usr/lib/systemd/systemd"); !ok || got != 26 {
		t.Fatalf("systemd superblock dev = (%d, %v), want (26, true)", got, ok)
	}
	if got, ok := parseMountinfoSuperblockDev(sample, "/var/lib/rancher/k3s/data/current/bin/runc"); !ok || got != 26 {
		t.Fatalf("runc superblock dev = (%d, %v), want (26, true)", got, ok)
	}
	if got, ok := parseMountinfoSuperblockDev(sample, "/mnt/other/bin/tool"); !ok || got != 31 {
		t.Fatalf("longest-prefix /mnt/other = (%d, %v), want (31, true)", got, ok)
	}
	if got, ok := parseMountinfoSuperblockDev(sample, "/mnt/with space/bin/app"); !ok || got != 42 {
		t.Fatalf("escaped space mountpoint = (%d, %v), want (42, true)", got, ok)
	}
}

func TestResolveExecutableIDs_DeduplicatesAndIncludesMountinfo(t *testing.T) {
	tmpDir := t.TempDir()
	binPath := filepath.Join(tmpDir, "runc")
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	ids, err := ResolveExecutableIDs(binPath)
	if err != nil {
		t.Fatalf("ResolveExecutableIDs: %v", err)
	}
	if len(ids) == 0 {
		t.Fatalf("expected at least one executable ID")
	}
	primary, err := ResolveExecutableID(binPath)
	if err != nil {
		t.Fatalf("ResolveExecutableID: %v", err)
	}
	if ids[0] != primary {
		t.Fatalf("first ID %+v != ResolveExecutableID %+v", ids[0], primary)
	}
	seen := make(map[ebpf.LsmGuardLsmExeId]bool)
	for _, id := range ids {
		if seen[id] {
			t.Fatalf("duplicate ID returned: %+v in %+v", id, ids)
		}
		seen[id] = true
	}
}

// Docker installed after daemon start (Kasm agent, 2026-12-17): /usr/bin/runc
// is trusted in code but did not exist when the allowlist was populated, and
// the old watcher only rescanned K3s runc, so runc stayed denied
// BPF_PROG_LOAD until axonwalld restart. The generalized rescan must flag
// any trusted path that appears or is replaced after start.
func TestMissingTrustedAllowlistPathsDetectsLateInstallAndReplacement(t *testing.T) {
	tmpDir := t.TempDir()
	runcPath := filepath.Join(tmpDir, "runc")
	cfg := LsmGuardPolicyConfig{
		TrustedBpfLoaderPaths: []string{runcPath, filepath.Join(tmpDir, "never-installed")},
	}

	// Not installed yet: nothing to allowlist, no spurious refresh.
	if missing := missingTrustedAllowlistPaths(cfg, nil); len(missing) != 0 {
		t.Fatalf("expected no missing paths before install, got %v", missing)
	}

	// Installed after daemon start: must be flagged for refresh.
	if err := os.WriteFile(runcPath, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if missing := missingTrustedAllowlistPaths(cfg, nil); !slices.Equal(missing, []string{runcPath}) {
		t.Fatalf("expected [%s] missing after late install, got %v", runcPath, missing)
	}

	// Covered with the required flag: no longer missing.
	ids, err := ResolveExecutableIDs(runcPath)
	if err != nil {
		t.Fatal(err)
	}
	var allowlisted []BpfLsmAllowlistEntry
	for _, id := range ids {
		allowlisted = append(allowlisted, BpfLsmAllowlistEntry{Path: runcPath, Dev: id.Dev, Ino: id.Ino, Flags: AllowFlagBpfLoad})
	}
	if missing := missingTrustedAllowlistPaths(cfg, allowlisted); len(missing) != 0 {
		t.Fatalf("expected no missing paths once allowlisted, got %v", missing)
	}

	// Covered ID but without the BPF-load flag: still missing.
	for i := range allowlisted {
		allowlisted[i].Flags = AllowFlagAfAlgAead
	}
	if missing := missingTrustedAllowlistPaths(cfg, allowlisted); !slices.Equal(missing, []string{runcPath}) {
		t.Fatalf("expected [%s] missing when flag absent, got %v", runcPath, missing)
	}
	for i := range allowlisted {
		allowlisted[i].Flags = AllowFlagBpfLoad
	}

	// Package upgrade replaces the binary (new inode): flagged again, and
	// the old ID is stale so refresh evicts it from the kernel map.
	replacement := filepath.Join(tmpDir, "runc.new")
	if err := os.WriteFile(replacement, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, runcPath); err != nil {
		t.Fatal(err)
	}
	if missing := missingTrustedAllowlistPaths(cfg, allowlisted); !slices.Equal(missing, []string{runcPath}) {
		t.Fatalf("expected [%s] missing after replacement, got %v", runcPath, missing)
	}
	newIDs, err := ResolveExecutableIDs(runcPath)
	if err != nil {
		t.Fatal(err)
	}
	var refreshed []BpfLsmAllowlistEntry
	for _, id := range newIDs {
		refreshed = append(refreshed, BpfLsmAllowlistEntry{Path: runcPath, Dev: id.Dev, Ino: id.Ino, Flags: AllowFlagBpfLoad})
	}
	stale := staleAllowlistIDs(allowlisted, refreshed)
	if len(stale) != len(allowlisted) {
		t.Fatalf("expected all %d old IDs stale after replacement, got %v", len(allowlisted), stale)
	}
	if stale := staleAllowlistIDs(refreshed, refreshed); len(stale) != 0 {
		t.Fatalf("expected no stale IDs for identical entry sets, got %v", stale)
	}
}

// Hunt S3-5: appearance at a trusted path is not trust — the file
// must be a regular, executable, non-group/world-writable file
// owned by root or the daemon, in a similarly-owned parent dir.
func TestValidateTrustedExecutable(t *testing.T) {
	tmpDir := t.TempDir()
	binPath := filepath.Join(tmpDir, "runc")
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := validateTrustedExecutable(binPath); err != nil {
		t.Fatalf("owner-executable 0755 file should validate: %v", err)
	}
	if err := os.Chmod(binPath, 0775); err != nil {
		t.Fatal(err)
	}
	if err := validateTrustedExecutable(binPath); err == nil {
		t.Fatalf("group-writable executable must not validate")
	}
	if err := os.Chmod(binPath, 0755); err != nil {
		t.Fatal(err)
	}
	if err := validateTrustedExecutable(tmpDir); err == nil {
		t.Fatalf("directory must not validate as a trusted executable")
	}
	if err := validateTrustedExecutable(filepath.Join(tmpDir, "missing")); err == nil {
		t.Fatalf("missing file must not validate")
	}
}
