package engine

// Round-5 slice D regression tests (R5-D-H2/L3/L4/S1).
//
// R5-D-H2's script-level repro lives in
// packaging/iso/tests/test-btrfs-grub-rollback.sh (stubbed btrfs/mount);
// these tests cover the daemon-side gates that surround it.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeBtrfsTestCmdline(t *testing.T, dir, content string) string {
	t.Helper()
	p := filepath.Join(dir, "cmdline")
	if err := os.WriteFile(p, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	return p
}

func writeBtrfsTestSnapshot(t *testing.T, snapsDir string, id int, withKernel, withInitrd bool, description string) {
	t.Helper()
	bootDir := filepath.Join(snapsDir, fmt.Sprintf("%d", id), "snapshot", "boot")
	if err := os.MkdirAll(bootDir, 0755); err != nil {
		t.Fatal(err)
	}
	if withKernel {
		if err := os.WriteFile(filepath.Join(bootDir, "vmlinuz"), []byte("vmlinuz"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if withInitrd {
		if err := os.WriteFile(filepath.Join(bootDir, "initrd.img"), []byte("initrd"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	xml := fmt.Sprintf(`<?xml version="1.0"?><snapshot><type>single</type><num>%d</num><date>2026-11-21 08:00:00</date><cleanup>number</cleanup><description>%s</description></snapshot>`, id, description)
	if err := os.WriteFile(filepath.Join(snapsDir, fmt.Sprintf("%d", id), "info.xml"), []byte(xml), 0644); err != nil {
		t.Fatal(err)
	}
}

// R5-D-L3: bootable requires kernel AND initrd, aligned with GRUB sync.
func TestR5D_SnapshotBootableRequiresKernelAndInitrd(t *testing.T) {
	dir := t.TempDir()
	writeBtrfsTestSnapshot(t, dir, 1, true, false, "kernel only")
	writeBtrfsTestSnapshot(t, dir, 2, true, true, "kernel+initrd")
	writeBtrfsTestSnapshot(t, dir, 3, false, true, "initrd only")
	writeBtrfsTestSnapshot(t, dir, 4, false, false, "neither")

	if snapshotBootable(dir, 1) {
		t.Errorf("snapshot #1 (vmlinuz only) must not be bootable")
	}
	if !snapshotBootable(dir, 2) {
		t.Errorf("snapshot #2 (kernel+initrd) must be bootable")
	}
	if snapshotBootable(dir, 3) {
		t.Errorf("snapshot #3 (initrd only) must not be bootable")
	}
	if snapshotBootable(dir, 4) {
		t.Errorf("snapshot #4 (neither) must not be bootable")
	}
}

// R5-D-L4: info.xml scan merges with snapper CSV results (dedupe by id),
// so a fallback-created snapshot appears even when snapper returns rows.
func TestR5D_ListMergesInfoXMLWithSnapperCSV(t *testing.T) {
	dir := t.TempDir()
	snapsDir := filepath.Join(dir, "snapshots")
	writeBtrfsTestSnapshot(t, snapsDir, 1, true, true, "fallback created")
	writeBtrfsTestSnapshot(t, snapsDir, 2, true, true, "XML two")

	cmdline := writeBtrfsTestCmdline(t, dir, "BOOT_IMAGE=/@/boot/vmlinuz root=LABEL=axon_btrfs rootflags=subvol=@ ro rootfstype=btrfs quiet\n")
	we := NewWatchdogEngineCustom(filepath.Join(dir, "grubenv"), cmdline)
	we.snapshotsDir = snapsDir
	we.runSnapperCmd = func(args ...string) ([]byte, error) {
		return []byte("number,type,pre-number,date,cleanup,description,userdata\n2,pre,,2026-11-21 09:00:00,number,CSV two,\n"), nil
	}

	snaps, err := we.ListBtrfsSnapshots()
	if err != nil {
		t.Fatalf("ListBtrfsSnapshots failed: %v", err)
	}
	byID := map[int]BtrfsSnapperSnapshot{}
	for _, s := range snaps {
		byID[s.ID] = s
	}
	if len(snaps) != 2 {
		t.Fatalf("expected 2 merged snapshots, got %+v", snaps)
	}
	if byID[1].Description != "fallback created" {
		t.Errorf("fallback snapshot #1 missing from merged list: %+v", snaps)
	}
	if byID[2].Description != "CSV two" {
		t.Errorf("CSV row for #2 must win over info.xml, got %+v", byID[2])
	}
}

// R5-D-S1: deleting the currently-booted snapshot is refused outright,
// even when snapper fails.
func TestR5D_DeleteRefusesBootedSnapshot(t *testing.T) {
	dir := t.TempDir()
	snapsDir := filepath.Join(dir, "snapshots")
	writeBtrfsTestSnapshot(t, snapsDir, 2, true, true, "booted snap")

	cmdline := writeBtrfsTestCmdline(t, dir, "BOOT_IMAGE=/@snapshots/2/snapshot/boot/vmlinuz root=LABEL=axon_btrfs rootflags=subvol=@snapshots/2/snapshot ro rootfstype=btrfs quiet\n")
	we := NewWatchdogEngineCustom(filepath.Join(dir, "grubenv"), cmdline)
	we.snapshotsDir = snapsDir
	we.runSnapperCmd = func(args ...string) ([]byte, error) {
		return nil, fmt.Errorf("snapper refused")
	}
	btrfsCalled := false
	we.runBtrfsCmd = func(args ...string) ([]byte, error) {
		btrfsCalled = true
		return []byte("ok"), nil
	}
	we.runBtrfsGrubCmd = func(args ...string) ([]byte, error) { return []byte("ok"), nil }

	if err := we.DeleteBtrfsSnapshot(2); err == nil || !strings.Contains(err.Error(), "currently-booted") {
		t.Fatalf("expected currently-booted refusal, got err=%v", err)
	}
	if btrfsCalled {
		t.Errorf("raw btrfs fallback must not run for the booted snapshot")
	}
	if _, err := os.Stat(filepath.Join(snapsDir, "2")); err != nil {
		t.Errorf("booted snapshot directory must survive refused delete: %v", err)
	}
}

// R5-D-S1: when snapper fails and the booted snapshot cannot be determined,
// the raw fallback is refused rather than risking the running root.
func TestR5D_DeleteRefusesFallbackWhenBootedUnknown(t *testing.T) {
	dir := t.TempDir()
	snapsDir := filepath.Join(dir, "snapshots")
	writeBtrfsTestSnapshot(t, snapsDir, 3, true, true, "unknown boot")

	// cmdline path does not exist: booted snapshot is undeterminable.
	we := NewWatchdogEngineCustom(filepath.Join(dir, "grubenv"), filepath.Join(dir, "no-such-cmdline"))
	we.snapshotsDir = snapsDir
	we.runSnapperCmd = func(args ...string) ([]byte, error) {
		return nil, fmt.Errorf("snapper refused")
	}
	btrfsCalled := false
	we.runBtrfsCmd = func(args ...string) ([]byte, error) {
		btrfsCalled = true
		return []byte("ok"), nil
	}
	we.runBtrfsGrubCmd = func(args ...string) ([]byte, error) { return []byte("ok"), nil }

	if err := we.DeleteBtrfsSnapshot(3); err == nil || !strings.Contains(err.Error(), "booted snapshot unknown") {
		t.Fatalf("expected unknown-booted fallback refusal, got err=%v", err)
	}
	if btrfsCalled {
		t.Errorf("raw btrfs fallback must not run when booted snapshot is unknown")
	}
}

// R5-D-S1: when snapper fails but the box is known to be booted from @
// (not a snapshot), the raw fallback still runs.
func TestR5D_DeleteFallbackRunsWhenBootedIsPlainRoot(t *testing.T) {
	dir := t.TempDir()
	snapsDir := filepath.Join(dir, "snapshots")
	writeBtrfsTestSnapshot(t, snapsDir, 3, true, true, "plain root boot")

	cmdline := writeBtrfsTestCmdline(t, dir, "BOOT_IMAGE=/@/boot/vmlinuz root=LABEL=axon_btrfs rootflags=subvol=@ ro rootfstype=btrfs quiet\n")
	we := NewWatchdogEngineCustom(filepath.Join(dir, "grubenv"), cmdline)
	we.snapshotsDir = snapsDir
	we.runSnapperCmd = func(args ...string) ([]byte, error) {
		return nil, fmt.Errorf("snapper dbus down")
	}
	btrfsCalled := false
	we.runBtrfsCmd = func(args ...string) ([]byte, error) {
		btrfsCalled = true
		return []byte("ok"), nil
	}
	we.runBtrfsGrubCmd = func(args ...string) ([]byte, error) { return []byte("ok"), nil }

	if err := we.DeleteBtrfsSnapshot(3); err != nil {
		t.Fatalf("fallback delete must succeed when booted from plain @: %v", err)
	}
	if !btrfsCalled {
		t.Errorf("expected raw btrfs fallback to run")
	}
	if _, err := os.Stat(filepath.Join(snapsDir, "3")); !os.IsNotExist(err) {
		t.Errorf("snapshot directory must be removed by fallback delete")
	}
}

// R5-D-L3: the daemon rejects a rollback target with no kernel+initrd.
func TestR5D_RollbackRejectsNonBootableSnapshot(t *testing.T) {
	dir := t.TempDir()
	snapsDir := filepath.Join(dir, "snapshots")
	writeBtrfsTestSnapshot(t, snapsDir, 1, true, false, "kernel only")
	writeBtrfsTestSnapshot(t, snapsDir, 2, true, true, "kernel+initrd")

	cmdline := writeBtrfsTestCmdline(t, dir, "BOOT_IMAGE=/@/boot/vmlinuz root=LABEL=axon_btrfs rootflags=subvol=@ ro rootfstype=btrfs quiet\n")
	we := NewWatchdogEngineCustom(filepath.Join(dir, "grubenv"), cmdline)
	we.snapshotsDir = snapsDir
	grubCalled := false
	we.runBtrfsGrubCmd = func(args ...string) ([]byte, error) {
		grubCalled = true
		return []byte("Promoted Snapshot #2 to @\n"), nil
	}

	if _, err := we.RollbackBtrfsSnapshot(1); err == nil || !strings.Contains(err.Error(), "cannot boot") {
		t.Fatalf("expected non-bootable rollback refusal, got err=%v", err)
	}
	if grubCalled {
		t.Errorf("btrfs-grub rollback must not run for a non-bootable target")
	}
	if _, err := we.RollbackBtrfsSnapshot(2); err != nil {
		t.Fatalf("bootable rollback must proceed: %v", err)
	}
	if !grubCalled {
		t.Errorf("expected btrfs-grub rollback to run for bootable target")
	}
}
