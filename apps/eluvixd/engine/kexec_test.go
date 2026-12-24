//go:build linux

package engine

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildTargetCmdline(t *testing.T) {
	// ZBM: root=ZFS=...
	got, err := BuildTargetCmdline("zbm", "BOOT_IMAGE=/boot/vmlinuz-6.12 root=ZFS=zroot/ROOT/axonwall-0.16.4 ro quiet", "zroot/ROOT/axonwall-0.16.5", "vmlinuz-6.12.15")
	if err != nil {
		t.Fatalf("zbm cmdline failed: %v", err)
	}
	want := "BOOT_IMAGE=/boot/vmlinuz-6.12.15 root=ZFS=zroot/ROOT/axonwall-0.16.5 ro quiet"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}

	// ZBM: root=zfs:... + zfs=...
	got2, err := BuildTargetCmdline("zbm", "BOOT_IMAGE=/vmlinuz zfs=zroot/ROOT/axonwall-0.16.4 root=zfs:zroot/ROOT/axonwall-0.16.4 ro quiet", "zroot/ROOT/axonwall-0.16.5", "vmlinuz")
	if err != nil {
		t.Fatalf("zbm root=zfs: failed: %v", err)
	}
	if !strings.Contains(got2, "zfs=zroot/ROOT/axonwall-0.16.5") || !strings.Contains(got2, "root=zfs:zroot/ROOT/axonwall-0.16.5") {
		t.Fatalf("did not rewrite zfs= / root=zfs: tokens: %q", got2)
	}

	// ZBM: missing root token appends root=ZFS=...
	got3, err := BuildTargetCmdline("zbm", "ro quiet", "zroot/ROOT/axonwall-0.16.5", "")
	if err != nil || got3 != "ro quiet root=ZFS=zroot/ROOT/axonwall-0.16.5" {
		t.Fatalf("unexpected zbm append result: got=%q err=%v", got3, err)
	}

	// ZBM: invalid dataset rejected
	if _, err := BuildTargetCmdline("zbm", "ro quiet", "zroot/bad;rm -rf /", ""); err == nil {
		t.Fatal("expected invalid ZBM dataset error")
	}

	// AB: slot A/B rewrite
	gotAB, err := BuildTargetCmdline("ab", "BOOT_IMAGE=/boot/vmlinuz root=LABEL=axon_root_a slot=A ro quiet", "B", "vmlinuz-6.12")
	if err != nil {
		t.Fatalf("ab cmdline failed: %v", err)
	}
	if !strings.Contains(gotAB, "slot=B") || !strings.Contains(gotAB, "root=LABEL=axon_root_b") {
		t.Fatalf("ab tokens not rewritten: %q", gotAB)
	}

	// Btrfs: preserves subvol=@ and rewrites snapshot boot cmdline -> subvol=@, stripping btrfs_overlay=1
	gotBtrfs, err := BuildTargetCmdline("btrfs", "BOOT_IMAGE=/@/boot/vmlinuz root=LABEL=axon_btrfs rootflags=subvol=@ ro", "", "vmlinuz-6.12")
	if err != nil || !strings.Contains(gotBtrfs, "rootflags=subvol=@") || !strings.Contains(gotBtrfs, "BOOT_IMAGE=/@/boot/vmlinuz-6.12") {
		t.Fatalf("unexpected btrfs result: got=%q err=%v", gotBtrfs, err)
	}
	gotBtrfsSnap, err := BuildTargetCmdline("btrfs", "BOOT_IMAGE=/@snapshots/42/snapshot/boot/vmlinuz root=LABEL=axon_btrfs rootflags=compress=zstd,subvol=@snapshots/42/snapshot axonwall.btrfs_overlay=1 ro quiet", "", "vmlinuz-6.12.15")
	if err != nil {
		t.Fatalf("btrfs snapshot cmdline failed: %v", err)
	}
	if !strings.Contains(gotBtrfsSnap, "BOOT_IMAGE=/@/boot/vmlinuz-6.12.15") ||
		!strings.Contains(gotBtrfsSnap, "rootflags=compress=zstd,subvol=@") ||
		strings.Contains(gotBtrfsSnap, "@snapshots/") ||
		strings.Contains(gotBtrfsSnap, "axonwall.btrfs_overlay=1") {
		t.Fatalf("unexpected btrfs snapshot rewrite: %q", gotBtrfsSnap)
	}

	// Control characters rejected
	if _, err := BuildTargetCmdline("rolling", "ro\nquiet", "", ""); err == nil {
		t.Fatal("expected control character rejection")
	}
}

func TestResolveKernelAndInitrd(t *testing.T) {
	// 1. Canonical symlinks inside /boot
	tmp := t.TempDir()
	boot := filepath.Join(tmp, "boot")
	if err := os.MkdirAll(boot, 0o755); err != nil {
		t.Fatal(err)
	}
	kFile := filepath.Join(boot, "vmlinuz-6.12.15-amd64")
	iFile := filepath.Join(boot, "initrd.img-6.12.15-amd64")
	if err := os.WriteFile(kFile, []byte("k"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(iFile, []byte("i"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("vmlinuz-6.12.15-amd64", filepath.Join(boot, "vmlinuz")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("initrd.img-6.12.15-amd64", filepath.Join(boot, "initrd.img")); err != nil {
		t.Fatal(err)
	}
	gotK, gotI, err := ResolveKernelAndInitrd(tmp)
	if err != nil || filepath.Base(gotK) != "vmlinuz-6.12.15-amd64" || filepath.Base(gotI) != "initrd.img-6.12.15-amd64" {
		t.Fatalf("unexpected resolved paths: k=%q i=%q err=%v", gotK, gotI, err)
	}

	// 2. Fallback to versioned pair when unlinked
	_ = os.Remove(filepath.Join(boot, "vmlinuz"))
	_ = os.Remove(filepath.Join(boot, "initrd.img"))
	gotK, gotI, err = ResolveKernelAndInitrd(tmp)
	if err != nil || filepath.Base(gotK) != "vmlinuz-6.12.15-amd64" || filepath.Base(gotI) != "initrd.img-6.12.15-amd64" {
		t.Fatalf("versioned fallback failed: k=%q i=%q err=%v", gotK, gotI, err)
	}

	// 3. Reject symlink escaping /boot
	outside := filepath.Join(tmp, "secret-kernel")
	if err := os.WriteFile(outside, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../secret-kernel", filepath.Join(boot, "vmlinuz")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(kFile); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ResolveKernelAndInitrd(tmp); err == nil {
		t.Fatal("expected symlink escape rejection")
	}

	// 4. Version-aware sort: 6.12.15 must beat 6.12.9 (lexicographical sort got this backwards)
	tmpVer := t.TempDir()
	bootVer := filepath.Join(tmpVer, "boot")
	if err := os.MkdirAll(bootVer, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, ver := range []string{"6.12.9-amd64", "6.12.15-amd64"} {
		if err := os.WriteFile(filepath.Join(bootVer, "vmlinuz-"+ver), []byte("k-"+ver), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(bootVer, "initrd.img-"+ver), []byte("i-"+ver), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	gotK, gotI, err = ResolveKernelAndInitrd(tmpVer)
	if err != nil || filepath.Base(gotK) != "vmlinuz-6.12.15-amd64" || filepath.Base(gotI) != "initrd.img-6.12.15-amd64" {
		t.Fatalf("expected 6.12.15 over 6.12.9, got k=%q i=%q err=%v", gotK, gotI, err)
	}

	// 5. Alpine initramfs-<flavor> (e.g. vmlinuz-lts + initramfs-lts)
	tmpAlpine := t.TempDir()
	bootAlpine := filepath.Join(tmpAlpine, "boot")
	if err := os.MkdirAll(bootAlpine, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bootAlpine, "vmlinuz-lts"), []byte("k-lts"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bootAlpine, "initramfs-lts"), []byte("i-lts"), 0o644); err != nil {
		t.Fatal(err)
	}
	gotK, gotI, err = ResolveKernelAndInitrd(tmpAlpine)
	if err != nil || filepath.Base(gotK) != "vmlinuz-lts" || filepath.Base(gotI) != "initramfs-lts" {
		t.Fatalf("expected Alpine vmlinuz-lts + initramfs-lts, got k=%q i=%q err=%v", gotK, gotI, err)
	}
}

func TestStageForRebootZBMAndUnload(t *testing.T) {
	setupBootRoot := func(t *testing.T, root string) {
		t.Helper()
		boot := filepath.Join(root, "boot")
		if err := os.MkdirAll(boot, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(boot, "vmlinuz-6.12.15"), []byte("kernel-bytes"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(boot, "initrd.img-6.12.15"), []byte("initrd-bytes"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("vmlinuz-6.12.15", filepath.Join(boot, "vmlinuz")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("initrd.img-6.12.15", filepath.Join(boot, "initrd.img")); err != nil {
			t.Fatal(err)
		}
	}

	// Case 1: Same BE ZBM kexec
	root1 := t.TempDir()
	setupBootRoot(t, root1)
	kloaded := filepath.Join(t.TempDir(), "kexec_loaded")
	_ = os.WriteFile(kloaded, []byte("0\n"), 0o644)
	cmdlinePath := filepath.Join(t.TempDir(), "cmdline")
	_ = os.WriteFile(cmdlinePath, []byte("zfs=zroot/ROOT/axonwall-0.16.5 root=zfs:zroot/ROOT/axonwall-0.16.5 ro quiet\n"), 0o644)
	grubPath := filepath.Join(t.TempDir(), "grubenv")

	we := NewWatchdogEngineCustom(grubPath, cmdlinePath)
	defer we.Stop()
	we.mu.Lock()
	we.status.InstallMode = "zbm"
	we.status.ActiveRootDevice = "zroot/ROOT/axonwall-0.16.5"
	we.mu.Unlock()

	km := NewKexecManager(we)
	km.rootDir = root1
	km.procCmdlinePath = cmdlinePath
	km.sysKexecLoadedPath = kloaded

	var loadedFlags []uintptr
	var loadedCmdline string
	km.kexecFileLoad = func(kfd, ifd int, cmdline string, flags uintptr) error {
		loadedFlags = append(loadedFlags, flags)
		loadedCmdline = cmdline
		return nil
	}
	km.runCmd = func(name string, args ...string) ([]byte, error) {
		key := name + " " + strings.Join(args, " ")
		switch key {
		case "zpool get -H -o value bootfs zroot":
			return []byte("zroot/ROOT/axonwall-0.16.5\n"), nil
		case "zfs get -H -o value org.axonwall:active_be zroot/ROOT":
			return []byte("zroot/ROOT/axonwall-0.16.5\n"), nil
		case "zfs get -H -o value org.axonwall:fallback_be zroot/ROOT":
			return []byte("zroot/ROOT/axonwall-0.16.5\n"), nil
		case "zfs get -H -o value org.axonwall:bootcount zroot/ROOT":
			return []byte("0\n"), nil
		case "zfs get -H -o value org.axonwall:bootlimit zroot/ROOT":
			return []byte("3\n"), nil
		default:
			return nil, fmt.Errorf("unexpected cmd: %s", key)
		}
	}

	res, err := km.StageForReboot("")
	if err != nil {
		t.Fatalf("same-BE StageForReboot failed: %v", err)
	}
	if res.Target != "zroot/ROOT/axonwall-0.16.5" || len(loadedFlags) != 1 || loadedFlags[0] != 0 {
		t.Fatalf("unexpected same-BE result: res=%+v flags=%v", res, loadedFlags)
	}

	// Case 2: Different armed standby BE -> mount RO, kexec_file_load, umount, bump bootcount
	standbyRoot := t.TempDir()
	setupBootRoot(t, standbyRoot)
	var cmds []string
	var bootcountSet string
	km.runCmd = func(name string, args ...string) ([]byte, error) {
		key := name + " " + strings.Join(args, " ")
		cmds = append(cmds, key)
		switch {
		case key == "zpool get -H -o value bootfs zroot":
			return []byte("zroot/ROOT/axonwall-0.16.6\n"), nil
		case key == "zfs get -H -o value org.axonwall:active_be zroot/ROOT":
			return []byte("zroot/ROOT/axonwall-0.16.6\n"), nil
		case key == "zfs get -H -o value org.axonwall:fallback_be zroot/ROOT":
			return []byte("zroot/ROOT/axonwall-0.16.5\n"), nil
		case key == "zfs get -H -o value org.axonwall:bootcount zroot/ROOT":
			return []byte("1\n"), nil
		case key == "zfs get -H -o value org.axonwall:bootlimit zroot/ROOT":
			return []byte("3\n"), nil
		case name == "mount" && len(args) >= 6 && args[4] == "zroot/ROOT/axonwall-0.16.6":
			// Copy boot files into the temp mountpoint so ResolveKernelAndInitrd succeeds.
			setupBootRoot(t, args[5])
			return nil, nil
		case name == "umount":
			// Clear contents so os.Remove succeeds cleanly in defer.
			_ = os.RemoveAll(filepath.Join(args[0], "boot"))
			return nil, nil
		case name == "zfs" && args[0] == "set":
			bootcountSet = args[1]
			return nil, nil
		default:
			return nil, fmt.Errorf("unexpected cmd: %s", key)
		}
	}

	res2, err := km.StageForReboot("B")
	if err != nil {
		t.Fatalf("standby-BE StageForReboot failed: %v", err)
	}
	if !strings.Contains(loadedCmdline, "root=zfs:zroot/ROOT/axonwall-0.16.6") {
		t.Fatalf("target BE cmdline mismatch: %q", loadedCmdline)
	}
	if bootcountSet != "org.axonwall:bootcount=2" {
		t.Fatalf("expected bootcount increment to 2, got %q", bootcountSet)
	}
	if res2.Target != "zroot/ROOT/axonwall-0.16.6" {
		t.Fatalf("unexpected Target %q", res2.Target)
	}
	hasUmount := false
	for _, c := range cmds {
		if strings.HasPrefix(c, "umount ") {
			hasUmount = true
		}
	}
	if !hasUmount {
		t.Fatalf("expected standby BE to be unmounted, cmds=%v", cmds)
	}

	// Case 3: Refuse when bootcount >= bootlimit
	km.runCmd = func(name string, args ...string) ([]byte, error) {
		key := name + " " + strings.Join(args, " ")
		switch key {
		case "zpool get -H -o value bootfs zroot":
			return []byte("zroot/ROOT/axonwall-0.16.6\n"), nil
		case "zfs get -H -o value org.axonwall:active_be zroot/ROOT":
			return []byte("zroot/ROOT/axonwall-0.16.6\n"), nil
		case "zfs get -H -o value org.axonwall:fallback_be zroot/ROOT":
			return []byte("zroot/ROOT/axonwall-0.16.5\n"), nil
		case "zfs get -H -o value org.axonwall:bootcount zroot/ROOT":
			return []byte("3\n"), nil
		case "zfs get -H -o value org.axonwall:bootlimit zroot/ROOT":
			return []byte("3\n"), nil
		default:
			return nil, nil
		}
	}
	if _, err := km.StageForReboot("B"); err == nil || !strings.Contains(err.Error(), "bootcount 3 >= bootlimit 3") {
		t.Fatalf("expected bootlimit refusal, got %v", err)
	}

	// Case 4: Unload calls KEXEC_FILE_UNLOAD
	if err := km.Unload(); err != nil {
		t.Fatalf("Unload failed: %v", err)
	}
	if loadedFlags[len(loadedFlags)-1] != kexecFileUnload {
		t.Fatalf("expected last flag KEXEC_FILE_UNLOAD, got %v", loadedFlags)
	}
}

func TestStageForRebootABAfterActivateSlotAndBtrfsSnapshot(t *testing.T) {
	setupBootRoot := func(t *testing.T, root, ver string) {
		t.Helper()
		boot := filepath.Join(root, "boot")
		if err := os.MkdirAll(boot, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(boot, "vmlinuz-"+ver), []byte("kernel-"+ver), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(boot, "initrd.img-"+ver), []byte("initrd-"+ver), 0o644); err != nil {
			t.Fatal(err)
		}
		_ = os.Symlink("vmlinuz-"+ver, filepath.Join(boot, "vmlinuz"))
		_ = os.Symlink("initrd.img-"+ver, filepath.Join(boot, "initrd.img"))
	}

	// 1. A/B: booted on Slot A, ActivateSlot("B") updates status.ActiveSlot to "B" BEFORE reboot.
	// StageForReboot("") must detect running Slot A from cmdline, mount axon_root_b RO,
	// stage Slot B's kernel/initrd, and bump grubenv bootcount via WatchdogEngine.
	rootA := t.TempDir()
	setupBootRoot(t, rootA, "6.12.9")
	kloaded := filepath.Join(t.TempDir(), "kexec_loaded")
	_ = os.WriteFile(kloaded, []byte("0\n"), 0o644)
	cmdlinePath := filepath.Join(t.TempDir(), "cmdline")
	_ = os.WriteFile(cmdlinePath, []byte("BOOT_IMAGE=/boot/vmlinuz-6.12.9 root=LABEL=axon_root_a slot=A ro quiet\n"), 0o644)
	grubPath := filepath.Join(t.TempDir(), "grubenv")

	we := NewWatchdogEngineCustom(grubPath, cmdlinePath)
	defer we.Stop()
	we.mu.Lock()
	we.status.InstallMode = "ab"
	we.status.ActiveSlot = "A"
	we.status.InactiveSlot = "B"
	we.mu.Unlock()

	if err := we.ActivateSlot("B"); err != nil {
		t.Fatalf("ActivateSlot(B) failed: %v", err)
	}
	if st := we.GetStatus(); st.ActiveSlot != "B" {
		t.Fatalf("expected status.ActiveSlot=B after ActivateSlot, got %q", st.ActiveSlot)
	}

	km := NewKexecManager(we)
	km.rootDir = rootA
	km.procCmdlinePath = cmdlinePath
	km.sysKexecLoadedPath = kloaded

	var loadedCmdline string
	var mountedSrc string
	km.kexecFileLoad = func(kfd, ifd int, cmdline string, flags uintptr) error {
		if flags == 0 {
			loadedCmdline = cmdline
		}
		return nil
	}
	km.runCmd = func(name string, args ...string) ([]byte, error) {
		switch {
		case name == "mount" && len(args) >= 4 && args[0] == "-o" && args[1] == "ro":
			mountedSrc = args[2]
			setupBootRoot(t, args[3], "6.12.15")
			return nil, nil
		case name == "umount":
			_ = os.RemoveAll(filepath.Join(args[0], "boot"))
			return nil, nil
		default:
			return nil, fmt.Errorf("unexpected cmd: %s %v", name, args)
		}
	}

	res, err := km.StageForReboot("")
	if err != nil {
		t.Fatalf("StageForReboot after ActivateSlot(B) failed: %v", err)
	}
	if res.Target != "Slot B" {
		t.Fatalf("expected Target Slot B, got %q", res.Target)
	}
	if !strings.Contains(mountedSrc, "axon_root_b") {
		t.Fatalf("expected mount of axon_root_b device, got %q", mountedSrc)
	}
	if !strings.Contains(loadedCmdline, "slot=B") || !strings.Contains(loadedCmdline, "root=LABEL=axon_root_b") || !strings.Contains(loadedCmdline, "vmlinuz-6.12.15") {
		t.Fatalf("unexpected A/B staged cmdline: %q", loadedCmdline)
	}
	envAfter := we.ReadGrubEnv()
	if envAfter["bootcount"] != "1" {
		t.Fatalf("expected grubenv bootcount=1 after kexec stage, got %q", envAfter["bootcount"])
	}

	// Verify mockability of setGrubBootCount and unload-on-failure behavior
	km.setGrubBootCount = func(next int) error {
		return fmt.Errorf("mock bootcount failure (%d)", next)
	}
	var unloadCalled bool
	km.kexecFileLoad = func(kfd, ifd int, cmdline string, flags uintptr) error {
		if flags == kexecFileUnload {
			unloadCalled = true
		}
		return nil
	}
	if _, err := km.StageForReboot("B"); err == nil || !strings.Contains(err.Error(), "mock bootcount failure") {
		t.Fatalf("expected mock bootcount failure, got %v", err)
	}
	if !unloadCalled {
		t.Fatal("expected Unload() when bootcount update fails")
	}

	// 2. Btrfs snapshot boot: StageForReboot mounts subvol=@ of axon_btrfs RO and rewrites cmdline
	btrfsCmdlinePath := filepath.Join(t.TempDir(), "btrfs_cmdline")
	_ = os.WriteFile(btrfsCmdlinePath, []byte("BOOT_IMAGE=/@snapshots/9/snapshot/boot/vmlinuz root=LABEL=axon_btrfs rootflags=subvol=@snapshots/9/snapshot axonwall.btrfs_overlay=1 ro rootfstype=btrfs\n"), 0o644)
	weBtrfs := NewWatchdogEngineCustom(filepath.Join(t.TempDir(), "grubenv"), btrfsCmdlinePath)
	defer weBtrfs.Stop()
	weBtrfs.mu.Lock()
	weBtrfs.status.InstallMode = "btrfs"
	weBtrfs.mu.Unlock()

	kmBtrfs := NewKexecManager(weBtrfs)
	kmBtrfs.procCmdlinePath = btrfsCmdlinePath
	kmBtrfs.sysKexecLoadedPath = kloaded

	var btrfsLoadedCmd string
	var btrfsMountArgs []string
	kmBtrfs.kexecFileLoad = func(kfd, ifd int, cmdline string, flags uintptr) error {
		if flags == 0 {
			btrfsLoadedCmd = cmdline
		}
		return nil
	}
	kmBtrfs.runCmd = func(name string, args ...string) ([]byte, error) {
		switch name {
		case "mount":
			btrfsMountArgs = append([]string(nil), args...)
			setupBootRoot(t, args[len(args)-1], "6.12.15")
			return nil, nil
		case "umount":
			_ = os.RemoveAll(filepath.Join(args[0], "boot"))
			return nil, nil
		default:
			return nil, fmt.Errorf("unexpected cmd: %s %v", name, args)
		}
	}

	resBtrfs, err := kmBtrfs.StageForReboot("")
	if err != nil {
		t.Fatalf("btrfs StageForReboot failed: %v", err)
	}
	if resBtrfs.InstallMode != "btrfs" {
		t.Fatalf("expected btrfs InstallMode, got %q", resBtrfs.InstallMode)
	}
	if strings.Join(btrfsMountArgs[:4], " ") != "-t btrfs -o ro,subvol=@" || !strings.Contains(btrfsMountArgs[4], "axon_btrfs") {
		t.Fatalf("expected mount -t btrfs -o ro,subvol=@ <axon_btrfs>, got %v", btrfsMountArgs)
	}
	if !strings.Contains(btrfsLoadedCmd, "rootflags=subvol=@") ||
		strings.Contains(btrfsLoadedCmd, "@snapshots") ||
		strings.Contains(btrfsLoadedCmd, "axonwall.btrfs_overlay=1") ||
		!strings.Contains(btrfsLoadedCmd, "BOOT_IMAGE=/@/boot/vmlinuz-6.12.15") {
		t.Fatalf("unexpected btrfs staged cmdline: %q", btrfsLoadedCmd)
	}
}
