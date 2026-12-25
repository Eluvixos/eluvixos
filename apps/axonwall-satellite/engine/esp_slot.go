//go:build linux

package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

const defaultESPMountDir = "/run/axonwall-esp"

var (
	espMu             sync.Mutex
	espCandidatePaths = []string{
		"/dev/disk/by-partlabel/EFI System Partition",
		"/dev/disk/by-partlabel/EFI-SYSTEM",
		"/dev/disk/by-partlabel/AXONWALL_ESP",
		"/dev/disk/by-partlabel/AXON_ESP_A",
		"/dev/disk/by-partlabel/AXON_ESP_B",
		"/dev/disk/by-partlabel/ESP",
		"/dev/disk/by-partlabel/efi",
		"/dev/disk/by-label/AXONWALL_ESP",
		"/dev/disk/by-label/AXON_EFI",
		"/dev/disk/by-label/AXON_ESP_A",
		"/dev/disk/by-label/AXON_ESP_B",
		"/dev/disk/by-label/ESP",
		"/dev/disk/by-label/EFI",
	}
	espMountFn   = defaultMountVFAT
	espUnmountFn = defaultUnmountESP
	blkidListFn  = defaultBlkidScan
)

const (
	ESPLayoutCompact = "uki-compact"
	ESPLayoutDualESP = "uki-dual-esp"
)

// PendingESPSlotRecord tracks an A/B UKI image written to the hardware EFI System
// Partition prior to a kexec jump and awaiting post-boot Hub mTLS confirmation.
type PendingESPSlotRecord struct {
	Slot     string `json:"slot"`
	Sha256   string `json:"sha256"`
	StagedAt int64  `json:"stagedAt"`
}

// CommittedESPSlotResult is returned in COMMAND_ACK when COMMIT_UKI_SLOT promotes
// a staged slot onto /EFI/BOOT/BOOTX64.EFI (or BOOTAA64.EFI on arm64).
type CommittedESPSlotResult struct {
	Committed    bool     `json:"committed"`
	Layout       string   `json:"layout,omitempty"`
	Slot         string   `json:"slot,omitempty"`
	Sha256       string   `json:"sha256,omitempty"`
	BootPath     string   `json:"bootPath,omitempty"`
	MirroredDevs []string `json:"mirroredDevs,omitempty"`
	Note         string   `json:"note,omitempty"`
}

func defaultBlkidScan() string {
	out, err := exec.Command("blkid").Output()
	if err != nil {
		return ""
	}
	return string(out)
}

func parseBlkidLabelMatches(blkidOutput string, wantedLabels map[string]bool) []string {
	seen := make(map[string]bool)
	var out []string
	for _, rawLine := range strings.Split(blkidOutput, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		dev := strings.TrimSpace(line[:colon])
		meta := strings.ToUpper(line[colon+1:])
		matched := false
		for lbl := range wantedLabels {
			if strings.Contains(meta, `LABEL="`+lbl+`"`) || strings.Contains(meta, `PARTLABEL="`+lbl+`"`) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		if resolved, err := filepath.EvalSymlinks(dev); err == nil {
			dev = resolved
		}
		if !seen[dev] {
			seen[dev] = true
			out = append(out, dev)
		}
	}
	sort.Strings(out)
	return out
}

// DetectHardwareESPTargets discovers all physical EFI System Partitions for A/B UKI staging/commit
// across single-disk or multi-disk mirrored layouts, supporting both uki-compact (shared ESP)
// and uki-dual-esp (dedicated AXON_ESP_A + AXON_ESP_B partitions).
func DetectHardwareESPTargets(targetSlot string) (string, []string) {
	if envDev := strings.TrimSpace(os.Getenv("AXONWALL_ESP_DEVICE")); envDev != "" {
		if st, err := os.Stat(envDev); err == nil && !st.IsDir() {
			return ESPLayoutCompact, []string{envDev}
		}
	}

	normSlot := strings.ToUpper(strings.TrimSpace(targetSlot))
	if normSlot != "A" && normSlot != "B" {
		normSlot = "A"
	}

	blkidOut := blkidListFn()
	dualLabel := "AXON_ESP_" + normSlot
	dualDevs := parseBlkidLabelMatches(blkidOut, map[string]bool{dualLabel: true})
	// Fallback to udev symlinks when blkid binary is unavailable in stripped initramfs.
	if len(dualDevs) == 0 {
		for _, cand := range []string{
			"/dev/disk/by-partlabel/" + dualLabel,
			"/dev/disk/by-label/" + dualLabel,
		} {
			if resolved, err := filepath.EvalSymlinks(cand); err == nil {
				if st, sErr := os.Stat(resolved); sErr == nil && !st.IsDir() {
					dualDevs = append(dualDevs, resolved)
					break
				}
			}
		}
	}
	if len(dualDevs) > 0 {
		return ESPLayoutDualESP, dualDevs
	}

	compactLabels := map[string]bool{
		"AXONWALL_ESP":         true,
		"AXON_EFI":             true,
		"EFI SYSTEM PARTITION": true,
		"EFI-SYSTEM":           true,
		"ESP":                  true,
	}
	compactDevs := parseBlkidLabelMatches(blkidOut, compactLabels)
	if len(compactDevs) > 0 {
		return ESPLayoutCompact, compactDevs
	}

	if single := DetectHardwareESPDevice(); single != "" {
		return ESPLayoutCompact, []string{single}
	}
	return "", nil
}

func defaultMountVFAT(dev, target string) error {
	return syscall.Mount(dev, target, "vfat", syscall.MS_NOEXEC|syscall.MS_NOSUID|syscall.MS_NODEV, "")
}

func defaultUnmountESP(target string) error {
	syscall.Sync()
	return syscall.Unmount(target, 0)
}

func efiBootBinaryRelPath(goarch string) string {
	if goarch == "arm64" {
		return filepath.Join("EFI", "BOOT", "BOOTAA64.EFI")
	}
	return filepath.Join("EFI", "BOOT", "BOOTX64.EFI")
}

// DetectHardwareESPDevice locates a bare-metal EFI System Partition block device if present.
// On diskless Hosted Edge VMs this returns "", cleanly making ESP operations no-ops unless explicitly required.
func DetectHardwareESPDevice() string {
	if envDev := strings.TrimSpace(os.Getenv("AXONWALL_ESP_DEVICE")); envDev != "" {
		if st, err := os.Stat(envDev); err == nil && !st.IsDir() {
			return envDev
		}
	}
	for _, cand := range espCandidatePaths {
		if resolved, err := filepath.EvalSymlinks(cand); err == nil {
			if st, sErr := os.Stat(resolved); sErr == nil && !st.IsDir() {
				return resolved
			}
		}
	}
	return ""
}

// NormalizeUKISlot validates a slot identifier ("A" or "B"), choosing the inactive
// slot opposite /proc/cmdline's axonwall.slot when targetSlot is empty.
func NormalizeUKISlot(targetSlot, runningCmdline string) (string, error) {
	active := strings.ToUpper(strings.TrimSpace(ParseKernelCmdline(runningCmdline).UkiSlot))
	t := strings.ToUpper(strings.TrimSpace(targetSlot))
	if t == "A" || t == "B" {
		if active != "" && t == active {
			return "", fmt.Errorf("refusing to overwrite active booted UKI slot %s", active)
		}
		return t, nil
	}
	if t != "" {
		return "", fmt.Errorf("invalid UKI targetSlot %q (must be A or B)", targetSlot)
	}
	if active == "A" {
		return "B", nil
	}
	return "A", nil
}

// StageVerifiedUKIOnESP writes a SHA-256-verified UKI image to /EFI/axonwall/slot-<X>.efi
// on a bare-metal EFI System Partition WITHOUT overwriting /EFI/BOOT/BOOTX64.EFI yet,
// so a hardware watchdog reset during kexec falls back to the known-good UEFI image.
func StageVerifiedUKIOnESP(verifiedImagePath, expectedSha256, targetSlot string) (bool, string, error) {
	return stageVerifiedUKIOnESPWithRoot(verifiedImagePath, expectedSha256, targetSlot, "")
}

func stageVerifiedUKIOnESPWithRoot(verifiedImagePath, expectedSha256, targetSlot, mountedRootOverride string) (bool, string, error) {
	espMu.Lock()
	defer espMu.Unlock()

	cmdlineBytes, _ := os.ReadFile("/proc/cmdline")
	slot, err := NormalizeUKISlot(targetSlot, string(cmdlineBytes))
	if err != nil {
		return false, "", err
	}

	expectedSha := strings.ToLower(strings.TrimSpace(expectedSha256))
	if !sha256HexRe.MatchString(expectedSha) {
		return false, "", errors.New("expectedSha256 must be a 64-character hex digest")
	}

	if mountedRootOverride != "" {
		if err := stageOnMountedESPRoot(mountedRootOverride, verifiedImagePath, expectedSha, slot, ESPLayoutCompact, runtime.GOARCH); err != nil {
			return false, "", err
		}
		_ = os.MkdirAll("/run/axonwall", 0o700)
		_ = os.WriteFile("/run/axonwall/pending-esp-slot", []byte(slot), 0o600)
		slog.Info("Staged verified UKI image onto hardware ESP A/B slot (awaiting post-kexec COMMIT_UKI_SLOT)", "slot", slot, "sha256", expectedSha)
		return true, slot, nil
	}

	layout, espDevs := DetectHardwareESPTargets(slot)
	if len(espDevs) == 0 {
		return false, "", nil
	}
	if err := os.MkdirAll(defaultESPMountDir, 0o700); err != nil {
		return false, "", fmt.Errorf("mkdir ESP mount dir: %w", err)
	}
	for _, espDev := range espDevs {
		if err := espMountFn(espDev, defaultESPMountDir); err != nil {
			return false, "", fmt.Errorf("mount ESP %s: %w", espDev, err)
		}
		stageErr := stageOnMountedESPRoot(defaultESPMountDir, verifiedImagePath, expectedSha, slot, layout, runtime.GOARCH)
		_ = espUnmountFn(defaultESPMountDir)
		if stageErr != nil {
			return false, "", fmt.Errorf("stage ESP %s: %w", espDev, stageErr)
		}
	}

	_ = os.MkdirAll("/run/axonwall", 0o700)
	_ = os.WriteFile("/run/axonwall/pending-esp-slot", []byte(slot), 0o600)
	_ = os.WriteFile("/run/axonwall/pending-esp-layout", []byte(layout), 0o600)

	slog.Info("Staged verified UKI image onto hardware ESP A/B slot(s)", "layout", layout, "slot", slot, "devices", espDevs, "sha256", expectedSha)
	return true, slot, nil
}

func stageOnMountedESPRoot(mountRoot, verifiedImagePath, expectedSha, slot, layout, goarch string) error {
	slotDir := filepath.Join(mountRoot, "EFI", "axonwall")
	if err := os.MkdirAll(slotDir, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", slotDir, err)
	}

	dstSlotPath := filepath.Join(slotDir, fmt.Sprintf("slot-%s.efi", slot))
	actualSha, err := copyAndVerifyFileAtomic(verifiedImagePath, dstSlotPath)
	if err != nil {
		return err
	}
	if actualSha != expectedSha {
		_ = os.Remove(dstSlotPath)
		return fmt.Errorf("ESP staged slot digest mismatch: expected %s, got %s", expectedSha, actualSha)
	}

	// In uki-dual-esp mode, each dedicated ESP holds its own BOOTX64.EFI independently.
	if layout == ESPLayoutDualESP {
		bootRel := efiBootBinaryRelPath(goarch)
		bootDstPath := filepath.Join(mountRoot, bootRel)
		if err := os.MkdirAll(filepath.Dir(bootDstPath), 0o755); err != nil {
			return fmt.Errorf("mkdir %s: %w", filepath.Dir(bootDstPath), err)
		}
		bootSha, err := copyAndVerifyFileAtomic(dstSlotPath, bootDstPath)
		if err != nil {
			return fmt.Errorf("write dual-ESP %s: %w", bootRel, err)
		}
		if bootSha != expectedSha {
			return fmt.Errorf("dual-ESP boot binary digest mismatch: expected %s, got %s", expectedSha, bootSha)
		}
	}

	rec := PendingESPSlotRecord{
		Slot:     slot,
		Sha256:   expectedSha,
		StagedAt: time.Now().Unix(),
	}
	recBytes, _ := json.Marshal(rec)
	pendingPath := filepath.Join(slotDir, "pending-slot.json")
	if err := writeBytesAtomicSync(pendingPath, recBytes, 0o600); err != nil {
		return fmt.Errorf("write pending-slot.json: %w", err)
	}
	return nil
}

// ReadPendingESPSlotHint returns any cached pending ESP slot hint without mounting block devices.
func ReadPendingESPSlotHint() string {
	if b, err := os.ReadFile("/run/axonwall/pending-esp-slot"); err == nil {
		return strings.TrimSpace(string(b))
	}
	return ""
}

// CommitPendingUKISlotOnESP promotes a verified staged slot (/EFI/axonwall/slot-<X>.efi)
// onto /EFI/BOOT/BOOTX64.EFI (or BOOTAA64.EFI) once the kexec-booted UKI has re-established
// its authenticated mTLS session with the Axonwall Hub.
func CommitPendingUKISlotOnESP() (CommittedESPSlotResult, error) {
	return commitPendingUKISlotWithRoot("", runtime.GOARCH)
}

func commitPendingUKISlotWithRoot(mountedRootOverride, goarch string) (CommittedESPSlotResult, error) {
	espMu.Lock()
	defer espMu.Unlock()

	if mountedRootOverride != "" {
		res, err := commitOnMountedESPRoot(mountedRootOverride, ESPLayoutCompact, goarch)
		if err == nil && res.Committed {
			_ = os.Remove("/run/axonwall/pending-esp-slot")
		}
		return res, err
	}

	hintSlot := ReadPendingESPSlotHint()
	if hintSlot == "" {
		cmdlineBytes, _ := os.ReadFile("/proc/cmdline")
		hintSlot = strings.ToUpper(strings.TrimSpace(ParseKernelCmdline(string(cmdlineBytes)).UkiSlot))
	}

	// Probe both Dual-ESP slots if hintSlot is empty so any pending Dual-ESP slot is found.
	var layout string
	var espDevs []string
	if hintSlot == "A" || hintSlot == "B" {
		layout, espDevs = DetectHardwareESPTargets(hintSlot)
	} else {
		_, aDevs := DetectHardwareESPTargets("A")
		_, bDevs := DetectHardwareESPTargets("B")
		seen := make(map[string]bool)
		for _, d := range append(aDevs, bDevs...) {
			if !seen[d] {
				seen[d] = true
				espDevs = append(espDevs, d)
			}
		}
		if strings.Contains(strings.Join(espDevs, ","), "AXON_ESP_") {
			layout = ESPLayoutDualESP
		} else if len(espDevs) > 0 {
			layout = ESPLayoutCompact
		}
	}
	if len(espDevs) == 0 {
		return CommittedESPSlotResult{
			Committed: false,
			Note:      "no bare-metal EFI System Partition detected (diskless/VM runtime)",
		}, nil
	}
	if err := os.MkdirAll(defaultESPMountDir, 0o700); err != nil {
		return CommittedESPSlotResult{}, fmt.Errorf("mkdir ESP mount dir: %w", err)
	}

	var firstCommitted CommittedESPSlotResult
	var committedDevs []string
	for _, espDev := range espDevs {
		if err := espMountFn(espDev, defaultESPMountDir); err != nil {
			// DI-08: a mount/commit failure on a later ESP used to
			// leave earlier ESPs already committed on the new UKI
			// while this one stayed on the old — mirrored ESPs
			// diverged. Roll the committed ones back.
			rbErr := rollbackCommittedESPs(committedDevs, layout, goarch)
			return CommittedESPSlotResult{}, fmt.Errorf("mount ESP %s: %w (rollback of %d already-committed ESP(s): %v)", espDev, err, len(committedDevs), rbErr)
		}
		res, cErr := commitOnMountedESPRoot(defaultESPMountDir, layout, goarch)
		_ = espUnmountFn(defaultESPMountDir)
		if cErr != nil {
			rbErr := rollbackCommittedESPs(committedDevs, layout, goarch)
			return CommittedESPSlotResult{}, fmt.Errorf("commit ESP %s: %w (rollback of %d already-committed ESP(s): %v)", espDev, cErr, len(committedDevs), rbErr)
		}
		if res.Committed {
			if !firstCommitted.Committed {
				firstCommitted = res
			}
			committedDevs = append(committedDevs, espDev)
		}
	}

	if !firstCommitted.Committed {
		_ = os.Remove("/run/axonwall/pending-esp-slot")
		return CommittedESPSlotResult{
			Committed: false,
			Layout:    layout,
			Note:      "no pending staged UKI slot on ESP",
		}, nil
	}
	_ = os.Remove("/run/axonwall/pending-esp-slot")
	_ = os.Remove("/run/axonwall/pending-esp-layout")
	firstCommitted.Layout = layout
	firstCommitted.MirroredDevs = committedDevs
	return firstCommitted, nil
}

func commitOnMountedESPRoot(mountRoot, layout, goarch string) (CommittedESPSlotResult, error) {
	slotDir := filepath.Join(mountRoot, "EFI", "axonwall")
	pendingPath := filepath.Join(slotDir, "pending-slot.json")
	pendingRaw, err := os.ReadFile(pendingPath)
	if err != nil {
		if os.IsNotExist(err) {
			return CommittedESPSlotResult{
				Committed: false,
				Note:      "no pending staged UKI slot on ESP",
			}, nil
		}
		return CommittedESPSlotResult{}, fmt.Errorf("read pending-slot.json: %w", err)
	}

	var rec PendingESPSlotRecord
	if err := json.Unmarshal(pendingRaw, &rec); err != nil {
		return CommittedESPSlotResult{}, fmt.Errorf("corrupt pending-slot.json: %w", err)
	}
	slot := strings.ToUpper(strings.TrimSpace(rec.Slot))
	if slot != "A" && slot != "B" {
		return CommittedESPSlotResult{}, fmt.Errorf("invalid slot %q in pending-slot.json", rec.Slot)
	}
	expectedSha := strings.ToLower(strings.TrimSpace(rec.Sha256))
	if !sha256HexRe.MatchString(expectedSha) {
		return CommittedESPSlotResult{}, errors.New("invalid sha256 in pending-slot.json")
	}

	stagedSlotPath := filepath.Join(slotDir, fmt.Sprintf("slot-%s.efi", slot))
	bootRel := efiBootBinaryRelPath(goarch)
	bootDstPath := filepath.Join(mountRoot, bootRel)
	if err := os.MkdirAll(filepath.Dir(bootDstPath), 0o755); err != nil {
		return CommittedESPSlotResult{}, fmt.Errorf("mkdir %s: %w", filepath.Dir(bootDstPath), err)
	}

	// Bughunt 2026-12-21 DI-08: hash-verify the staged slot BEFORE
	// it is copied over the boot binary. The old code copied first
	// and checked the digest after, so a mismatched (corrupt or
	// tampered) staged slot was already BOOTX64.EFI by the time the
	// mismatch was reported, with nothing restoring rollback.efi.
	stagedSha, err := hashFileSha256(stagedSlotPath)
	if err != nil {
		return CommittedESPSlotResult{}, fmt.Errorf("hash staged slot-%s.efi: %w", slot, err)
	}
	if stagedSha != expectedSha {
		return CommittedESPSlotResult{}, fmt.Errorf("staged UKI digest mismatch: expected %s, got %s; boot binary untouched", expectedSha, stagedSha)
	}

	var rollbackPath string
	if layout != ESPLayoutDualESP {
		// Preserve previous UEFI boot binary as rollback.efi before promoting the new slot.
		if _, statErr := os.Stat(bootDstPath); statErr == nil {
			rollbackPath = filepath.Join(slotDir, "rollback.efi")
			// DI-08: the rollback-preservation result used to be
			// discarded, so a failed copy still proceeded to
			// overwrite the boot binary with no way back. Fail
			// the commit instead.
			if _, err := copyAndVerifyFileAtomic(bootDstPath, rollbackPath); err != nil {
				return CommittedESPSlotResult{}, fmt.Errorf("preserve rollback.efi before promoting slot-%s.efi: %w", slot, err)
			}
		}
	}

	actualSha, err := copyAndVerifyFileAtomic(stagedSlotPath, bootDstPath)
	if err != nil {
		return CommittedESPSlotResult{}, fmt.Errorf("promote slot-%s.efi to %s: %w", slot, bootRel, err)
	}
	if actualSha != expectedSha {
		// Defence in depth (the pre-copy check above should have
		// caught this): restore the previous boot binary rather
		// than leaving a mismatched UKI as the boot target.
		if rollbackPath != "" {
			if _, rerr := copyAndVerifyFileAtomic(rollbackPath, bootDstPath); rerr != nil {
				return CommittedESPSlotResult{}, fmt.Errorf("promoted UKI digest mismatch: expected %s, got %s; AND restoring rollback.efi failed (%v) — boot binary may be corrupt", expectedSha, actualSha, rerr)
			}
		}
		return CommittedESPSlotResult{}, fmt.Errorf("promoted UKI digest mismatch: expected %s, got %s; previous boot binary restored from rollback.efi", expectedSha, actualSha)
	}

	activeBytes, _ := json.Marshal(map[string]any{
		"slot":        slot,
		"layout":      layout,
		"sha256":      expectedSha,
		"committedAt": time.Now().Unix(),
	})
	_ = writeBytesAtomicSync(filepath.Join(slotDir, "active-slot.json"), activeBytes, 0o600)
	_ = os.Remove(pendingPath)

	slog.Info("Committed verified UKI slot onto hardware EFI System Partition", "layout", layout, "slot", slot, "bootPath", "/"+bootRel, "sha256", expectedSha)
	return CommittedESPSlotResult{
		Committed: true,
		Layout:    layout,
		Slot:      slot,
		Sha256:    expectedSha,
		BootPath:  "/" + filepath.ToSlash(bootRel),
	}, nil
}

// hashFileSha256 returns the hex SHA-256 of a file without modifying it.
func hashFileSha256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// restoreESPBootFromRollback copies rollback.efi back over the boot
// binary on an already-mounted ESP root (best effort, used when a
// mirrored commit must be undone).
func restoreESPBootFromRollback(mountRoot, layout, goarch string) error {
	slotDir := filepath.Join(mountRoot, "EFI", "axonwall")
	rollbackPath := filepath.Join(slotDir, "rollback.efi")
	if _, err := os.Stat(rollbackPath); err != nil {
		return fmt.Errorf("no rollback.efi to restore: %w", err)
	}
	bootDstPath := filepath.Join(mountRoot, efiBootBinaryRelPath(goarch))
	if _, err := copyAndVerifyFileAtomic(rollbackPath, bootDstPath); err != nil {
		return fmt.Errorf("restore rollback.efi to boot binary: %w", err)
	}
	return nil
}

// rollbackCommittedESPs restores rollback.efi on each ESP that already
// committed the new UKI, so a failure on a later mirrored ESP does not
// leave the mirror diverged (DI-08). Best effort: returns a joined
// error describing any ESP that could not be rolled back.
func rollbackCommittedESPs(espDevs []string, layout, goarch string) error {
	if len(espDevs) == 0 {
		return nil
	}
	var errs []string
	for _, espDev := range espDevs {
		if err := espMountFn(espDev, defaultESPMountDir); err != nil {
			errs = append(errs, fmt.Sprintf("mount %s for rollback: %v", espDev, err))
			continue
		}
		rbErr := restoreESPBootFromRollback(defaultESPMountDir, layout, goarch)
		_ = espUnmountFn(defaultESPMountDir)
		if rbErr != nil {
			errs = append(errs, fmt.Sprintf("rollback %s: %v", espDev, rbErr))
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func copyAndVerifyFileAtomic(srcPath, dstPath string) (string, error) {
	sf, err := os.Open(srcPath)
	if err != nil {
		return "", err
	}
	defer sf.Close()

	tmpPath := dstPath + ".tmp"
	df, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return "", err
	}

	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(df, h), sf); err != nil {
		_ = df.Close()
		_ = os.Remove(tmpPath)
		return "", err
	}
	if err := df.Sync(); err != nil {
		_ = df.Close()
		_ = os.Remove(tmpPath)
		return "", err
	}
	if err := df.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func writeBytesAtomicSync(dstPath string, data []byte, perm os.FileMode) error {
	tmpPath := dstPath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, dstPath)
}
