//go:build linux

package engine

import (
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

const (
	kexecFileUnload     uintptr = 0x00000001
	maxKexecCmdlineLen  int     = 4096
)

var zbmDatasetRe = regexp.MustCompile(`^[a-zA-Z0-9_.-]+/ROOT/[a-zA-Z0-9_.-]+$`)

// KexecStatus reports kernel kexec_file_load capability and current load posture.
type KexecStatus struct {
	Supported    bool   `json:"supported"`
	Loaded       bool   `json:"loaded"`
	SignedOnly   bool   `json:"signedOnly"`
	LockdownMode string `json:"lockdownMode"`
	InstallMode  string `json:"installMode"`
	ActiveRoot   string `json:"activeRoot"`
}

// KexecStageResult describes the kernel, initrd, cmdline, and target staged via kexec_file_load.
type KexecStageResult struct {
	Target      string `json:"target"`
	InstallMode string `json:"installMode"`
	KernelPath  string `json:"kernelPath"`
	InitrdPath  string `json:"initrdPath"`
	Cmdline     string `json:"cmdline"`
}

// KexecManager orchestrates pure-Go signed kexec_file_load(2) staging for full Axonwall appliances.
type KexecManager struct {
	watchdog           *WatchdogEngine
	kexecFileLoad      func(kernelFd, initrdFd int, cmdline string, flags uintptr) error
	runCmd             func(name string, args ...string) ([]byte, error)
	setGrubBootCount   func(bootCount int) error
	procCmdlinePath    string
	sysKexecLoadedPath string
	sysLockdownPath    string
	bootConfigRoot     string
	rootDir            string
	mountDirBase       string
}

// NewKexecManager constructs a KexecManager wired to the system WatchdogEngine.
func NewKexecManager(watchdog *WatchdogEngine) *KexecManager {
	return &KexecManager{
		watchdog:           watchdog,
		kexecFileLoad:      defaultDaemonKexecFileLoad,
		runCmd:             func(name string, args ...string) ([]byte, error) { return exec.Command(name, args...).CombinedOutput() },
		procCmdlinePath:    "/proc/cmdline",
		sysKexecLoadedPath: "/sys/kernel/kexec_loaded",
		sysLockdownPath:    "/sys/kernel/security/lockdown",
		bootConfigRoot:     "/",
		rootDir:            "/",
		mountDirBase:       "",
	}
}

func defaultDaemonKexecFileLoad(kernelFd, initrdFd int, cmdline string, flags uintptr) error {
	if sysKexecFileLoad == 0 {
		return syscall.ENOSYS
	}
	cmdlinePtr, err := syscall.BytePtrFromString(cmdline)
	if err != nil {
		return fmt.Errorf("invalid kexec cmdline: %w", err)
	}
	cmdlineLen := uintptr(0)
	if len(cmdline) > 0 {
		cmdlineLen = uintptr(len(cmdline) + 1)
	}
	_, _, errno := syscall.Syscall6(
		sysKexecFileLoad,
		uintptr(kernelFd),
		uintptr(initrdFd),
		cmdlineLen,
		uintptr(unsafe.Pointer(cmdlinePtr)),
		flags,
		0,
	)
	runtime.KeepAlive(cmdlinePtr)
	if errno != 0 {
		return errno
	}
	return nil
}

// InspectStatus queries kernel kexec support, lockdown mode, signature enforcement, and root status.
func (km *KexecManager) InspectStatus() KexecStatus {
	st := KexecStatus{
		LockdownMode: "unknown",
	}

	if raw, err := os.ReadFile(km.sysKexecLoadedPath); err == nil {
		st.Supported = true
		st.Loaded = strings.TrimSpace(string(raw)) == "1"
	}

	if raw, err := os.ReadFile(km.sysLockdownPath); err == nil {
		st.LockdownMode = parseActiveLockdownMode(string(raw))
	}

	st.SignedOnly = km.detectSignedOnlyKexec()

	if km.watchdog != nil {
		wdStatus := km.watchdog.GetStatus()
		st.InstallMode = wdStatus.InstallMode
		st.ActiveRoot = wdStatus.ActiveRootDevice
	}
	return st
}

func parseActiveLockdownMode(raw string) string {
	for _, field := range strings.Fields(raw) {
		if strings.HasPrefix(field, "[") && strings.HasSuffix(field, "]") && len(field) > 2 {
			return field[1 : len(field)-1]
		}
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "unknown"
	}
	return trimmed
}

func (km *KexecManager) detectSignedOnlyKexec() bool {
	var uts syscall.Utsname
	rel := ""
	if err := syscall.Uname(&uts); err == nil {
		rel = charsToString(uts.Release[:])
	}
	if rel != "" {
		cfgPath := filepath.Join(km.bootConfigRoot, "boot", "config-"+rel)
		if data, err := os.ReadFile(cfgPath); err == nil {
			return hasConfigSymbolY(string(data), "CONFIG_KEXEC_SIG_FORCE")
		}
	}
	procCfg := filepath.Join(km.bootConfigRoot, "proc", "config.gz")
	if f, err := os.Open(procCfg); err == nil {
		defer f.Close()
		if gz, err := gzip.NewReader(f); err == nil {
			defer gz.Close()
			if data, err := io.ReadAll(io.LimitReader(gz, 2<<20)); err == nil {
				return hasConfigSymbolY(string(data), "CONFIG_KEXEC_SIG_FORCE")
			}
		}
	}
	return false
}

func hasConfigSymbolY(configText, sym string) bool {
	want := sym + "=y"
	for _, line := range strings.Split(configText, "\n") {
		if strings.TrimSpace(line) == want {
			return true
		}
	}
	return false
}

func charsToString(arr []int8) string {
	b := make([]byte, 0, len(arr))
	for _, c := range arr {
		if c == 0 {
			break
		}
		b = append(b, byte(c))
	}
	return string(b)
}

// BuildTargetCmdline rewrites the running kernel cmdline for the target root environment.
func BuildTargetCmdline(installMode, runningCmdline, targetTarget, kernelFileName string) (string, error) {
	if strings.ContainsAny(runningCmdline, "\x00\r\n") ||
		strings.ContainsAny(targetTarget, "\x00\r\n") ||
		strings.ContainsAny(kernelFileName, "\x00\r\n") {
		return "", errors.New("cmdline arguments must not contain control characters")
	}

	tokens := strings.Fields(strings.TrimSpace(runningCmdline))
	baseKernel := filepath.Base(strings.TrimSpace(kernelFileName))

	switch installMode {
	case "zbm":
		if !zbmDatasetRe.MatchString(targetTarget) {
			return "", fmt.Errorf("invalid ZBM target dataset %q", targetTarget)
		}
		replacedRoot := false
		for i, tok := range tokens {
			switch {
			case strings.HasPrefix(tok, "root=ZFS="):
				tokens[i] = "root=ZFS=" + targetTarget
				replacedRoot = true
			case strings.HasPrefix(tok, "root=zfs:"):
				tokens[i] = "root=zfs:" + targetTarget
				replacedRoot = true
			case strings.HasPrefix(tok, "zfs="):
				tokens[i] = "zfs=" + targetTarget
				replacedRoot = true
			case strings.HasPrefix(tok, "BOOT_IMAGE=") && baseKernel != "" && baseKernel != ".":
				tokens[i] = "BOOT_IMAGE=/boot/" + baseKernel
			}
		}
		if !replacedRoot {
			tokens = append(tokens, "root=ZFS="+targetTarget)
		}

	case "ab":
		upper := strings.ToUpper(strings.TrimSpace(targetTarget))
		if upper != "A" && upper != "B" {
			return "", fmt.Errorf("invalid A/B target slot %q", targetTarget)
		}
		labelTarget := "axon_root_" + strings.ToLower(upper)
		hasSlot := false
		for i, tok := range tokens {
			switch {
			case strings.HasPrefix(tok, "slot="):
				tokens[i] = "slot=" + upper
				hasSlot = true
			case strings.HasPrefix(tok, "root=LABEL=axon_root"):
				tokens[i] = "root=LABEL=" + labelTarget
			case strings.HasPrefix(tok, "BOOT_IMAGE=") && baseKernel != "" && baseKernel != ".":
				tokens[i] = "BOOT_IMAGE=/boot/" + baseKernel
			}
		}
		if !hasSlot {
			tokens = append(tokens, "slot="+upper)
		}

	case "btrfs":
		filtered := make([]string, 0, len(tokens))
		for _, tok := range tokens {
			if tok == "axonwall.btrfs_overlay=1" {
				continue
			}
			if strings.HasPrefix(tok, "BOOT_IMAGE=") && baseKernel != "" && baseKernel != "." {
				tok = "BOOT_IMAGE=/@/boot/" + baseKernel
			} else if strings.HasPrefix(tok, "rootflags=") {
				flags := strings.Split(strings.TrimPrefix(tok, "rootflags="), ",")
				for idx, f := range flags {
					if strings.HasPrefix(f, "subvol=@snapshots/") || strings.HasPrefix(f, "subvol=/@snapshots/") {
						flags[idx] = "subvol=@"
					}
				}
				tok = "rootflags=" + strings.Join(flags, ",")
			} else if strings.HasPrefix(tok, "subvol=@snapshots/") || strings.HasPrefix(tok, "subvol=/@snapshots/") {
				tok = "subvol=@"
			}
			filtered = append(filtered, tok)
		}
		tokens = filtered

	case "rolling", "host", "":
		for i, tok := range tokens {
			if strings.HasPrefix(tok, "BOOT_IMAGE=") && baseKernel != "" && baseKernel != "." {
				tokens[i] = "BOOT_IMAGE=/boot/" + baseKernel
			}
		}

	default:
		return "", fmt.Errorf("unsupported install mode %q", installMode)
	}

	out := strings.Join(tokens, " ")
	if len(out) > maxKexecCmdlineLen {
		return "", fmt.Errorf("target cmdline exceeds %d bytes", maxKexecCmdlineLen)
	}
	return out, nil
}

// ResolveKernelAndInitrd resolves the boot kernel and matching initrd strictly inside <rootDir>/boot.
func ResolveKernelAndInitrd(rootDir string) (string, string, error) {
	bootDir := filepath.Join(rootDir, "boot")
	bootReal, err := filepath.EvalSymlinks(bootDir)
	if err != nil {
		return "", "", fmt.Errorf("resolve boot dir %s: %w", bootDir, err)
	}

	verifyInsideBoot := func(candidate string) (string, error) {
		resolved, err := filepath.EvalSymlinks(candidate)
		if err != nil {
			return "", err
		}
		rel, err := filepath.Rel(bootReal, resolved)
		if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
			return "", fmt.Errorf("resolved boot path %q escapes %q", resolved, bootReal)
		}
		info, err := os.Stat(resolved)
		if err != nil || info.IsDir() {
			return "", fmt.Errorf("invalid boot file %q", resolved)
		}
		return resolved, nil
	}

	// 1. Prefer canonical /boot/vmlinuz + /boot/initrd.img when both resolve inside /boot.
	kCand := filepath.Join(bootDir, "vmlinuz")
	iCand := filepath.Join(bootDir, "initrd.img")
	if kReal, kErr := verifyInsideBoot(kCand); kErr == nil {
		if iReal, iErr := verifyInsideBoot(iCand); iErr == nil {
			return kReal, iReal, nil
		}
	}

	// 2. Fall back to highest versioned /boot/vmlinuz-* and matching initrd.img-* / initramfs-*.
	matches, _ := filepath.Glob(filepath.Join(bootDir, "vmlinuz-*"))
	sort.Slice(matches, func(i, j int) bool {
		return compareNaturalVersion(filepath.Base(matches[i]), filepath.Base(matches[j])) < 0
	})
	for i := len(matches) - 1; i >= 0; i-- {
		kMatch := matches[i]
		if strings.HasSuffix(kMatch, ".bak") || strings.HasSuffix(kMatch, ".old") {
			continue
		}
		kReal, kErr := verifyInsideBoot(kMatch)
		if kErr != nil {
			continue
		}
		verSuffix := strings.TrimPrefix(filepath.Base(kMatch), "vmlinuz-")
		for _, initName := range []string{
			"initrd.img-" + verSuffix,
			"initramfs-" + verSuffix + ".img",
			"initramfs-" + verSuffix,
		} {
			if iReal, iErr := verifyInsideBoot(filepath.Join(bootDir, initName)); iErr == nil {
				return kReal, iReal, nil
			}
		}
	}

	return "", "", fmt.Errorf("no valid vmlinuz + initrd pair found under %s", bootDir)
}

func splitNaturalRuns(s string) []string {
	if s == "" {
		return nil
	}
	isDigit := func(b byte) bool { return b >= '0' && b <= '9' }
	var runs []string
	start := 0
	curDigit := isDigit(s[0])
	for i := 1; i < len(s); i++ {
		if isDigit(s[i]) != curDigit {
			runs = append(runs, s[start:i])
			start = i
			curDigit = !curDigit
		}
	}
	runs = append(runs, s[start:])
	return runs
}

func compareNaturalVersion(a, b string) int {
	ra := splitNaturalRuns(a)
	rb := splitNaturalRuns(b)
	n := len(ra)
	if len(rb) < n {
		n = len(rb)
	}
	isNum := func(s string) bool { return len(s) > 0 && s[0] >= '0' && s[0] <= '9' }
	for i := 0; i < n; i++ {
		xa, xb := ra[i], rb[i]
		if isNum(xa) && isNum(xb) {
			ta := strings.TrimLeft(xa, "0")
			tb := strings.TrimLeft(xb, "0")
			if len(ta) != len(tb) {
				if len(ta) < len(tb) {
					return -1
				}
				return 1
			}
			if ta != tb {
				if ta < tb {
					return -1
				}
				return 1
			}
			continue
		}
		if xa != xb {
			if xa < xb {
				return -1
			}
			return 1
		}
	}
	if len(ra) != len(rb) {
		if len(ra) < len(rb) {
			return -1
		}
		return 1
	}
	return strings.Compare(a, b)
}

// StageForReboot stages the target kernel, initrd, and cmdline via kexec_file_load(2).
func (km *KexecManager) StageForReboot(targetSlot string) (*KexecStageResult, error) {
	if _, err := os.Stat(km.sysKexecLoadedPath); err != nil {
		return nil, fmt.Errorf("kexec_file_load not supported by running kernel (%s missing)", km.sysKexecLoadedPath)
	}

	rawCmdline, err := os.ReadFile(km.procCmdlinePath)
	if err != nil {
		return nil, fmt.Errorf("read running cmdline %s: %w", km.procCmdlinePath, err)
	}
	runningCmdline := strings.TrimSpace(string(rawCmdline))

	mode := "rolling"
	activeRoot := ""
	activeSlot := ""
	if km.watchdog != nil {
		st := km.watchdog.GetStatus()
		if st.InstallMode != "" {
			mode = st.InstallMode
		}
		activeRoot = st.ActiveRootDevice
		activeSlot = st.ActiveSlot
	}

	switch mode {
	case "zbm":
		return km.stageZBM(runningCmdline, activeRoot)
	case "ab":
		runningSlot, ok := detectRunningSlotFromCmdline(km.procCmdlinePath)
		if !ok {
			runningSlot = activeSlot
		}
		return km.stageAB(runningCmdline, targetSlot, runningSlot, activeSlot)
	case "btrfs":
		return km.stageBtrfs(runningCmdline)
	case "rolling", "host":
		return km.stageFromRoot(km.rootDir, mode, activeRoot, runningCmdline, "", nil)
	default:
		return nil, fmt.Errorf("unsupported install mode %q for kexec", mode)
	}
}

func (km *KexecManager) stageBtrfs(runningCmdline string) (*KexecStageResult, error) {
	devPath := resolveLabelDevice("axon_btrfs")
	mntDir, err := os.MkdirTemp(km.mountDirBase, "axonwall-kexec-btrfs.")
	if err != nil {
		return nil, fmt.Errorf("create temp btrfs mountpoint: %w", err)
	}
	_ = os.Chmod(mntDir, 0o700)

	mounted := false
	defer func() {
		if mounted {
			if out, uerr := km.runCmd("umount", mntDir); uerr != nil {
				log.Printf("[Kexec] Warning: failed to unmount %s: %v (%s)", mntDir, uerr, strings.TrimSpace(string(out)))
				return
			}
		}
		_ = os.Remove(mntDir)
	}()

	if out, err := km.runCmd("mount", "-t", "btrfs", "-o", "ro,subvol=@", devPath, mntDir); err != nil {
		return nil, fmt.Errorf("mount target btrfs @ (%s) ro: %w (%s)", devPath, err, strings.TrimSpace(string(out)))
	}
	mounted = true

	return km.stageFromRoot(mntDir, "btrfs", "", runningCmdline, "btrfs", nil)
}

func (km *KexecManager) stageZBM(runningCmdline, runningBE string) (*KexecStageResult, error) {
	bootfsOut, err := km.runCmd("zpool", "get", "-H", "-o", "value", "bootfs", "zroot")
	if err != nil {
		return nil, fmt.Errorf("query zpool bootfs: %w (%s)", err, strings.TrimSpace(string(bootfsOut)))
	}
	targetBE := strings.TrimSpace(string(bootfsOut))
	if !zbmDatasetRe.MatchString(targetBE) {
		return nil, fmt.Errorf("unexpected zpool bootfs value %q", targetBE)
	}

	readZfsProp := func(prop string) string {
		out, err := km.runCmd("zfs", "get", "-H", "-o", "value", prop, "zroot/ROOT")
		if err != nil {
			return ""
		}
		v := strings.TrimSpace(string(out))
		if v == "-" {
			return ""
		}
		return v
	}

	activeBE := readZfsProp("org.axonwall:active_be")
	fallbackBE := readZfsProp("org.axonwall:fallback_be")
	bootCount, _ := strconv.Atoi(readZfsProp("org.axonwall:bootcount"))
	bootLimit, _ := strconv.Atoi(readZfsProp("org.axonwall:bootlimit"))
	if bootLimit <= 0 {
		bootLimit = 3
	}

	switchingArmed := activeBE != "" && fallbackBE != "" && activeBE != fallbackBE
	if switchingArmed && bootCount >= bootLimit {
		return nil, fmt.Errorf("bootcount %d >= bootlimit %d for %s; use cold reboot so ZFSBootMenu triggers automatic rollback", bootCount, bootLimit, activeBE)
	}

	var bumpBootcount func() error
	if switchingArmed {
		bumpBootcount = func() error {
			out, err := km.runCmd("zfs", "set", fmt.Sprintf("org.axonwall:bootcount=%d", bootCount+1), "zroot/ROOT")
			if err != nil {
				return fmt.Errorf("increment org.axonwall:bootcount: %w (%s)", err, strings.TrimSpace(string(out)))
			}
			return nil
		}
	}

	sameBE := runningBE != "" && targetBE == runningBE
	if sameBE {
		return km.stageFromRoot(km.rootDir, "zbm", targetBE, runningCmdline, targetBE, bumpBootcount)
	}

	mntDir, err := os.MkdirTemp(km.mountDirBase, "axonwall-kexec-be.")
	if err != nil {
		return nil, fmt.Errorf("create temp ZFS mountpoint: %w", err)
	}
	_ = os.Chmod(mntDir, 0o700)

	mounted := false
	defer func() {
		if mounted {
			if out, uerr := km.runCmd("umount", mntDir); uerr != nil {
				log.Printf("[Kexec] Warning: failed to unmount %s: %v (%s)", mntDir, uerr, strings.TrimSpace(string(out)))
				return
			}
		}
		_ = os.Remove(mntDir)
	}()

	if out, err := km.runCmd("mount", "-t", "zfs", "-o", "ro,zfsutil", targetBE, mntDir); err != nil {
		return nil, fmt.Errorf("mount target ZFS BE %s ro: %w (%s)", targetBE, err, strings.TrimSpace(string(out)))
	}
	mounted = true

	return km.stageFromRoot(mntDir, "zbm", targetBE, runningCmdline, targetBE, bumpBootcount)
}

func (km *KexecManager) stageAB(runningCmdline, requestedSlot, runningSlot, statusActiveSlot string) (*KexecStageResult, error) {
	if runningSlot == "" {
		if detected, ok := detectRunningSlotFromCmdline(km.procCmdlinePath); ok {
			runningSlot = detected
		} else {
			runningSlot = statusActiveSlot
		}
	}
	grubEnv := km.readGrubEnvMap()
	target := strings.ToUpper(strings.TrimSpace(requestedSlot))
	if target != "A" && target != "B" {
		target = strings.ToUpper(strings.TrimSpace(grubEnv["active_slot"]))
	}
	if target != "A" && target != "B" {
		target = strings.ToUpper(strings.TrimSpace(statusActiveSlot))
	}
	if target != "A" && target != "B" {
		target = runningSlot
	}
	if target != "A" && target != "B" {
		return nil, fmt.Errorf("unable to determine target A/B slot")
	}

	bootCount, _ := strconv.Atoi(grubEnv["bootcount"])
	bootLimit, _ := strconv.Atoi(grubEnv["bootlimit"])
	if bootLimit <= 0 {
		bootLimit = 3
	}
	switching := runningSlot != "" && target != runningSlot
	if switching && bootCount >= bootLimit {
		return nil, fmt.Errorf("slot %s bootcount %d >= bootlimit %d; use cold reboot for GRUB fallback", target, bootCount, bootLimit)
	}

	var bumpBootcount func() error
	if switching && (km.setGrubBootCount != nil || (km.watchdog != nil && km.watchdog.grubenvPath != "")) {
		bumpBootcount = func() error {
			if km.setGrubBootCount != nil {
				if err := km.setGrubBootCount(bootCount + 1); err != nil {
					return fmt.Errorf("increment grubenv bootcount: %w", err)
				}
				return nil
			}
			if err := km.watchdog.SetGrubBootCount(bootCount + 1); err != nil {
				return fmt.Errorf("increment grubenv bootcount: %w", err)
			}
			return nil
		}
	}

	if runningSlot != "" && target == runningSlot {
		return km.stageFromRoot(km.rootDir, "ab", target, runningCmdline, "Slot "+target, bumpBootcount)
	}

	devPath := resolveLabelDevice("axon_root_" + strings.ToLower(target))
	mntDir, err := os.MkdirTemp(km.mountDirBase, "axonwall-kexec-slot.")
	if err != nil {
		return nil, fmt.Errorf("create temp slot mountpoint: %w", err)
	}
	_ = os.Chmod(mntDir, 0o700)

	mounted := false
	defer func() {
		if mounted {
			if out, uerr := km.runCmd("umount", mntDir); uerr != nil {
				log.Printf("[Kexec] Warning: failed to unmount %s: %v (%s)", mntDir, uerr, strings.TrimSpace(string(out)))
				return
			}
		}
		_ = os.Remove(mntDir)
	}()

	if out, err := km.runCmd("mount", "-o", "ro", devPath, mntDir); err != nil {
		return nil, fmt.Errorf("mount target partition %s (%s) ro: %w (%s)", target, devPath, err, strings.TrimSpace(string(out)))
	}
	mounted = true

	return km.stageFromRoot(mntDir, "ab", target, runningCmdline, "Slot "+target, bumpBootcount)
}

func (km *KexecManager) readGrubEnvMap() map[string]string {
	res := make(map[string]string)
	if km.watchdog == nil || km.watchdog.grubenvPath == "" {
		return res
	}
	if out, err := km.runCmd("grub-editenv", km.watchdog.grubenvPath, "list"); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			if k, v, ok := strings.Cut(line, "="); ok {
				res[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		}
		return res
	}
	return km.watchdog.ReadGrubEnv()
}

func (km *KexecManager) stageFromRoot(
	stageRoot, installMode, cmdTarget, runningCmdline, displayTarget string,
	afterLoad func() error,
) (*KexecStageResult, error) {
	kernelPath, initrdPath, err := ResolveKernelAndInitrd(stageRoot)
	if err != nil {
		return nil, err
	}

	cmdline, err := BuildTargetCmdline(installMode, runningCmdline, cmdTarget, filepath.Base(kernelPath))
	if err != nil {
		return nil, err
	}

	kf, err := os.OpenFile(kernelPath, os.O_RDONLY, 0)
	if err != nil {
		return nil, fmt.Errorf("open target kernel %s: %w", kernelPath, err)
	}
	defer kf.Close()

	inf, err := os.OpenFile(initrdPath, os.O_RDONLY, 0)
	if err != nil {
		return nil, fmt.Errorf("open target initrd %s: %w", initrdPath, err)
	}
	defer inf.Close()

	if err := km.kexecFileLoad(int(kf.Fd()), int(inf.Fd()), cmdline, 0); err != nil {
		return nil, fmt.Errorf("kexec_file_load(%s) failed: %w", filepath.Base(kernelPath), err)
	}

	if afterLoad != nil {
		if err := afterLoad(); err != nil {
			_ = km.Unload()
			return nil, err
		}
	}

	if displayTarget == "" {
		displayTarget = installMode
	}

	return &KexecStageResult{
		Target:      displayTarget,
		InstallMode: installMode,
		KernelPath:  kernelPath,
		InitrdPath:  initrdPath,
		Cmdline:     cmdline,
	}, nil
}

// Unload clears any currently staged kexec kernel from memory.
func (km *KexecManager) Unload() error {
	return km.kexecFileLoad(0, 0, "", kexecFileUnload)
}
