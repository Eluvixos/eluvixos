package engine

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"

	"github.com/axonwall/axonwall/apps/axonwalld/ebpf"
)

const (
	AllowFlagBpfLoad   uint8 = 1 << 0
	AllowFlagAfAlgAead uint8 = 1 << 1
	// Hunt S3-5: exemption applies regardless of uid. Granted
	// only to axonwalld's own executable (which may run non-root
	// with capabilities); every other allowlisted binary must be
	// invoked by uid 0, so an unprivileged user running a
	// world-executable tc/bpftool inherits nothing.
	AllowFlagAnyUid uint8 = 1 << 2

	HookIDSocketBindAead    uint32 = 1
	HookIDBpfProgLoad       uint32 = 2
	HookIDUringSqpoll       uint32 = 3
	HookIDBpfTokenDelegated uint32 = 4
	HookIDBpfTokenBlocked   uint32 = 5
	HookIDBpfLsmDegraded    uint32 = 6

	PolicyIdxEnforceBpfLoad     uint32 = 0
	PolicyIdxEnforceUringSqpoll uint32 = 1
	PolicyIdxEnforceCopyfail    uint32 = 2
	PolicyIdxAllowBpfTokens     uint32 = 3
	PolicyIdxAuditBpfTokens     uint32 = 4
	PolicyIdxTokenSafeProgsLo   uint32 = 5
	PolicyIdxTokenSafeProgsHi   uint32 = 6
	// Hunt S3-3/S3-4: written last, after every other policy
	// value is verified in-kernel. Until it is set the C side
	// enforces fail-closed defaults (enforce on, tokens off,
	// default safe-prog mask), so a failed Put can no longer
	// silently leave enforcement audit-only, and an explicit
	// SafeTokenProgMask of 0 means "no delegated prog types"
	// instead of falling back to the full default mask.
	PolicyIdxConfigured uint32 = 7

	// DefaultSafeTokenProgMask matches DEFAULT_SAFE_TOKEN_PROG_MASK in lsm_guard.c
	// and kernelSafeBpfProgBits in bpf_token.go.
	DefaultSafeTokenProgMask uint64 = (1 << 1) | // socket_filter
		(1 << 3) | // sched_cls
		(1 << 4) | // sched_act
		(1 << 6) | // xdp
		(1 << 8) | // cgroup_skb
		(1 << 9) | // cgroup_sock
		(1 << 10) | // lwt_in
		(1 << 11) | // lwt_out
		(1 << 12) | // lwt_xmit
		(1 << 13) | // sock_ops
		(1 << 14) | // sk_skb
		(1 << 15) | // cgroup_device
		(1 << 17) | // sk_msg
		(1 << 18) | // cgroup_sock_addr
		(1 << 19) | // lwt_seg6local
		(1 << 21) | // sk_reuseport
		(1 << 22) | // flow_dissector
		(1 << 23) | // cgroup_sysctl
		(1 << 25) | // cgroup_sockopt
		(1 << 30) | // sk_lookup
		(1 << 32) // netfilter

	maxRecentLsmEvents = 256
)

type BpfLsmAllowlistEntry struct {
	Path  string `json:"path"`
	Dev   uint64 `json:"dev"`
	Ino   uint64 `json:"ino"`
	Flags uint8  `json:"flags"`
}

type BpfLsmDenialEvent struct {
	Timestamp      string `json:"timestamp"`
	PID            uint32 `json:"pid"`
	UID            uint32 `json:"uid"`
	HookID         uint32 `json:"hookId"`
	Hook           string `json:"hook"`
	Blocked        bool   `json:"blocked"`
	Dev            uint64 `json:"dev"`
	Ino            uint64 `json:"ino"`
	Comm           string `json:"comm"`
	Detail         string `json:"detail"`
	MitreTechnique string `json:"mitreTechnique"`
}

type LsmGuardPolicyConfig struct {
	EnforceBpfLoad        bool
	EnforceUringSqpoll    bool
	EnforceCopyfailAead   bool
	AllowDelegatedTokens  bool
	AuditDelegatedTokens  bool
	SafeTokenProgMask     uint64
	TrustedBpfLoaderPaths []string
	TrustedAfAlgPaths     []string
}

func DefaultLsmGuardPolicyConfig() LsmGuardPolicyConfig {
	return LsmGuardPolicyConfig{
		EnforceBpfLoad:      true,
		EnforceUringSqpoll:  true,
		EnforceCopyfailAead: true,
		// Audit 2026-12-14 (L-37): delegated BPF token creation is
		// opt-in only; enable explicitly where user-namespace BPF
		// delegation is required.
		AllowDelegatedTokens: false,
		AuditDelegatedTokens: true,
		SafeTokenProgMask:    DefaultSafeTokenProgMask,
		TrustedBpfLoaderPaths: []string{
			"/usr/sbin/bpftool",
			"/usr/bin/bpftool",
			"/usr/local/bin/bpftool",
			"/usr/sbin/axonwalld",
			"/usr/local/bin/axonwalld",
			"/usr/bin/axonwalld",
			"/usr/lib/systemd/systemd",
			"/lib/systemd/systemd",
			"/var/lib/rancher/k3s/data/current/bin/runc",
			"/var/lib/rancher/k3s/data/current/bin/containerd",
			"/var/lib/rancher/k3s/data/current/bin/containerd-shim-runc-v2",
			"/var/lib/axonwall/core-k3s/bin/k3s",
			"/usr/local/bin/k3s",
			"/usr/bin/runc",
			"/usr/sbin/runc",
			"/usr/bin/crun",
			"/usr/bin/lxc-start",
			"/usr/bin/lxc-execute",
			"/usr/sbin/tc",
			"/sbin/tc",
		},
		TrustedAfAlgPaths: []string{
			"/sbin/cryptsetup",
			"/usr/sbin/cryptsetup",
		},
	}
}

// KernelDevFromStat converts a userspace stat(2) st_dev value into the Linux
// kernel's internal super_block s_dev encoding: (major << 20) | minor.
func KernelDevFromStat(stDev uint64) uint64 {
	maj := unix.Major(stDev)
	min := unix.Minor(stDev)
	return (uint64(maj) << 20) | uint64(min)
}

// ResolveExecutableID resolves symlinks for path, stats the target file, and
// returns the primary (s_dev, i_ino) pair used by the BPF-LSM allowlist map.
func ResolveExecutableID(path string) (ebpf.LsmGuardLsmExeId, error) {
	resolved, fi, st, err := statResolvedExecutable(path)
	if err != nil {
		return ebpf.LsmGuardLsmExeId{}, err
	}
	_ = resolved
	_ = fi
	return ebpf.LsmGuardLsmExeId{
		Dev: KernelDevFromStat(uint64(st.Dev)),
		Ino: st.Ino,
	}, nil
}

// ResolveExecutableIDs resolves symlinks for path, stats the target file, and
// returns all kernel (s_dev, i_ino) pairs that can identify the executable in
// lsm_guard BPF hooks. On multi-subvolume Btrfs mounts, userspace stat(2) returns
// an anonymous per-subvolume st_dev (e.g. 0:28, 0:38) whereas the kernel hook
// reads inode->i_sb->s_dev (e.g. 0:26 from /proc/self/mountinfo), so both IDs
// are emitted when they differ.
func ResolveExecutableIDs(path string) ([]ebpf.LsmGuardLsmExeId, error) {
	resolved, _, st, err := statResolvedExecutable(path)
	if err != nil {
		return nil, err
	}
	statID := ebpf.LsmGuardLsmExeId{
		Dev: KernelDevFromStat(uint64(st.Dev)),
		Ino: st.Ino,
	}
	ids := []ebpf.LsmGuardLsmExeId{statID}
	if mountinfoRaw, mErr := os.ReadFile("/proc/self/mountinfo"); mErr == nil {
		if sbDev, ok := parseMountinfoSuperblockDev(string(mountinfoRaw), resolved); ok && sbDev != statID.Dev {
			ids = append(ids, ebpf.LsmGuardLsmExeId{
				Dev: sbDev,
				Ino: st.Ino,
			})
		}
	}
	return ids, nil
}

func statResolvedExecutable(path string) (string, os.FileInfo, *syscall.Stat_t, error) {
	if path == "" {
		return "", nil, nil, errors.New("empty executable path")
	}
	resolved := path
	if target, err := filepath.EvalSymlinks(path); err == nil && target != "" {
		resolved = target
	}
	fi, err := os.Stat(resolved)
	if err != nil {
		return "", nil, nil, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return "", nil, nil, fmt.Errorf("unable to extract syscall.Stat_t for %s", resolved)
	}
	return resolved, fi, st, nil
}

// validateTrustedExecutable reports whether path may be trusted as
// an allowlisted loader (Hunt S3-5): a regular, executable file
// owned by root or the daemon's own uid, not group/world-writable,
// in a parent directory with the same ownership/writability
// properties. Mere appearance at a trusted path (the old check was
// existence only) no longer earns the BPF_PROG_LOAD exemption.
func validateTrustedExecutable(path string) error {
	resolved, fi, st, err := statResolvedExecutable(path)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", resolved)
	}
	if fi.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("%s is not executable", resolved)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s is group/world-writable (mode %o)", resolved, fi.Mode().Perm())
	}
	if int(st.Uid) != 0 && int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%s is owned by uid %d, not root or the daemon", resolved, st.Uid)
	}
	parent := filepath.Dir(resolved)
	pfi, err := os.Stat(parent)
	if err != nil {
		return err
	}
	if pfi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("parent directory %s of %s is group/world-writable (mode %o)", parent, resolved, pfi.Mode().Perm())
	}
	if pst, ok := pfi.Sys().(*syscall.Stat_t); ok && pst != nil {
		if int(pst.Uid) != 0 && int(pst.Uid) != os.Geteuid() {
			return fmt.Errorf("parent directory %s of %s is owned by uid %d, not root or the daemon", parent, resolved, pst.Uid)
		}
	}
	return nil
}

func unescapeMountinfoPath(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// parseMountinfoSuperblockDev returns the kernel-encoded superblock s_dev
// ((major << 20) | minor) from /proc/self/mountinfo for the longest mountpoint
// prefix matching absPath.
func parseMountinfoSuperblockDev(mountinfoContent, absPath string) (uint64, bool) {
	cleanPath := filepath.Clean(absPath)
	if cleanPath == "" || !strings.HasPrefix(cleanPath, "/") {
		return 0, false
	}
	var bestLen int
	var bestDev uint64
	found := false
	for _, line := range strings.Split(mountinfoContent, "\n") {
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		mp := filepath.Clean(unescapeMountinfoPath(fields[4]))
		if mp == "" || !strings.HasPrefix(mp, "/") {
			continue
		}
		matched := false
		if mp == "/" {
			matched = true
		} else if cleanPath == mp || strings.HasPrefix(cleanPath, mp+"/") {
			matched = true
		}
		if !matched {
			continue
		}
		if len(mp) < bestLen {
			continue
		}
		parts := strings.SplitN(fields[2], ":", 2)
		if len(parts) != 2 {
			continue
		}
		maj, err1 := strconv.ParseUint(parts[0], 10, 32)
		min, err2 := strconv.ParseUint(parts[1], 10, 32)
		if err1 != nil || err2 != nil {
			continue
		}
		bestLen = len(mp)
		bestDev = (maj << 20) | min
		found = true
	}
	return bestDev, found
}

func cBytesToString(b []byte) string {
	if idx := bytes.IndexByte(b, 0); idx >= 0 {
		b = b[:idx]
	}
	return string(b)
}

func HookMetaFromID(hookID uint32) (hookName string, mitre string) {
	switch hookID {
	case HookIDSocketBindAead:
		return "lsm/socket_bind (AF_ALG AEAD / CVE-2026-31431)", "T1068"
	case HookIDBpfProgLoad:
		return "lsm/bpf (BPF_PROG_LOAD)", "T1014"
	case HookIDUringSqpoll:
		return "lsm/uring_sqpoll (IORING_SETUP_SQPOLL)", "T1014"
	case HookIDBpfTokenDelegated:
		return "lsm/bpf_token (BPF_TOKEN_CREATE UserNS Delegated)", "T1610"
	case HookIDBpfTokenBlocked:
		return "lsm/bpf_token (BPF_TOKEN Ring-0 Violation Denied)", "T1611"
	case HookIDBpfLsmDegraded:
		return "lsm/degraded (BPF-LSM Guard Load Failure)", "T1562.001"
	default:
		return "lsm/unknown", "T1014"
	}
}

// DecodeLsmEvent parses a 112-byte raw LsmGuardLsmEvent record from the BPF ring buffer.
func DecodeLsmEvent(raw []byte, ts time.Time) (BpfLsmDenialEvent, error) {
	if len(raw) < 112 {
		return BpfLsmDenialEvent{}, fmt.Errorf("short lsm_event record (%d bytes, need 112)", len(raw))
	}
	pid := binary.LittleEndian.Uint32(raw[0:4])
	uid := binary.LittleEndian.Uint32(raw[4:8])
	hookID := binary.LittleEndian.Uint32(raw[8:12])
	blocked := binary.LittleEndian.Uint32(raw[12:16]) != 0
	dev := binary.LittleEndian.Uint64(raw[16:24])
	ino := binary.LittleEndian.Uint64(raw[24:32])
	comm := cBytesToString(raw[32:48])
	detail := cBytesToString(raw[48:112])

	hookName, mitre := HookMetaFromID(hookID)
	return BpfLsmDenialEvent{
		Timestamp:      ts.UTC().Format(time.RFC3339),
		PID:            pid,
		UID:            uid,
		HookID:         hookID,
		Hook:           hookName,
		Blocked:        blocked,
		Dev:            dev,
		Ino:            ino,
		Comm:           comm,
		Detail:         detail,
		MitreTechnique: mitre,
	}, nil
}

type LsmGuardStatus struct {
	Attached        bool                   `json:"attached"`
	Degraded        bool                   `json:"degraded"`
	SecurityPosture string                 `json:"securityPosture"`
	LoadError       string                 `json:"loadError,omitempty"`
	DegradedSince   string                 `json:"degradedSince,omitempty"`
	AttachedHooks   []string               `json:"attachedHooks"`
	Allowlist       []BpfLsmAllowlistEntry `json:"allowlist"`
	Events          []BpfLsmDenialEvent    `json:"events"`
}

type LsmGuardManager struct {
	mu                  sync.RWMutex
	objsMu              sync.RWMutex
	objs                ebpf.LsmGuardObjects
	links               []link.Link
	rbReader            *ringbuf.Reader
	attached            bool
	attachedHooks       []string
	allowlisted         []BpfLsmAllowlistEntry
	events              []BpfLsmDenialEvent
	policyCfg           LsmGuardPolicyConfig
	stateDir            string
	degraded            bool
	loadError           string
	degradedSince       time.Time
	degradedEventLogged bool
	stopOnce            sync.Once
	doneChan            chan struct{}
	watchStopCh         chan struct{}
}

var (
	defaultLsmGuardMu  sync.RWMutex
	defaultLsmGuardMgr *LsmGuardManager
)

func NewLsmGuardManager() *LsmGuardManager {
	mgr := &LsmGuardManager{}
	defaultLsmGuardMu.Lock()
	defaultLsmGuardMgr = mgr
	defaultLsmGuardMu.Unlock()
	return mgr
}

func GetDefaultLsmGuardManager() *LsmGuardManager {
	defaultLsmGuardMu.RLock()
	defer defaultLsmGuardMu.RUnlock()
	return defaultLsmGuardMgr
}

func boolToUint32(v bool) uint32 {
	if v {
		return 1
	}
	return 0
}

// SetStateDir configures the directory where persistent BPF-LSM guard
// posture/alert status (lsm-guard-status.json) is written.
func (m *LsmGuardManager) SetStateDir(dir string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stateDir = strings.TrimSpace(dir)
}

func (m *LsmGuardManager) effectiveStateDirLocked() string {
	if m.stateDir != "" {
		return m.stateDir
	}
	return strings.TrimSpace(os.Getenv("AXONWALL_STATE_DIR"))
}

func (m *LsmGuardManager) buildStatusLocked() LsmGuardStatus {
	posture := "inactive"
	if m.degraded {
		posture = "degraded"
	} else if m.attached {
		posture = "enforcing"
	}
	hooksCopy := append([]string(nil), m.attachedHooks...)
	if hooksCopy == nil {
		hooksCopy = []string{}
	}
	allowCopy := append([]BpfLsmAllowlistEntry(nil), m.allowlisted...)
	if allowCopy == nil {
		allowCopy = []BpfLsmAllowlistEntry{}
	}
	eventsCopy := append([]BpfLsmDenialEvent(nil), m.events...)
	if eventsCopy == nil {
		eventsCopy = []BpfLsmDenialEvent{}
	}
	since := ""
	if !m.degradedSince.IsZero() {
		since = m.degradedSince.UTC().Format(time.RFC3339)
	}
	return LsmGuardStatus{
		Attached:        m.attached,
		Degraded:        m.degraded,
		SecurityPosture: posture,
		LoadError:       m.loadError,
		DegradedSince:   since,
		AttachedHooks:   hooksCopy,
		Allowlist:       allowCopy,
		Events:          eventsCopy,
	}
}

func (m *LsmGuardManager) persistStatusLocked() {
	dir := m.effectiveStateDirLocked()
	if dir == "" {
		return
	}
	if err := os.MkdirAll(dir, 0750); err != nil {
		log.Printf("[BPF-LSM] Warning: unable to create state dir %s for LSM status: %v", dir, err)
		return
	}
	st := m.buildStatusLocked()
	payload, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return
	}
	target := filepath.Join(dir, "lsm-guard-status.json")
	tmp, err := os.CreateTemp(dir, ".lsm-guard-status-*.tmp")
	if err != nil {
		log.Printf("[BPF-LSM] Warning: unable to stage %s: %v", target, err)
		return
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(append(payload, '\n')); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return
	}
	_ = os.Chmod(tmpPath, 0640)
	if err := os.Rename(tmpPath, target); err != nil {
		_ = os.Remove(tmpPath)
		log.Printf("[BPF-LSM] Warning: unable to persist %s: %v", target, err)
	}
}

func (m *LsmGuardManager) recordDegradedLocked(err error, stillAttached bool) {
	msg := "BPF-LSM guard failed to load"
	if err != nil && strings.TrimSpace(err.Error()) != "" {
		msg = err.Error()
	}
	now := time.Now().UTC()
	prevMsg := m.loadError
	m.degraded = true
	m.attached = stillAttached
	m.loadError = msg
	if m.degradedSince.IsZero() {
		m.degradedSince = now
	}
	if !m.degradedEventLogged || prevMsg != msg {
		hookName, mitre := HookMetaFromID(HookIDBpfLsmDegraded)
		ev := BpfLsmDenialEvent{
			Timestamp:      now.Format(time.RFC3339),
			PID:            uint32(os.Getpid()),
			UID:            uint32(os.Getuid()),
			HookID:         HookIDBpfLsmDegraded,
			Hook:           hookName,
			Blocked:        false,
			Comm:           "axonwalld",
			Detail:         msg,
			MitreTechnique: mitre,
		}
		if len(m.events) >= maxRecentLsmEvents {
			m.events = append(m.events[1:], ev)
		} else {
			m.events = append(m.events, ev)
		}
		m.degradedEventLogged = true
	}
	m.persistStatusLocked()
}

// RecordDegradedState marks the BPF-LSM guard as degraded (recording an alert
// event and persisting lsm-guard-status.json when a state directory is set).
func (m *LsmGuardManager) RecordDegradedState(err error) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.recordDegradedLocked(err, m.attached)
}

// DegradedStatus reports whether BPF-LSM loading/attachment failed or degraded.
func (m *LsmGuardManager) DegradedStatus() (degraded bool, loadError string, degradedSince time.Time) {
	if m == nil {
		return false, "", time.Time{}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.degraded, m.loadError, m.degradedSince
}

// Status returns a full snapshot including attachment and degraded-security posture.
func (m *LsmGuardManager) Status() LsmGuardStatus {
	if m == nil {
		return LsmGuardStatus{
			SecurityPosture: "inactive",
			AttachedHooks:   []string{},
			Allowlist:       []BpfLsmAllowlistEntry{},
			Events:          []BpfLsmDenialEvent{},
		}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.buildStatusLocked()
}

func (m *LsmGuardManager) Start(cfg LsmGuardPolicyConfig) error {
	posture := InspectKernelPosture()
	if !posture.BpfLsmActive {
		err := fmt.Errorf("bpf LSM is not active in /sys/kernel/security/lsm (%v)", posture.ActiveLsms)
		log.Printf("[BPF-LSM] ALERT [DEGRADED SECURITY]: %v; live LSM trampoline attachment unavailable.", err)
		m.mu.Lock()
		m.recordDegradedLocked(err, false)
		m.mu.Unlock()
		return err
	}

	spec, err := ebpf.LoadLsmGuard()
	if err != nil {
		loadErr := fmt.Errorf("loading LsmGuard CollectionSpec: %w", err)
		m.mu.Lock()
		m.recordDegradedLocked(loadErr, false)
		m.mu.Unlock()
		return loadErr
	}

	// Graceful CO-RE compatibility with pre-6.9 kernels: only load BPF_TOKEN LSM
	// hooks when the running kernel BTF exposes bpf_lsm_bpf_token_create / cmd.
	tokenCaps := ProbeBpfTokenCapabilities()
	if !tokenCaps.BtfHasLsmTokenCreate {
		delete(spec.Programs, ebpf.LsmGuardProgGuardBpfTokenCreate)
	}
	if !tokenCaps.BtfHasLsmTokenCmd {
		delete(spec.Programs, ebpf.LsmGuardProgAuditBpfTokenCmd)
	}

	m.objsMu.Lock()
	if err := spec.LoadAndAssign(&m.objs, nil); err != nil {
		m.objsMu.Unlock()
		assignErr := fmt.Errorf("loading LsmGuard eBPF objects: %w", err)
		m.mu.Lock()
		m.recordDegradedLocked(assignErr, false)
		m.mu.Unlock()
		return assignErr
	}

	// 1. Configure enforcement policy array before attaching hooks.
	// Hunt S3-3: every Put is checked and read back; any failure
	// aborts Start before hooks attach. The old code ignored Put
	// errors, and because the ARRAY map zero-initializes, a failed
	// write left enforce_* = 0 (audit-only) while status reported
	// attached/not-degraded. PolicyIdxConfigured is written last:
	// until then the C side enforces fail-closed defaults.
	safeProgMask := cfg.SafeTokenProgMask & DefaultSafeTokenProgMask
	policies := map[uint32]uint32{
		PolicyIdxEnforceBpfLoad:     boolToUint32(cfg.EnforceBpfLoad),
		PolicyIdxEnforceUringSqpoll: boolToUint32(cfg.EnforceUringSqpoll),
		PolicyIdxEnforceCopyfail:    boolToUint32(cfg.EnforceCopyfailAead),
		PolicyIdxAllowBpfTokens:     boolToUint32(cfg.AllowDelegatedTokens),
		PolicyIdxAuditBpfTokens:     boolToUint32(cfg.AuditDelegatedTokens),
		PolicyIdxTokenSafeProgsLo:   uint32(safeProgMask & 0xffffffff),
		PolicyIdxTokenSafeProgsHi:   uint32(safeProgMask >> 32),
	}
	failStart := func(err error) error {
		_ = m.objs.Close()
		m.objs = ebpf.LsmGuardObjects{}
		m.objsMu.Unlock()
		m.mu.Lock()
		m.recordDegradedLocked(err, false)
		m.mu.Unlock()
		return err
	}
	if m.objs.PolicyConfig == nil || m.objs.Allowlist == nil {
		return failStart(errors.New("BPF-LSM policy/allowlist maps are not loaded; refusing to attach hooks without enforcement policy"))
	}
	for idx, val := range policies {
		if err := m.objs.PolicyConfig.Put(idx, val); err != nil {
			return failStart(fmt.Errorf("writing BPF-LSM policy %d: %w", idx, err))
		}
		var got uint32
		if err := m.objs.PolicyConfig.Lookup(idx, &got); err != nil {
			return failStart(fmt.Errorf("reading back BPF-LSM policy %d: %w", idx, err))
		}
		if got != val {
			return failStart(fmt.Errorf("BPF-LSM policy %d readback mismatch: wrote %d, read %d", idx, val, got))
		}
	}

	// 2. Populate unspoofable (s_dev, i_ino) allowlist before attaching hooks.
	// A failed allowlist Put is fatal too: attaching with a partial
	// allowlist would deny legitimate loaders unpredictably, and
	// the old nil-map path silently reported success.
	var allowlistErr error
	allowEntries := populateLsmAllowlist(cfg, func(id ebpf.LsmGuardLsmExeId, flags uint8) error {
		if err := m.objs.Allowlist.Put(id, flags); err != nil {
			allowlistErr = err
			return err
		}
		return nil
	})
	if allowlistErr != nil {
		return failStart(fmt.Errorf("populating BPF-LSM allowlist: %w", allowlistErr))
	}
	if err := m.objs.PolicyConfig.Put(PolicyIdxConfigured, uint32(1)); err != nil {
		return failStart(fmt.Errorf("marking BPF-LSM policy configured: %w", err))
	}

	// 3. Attach BPF-LSM hooks (3 universal + 2 Linux 6.9+ BPF_TOKEN hooks)
	type hookSpec struct {
		name    string
		enabled bool
		fn      func() (link.Link, error)
	}
	hookSpecs := []hookSpec{
		{
			name:    "lsm/socket_bind",
			enabled: m.objs.CopyfailGuard != nil,
			fn: func() (link.Link, error) {
				return link.AttachLSM(link.LSMOptions{Program: m.objs.CopyfailGuard})
			},
		},
		{
			name:    "lsm/bpf",
			enabled: m.objs.RestrictBpfLoad != nil,
			fn: func() (link.Link, error) {
				return link.AttachLSM(link.LSMOptions{Program: m.objs.RestrictBpfLoad})
			},
		},
		{
			name:    "lsm/uring_sqpoll",
			enabled: m.objs.BlockUringSqpoll != nil,
			fn: func() (link.Link, error) {
				return link.AttachLSM(link.LSMOptions{Program: m.objs.BlockUringSqpoll})
			},
		},
		{
			name:    "lsm/bpf_token_create",
			enabled: m.objs.GuardBpfTokenCreate != nil,
			fn: func() (link.Link, error) {
				return link.AttachLSM(link.LSMOptions{Program: m.objs.GuardBpfTokenCreate})
			},
		},
		{
			name:    "lsm/bpf_token_cmd",
			enabled: m.objs.AuditBpfTokenCmd != nil,
			fn: func() (link.Link, error) {
				return link.AttachLSM(link.LSMOptions{Program: m.objs.AuditBpfTokenCmd})
			},
		},
	}

	var attachedHooks []string
	var hookErrs []string
	for _, hs := range hookSpecs {
		if !hs.enabled {
			continue
		}
		l, err := hs.fn()
		if err != nil {
			log.Printf("[BPF-LSM] Warning: could not attach %s: %v", hs.name, err)
			hookErrs = append(hookErrs, fmt.Sprintf("%s: %v", hs.name, err))
			continue
		}
		m.links = append(m.links, l)
		attachedHooks = append(attachedHooks, hs.name)
	}

	if len(attachedHooks) == 0 {
		_ = m.objs.Close()
		m.objs = ebpf.LsmGuardObjects{}
		m.objsMu.Unlock()
		attachErr := errors.New("no BPF-LSM hooks could be attached")
		if len(hookErrs) > 0 {
			attachErr = fmt.Errorf("no BPF-LSM hooks could be attached (%s)", strings.Join(hookErrs, "; "))
		}
		m.mu.Lock()
		m.recordDegradedLocked(attachErr, false)
		m.mu.Unlock()
		return attachErr
	}

	rb, err := ringbuf.NewReader(m.objs.Events)
	if err != nil {
		for _, l := range m.links {
			_ = l.Close()
		}
		m.links = nil
		_ = m.objs.Close()
		m.objs = ebpf.LsmGuardObjects{}
		m.objsMu.Unlock()
		rbErr := fmt.Errorf("opening BPF-LSM ringbuf reader: %w", err)
		m.mu.Lock()
		m.recordDegradedLocked(rbErr, false)
		m.mu.Unlock()
		return rbErr
	}
	doneCh := make(chan struct{})
	watchStopCh := make(chan struct{})
	m.rbReader = rb
	m.doneChan = doneCh
	m.watchStopCh = watchStopCh
	m.objsMu.Unlock()

	m.mu.Lock()
	m.attached = true
	m.policyCfg = cfg
	m.attachedHooks = attachedHooks
	m.allowlisted = allowEntries
	if len(hookErrs) > 0 {
		m.recordDegradedLocked(fmt.Errorf("partial BPF-LSM hook attach failure: %s", strings.Join(hookErrs, "; ")), true)
	} else {
		m.degraded = false
		m.loadError = ""
		m.degradedSince = time.Time{}
		m.degradedEventLogged = false
		m.persistStatusLocked()
	}
	m.mu.Unlock()

	log.Printf("[BPF-LSM] Attached %d in-kernel LSM guards (%v) with %d allowlisted (dev,ino) executables",
		len(attachedHooks), attachedHooks, len(allowEntries))

	go m.pollEvents(rb, doneCh)
	go m.watchTrustedAllowlist(watchStopCh)
	if len(hookErrs) > 0 {
		// Hunt S3-3: partial attach is not success. The hooks
		// that did attach stay up (fail-closed for those
		// surfaces) and degraded state is recorded above, but
		// the caller must see the failure.
		return fmt.Errorf("partial BPF-LSM hook attach failure: %s", strings.Join(hookErrs, "; "))
	}
	return nil
}

// SetBpfTokenPolicy updates live BPF-LSM BPF_TOKEN_CREATE policy flags in-kernel without detaching hooks.
// Hunt S3-3: write failures are returned (and recorded degraded) —
// disabling delegated tokens must never silently fail.
func (m *LsmGuardManager) SetBpfTokenPolicy(allowDelegated bool, auditDelegated bool) error {
	if m == nil {
		return errors.New("BPF-LSM guard manager is nil")
	}
	m.objsMu.RLock()
	defer m.objsMu.RUnlock()
	if m.objs.PolicyConfig == nil {
		return errors.New("BPF-LSM policy map is not loaded")
	}
	for idx, val := range map[uint32]uint32{
		PolicyIdxAllowBpfTokens: boolToUint32(allowDelegated),
		PolicyIdxAuditBpfTokens: boolToUint32(auditDelegated),
	} {
		if err := m.objs.PolicyConfig.Put(idx, val); err != nil {
			m.mu.Lock()
			m.recordDegradedLocked(fmt.Errorf("updating BPF token policy %d: %w", idx, err), m.attached)
			m.mu.Unlock()
			return fmt.Errorf("updating BPF token policy %d: %w", idx, err)
		}
		var got uint32
		if err := m.objs.PolicyConfig.Lookup(idx, &got); err != nil || got != val {
			err := fmt.Errorf("BPF token policy %d readback mismatch: wrote %d, read %d (err=%v)", idx, val, got, err)
			m.mu.Lock()
			m.recordDegradedLocked(err, m.attached)
			m.mu.Unlock()
			return err
		}
	}
	return nil
}

const defaultK3sRuncDataGlob = "/var/lib/rancher/k3s/data/*/bin/runc"
const defaultK3sContainerdDataGlob = "/var/lib/rancher/k3s/data/*/bin/containerd"

func discoverDynamicBpfLoaderPaths(basePaths []string, k3sDataGlob string) []string {
	seen := make(map[string]struct{}, len(basePaths)+4)
	out := make([]string, 0, len(basePaths)+4)
	appendUnique := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		if _, ok := seen[p]; ok {
			return
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	for _, p := range basePaths {
		appendUnique(p)
	}
	for _, globPat := range []string{k3sDataGlob, defaultK3sContainerdDataGlob} {
		if strings.TrimSpace(globPat) != "" {
			if matches, err := filepath.Glob(globPat); err == nil {
				for _, match := range matches {
					appendUnique(match)
				}
			}
		}
	}
	return out
}

func populateLsmAllowlist(cfg LsmGuardPolicyConfig, putFn func(ebpf.LsmGuardLsmExeId, uint8) error) []BpfLsmAllowlistEntry {
	flagByID := make(map[ebpf.LsmGuardLsmExeId]uint8)
	pathByID := make(map[ebpf.LsmGuardLsmExeId]string)

	addPathFlag := func(p string, flag uint8) {
		// Hunt S3-5: existence at a trusted path is not trust.
		if err := validateTrustedExecutable(p); err != nil {
			if _, statErr := os.Stat(p); statErr == nil {
				log.Printf("[BPF-LSM] Warning: refusing to allowlist untrusted executable %s: %v", p, err)
			}
			return
		}
		ids, err := ResolveExecutableIDs(p)
		if err != nil {
			return
		}
		for _, id := range ids {
			flagByID[id] |= flag
			if _, exists := pathByID[id]; !exists {
				pathByID[id] = p
			}
		}
	}

	if selfExe, err := os.Executable(); err == nil && selfExe != "" {
		// The daemon itself may run non-root with capabilities;
		// it is the only any-uid exemption (Hunt S3-5).
		addPathFlag(selfExe, AllowFlagBpfLoad|AllowFlagAnyUid)
	}
	for _, p := range discoverDynamicBpfLoaderPaths(cfg.TrustedBpfLoaderPaths, defaultK3sRuncDataGlob) {
		addPathFlag(p, AllowFlagBpfLoad)
	}
	for _, p := range cfg.TrustedAfAlgPaths {
		addPathFlag(p, AllowFlagAfAlgAead)
	}

	allowEntries := make([]BpfLsmAllowlistEntry, 0, len(flagByID))
	for id, flags := range flagByID {
		if putFn != nil {
			if err := putFn(id, flags); err != nil {
				log.Printf("[BPF-LSM] Warning: failed to allowlist %s (dev=%d ino=%d): %v", pathByID[id], id.Dev, id.Ino, err)
				continue
			}
		}
		allowEntries = append(allowEntries, BpfLsmAllowlistEntry{
			Path:  pathByID[id],
			Dev:   id.Dev,
			Ino:   id.Ino,
			Flags: flags,
		})
	}
	return allowEntries
}

// trustedAllowlistPaths returns every path whose (dev,ino) belongs in the
// allowlist: configured BPF loaders, dynamically discovered K3s data-dir
// binaries, and AF_ALG paths, each paired with its required flag.
func trustedAllowlistPaths(cfg LsmGuardPolicyConfig) []struct {
	path string
	flag uint8
} {
	seen := make(map[string]uint8)
	var out []struct {
		path string
		flag uint8
	}
	add := func(p string, flag uint8) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		if prev, ok := seen[p]; ok {
			if prev&flag == flag {
				return
			}
			seen[p] = prev | flag
			for i := range out {
				if out[i].path == p {
					out[i].flag |= flag
				}
			}
			return
		}
		seen[p] = flag
		out = append(out, struct {
			path string
			flag uint8
		}{p, flag})
	}
	for _, p := range discoverDynamicBpfLoaderPaths(cfg.TrustedBpfLoaderPaths, defaultK3sRuncDataGlob) {
		add(p, AllowFlagBpfLoad)
	}
	for _, p := range cfg.TrustedAfAlgPaths {
		add(p, AllowFlagAfAlgAead)
	}
	return out
}

// missingTrustedAllowlistPaths returns trusted paths that currently exist on
// disk but whose resolved (dev,ino) IDs are not fully covered (with the
// required flag) by allowlisted. This catches binaries installed or replaced
// after daemon start — e.g. Docker's /usr/bin/runc installed for a Kasm
// agent — which populate-at-start alone would deny until axonwalld restart.
// Paths that do not exist yet are skipped; they are picked up once they appear.
func missingTrustedAllowlistPaths(cfg LsmGuardPolicyConfig, allowlisted []BpfLsmAllowlistEntry) []string {
	flagsByID := make(map[ebpf.LsmGuardLsmExeId]uint8, len(allowlisted))
	for _, e := range allowlisted {
		flagsByID[ebpf.LsmGuardLsmExeId{Dev: e.Dev, Ino: e.Ino}] |= e.Flags
	}
	var missing []string
	for _, tp := range trustedAllowlistPaths(cfg) {
		ids, err := ResolveExecutableIDs(tp.path)
		if err != nil || len(ids) == 0 {
			// Hunt S3-6: a trusted path that vanished while its
			// (dev,ino) is still allowlisted needs a refresh so
			// the stale entry is evicted before inode reuse.
			for _, e := range allowlisted {
				if e.Path == tp.path {
					missing = append(missing, tp.path)
					break
				}
			}
			continue
		}
		if err := validateTrustedExecutable(tp.path); err != nil {
			// Became untrusted (replaced/chmodded/chowned):
			// refresh evicts it. Never-yet-trusted paths are
			// simply not allowlisted, no refresh needed.
			for _, e := range allowlisted {
				if e.Path == tp.path {
					missing = append(missing, tp.path)
					break
				}
			}
			continue
		}
		for _, id := range ids {
			if flagsByID[id]&tp.flag != tp.flag {
				missing = append(missing, tp.path)
				break
			}
		}
	}
	return missing
}

// staleAllowlistIDs returns IDs present in old but absent from new, so a
// refresh can evict replaced/removed binaries from the kernel map instead of
// leaving a trusted (dev,ino) that a later unrelated file could reuse.
func staleAllowlistIDs(old, new []BpfLsmAllowlistEntry) []ebpf.LsmGuardLsmExeId {
	keep := make(map[ebpf.LsmGuardLsmExeId]struct{}, len(new))
	for _, e := range new {
		keep[ebpf.LsmGuardLsmExeId{Dev: e.Dev, Ino: e.Ino}] = struct{}{}
	}
	var stale []ebpf.LsmGuardLsmExeId
	seen := make(map[ebpf.LsmGuardLsmExeId]struct{})
	for _, e := range old {
		id := ebpf.LsmGuardLsmExeId{Dev: e.Dev, Ino: e.Ino}
		if _, ok := keep[id]; ok {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		stale = append(stale, id)
	}
	return stale
}

// RefreshAllowlist re-resolves trusted BPF loader paths (including unpacked K3s
// data/<hash>/bin/runc binaries) and updates the live kernel allowlist map.
func (m *LsmGuardManager) RefreshAllowlist() int {
	if m == nil {
		return 0
	}
	m.mu.RLock()
	attached := m.attached
	cfg := m.policyCfg
	prevEntries := append([]BpfLsmAllowlistEntry(nil), m.allowlisted...)
	m.mu.RUnlock()
	if !attached {
		return 0
	}
	if len(cfg.TrustedBpfLoaderPaths) == 0 {
		cfg = DefaultLsmGuardPolicyConfig()
	}

	m.objsMu.RLock()
	if m.objs.Allowlist == nil {
		m.objsMu.RUnlock()
		return 0
	}
	allowEntries := populateLsmAllowlist(cfg, func(id ebpf.LsmGuardLsmExeId, flags uint8) error {
		return m.objs.Allowlist.Put(id, flags)
	})
	// Hunt S3-6: stale-entry deletes are verified. A failed
	// delete leaves a (dev,ino) exemption a reused inode could
	// inherit, so it is logged and recorded degraded, not ignored.
	var refreshErr error
	for _, staleID := range staleAllowlistIDs(prevEntries, allowEntries) {
		if err := m.objs.Allowlist.Delete(staleID); err != nil && !errors.Is(err, cebpf.ErrKeyNotExist) {
			refreshErr = fmt.Errorf("evicting stale BPF-LSM allowlist entry (dev=%d ino=%d): %w", staleID.Dev, staleID.Ino, err)
			log.Printf("[BPF-LSM] Warning: %v", refreshErr)
		}
	}
	m.objsMu.RUnlock()
	if refreshErr != nil {
		m.mu.Lock()
		m.recordDegradedLocked(refreshErr, m.attached)
		m.mu.Unlock()
	}

	m.mu.Lock()
	m.allowlisted = allowEntries
	m.persistStatusLocked()
	m.mu.Unlock()
	return len(allowEntries)
}

func (m *LsmGuardManager) pollEvents(rb *ringbuf.Reader, doneCh chan struct{}) {
	defer close(doneCh)
	if rb == nil {
		return
	}
	for {
		rec, err := rb.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return
			}
			continue
		}
		ev, err := DecodeLsmEvent(rec.RawSample, time.Now())
		if err != nil {
			continue
		}
		m.RecordEvent(ev)
		action := "AUDIT"
		if ev.Blocked {
			action = "DENIED"
		}
		log.Printf("[BPF-LSM] %s: hook=%s pid=%d uid=%d comm=%s dev=%d ino=%d detail=%s",
			action, ev.Hook, ev.PID, ev.UID, ev.Comm, ev.Dev, ev.Ino, ev.Detail)
	}
}

func (m *LsmGuardManager) RecordEvent(ev BpfLsmDenialEvent) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.events) >= maxRecentLsmEvents {
		m.events = append(m.events[1:], ev)
	} else {
		m.events = append(m.events, ev)
	}
}

func (m *LsmGuardManager) Snapshot() (attached bool, hooks []string, allowlist []BpfLsmAllowlistEntry, events []BpfLsmDenialEvent) {
	if m == nil {
		return false, []string{}, []BpfLsmAllowlistEntry{}, []BpfLsmDenialEvent{}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	hooksCopy := append([]string(nil), m.attachedHooks...)
	allowCopy := append([]BpfLsmAllowlistEntry(nil), m.allowlisted...)
	eventsCopy := append([]BpfLsmDenialEvent(nil), m.events...)
	return m.attached, hooksCopy, allowCopy, eventsCopy
}

func (m *LsmGuardManager) Stop() {
	if m == nil {
		return
	}
	m.stopOnce.Do(func() {
		m.objsMu.Lock()
		rb := m.rbReader
		doneCh := m.doneChan
		watchStopCh := m.watchStopCh
		m.rbReader = nil
		m.doneChan = nil
		m.watchStopCh = nil
		if watchStopCh != nil {
			close(watchStopCh)
		}
		if rb != nil {
			_ = rb.Close()
			if doneCh != nil {
				<-doneCh
			}
		}
		for _, l := range m.links {
			_ = l.Close()
		}
		m.links = nil
		_ = m.objs.Close()
		m.objs = ebpf.LsmGuardObjects{}
		m.objsMu.Unlock()
		m.mu.Lock()
		m.attached = false
		m.attachedHooks = nil
		m.mu.Unlock()
	})
}

// watchTrustedAllowlist periodically rescans every trusted path (not just
// K3s runc) and refreshes the kernel allowlist when a trusted binary appears
// or is replaced after daemon start. Without this, installing Docker (whose
// /usr/bin/runc is trusted in DefaultLsmGuardPolicyConfig) on a running host
// left runc denied BPF_PROG_LOAD until axonwalld was restarted (Kasm agent
// bring-up, 2026-12-17).
func (m *LsmGuardManager) watchTrustedAllowlist(stopCh <-chan struct{}) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			// Hunt S3-6: refresh unconditionally every tick.
			// The old watcher only refreshed when a trusted
			// path was missing from the allowlist, so deleting
			// an allowlisted binary left its (dev,ino) exempt
			// indefinitely for inode reuse. Refresh re-resolves
			// every path and evicts stale IDs; it is a handful
			// of stats and map writes per 15s.
			m.mu.RLock()
			cfg := m.policyCfg
			allowlisted := append([]BpfLsmAllowlistEntry(nil), m.allowlisted...)
			m.mu.RUnlock()
			if len(cfg.TrustedBpfLoaderPaths) == 0 {
				cfg = DefaultLsmGuardPolicyConfig()
			}
			missing := missingTrustedAllowlistPaths(cfg, allowlisted)
			if count := m.RefreshAllowlist(); count > 0 && len(missing) > 0 {
				log.Printf("[BPF-LSM] Dynamically allowlisted trusted binaries installed/changed after daemon start: %v (total=%d)", missing, count)
			}
		}
	}
}

type K3sBpfRuntimeHealth struct {
	K3sPid              int      `json:"k3sPid,omitempty"`
	K3sMemlockUnlimited bool     `json:"k3sMemlockUnlimited"`
	K3sMemlockLimit     string   `json:"k3sMemlockLimit,omitempty"`
	BpfJitLimitBytes    uint64   `json:"bpfJitLimitBytes"`
	BpfJitLimitHealthy  bool     `json:"bpfJitLimitHealthy"`
	LoadedBpfProgCount  int      `json:"loadedBpfProgCount"`
	RuncAllowlisted     bool     `json:"runcAllowlisted"`
	Warnings            []string `json:"warnings,omitempty"`
}

// ProbeK3sBpfRuntimeHealth inspects K3s MEMLOCK rlimits, sysctl bpf_jit_limit,
// loaded eBPF program count, and BPF-LSM allowlist coverage for K3s runc.
func ProbeK3sBpfRuntimeHealth() *K3sBpfRuntimeHealth {
	h := &K3sBpfRuntimeHealth{
		RuncAllowlisted: true,
	}

	if jitStr := readSysctlFileTrimmed("/proc/sys/net/core/bpf_jit_limit", ""); jitStr != "" {
		if v, err := strconv.ParseUint(jitStr, 10, 64); err == nil {
			h.BpfJitLimitBytes = v
			h.BpfJitLimitHealthy = v >= 528482304
			if !h.BpfJitLimitHealthy {
				h.Warnings = append(h.Warnings, fmt.Sprintf("net.core.bpf_jit_limit is %d bytes (< 528482304)", v))
			}
		}
	}

	for _, procName := range []string{"k3s-server", "k3s-agent", "containerd"} {
		out, err := exec.Command("pgrep", "-o", "-x", procName).Output()
		if err != nil {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(out)))
		if err != nil || pid <= 0 {
			continue
		}
		h.K3sPid = pid
		if rawLimits, rErr := os.ReadFile(fmt.Sprintf("/proc/%d/limits", pid)); rErr == nil {
			for _, line := range strings.Split(string(rawLimits), "\n") {
				if strings.HasPrefix(line, "Max locked memory") {
					fields := strings.Fields(strings.TrimPrefix(line, "Max locked memory"))
					if len(fields) >= 2 {
						h.K3sMemlockLimit = fields[0]
						h.K3sMemlockUnlimited = strings.EqualFold(fields[0], "unlimited")
					}
					break
				}
			}
		}
		if !h.K3sMemlockUnlimited {
			h.Warnings = append(h.Warnings, fmt.Sprintf("%s (pid %d) Max locked memory is %q (expected unlimited)", procName, pid, h.K3sMemlockLimit))
		}
		break
	}

	if bpftoolPath, err := exec.LookPath("bpftool"); err == nil {
		if out, err := exec.Command(bpftoolPath, "-j", "prog", "show").Output(); err == nil {
			var progs []json.RawMessage
			if json.Unmarshal(out, &progs) == nil {
				h.LoadedBpfProgCount = len(progs)
			}
		}
	}

	if mgr := GetDefaultLsmGuardManager(); mgr != nil {
		attached, _, allowlist, _ := mgr.Snapshot()
		if attached {
			foundRunc := false
			for _, e := range allowlist {
				if strings.HasSuffix(e.Path, "/runc") {
					foundRunc = true
					break
				}
			}
			h.RuncAllowlisted = foundRunc
			if !foundRunc {
				h.Warnings = append(h.Warnings, "BPF-LSM is enforcing but K3s runc binary is not allowlisted")
			}
		}
	}
	return h
}
