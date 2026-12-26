package engine

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// VirtSpecsPath is the persistent file storing compiled VM specifications across daemon restarts.
var VirtSpecsPath = "/var/lib/eluvixos/virt-specs.json"

var (
	virtQmpSocketDir = "/run/eluvixos/qmp"
	virtQgaSocketDir = "/run/eluvixos/qga"
	virtPidDir       = "/run/eluvixos/pids"
	virtMntRoot      = "/mnt"
)

type VMStatus struct {
	VMID          int    `json:"vmid"`
	Name          string `json:"name"`
	Runtime       string `json:"runtime,omitempty"`
	Status        string `json:"status"` // "running", "stopped", "paused"
	PID           int    `json:"pid"`
	Cores         int    `json:"cores"`
	MemoryMb      int    `json:"memoryMb"`
	UptimeSeconds int64  `json:"uptimeSeconds"`
	QmpSocket     string `json:"qmpSocket"`
	VncSocket     string `json:"vncSocket"`
	SerialSocket  string `json:"serialSocket"`
	AgentRunning  bool   `json:"agentRunning"`
}

type ContainerStatus struct {
	CTID          int    `json:"ctid"`
	Name          string `json:"name"`
	Status        string `json:"status"` // "running", "stopped"
	PID           int    `json:"pid"`
	Cores         int    `json:"cores"`
	MemoryMb      int    `json:"memoryMb"`
	IPAddress     string `json:"ipAddress"`
	UptimeSeconds int64  `json:"uptimeSeconds"`
}

type ISOInfo struct {
	Name      string `json:"name"`
	Path      string `json:"path"`
	SizeBytes int64  `json:"sizeBytes"`
	Pool      string `json:"pool"`
}

type BackupRecord struct {
	ID          string `json:"id"`
	VMID        int    `json:"vmid"`
	Type        string `json:"type"` // "vm" or "lxc"
	Name        string `json:"name"`
	Timestamp   int64  `json:"timestamp"`
	SizeBytes   int64  `json:"sizeBytes"`
	Format      string `json:"format"`
	Destination string `json:"destination"`
	Path        string `json:"path"`
}

type VirtManager struct {
	mu           sync.RWMutex
	taskMgr      *TaskManager
	nasMgr       *NasManager
	vmSpecs      map[int]CompiledVmSpec
	ctSpecs      map[int]CompiledCtSpec
	vmStartTimes map[int]int64
	defaultPool  string
	// startMu guards startingVMs: the set of VMIDs whose StartVM
	// task is still running. The already-running pid check in
	// StartVM races a concurrent start (both pass before either
	// QEMU writes its pidfile), so two concurrent starts could
	// launch two QEMU processes for the same VM (round-2 A-L22).
	// The flag is held from the pid check until the start task
	// finishes, covering provisioning, socket cleanup, and launch.
	startMu     sync.Mutex
	startingVMs map[int]bool
	// migMu guards migPorts/migListeners: the set of migration ports
	// reserved by in-flight LiveMigrateVM tasks. The old port formula
	// (49152 + vmid%1000) collided for VMIDs differing by 1000 and
	// nothing checked the port was free (round-3 A-M4). migListeners
	// holds the probe listeners themselves (audit 2026-12-14 M-03):
	// the reservation is only real while the listener is held — the
	// old code closed it immediately after probing, so any other
	// process could bind the port before the migration started.
	// migReservations records the (vmid, target, port, transport)
	// tuple for each in-flight migration before its stream starts.
	migMu           sync.Mutex
	migPorts        map[int]bool
	migListeners    map[int]net.Listener
	migReservations map[int]migrationReservation
	// virtiofsMu / virtiofsPids are main's (fc576368) virtiofs
	// daemon tracking; kept alongside the A-M4 migration fields.
	virtiofsMu   sync.Mutex
	virtiofsPids map[int][]int
	// swtpmMu / swtpmPids track spawned swtpm daemon PIDs per VMID so
	// failed starts and StopVM clean them up safely.
	swtpmMu   sync.Mutex
	swtpmPids map[int]int

	allowedMigrationPeers []netip.Addr
	pluginEnabledCheck    func(string) bool

	// HA VM crash/watchdog tracking
	haMu           sync.Mutex
	manualStopped  map[int]bool
	restartHistory map[int][]time.Time
	watchdogStop   chan struct{}
	watchdogDone   chan struct{}

	// Scheduled VM/CT backup jobs (GFS retention)
	backupSchedMu   sync.Mutex
	backupSchedules map[string]VirtBackupSchedule
	backupSchedStop chan struct{}
	backupSchedDone chan struct{}
}

// liveMigratePollInterval / liveMigrateTimeout bound how long
// LiveMigrateVM watches query-migrate after the stream starts.
// Vars (not consts) so tests can shrink them.
var (
	liveMigratePollInterval = 2 * time.Second
	liveMigrateTimeout      = 10 * time.Minute
	procRootDir             = "/proc"
	virtPeerStatePaths      = []string{"/etc/eluvixos/state.json", "/var/lib/eluvixos/state.json"}
	virtTopologyConfigPaths = []string{"/etc/eluvixos/topology/config.json", "/var/lib/eluvixos/topology/config.json"}
)

type VirtioFsShareSpec struct {
	Tag      string `json:"tag"`
	HostPath string `json:"hostPath"`
	ReadOnly bool   `json:"readOnly,omitempty"`
}

type QgaInterfaceInfo struct {
	Name        string   `json:"name"`
	HardwareMac string   `json:"hardwareMac,omitempty"`
	IPAddresses []string `json:"ipAddresses"`
}

type CompiledVmNicSpec struct {
	ID          string `json:"id,omitempty"`
	Bridge      string `json:"bridge"`
	VlanTag     int    `json:"vlanTag,omitempty"`
	TapName     string `json:"tapName"`
	Model       string `json:"model,omitempty"`
	Mac         string `json:"mac,omitempty"`
	ResolvedMac string `json:"resolvedMac,omitempty"`
	AttachMode  string `json:"attachMode,omitempty"`
	HostDevice  string `json:"hostDevice,omitempty"`
	Queues      int    `json:"queues,omitempty"`
}

type CompiledFwCfgFileSpec struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

type CompiledVmSpec struct {
	VMID           int                     `json:"vmid"`
	Name           string                  `json:"name"`
	Runtime        string                  `json:"runtime,omitempty"`
	Binary         string                  `json:"binary"`
	QemuBinary     string                  `json:"qemuBinary,omitempty"`
	Args           []string                `json:"args"`
	Disks          []VmDisk                `json:"disks"`
	Nics           []CompiledVmNicSpec     `json:"nics,omitempty"`
	FwCfgFiles     []CompiledFwCfgFileSpec `json:"fwCfgFiles,omitempty"`
	Cores          int                     `json:"cores"`
	Sockets        int                     `json:"sockets,omitempty"`
	CpuType        string                  `json:"cpuType,omitempty"`
	MemoryMb       int                     `json:"memoryMb"`
	Bios           string                  `json:"bios,omitempty"`
	SecureBoot     bool                    `json:"secureBoot,omitempty"`
	Tpm2           bool                    `json:"tpm2,omitempty"`
	Agent          bool                    `json:"agent,omitempty"`
	Watchdog       string                  `json:"watchdog,omitempty"`
	Diskless       bool                    `json:"diskless,omitempty"`
	Iso            string                  `json:"iso,omitempty"`
	KernelPath     string                  `json:"kernelPath,omitempty"`
	InitrdPath     string                  `json:"initrdPath,omitempty"`
	KernelArgs     string                  `json:"kernelArgs,omitempty"`
	PciPassthrough []string                `json:"pciPassthrough,omitempty"`
	UsbPassthrough []string                `json:"usbPassthrough,omitempty"`
	IsTemplate     bool                    `json:"isTemplate,omitempty"`
	VirtioFsShares []VirtioFsShareSpec     `json:"virtioFsShares,omitempty"`
	VlanTags       map[string]int          `json:"vlanTags,omitempty"`
	LibvirtXml     string                  `json:"libvirtXml,omitempty"`
	CloudInit       *CloudInitSpec          `json:"cloudInit,omitempty"`
	Autostart       bool                    `json:"autostart,omitempty"`
	HaRestartPolicy string                  `json:"haRestartPolicy,omitempty"` // "none", "on-failure", "always"
	HaMaxRestarts   int                     `json:"haMaxRestarts,omitempty"`
	Bridges         map[string]string       `json:"bridges,omitempty"`
	FwCfg           map[string]string       `json:"fwCfg,omitempty"`
}

// VMSpec is an alias for CompiledVmSpec.
type VMSpec = CompiledVmSpec

type VmDisk struct {
	Name         string `json:"name"`
	ID           string `json:"id,omitempty"`
	Pool         string `json:"pool"`
	SizeGb       int    `json:"sizeGb"`
	Bus          string `json:"bus,omitempty"`
	Cache        string `json:"cache,omitempty"`
	Discard      bool   `json:"discard,omitempty"`
	ReadOnly     bool   `json:"readOnly,omitempty"`
	Zvol         string `json:"zvol"`
	ResolvedZvol string `json:"resolvedZvol,omitempty"`
}

type CloudInitSpec struct {
	User          string   `json:"user"`
	Password      string   `json:"password"`
	SshKeys       []string `json:"sshKeys"`
	IpConfig      string   `json:"ipConfig"`
	Gateway       string   `json:"gateway"`
	Nameservers   []string `json:"nameservers"`
	CustomPayload string   `json:"customPayload"`
	UserData      string   `json:"userData,omitempty"`
	MetaData      string   `json:"metaData,omitempty"`
	NetworkConfig string   `json:"networkConfig,omitempty"`
}

type CompiledCtSpec struct {
	CTID         int      `json:"ctid"`
	Name         string   `json:"name,omitempty"`
	Hostname     string   `json:"hostname"`
	Cores        int      `json:"cores"`
	MemoryMb     int      `json:"memoryMb"`
	RootfsPool   string   `json:"rootfsPool,omitempty"`
	RootfsSizeGb int      `json:"rootfsSizeGb,omitempty"`
	LxcConfig    string   `json:"lxcConfig,omitempty"`
	ConfigPath   string   `json:"configPath"`
	RootfsPath   string   `json:"rootfsPath"`
	Features     []string `json:"features"`
}

func NewVirtManager(taskMgr *TaskManager, nasMgr *NasManager) *VirtManager {
	_ = os.MkdirAll(virtQmpSocketDir, 0755)
	_ = os.MkdirAll("/run/eluvixos/vnc", 0755)
	_ = os.MkdirAll("/run/eluvixos/serial", 0755)
	_ = os.MkdirAll(virtPidDir, 0755)
	_ = os.MkdirAll(virtQgaSocketDir, 0755)
	_ = os.MkdirAll("/run/eluvixos/lxc", 0755)
	_ = os.MkdirAll("/run/eluvixos/fwcfg", 0700)
	_ = os.MkdirAll("/var/lib/eluvixos/nvram", 0755)
	_ = os.MkdirAll("/var/lib/eluvixos/cloudinit", 0755)
	_ = os.MkdirAll("/var/lib/eluvixos/isos", 0755)
	_ = os.MkdirAll("/var/lib/eluvixos/backups", 0755)

	m := &VirtManager{
		taskMgr:         taskMgr,
		nasMgr:          nasMgr,
		vmSpecs:         make(map[int]CompiledVmSpec),
		ctSpecs:         make(map[int]CompiledCtSpec),
		vmStartTimes:    make(map[int]int64),
		defaultPool:     "tank",
		startingVMs:     make(map[int]bool),
		migPorts:        make(map[int]bool),
		migListeners:    make(map[int]net.Listener),
		migReservations: make(map[int]migrationReservation),
		virtiofsPids:    make(map[int][]int),
		swtpmPids:       make(map[int]int),
		manualStopped:   make(map[int]bool),
		restartHistory:  make(map[int][]time.Time),
		backupSchedules: make(map[string]VirtBackupSchedule),
	}
	m.loadPersistedSpecs()
	m.loadBackupSchedules()
	return m
}

type persistedVirtSpecsFile struct {
	VMs map[int]CompiledVmSpec `json:"vms"`
	CTs map[int]CompiledCtSpec `json:"cts"`
}

func (m *VirtManager) savePersistedSpecsLocked() {
	if VirtSpecsPath == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(VirtSpecsPath), 0755)
	payload := persistedVirtSpecsFile{
		VMs: m.vmSpecs,
		CTs: m.ctSpecs,
	}
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return
	}
	_ = os.WriteFile(VirtSpecsPath, data, 0600)
}

func (m *VirtManager) loadPersistedSpecs() {
	if VirtSpecsPath == "" {
		return
	}
	data, err := os.ReadFile(VirtSpecsPath)
	if err != nil || len(data) == 0 {
		return
	}
	var wrapped persistedVirtSpecsFile
	if err := json.Unmarshal(data, &wrapped); err == nil && (wrapped.VMs != nil || wrapped.CTs != nil) {
		m.mu.Lock()
		for id, spec := range wrapped.VMs {
			m.vmSpecs[id] = spec
		}
		for id, spec := range wrapped.CTs {
			m.ctSpecs[id] = spec
		}
		m.mu.Unlock()
		return
	}
	var loaded map[int]CompiledVmSpec
	if err := json.Unmarshal(data, &loaded); err == nil && loaded != nil {
		m.mu.Lock()
		for id, spec := range loaded {
			m.vmSpecs[id] = spec
		}
		m.mu.Unlock()
		return
	}
	var list []CompiledVmSpec
	if err := json.Unmarshal(data, &list); err == nil {
		m.mu.Lock()
		for _, spec := range list {
			m.vmSpecs[spec.VMID] = spec
		}
		m.mu.Unlock()
	}
}

func normalizeQemuFlag(raw string) (string, string, bool) {
	trimmed := strings.TrimSpace(raw)
	flag := trimmed
	inlineVal := ""
	hasInline := false
	if eq := strings.IndexByte(trimmed, '='); eq >= 0 {
		flag = trimmed[:eq]
		inlineVal = trimmed[eq+1:]
		hasInline = true
	}
	if strings.HasPrefix(flag, "--") {
		flag = "-" + strings.TrimPrefix(flag, "--")
	}
	return flag, inlineVal, hasInline
}

var (
	qemuSocketNameRe = regexp.MustCompile(`^vm-([0-9]+)(?:-[A-Za-z0-9_-]+)?\.sock$`)
	qemuPidfileRe    = regexp.MustCompile(`^vm-([0-9]+)\.pid$`)
	lxcMountNumRe    = regexp.MustCompile(`^[0-9]+$`)
)

// resolvePathWithExistingAncestor canonicalizes an absolute path by resolving
// symlinks on its deepest existing ancestor directory and re-attaching any
// not-yet-created trailing path components.
func resolvePathWithExistingAncestor(rawPath string) (string, error) {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" || strings.ContainsRune(trimmed, '\x00') || strings.Contains(trimmed, "..") {
		return "", fmt.Errorf("invalid path %q", rawPath)
	}
	clean := filepath.Clean(trimmed)
	if !filepath.IsAbs(clean) {
		return "", fmt.Errorf("path %q must be absolute", rawPath)
	}

	curr := clean
	var tail []string
	for {
		resolved, err := filepath.EvalSymlinks(curr)
		if err == nil {
			parts := make([]string, 0, 1+len(tail))
			parts = append(parts, resolved)
			for i := len(tail) - 1; i >= 0; i-- {
				parts = append(parts, tail[i])
			}
			return filepath.Clean(filepath.Join(parts...)), nil
		}
		if !os.IsNotExist(err) {
			return "", fmt.Errorf("cannot resolve symlinks for %q: %w", rawPath, err)
		}
		parent := filepath.Dir(curr)
		if parent == curr {
			return clean, nil
		}
		tail = append(tail, filepath.Base(curr))
		curr = parent
	}
}

func pathMatchesResolvedPrefix(resolvedPath string, rawPrefix string) bool {
	resolvedPrefix, err := resolvePathWithExistingAncestor(rawPrefix)
	if err != nil {
		resolvedPrefix = filepath.Clean(rawPrefix)
	}
	resolvedPrefix = strings.TrimSuffix(resolvedPrefix, "/")
	return resolvedPath == resolvedPrefix || strings.HasPrefix(resolvedPath, resolvedPrefix+"/")
}

func isAllowedQemuDrivePath(rawPath string) bool {
	if strings.TrimSpace(rawPath) == "" || strings.Contains(rawPath, "..") || strings.Contains(rawPath, ":") {
		return false
	}
	resolved, err := resolvePathWithExistingAncestor(rawPath)
	if err != nil {
		return false
	}
	for _, prefix := range []string{
		"/dev/zvol/",
		"/var/lib/eluvixos/vms/",
		"/var/lib/eluvixos/isos/",
		"/var/lib/eluvixos/cloudinit/",
		"/var/lib/eluvixos/nvram/",
		"/var/lib/vz/",
		"/mnt/",
		"/usr/share/OVMF/",
	} {
		if pathMatchesResolvedPrefix(resolved, prefix) {
			return true
		}
	}
	return false
}

func isAllowedQemuFwCfgPath(rawPath string) bool {
	if strings.TrimSpace(rawPath) == "" || strings.Contains(rawPath, "..") {
		return false
	}
	resolved, err := resolvePathWithExistingAncestor(rawPath)
	if err != nil {
		return false
	}
	for _, prefix := range []string{
		"/run/eluvixos/fwcfg/",
		"/run/eluvixos/edge/",
		"/run/eluvixos/cloudinit/",
		"/var/lib/eluvixos/cloudinit/",
		"/var/lib/eluvixos/edge/",
		"/var/lib/eluvixos/hosted-edge-100/",
	} {
		if pathMatchesResolvedPrefix(resolved, prefix) {
			return true
		}
	}
	return false
}

var (
	lxcNetKeyRe        = regexp.MustCompile(`^lxc\.net\.[0-9]+\.(type|flags|link|hwaddr|vlan\.id|name|ipv4\.address|ipv4\.gateway|ipv6\.address|ipv6\.gateway)$`)
	lxcIdmapRe         = regexp.MustCompile(`^[ug]\s+[0-9]+\s+[0-9]+\s+[0-9]+$`)
	lxcUtsNameRe       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$`)
	backupDiskSuffixRe = regexp.MustCompile(`-disk-(\d+)\.vma\.zst$`)
)

func (m *VirtManager) getDefaultPool() string {
	m.mu.RLock()
	pool := m.defaultPool
	m.mu.RUnlock()
	if pool == "" {
		return "tank"
	}
	return pool
}

func isAllowedQemuSocketPath(rawPath string) bool {
	return isAllowedQemuSocketPathForVM(rawPath, 0, "")
}

func isAllowedQemuSocketPathForVM(rawPath string, vmid int, requiredSubdir string) bool {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" || strings.Contains(trimmed, "..") || strings.Contains(trimmed, ":") {
		return false
	}
	resolved, err := resolvePathWithExistingAncestor(trimmed)
	if err != nil {
		return false
	}
	allowedSubdirs := []string{
		"qmp",
		"serial",
		"virtiofs",
		"tpm",
		"swtpm",
		"qga",
		"vnc",
	}
	if requiredSubdir != "" {
		allowedSubdirs = []string{requiredSubdir}
	}
	dir := filepath.Dir(resolved)
	base := filepath.Base(resolved)
	matchedDir := false
	for _, sub := range allowedSubdirs {
		wantDir, derr := resolvePathWithExistingAncestor(filepath.Join("/run/eluvixos", sub))
		if derr == nil && dir == wantDir {
			matchedDir = true
			break
		}
	}
	if !matchedDir {
		return false
	}
	m := qemuSocketNameRe.FindStringSubmatch(base)
	if m == nil {
		return false
	}
	if vmid > 0 {
		parsedID, convErr := strconv.Atoi(m[1])
		if convErr != nil || parsedID != vmid {
			return false
		}
	}
	return true
}

func isAllowedQemuMemPath(rawPath string) bool {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" || strings.Contains(trimmed, "..") || strings.Contains(trimmed, ":") {
		return false
	}
	resolved, err := resolvePathWithExistingAncestor(trimmed)
	if err != nil {
		return false
	}
	return pathMatchesResolvedPrefix(resolved, "/dev/hugepages/")
}

func isAllowedQemuKernelOrBiosPath(rawPath string) bool {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" || strings.Contains(trimmed, "..") || strings.Contains(trimmed, ":") || strings.Contains(trimmed, ",") {
		return false
	}
	resolved, err := resolvePathWithExistingAncestor(trimmed)
	if err != nil {
		return false
	}
	for _, prefix := range []string{
		"/usr/lib/eluvixos/",
		"/var/lib/eluvixos/vms/",
		"/var/lib/eluvixos/isos/",
		"/var/lib/eluvixos/edge/",
		"/var/lib/eluvixos/hosted-edge-100/",
		"/var/lib/eluvixos/nvram/",
		"/var/lib/vz/",
		"/mnt/",
		"/boot/",
		"/usr/share/OVMF/",
		"/usr/share/qemu/",
		"/usr/share/seabios/",
		"/run/eluvixos/edge/",
	} {
		if pathMatchesResolvedPrefix(resolved, prefix) {
			return true
		}
	}
	return false
}

func isQemuKeyMatch(k, suffix string) bool {
	return k == suffix || strings.HasSuffix(k, "."+suffix)
}

func isAllowedLxcStoragePath(rawPath string) bool {
	resolved, err := resolvePathWithExistingAncestor(rawPath)
	if err != nil {
		return false
	}
	for _, prefix := range []string{"/mnt/", "/var/lib/eluvixos/vms/", "/var/lib/eluvixos/isos/"} {
		if pathMatchesResolvedPrefix(resolved, prefix) {
			return true
		}
	}
	return false
}

func validateBpffsMountOptions(rawOpts string) error {
	trimmed := strings.TrimSpace(rawOpts)
	if trimmed == "" {
		return fmt.Errorf("empty bpffs mount options")
	}
	baseAllowed := map[string]bool{
		"defaults":   true,
		"rw":         true,
		"ro":         true,
		"nosuid":     true,
		"nodev":      true,
		"noexec":     true,
		"relatime":   true,
		"noatime":    true,
		"create=dir": true,
	}
	for _, rawOpt := range strings.Split(trimmed, ",") {
		opt := strings.TrimSpace(rawOpt)
		if opt == "" {
			return fmt.Errorf("empty option in bpffs mount entry")
		}
		if baseAllowed[opt] {
			continue
		}
		k, v, hasEq := strings.Cut(opt, "=")
		if !hasEq || strings.TrimSpace(v) == "" {
			return fmt.Errorf("disallowed bpffs mount option %q", opt)
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if strings.EqualFold(v, "none") {
			return fmt.Errorf("disallowed empty delegation value %q for %s", v, k)
		}
		switch k {
		case "delegate_cmds":
			if _, err := compileSymbolMask(v, kernelBpfCmdBits, nil, "delegate_cmds"); err != nil {
				return err
			}
		case "delegate_progs":
			if _, err := compileSymbolMask(v, kernelSafeBpfProgBits, ForbiddenBpfProgReasons, "delegate_progs"); err != nil {
				return err
			}
		case "delegate_maps":
			if _, err := compileSymbolMask(v, kernelBpfMapBits, nil, "delegate_maps"); err != nil {
				return err
			}
		case "delegate_attachs":
			if _, err := compileSymbolMask(v, kernelBpfAttachBits, nil, "delegate_attachs"); err != nil {
				return err
			}
		default:
			return fmt.Errorf("disallowed bpffs mount option %q", opt)
		}
	}
	return nil
}

func validateLxcConfig(content string) error {
	if strings.ContainsRune(content, '\x00') || strings.ContainsRune(content, '\r') {
		return fmt.Errorf("LXC config contains control byte")
	}
	disallowedEnv := map[string]bool{
		"LD_PRELOAD": true, "LD_LIBRARY_PATH": true, "LD_AUDIT": true,
		"LD_DEBUG": true, "ENV": true, "BASH_ENV": true, "GCONV_PATH": true,
	}
	for lineNo, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			return fmt.Errorf("lxc.conf line %d: malformed entry without key = value", lineNo+1)
		}
		key := strings.ToLower(strings.TrimSpace(line[:eq]))
		val := strings.TrimSpace(line[eq+1:])
		if key == "" || strings.ContainsAny(key, " \t") {
			return fmt.Errorf("lxc.conf line %d: invalid key %q", lineNo+1, key)
		}
		switch {
		case key == "lxc.uts.name":
			if !lxcUtsNameRe.MatchString(val) {
				return fmt.Errorf("lxc.conf line %d: invalid lxc.uts.name %q", lineNo+1, val)
			}
		case key == "lxc.arch":
			switch val {
			case "amd64", "x86_64", "arm64", "aarch64", "i386":
			default:
				return fmt.Errorf("lxc.conf line %d: unsupported lxc.arch %q", lineNo+1, val)
			}
		case key == "lxc.rootfs.path":
			if strings.Contains(val, "..") {
				return fmt.Errorf("lxc.conf line %d: lxc.rootfs.path contains traversal", lineNo+1)
			}
			if strings.HasPrefix(val, "zfs:") {
				if !validZfsPath(strings.TrimPrefix(val, "zfs:"), true) {
					return fmt.Errorf("lxc.conf line %d: invalid zfs rootfs %q", lineNo+1, val)
				}
			} else {
				rootfs := strings.TrimPrefix(val, "dir:")
				if !isAllowedLxcStoragePath(rootfs) {
					return fmt.Errorf("lxc.conf line %d: lxc.rootfs.path %q is outside permitted paths (/mnt/, /var/lib/eluvixos/{vms,isos})", lineNo+1, val)
				}
			}
		case key == "lxc.include":
			clean := filepath.Clean(val)
			if !strings.HasPrefix(clean, "/usr/share/lxc/config/") || strings.Contains(val, "..") {
				return fmt.Errorf("lxc.conf line %d: lxc.include path %q is outside /usr/share/lxc/config/", lineNo+1, val)
			}
		case key == "lxc.init.cmd":
			switch val {
			case "/sbin/init", "/lib/systemd/systemd", "/usr/lib/systemd/systemd":
			default:
				return fmt.Errorf("lxc.conf line %d: lxc.init.cmd %q is not permitted", lineNo+1, val)
			}
		case key == "lxc.mount.entry":
			fields := strings.Fields(val)
			if len(fields) < 4 || len(fields) > 6 {
				return fmt.Errorf("lxc.conf line %d: malformed lxc.mount.entry", lineNo+1)
			}
			src, dst, fsType, optsField := fields[0], fields[1], fields[2], fields[3]
			for _, numField := range fields[4:] {
				if !lxcMountNumRe.MatchString(numField) {
					return fmt.Errorf("lxc.conf line %d: invalid lxc.mount.entry dump/pass field %q", lineNo+1, numField)
				}
			}
			if fsType == "bpf" {
				if src != "bpffs" || dst != "sys/fs/bpf" {
					return fmt.Errorf("lxc.conf line %d: disallowed bpffs mount source/target %q -> %q", lineNo+1, src, dst)
				}
				if err := validateBpffsMountOptions(optsField); err != nil {
					return fmt.Errorf("lxc.conf line %d: %w", lineNo+1, err)
				}
				continue
			}
			if strings.Contains(src, "..") || strings.Contains(dst, "..") || dst == "" || strings.HasPrefix(dst, "/") || !isAllowedLxcStoragePath(src) {
				return fmt.Errorf("lxc.conf line %d: lxc.mount.entry source %q is outside permitted paths (/mnt/, /var/lib/eluvixos/{vms,isos})", lineNo+1, src)
			}
			for _, rawOpt := range strings.Split(optsField, ",") {
				opt := strings.ToLower(strings.TrimSpace(rawOpt))
				if opt == "suid" || opt == "dev" {
					return fmt.Errorf("lxc.conf line %d: disallowed mount option %q", lineNo+1, rawOpt)
				}
			}
		case key == "lxc.idmap":
			if !lxcIdmapRe.MatchString(val) {
				return fmt.Errorf("lxc.conf line %d: malformed lxc.idmap %q", lineNo+1, val)
			}
		case key == "lxc.environment":
			envEq := strings.IndexByte(val, '=')
			if envEq <= 0 {
				return fmt.Errorf("lxc.conf line %d: malformed lxc.environment %q", lineNo+1, val)
			}
			envName := strings.ToUpper(strings.TrimSpace(val[:envEq]))
			if disallowedEnv[envName] {
				return fmt.Errorf("lxc.conf line %d: lxc.environment %s is not permitted", lineNo+1, envName)
			}
		case key == "lxc.cgroup2.memory.max",
			key == "lxc.cgroup2.memory.swap.max",
			key == "lxc.cgroup2.cpuset.cpus",
			key == "lxc.cgroup2.cpu.max",
			key == "lxc.cgroup2.cpu.weight",
			key == "lxc.start.auto",
			key == "lxc.start.delay",
			key == "lxc.tty.max",
			key == "lxc.pty.max",
			key == "lxc.log.level":
			if val == "" || strings.ContainsAny(val, ";`$") {
				return fmt.Errorf("lxc.conf line %d: invalid value for %s", lineNo+1, key)
			}
		case lxcNetKeyRe.MatchString(key):
			if val == "" || strings.ContainsAny(val, ";`$") {
				return fmt.Errorf("lxc.conf line %d: invalid value for %s", lineNo+1, key)
			}
		default:
			return fmt.Errorf("lxc.conf line %d: %s is not permitted", lineNo+1, key)
		}
	}
	return nil
}

func validateQemuKVParts(flag, rawSpec string) error {
	return validateQemuKVPartsForVM(flag, rawSpec, 0)
}

func validateQemuKVPartsForVM(flag, rawSpec string, vmid int) error {
	parts := strings.Split(rawSpec, ",")
	objBackend := ""
	if flag == "-object" && len(parts) > 0 {
		first := strings.ToLower(strings.TrimSpace(parts[0]))
		if !strings.Contains(first, "=") {
			objBackend = first
		}
		for _, p := range parts {
			if eq := strings.IndexByte(p, '='); eq >= 0 {
				if strings.ToLower(strings.TrimSpace(p[:eq])) == "qom-type" {
					objBackend = strings.ToLower(strings.TrimSpace(p[eq+1:]))
				}
			}
		}
		switch objBackend {
		case "memory-backend-memfd", "memory-backend-ram", "memory-backend-file", "iothread", "rng-random":
		default:
			return fmt.Errorf("disallowed QEMU -object type: %q", rawSpec)
		}
	}

	safeDrivers := map[string]bool{
		"raw": true, "qcow2": true, "file": true, "host_device": true, "host_cdrom": true,
	}

	for _, rawPart := range parts {
		part := strings.TrimSpace(rawPart)
		if part == "" {
			continue
		}
		eq := strings.IndexByte(part, '=')
		if eq < 0 {
			lower := strings.ToLower(part)
			for _, badScheme := range []string{"nbd:", "http:", "https:", "ftp:", "ftps:", "ssh:", "iscsi:", "curl:", "rbd:", "gluster:", "sheepdog:", "vvfat:", "exec:", "json:"} {
				if strings.HasPrefix(lower, badScheme) {
					return fmt.Errorf("disallowed QEMU %s URI scheme: %s", flag, part)
				}
			}
			continue
		}
		k := strings.ToLower(strings.TrimSpace(part[:eq]))
		v := strings.TrimSpace(part[eq+1:])
		if isQemuKeyMatch(k, "script") && v != "no" {
			return fmt.Errorf("disallowed QEMU %s script parameter: %s", flag, part)
		}
		if isQemuKeyMatch(k, "downscript") && v != "no" {
			return fmt.Errorf("disallowed QEMU %s downscript parameter: %s", flag, part)
		}
		if isQemuKeyMatch(k, "helper") || isQemuKeyMatch(k, "logfile") || isQemuKeyMatch(k, "log-append") || isQemuKeyMatch(k, "exec") || isQemuKeyMatch(k, "tls-creds") {
			return fmt.Errorf("disallowed QEMU %s parameter: %s", flag, part)
		}
		if flag == "-drive" && isQemuKeyMatch(k, "driver") {
			if !safeDrivers[strings.ToLower(v)] {
				return fmt.Errorf("disallowed QEMU %s driver: %s", flag, v)
			}
		}
		if isQemuKeyMatch(k, "mem-path") {
			if !isAllowedQemuMemPath(v) {
				return fmt.Errorf("disallowed QEMU %s mem-path: %s", flag, v)
			}
		}
		if isQemuKeyMatch(k, "romfile") {
			cleanRom := filepath.Clean(v)
			if strings.Contains(v, "..") || strings.Contains(v, ":") || (!strings.HasPrefix(cleanRom, "/usr/share/qemu/") && !strings.HasPrefix(cleanRom, "/usr/share/seabios/") && !strings.HasPrefix(cleanRom, "/usr/share/OVMF/")) {
				return fmt.Errorf("disallowed QEMU %s romfile: %s", flag, v)
			}
		}
		if isQemuKeyMatch(k, "path") {
			if !isAllowedQemuSocketPathForVM(v, vmid, "") {
				return fmt.Errorf("disallowed QEMU %s path: %s", flag, v)
			}
		}
		if isQemuKeyMatch(k, "file") || isQemuKeyMatch(k, "filename") || isQemuKeyMatch(k, "backing") {
			if flag == "-fw_cfg" {
				// Validated strictly in the -fw_cfg handler (must be single file=).
				continue
			}
			if flag == "-object" && objBackend == "rng-random" && k == "filename" {
				if v != "/dev/urandom" && v != "/dev/random" && v != "/dev/hwrng" {
					return fmt.Errorf("disallowed QEMU rng-random filename: %s", v)
				}
				continue
			}
			if !isAllowedQemuDrivePath(v) {
				return fmt.Errorf("disallowed QEMU %s %s path: %s", flag, k, v)
			}
		}
	}
	return nil
}

func validateSafeQemuArgs(args []string) error {
	return validateSafeQemuArgsForVM(args, 0)
}

func validateSafeQemuArgsForVM(args []string, vmid int) error {
	standaloneFlags := map[string]bool{
		"-enable-kvm":     true,
		"-daemonize":      true,
		"-nodefaults":     true,
		"-no-user-config": true,
		"-nographic":      true,
		"-no-reboot":      true,
		"-no-shutdown":    true,
	}
	valueFlags := map[string]bool{
		"-name":            true,
		"-machine":         true,
		"-cpu":             true,
		"-smp":             true,
		"-m":               true,
		"-pidfile":         true,
		"-chardev":         true,
		"-mon":             true,
		"-serial":          true,
		"-vnc":             true,
		"-global":          true,
		"-drive":           true,
		"-kernel":          true,
		"-initrd":          true,
		"-append":          true,
		"-fw_cfg":          true,
		"-device":          true,
		"-watchdog-action": true,
		"-tpmdev":          true,
		"-netdev":          true,
		"-object":          true,
		"-numa":            true,
		"-vga":             true,
		"-qmp":             true,
		"-rtc":             true,
		"-boot":            true,
		"-bios":            true,
		"-uuid":            true,
		"-smbios":          true,
		"-display":         true,
		"-k":               true,
		"-usb":             true,
	}

	for i := 0; i < len(args); i++ {
		rawArg := args[i]
		if strings.ContainsAny(rawArg, "\x00\r\n") {
			return fmt.Errorf("QEMU argument contains control character")
		}
		trimmed := strings.TrimSpace(rawArg)
		if !strings.HasPrefix(trimmed, "-") {
			return fmt.Errorf("unexpected non-flag QEMU argument: %s", trimmed)
		}
		flag, inlineVal, hasInline := normalizeQemuFlag(trimmed)
		if standaloneFlags[flag] {
			if hasInline {
				return fmt.Errorf("unexpected inline value for QEMU flag: %s", trimmed)
			}
			continue
		}
		if !valueFlags[flag] {
			return fmt.Errorf("disallowed QEMU flag: %s", trimmed)
		}

		rawVal := inlineVal
		if !hasInline {
			if i+1 >= len(args) {
				return fmt.Errorf("disallowed bare QEMU %s flag", flag)
			}
			i++
			rawVal = args[i]
		}
		if strings.ContainsAny(rawVal, "\x00\r\n") {
			return fmt.Errorf("QEMU %s value contains control character", flag)
		}
		val := strings.TrimSpace(rawVal)
		if val == "" {
			return fmt.Errorf("empty value for QEMU %s flag", flag)
		}

		switch flag {
		case "-pidfile":
			pf, err := resolvePathWithExistingAncestor(val)
			wantDir, derr := resolvePathWithExistingAncestor(virtPidDir)
			m := qemuPidfileRe.FindStringSubmatch(filepath.Base(pf))
			if err != nil || derr != nil || filepath.Dir(pf) != wantDir || m == nil {
				return fmt.Errorf("disallowed QEMU -pidfile path: %s", val)
			}
			if vmid > 0 {
				parsedID, convErr := strconv.Atoi(m[1])
				if convErr != nil || parsedID != vmid {
					return fmt.Errorf("disallowed QEMU -pidfile path for VM %d: %s", vmid, val)
				}
			}
			continue
		case "-kernel", "-initrd", "-bios":
			if !isAllowedQemuKernelOrBiosPath(val) {
				return fmt.Errorf("disallowed QEMU %s path: %s", flag, val)
			}
			continue
		case "-append", "-name":
			continue
		case "-fw_cfg":
			fileCount := 0
			for _, part := range strings.Split(val, ",") {
				p := strings.TrimSpace(part)
				eq := strings.IndexByte(p, '=')
				if eq < 0 {
					return fmt.Errorf("malformed QEMU -fw_cfg parameter: %s", p)
				}
				k := strings.ToLower(strings.TrimSpace(p[:eq]))
				v := strings.TrimSpace(p[eq+1:])
				if k == "file" {
					fileCount++
					if !isAllowedQemuFwCfgPath(v) {
						return fmt.Errorf("disallowed QEMU -fw_cfg target: %s", val)
					}
				} else if k == "string" || k == "gen_id" || isQemuKeyMatch(k, "file") || isQemuKeyMatch(k, "filename") || isQemuKeyMatch(k, "backing") {
					return fmt.Errorf("disallowed QEMU -fw_cfg parameter: %s", p)
				}
			}
			if fileCount != 1 {
				return fmt.Errorf("QEMU -fw_cfg must specify exactly one file= parameter: %s", val)
			}
		case "-chardev":
			parts := strings.Split(val, ",")
			backend := ""
			if len(parts) > 0 && !strings.Contains(parts[0], "=") {
				backend = strings.ToLower(strings.TrimSpace(parts[0]))
			}
			hasPath := false
			for _, part := range parts {
				p := strings.TrimSpace(part)
				if eq := strings.IndexByte(p, '='); eq >= 0 {
					k := strings.ToLower(strings.TrimSpace(p[:eq]))
					v := strings.TrimSpace(p[eq+1:])
					switch k {
					case "backend":
						backend = strings.ToLower(v)
					case "path":
						hasPath = true
					case "host", "port", "localaddr", "localport":
						return fmt.Errorf("disallowed network -chardev option %q in %s", k, val)
					}
				}
			}
			if backend != "socket" || !hasPath {
				return fmt.Errorf("disallowed QEMU -chardev configuration (must be socket with /run/eluvixos/ path): %s", val)
			}
		case "-qmp":
			if !strings.HasPrefix(val, "chardev:") {
				unixTarget := strings.TrimPrefix(val, "unix:")
				pathOnly := strings.SplitN(unixTarget, ",", 2)[0]
				if !strings.HasPrefix(val, "unix:") || !isAllowedQemuSocketPathForVM(pathOnly, vmid, "qmp") {
					return fmt.Errorf("disallowed QEMU -qmp target: %s", val)
				}
			}
		case "-serial":
			if val != "none" && val != "null" && !strings.HasPrefix(val, "chardev:") {
				unixTarget := strings.TrimPrefix(val, "unix:")
				pathOnly := strings.SplitN(unixTarget, ",", 2)[0]
				if !strings.HasPrefix(val, "unix:") || !isAllowedQemuSocketPathForVM(pathOnly, vmid, "serial") {
					return fmt.Errorf("disallowed QEMU -serial target: %s", val)
				}
			}
		case "-vnc":
			if val != "none" && !strings.HasPrefix(val, "127.0.0.1:") && !strings.HasPrefix(val, "[::1]:") {
				unixTarget := strings.TrimPrefix(val, "unix:")
				pathOnly := strings.SplitN(unixTarget, ",", 2)[0]
				if !strings.HasPrefix(val, "unix:") || !isAllowedQemuSocketPathForVM(pathOnly, vmid, "vnc") {
					return fmt.Errorf("disallowed QEMU -vnc target: %s", val)
				}
			}
		case "-netdev":
			parts := strings.Split(val, ",")
			netType := ""
			if len(parts) > 0 && !strings.Contains(parts[0], "=") {
				netType = strings.ToLower(strings.TrimSpace(parts[0]))
			}
			for _, part := range parts {
				if eq := strings.IndexByte(part, '='); eq >= 0 {
					k := strings.ToLower(strings.TrimSpace(part[:eq]))
					v := strings.TrimSpace(part[eq+1:])
					if k == "type" {
						netType = strings.ToLower(v)
					} else if k == "smb" || k == "tftp" || k == "guestfwd" {
						return fmt.Errorf("disallowed QEMU -netdev option: %s", part)
					}
				}
			}
			if netType != "tap" && netType != "user" {
				return fmt.Errorf("disallowed QEMU -netdev type: %s", val)
			}
		}

		if err := validateQemuKVPartsForVM(flag, val, vmid); err != nil {
			return err
		}
	}
	return nil
}

func validateAndNormalizeVMSpec(spec CompiledVmSpec) (CompiledVmSpec, error) {
	spec = normalizeLegacyVMSpecPaths(spec)
	switch spec.Binary {
	case "", "qemu-system-x86_64", "/usr/bin/qemu-system-x86_64":
		spec.Binary = "/usr/bin/qemu-system-x86_64"
	case "qemu-system-aarch64", "/usr/bin/qemu-system-aarch64":
		spec.Binary = "/usr/bin/qemu-system-aarch64"
	default:
		return CompiledVmSpec{}, fmt.Errorf("unsupported QEMU binary %q", spec.Binary)
	}
	if err := validateSafeQemuArgsForVM(spec.Args, spec.VMID); err != nil {
		return CompiledVmSpec{}, err
	}
	for _, disk := range spec.Disks {
		if disk.Pool != "" && !validZfsPoolName(disk.Pool) {
			return CompiledVmSpec{}, fmt.Errorf("invalid ZFS pool name %q for disk %q", disk.Pool, disk.Name)
		}
		if disk.Zvol != "" && !validZfsPath(disk.Zvol, true) {
			return CompiledVmSpec{}, fmt.Errorf("invalid ZFS zvol path %q for disk %q", disk.Zvol, disk.Name)
		}
	}
	for _, sh := range spec.VirtioFsShares {
		resolvedHost, err := resolvePathWithExistingAncestor(sh.HostPath)
		if err != nil || !pathMatchesResolvedPrefix(resolvedHost, virtMntRoot+"/") {
			return CompiledVmSpec{}, fmt.Errorf("virtiofs hostPath %q must reside under %s", sh.HostPath, virtMntRoot)
		}
	}
	for rawPath := range spec.FwCfg {
		cleanPath := filepath.Clean(strings.TrimSpace(rawPath))
		if !isAllowedQemuFwCfgPath(cleanPath) {
			return CompiledVmSpec{}, fmt.Errorf("fw_cfg path %q is outside permitted directories", rawPath)
		}
	}
	for _, f := range spec.FwCfgFiles {
		cleanPath := filepath.Clean(strings.TrimSpace(f.Path))
		if !isAllowedQemuFwCfgPath(cleanPath) {
			return CompiledVmSpec{}, fmt.Errorf("fwCfgFiles path %q is outside permitted directories", f.Path)
		}
	}
	if strings.TrimSpace(spec.Iso) != "" && !isAllowedQemuDrivePath(strings.TrimSpace(spec.Iso)) {
		return CompiledVmSpec{}, fmt.Errorf("iso path %q is outside permitted directories", spec.Iso)
	}
	if strings.TrimSpace(spec.KernelPath) != "" && !isAllowedQemuKernelOrBiosPath(strings.TrimSpace(spec.KernelPath)) {
		return CompiledVmSpec{}, fmt.Errorf("kernelPath %q is outside permitted directories", spec.KernelPath)
	}
	if strings.TrimSpace(spec.InitrdPath) != "" && !isAllowedQemuKernelOrBiosPath(strings.TrimSpace(spec.InitrdPath)) {
		return CompiledVmSpec{}, fmt.Errorf("initrdPath %q is outside permitted directories", spec.InitrdPath)
	}
	if spec.VMID == 100 && spec.Autostart {
		if policy := strings.ToLower(strings.TrimSpace(spec.HaRestartPolicy)); policy == "" || policy == "none" {
			spec.HaRestartPolicy = "always"
		}
		if spec.HaMaxRestarts < 20 {
			spec.HaMaxRestarts = 20
		}
	}
	return spec, nil
}

func resolveVMNicBridge(vmID, idx int, nic CompiledVmNicSpec, bridges map[string]string) string {
	tap := strings.TrimSpace(nic.TapName)
	if tap == "" {
		tap = fmt.Sprintf("tap%di%d", vmID, idx)
	}
	bridge := strings.TrimSpace(nic.Bridge)
	if bridge == "" && bridges != nil {
		bridge = strings.TrimSpace(bridges[tap])
	}
	if bridge == "" {
		if strings.Contains(tap, "wan") {
			bridge = "br-wan"
		} else {
			bridge = "br-lan"
		}
	}
	return bridge
}

func validateAndNormalizeCTSpec(ct CompiledCtSpec) (CompiledCtSpec, error) {
	ct = normalizeLegacyCTSpecPaths(ct)
	if ct.CTID < 1 || ct.CTID > 999999999 {
		return CompiledCtSpec{}, fmt.Errorf("CT %d spec rejected: CTID must be between 1 and 999999999", ct.CTID)
	}
	if ct.RootfsPool != "" && !validZfsPoolName(ct.RootfsPool) {
		return CompiledCtSpec{}, fmt.Errorf("CT %d spec rejected: invalid rootfsPool %q", ct.CTID, ct.RootfsPool)
	}
	if ct.RootfsPath != "" && !isAllowedLxcStoragePath(ct.RootfsPath) {
		return CompiledCtSpec{}, fmt.Errorf("CT %d spec rejected: rootfsPath %q is outside permitted paths", ct.CTID, ct.RootfsPath)
	}
	if ct.LxcConfig != "" {
		if err := validateLxcConfig(ct.LxcConfig); err != nil {
			return CompiledCtSpec{}, fmt.Errorf("CT %d spec rejected: %w", ct.CTID, err)
		}
	}
	if ct.Hostname == "" && ct.Name != "" {
		ct.Hostname = ct.Name
	}
	if ct.Hostname != "" && (strings.ContainsAny(ct.Hostname, "/\\\r\n\x00") || strings.Contains(ct.Hostname, "..")) {
		return CompiledCtSpec{}, fmt.Errorf("CT %d spec rejected: invalid hostname %q", ct.CTID, ct.Hostname)
	}
	return ct, nil
}

// ApplyVirtBundleJSON reconciles `/etc/eluvixos/managed/virt_config.json` into VirtManager.
// It validates every VM and container spec before mutating defaultPool, in-memory maps, or persisted state.
func (m *VirtManager) ApplyVirtBundleJSON(rawJSON []byte) error {
	var payload struct {
		Enabled           bool              `json:"enabled"`
		DefaultPool       string            `json:"defaultPool"`
		VMs               []CompiledVmSpec  `json:"vms"`
		Containers        []CompiledCtSpec  `json:"containers"`
		LibvirtDomainsXml map[string]string `json:"libvirtDomainsXml"`
	}
	if err := json.Unmarshal(rawJSON, &payload); err != nil {
		return fmt.Errorf("invalid virt_config.json: %w", err)
	}
	if payload.DefaultPool != "" && !validZfsPoolName(payload.DefaultPool) {
		return fmt.Errorf("invalid defaultPool %q", payload.DefaultPool)
	}

	nextVMs := make(map[int]CompiledVmSpec, len(payload.VMs))
	for _, vm := range payload.VMs {
		if vm.Binary == "" && vm.QemuBinary != "" {
			vm.Binary = vm.QemuBinary
		}
		for i := range vm.Disks {
			if vm.Disks[i].Name == "" && vm.Disks[i].ID != "" {
				vm.Disks[i].Name = vm.Disks[i].ID
			}
			if vm.Disks[i].Zvol == "" && vm.Disks[i].ResolvedZvol != "" {
				vm.Disks[i].Zvol = vm.Disks[i].ResolvedZvol
			}
		}
		if len(vm.Nics) > 0 {
			if vm.Bridges == nil {
				vm.Bridges = make(map[string]string)
			}
			if vm.VlanTags == nil {
				vm.VlanTags = make(map[string]int)
			}
			for idx, nic := range vm.Nics {
				tap := strings.TrimSpace(nic.TapName)
				if tap == "" {
					tap = fmt.Sprintf("tap%di%d", vm.VMID, idx)
					vm.Nics[idx].TapName = tap
				}
				if nic.Bridge != "" {
					vm.Bridges[tap] = nic.Bridge
				}
				if nic.VlanTag > 0 {
					vm.VlanTags[tap] = nic.VlanTag
				}
			}
		}
		if len(vm.FwCfgFiles) > 0 {
			if vm.FwCfg == nil {
				vm.FwCfg = make(map[string]string)
			}
			for _, f := range vm.FwCfgFiles {
				if f.Path != "" {
					vm.FwCfg[f.Path] = f.Content
				}
			}
		}
		if vm.LibvirtXml == "" && payload.LibvirtDomainsXml != nil {
			if xmlStr, ok := payload.LibvirtDomainsXml[strconv.Itoa(vm.VMID)]; ok {
				vm.LibvirtXml = xmlStr
			}
		}
		validatedVM, err := validateAndNormalizeVMSpec(vm)
		if err != nil {
			return fmt.Errorf("VM %d spec rejected: %w", vm.VMID, err)
		}
		nextVMs[validatedVM.VMID] = validatedVM
	}

	nextCTs := make(map[int]CompiledCtSpec, len(payload.Containers))
	for _, ct := range payload.Containers {
		validatedCT, err := validateAndNormalizeCTSpec(ct)
		if err != nil {
			return err
		}
		nextCTs[validatedCT.CTID] = validatedCT
	}

	m.mu.Lock()
	if payload.DefaultPool != "" {
		m.defaultPool = payload.DefaultPool
	}
	m.vmSpecs = nextVMs
	m.ctSpecs = nextCTs
	m.savePersistedSpecsLocked()
	edgeSpec, hasEdgeSpec := nextVMs[100]
	m.mu.Unlock()
	if hasEdgeSpec && len(edgeSpec.FwCfg) > 0 {
		_ = writeFwCfgFiles(edgeSpec.FwCfg)
	}
	if payload.Enabled && hasEdgeSpec && edgeSpec.Autostart && edgeSpec.KernelPath != "" && !m.isStartingVM(100) {
		resolvedKernel := resolveHostedEdgeKernelPath(edgeSpec.KernelPath)
		if _, statErr := os.Stat(resolvedKernel); statErr == nil && !isVmAlreadyRunning(100, edgeSpec.Runtime) {
			log.Printf("[Virt] Auto-starting Hosted Edge VM 100 (%s, runtime=%s) after bundle apply", edgeSpec.Name, edgeSpec.Runtime)
			startUpid, startErr := m.StartVM(100, "system@hosted-edge-apply")
			if startErr != nil {
				log.Printf("[Virt] Failed to auto-start Hosted Edge VM 100 after bundle apply: %v", startErr)
				return fmt.Errorf("failed to start Hosted Edge VM 100: %w", startErr)
			}
			if waitErr := m.waitTaskCompletion(startUpid, 15*time.Second); waitErr != nil {
				log.Printf("[Virt] Hosted Edge VM 100 start task failed after bundle apply: %v", waitErr)
				return fmt.Errorf("Hosted Edge VM 100 start task failed: %w", waitErr)
			}
		}
	}
	return nil
}

func isVmAlreadyRunning(vmid int, runtime string) bool {
	if runtime == "libvirt" {
		st, _ := libvirtState(vmid)
		return st == "running" || st == "paused"
	}
	pidFile := filepath.Join(virtPidDir, fmt.Sprintf("vm-%d.pid", vmid))
	data, err := os.ReadFile(pidFile)
	if err != nil {
		return false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		return false
	}
	return processAlive(pid)
}

// RegisterVMSpec stores or updates the compiled specification for a VM and persists to disk.
// It returns an error instead of silently dropping an invalid spec: a
// dropped spec used to be reported as a successful register, and the VM
// then booted with a generic diskless fallback spec (A-M26 / C-D1).
func (m *VirtManager) RegisterVMSpec(spec CompiledVmSpec) error {
	validated, err := validateAndNormalizeVMSpec(spec)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.vmSpecs[validated.VMID] = validated
	m.savePersistedSpecsLocked()
	return nil
}

// SetPluginManager wires PluginManager so VirtManager checks extension plugin enablement.
func (m *VirtManager) SetPluginManager(pm *PluginManager) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if pm == nil {
		m.pluginEnabledCheck = nil
		return
	}
	m.pluginEnabledCheck = pm.IsPluginEnabled
}

// SetPluginEnabledChecker injects a custom plugin enablement predicate (primarily for tests).
func (m *VirtManager) SetPluginEnabledChecker(fn func(string) bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pluginEnabledCheck = fn
}

func (m *VirtManager) isLibvirtPluginEnabled() bool {
	m.mu.RLock()
	fn := m.pluginEnabledCheck
	m.mu.RUnlock()
	return fn != nil && fn("libvirt")
}

// UnregisterVMSpec removes a VM specification and updates persisted state.
func (m *VirtManager) UnregisterVMSpec(vmid int) {
	m.mu.Lock()
	spec, existed := m.vmSpecs[vmid]
	delete(m.vmSpecs, vmid)
	m.savePersistedSpecsLocked()
	m.mu.Unlock()

	if existed && spec.Runtime == "libvirt" && libvirtAvailable() {
		_ = libvirtUndefine(vmid)
	}
}

func (m *VirtManager) isStartingVM(vmid int) bool {
	m.startMu.Lock()
	defer m.startMu.Unlock()
	return m.startingVMs[vmid]
}

// AutostartAll starts all registered VMs with Autostart: true, booting any "edge" VM first.
func (m *VirtManager) AutostartAll() {
	m.mu.RLock()
	var specs []CompiledVmSpec
	for _, s := range m.vmSpecs {
		if s.Autostart {
			specs = append(specs, s)
		}
	}
	m.mu.RUnlock()

	isEdge := func(s CompiledVmSpec) bool {
		nameLower := strings.ToLower(s.Name)
		return nameLower == "edge" || strings.HasPrefix(nameLower, "edge-") || strings.Contains(nameLower, "edge")
	}

	sort.Slice(specs, func(i, j int) bool {
		ei := isEdge(specs[i])
		ej := isEdge(specs[j])
		if ei != ej {
			return ei
		}
		return specs[i].VMID < specs[j].VMID
	})

	for _, s := range specs {
		_, startErr := m.StartVM(s.VMID, "system@autostart")
		if startErr == nil && isEdge(s) {
			deadline := time.Now().Add(15 * time.Second)
			for m.isStartingVM(s.VMID) && time.Now().Before(deadline) {
				time.Sleep(100 * time.Millisecond)
			}
		}
	}
}

func extractTapDevicesFromArgs(args []string) []string {
	var taps []string
	seen := make(map[string]bool)
	for _, arg := range args {
		for _, part := range strings.Split(arg, ",") {
			if strings.HasPrefix(part, "ifname=") {
				tap := strings.TrimSpace(strings.TrimPrefix(part, "ifname="))
				if tap != "" && ValidNetdevName(tap) && !seen[tap] {
					seen[tap] = true
					taps = append(taps, tap)
				}
			}
		}
	}
	return taps
}

func ensureDaemonizeArg(args []string) []string {
	for _, a := range args {
		if a == "-daemonize" {
			return args
		}
	}
	out := make([]string, len(args), len(args)+1)
	copy(out, args)
	return append(out, "-daemonize")
}

func ensurePidFileArg(args []string, pidFile string) []string {
	for _, a := range args {
		if a == "-pidfile" {
			return args
		}
	}
	out := make([]string, len(args), len(args)+2)
	copy(out, args)
	return append(out, "-pidfile", pidFile)
}

func ensureOvmfNvram(vmid int, args []string) {
	needsNvram := false
	nvramPath := fmt.Sprintf("/var/lib/eluvixos/nvram/vm-%d.fd", vmid)
	for _, a := range args {
		if strings.Contains(a, "/var/lib/eluvixos/nvram/") || strings.Contains(a, "OVMF") {
			needsNvram = true
			for _, part := range strings.Split(a, ",") {
				if strings.HasPrefix(part, "file=/var/lib/eluvixos/nvram/") {
					p := strings.TrimPrefix(part, "file=")
					if filepath.Clean(p) == p {
						nvramPath = p
					}
				}
			}
		}
	}
	if !needsNvram {
		return
	}
	if _, err := os.Stat(nvramPath); err == nil {
		return
	}
	_ = os.MkdirAll(filepath.Dir(nvramPath), 0755)
	for _, src := range []string{"/usr/share/OVMF/OVMF_VARS_4M.fd", "/usr/share/OVMF/OVMF_VARS.fd"} {
		if data, err := os.ReadFile(src); err == nil && len(data) > 0 {
			_ = os.WriteFile(nvramPath, data, 0600)
			return
		}
	}
}

func sanitizeCloudInitScalar(s string) string {
	cleaned := strings.NewReplacer("\r", "", "\n", "", "\x00", "").Replace(strings.TrimSpace(s))
	return strconv.Quote(cleaned)
}

var (
	hostedEdgeCaCertPath    = "/etc/eluvixos/certs/ca.crt"
	hostedEdgeCaKeyPath     = "/etc/eluvixos/certs/ca.key"
	hostedEdgeClientCertDir = "/var/lib/eluvixos/edge"
)

func parseHostedEdgePrivateKeyPEM(raw []byte) (any, error) {
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found")
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	return nil, fmt.Errorf("unsupported CA private key type %q", block.Type)
}

func extractHostedEdgeID(userData string) string {
	inAxonwall := false
	for _, rawLine := range strings.Split(strings.ReplaceAll(userData, "\r\n", "\n"), "\n") {
		if strings.TrimSpace(rawLine) == "axonwall:" {
			inAxonwall = true
			continue
		}
		if !inAxonwall {
			continue
		}
		if len(rawLine) > 0 && rawLine[0] != ' ' && rawLine[0] != '\t' {
			break
		}
		trimmed := strings.TrimSpace(rawLine)
		if strings.HasPrefix(trimmed, "id:") {
			id := strings.TrimSpace(strings.TrimPrefix(trimmed, "id:"))
			return strings.Trim(id, `"'`)
		}
	}
	return ""
}

func ensureHostedEdgeClientMtlsCert(edgeID string) (string, string, error) {
	caCertBytes, err := os.ReadFile(hostedEdgeCaCertPath)
	if err != nil {
		return "", "", err
	}
	caKeyBytes, err := os.ReadFile(hostedEdgeCaKeyPath)
	if err != nil {
		return "", "", err
	}
	caBlock, _ := pem.Decode(caCertBytes)
	if caBlock == nil {
		return "", "", fmt.Errorf("invalid CA cert PEM")
	}
	caCert, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		return "", "", err
	}
	caKey, err := parseHostedEdgePrivateKeyPEM(caKeyBytes)
	if err != nil {
		return "", "", err
	}

	certPath := filepath.Join(hostedEdgeClientCertDir, "client.crt")
	keyPath := filepath.Join(hostedEdgeClientCertDir, "client.key")
	if existingCert, err1 := os.ReadFile(certPath); err1 == nil {
		if existingKey, err2 := os.ReadFile(keyPath); err2 == nil {
			if leafBlock, _ := pem.Decode(existingCert); leafBlock != nil {
				if leaf, pErr := x509.ParseCertificate(leafBlock.Bytes); pErr == nil {
					roots := x509.NewCertPool()
					roots.AddCert(caCert)
					_, vErr := leaf.Verify(x509.VerifyOptions{
						Roots:     roots,
						KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
					})
					if vErr == nil && time.Until(leaf.NotAfter) > 30*24*time.Hour && slices.Contains(leaf.DNSNames, edgeID) {
						return strings.TrimSpace(string(existingCert)), strings.TrimSpace(string(existingKey)), nil
					}
				}
			}
		}
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return "", "", err
	}
	now := time.Now()
	dnsSANs := []string{edgeID}
	if hostName, hErr := os.Hostname(); hErr == nil {
		cleanHost := strings.ToLower(strings.TrimSpace(hostName))
		if cleanHost != "" {
			fallbackEdgeID := "edge-" + cleanHost
			if !slices.Contains(dnsSANs, fallbackEdgeID) {
				dnsSANs = append(dnsSANs, fallbackEdgeID)
			}
		}
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   edgeID,
			Organization: []string{"Axonwall"},
		},
		DNSNames:              dnsSANs,
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(825 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &priv.PublicKey, caKey)
	if err != nil {
		return "", "", err
	}
	pkcs8Key, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", "", err
	}
	certPEM := strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})))
	keyPEM := strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8Key})))

	_ = os.MkdirAll(hostedEdgeClientCertDir, 0700)
	_ = writeSecretFile(keyPath, []byte(keyPEM+"\n"), 0600)
	_ = os.WriteFile(certPath, []byte(certPEM+"\n"), 0600)
	return certPEM, keyPEM, nil
}

func injectHostedEdgeClientMtlsCert(userData string) string {
	if strings.Contains(userData, "client_cert:") || !strings.Contains(userData, "axonwall:") {
		return userData
	}
	edgeID := extractHostedEdgeID(userData)
	if edgeID == "" {
		return userData
	}
	certPEM, keyPEM, err := ensureHostedEdgeClientMtlsCert(edgeID)
	if err != nil || certPEM == "" || keyPEM == "" {
		return userData
	}
	lines := strings.Split(strings.ReplaceAll(userData, "\r\n", "\n"), "\n")
	var out []string
	injected := false
	inAxonwall := false
	for _, line := range lines {
		out = append(out, line)
		if strings.TrimSpace(line) == "axonwall:" {
			inAxonwall = true
			continue
		}
		if inAxonwall && !injected {
			if len(line) > 0 && line[0] != ' ' && line[0] != '\t' {
				inAxonwall = false
				continue
			}
			if strings.HasPrefix(strings.TrimSpace(line), "id:") {
				out = append(out, "  client_cert: |")
				for _, pl := range strings.Split(certPEM, "\n") {
					out = append(out, "    "+pl)
				}
				out = append(out, "  client_key: |")
				for _, kl := range strings.Split(keyPEM, "\n") {
					out = append(out, "    "+kl)
				}
				injected = true
			}
		}
	}
	return strings.Join(out, "\n")
}

func writeFwCfgFiles(fwCfg map[string]string) error {
	for rawPath, content := range fwCfg {
		cleanPath := filepath.Clean(strings.TrimSpace(rawPath))
		if !isAllowedQemuFwCfgPath(cleanPath) {
			return fmt.Errorf("fw_cfg file path %q is outside permitted directories (/run/eluvixos/{fwcfg,edge,cloudinit}/, /var/lib/eluvixos/{cloudinit,edge}/)", cleanPath)
		}
		if cleanPath == "/run/eluvixos/edge/user-data" {
			content = injectHostedEdgeClientMtlsCert(content)
		}
		if err := os.MkdirAll(filepath.Dir(cleanPath), 0700); err != nil {
			return fmt.Errorf("failed to create fw_cfg directory for %s: %w", cleanPath, err)
		}
		if err := os.WriteFile(cleanPath, []byte(content), 0600); err != nil {
			return fmt.Errorf("failed to write fw_cfg file %s: %w", cleanPath, err)
		}
	}
	return nil
}

// RegisterCTSpecValidated validates and persists a compiled specification for an LXC container.
func (m *VirtManager) RegisterCTSpecValidated(spec CompiledCtSpec) error {
	validated, err := validateAndNormalizeCTSpec(spec)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ctSpecs[validated.CTID] = validated
	m.savePersistedSpecsLocked()
	return nil
}

// RegisterCTSpec stores or updates the compiled specification for an LXC container
func (m *VirtManager) RegisterCTSpec(spec CompiledCtSpec) {
	if err := m.RegisterCTSpecValidated(spec); err != nil {
		log.Printf("Rejected invalid container spec in RegisterCTSpec (CTID %d): %v", spec.CTID, err)
	}
}

func isPidRunning(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil
}

func readPidFile(path string) int {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		return 0
	}
	return pid
}

// waitForQmpSocket polls for the QMP socket QEMU creates after daemonizing
// and verifies the QEMU pid from the pidfile is still alive. With
// -daemonize the parent exits 0 once the child forks, so post-fork failures
// (socket bind conflicts, pidfile failure) are invisible to the launch
// command's exit code and this wait is the only liveness check (A-M25).
func waitForQmpSocket(qmpSock, pidFile string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		if _, err := os.Stat(qmpSock); err == nil {
			if pid := readPidFile(pidFile); pid > 0 && !isPidRunning(pid) {
				return fmt.Errorf("QMP socket %s appeared but QEMU pid %d from %s is no longer running", qmpSock, pid, pidFile)
			}
			return nil
		}
		if time.Now().After(deadline) {
			if pid := readPidFile(pidFile); pid > 0 && !isPidRunning(pid) {
				return fmt.Errorf("QMP socket %s did not appear within %s and QEMU pid %d from %s is no longer running; QEMU died after daemonizing", qmpSock, timeout, pid, pidFile)
			}
			return fmt.Errorf("QMP socket %s did not appear within %s; QEMU may have died after daemonizing", qmpSock, timeout)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// SendQMPCommand sends a JSON-RPC command over QMP Unix domain socket
func SendQMPCommand(socketPath string, command string, args map[string]any) (map[string]any, error) {
	conn, err := net.DialTimeout("unix", socketPath, 2*time.Second)
	if err != nil {
		return nil, fmt.Errorf("qmp socket connect failed: %v", err)
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	reader := bufio.NewReader(conn)

	// Read initial QMP greeting banner line
	_, _ = reader.ReadString('\n')

	// Send qmp_capabilities handshake
	handshake := []byte(`{"execute":"qmp_capabilities"}` + "\n")
	if _, err := conn.Write(handshake); err != nil {
		return nil, fmt.Errorf("qmp handshake write failed: %v", err)
	}
	// Read handshake response, skipping any asynchronous QMP event lines
	for i := 0; i < 8; i++ {
		line, err := reader.ReadString('\n')
		if err != nil {
			break
		}
		var msg map[string]any
		if json.Unmarshal([]byte(line), &msg) == nil {
			if _, isEvent := msg["event"]; isEvent {
				continue
			}
		}
		break
	}

	reqObj := map[string]any{
		"execute": command,
	}
	if args != nil {
		reqObj["arguments"] = args
	}
	reqData, _ := json.Marshal(reqObj)
	reqData = append(reqData, '\n')

	if _, err := conn.Write(reqData); err != nil {
		return nil, fmt.Errorf("qmp command write failed: %v", err)
	}

	for i := 0; i < 16; i++ {
		line, err := reader.ReadString('\n')
		if err != nil && len(line) == 0 {
			return nil, fmt.Errorf("qmp command read failed: %v", err)
		}
		var resp map[string]any
		if err := json.Unmarshal([]byte(line), &resp); err != nil {
			return map[string]any{"raw": strings.TrimSpace(line)}, nil
		}
		if _, isEvent := resp["event"]; isEvent {
			continue
		}
		return resp, nil
	}
	return nil, fmt.Errorf("qmp command read exceeded event limit")
}

func resolveSafeVirtioFsHostPath(rawHostPath string) (string, error) {
	trimmed := strings.TrimSpace(rawHostPath)
	if trimmed == "" || strings.Contains(trimmed, "..") || strings.ContainsRune(trimmed, '\x00') {
		return "", fmt.Errorf("invalid virtiofs hostPath %q", rawHostPath)
	}
	resolved, err := filepath.EvalSymlinks(trimmed)
	if err != nil {
		return "", fmt.Errorf("virtiofs hostPath %q cannot be resolved: %w", rawHostPath, err)
	}
	if virtMntRoot == "/mnt" {
		if !underMnt(resolved) {
			return "", fmt.Errorf("virtiofs hostPath %q (resolved %q) must reside under /mnt", rawHostPath, resolved)
		}
	} else if !pathMatchesResolvedPrefix(resolved, virtMntRoot+"/") {
		return "", fmt.Errorf("virtiofs hostPath %q (resolved %q) must reside under %s", rawHostPath, resolved, virtMntRoot)
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.IsDir() {
		return "", fmt.Errorf("virtiofs hostPath %q is not an existing directory", resolved)
	}
	return resolved, nil
}
func (m *VirtManager) StartVM(vmid int, user string) (string, error) {
	m.setManualStopped(vmid, false)
	m.mu.Lock()
	spec, exists := m.vmSpecs[vmid]
	m.mu.Unlock()

	pidFile := filepath.Join(virtPidDir, fmt.Sprintf("vm-%d.pid", vmid))

	// A-L22: claim the start before the pid check — and before the
	// spec check below, so a second StartVM for a VM whose start is
	// already in flight is refused as "already in progress" even
	// though the spec lookup would fail first. The task below runs
	// asynchronously, so without this flag a second concurrent
	// StartVM would pass the pid check (no pidfile yet) and launch
	// a second QEMU for the same VM.
	m.startMu.Lock()
	if m.startingVMs == nil {
		m.startingVMs = make(map[int]bool)
	}
	if m.startingVMs[vmid] {
		m.startMu.Unlock()
		return "", fmt.Errorf("VM %d start already in progress", vmid)
	}
	m.startingVMs[vmid] = true
	m.startMu.Unlock()
	clearStarting := func() {
		m.startMu.Lock()
		delete(m.startingVMs, vmid)
		m.startMu.Unlock()
	}

	if !exists {
		// A-M26 / C-D1: refuse to boot a VM with no registered spec.
		// The old code invented a generic 2 vCPU / 2048 MB diskless,
		// NIC-less QEMU spec here, so a failed or skipped register
		// silently booted a VM the operator never configured (and
		// which ListVMs never showed, since it only lists configured
		// VMs). Callers must register a spec first; a failed register
		// now returns an error instead of success.
		clearStarting()
		return "", fmt.Errorf("VM %d has no registered spec; refusing to boot a generic fallback VM (register a spec first)", vmid)
	}

	if spec.Runtime == "libvirt" {
		if !m.isLibvirtPluginEnabled() {
			clearStarting()
			return "", fmt.Errorf("libvirt plugin is not enabled; enable the 'libvirt' plugin first")
		}
		if !libvirtAvailable() {
			clearStarting()
			return "", fmt.Errorf("libvirt runtime unavailable: virsh / qemu:///system is not reachable")
		}
		if st, pid := libvirtState(vmid); st == "running" || st == "paused" {
			clearStarting()
			return "", fmt.Errorf("VM %d is already %s in libvirt (PID %d)", vmid, st, pid)
		}
		upid := m.taskMgr.StartTask("qmstart", strconv.Itoa(vmid), user, func(logger func(format string, args ...any)) error {
			defer clearStarting()
			logger("Starting VM %d (%s) via libvirt runtime...", vmid, spec.Name)
			defaultPool := m.getDefaultPool()
			if err := libvirtDefineAndStart(spec, defaultPool, logger); err != nil {
				logger("Libvirt start failed for VM %d: %v", vmid, err)
				return err
			}
			m.mu.Lock()
			m.vmStartTimes[vmid] = time.Now().Unix()
			m.mu.Unlock()
			logger("VM %d started under libvirt domain %s.", vmid, libvirtDomainName(vmid))
			return nil
		})
		return upid, nil
	}

	// R5-C-L4: verify the pidfile PID is really QEMU for this VM
	// (cmdline check, like StopVM) instead of a bare kill(pid, 0) —
	// a recycled PID made StartVM refuse to boot a VM that was not
	// running. Fall back to a /proc scan so a QEMU orphaned from its
	// pidfile is still detected.
	if pid := readPidFile(pidFile); pid > 0 && isQemuProcessForVM(pid, vmid) {
		clearStarting()
		return "", fmt.Errorf("VM %d is already running (PID %d)", vmid, pid)
	}
	if scanned := findQemuPidForVM(vmid); scanned > 0 {
		clearStarting()
		return "", fmt.Errorf("VM %d is already running (PID %d)", vmid, scanned)
	}

	upid := m.taskMgr.StartTask("qmstart", strconv.Itoa(vmid), user, func(logger func(format string, args ...any)) error {
		// Release the claim when the start task finishes (success
		// or failure) so a later retry is not blocked forever.
		defer clearStarting()
		logger("Starting VM %d (%s)...", vmid, spec.Name)

		// 1. Ensure ZVOL disks exist
		for idx, disk := range spec.Disks {
			pool := disk.Pool
			if pool == "" {
				pool = m.getDefaultPool()
			}
			if !validZfsPoolName(pool) {
				return fmt.Errorf("invalid ZFS pool name: %s", pool)
			}
			zvolName := disk.Zvol
			if zvolName == "" {
				zvolName = fmt.Sprintf("%s/vms/vm-%d-disk-%d", pool, vmid, idx)
			}
			if !validZfsPath(zvolName, true) {
				return fmt.Errorf("invalid ZFS zvol path: %s", zvolName)
			}
			devPath := fmt.Sprintf("/dev/zvol/%s", zvolName)

			if _, err := os.Stat(devPath); os.IsNotExist(err) {
				sizeGb := disk.SizeGb
				if sizeGb <= 0 {
					sizeGb = 32
				}
				logger("Provisioning ZVOL disk %s (%d GB)...", zvolName, sizeGb)
				cmd := exec.Command("zfs", "create", "-p", "-V", fmt.Sprintf("%dG", sizeGb),
					"-o", "compression=lz4", "-o", "volblocksize=16k", zvolName)
				if out, err := cmd.CombinedOutput(); err != nil {
					logger("Failed to create ZVOL %s: %s", zvolName, string(out))
					return fmt.Errorf("zvol creation failed: %v", err)
				}
				logger("ZVOL %s created successfully.", zvolName)
			}
		}

		// 2. Prepare Cloud-Init ISO if configured
		if spec.CloudInit != nil {
			_ = os.MkdirAll("/run/eluvixos", 0750)
			ciDir := fmt.Sprintf("/run/eluvixos/ci-vm-%d", vmid)
			_ = os.MkdirAll(ciDir, 0700)
			defer os.RemoveAll(ciDir)

			metaYaml := spec.CloudInit.MetaData
			if metaYaml == "" {
				metaYaml = fmt.Sprintf("instance-id: vm-%d\nlocal-hostname: %s\n", vmid, sanitizeCloudInitScalar(spec.Name))
			}
			_ = os.WriteFile(filepath.Join(ciDir, "meta-data"), []byte(metaYaml), 0600)

			var userYaml string
			if spec.CloudInit.UserData != "" {
				userYaml = spec.CloudInit.UserData
			} else {
				ciUser := spec.CloudInit.User
				if strings.TrimSpace(ciUser) == "" {
					ciUser = "axonwall"
				}
				userYaml = fmt.Sprintf("#cloud-config\nhostname: %s\nmanage_etc_hosts: true\nusers:\n  - name: %s\n    sudo: ALL=(ALL) NOPASSWD:ALL\n    shell: /bin/bash\n",
					sanitizeCloudInitScalar(spec.Name), sanitizeCloudInitScalar(ciUser))
				if spec.CloudInit.Password != "" {
					userYaml += fmt.Sprintf("    plain_text_passwd: %s\n    lock_passwd: false\n", sanitizeCloudInitScalar(spec.CloudInit.Password))
				}
				if len(spec.CloudInit.SshKeys) > 0 {
					userYaml += "    ssh_authorized_keys:\n"
					for _, k := range spec.CloudInit.SshKeys {
						if trimmedKey := strings.TrimSpace(k); trimmedKey != "" {
							userYaml += fmt.Sprintf("      - %s\n", sanitizeCloudInitScalar(trimmedKey))
						}
					}
				}
				if spec.CloudInit.CustomPayload != "" {
					userYaml += "\n" + spec.CloudInit.CustomPayload + "\n"
				}
			}
			_ = os.WriteFile(filepath.Join(ciDir, "user-data"), []byte(userYaml), 0600)

			netYaml := spec.CloudInit.NetworkConfig
			if netYaml == "" {
				netYaml = "version: 2\nethernets:\n  eth0:\n    dhcp4: true\n"
				if spec.CloudInit.IpConfig != "dhcp" && spec.CloudInit.IpConfig != "" {
					netYaml = fmt.Sprintf("version: 2\nethernets:\n  eth0:\n    dhcp4: false\n    addresses: [%s]\n", sanitizeCloudInitScalar(spec.CloudInit.IpConfig))
					if spec.CloudInit.Gateway != "" {
						netYaml += fmt.Sprintf("    gateway4: %s\n", sanitizeCloudInitScalar(spec.CloudInit.Gateway))
					}
				}
			}
			_ = os.WriteFile(filepath.Join(ciDir, "network-config"), []byte(netYaml), 0600)

			isoPath := fmt.Sprintf("/var/lib/eluvixos/cloudinit/vm-%d-cidata.iso", vmid)
			logger("Generating Cloud-Init NoCloud ISO %s...", isoPath)
			cmdIso := exec.Command("genisoimage", "-output", isoPath, "-volid", "cidata", "-joliet", "-rock",
				filepath.Join(ciDir, "meta-data"), filepath.Join(ciDir, "user-data"), filepath.Join(ciDir, "network-config"))
			if out, err := cmdIso.CombinedOutput(); err != nil {
				// Fallback to xorriso
				cmdXorriso := exec.Command("xorriso", "-as", "mkisofs", "-output", isoPath, "-volid", "cidata", "-joliet", "-rock",
					filepath.Join(ciDir, "meta-data"), filepath.Join(ciDir, "user-data"), filepath.Join(ciDir, "network-config"))
				if outX, errX := cmdXorriso.CombinedOutput(); errX != nil {
					logger("Warning: ISO generator unavailable (genisoimage/xorriso): %s / %s", string(out), string(outX))
				} else {
					_ = os.Chmod(isoPath, 0600)
				}
			} else {
				_ = os.Chmod(isoPath, 0600)
			}
		}

		// 2b. Write fw_cfg files if present (with 0600 permissions)
		if len(spec.FwCfg) > 0 {
			if err := writeFwCfgFiles(spec.FwCfg); err != nil {
				logger("Failed to write fw_cfg files: %v", err)
				return err
			}
		}

		// 2c. Initialize OVMF NVRAM if needed
		ensureOvmfNvram(vmid, spec.Args)

		// 2d. Spawn swtpm emulator daemon if TPM 2.0 is enabled on the VM
		hasTpmArg := spec.Tpm2
		for _, a := range spec.Args {
			if strings.Contains(a, "swtpm/vm-") {
				hasTpmArg = true
				break
			}
		}
		if hasTpmArg {
			if swtpmBin, lookErr := exec.LookPath("swtpm"); lookErr == nil {
				tpmStateDir := fmt.Sprintf("/var/lib/eluvixos/tpm/vm-%d", vmid)
				tpmSock := fmt.Sprintf("/run/eluvixos/swtpm/vm-%d.sock", vmid)
				tpmPidFile := fmt.Sprintf("/run/eluvixos/swtpm/vm-%d.pid", vmid)
				_ = os.MkdirAll(tpmStateDir, 0700)
				_ = os.MkdirAll("/run/eluvixos/swtpm", 0755)
				_ = os.Remove(tpmSock)
				_ = os.Remove(tpmPidFile)
				if err := exec.Command(swtpmBin, "socket", "--tpm2", "--tpmstate", "dir="+tpmStateDir,
					"--ctrl", "type=unixio,path="+tpmSock, "--pid", "file="+tpmPidFile, "--daemon").Run(); err != nil {
					logger("Warning: swtpm failed to start for VM %d: %v", vmid, err)
				} else if swtpmPid := readPidFile(tpmPidFile); swtpmPid > 0 {
					m.recordSwtpmPid(vmid, swtpmPid)
				}
			}
		}

		startSucceeded := false
		defer func() {
			if !startSucceeded {
				m.stopVirtiofsForVM(vmid)
				m.stopSwtpmForVM(vmid)
			}
		}()

		// 2e. Spawn virtiofsd helper daemons for ZFS host dataset VirtioFS shares
		if len(spec.VirtioFsShares) > 0 {
			if vfsBin, lookErr := exec.LookPath("virtiofsd"); lookErr == nil {
				_ = os.MkdirAll("/run/eluvixos/virtiofs", 0755)
				for _, sh := range spec.VirtioFsShares {
					resolvedHost, hostErr := resolveSafeVirtioFsHostPath(sh.HostPath)
					if hostErr != nil {
						return hostErr
					}
					safeTag := strings.Map(func(r rune) rune {
						if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
							return r
						}
						return '_'
					}, sh.Tag)
					vfsSock := fmt.Sprintf("/run/eluvixos/virtiofs/vm-%d-%s.sock", vmid, safeTag)
					_ = os.Remove(vfsSock)
					vfsArgs := []string{"--socket-path=" + vfsSock, "--shared-dir=" + resolvedHost, "--sandbox=namespace"}
					if sh.ReadOnly {
						vfsArgs = append(vfsArgs, "--readonly")
					}
					vfsCmd := exec.Command(vfsBin, vfsArgs...)
					if startErr := vfsCmd.Start(); startErr == nil {
						if vfsCmd.Process != nil {
							m.recordVirtiofsPid(vmid, vfsCmd.Process.Pid)
						}
						go func(c *exec.Cmd) { _ = c.Wait() }(vfsCmd)
					}
				}
			}
		}

		// 3. Clear stale sockets
		_ = os.Remove(filepath.Join(virtQmpSocketDir, fmt.Sprintf("vm-%d.sock", vmid)))
		_ = os.Remove(fmt.Sprintf("/run/eluvixos/vnc/vm-%d.sock", vmid))
		_ = os.Remove(fmt.Sprintf("/run/eluvixos/serial/vm-%d.sock", vmid))
		_ = os.Remove(pidFile)

		// 4. Launch QEMU daemon
		binary := spec.Binary
		switch binary {
		case "", "qemu-system-x86_64", "/usr/bin/qemu-system-x86_64":
			binary = "/usr/bin/qemu-system-x86_64"
		case "qemu-system-aarch64", "/usr/bin/qemu-system-aarch64":
			binary = "/usr/bin/qemu-system-aarch64"
		default:
			return fmt.Errorf("disallowed QEMU binary: %s", binary)
		}

		if err := validateSafeQemuArgsForVM(spec.Args, vmid); err != nil {
			return err
		}
		qemuArgs := ensurePidFileArg(ensureDaemonizeArg(spec.Args), pidFile)
		qemuArgs = ensureHostedEdgeDevNodesInitrd(qemuArgs, "/run/eluvixos/edge/devnodes.cpio", logger)
		logger("Executing %s with %d arguments...", binary, len(qemuArgs))
		cmd := exec.Command(binary, qemuArgs...)
		if out, err := cmd.CombinedOutput(); err != nil {
			logger("QEMU launch error: %s (%v)", string(out), err)
			return fmt.Errorf("qemu failed: %s (%v)", string(out), err)
		}

		// 4b. Attach TAP interfaces to their target host bridges
		for _, tapDev := range extractTapDevicesFromArgs(qemuArgs) {
			bridgeName := ""
			if spec.Bridges != nil {
				bridgeName = strings.TrimSpace(spec.Bridges[tapDev])
			}
			if bridgeName == "" {
				if strings.Contains(tapDev, "wan") {
					bridgeName = "br-wan"
				} else {
					bridgeName = "br-lan"
				}
			}
			vlanTag := 0
			if spec.VlanTags != nil {
				vlanTag = spec.VlanTags[tapDev]
			}
			ensureUniqueDelegatedBridgeMemberMacs(bridgeName, tapDev, qemuArgs, logger)
			if err := AttachTapToBridge(tapDev, bridgeName, vlanTag); err != nil {
				// Fallback to br0 if br-lan does not exist yet
				if bridgeName == "br-lan" {
					_ = AttachTapToBridge(tapDev, "br0", vlanTag)
				} else {
					logger("Warning: failed to attach tap %s to bridge %s: %v", tapDev, bridgeName, err)
				}
			} else {
				logger("Attached tap %s to bridge %s (VLAN %d).", tapDev, bridgeName, vlanTag)
			}
		}

		// Wait briefly and verify QMP socket
		qmpSock := filepath.Join(virtQmpSocketDir, fmt.Sprintf("vm-%d.sock", vmid))
		// A-M25: a missing QMP socket means QEMU died after
		// daemonizing (the parent exits 0 once the child forks), so
		// this must fail the start task instead of warning and
		// reporting success.
		if err := waitForQmpSocket(qmpSock, pidFile, 2*time.Second); err != nil {
			logger("VM %d failed to start: %v", vmid, err)
			return err
		}
		startSucceeded = true
		logger("VM %d launched successfully. QMP & VNC sockets online.", vmid)
		m.mu.Lock()
		m.vmStartTimes[vmid] = time.Now().Unix()
		m.mu.Unlock()
		return nil
	})

	return upid, nil
}

// StopVM initiates graceful shutdown via QMP or immediate termination.
// R5-C-M4: the stop is verified before it is reported. The pidfile PID
// is signalled only when its cmdline proves it is QEMU for this VM;
// when the pidfile is missing, stale, or recycled, a /proc scan
// locates the QEMU process instead. After signalling, StopVM re-checks
// that no QEMU for the VM remains — and only then deletes the
// pidfile/socket and returns success. If the QEMU cannot be verified
// dead, the task returns an error and the pidfile is left in place, so
// StartVM cannot double-boot the same VMID on the same ZVOL.
func (m *VirtManager) StopVM(vmid int, force bool, user string) (string, error) {
	m.setManualStopped(vmid, true)
	m.mu.RLock()
	spec, specExists := m.vmSpecs[vmid]
	m.mu.RUnlock()
	if specExists && spec.Runtime == "libvirt" {
		if !libvirtAvailable() {
			return "", fmt.Errorf("libvirt runtime unavailable: virsh / qemu:///system is not reachable")
		}
		upid := m.taskMgr.StartTask("qmstop", strconv.Itoa(vmid), user, func(logger func(format string, args ...any)) error {
			logger("Stopping libvirt VM %d (force=%v)...", vmid, force)
			if err := libvirtStop(vmid, force); err != nil {
				logger("Libvirt stop failed for VM %d: %v", vmid, err)
				return err
			}
			logger("Libvirt VM %d stopped.", vmid)
			return nil
		})
		return upid, nil
	}

	qmpSock := filepath.Join(virtQmpSocketDir, fmt.Sprintf("vm-%d.sock", vmid))
	pidFile := filepath.Join(virtPidDir, fmt.Sprintf("vm-%d.pid", vmid))
	pid := readPidFile(pidFile)

	upid := m.taskMgr.StartTask("qmstop", strconv.Itoa(vmid), user, func(logger func(format string, args ...any)) error {
		// Resolve the process to signal: the verified pidfile PID,
		// else a QEMU for this VM found by a /proc scan.
		targetPid := 0
		if pid > 0 && isQemuProcessForVM(pid, vmid) {
			targetPid = pid
		} else {
			if pid > 0 {
				logger("Warning: PID %d in %s does not match QEMU cmdline for VM %d; refusing to signal recycled PID.", pid, pidFile, vmid)
			}
			if scanned := findQemuPidForVM(vmid); scanned > 0 {
				targetPid = scanned
				logger("Found QEMU for VM %d via /proc scan (PID %d); pidfile is missing or stale.", vmid, scanned)
			}
		}
		cleanup := func() {
			m.stopVirtiofsForVM(vmid)
			m.stopSwtpmForVM(vmid)
			_ = os.Remove(pidFile)
			_ = os.Remove(qmpSock)
		}
		verifyStopped := func() error {
			if err := waitForQemuGone(vmid, targetPid, 5*time.Second); err != nil {
				logger("Stop verification failed for VM %d: %v. Leaving pidfile %s in place so the VM cannot be double-booted.", vmid, err, pidFile)
				return err
			}
			return nil
		}
		if force {
			logger("Force terminating VM %d (PID %d)...", vmid, targetPid)
			_, _ = SendQMPCommand(qmpSock, "quit", nil)
			if targetPid > 0 {
				_ = syscall.Kill(targetPid, syscall.SIGKILL)
			}
			if err := verifyStopped(); err != nil {
				return err
			}
			cleanup()
			logger("VM %d force killed.", vmid)
			return nil
		}

		logger("Sending ACPI powerdown to VM %d...", vmid)
		if _, err := SendQMPCommand(qmpSock, "system_powerdown", nil); err != nil {
			logger("QMP powerdown failed: %v. Falling back to SIGTERM...", err)
			if targetPid > 0 {
				_ = syscall.Kill(targetPid, syscall.SIGTERM)
			}
		}

		// Wait up to 10 seconds for clean exit (whether the QEMU was
		// located via the pidfile or the /proc scan).
		for i := 0; i < 20; i++ {
			time.Sleep(500 * time.Millisecond)
			if !qemuStillRunning(vmid, targetPid) {
				logger("VM %d shut down cleanly.", vmid)
				cleanup()
				return nil
			}
		}

		// Still running: re-resolve the process (the pidfile PID may
		// have been recycled, or the QEMU may only be findable by
		// scan now) and force-quit it.
		if targetPid <= 0 || !isQemuProcessForVM(targetPid, vmid) {
			targetPid = findQemuPidForVM(vmid)
		}
		logger("VM %d still running after 10s. Issuing force quit...", vmid)
		_, _ = SendQMPCommand(qmpSock, "quit", nil)
		if targetPid > 0 && isQemuProcessForVM(targetPid, vmid) {
			_ = syscall.Kill(targetPid, syscall.SIGKILL)
		}
		if err := verifyStopped(); err != nil {
			return err
		}
		cleanup()
		logger("VM %d stopped.", vmid)
		return nil
	})

	return upid, nil
}

// ResetVM issues hardware reset via QMP or libvirt
func (m *VirtManager) ResetVM(vmid int) error {
	m.mu.RLock()
	spec, specExists := m.vmSpecs[vmid]
	m.mu.RUnlock()
	if specExists && spec.Runtime == "libvirt" {
		if !libvirtAvailable() {
			return fmt.Errorf("libvirt runtime unavailable: virsh / qemu:///system is not reachable")
		}
		return libvirtReset(vmid)
	}
	qmpSock := filepath.Join(virtQmpSocketDir, fmt.Sprintf("vm-%d.sock", vmid))
	_, err := SendQMPCommand(qmpSock, "system_reset", nil)
	return err
}

// RestartHostedEdgeVM performs a full stop + cold boot of Hosted Edge VM 100 so QEMU
// reloads updated fw_cfg user-data, mTLS client certificates, and /usr/lib/eluvixos/edge/init-overlay.
func (m *VirtManager) RestartHostedEdgeVM() error {
	m.mu.RLock()
	spec, exists := m.vmSpecs[100]
	m.mu.RUnlock()
	if !exists {
		return fmt.Errorf("hosted edge VM 100 is not registered")
	}

	if spec.Runtime == "libvirt" {
		if st, _ := libvirtState(100); st == "running" || st == "paused" {
			if stopUpid, err := m.StopVM(100, true, "system-self-heal"); err == nil {
				_ = m.waitTaskCompletion(stopUpid, 10*time.Second)
			}
		}
		startUpid, err := m.StartVM(100, "system-self-heal")
		if err != nil {
			return err
		}
		if err := m.waitTaskCompletion(startUpid, 15*time.Second); err != nil {
			return err
		}
		deadline := time.Now().Add(8 * time.Second)
		for time.Now().Before(deadline) {
			if st, _ := libvirtState(100); st == "running" {
				return nil
			}
			time.Sleep(200 * time.Millisecond)
		}
		return fmt.Errorf("hosted edge VM 100 (libvirt) did not reach running state within 8s")
	}

	pidFile := filepath.Join(virtPidDir, "vm-100.pid")
	if pid := readPidFile(pidFile); pid > 0 && isPidRunning(pid) {
		_, _ = m.StopVM(100, true, "system-self-heal")
		deadline := time.Now().Add(6 * time.Second)
		for time.Now().Before(deadline) {
			if p := readPidFile(pidFile); p <= 0 || !isPidRunning(p) {
				break
			}
			time.Sleep(150 * time.Millisecond)
		}
		if p := readPidFile(pidFile); p > 0 && isPidRunning(p) {
			_ = syscall.Kill(p, syscall.SIGKILL)
			time.Sleep(200 * time.Millisecond)
		}
		_ = os.Remove(pidFile)
	}

	if _, err := m.StartVM(100, "system-self-heal"); err != nil {
		return err
	}
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if p := readPidFile(pidFile); p > 0 && isPidRunning(p) {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return fmt.Errorf("hosted edge VM 100 did not start within 8s")
}

// PauseVM suspends VM execution via QMP or libvirt
func (m *VirtManager) PauseVM(vmid int) error {
	m.mu.RLock()
	spec, specExists := m.vmSpecs[vmid]
	m.mu.RUnlock()
	if specExists && spec.Runtime == "libvirt" {
		if !libvirtAvailable() {
			return fmt.Errorf("libvirt runtime unavailable: virsh / qemu:///system is not reachable")
		}
		return libvirtSuspend(vmid)
	}
	qmpSock := filepath.Join(virtQmpSocketDir, fmt.Sprintf("vm-%d.sock", vmid))
	_, err := SendQMPCommand(qmpSock, "stop", nil)
	return err
}

// ResumeVM resumes suspended VM execution via QMP or libvirt
func (m *VirtManager) ResumeVM(vmid int) error {
	m.mu.RLock()
	spec, specExists := m.vmSpecs[vmid]
	m.mu.RUnlock()
	if specExists && spec.Runtime == "libvirt" {
		if !libvirtAvailable() {
			return fmt.Errorf("libvirt runtime unavailable: virsh / qemu:///system is not reachable")
		}
		return libvirtResume(vmid)
	}
	qmpSock := filepath.Join(virtQmpSocketDir, fmt.Sprintf("vm-%d.sock", vmid))
	_, err := SendQMPCommand(qmpSock, "cont", nil)
	return err
}

// ListVMs reports live status for all configured/running VMs
func (m *VirtManager) ListVMs() []VMStatus {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var result []VMStatus

	for vmid, spec := range m.vmSpecs {
		runtimeMode := strings.TrimSpace(spec.Runtime)
		if runtimeMode == "" {
			runtimeMode = "native"
		}

		status := "stopped"
		uptime := int64(0)
		displayPid := 0

		if runtimeMode == "libvirt" {
			lvStatus, lvPid := libvirtState(vmid)
			status = lvStatus
			displayPid = lvPid
			if status == "running" || status == "paused" {
				if startTime, ok := m.vmStartTimes[vmid]; ok {
					uptime = time.Now().Unix() - startTime
				}
			}
		} else {
			pidFile := filepath.Join(virtPidDir, fmt.Sprintf("vm-%d.pid", vmid))
			pid := readPidFile(pidFile)
			// R5-C-L4: verify the pidfile PID is really QEMU for this
			// VM instead of a bare kill(pid, 0) — a recycled PID made
			// ListVMs report a stopped VM as "running". Fall back to a
			// /proc scan so a QEMU orphaned from its pidfile still
			// shows as running, under its real PID.
			runningPid := 0
			if pid > 0 && isQemuProcessForVM(pid, vmid) {
				runningPid = pid
			} else if scanned := findQemuPidForVM(vmid); scanned > 0 {
				runningPid = scanned
			}
			running := runningPid > 0
			displayPid = pid
			if running {
				displayPid = runningPid
				status = "running"
				if startTime, ok := m.vmStartTimes[vmid]; ok {
					uptime = time.Now().Unix() - startTime
				}
			}
		}

		qmpSock := filepath.Join(virtQmpSocketDir, fmt.Sprintf("vm-%d.sock", vmid))
		vncSock := fmt.Sprintf("/run/eluvixos/vnc/vm-%d.sock", vmid)
		serialSock := fmt.Sprintf("/run/eluvixos/serial/vm-%d.sock", vmid)
		qgaSock := filepath.Join(virtQgaSocketDir, fmt.Sprintf("vm-%d.sock", vmid))
		if runtimeMode == "libvirt" {
			qmpSock = ""
			vncSock = libvirtVncSocketPath(vmid)
			serialSock = libvirtSerialSocketPath(vmid)
			qgaSock = libvirtQgaSocketPath(vmid)
		}

		agentRunning := false
		if _, err := os.Stat(qgaSock); err == nil {
			agentRunning = true
		}

		result = append(result, VMStatus{
			VMID:          vmid,
			Name:          spec.Name,
			Runtime:       runtimeMode,
			Status:        status,
			PID:           displayPid,
			Cores:         spec.Cores,
			MemoryMb:      spec.MemoryMb,
			UptimeSeconds: uptime,
			QmpSocket:     qmpSock,
			VncSocket:     vncSock,
			SerialSocket:  serialSock,
			AgentRunning:  agentRunning,
		})
	}

	return result
}

// StartContainer launches an LXC system container (provisioning ZFS rootfs & /var/lib/lxc/<ctid>/config if needed)
func (m *VirtManager) StartContainer(ctid int, user string) (string, error) {
	m.mu.RLock()
	spec, hasSpec := m.ctSpecs[ctid]
	defaultPool := m.defaultPool
	m.mu.RUnlock()

	upid := m.taskMgr.StartTask("pctstart", strconv.Itoa(ctid), user, func(logger func(format string, args ...any)) error {
		logger("Starting LXC Container %d...", ctid)
		if hasSpec {
			pool := spec.RootfsPool
			if pool == "" {
				pool = defaultPool
			}
			if validZfsPoolName(pool) {
				ds := fmt.Sprintf("%s/lxc/subvol-%d-disk-0", pool, ctid)
				if _, lookErr := exec.LookPath("zfs"); lookErr == nil {
					if exec.Command("zfs", "list", "-H", ds).Run() != nil {
						_ = exec.Command("zfs", "create", "-p", "-o", "compression=lz4", ds).Run()
					}
				}
			}
			if spec.LxcConfig != "" {
				if err := validateLxcConfig(spec.LxcConfig); err != nil {
					return err
				}
				ctDir := fmt.Sprintf("/var/lib/lxc/%d", ctid)
				_ = os.MkdirAll(ctDir, 0750)
				_ = os.WriteFile(filepath.Join(ctDir, "config"), []byte(spec.LxcConfig), 0640)
			}
		}
		cmd := exec.Command("lxc-start", "-n", strconv.Itoa(ctid), "-d")
		if out, err := cmd.CombinedOutput(); err != nil {
			logger("lxc-start error: %s (%v)", string(out), err)
			return fmt.Errorf("lxc-start failed: %s", string(out))
		}
		logger("LXC Container %d started successfully.", ctid)
		return nil
	})
	return upid, nil
}

// StopContainer shuts down or kills an LXC system container
func (m *VirtManager) StopContainer(ctid int, force bool, user string) (string, error) {
	upid := m.taskMgr.StartTask("pctstop", strconv.Itoa(ctid), user, func(logger func(format string, args ...any)) error {
		args := []string{"-n", strconv.Itoa(ctid)}
		if force {
			args = append(args, "-k")
			logger("Killing LXC Container %d...", ctid)
		} else {
			logger("Stopping LXC Container %d...", ctid)
		}
		cmd := exec.Command("lxc-stop", args...)
		if out, err := cmd.CombinedOutput(); err != nil {
			logger("lxc-stop error: %s (%v)", string(out), err)
			return fmt.Errorf("lxc-stop failed: %s", string(out))
		}
		logger("LXC Container %d stopped.", ctid)
		return nil
	})
	return upid, nil
}

// ListContainers reports live status for all LXC containers
func (m *VirtManager) ListContainers() []ContainerStatus {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var result []ContainerStatus

	for ctid, spec := range m.ctSpecs {
		status := "stopped"
		pid := 0
		ip := ""

		// Check if lxc-info reports running
		if out, err := exec.Command("lxc-info", "-n", strconv.Itoa(ctid), "-s", "-p", "-i").CombinedOutput(); err == nil {
			outStr := string(out)
			if strings.Contains(outStr, "RUNNING") {
				status = "running"
			}
			for _, line := range strings.Split(outStr, "\n") {
				line = strings.TrimSpace(line)
				if strings.HasPrefix(line, "PID:") {
					pidStr := strings.TrimSpace(strings.TrimPrefix(line, "PID:"))
					pid, _ = strconv.Atoi(pidStr)
				}
				if strings.HasPrefix(line, "IP:") {
					ip = strings.TrimSpace(strings.TrimPrefix(line, "IP:"))
				}
			}
		}

		result = append(result, ContainerStatus{
			CTID:      ctid,
			Name:      spec.Hostname,
			Status:    status,
			PID:       pid,
			Cores:     spec.Cores,
			MemoryMb:  spec.MemoryMb,
			IPAddress: ip,
		})
	}

	return result
}

// ListISOs lists available ISO images in pools
func (m *VirtManager) ListISOs(pool string) []ISOInfo {
	if pool == "" {
		pool = m.getDefaultPool()
	}
	if !validZfsPoolName(pool) {
		return []ISOInfo{}
	}

	dirs := []string{
		fmt.Sprintf("/mnt/%s/isos", pool),
		"/var/lib/eluvixos/isos",
	}

	var result []ISOInfo
	seen := make(map[string]bool)

	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() || (!strings.HasSuffix(entry.Name(), ".iso") && !strings.HasSuffix(entry.Name(), ".img")) {
				continue
			}
			if seen[entry.Name()] {
				continue
			}
			seen[entry.Name()] = true

			fullPath := filepath.Join(dir, entry.Name())
			info, _ := entry.Info()
			size := int64(0)
			if info != nil {
				size = info.Size()
			}

			result = append(result, ISOInfo{
				Name:      entry.Name(),
				Path:      fullPath,
				SizeBytes: size,
				Pool:      pool,
			})
		}
	}

	return result
}

// DeleteISO safely deletes an ISO or disk image from the specified storage pool.
func (m *VirtManager) DeleteISO(pool, filename string) error {
	if pool == "" {
		pool = m.getDefaultPool()
	}
	if !validZfsPoolName(pool) {
		return fmt.Errorf("invalid ZFS pool name: %s", pool)
	}
	safeName := filepath.Base(strings.TrimSpace(filename))
	if safeName == "" || safeName == "." || safeName == ".." || (!strings.HasSuffix(safeName, ".iso") && !strings.HasSuffix(safeName, ".img")) {
		return fmt.Errorf("invalid ISO filename: %s", filename)
	}
	for _, dir := range []string{fmt.Sprintf("/mnt/%s/isos", pool), "/var/lib/eluvixos/isos"} {
		candidate := filepath.Join(dir, safeName)
		if info, err := os.Lstat(candidate); err == nil && !info.IsDir() {
			return os.Remove(candidate)
		}
	}
	return fmt.Errorf("ISO %s not found in pool %s", safeName, pool)
}

// DownloadISO streams an ISO from a URL into the storage pool
func (m *VirtManager) DownloadISO(rawURL, filename, pool, expectedSha256, user string) (string, error) {
	if pool == "" {
		pool = m.getDefaultPool()
	}
	if !validZfsPoolName(pool) {
		return "", fmt.Errorf("invalid ZFS pool name: %s", pool)
	}
	parsedURL, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Host == "" {
		return "", fmt.Errorf("invalid ISO download URL: must be http or https")
	}
	hostOnly := parsedURL.Hostname()
	if strings.EqualFold(hostOnly, "localhost") {
		return "", fmt.Errorf("disallowed loopback ISO download host")
	}
	if ip := net.ParseIP(hostOnly); ip != nil {
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsPrivate() || ip.IsMulticast() || ip.IsUnspecified() {
			return "", fmt.Errorf("disallowed loopback, private, or link-local ISO download IP: %s", hostOnly)
		}
	}

	targetDir := fmt.Sprintf("/mnt/%s/isos", pool)
	_ = os.MkdirAll(targetDir, 0755)

	safeName := filepath.Base(strings.TrimSpace(filename))
	if safeName == "" || safeName == "." || safeName == ".." || strings.HasPrefix(safeName, ".") || strings.HasPrefix(safeName, "-") {
		return "", fmt.Errorf("invalid ISO filename: %s", filename)
	}
	if !strings.HasSuffix(safeName, ".iso") && !strings.HasSuffix(safeName, ".img") {
		safeName += ".iso"
	}
	for _, r := range safeName {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-') {
			return "", fmt.Errorf("invalid characters in ISO filename: %s", filename)
		}
	}
	if strings.Contains(safeName, "..") {
		return "", fmt.Errorf("invalid ISO filename: %s", filename)
	}
	destPath := filepath.Join(targetDir, safeName)

	upid := m.taskMgr.StartTask("isodownload", safeName, user, func(logger func(format string, args ...any)) error {
		logger("Downloading ISO from %s to %s...", rawURL, destPath)

		dialer := &net.Dialer{Timeout: 15 * time.Second}
		transport := &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				h, p, splitErr := net.SplitHostPort(addr)
				if splitErr != nil {
					return nil, splitErr
				}
				ips, lookupErr := net.DefaultResolver.LookupIPAddr(ctx, h)
				if lookupErr != nil || len(ips) == 0 {
					return nil, fmt.Errorf("failed to resolve host %s: %v", h, lookupErr)
				}
				for _, ipAddr := range ips {
					ip := ipAddr.IP
					if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsPrivate() || ip.IsMulticast() || ip.IsUnspecified() {
						return nil, fmt.Errorf("disallowed resolved target IP %s for %s", ip.String(), h)
					}
				}
				return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), p))
			},
		}
		defer transport.CloseIdleConnections()
		client := &http.Client{
			Timeout:   30 * time.Minute,
			Transport: transport,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 {
					return fmt.Errorf("too many redirects")
				}
				if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
					return fmt.Errorf("disallowed redirect scheme: %s", req.URL.Scheme)
				}
				rh := req.URL.Hostname()
				if strings.EqualFold(rh, "localhost") {
					return fmt.Errorf("disallowed redirect to localhost")
				}
				if rip := net.ParseIP(rh); rip != nil {
					if rip.IsLoopback() || rip.IsLinkLocalUnicast() || rip.IsLinkLocalMulticast() || rip.IsPrivate() || rip.IsMulticast() || rip.IsUnspecified() {
						return fmt.Errorf("disallowed redirect target IP: %s", rh)
					}
				}
				return nil
			},
		}
		resp, err := client.Get(rawURL)
		if err != nil {
			logger("HTTP request error: %v", err)
			return err
		}
		defer resp.Body.Close()

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			logger("HTTP error: %s", resp.Status)
			return fmt.Errorf("http error: %s", resp.Status)
		}

		tmpPath := destPath + ".tmp"
		if fi, lerr := os.Lstat(tmpPath); lerr == nil {
			if (fi.Mode() & os.ModeSymlink) != 0 {
				return fmt.Errorf("refusing symlink temporary path: %s", tmpPath)
			}
			_ = os.Remove(tmpPath)
		}
		outFile, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0640)
		if err != nil {
			logger("File creation error: %v", err)
			return err
		}
		downloadOK := false
		defer func() {
			_ = outFile.Close()
			if !downloadOK {
				_ = os.Remove(tmpPath)
			}
		}()

		hasher := sha256.New()
		writer := io.MultiWriter(outFile, hasher)

		totalBytes := resp.ContentLength
		buf := make([]byte, 65536)
		var downloaded int64
		lastLog := time.Now()
		limitedBody := io.LimitReader(resp.Body, 16*1024*1024*1024)

		for {
			n, rErr := limitedBody.Read(buf)
			if n > 0 {
				_, wErr := writer.Write(buf[:n])
				if wErr != nil {
					return wErr
				}
				downloaded += int64(n)
			}
			if time.Since(lastLog) > 3*time.Second {
				lastLog = time.Now()
				if totalBytes > 0 {
					pct := float64(downloaded) / float64(totalBytes) * 100
					logger("Downloaded %.1f MB / %.1f MB (%.1f%%)", float64(downloaded)/(1024*1024), float64(totalBytes)/(1024*1024), pct)
				} else {
					logger("Downloaded %.1f MB", float64(downloaded)/(1024*1024))
				}
			}
			if rErr != nil {
				if rErr == io.EOF {
					break
				}
				return rErr
			}
		}

		_ = outFile.Close()

		calculatedSha := hex.EncodeToString(hasher.Sum(nil))
		logger("Download complete. SHA256: %s", calculatedSha)

		if expectedSha256 != "" && !strings.EqualFold(calculatedSha, expectedSha256) {
			logger("SHA256 verification failed! Expected %s, got %s", expectedSha256, calculatedSha)
			return fmt.Errorf("sha256 mismatch")
		}

		if fi, lerr := os.Lstat(destPath); lerr == nil {
			if (fi.Mode() & os.ModeSymlink) != 0 {
				return fmt.Errorf("refusing symlink destination path: %s", destPath)
			}
		}

		if err := os.Rename(tmpPath, destPath); err != nil {
			return err
		}
		downloadOK = true
		logger("ISO saved to %s", destPath)
		return nil
	})

	return upid, nil
}

// RunBackup creates a snapshot and exports a deduplicated compressed archive
func (m *VirtManager) RunBackup(targetType string, targetID int, pool string, destType string, user string) (string, error) {
	if pool == "" {
		pool = m.getDefaultPool()
	}
	if !validZfsPoolName(pool) {
		return "", fmt.Errorf("invalid ZFS pool name: %s", pool)
	}
	if targetType != "vm" && targetType != "lxc" {
		return "", fmt.Errorf("invalid backup target type '%s': must be 'vm' or 'lxc'", targetType)
	}
	// A-M24: snapshot and archive names carry a nanosecond suffix so two
	// backups of the same target in the same second can no longer collide
	// (the old second-granularity snapshot name made the second backup
	// fail, and the archive name would have been overwritten).
	stamp := fmt.Sprintf("%s-%09d", time.Now().Format("20060102-150405"), time.Now().Nanosecond())
	snapName := fmt.Sprintf("backup-%s", stamp)

	upid := m.taskMgr.StartTask("vzdump", fmt.Sprintf("%s-%d", targetType, targetID), user, func(logger func(format string, args ...any)) error {
		logger("Initiating backup of %s %d to %s...", targetType, targetID, destType)

		backupDir := filepath.Join(virtMntRoot, pool, "backups")
		_ = os.MkdirAll(backupDir, 0700)
		_ = os.Chmod(backupDir, 0700)

		// A-M24: back up every disk, not just disk-0. A multi-disk VM
		// used to report "Backup completed successfully" while only
		// disk-0 was snapshotted and streamed; a restore would
		// silently lose every other disk.
		datasets := m.backupDatasetsForTarget(targetType, targetID, pool)
		var archives []string
		for idx, dataset := range datasets {
			archiveName := fmt.Sprintf("axonwall-backup-%s-%d-%s.vma.zst", targetType, targetID, stamp)
			if len(datasets) > 1 {
				archiveName = fmt.Sprintf("axonwall-backup-%s-%d-%s-disk-%d.vma.zst", targetType, targetID, stamp, idx)
			}
			archivePath := filepath.Join(backupDir, archiveName)
			if fi, lerr := os.Lstat(archivePath); lerr == nil {
				if (fi.Mode() & os.ModeSymlink) != 0 {
					return fmt.Errorf("refusing symlink archive path: %s", archivePath)
				}
			}
			if err := backupDataset(dataset, snapName, archivePath, logger); err != nil {
				return err
			}
			archives = append(archives, archivePath)
		}

		logger("Backup completed successfully: %s", strings.Join(archives, ", "))
		return nil
	})

	return upid, nil
}

// backupDatasetsForTarget returns the ZFS datasets a backup must cover. A
// registered VM backs up every disk in its spec (same naming StartVM
// provisions them under); an unregistered VM, or an LXC container (which
// has a single rootfs dataset), falls back to the historical disk-0
// dataset (A-M24).
func (m *VirtManager) backupDatasetsForTarget(targetType string, targetID int, pool string) []string {
	if targetType == "vm" {
		m.mu.RLock()
		spec, ok := m.vmSpecs[targetID]
		m.mu.RUnlock()
		if ok && len(spec.Disks) > 0 {
			datasets := make([]string, 0, len(spec.Disks))
			for idx, disk := range spec.Disks {
				zvolName := disk.Zvol
				if zvolName == "" {
					p := disk.Pool
					if p == "" {
						p = pool
					}
					zvolName = fmt.Sprintf("%s/vms/vm-%d-disk-%d", p, targetID, idx)
				}
				datasets = append(datasets, zvolName)
			}
			return datasets
		}
		return []string{fmt.Sprintf("%s/vms/vm-%d-disk-0", pool, targetID)}
	}
	return []string{fmt.Sprintf("%s/lxc/subvol-%d-disk-0", pool, targetID)}
}

// backupDataset snapshots one ZFS dataset and streams it to a compressed
// archive. On stream failure the partial archive is removed and the
// snapshot destroyed, so a failed backup leaves neither a bogus archive
// for ListBackups to list nor a stray snapshot (A-M24).
func backupDataset(dataset, snapName, archivePath string, logger func(format string, args ...any)) error {
	snapFull := fmt.Sprintf("%s@%s", dataset, snapName)

	logger("Creating ZFS snapshot %s...", snapFull)
	if out, err := exec.Command("zfs", "snapshot", snapFull).CombinedOutput(); err != nil {
		logger("Snapshot error: %s (%v)", string(out), err)
		return fmt.Errorf("snapshot failed: %s", string(out))
	}

	logger("Streaming snapshot to compressed archive %s...", archivePath)
	cmdStream := exec.Command("/bin/bash", "-c", `umask 0077; set -o pipefail; zfs send "$1" | zstd -3 > "$2"`, "_", snapFull, archivePath)
	if out, err := cmdStream.CombinedOutput(); err != nil {
		logger("Stream error: %s (%v)", string(out), err)
		_ = os.Remove(archivePath)
		_ = exec.Command("zfs", "destroy", snapFull).Run()
		return fmt.Errorf("stream failed: %s", string(out))
	}
	_ = os.Chmod(archivePath, 0600)
	return nil
}

// ListBackups scans for existing backup archives in pools
func (m *VirtManager) ListBackups(pool string) []BackupRecord {
	if pool == "" {
		pool = m.getDefaultPool()
	}
	if !validZfsPoolName(pool) {
		return []BackupRecord{}
	}
	backupDir := filepath.Join(virtMntRoot, pool, "backups")
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		return []BackupRecord{}
	}

	var result []BackupRecord
	for _, entry := range entries {
		if entry.IsDir() || !strings.Contains(entry.Name(), "axonwall-backup-") {
			continue
		}
		info, _ := entry.Info()
		size := int64(0)
		modTime := time.Now().Unix()
		if info != nil {
			size = info.Size()
			modTime = info.ModTime().Unix()
		}

		// Format: axonwall-backup-<type>-<id>-<ts>.vma.zst
		parts := strings.Split(entry.Name(), "-")
		tType := "vm"
		vmid := 0
		if len(parts) >= 4 {
			tType = parts[2]
			vmid, _ = strconv.Atoi(parts[3])
		}

		result = append(result, BackupRecord{
			ID:          entry.Name(),
			VMID:        vmid,
			Type:        tType,
			Name:        entry.Name(),
			Timestamp:   modTime,
			SizeBytes:   size,
			Format:      "vma.zst",
			Destination: "local-zfs",
			Path:        filepath.Join(backupDir, entry.Name()),
		})
	}

	return result
}

// QgaGuestError is a QEMU Guest Agent reply that carries an "error"
// member: the agent is reachable but refused the command (unsupported,
// disabled, agent too old). It is distinct from a transport failure
// (socket missing, read timeout), where the agent may simply not be
// running — callers such as CreateWorkloadSnapshot treat the two
// differently, because a refused fsfreeze means the snapshot would
// run unquiesced while the operator believes it is frozen.
type QgaGuestError struct {
	Class string
	Desc  string
}

func (e *QgaGuestError) Error() string {
	if e.Class != "" && e.Desc != "" {
		return fmt.Sprintf("qga guest error (%s): %s", e.Class, e.Desc)
	}
	if e.Desc != "" {
		return fmt.Sprintf("qga guest error: %s", e.Desc)
	}
	return "qga guest error"
}

// IsQgaGuestError reports whether err is (or wraps) a QGA guest
// rejection, as opposed to a transport failure.
func IsQgaGuestError(err error) bool {
	var ge *QgaGuestError
	return errors.As(err, &ge)
}

// SendQGACommand executes a QEMU Guest Agent JSON-RPC command over /run/eluvixos/qga/vm-<vmid>.sock.
func SendQGACommand(vmid int, command string, args map[string]any) (map[string]any, error) {
	sockPath := filepath.Join(virtQgaSocketDir, fmt.Sprintf("vm-%d.sock", vmid))
	if _, statErr := os.Stat(sockPath); os.IsNotExist(statErr) {
		alt := libvirtQgaSocketPath(vmid)
		if _, altErr := os.Stat(alt); altErr == nil {
			sockPath = alt
		}
	}
	conn, err := net.DialTimeout("unix", sockPath, 2*time.Second)
	if err != nil {
		return nil, fmt.Errorf("qga socket connect failed for VM %d: %w", vmid, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))

	reqObj := map[string]any{"execute": command}
	if args != nil {
		reqObj["arguments"] = args
	}
	reqBytes, _ := json.Marshal(reqObj)
	reqBytes = append(reqBytes, '\n')
	if _, err := conn.Write(reqBytes); err != nil {
		return nil, fmt.Errorf("qga write failed: %w", err)
	}
	reader := bufio.NewReader(conn)
	line, err := reader.ReadString('\n')
	if err != nil && len(line) == 0 {
		return nil, fmt.Errorf("qga read failed: %w", err)
	}
	var resp map[string]any
	if err := json.Unmarshal([]byte(line), &resp); err != nil {
		return nil, fmt.Errorf("invalid qga JSON response: %w", err)
	}
	// A-M1 (round 3): the "error" member used to be ignored, so a
	// guest rejection (fsfreeze unsupported, command disabled) came
	// back as (resp, nil) and QgaFsFreeze "succeeded" while the guest
	// never froze. Surface the rejection as an error.
	if rawErr, ok := resp["error"]; ok && rawErr != nil {
		ge := &QgaGuestError{}
		if errMap, ok := rawErr.(map[string]any); ok {
			ge.Class, _ = errMap["class"].(string)
			ge.Desc, _ = errMap["desc"].(string)
			if ge.Desc == "" {
				ge.Desc, _ = errMap["message"].(string)
			}
		} else {
			ge.Desc = fmt.Sprintf("%v", rawErr)
		}
		return nil, ge
	}
	return resp, nil
}

// QueryQgaInterfaces queries guest IPv4/IPv6 addresses and MACs via QEMU Guest Agent.
func (m *VirtManager) QueryQgaInterfaces(vmid int) ([]QgaInterfaceInfo, error) {
	resp, err := SendQGACommand(vmid, "guest-network-get-interfaces", nil)
	if err != nil {
		return nil, err
	}
	rawRet, ok := resp["return"].([]any)
	if !ok {
		// A-M1 (round 3): a reply with no "return" member and no
		// "error" member (SendQGACommand now rejects error replies
		// above) is not an empty interface list — it is a malformed
		// reply. Returning ([], nil) used to make the API report
		// available:true with zero interfaces for an erroring agent.
		return nil, fmt.Errorf("qga guest-network-get-interfaces reply has no return value: %v", resp)
	}
	var out []QgaInterfaceInfo
	for _, item := range rawRet {
		ifMap, ok := item.(map[string]any)
		if !ok {
			continue
		}
		name, _ := ifMap["name"].(string)
		mac, _ := ifMap["hardware-address"].(string)
		var ips []string
		if addrList, ok := ifMap["ip-addresses"].([]any); ok {
			for _, a := range addrList {
				if am, ok := a.(map[string]any); ok {
					ipStr, _ := am["ip-address"].(string)
					if ipStr != "" && ipStr != "127.0.0.1" && ipStr != "::1" {
						ips = append(ips, ipStr)
					}
				}
			}
		}
		out = append(out, QgaInterfaceInfo{
			Name:        name,
			HardwareMac: mac,
			IPAddresses: ips,
		})
	}
	return out, nil
}

// QgaFsFreeze freezes guest filesystems via QEMU Guest Agent before ZFS snapshotting.
func (m *VirtManager) QgaFsFreeze(vmid int) error {
	_, err := SendQGACommand(vmid, "guest-fsfreeze-freeze", nil)
	return err
}

// QgaFsThaw thaws guest filesystems via QEMU Guest Agent after ZFS snapshotting.
func (m *VirtManager) QgaFsThaw(vmid int) error {
	_, err := SendQGACommand(vmid, "guest-fsfreeze-thaw", nil)
	return err
}

// CreateWorkloadSnapshot creates atomic ZFS snapshots across all disks of a VM or LXC container
// (performing QGA guest-fsfreeze-freeze / thaw automatically if the guest agent socket is live).
func (m *VirtManager) CreateWorkloadSnapshot(targetType string, targetID int, label string) ([]string, error) {
	if targetType != "vm" && targetType != "lxc" {
		return nil, fmt.Errorf("targetType must be vm or lxc")
	}
	cleanLabel := strings.TrimSpace(label)
	if cleanLabel == "" {
		cleanLabel = fmt.Sprintf("snap-%s", time.Now().UTC().Format("20060102-150405"))
	}
	if !validZfsPath(cleanLabel, false) {
		return nil, fmt.Errorf("invalid snapshot label %q", label)
	}
	if _, err := exec.LookPath("zfs"); err != nil {
		return nil, fmt.Errorf("zfs is not installed on this system")
	}

	froze := false
	if targetType == "vm" {
		// A-M1 (round 3): a guest that REJECTS the freeze must fail
		// the snapshot — snapshotting a live filesystem while
		// believing it quiesced voids the consistency guarantee.
		// A transport failure (no agent socket) keeps the old
		// behaviour: proceed unfrozen, since many guests run
		// without an agent at all.
		if err := m.QgaFsFreeze(targetID); err != nil {
			if IsQgaGuestError(err) {
				return nil, fmt.Errorf("guest refused fsfreeze, refusing to snapshot unquiesced VM %d: %w", targetID, err)
			}
		} else {
			froze = true
		}
	}
	defer func() {
		if froze {
			_ = m.QgaFsThaw(targetID)
		}
	}()

	datasets := m.backupDatasetsForTarget(targetType, targetID, m.getDefaultPool())
	var created []string
	for _, ds := range datasets {
		snapFull := fmt.Sprintf("%s@%s", ds, cleanLabel)
		if out, err := exec.Command("zfs", "snapshot", snapFull).CombinedOutput(); err != nil {
			// A-M3 (round 3): a half-created snapshot set poisons a
			// later rollback of the same label (disk-0 rewound,
			// disk-1 not). Destroy what was already created so the
			// label either exists on every disk or on none; the
			// original failure is still the reported error.
			cleanupErrs := make([]string, 0)
			for _, done := range created {
				if out, dErr := exec.Command("zfs", "destroy", done).CombinedOutput(); dErr != nil {
					cleanupErrs = append(cleanupErrs, fmt.Sprintf("failed to destroy partial snapshot %s: %s (%v)", done, strings.TrimSpace(string(out)), dErr))
				}
			}
			if len(cleanupErrs) > 0 {
				return created, fmt.Errorf("zfs snapshot %s failed: %s (%w); partial-snapshot cleanup also failed, leftovers remain: %s", snapFull, strings.TrimSpace(string(out)), err, strings.Join(cleanupErrs, "; "))
			}
			return nil, fmt.Errorf("zfs snapshot %s failed: %s (%w)", snapFull, strings.TrimSpace(string(out)), err)
		}
		created = append(created, snapFull)
	}
	return created, nil
}

// RollbackWorkloadSnapshot rolls back all ZFS disks/subvols of a VM or LXC container to a snapshot label.
func (m *VirtManager) RollbackWorkloadSnapshot(targetType string, targetID int, label string) error {
	if targetType != "vm" && targetType != "lxc" {
		return fmt.Errorf("targetType must be vm or lxc")
	}
	cleanLabel := strings.TrimSpace(label)
	if !validZfsPath(cleanLabel, false) {
		return fmt.Errorf("invalid snapshot label %q", label)
	}
	if _, err := exec.LookPath("zfs"); err != nil {
		return fmt.Errorf("zfs is not installed on this system")
	}
	datasets := m.backupDatasetsForTarget(targetType, targetID, m.getDefaultPool())
	for _, ds := range datasets {
		snapFull := fmt.Sprintf("%s@%s", ds, cleanLabel)
		if out, err := exec.Command("zfs", "rollback", "-r", snapFull).CombinedOutput(); err != nil {
			return fmt.Errorf("zfs rollback %s failed: %s (%w)", snapFull, strings.TrimSpace(string(out)), err)
		}
	}
	return nil
}

// ListWorkloadSnapshots returns ZFS snapshots belonging to a specific VM or LXC container.
func (m *VirtManager) ListWorkloadSnapshots(targetType string, targetID int) []ZfsSnapshotInfo {
	if m.nasMgr == nil {
		return []ZfsSnapshotInfo{}
	}
	datasets := m.backupDatasetsForTarget(targetType, targetID, m.getDefaultPool())
	dsSet := make(map[string]bool, len(datasets))
	for _, d := range datasets {
		dsSet[d] = true
	}
	all := m.nasMgr.ListSnapshots()
	var filtered []ZfsSnapshotInfo
	for _, s := range all {
		if dsSet[s.Dataset] {
			filtered = append(filtered, s)
		}
	}
	return filtered
}

func (m *VirtManager) recordVirtiofsPid(vmid, pid int) {
	if pid <= 0 {
		return
	}
	m.virtiofsMu.Lock()
	m.virtiofsPids[vmid] = append(m.virtiofsPids[vmid], pid)
	m.virtiofsMu.Unlock()
}

func (m *VirtManager) stopVirtiofsForVM(vmid int) {
	m.virtiofsMu.Lock()
	pids := append([]int(nil), m.virtiofsPids[vmid]...)
	delete(m.virtiofsPids, vmid)
	m.virtiofsMu.Unlock()
	for _, pid := range pids {
		if pid > 0 {
			_ = syscall.Kill(pid, syscall.SIGTERM)
		}
	}
}

func readProcCmdline(pid int) ([]string, bool) {
	if pid <= 0 {
		return nil, false
	}
	data, err := os.ReadFile(filepath.Join(procRootDir, strconv.Itoa(pid), "cmdline"))
	if err != nil || len(data) == 0 {
		return nil, false
	}
	rawArgs := strings.Split(string(data), "\x00")
	args := make([]string, 0, len(rawArgs))
	for _, a := range rawArgs {
		if a != "" {
			args = append(args, a)
		}
	}
	if len(args) == 0 {
		return nil, false
	}
	return args, true
}

func hasVmProcessMarker(args []string, vmid int) bool {
	exact := fmt.Sprintf("vm-%d", vmid)
	withDot := fmt.Sprintf("vm-%d.", vmid)
	for _, arg := range args {
		if arg == exact || strings.Contains(arg, "/"+exact+".") || strings.HasPrefix(arg, withDot) {
			return true
		}
		for _, part := range strings.Split(arg, ",") {
			if eq := strings.IndexByte(part, '='); eq >= 0 {
				v := part[eq+1:]
				if v == exact || strings.Contains(v, "/"+exact+".") || strings.HasPrefix(v, withDot) {
					return true
				}
			}
		}
	}
	return false
}

func isQemuProcessForVM(pid, vmid int) bool {
	args, ok := readProcCmdline(pid)
	if !ok {
		return false
	}
	isQemu := false
	for _, a := range args {
		if strings.Contains(filepath.Base(a), "qemu-system-") {
			isQemu = true
			break
		}
	}
	return isQemu && hasVmProcessMarker(args, vmid)
}

// findQemuPidForVM scans /proc for a QEMU process belonging to the VM
// (R5-C-M4): the fallback when the pidfile is missing, stale, or holds
// a recycled non-QEMU PID, so a stop never concludes "no QEMU" from
// the pidfile alone. Returns 0 when no such process exists.
func findQemuPidForVM(vmid int) int {
	entries, err := os.ReadDir(procRootDir)
	if err != nil {
		return 0
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		if isQemuProcessForVM(pid, vmid) {
			return pid
		}
	}
	return 0
}

// qemuStillRunning reports whether any QEMU process for the VM is
// alive — the pidfile PID when it is a verified QEMU for the VM, or
// any QEMU for the VM found by a /proc scan (R5-C-M4).
func qemuStillRunning(vmid, pid int) bool {
	if pid > 0 && isQemuProcessForVM(pid, vmid) {
		return true
	}
	return findQemuPidForVM(vmid) > 0
}

// waitForQemuGone polls until no QEMU process for the VM remains (or
// the timeout expires). A D-state/unkillable QEMU still shows its
// cmdline in /proc, so this is the post-stop re-check: it must pass
// before StopVM deletes the pidfile/socket and reports success.
func waitForQemuGone(vmid, pid int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		if !qemuStillRunning(vmid, pid) {
			return nil
		}
		if time.Now().After(deadline) {
			still := pid
			if still <= 0 || !isQemuProcessForVM(still, vmid) {
				still = findQemuPidForVM(vmid)
			}
			return fmt.Errorf("QEMU for VM %d still running (PID %d) after stop; refusing to report success", vmid, still)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func isSwtpmProcessForVM(pid, vmid int) bool {
	args, ok := readProcCmdline(pid)
	if !ok {
		return false
	}
	isSwtpm := false
	for _, a := range args {
		if filepath.Base(a) == "swtpm" || strings.Contains(a, "swtpm") {
			isSwtpm = true
			break
		}
	}
	return isSwtpm && hasVmProcessMarker(args, vmid)
}

func (m *VirtManager) recordSwtpmPid(vmid, pid int) {
	if pid <= 0 {
		return
	}
	m.swtpmMu.Lock()
	if m.swtpmPids == nil {
		m.swtpmPids = make(map[int]int)
	}
	m.swtpmPids[vmid] = pid
	m.swtpmMu.Unlock()
}

func (m *VirtManager) stopSwtpmForVM(vmid int) {
	m.swtpmMu.Lock()
	pid := m.swtpmPids[vmid]
	delete(m.swtpmPids, vmid)
	m.swtpmMu.Unlock()
	pidFile := fmt.Sprintf("/run/eluvixos/swtpm/vm-%d.pid", vmid)
	if pid <= 0 {
		pid = readPidFile(pidFile)
	}
	if pid > 0 && isSwtpmProcessForVM(pid, vmid) {
		_ = syscall.Kill(pid, syscall.SIGTERM)
	}
	_ = os.Remove(pidFile)
}

func deterministicCloneMac(vmid, nicIdx int) string {
	return fmt.Sprintf("52:54:00:%02x:%02x:%02x", (vmid>>8)&0xff, vmid&0xff, nicIdx&0xff)
}

var qemuMacParamRe = regexp.MustCompile(`(?i)\bmac=([0-9a-f]{2}:){5}[0-9a-f]{2}`)

func extractMacForTapFromArgs(qemuArgs []string, tapDev string) string {
	netdevID := ""
	for i := 0; i < len(qemuArgs)-1; i++ {
		if qemuArgs[i] != "-netdev" {
			continue
		}
		val := qemuArgs[i+1]
		hasTap := false
		id := ""
		for _, part := range strings.Split(val, ",") {
			p := strings.TrimSpace(part)
			if k, v, ok := strings.Cut(p, "="); ok {
				switch strings.ToLower(k) {
				case "ifname":
					if v == tapDev {
						hasTap = true
					}
				case "id":
					id = v
				}
			}
		}
		if hasTap && id != "" {
			netdevID = id
			break
		}
	}
	if netdevID == "" {
		return ""
	}
	for i := 0; i < len(qemuArgs)-1; i++ {
		if qemuArgs[i] != "-device" {
			continue
		}
		val := qemuArgs[i+1]
		matchesNetdev := false
		mac := ""
		for _, part := range strings.Split(val, ",") {
			p := strings.TrimSpace(part)
			if k, v, ok := strings.Cut(p, "="); ok {
				switch strings.ToLower(k) {
				case "netdev":
					if v == netdevID {
						matchesNetdev = true
					}
				case "mac":
					mac = strings.ToLower(v)
				}
			}
		}
		if matchesNetdev && mac != "" {
			return mac
		}
	}
	return ""
}

func alternateLocallyAdministeredMac(macStr string) (string, bool) {
	hw, err := net.ParseMAC(strings.TrimSpace(macStr))
	if err != nil || len(hw) != 6 {
		return "", false
	}
	alt := make(net.HardwareAddr, len(hw))
	copy(alt, hw)
	alt[0] = (alt[0] ^ 0x02) &^ 0x01
	if strings.EqualFold(alt.String(), hw.String()) {
		alt[0] = (alt[0] ^ 0x04) &^ 0x01
	}
	return strings.ToLower(alt.String()), true
}

func ensureUniqueDelegatedBridgeMemberMacs(bridgeName, tapDev string, qemuArgs []string, logger func(string, ...any)) {
	vmMac := extractMacForTapFromArgs(qemuArgs, tapDev)
	ensureUniqueDelegatedBridgeMemberMac(bridgeName, tapDev, vmMac, logger)
}

func ensureUniqueDelegatedBridgeMemberMac(bridgeName, tapDev, vmMac string, logger func(string, ...any)) {
	vmMac = strings.ToLower(strings.TrimSpace(vmMac))
	if vmMac == "" {
		return
	}
	brifDir := filepath.Join(SysfsNetRoot, bridgeName, "brif")
	entries, err := os.ReadDir(brifDir)
	if err != nil {
		return
	}
	lastMemberAltMac := ""
	for _, entry := range entries {
		member := entry.Name()
		if member == tapDev || strings.HasPrefix(member, "tap") || strings.HasPrefix(member, "vnet") || strings.HasPrefix(member, "tun") {
			continue
		}
		addrBytes, err := os.ReadFile(filepath.Join(SysfsNetRoot, member, "address"))
		if err != nil {
			continue
		}
		curMac := strings.ToLower(strings.TrimSpace(string(addrBytes)))
		if !macCollidesWithGuestOrLibvirtTap(curMac, tapDev, vmMac) {
			continue
		}
		altMac, ok := alternateLocallyAdministeredMac(curMac)
		if !ok {
			continue
		}
		if out, setErr := exec.Command("ip", "link", "set", "dev", member, "address", altMac).CombinedOutput(); setErr != nil {
			// Some NIC drivers require link-down to change station MAC.
			_ = exec.Command("ip", "link", "set", "dev", member, "down").Run()
			out2, setErr2 := exec.Command("ip", "link", "set", "dev", member, "address", altMac).CombinedOutput()
			_ = exec.Command("ip", "link", "set", "dev", member, "up").Run()
			if setErr2 != nil {
				if logger != nil {
					logger("Warning: failed to reassign delegated bridge member %s MAC (%s / %s): %v", member, strings.TrimSpace(string(out)), strings.TrimSpace(string(out2)), setErr2)
				}
				continue
			}
		}
		lastMemberAltMac = altMac
		if logger != nil {
			logger("Reassigned delegated bridge member %s MAC %s -> %s so bridge %s forwards %s to %s.", member, curMac, altMac, bridgeName, vmMac, tapDev)
		}
	}
	if brAddrBytes, err := os.ReadFile(filepath.Join(SysfsNetRoot, bridgeName, "address")); err == nil {
		curBrMac := strings.ToLower(strings.TrimSpace(string(brAddrBytes)))
		if macCollidesWithGuestOrLibvirtTap(curBrMac, tapDev, vmMac) {
			if brAltMac, ok := distinctLocallyAdministeredBridgeMac(curBrMac, lastMemberAltMac); ok {
				if out, setErr := exec.Command("ip", "link", "set", "dev", bridgeName, "address", brAltMac).CombinedOutput(); setErr != nil {
					if logger != nil {
						logger("Warning: failed to reassign bridge %s MAC %s -> %s (%s): %v", bridgeName, curBrMac, brAltMac, strings.TrimSpace(string(out)), setErr)
					}
				} else if logger != nil {
					logger("Reassigned bridge %s MAC %s -> %s to prevent L2 source-MAC collision with %s (%s).", bridgeName, curBrMac, brAltMac, tapDev, vmMac)
				}
			}
		}
	}
}

// CloneVM creates either an instant Zero-Copy ZFS Linked Clone (`zfs clone`) or an independent
// Full Clone (`zfs send | zfs receive`) from a registered VM or Template.
func (m *VirtManager) CloneVM(sourceVMID, newVMID int, newName string, linked bool) (CompiledVmSpec, error) {
	if newVMID < 100 || newVMID > 999999 {
		return CompiledVmSpec{}, fmt.Errorf("newVMID must be between 100 and 999999")
	}
	m.mu.RLock()
	srcSpec, exists := m.vmSpecs[sourceVMID]
	_, targetExists := m.vmSpecs[newVMID]
	defaultPool := m.defaultPool
	m.mu.RUnlock()

	if !exists {
		return CompiledVmSpec{}, fmt.Errorf("source VM %d is not registered", sourceVMID)
	}
	if targetExists {
		return CompiledVmSpec{}, fmt.Errorf("target VMID %d already exists", newVMID)
	}
	cleanName := strings.TrimSpace(newName)
	if cleanName == "" {
		cleanName = fmt.Sprintf("%s-clone-%d", srcSpec.Name, newVMID)
	}

	clonedDisks := make([]VmDisk, 0, len(srcSpec.Disks))
	if _, err := exec.LookPath("zfs"); err != nil {
		// A-M2 (round 3): without zfs no disk can be copied at all.
		// The old code silently skipped every disk and still
		// registered the "clone", which then booted with fresh
		// empty disks provisioned by StartVM.
		return CompiledVmSpec{}, fmt.Errorf("cannot clone VM %d: zfs is not installed on this system (%v)", sourceVMID, err)
	}
	// Nanosecond stamp: the old second-resolution stamp collided
	// when two clones of one source ran in the same second.
	stamp := time.Now().UTC().Format("20060102150405.000000000")

	for idx, d := range srcSpec.Disks {
		pool := d.Pool
		if pool == "" {
			pool = defaultPool
		}
		srcZvol := d.Zvol
		if srcZvol == "" {
			srcZvol = fmt.Sprintf("%s/vms/vm-%d-disk-%d", pool, sourceVMID, idx)
		}
		dstZvol := fmt.Sprintf("%s/vms/vm-%d-disk-%d", pool, newVMID, idx)
		// Main's path validation (fc576368) is kept first; the
		// existence check below is A-M2 (round 3). Main's
		// `hasZfs == nil` guard cannot be kept as written: the
		// branch's early return removed the `hasZfs` declaration
		// (zfs absence already fails the clone above), so the
		// guard's only remaining purpose — skip when the zvol is
		// missing — is exactly what A-M2 turns into an error.
		if !validZfsPath(srcZvol, true) {
			return CompiledVmSpec{}, fmt.Errorf("invalid source ZFS zvol path %q", srcZvol)
		}
		if err := exec.Command("zfs", "list", "-H", srcZvol).Run(); err != nil {
			// A-M2 (round 3): a missing source zvol (pool not
			// imported, disk never provisioned) used to be skipped
			// silently while the clone still registered a disk
			// pointing at the never-created destination.
			return CompiledVmSpec{}, fmt.Errorf("cannot clone VM %d: source disk %s not found (%v)", sourceVMID, srcZvol, err)
		}
		{
			snap := fmt.Sprintf("%s@clone-%d-%s", srcZvol, newVMID, stamp)
			if out, err := exec.Command("zfs", "snapshot", snap).CombinedOutput(); err != nil {
				return CompiledVmSpec{}, fmt.Errorf("snapshot for clone failed: %s (%w)", strings.TrimSpace(string(out)), err)
			}
			if linked {
				if out, err := exec.Command("zfs", "clone", snap, dstZvol).CombinedOutput(); err != nil {
					return CompiledVmSpec{}, fmt.Errorf("zfs linked clone failed: %s (%w)", strings.TrimSpace(string(out)), err)
				}
			} else {
				cmdFull := exec.Command("/bin/bash", "-c", `set -o pipefail; zfs send "$1" | zfs receive -F "$2"`, "_", snap, dstZvol)
				if out, err := cmdFull.CombinedOutput(); err != nil {
					return CompiledVmSpec{}, fmt.Errorf("zfs full clone failed: %s (%w)", strings.TrimSpace(string(out)), err)
				}
			}
		}
		clonedDisks = append(clonedDisks, VmDisk{
			Name:   d.Name,
			Pool:   pool,
			SizeGb: d.SizeGb,
			Zvol:   dstZvol,
		})
	}

	// Rewrite VMID-specific paths and tap/MAC identifiers in QEMU args without prefix collisions (e.g., vm-100 vs vm-1000)
	reVmToken := regexp.MustCompile(fmt.Sprintf(`vm-%d(\b|[^0-9])`, sourceVMID))
	reTapToken := regexp.MustCompile(fmt.Sprintf(`tap%di([0-9]+)\b`, sourceVMID))
	newArgs := make([]string, len(srcSpec.Args))
	macIdx := 0
	for i, a := range srcSpec.Args {
		replaced := reVmToken.ReplaceAllString(a, fmt.Sprintf("vm-%d${1}", newVMID))
		replaced = reTapToken.ReplaceAllString(replaced, fmt.Sprintf("tap%di${1}", newVMID))
		replaced = qemuMacParamRe.ReplaceAllStringFunc(replaced, func(_ string) string {
			mac := deterministicCloneMac(newVMID, macIdx)
			macIdx++
			return "mac=" + mac
		})
		newArgs[i] = replaced
	}

	clonedBridges := make(map[string]string, len(srcSpec.Bridges))
	for tapKey, brName := range srcSpec.Bridges {
		newKey := reTapToken.ReplaceAllString(tapKey, fmt.Sprintf("tap%di${1}", newVMID))
		clonedBridges[newKey] = brName
	}
	clonedVlanTags := make(map[string]int, len(srcSpec.VlanTags))
	for tapKey, vid := range srcSpec.VlanTags {
		newKey := reTapToken.ReplaceAllString(tapKey, fmt.Sprintf("tap%di${1}", newVMID))
		clonedVlanTags[newKey] = vid
	}
	clonedFwCfg := make(map[string]string, len(srcSpec.FwCfg))
	for k, v := range srcSpec.FwCfg {
		clonedFwCfg[reVmToken.ReplaceAllString(k, fmt.Sprintf("vm-%d${1}", newVMID))] = v
	}
	var clonedNics []CompiledVmNicSpec
	if len(srcSpec.Nics) > 0 {
		clonedNics = make([]CompiledVmNicSpec, len(srcSpec.Nics))
		for idx, nic := range srcSpec.Nics {
			nicCopy := nic
			if nicCopy.TapName != "" {
				nicCopy.TapName = reTapToken.ReplaceAllString(nicCopy.TapName, fmt.Sprintf("tap%di${1}", newVMID))
			}
			clonedNics[idx] = nicCopy
		}
	}

	clonedSpec := srcSpec
	clonedSpec.VMID = newVMID
	clonedSpec.Name = cleanName
	clonedSpec.IsTemplate = false
	clonedSpec.Args = newArgs
	clonedSpec.Disks = clonedDisks
	clonedSpec.Bridges = clonedBridges
	clonedSpec.VlanTags = clonedVlanTags
	clonedSpec.FwCfg = clonedFwCfg
	clonedSpec.Nics = clonedNics

	if err := m.RegisterVMSpec(clonedSpec); err != nil {
		return CompiledVmSpec{}, err
	}
	return clonedSpec, nil
}

// RestoreBackup streams a compressed `.vma.zst` ZFS archive back into the target VM or LXC dataset.
func (m *VirtManager) RestoreBackup(archiveName string, targetType string, targetID int, pool string, user string) (string, error) {
	if targetID <= 0 {
		return "", fmt.Errorf("invalid targetID %d: must be positive", targetID)
	}
	if pool == "" {
		pool = m.getDefaultPool()
	}
	if !validZfsPoolName(pool) {
		return "", fmt.Errorf("invalid ZFS pool name %q", pool)
	}
	if targetType != "vm" && targetType != "lxc" {
		return "", fmt.Errorf("targetType must be vm or lxc")
	}
	safeArchive := filepath.Base(strings.TrimSpace(archiveName))
	if safeArchive == "" || !strings.HasPrefix(safeArchive, "axonwall-backup-") || !strings.HasSuffix(safeArchive, ".vma.zst") {
		return "", fmt.Errorf("invalid backup archive filename %q", archiveName)
	}
	archivePath := filepath.Join(virtMntRoot, pool, "backups", safeArchive)
	info, err := os.Lstat(archivePath)
	if err != nil || info.IsDir() || (info.Mode()&os.ModeSymlink) != 0 {
		return "", fmt.Errorf("backup archive %q not found in pool %s", safeArchive, pool)
	}

	diskIdx := 0
	if matches := backupDiskSuffixRe.FindStringSubmatch(safeArchive); len(matches) == 2 {
		if n, convErr := strconv.Atoi(matches[1]); convErr == nil && n >= 0 {
			diskIdx = n
		}
	}
	targetDataset := fmt.Sprintf("%s/vms/vm-%d-disk-%d", pool, targetID, diskIdx)
	if targetType == "lxc" {
		targetDataset = fmt.Sprintf("%s/lxc/subvol-%d-disk-%d", pool, targetID, diskIdx)
	}

	upid := m.taskMgr.StartTask("qmrestore", fmt.Sprintf("%s-%d", targetType, targetID), user, func(logger func(format string, args ...any)) error {
		logger("Restoring %s %d from %s -> %s...", targetType, targetID, archivePath, targetDataset)
		cmd := exec.Command("/bin/bash", "-c", `set -o pipefail; zstd -dc "$1" | zfs receive -F "$2"`, "_", archivePath, targetDataset)
		if out, err := cmd.CombinedOutput(); err != nil {
			logger("Restore failed: %s (%v)", string(out), err)
			return fmt.Errorf("restore failed: %s", strings.TrimSpace(string(out)))
		}
		logger("Restore completed successfully into %s.", targetDataset)
		return nil
	})
	return upid, nil
}

// PruneBackupsGFS prunes older backup archives in a pool, retaining the newest keepLast archives.
func (m *VirtManager) PruneBackupsGFS(pool string, keepLast int) ([]string, error) {
	if keepLast < 1 {
		return nil, fmt.Errorf("keepLast must be >= 1")
	}
	records := m.ListBackups(pool)
	if len(records) <= keepLast {
		return []string{}, nil
	}
	sort.Slice(records, func(i, j int) bool { return records[i].Timestamp > records[j].Timestamp })
	var deleted []string
	for _, old := range records[keepLast:] {
		if info, err := os.Lstat(old.Path); err == nil && !info.IsDir() && (info.Mode()&os.ModeSymlink) == 0 {
			if os.Remove(old.Path) == nil {
				deleted = append(deleted, old.Name)
			}
		}
	}
	return deleted, nil
}

// migrationReservation records a live-migration reservation before
// its stream starts (audit 2026-12-14 M-03): which VM, target, port and
// transport were agreed, and when. It is the source-side record of the
// reservation; see LiveMigrateVM for the target-side limitation.
type migrationReservation struct {
	VMID       int
	TargetIP   string
	Port       int
	URI        string
	TLS        bool
	ReservedAt time.Time
}

// migrationTLSAvailable reports whether HA PKI node material exists so a
// TLS migration endpoint can be used.
func migrationTLSAvailable() bool {
	if _, err := loadHANodeKey(); err != nil {
		return false
	}
	if _, err := loadHANodeCert(); err != nil {
		return false
	}
	return true
}

// plaintextMigrationAllowed is the explicit operator opt-in for cleartext
// live VM migration. Off by default; enabling it sends VM RAM (including
// in-guest secrets) across the LAN in cleartext.
func plaintextMigrationAllowed() bool {
	return strings.TrimSpace(os.Getenv("AXONWALL_ALLOW_PLAINTEXT_VM_MIGRATION")) == "1"
}

// migrationURIForTarget builds the QEMU migration URI for the target
// peer. Audit 2026-12-14 (M-03): live migration uses the `tls:` URI
// with the HA PKI when enrolled, and refuses plaintext unless the
// operator explicitly opted in. Note the target QEMU must itself be
// started with an `-incoming tls:` listener backed by the HA PKI (and
// the source QEMU with the matching tls-creds object) for the TLS
// stream to complete; without that the migrate fails closed.
func migrationURIForTarget(cleanIP string, port int) (string, bool, error) {
	if migrationTLSAvailable() {
		return fmt.Sprintf("tls:%s", net.JoinHostPort(cleanIP, strconv.Itoa(port))), true, nil
	}
	if plaintextMigrationAllowed() {
		log.Printf("[Virt] WARNING: live migration to %s is using PLAINTEXT tcp migration (AXONWALL_ALLOW_PLAINTEXT_VM_MIGRATION=1 set); VM RAM crosses the LAN in cleartext", cleanIP)
		return fmt.Sprintf("tcp:%s", net.JoinHostPort(cleanIP, strconv.Itoa(port))), false, nil
	}
	return "", false, fmt.Errorf("refusing plaintext live VM migration to %s: HA PKI node material is not enrolled, so no TLS migration endpoint can be used — enroll HA PKI first, or set AXONWALL_ALLOW_PLAINTEXT_VM_MIGRATION=1 explicitly for a lab migration", cleanIP)
}

// allocateMigrationPort reserves a free TCP port in the QEMU
// migration range (49152-65535), starting from the VMID-derived
// hint and scanning upward. The probe listener is HELD (not closed)
// until releaseMigrationListener/releaseMigrationPort, so the
// reservation is real for the whole window between allocation and
// stream start instead of only an in-process map entry; the listen
// probe also refuses a port something else on this host already holds.
//
// NOTE (M-03): the port is probed on the *source* host, but the
// incoming socket lives on the *target* host, so holding this listener
// cannot reserve the target port. No in-repo target-side reservation
// endpoint exists (the audit could not verify any `-incoming`
// listener), and a TCP probe of the target would consume QEMU's
// single-accept incoming socket and break the migration — so the
// target side cannot be probed from here. LiveMigrateVM records the
// reservation before the stream starts, but the target incoming
// listener's readiness cannot be confirmed from the source; a
// target-side reservation/confirm endpoint is still needed for a fully
// confirmed reservation.
func (m *VirtManager) allocateMigrationPort(vmid int) (int, error) {
	m.migMu.Lock()
	defer m.migMu.Unlock()
	if m.migPorts == nil {
		m.migPorts = make(map[int]bool)
	}
	if m.migListeners == nil {
		m.migListeners = make(map[int]net.Listener)
	}
	hint := 49152 + (vmid % 16384)
	for i := 0; i < 16384; i++ {
		port := 49152 + ((hint - 49152 + i) % 16384)
		if m.migPorts[port] {
			continue
		}
		ln, err := net.Listen("tcp", net.JoinHostPort("", strconv.Itoa(port)))
		if err != nil {
			continue
		}
		m.migPorts[port] = true
		m.migListeners[port] = ln
		return port, nil
	}
	return 0, fmt.Errorf("no free migration port available in range 49152-65535")
}

func (m *VirtManager) releaseMigrationPort(port int) {
	m.migMu.Lock()
	defer m.migMu.Unlock()
	m.releaseMigrationListenerLocked(port)
	delete(m.migPorts, port)
	delete(m.migReservations, port)
}

// releaseMigrationListenerLocked closes the held probe listener for
// port once the migration stream has started. Callers hold m.migMu.
// The in-process port reservation is kept until releaseMigrationPort
// at task end, so a second migration still cannot reuse the port.
func (m *VirtManager) releaseMigrationListenerLocked(port int) {
	if ln, ok := m.migListeners[port]; ok && ln != nil {
		_ = ln.Close()
		delete(m.migListeners, port)
	}
}

// releaseMigrationListener closes the held probe listener for port once
// the migration stream has started (see releaseMigrationListenerLocked).
func (m *VirtManager) releaseMigrationListener(port int) {
	m.migMu.Lock()
	defer m.migMu.Unlock()
	m.releaseMigrationListenerLocked(port)
}

// recordMigrationReservation stores the (vmid, target, port, transport)
// reservation before the migration stream starts (M-03). It is the
// source-side record that the target, port and transport were agreed;
// the target-side listener itself cannot be confirmed from here (see
// allocateMigrationPort).
func (m *VirtManager) recordMigrationReservation(vmid int, targetIP string, port int, uri string, tls bool) {
	m.migMu.Lock()
	defer m.migMu.Unlock()
	if m.migReservations == nil {
		m.migReservations = make(map[int]migrationReservation)
	}
	m.migReservations[port] = migrationReservation{
		VMID:       vmid,
		TargetIP:   targetIP,
		Port:       port,
		URI:        uri,
		TLS:        tls,
		ReservedAt: time.Now().UTC(),
	}
}

// pollMigrationCompletion watches QMP query-migrate until the
// migration reaches a terminal state. It returns nil only when QEMU
// reports status "completed".
func pollMigrationCompletion(qmpSock string, logger func(format string, args ...any)) error {
	deadline := time.Now().Add(liveMigrateTimeout)
	consecutiveErrs := 0
	for {
		if time.Now().After(deadline) {
			return fmt.Errorf("live migration did not complete within %s; VM state on target is unknown, verify before assuming the migration finished", liveMigrateTimeout)
		}
		resp, err := SendQMPCommand(qmpSock, "query-migrate", nil)
		if err != nil {
			consecutiveErrs++
			if consecutiveErrs >= 3 {
				return fmt.Errorf("live migration status unknown: query-migrate failed %d times in a row: %w", consecutiveErrs, err)
			}
			logger("query-migrate failed (%v); retrying...", err)
			time.Sleep(liveMigratePollInterval)
			continue
		}
		consecutiveErrs = 0
		status := ""
		if ret, ok := resp["return"].(map[string]any); ok {
			status, _ = ret["status"].(string)
		}
		switch status {
		case "completed":
			logger("QMP live migration completed.")
			return nil
		case "failed":
			return fmt.Errorf("live migration failed (query-migrate status=failed); VM is still running on the source")
		case "cancelled", "canceled":
			return fmt.Errorf("live migration was cancelled (query-migrate status=%s); VM is still running on the source", status)
		case "":
			return fmt.Errorf("live migration status unknown: query-migrate returned no status: %v", resp)
		default:
			// "setup", "active", "pre-switchover", etc: still going.
			logger("QMP live migration status=%s; waiting...", status)
			time.Sleep(liveMigratePollInterval)
		}
	}
}

var cgnatMigrationPrefix = netip.MustParsePrefix("100.64.0.0/10")

// SetAllowedMigrationPeers explicitly sets allowed target peer IPs for VM live migration.
func (m *VirtManager) SetAllowedMigrationPeers(peers []string) {
	var parsed []netip.Addr
	for _, raw := range peers {
		if addr, ok := parseMigrationPeerIP(raw); ok {
			parsed = append(parsed, addr)
		}
	}
	m.mu.Lock()
	m.allowedMigrationPeers = parsed
	m.mu.Unlock()
}

func parseMigrationPeerIP(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, false
	}
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		s = s[:idx]
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	s = strings.Trim(s, "[]")
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return netip.Addr{}, false
	}
	if addr.Is4() && addr.As4()[0] == 0 {
		return netip.Addr{}, false
	}
	return addr, true
}

func (m *VirtManager) collectConfiguredMigrationPeers() []netip.Addr {
	m.mu.RLock()
	explicit := append([]netip.Addr(nil), m.allowedMigrationPeers...)
	m.mu.RUnlock()

	seen := make(map[netip.Addr]bool)
	var peers []netip.Addr
	add := func(addr netip.Addr) {
		if addr.IsValid() && !seen[addr] {
			seen[addr] = true
			peers = append(peers, addr)
		}
	}
	for _, a := range explicit {
		add(a)
	}

	for _, sp := range virtPeerStatePaths {
		raw, err := os.ReadFile(sp)
		if err != nil {
			continue
		}
		var state struct {
			HA struct {
				PeerIP      string `json:"peerIp"`
				PeerAddress string `json:"peerAddress"`
				Nodes       []struct {
					Address string `json:"address"`
				} `json:"nodes"`
				ConntrackSync struct {
					PeerAddress string `json:"peerAddress"`
				} `json:"conntrackSync"`
			} `json:"ha"`
		}
		if json.Unmarshal(raw, &state) == nil {
			candidates := []string{state.HA.PeerIP, state.HA.PeerAddress, state.HA.ConntrackSync.PeerAddress}
			for _, node := range state.HA.Nodes {
				candidates = append(candidates, node.Address)
			}
			for _, candidate := range candidates {
				if addr, ok := parseMigrationPeerIP(candidate); ok {
					add(addr)
				}
			}
		}
	}

	for _, tp := range virtTopologyConfigPaths {
		raw, err := os.ReadFile(tp)
		if err != nil {
			continue
		}
		var topo struct {
			Config struct {
				Peers []struct {
					Enabled bool   `json:"enabled"`
					APIURL  string `json:"apiUrl"`
				} `json:"peers"`
			} `json:"config"`
		}
		if json.Unmarshal(raw, &topo) == nil {
			for _, p := range topo.Config.Peers {
				if !p.Enabled || strings.TrimSpace(p.APIURL) == "" {
					continue
				}
				if u, uerr := url.Parse(strings.TrimSpace(p.APIURL)); uerr == nil {
					if addr, ok := parseMigrationPeerIP(u.Hostname()); ok {
						add(addr)
					}
				}
			}
		}
	}

	return peers
}

func (m *VirtManager) validateMigrationTargetIP(targetPeerIP string) (netip.Addr, error) {
	addr, ok := parseMigrationPeerIP(targetPeerIP)
	if !ok {
		return netip.Addr{}, fmt.Errorf("invalid target peer IP %q for live migration", targetPeerIP)
	}
	configured := m.collectConfiguredMigrationPeers()
	if len(configured) > 0 {
		for _, allowed := range configured {
			if allowed == addr {
				return addr, nil
			}
		}
		return netip.Addr{}, fmt.Errorf("target peer IP %q is not an authorized HA or topology peer", addr.String())
	}
	if !addr.IsPrivate() && !cgnatMigrationPrefix.Contains(addr) {
		return netip.Addr{}, fmt.Errorf("disallowed public or unconfigured target peer IP %q for live migration", addr.String())
	}
	return addr, nil
}

// LiveMigrateVM orchestrates QMP RAM live migration to a peer EluvixOS hypervisor node.
func (m *VirtManager) LiveMigrateVM(vmid int, targetPeerIP string, user string) (string, error) {
	addr, err := m.validateMigrationTargetIP(targetPeerIP)
	if err != nil {
		return "", err
	}
	cleanIP := addr.String()
	qmpSock := filepath.Join(virtQmpSocketDir, fmt.Sprintf("vm-%d.sock", vmid))
	if _, err := os.Stat(qmpSock); err != nil {
		return "", fmt.Errorf("VM %d is not running (QMP socket %s missing)", vmid, qmpSock)
	}

	// A-M4 (round 3): the old 49152+(vmid%1000) formula collided for
	// VMIDs differing by 1000. Do not probe the target incoming port with
	// a separate TCP connect+close beforehand, because QEMU's single-accept
	// incoming socket treats an early EOF as a failed migration stream.
	migPort, err := m.allocateMigrationPort(vmid)
	if err != nil {
		return "", err
	}
	// Audit 2026-12-14 (M-03): TLS migration URI when HA PKI is
	// enrolled; plaintext is refused unless the operator explicitly
	// opted in. The port reservation is recorded before the stream
	// starts; the held probe listener is released once QEMU has
	// accepted the stream (the target's own incoming listener cannot
	// be confirmed from here — see allocateMigrationPort).
	migURI, migTLS, err := migrationURIForTarget(cleanIP, migPort)
	if err != nil {
		m.releaseMigrationPort(migPort)
		return "", err
	}
	m.recordMigrationReservation(vmid, cleanIP, migPort, migURI, migTLS)

	upid := m.taskMgr.StartTask("qmigrate", strconv.Itoa(vmid), user, func(logger func(format string, args ...any)) error {
		defer m.releaseMigrationPort(migPort)
		logger("Initiating live QMP RAM migration for VM %d -> %s...", vmid, migURI)
		resp, err := SendQMPCommand(qmpSock, "migrate", map[string]any{"uri": migURI})
		if err != nil {
			logger("QMP migrate error: %v", err)
			return err
		}
		if qmpErr, hasErr := resp["error"]; hasErr {
			return fmt.Errorf("QMP migrate rejected: %v", qmpErr)
		}
		// The stream has started: the held probe listener is no
		// longer needed (the target owns the port now). The port
		// reservation itself is kept until this task ends.
		m.releaseMigrationListener(migPort)
		logger("QMP live migration stream started toward %s; waiting for completion...", migURI)
		// A-M4 (round 3): returning nil here used to report the
		// migration complete as soon as the stream started, while
		// a mid-transfer failure left the VM on the source and
		// the task showing success. Poll query-migrate to a
		// terminal state instead.
		return pollMigrationCompletion(qmpSock, logger)
	})
	return upid, nil
}

// ExportLibvirtXML returns standard `<domain type='kvm'>` Libvirt XML for a registered VM.
func (m *VirtManager) ExportLibvirtXML(vmid int) (string, error) {
	m.mu.RLock()
	spec, ok := m.vmSpecs[vmid]
	defaultPool := m.defaultPool
	m.mu.RUnlock()
	if !ok {
		return "", fmt.Errorf("VM %d is not registered", vmid)
	}
	return BuildLibvirtDomainXML(spec, defaultPool)
}

func buildCpioNewcEntry(name string, mode uint32, rdevMaj, rdevMin uint32, data []byte) []byte {
	nb := append([]byte(name), 0)
	var nlink uint32 = 1
	if mode&0o170000 == 0o040000 {
		nlink = 2
	}
	hdr := fmt.Sprintf("070701%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x",
		0, mode, 0, 0, nlink, 0, len(data), 0, 0, rdevMaj, rdevMin, len(nb), 0)
	var buf bytes.Buffer
	buf.WriteString(hdr)
	buf.Write(nb)
	for buf.Len()%4 != 0 {
		buf.WriteByte(0)
	}
	if len(data) > 0 {
		buf.Write(data)
		for buf.Len()%4 != 0 {
			buf.WriteByte(0)
		}
	}
	return buf.Bytes()
}

var hostedEdgeInitOverlayPath = "/usr/lib/eluvixos/edge/init-overlay"

// buildHostedEdgeDevNodesCpio produces a minimal newc initramfs overlay providing
// /dev/console and /dev/null (plus optional updated /init binary) so static Go PID 1 UKIs
// boot cleanly even when the embedded initramfs archive omitted device nodes.
func buildHostedEdgeDevNodesCpio() []byte {
	var out bytes.Buffer
	out.Write(buildCpioNewcEntry("dev", 0o040755, 0, 0, nil))
	out.Write(buildCpioNewcEntry("dev/console", 0o020600, 5, 1, nil))
	out.Write(buildCpioNewcEntry("dev/null", 0o020666, 1, 3, nil))
	if hostedEdgeInitOverlayPath != "" {
		if initData, err := os.ReadFile(hostedEdgeInitOverlayPath); err == nil && len(initData) > 0 {
			out.Write(buildCpioNewcEntry("init", 0o100755, 0, 0, initData))
		}
	}
	out.Write(buildCpioNewcEntry("TRAILER!!!", 0, 0, 0, nil))
	return out.Bytes()
}

func ensureHostedEdgeDevNodesInitrd(args []string, cpioPath string, logger func(string, ...any)) []string {
	hasEdgeKernel := false
	hasInitrd := false
	for i := 0; i < len(args); i++ {
		if args[i] == "-kernel" && i+1 < len(args) && strings.HasPrefix(args[i+1], "/usr/lib/eluvixos/edge/") {
			hasEdgeKernel = true
		}
		if args[i] == "-initrd" || strings.HasPrefix(args[i], "-initrd=") {
			hasInitrd = true
		}
	}
	if !hasEdgeKernel {
		return args
	}
	if err := os.MkdirAll(filepath.Dir(cpioPath), 0700); err != nil {
		if logger != nil {
			logger("Warning: failed to create devnodes initrd dir: %v", err)
		}
		return args
	}
	if err := os.WriteFile(cpioPath, buildHostedEdgeDevNodesCpio(), 0600); err != nil {
		if logger != nil {
			logger("Warning: failed to write %s: %v", cpioPath, err)
		}
		return args
	}
	if hasInitrd {
		return args
	}
	out := make([]string, len(args), len(args)+2)
	copy(out, args)
	return append(out, "-initrd", cpioPath)
}
