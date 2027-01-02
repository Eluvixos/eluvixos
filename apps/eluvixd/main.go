package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Eluvixos/eluvixos/apps/eluvixd/engine"
	pb "github.com/Eluvixos/eluvixos/apps/eluvixd/gen/agent/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"gopkg.in/yaml.v3"
)

type AgentServer struct {
	pb.UnimplementedAgentServiceServer
	mu sync.Mutex
	// applyMu serialises whole ApplyBundle calls (M1). The A-M2 fix
	// releases s.mu around service reloads so a hung reload cannot
	// wedge the API — but nothing serialised two applies across that
	// window, so a second apply could arm its own timer and pending
	// state while the first was still reloading, disarming the first
	// bundle's auto-rollback and leaving it unconfirmable. A second
	// ApplyBundle now waits on applyMu; GetStatus/Confirm/Rollback
	// only take s.mu, so they stay live during an apply (Confirm and
	// Rollback fail fast while one is in progress — see
	// applyInProgress — instead of acting on state mid-apply).
	applyMu sync.Mutex
	// applyInProgress is set under s.mu for the whole of ApplyBundle
	// (including the windows where s.mu itself is released) so
	// Confirm, Rollback, and the auto-rollback timer can tell an
	// apply is running without taking applyMu.
	applyInProgress    bool
	rollbackInProgress bool
	bundleDir          string
	activeHash         string
	lastGoodHash       string
	lastGoodScript     string
	candidateScript    string
	pendingConfirm     bool
	pendingJobID       string
	confirmDeadline    time.Time
	rollbackTimer      *time.Timer
	// rollbackGen counts every arming of the auto-rollback timer (M2).
	// The timer callback captures the generation it was armed with
	// and refuses to roll back unless it still matches: Timer.Stop
	// cannot stop a callback that already started, so without this a
	// stale callback could fire into a newer bundle's apply window
	// and roll back the wrong bundle.
	rollbackGen             uint64
	nodeId                  string
	startTime               time.Time
	iapManager              *engine.IAPManager
	haEngine                *HAEngine
	sdwanProber             *SDWanProber
	pcapManager             *engine.PacketCaptureManager
	watchdog                *engine.WatchdogEngine
	nasManager              *engine.NasManager
	k3sManager              *engine.K3sManager
	virtManager             *engine.VirtManager
	vigilanteManager        *engine.VigilanteManager
	threatHarvesterManager  *engine.ThreatHarvesterManager
	netboxManager           *engine.NetBoxManager
	librenmsManager         *engine.LibreNMSManager
	topologyManager         *engine.TopologyManager
	netflowManager          *engine.NetFlowManager
	observabilityManager    *engine.ObservabilityManager
	etckeeperManager        *engine.EtckeeperManager
	directoryManager        *engine.DirectoryManager
	pluginManager           *engine.PluginManager
	ddnsManager             *engine.DdnsManager
	acmeManager             *engine.AcmeManager
	headscaleWanGateManager *engine.HeadscaleWanGateManager
	dnsAuthorityManager     *engine.DnsAuthorityManager
	mailGatewayManager      *engine.MailGatewayManager
	freeIpaManager          *engine.FreeIpaManager
	eluvixManager           *engine.EluvixManager
}

func (s *AgentServer) SetHeadscaleWanGateManager(m *engine.HeadscaleWanGateManager) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.headscaleWanGateManager = m
}

func (s *AgentServer) SetPluginManager(pm *engine.PluginManager) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pluginManager = pm
}

func (s *AgentServer) SetVirtManager(vm *engine.VirtManager) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.virtManager = vm
}

func (s *AgentServer) SetThreatHarvesterManager(thm *engine.ThreatHarvesterManager) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.threatHarvesterManager = thm
}

func (s *AgentServer) SetDnsAuthorityManager(m *engine.DnsAuthorityManager) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dnsAuthorityManager = m
}

func (s *AgentServer) SetMailGatewayManager(m *engine.MailGatewayManager) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mailGatewayManager = m
}

func (s *AgentServer) SetFreeIpaManager(m *engine.FreeIpaManager) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.freeIpaManager = m
}

func (s *AgentServer) SetEluvixManager(m *engine.EluvixManager) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.eluvixManager = m
}

func (s *AgentServer) SetNetBoxManager(nm *engine.NetBoxManager) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.netboxManager = nm
}

func (s *AgentServer) SetLibreNMSManager(lm *engine.LibreNMSManager) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.librenmsManager = lm
}

func (s *AgentServer) SetTopologyManager(tm *engine.TopologyManager) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.topologyManager = tm
}

func (s *AgentServer) SetNetFlowManager(nfm *engine.NetFlowManager) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.netflowManager = nfm
}

func (s *AgentServer) SetObservabilityManager(om *engine.ObservabilityManager) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.observabilityManager = om
}

// isSnapshotEligibleName reports whether a config file name is covered
// by the last-known-good snapshot (and therefore by rollback restore).
func isSnapshotEligibleName(name string) bool {
	return strings.HasSuffix(name, ".yaml") || strings.HasSuffix(name, ".yml") || strings.HasSuffix(name, ".json") || name == "interfaces.conf"
}

// lkgConfigSrcDirs and lkgConfigDstDirs are the config trees the
// last-known-good snapshot is copied from / restored to. Package
// variables (not constants) so tests can redirect them into temp
// dirs; the production values are unchanged.
var lkgConfigSrcDirs = []string{"/var/lib/eluvixos/etc-axonwall", "/etc/eluvixos"}
var lkgConfigDstDirs = []string{"/etc/eluvixos", "/var/lib/eluvixos/etc-axonwall"}

func axonwallEtcDir() string {
	if v := strings.TrimSpace(os.Getenv("AXONWALL_ETC_DIR")); v != "" {
		return v
	}
	return "/etc/eluvixos"
}

func axonwallStateDir() string {
	if v := strings.TrimSpace(os.Getenv("AXONWALL_STATE_DIR")); v != "" {
		return v
	}
	return "/var/lib/eluvixos"
}

func resolveRepoDevDir() string {
	if v := strings.TrimSpace(os.Getenv("AXONWALL_DEV_DIR")); v != "" {
		return filepath.Clean(v)
	}
	cwd, err := os.Getwd()
	if err == nil {
		dir := cwd
		for {
			if _, serr := os.Stat(filepath.Join(dir, "pnpm-workspace.yaml")); serr == nil {
				return filepath.Join(dir, ".axonwall-dev")
			}
			if _, serr := os.Stat(filepath.Join(dir, ".git")); serr == nil {
				return filepath.Join(dir, ".axonwall-dev")
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	return ".axonwall-dev"
}

func readHostKernelRelease() string {
	if data, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		if rel := strings.TrimSpace(string(data)); rel != "" {
			return rel
		}
	}
	if data, err := os.ReadFile("/proc/version"); err == nil {
		fields := strings.Fields(string(data))
		if len(fields) >= 3 {
			return fields[2]
		}
	}
	return ""
}

func snapshotLkgConfig(bundleDir string) {
	lkgConfigDir := filepath.Join(bundleDir, "lkg-config")
	if err := os.MkdirAll(lkgConfigDir, 0700); err != nil {
		return
	}

	// Walk configured directories recursively so managed/* and conf.d/*
	// subsystem files are preserved alongside top-level configs.
	srcDirs := lkgConfigSrcDirs
	seenRels := make(map[string]bool)
	for _, srcDir := range srcDirs {
		_ = filepath.WalkDir(srcDir, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return nil
			}
			if d.Type()&os.ModeSymlink != 0 {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				return nil
			}
			base := d.Name()
			if !isSnapshotEligibleName(base) {
				return nil
			}
			if base == "admin.env" || base == "axonwall.env" || base == "agent.token" || base == "controller.env" || base == "fleet-admin.token" || base == "ztp.token" || base == "mfa.env" || base == "slapd.seed" || base == "password-history.json" || base == "login-failures.json" {
				return nil
			}
			rel, err := filepath.Rel(srcDir, path)
			if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
				return nil
			}
			dstPath := filepath.Join(lkgConfigDir, rel)
			if data, err := os.ReadFile(path); err == nil && len(data) > 0 {
				if mkErr := os.MkdirAll(filepath.Dir(dstPath), 0700); mkErr == nil {
					if wErr := os.WriteFile(dstPath, data, 0600); wErr == nil {
						seenRels[rel] = true
					}
				}
			}
			return nil
		})
	}

	// Prune stale files from lkg-config that no longer exist in source dirs so
	// previously removed configs are not resurrected on a future rollback.
	if len(seenRels) > 0 {
		_ = filepath.WalkDir(lkgConfigDir, func(dstPath string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil || d.IsDir() {
				return nil
			}
			rel, err := filepath.Rel(lkgConfigDir, dstPath)
			if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
				return nil
			}
			if !seenRels[rel] {
				_ = os.Remove(dstPath)
			}
			return nil
		})
	}
}

func resolveAxonwallApiGid() int {
	return resolveSocketGroupGID()
}

func openDirNoFollow(absPath string) (int, error) {
	clean := filepath.Clean(absPath)
	if !filepath.IsAbs(clean) || clean == "/" {
		return -1, fmt.Errorf("refusing non-subdirectory path: %q", absPath)
	}
	fd, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	for _, part := range strings.Split(strings.TrimPrefix(clean, "/"), "/") {
		if part == "" || part == "." {
			continue
		}
		nextFD, err := syscall.Openat(fd, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		_ = syscall.Close(fd)
		if err != nil {
			return -1, err
		}
		fd = nextFD
	}
	return fd, nil
}

func openRegularNoFollowAt(dirFD int, name string) (int, syscall.Stat_t, error) {
	var st syscall.Stat_t
	if name == "" || name == "." || name == ".." || strings.ContainsRune(name, '/') {
		return -1, st, fmt.Errorf("invalid filename %q", name)
	}
	fileFD, err := syscall.Openat(dirFD, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, st, err
	}
	if err := syscall.Fstat(fileFD, &st); err != nil || (st.Mode&syscall.S_IFMT) != syscall.S_IFREG {
		_ = syscall.Close(fileFD)
		return -1, st, fmt.Errorf("not a regular file: %q", name)
	}
	return fileFD, st, nil
}

func ensureSharedConfigPermAt(dirFD int, name string, mode os.FileMode, gid int) {
	fileFD, st, err := openRegularNoFollowAt(dirFD, name)
	if err != nil {
		return
	}
	defer syscall.Close(fileFD)
	uid := int(st.Uid)
	if uid == 0 && name == "state.json" {
		if cu, err := user.Lookup("axonwall-controller"); err == nil {
			if cuid, convErr := strconv.Atoi(cu.Uid); convErr == nil {
				uid = cuid
			}
		}
	}
	if gid >= 0 || uid >= 0 {
		_ = syscall.Fchown(fileFD, uid, gid)
	}
	_ = syscall.Fchmod(fileFD, uint32(mode.Perm()))
}

func ensureOwnerOnlyModeAt(dirFD int, name string, mode os.FileMode) {
	fileFD, _, err := openRegularNoFollowAt(dirFD, name)
	if err != nil {
		return
	}
	defer syscall.Close(fileFD)
	_ = syscall.Fchmod(fileFD, uint32(mode.Perm()))
}

func ensureControllerEnvPermAt(dirFD int, name string) {
	fileFD, _, err := openRegularNoFollowAt(dirFD, name)
	if err != nil {
		return
	}
	defer syscall.Close(fileFD)
	_ = syscall.Fchmod(fileFD, 0o640)
	if grp, err := user.LookupGroup("axonwall-controller"); err == nil {
		if gid, convErr := strconv.Atoi(grp.Gid); convErr == nil {
			_ = syscall.Fchown(fileFD, 0, gid)
		}
	}
}

func ensureUiOwnedOwnerOnlyAt(dirFD int, name string, mode os.FileMode, apiGid int) {
	fileFD, st, err := openRegularNoFollowAt(dirFD, name)
	if err != nil {
		return
	}
	defer syscall.Close(fileFD)
	_ = syscall.Fchmod(fileFD, uint32(mode.Perm()))
	uid := int(st.Uid)
	curGid := int(st.Gid)
	targetGid := -1
	if u, err := user.Lookup("axonwall"); err == nil {
		if auid, convErr := strconv.Atoi(u.Uid); convErr == nil && uid == 0 {
			uid = auid
		}
		if agid, convErr := strconv.Atoi(u.Gid); convErr == nil && (curGid == 0 || (apiGid >= 0 && curGid == apiGid)) {
			targetGid = agid
		}
	}
	if targetGid >= 0 || uid != int(st.Uid) {
		_ = syscall.Fchown(fileFD, uid, targetGid)
	}
}

func ensureUiOwnedGroupReadAt(dirFD int, name string, mode os.FileMode, apiGid int) {
	fileFD, st, err := openRegularNoFollowAt(dirFD, name)
	if err != nil {
		return
	}
	defer syscall.Close(fileFD)
	_ = syscall.Fchmod(fileFD, uint32(mode.Perm()))
	uid := int(st.Uid)
	if uid == 0 {
		if u, err := user.Lookup("axonwall"); err == nil {
			if auid, convErr := strconv.Atoi(u.Uid); convErr == nil {
				uid = auid
			}
		}
	}
	if apiGid >= 0 || uid != int(st.Uid) {
		_ = syscall.Fchown(fileFD, uid, apiGid)
	}
}

func ensureSharedConfigPerm(path string, mode os.FileMode) {
	f, err := openFileNoSymlinkParents(path, os.O_RDONLY|syscall.O_NONBLOCK, 0, 0)
	if err != nil {
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return
	}
	gid := resolveAxonwallApiGid()
	uid := -1
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		uid = int(st.Uid)
	}
	if uid == 0 && filepath.Base(path) == "state.json" {
		if cu, err := user.Lookup("axonwall-controller"); err == nil {
			if cuid, convErr := strconv.Atoi(cu.Uid); convErr == nil {
				uid = cuid
			}
		}
	}
	if gid >= 0 || uid >= 0 {
		_ = f.Chown(uid, gid)
	}
	_ = f.Chmod(mode.Perm())
}

func applyPerFilePolicyAt(dirFD int, name string, gid int) {
	switch {
	case strings.HasSuffix(name, ".yaml") || strings.HasSuffix(name, ".yml") || name == "state.json" || name == "mcp-keys.json":
		ensureSharedConfigPermAt(dirFD, name, 0o660, gid)
	case name == "admin.env" || name == "mfa.env":
		ensureUiOwnedOwnerOnlyAt(dirFD, name, 0o600, gid)
	case name == "mcp-settings.json" || name == "user-session-epochs.json" || name == "session-epoch" || name == "revoked-jtis":
		ensureUiOwnedGroupReadAt(dirFD, name, 0o640, gid)
	case name == "fleet-admin.token":
		ensureOwnerOnlyModeAt(dirFD, name, 0o600)
	case name == "ztp.token":
		ensureSharedConfigPermAt(dirFD, name, 0o640, gid)
	case name == "controller.env":
		ensureControllerEnvPermAt(dirFD, name)
	case name == "interfaces.conf" || name == "slot_versions.json":
		ensureSharedConfigPermAt(dirFD, name, 0o664, gid)
	}
}

func normalizeConfigTreePermissions() {
	gid := resolveAxonwallApiGid()
	dirs := []struct {
		path string
		mode uint32
	}{
		{"/etc/eluvixos", 0o1770},
		{"/etc/eluvixos/conf.d", 0o1770},
		{"/etc/eluvixos/managed", 0o1770},
		{"/var/lib/eluvixos", 0o3775},
		{"/var/lib/eluvixos/etc-axonwall", 0o3770},
		{"/var/lib/eluvixos/etc-axonwall/conf.d", 0o3770},
		{"/var/lib/eluvixos/etc-axonwall/managed", 0o3770},
		{"/var/lib/eluvixos/captures", 0o3770},
		{"/var/lib/eluvixos/backups", 0o3770},
		{"/var/lib/eluvixos/gitops", 0o3770},
	}
	for _, entry := range dirs {
		fd, err := openDirNoFollow(entry.path)
		if err != nil {
			continue
		}
		if gid >= 0 {
			_ = syscall.Fchown(fd, -1, gid)
		}
		_ = syscall.Fchmod(fd, entry.mode)
		_ = syscall.Close(fd)
	}

	etcOK, persistOK := false, false
	for _, dir := range []string{"/etc/eluvixos", "/var/lib/eluvixos/etc-axonwall"} {
		dirFD, err := openDirNoFollow(dir)
		if err != nil {
			continue
		}
		if dir == "/etc/eluvixos" {
			etcOK = true
		} else {
			persistOK = true
		}
		dirFile := os.NewFile(uintptr(dirFD), dir)
		entries, err := dirFile.ReadDir(-1)
		if err != nil {
			_ = dirFile.Close()
			continue
		}
		for _, e := range entries {
			if !e.IsDir() {
				applyPerFilePolicyAt(dirFD, e.Name(), gid)
			}
		}
		_ = dirFile.Close()
	}
	if etcOK && persistOK {
		syncZtpTokenFileFromControllerEnv("/etc/eluvixos", "/var/lib/eluvixos/etc-axonwall", gid)
	}

	varFD, err := openDirNoFollow("/var/lib/eluvixos")
	if err != nil {
		return
	}
	defer syscall.Close(varFD)
	for _, name := range []string{"state.json", "mcp-keys.json"} {
		ensureSharedConfigPermAt(varFD, name, 0o660, gid)
	}
	for _, name := range []string{"mcp-settings.json", "session-epoch", "user-session-epochs.json", "revoked-jtis"} {
		ensureUiOwnedGroupReadAt(varFD, name, 0o640, gid)
	}
	for _, name := range []string{"mcp-audit.jsonl", "users.json", "backups.json"} {
		ensureOwnerOnlyModeAt(varFD, name, 0o600)
	}
	for _, name := range []string{"slot_versions.json", ".password_changed"} {
		ensureSharedConfigPermAt(varFD, name, 0o664, gid)
	}
}

// restoreLkgConfig restores the last-known-good config snapshot over
// the live config trees. It reports whether it restored at least one
// file, so callers can tell "nothing to restore" apart from a
// successful restore (M3).
func restoreLkgConfig(bundleDir string) bool {
	lkgConfigDir := filepath.Join(bundleDir, "lkg-config")
	if _, err := os.Stat(lkgConfigDir); err != nil {
		return false
	}

	restored := false
	snapshotRels := make(map[string]bool)
	_ = filepath.WalkDir(lkgConfigDir, func(srcPath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		name := d.Name()
		if name == "admin.env" || name == "axonwall.env" || name == "agent.token" || name == "controller.env" || name == "fleet-admin.token" || name == "ztp.token" || name == "mfa.env" || name == "slapd.seed" || name == "password-history.json" || name == "login-failures.json" {
			return nil
		}
		rel, err := filepath.Rel(lkgConfigDir, srcPath)
		if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
			return nil
		}
		snapshotRels[rel] = true
		data, err := os.ReadFile(srcPath)
		if err != nil || len(data) == 0 {
			return nil
		}

		mode := os.FileMode(0660)
		if rel == "interfaces.conf" {
			mode = 0664
		}

		for _, dir := range lkgConfigDstDirs {
			dst := filepath.Join(dir, rel)
			writeSyncedFile(dst, data, mode)
			restored = true
		}
		if rel == "state.json" {
			statePath := filepath.Join(axonwallStateDir(), "state.json")
			writeSyncedFile(statePath, data, 0660)
			restored = true
		}
		return nil
	})

	// A-H1 (round 2): delete files the failed bundle added — snapshot-
	// eligible files present on disk but absent from the snapshot.
	// state.json is excluded: it is runtime appliance state maintained
	// by HA sync (engine/sqlite_sync.go), not bundle config.
	for _, dir := range lkgConfigDstDirs {
		_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return nil
			}
			if d.Type()&os.ModeSymlink != 0 {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				return nil
			}
			rel, err := filepath.Rel(dir, p)
			if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
				return nil
			}
			base := d.Name()
			if rel == "state.json" || !isSnapshotEligibleName(base) || snapshotRels[rel] {
				return nil
			}
			if base == "admin.env" || base == "axonwall.env" || base == "agent.token" || base == "controller.env" || base == "fleet-admin.token" || base == "ztp.token" || base == "mfa.env" || base == "slapd.seed" || base == "password-history.json" || base == "login-failures.json" {
				return nil
			}
			if err := os.Remove(p); err == nil {
				log.Printf("[Agent] Rollback: removed config file added by failed bundle: %s", p)
			}
			return nil
		})
	}
	return restored
}

func isSafeLkgNftScript(checkPath string, data []byte) bool {
	text := string(data)
	if strings.TrimSpace(text) == "" {
		return false
	}
	if checkPath == "/etc/nftables.conf" {
		if strings.Contains(text, "flush ruleset") || !strings.Contains(text, "table inet axonwall") {
			return false
		}
	}
	return true
}

func captureLiveAxonwallLkgNft(lkgPath string) (string, string, bool) {
	out, err := exec.Command("nft", "list", "table", "inet", "axonwall").Output()
	if err != nil {
		return "", "", false
	}
	trimmed := strings.TrimSpace(string(out))
	if trimmed == "" || !strings.Contains(trimmed, "table inet axonwall") {
		return "", "", false
	}
	scriptStr := "table inet axonwall {}\nflush table inet axonwall\n" + string(out)
	scriptBytes := []byte(scriptStr)
	h := sha256.Sum256(scriptBytes)
	if lkgPath != "" {
		if err := os.MkdirAll(filepath.Dir(lkgPath), 0700); err == nil {
			_ = os.WriteFile(lkgPath, scriptBytes, 0600)
		}
	}
	return scriptStr, hex.EncodeToString(h[:]), true
}

func NewAgentServer(bundleDir string, iapManager *engine.IAPManager, haEngine *HAEngine, sdwanProber *SDWanProber, pcapManager *engine.PacketCaptureManager, watchdog *engine.WatchdogEngine, nasManager *engine.NasManager, k3sManager *engine.K3sManager, vigilanteManager *engine.VigilanteManager, etckeeperManager *engine.EtckeeperManager, directoryManager *engine.DirectoryManager) *AgentServer {
	hostname, _ := os.Hostname()

	// M3: a pending-confirm record from a previous run means the live
	// config/ruleset is an UNCONFIRMED bundle. It must never be
	// adopted as last-known-good below, and the startup LKG snapshot
	// must not copy it over the confirmed snapshot.
	pendingExists := false
	if _, err := os.Stat(pendingConfirmStatePath(bundleDir)); err == nil {
		pendingExists = true
	}

	initHash := ""
	lastGoodScript := ""
	for _, checkPath := range []string{filepath.Join(bundleDir, "last-known-good.nft"), "/etc/eluvixos/last-known-good.nft", "/etc/nftables.conf"} {
		if data, err := os.ReadFile(checkPath); err == nil && isSafeLkgNftScript(checkPath, data) {
			h := sha256.Sum256(data)
			initHash = hex.EncodeToString(h[:])
			lastGoodScript = string(data)
			break
		}
	}
	if lastGoodScript == "" && !pendingExists && currentRuntimeMode != engine.ModeCollector {
		if scriptStr, scriptHash, ok := captureLiveAxonwallLkgNft(filepath.Join(bundleDir, "last-known-good.nft")); ok {
			initHash = scriptHash
			lastGoodScript = scriptStr
		}
	}

	s := &AgentServer{
		bundleDir:        bundleDir,
		activeHash:       initHash,
		lastGoodHash:     initHash,
		lastGoodScript:   lastGoodScript,
		nodeId:           fmt.Sprintf("axonwall-%s", hostname),
		startTime:        time.Now(),
		iapManager:       iapManager,
		haEngine:         haEngine,
		sdwanProber:      sdwanProber,
		pcapManager:      pcapManager,
		watchdog:         watchdog,
		nasManager:       nasManager,
		k3sManager:       k3sManager,
		vigilanteManager: vigilanteManager,
		etckeeperManager: etckeeperManager,
		directoryManager: directoryManager,
		ddnsManager:      engine.NewDdnsManager(),
		acmeManager: engine.NewAcmeManager(func(svc string) error {
			_, err := reloadOrRestartService(svc)
			return err
		}),
	}

	if pendingExists {
		s.handlePendingConfirmAtStartup(bundleDir)
	} else {
		if _, statErr := os.Stat(filepath.Join(bundleDir, "lkg-config")); os.IsNotExist(statErr) {
			snapshotLkgConfig(bundleDir)
		} else {
			log.Printf("[Agent] Preserving existing LKG config snapshot at %s (candidate YAML will not overwrite LKG until confirmed)", filepath.Join(bundleDir, "lkg-config"))
		}
	}

	return s
}

// handlePendingConfirmAtStartup reconciles a pending-confirm record
// left by a previous run (M3). If the deadline is still in the
// future, the pending state is restored (with the timer re-armed from
// the remaining time) so the operator can still confirm it; the
// startup LKG snapshot is skipped so the unconfirmed bundle is not
// promoted. If the deadline already passed (or the record is
// corrupt), the daemon rolls back to last-known-good before doing
// anything else.
func (s *AgentServer) handlePendingConfirmAtStartup(bundleDir string) {
	state, candidate, ok := loadPendingConfirmState(bundleDir)
	if !ok {
		log.Printf("[Agent] WARNING: pending-confirm record in %s is corrupt or incomplete; rolling back to last-known-good", bundleDir)
		s.rollbackPendingAtStartup(bundleDir)
		return
	}
	remaining := time.Until(time.Unix(state.DeadlineUnix, 0))
	if remaining <= 0 {
		log.Printf("[Agent] WARNING: previous run exited with unconfirmed bundle (job %s, deadline %s); rolling back to last-known-good", state.JobID, time.Unix(state.DeadlineUnix, 0).Format(time.RFC3339))
		s.rollbackPendingAtStartup(bundleDir)
		return
	}

	// Deadline still in the future: restore the pending state.
	s.pendingConfirm = true
	s.pendingJobID = state.JobID
	s.confirmDeadline = time.Unix(state.DeadlineUnix, 0)
	s.candidateScript = candidate
	if state.ActiveHash != "" {
		s.activeHash = state.ActiveHash
	}
	s.rollbackGen++
	gen := s.rollbackGen
	s.rollbackTimer = time.AfterFunc(remaining, func() {
		s.triggerAutoRollback(state.JobID, gen)
	})
	_ = os.MkdirAll("/run/eluvixos", 0755)
	_ = os.WriteFile("/run/eluvixos/commit-confirm.pending", []byte(fmt.Sprintf("COMMIT-CONFIRM (restored, %ds remaining)", int(remaining.Seconds()))), 0644)
	log.Printf("[Agent] WARNING: restored pending confirmation for job %s from previous run (deadline %s, %ds remaining); confirm it or it will roll back automatically", state.JobID, s.confirmDeadline.Format(time.RFC3339), int(remaining.Seconds()))
	// NOTE: no snapshotLkgConfig here — the live files are the
	// unconfirmed bundle's; snapshotting them would promote it.
}

// rollbackPendingAtStartup restores the last-known-good config files
// and ruleset after a previous run exited with an unconfirmed bundle
// (M3). When no confirmed LKG exists at all there is nothing to roll
// back to: the unconfirmed bundle stays live, but it is NOT adopted
// as LKG and the live files are NOT snapshotted as LKG.
func (s *AgentServer) rollbackPendingAtStartup(bundleDir string) {
	restored := restoreLkgConfig(bundleDir)
	restoredServices, extRestored := restoreExternalBundleFiles(bundleDir)
	if currentRuntimeMode != engine.ModeCollector && (restored || extRestored) {
		if err := reapplyRestoredNetdev(); err != nil {
			log.Printf("[Agent] Startup rollback: netdev re-apply warning: %v", err)
		}
	}
	netRestored := restoreLiveNetSnapshot(bundleDir)
	if s.lastGoodScript != "" {
		if err := applyNftScriptString(s.lastGoodScript); err != nil {
			log.Printf("[Agent] WARNING: startup rollback could not apply last-known-good ruleset: %v", err)
		} else {
			log.Printf("[Agent] Startup rollback applied last-known-good ruleset")
			if s.lastGoodHash != "" {
				s.activeHash = s.lastGoodHash
			}
		}
	}
	if restored || extRestored || netRestored {
		if err := applyBootInterfaces(); err != nil {
			log.Printf("[Agent] Startup rollback: boot interfaces re-apply failed: %v", err)
		}
		if err := ReconcileStaticRoutes(); err != nil {
			log.Printf("[Agent] Startup rollback: static routes reconciliation: %v", err)
		}
		if len(restoredServices) > 0 {
			for _, rErr := range reloadBundleServices(restoredServices) {
				log.Printf("[Agent] Startup rollback service reload warning: %v", rErr)
			}
		}
		if err := runWithTimeout(func() error {
			return s.reapplyRestoredSubsystemsImpl(false)
		}, subsystemApplyTimeout); err != nil {
			log.Printf("[Agent] Startup rollback: subsystem re-apply warning: %v", err)
		}
		if s.headscaleWanGateManager != nil {
			if err := s.headscaleWanGateManager.Reconcile(); err != nil {
				log.Printf("[Agent] Startup rollback: headscale WAN gate reconcile warning: %v", err)
			}
		}
		if err := s.restartNgfwDaemonsIfEnabled(); err != nil {
			log.Printf("[Agent] Startup rollback: NGFW daemon restart warning: %v", err)
		}
	}
	if restored {
		// The restored files are the confirmed LKG config; snapshot
		// them so the lkg-config dir matches what is live now.
		if _, statErr := os.Stat(filepath.Join(bundleDir, "lkg-config")); os.IsNotExist(statErr) {
			snapshotLkgConfig(bundleDir)
		} else {
			log.Printf("[Agent] Preserving existing LKG config snapshot at %s (candidate YAML will not overwrite LKG until confirmed)", filepath.Join(bundleDir, "lkg-config"))
		}
	} else if !extRestored {
		if s.lastGoodScript == "" {
			log.Printf("[Agent] WARNING: no last-known-good configuration exists to roll back to; the unconfirmed bundle from the previous run stays live but is NOT promoted to last-known-good")
		} else {
			log.Printf("[Agent] WARNING: no last-known-good config snapshot exists to restore; config files left as-is while the ruleset was rolled back")
		}
	}
	clearPendingConfirmFiles(bundleDir)
	clearPendingRollbackSnapshots(bundleDir)
	_ = os.Remove("/run/eluvixos/commit-confirm.pending")
}

// Timeouts bounding the slow external commands ApplyBundle runs (A-M2).
// A hung nftables load or service reload must delay an apply, never
// wedge the agent API forever. Package variables so tests can shorten
// them; production values are deliberately generous because nft -f on
// a large ruleset and a slow unit reload are legitimate slow paths.
var nftValidateTimeout = 60 * time.Second
var nftApplyTimeout = 120 * time.Second

// subsystemApplyTimeout bounds each subsystem apply inside ApplyBundle
// (A-M14). The applies shell out to ZFS/kubectl-class tooling and to
// LDAP/SQLite setup, none of which carries its own timeout; without a
// bound here a hung subsystem wedged the agent API and the
// auto-rollback timer behind s.mu. A variable so tests can shrink it.
// On timeout the bundle fails and rolls back; the timed-out apply
// keeps running in the background (Go cannot kill it), but it is
// reported as an orphan and watchOrphanedSubsystemApply re-applies
// the rolled-back subsystem state once it lands, so its late side
// effects do not stand (R5-B-M2). An apply that never returns is
// never re-converged — see watchOrphanedSubsystemApply.
var subsystemApplyTimeout = 120 * time.Second

// autoRollbackDeferDelay is how long a commit-confirm timer callback
// waits before retrying when it fires while an apply is in progress
// (M2). A variable so tests can shrink it.
var autoRollbackDeferDelay = 10 * time.Second

// validatedBundleFile is one bundle file after all path, symlink, and
// mode checks have passed, before anything is written (A-H2).
type validatedBundleFile struct {
	file                *pb.BundleFile
	cleanPath           string
	mode                os.FileMode
	isSharedAxonwallCfg bool
}

// testBundleAllowedPrefixes is empty in production and may only be set
// inside unit tests to redirect bundle writes into an isolated TempDir.
var testBundleAllowedPrefixes []string

// testOrphanReconverged is nil in production and may only be set
// inside unit tests to observe the orphan watcher's terminal
// decision (R5-B-M2): called with the orphan name, whether the
// re-convergence was skipped as superseded, and any re-apply error.
var testOrphanReconverged func(name string, skipped bool, err error)

// legacyBundlePathMigrations maps the exact pre-rename DeckNexus
// bundle destinations to their current /etc/eluvixos equivalents.
// The compiler emits the new paths (DECKNEXUS_ENV_PATH /
// DECKNEXUS_CADDY_PATH); this exists so a bundle compiled before
// the rename still applies after the daemon upgrade instead of
// poisoning every ApplyBundle with PermissionDenied.
var legacyBundlePathMigrations = map[string]string{
	"/etc/axonwall/decknexus/decknexus.env": "/etc/eluvixos/decknexus/decknexus.env",
	"/etc/axonwall/caddy.d/decknexus.caddy": "/etc/eluvixos/caddy.d/decknexus.caddy",
}

// rewriteLegacyDecknexusContentRefs rewrites pre-rename DeckNexus
// path references inside a migrated file's content (secret-file
// paths in decknexus.env, include paths in the caddy snippet) to
// the /etc/eluvixos tree the migrated files now live in.
func rewriteLegacyDecknexusContentRefs(content string) string {
	content = strings.ReplaceAll(content, "/etc/axonwall/decknexus/", "/etc/eluvixos/decknexus/")
	content = strings.ReplaceAll(content, "/etc/axonwall/caddy.d/decknexus.caddy", "/etc/eluvixos/caddy.d/decknexus.caddy")
	return content
}

// validateBundleFiles checks every file in a bundle — allowed prefix,
// protected credential/PKI paths, leaf and intermediate symlinks, and
// the sanitized mode — without writing anything. ApplyBundle runs
// this before the write loop so a bundle that fails validation leaves
// no half-written files behind (A-H2: the old loop validated and
// wrote file by file, so a disallowed later file left earlier files
// and their subsystem side effects live).
func validateBundleFiles(files []*pb.BundleFile) ([]validatedBundleFile, error) {
	allowedPrefixes := []string{
		"/etc/eluvixos/",
		"/run/eluvixos/tmp/",
		"/etc/network/",
		"/etc/suricata/",
		"/etc/crowdsec/",
		"/etc/kea/",
		"/etc/unbound/",
		"/etc/frr/",
		"/etc/wireguard/",
		"/etc/rosenpass/",
		"/etc/swanctl/",
		"/etc/haproxy/",
		"/etc/freeradius/",
		"/etc/raddb/",
		"/etc/snmp/",
		"/etc/nut/",
		"/etc/ups/",
		"/etc/openvpn/",
		"/var/lib/eluvixos/openvpn/",
		"/etc/postfix/",
		"/etc/squid/",
		"/etc/nginx/conf.d/",
		"/etc/avahi/",
		"/etc/miniupnpd/",
		"/etc/rtslib-fb-target/",
		"/etc/target/",
		"/etc/minio/",
		"/etc/systemd/network/",
		// Lab 2026-12-15: the dns-authority and fail2ban compilers
		// emit /etc/bind/named.conf and /etc/fail2ban/{jail,filter}.d/
		// files; without these prefixes enabling either plugin
		// poisoned every subsequent apply.
		"/etc/bind/",
		"/etc/fail2ban/",
		// Beaver log ingest drop-ins only (narrow conf.d dirs, not
		// the whole rsyslog/syslog-ng config tree).
		"/etc/rsyslog.d/",
		"/etc/syslog-ng/conf.d/",
	}
	allowedPrefixes = append(allowedPrefixes, testBundleAllowedPrefixes...)
	allowedExactFiles := map[string]bool{
		"/etc/radvd.conf":        true,
		"/etc/default/minio":     true,
		"/etc/default/tftpd-hpa": true,
		"/etc/default/lxc-net":   true,
		// SNMPv3 USM createUser credentials (0600) live in the
		// net-snmp persistent dir, not /etc/snmp/.
		"/var/lib/snmp/snmpd.conf": true,
	}
	out := make([]validatedBundleFile, 0, len(files))
	for _, f := range files {
		cleanPath := filepath.Clean(f.Path)
		// Legacy pre-rename bundles (compiled before the DeckNexus
		// path migration, e.g. the bundle radagast kept re-applying
		// after its 0.34.1 upgrade) emit exactly two files under
		// /etc/axonwall/. Migrate those exact paths — and only
		// those — to their /etc/eluvixos equivalents so the apply
		// converges instead of failing PermissionDenied forever.
		// Arbitrary /etc/axonwall/* stays denied below.
		if migrated, ok := legacyBundlePathMigrations[cleanPath]; ok {
			log.Printf("[Agent] Migrating legacy bundle path %s -> %s", cleanPath, migrated)
			cleanPath = migrated
			f.Content = rewriteLegacyDecknexusContentRefs(f.Content)
		}
		allowed := allowedExactFiles[cleanPath]
		// Lab 2026-12-15: monitoring plugins (gatus-ntfy,
		// alert-stack, glitchtip) compile k3s manifests into the
		// k3s server manifests dir. Allow only direct-child
		// axonwall-*.yaml files there — the exact shape the
		// compiler emits — so a bundle cannot drop arbitrary
		// manifests (or overwrite k3s's own) into the dir.
		if !allowed && filepath.Dir(cleanPath) == "/var/lib/rancher/k3s/server/manifests" {
			base := filepath.Base(cleanPath)
			if strings.HasPrefix(base, "axonwall-") && strings.HasSuffix(base, ".yaml") {
				if base == "axonwall-glitchtip.yaml" {
					rendered, rerr := engine.RenderGlitchTipManifest(string(f.Content), engine.DefaultGlitchTipSecretsPath)
					if rerr != nil {
						return nil, status.Errorf(codes.PermissionDenied, "rejected k3s manifest %s: %v", cleanPath, rerr)
					}
					f.Content = rendered
				}
				if err := engine.ValidateK3sManifestFile(base, f.Content); err != nil {
					return nil, status.Errorf(codes.PermissionDenied, "rejected k3s manifest %s: %v", cleanPath, err)
				}
				allowed = true
			}
		}
		if !allowed {
			for _, prefix := range allowedPrefixes {
				if strings.HasPrefix(cleanPath, prefix) {
					allowed = true
					break
				}
			}
		}
		if !allowed {
			return nil, status.Errorf(codes.PermissionDenied, "disallowed destination file path: %s", cleanPath)
		}
		if cleanPath == "/etc/eluvixos/admin.env" ||
			cleanPath == "/etc/eluvixos/axonwall.env" ||
			cleanPath == "/etc/eluvixos/agent.token" ||
			cleanPath == "/etc/eluvixos/controller.env" ||
			cleanPath == "/etc/eluvixos/ztp.token" ||
			cleanPath == "/etc/eluvixos/fleet-admin.token" ||
			cleanPath == "/etc/eluvixos/mfa.env" ||
			cleanPath == "/etc/eluvixos/slapd.seed" ||
			cleanPath == "/etc/eluvixos/password-history.json" ||
			cleanPath == "/etc/eluvixos/login-failures.json" ||
			cleanPath == "/etc/eluvixos/release-signing.pub" ||
			cleanPath == "/etc/eluvixos/release-signing.d" ||
			strings.HasPrefix(cleanPath, "/etc/eluvixos/release-signing.d/") ||
			cleanPath == "/etc/eluvixos/pki" ||
			strings.HasPrefix(cleanPath, "/etc/eluvixos/pki/") {
			return nil, status.Errorf(codes.PermissionDenied, "protected credential or PKI file cannot be overwritten via bundle: %s", cleanPath)
		}
		if fi, lerr := os.Lstat(cleanPath); lerr == nil && (fi.Mode()&os.ModeSymlink) != 0 {
			return nil, status.Errorf(codes.PermissionDenied, "destination path is a symlink: %s", cleanPath)
		}
		// Verify all parent directory components from "/" via O_DIRECTORY|O_NOFOLLOW
		// so symlinked parents anywhere in the hierarchy are rejected cleanly.
		if err := verifyParentDirsNoSymlinks(cleanPath); err != nil {
			return nil, status.Errorf(codes.PermissionDenied, "destination path traverses an unsafe or symlinked directory (%v): %s", err, cleanPath)
		}
		if strings.HasPrefix(cleanPath, "/run/eluvixos/tmp/") {
			if fi, err := os.Lstat("/run/eluvixos/tmp"); err == nil {
				st, ok := fi.Sys().(*syscall.Stat_t)
				if !fi.IsDir() || (fi.Mode()&os.ModeSymlink) != 0 || fi.Mode().Perm() != 0700 || (ok && st.Uid != 0) {
					return nil, status.Errorf(codes.PermissionDenied, "unsafe /run/eluvixos/tmp directory permissions or ownership for %s", cleanPath)
				}
			}
		}
		// Sanitize the caller-chosen mode (audit D-S02): plain permission
		// bits only (drops setuid/setgid/sticky), strip execute bits on
		// config files, and never world-writable.
		// Shared config files under /etc/eluvixos (*.yaml, *.yml, state.json, interfaces.conf)
		// must remain group-readable and group-writable (0660 / 0664) for group axonwall-api
		// so axonwall-ui and axonwall-controller can read and update them across reboots.
		isSharedAxonwallCfg := strings.HasPrefix(cleanPath, "/etc/eluvixos/") &&
			(strings.HasSuffix(cleanPath, ".yaml") || strings.HasSuffix(cleanPath, ".yml") || filepath.Base(cleanPath) == "state.json" || filepath.Base(cleanPath) == "interfaces.conf")
		mode := os.FileMode(f.FileMode).Perm()
		if isSharedAxonwallCfg {
			if filepath.Base(cleanPath) == "interfaces.conf" {
				mode = 0664
			} else {
				mode = 0660
			}
			mode &^= 0o113
		} else if cleanPath == "/var/lib/rancher/k3s/server/manifests/axonwall-glitchtip.yaml" {
			mode = 0600
		} else {
			if mode == 0 {
				if (strings.HasPrefix(cleanPath, "/etc/eluvixos/") && strings.HasSuffix(cleanPath, ".json")) || cleanPath == "/etc/default/minio" {
					mode = 0600
				} else {
					mode = 0644
				}
			}
			mode &^= 0o133
			if mode == 0 {
				mode = 0600
			}
		}
		out = append(out, validatedBundleFile{file: f, cleanPath: cleanPath, mode: mode, isSharedAxonwallCfg: isSharedAxonwallCfg})
	}
	return out, nil
}

// reloadBundleServices reloads the requested units and returns every
// failure. It touches no AgentServer state, so ApplyBundle calls it
// without holding s.mu (A-M2): a hung unit reload must not wedge
// GetStatus, Confirm, or the auto-rollback timer behind the agent
// lock. A Confirm arriving in this window is premature — ApplyBundle
// has not returned success yet — and the commit-confirm timer is not
// armed until after the reloads, so releasing the lock here changes
// no committed state. (M1: Confirm now fails fast while an apply is
// in progress, and a second ApplyBundle waits on applyMu, so nothing
// can act on the half-applied state from this window.) L6: the
// results used to be discarded, so a bundle naming a typo'd, renamed,
// or non-allowlisted unit reported full success while the service
// kept running its old config.
func ensureUnboundDropInInclude() {
	if os.Geteuid() != 0 || currentRuntimeMode == engine.ModeDev {
		return
	}
	const confPath = "/etc/unbound/unbound.conf"
	data, err := os.ReadFile(confPath)
	if err != nil {
		return
	}
	text := string(data)
	if strings.Contains(text, "/etc/unbound/unbound.conf.d") {
		return
	}
	_ = os.MkdirAll("/etc/unbound/unbound.conf.d", 0755)
	if !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	text += "\n# Added by EluvixOS to load managed DNS overrides\ninclude-toplevel: \"/etc/unbound/unbound.conf.d/*.conf\"\n"
	// BH1-07: atomic write + unbound-checkconf before the next
	// reload reads it; a torn write or bad include used to be
	// written with a bare os.WriteFile and no validation at all.
	prev, _ := os.ReadFile(confPath)
	if err := engine.WriteUnboundConfigAtomic(confPath, []byte(text)); err != nil {
		log.Printf("[Agent] WARNING: failed to add Unbound drop-in include to %s: %v", confPath, err)
		return
	}
	if err := engine.ValidateUnboundConfig(); err != nil {
		log.Printf("[Agent] WARNING: unbound-checkconf rejected the drop-in include change (%v); restoring previous unbound.conf", err)
		if prev != nil {
			_ = engine.WriteUnboundConfigAtomic(confPath, prev)
		}
		return
	}
}

func reloadBundleServices(services []string) []error {
	var errs []error
	for _, svc := range services {
		// Validate service name to prevent loading arbitrary unit files via path (e.g., /tmp/pwn.service)
		if strings.Contains(svc, "/") || strings.Contains(svc, "\\") || strings.HasPrefix(svc, ".") {
			log.Printf("[Agent] Rejected malformed/malicious service reload request: %s", svc)
			errs = append(errs, fmt.Errorf("rejected malformed service reload request: %s", svc))
			continue
		}
		if svc == "unbound" {
			ensureUnboundDropInInclude()
			log.Printf("[Agent] Reloading system service: unbound (so newly assigned interface IPs are bound)")
			if _, err := reloadOrRestartService("unbound"); err != nil {
				log.Printf("[Agent] ERROR: Failed to reload system service unbound: %v", err)
				errs = append(errs, fmt.Errorf("failed to reload service unbound: %w", err))
			}
			continue
		}
		if bundleServiceNeedsRestart(svc) {
			// snmpd: reload-or-restart is SIGHUP on Debian, and
			// net-snmp does not rebind agentAddress sockets on
			// SIGHUP — a daemon started with the distro loopback
			// config would keep 127.0.0.1:161 forever. Restart.
			log.Printf("[Agent] Restarting system service: %s (reload does not rebind listening sockets)", svc)
			if err := restartSnmpdService(); err != nil {
				log.Printf("[Agent] ERROR: %v", err)
				errs = append(errs, err)
			}
			continue
		}
		// Lab 2026-12-15: 'caddy' reloads must never start the
		// stock caddy.service — the daemon IAP caddy is a child
		// process reloaded by its subsystem apply. Mask the stock
		// unit instead. For nginx, drop the distro default site
		// (:80) before reloading reverse-proxy-waf's conf.d.
		if svc == "caddy" || svc == "caddy.service" {
			if err := engine.MaskStockCaddyUnit(); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		if svc == "nginx" || svc == "nginx.service" {
			if _, err := engine.RemoveStockNginxDefaultSite(); err != nil {
				errs = append(errs, err)
				continue
			}
		}
		log.Printf("[Agent] Reloading system service: %s", svc)
		if _, err := reloadOrRestartService(svc); err != nil {
			log.Printf("[Agent] ERROR: Failed to reload system service %s: %v", svc, err)
			errs = append(errs, fmt.Errorf("failed to reload service %s: %w", svc, err))
		}
	}
	return errs
}

// mirrorBundleFile writes one bundle file atomically into the A/B persistence
// mirror via temp file + rename. Atomic replacement avoids fs.protected_regular
// EACCES errors when updating files owned by another UID (such as state.json
// owned by axonwall-controller) inside sticky group-writable directories, and
// ensures crash-safe updates. Symlinked mirror entries are never followed.
func mirrorBundleFile(mirrorPath string, mode os.FileMode, content []byte, isSharedAxonwallCfg bool) error {
	if fi, lerr := os.Lstat(mirrorPath); lerr == nil && (fi.Mode()&os.ModeSymlink) != 0 {
		return nil
	}
	mirrorDir := filepath.Dir(mirrorPath)
	if err := os.MkdirAll(mirrorDir, 0775); err != nil {
		return fmt.Errorf("create mirror directory: %w", err)
	}
	pf, err := os.CreateTemp(mirrorDir, ".mirror-*.tmp")
	if err != nil {
		return fmt.Errorf("open mirror temp file: %w", err)
	}
	tmpPath := pf.Name()
	defer func() {
		if tmpPath != "" {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := pf.Write(content); err != nil {
		_ = pf.Close()
		return fmt.Errorf("write mirror file: %w", err)
	}
	if err := pf.Chmod(mode); err != nil {
		_ = pf.Close()
		return fmt.Errorf("chmod mirror file: %w", err)
	}
	if err := pf.Close(); err != nil {
		return fmt.Errorf("close mirror file: %w", err)
	}
	if fi, lerr := os.Lstat(mirrorPath); lerr == nil && (fi.Mode()&os.ModeSymlink) != 0 {
		return nil
	}
	if err := os.Rename(tmpPath, mirrorPath); err != nil {
		return fmt.Errorf("rename mirror file: %w", err)
	}
	tmpPath = ""
	if isSharedAxonwallCfg {
		ensureSharedConfigPerm(mirrorPath, mode)
	}
	return nil
}

// stopNgfwDaemons stops the NGFW-only units when a bundle disables
// the core firewall (host mode). L9: the caller must fail the bundle
// when this fails — a discarded error left the box reporting host
// mode while NGFW enforcement was still live.
func stopNgfwDaemons() error {
	units := []string{"kea-dhcp4-server", "suricata", "frr", "conntrackd", "crowdsec-firewall-bouncer"}
	if !hasSystemdOrFakeSystemctl() {
		for _, u := range units {
			rcUnit := resolveOpenRCServiceName(u)
			if _, err := os.Stat(filepath.Join("/etc/init.d", rcUnit)); err != nil {
				continue
			}
			if _, err := stopSystemService(u); err != nil {
				return fmt.Errorf("stop OpenRC NGFW service %s: %w", rcUnit, err)
			}
		}
		return nil
	}

	sysPath, _ := exec.LookPath("systemctl")
	cleanSysPath := filepath.Clean(sysPath)
	isFakeSystemctl := cleanSysPath != "" && cleanSysPath != "/usr/bin/systemctl" && cleanSysPath != "/bin/systemctl"

	for _, u := range units {
		resolved := resolveDistroServiceUnit(u)
		if !isFakeSystemctl && !systemdUnitFileExists(resolved) {
			continue
		}
		stopCtx, stopCancel := context.WithTimeout(context.Background(), serviceCommandTimeout)
		cmd := exec.CommandContext(stopCtx, "systemctl", "--no-ask-password", "stop", resolved)
		err := cmd.Run()
		stopCancel()
		if err != nil {
			return fmt.Errorf("stop %s: %w", resolved, err)
		}
	}
	return nil
}

// pendingSubsystemApply is one subsystem apply queued while the
// bundle files are written (A-M14). The applies run after the write
// loop, without holding s.mu, so a hung subsystem no longer wedges
// GetStatus, Confirm, Rollback, or the auto-rollback timer behind the
// agent lock. The manager pointers and file contents are captured
// while s.mu is held, so the applies themselves touch no AgentServer
// state.
//
// R5-B-M2: apply takes the request ctx (via a per-apply timeout
// child). An apply that has not started yet never starts once the
// ctx is done, and an apply that honours ctx stops promptly; a
// manager apply that ignores ctx still runs to completion in the
// background — Go cannot kill it — so runSubsystemApplies reports
// it as an orphan and the caller re-converges subsystem state once
// it lands (watchOrphanedSubsystemApply).
type pendingSubsystemApply struct {
	name  string
	apply func(ctx context.Context) error
}

// applyWithCtx runs fn unless ctx is already done (timed out or
// client-abandoned). The check is the entry gate every subsystem
// apply goes through; mid-flight cancellation depends on the
// manager honouring ctx, and the orphan watcher covers managers
// that do not (R5-B-M2).
func applyWithCtx(ctx context.Context, fn func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return fn()
}

// orphanedSubsystemApply is a subsystem apply that outlived its
// timeout (or its request ctx) and is still running in the
// background. Its late result arrives on done; the caller must
// re-converge subsystem state once it lands — see
// watchOrphanedSubsystemApply. cancel releases the per-apply
// timeout context and must be called once the late result is read.
type orphanedSubsystemApply struct {
	name   string
	done   chan error
	cancel context.CancelFunc
}

// runSubsystemApplies runs each queued subsystem apply in file order,
// stopping at the first failure, with each apply bounded by
// subsystemApplyTimeout (A-M14) and by ctx (R5-B-M2: the ApplyBundle
// request ctx, so a client disconnect abandons the bundle instead
// of letting applies run on). On timeout or parent cancellation it
// returns the orphan alongside the error: the timed-out apply keeps
// running in the background, and the caller rolls back and watches
// it so its late side effects are reverted once it lands.
func runSubsystemApplies(ctx context.Context, applies []pendingSubsystemApply) (error, *orphanedSubsystemApply) {
	for _, a := range applies {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("%s: apply abandoned: %w", a.name, err), nil
		}
		log.Printf("[Agent] Applying %s", a.name)
		applyCtx, cancel := context.WithTimeout(ctx, subsystemApplyTimeout)
		done := make(chan error, 1)
		go func() {
			done <- a.apply(applyCtx)
		}()
		select {
		case err := <-done:
			cancel()
			if err != nil {
				return fmt.Errorf("%s: %w", a.name, err), nil
			}
		case <-applyCtx.Done():
			orphan := &orphanedSubsystemApply{name: a.name, done: done, cancel: cancel}
			if ctx.Err() != nil {
				return fmt.Errorf("%s: apply abandoned: %w", a.name, ctx.Err()), orphan
			}
			return fmt.Errorf("%s: timed out after %s", a.name, subsystemApplyTimeout), orphan
		}
	}
	return nil, nil
}

// watchOrphanedSubsystemApply waits for a timed-out or abandoned
// subsystem apply to finish, then re-converges subsystem state to
// the rolled-back bundle (R5-B-M2). The orphan's late side effects
// would otherwise stand after rollback — rollback only restores
// files — so the watcher re-applies the restored (LKG) subsystem
// configs once the orphan lands, mirroring rollback's own
// re-apply. It runs under applyMu so it serialises with any later
// bundle, and it skips the re-apply (with a loud log) if a newer
// bundle has since landed, since re-applying LKG over a newer
// bundle would be a second divergence; the orphan is then logged
// as a residual risk for the operator. An orphan that never
// returns cannot be killed and is never re-converged — that case
// is logged by the timeout itself and the goroutine stays parked,
// as before; killing it would require ctx-plumbing every manager's
// ApplyConfig (out of scope for this fix, which is main.go only).
func (s *AgentServer) watchOrphanedSubsystemApply(orphan *orphanedSubsystemApply, rolledBackHash string) {
	go func() {
		err := <-orphan.done
		orphan.cancel()
		if err != nil {
			log.Printf("[Agent] WARNING: timed-out subsystem apply %q finished late with error: %v; re-applying rolled-back subsystem state", orphan.name, err)
		} else {
			log.Printf("[Agent] WARNING: timed-out subsystem apply %q finished late (success) after the bundle already failed and rolled back; re-applying rolled-back subsystem state so its side effects do not stand", orphan.name)
		}
		s.applyMu.Lock()
		defer s.applyMu.Unlock()
		s.mu.Lock()
		superseded := s.activeHash != rolledBackHash || s.pendingConfirm || s.applyInProgress
		s.mu.Unlock()
		if superseded {
			log.Printf("[Agent] WARNING: skipping late-apply re-convergence for %q: a newer bundle has landed since the rollback; the orphan's side effects may diverge from live state — re-apply the current bundle to re-converge", orphan.name)
			if testOrphanReconverged != nil {
				testOrphanReconverged(orphan.name, true, nil)
			}
			return
		}
		if rerr := s.reapplyRestoredSubsystemsImpl(false); rerr != nil {
			log.Printf("[Agent] WARNING: late-apply re-convergence for %q failed: %v; subsystem state may diverge from the rolled-back bundle", orphan.name, rerr)
			if testOrphanReconverged != nil {
				testOrphanReconverged(orphan.name, false, rerr)
			}
			return
		}
		log.Printf("[Agent] Late subsystem apply %q re-converged: rolled-back subsystem state re-applied", orphan.name)
		if testOrphanReconverged != nil {
			testOrphanReconverged(orphan.name, false, nil)
		}
	}()
}

// runRollbackSubsystemReapply runs the rolled-back subsystem configs
// with the same timeout as the apply path, and — unlike the old
// runWithTimeout call here — hands a timed-out re-apply to
// watchOrphanedSubsystemApply so its late side effects are
// re-converged once it lands instead of standing after a successful
// rollback (bughunt 2026-12-21 BH1-03). rolledBackHash is the hash of
// the state being rolled back to, used for the watcher's supersede
// check; updatedActiveHash (when set) is preferred over lastGoodHash.
func (s *AgentServer) runRollbackSubsystemReapply(updatedActiveHash, lastGoodHash string) error {
	rolledBackHash := updatedActiveHash
	if rolledBackHash == "" {
		rolledBackHash = lastGoodHash
	}
	applyCtx, cancel := context.WithTimeout(context.Background(), subsystemApplyTimeout)
	done := make(chan error, 1)
	go func() {
		done <- s.reapplyRestoredSubsystemsImpl(false)
	}()
	select {
	case err := <-done:
		cancel()
		return err
	case <-applyCtx.Done():
		orphan := &orphanedSubsystemApply{name: "rollback-subsystem-reapply", done: done, cancel: cancel}
		s.watchOrphanedSubsystemApply(orphan, rolledBackHash)
		return fmt.Errorf("rollback subsystem re-apply timed out after %s; late result will be re-converged by the orphan watcher", subsystemApplyTimeout)
	}
}

// runWithTimeout runs fn and returns its error, or a timeout error if
// fn does not return within timeout. Go has no way to cancel an
// arbitrary function, so a timed-out call keeps running in the
// background: its late result is only logged, never applied to the
// already-failed bundle.
func runWithTimeout(fn func() error, timeout time.Duration) error {
	done := make(chan error, 1)
	go func() {
		done <- fn()
	}()
	select {
	case err := <-done:
		return err
	case <-time.After(timeout):
		go func() {
			if err := <-done; err != nil {
				log.Printf("[Agent] WARNING: timed-out subsystem apply finished late with error: %v", err)
			} else {
				log.Printf("[Agent] WARNING: timed-out subsystem apply finished late (success) after the bundle already failed and rolled back; its side effects stand")
			}
		}()
		return fmt.Errorf("timed out after %s", timeout)
	}
}

// newServerJobID issues a server-side, single-use Apply/Confirm nonce
// (audit 2026-12-14 L-17). The daemon — never the client — mints the
// JobID in the Apply response; Confirm binds to it and consumes it, so
// a captured authenticated Apply/Confirm cannot be replayed inside the
// confirm deadline window.
func newServerJobID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand failure must not mint a predictable ID; use a
		// time+pid fallback rather than reusing anything.
		return fmt.Sprintf("job_%d_%d", time.Now().UnixNano(), os.Getpid())
	}
	return "job_" + hex.EncodeToString(b[:])
}

func (s *AgentServer) ApplyBundle(ctx context.Context, req *pb.ApplyBundleRequest) (*pb.ApplyBundleResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, status.FromContextError(err).Err()
	}
	// M1: serialise whole applies. A second ApplyBundle waits here
	// instead of interleaving with the first across the lock-release
	// windows below and corrupting its pending-confirm state.
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, status.FromContextError(err).Err()
	}

	muHeld := false
	lockMu := func() {
		if !muHeld {
			s.mu.Lock()
			muHeld = true
		}
	}
	unlockMu := func() {
		if muHeld {
			s.mu.Unlock()
			muHeld = false
		}
	}

	lockMu()
	s.applyInProgress = true
	defer func() {
		if !muHeld {
			s.mu.Lock()
			muHeld = true
		}
		s.applyInProgress = false
		s.mu.Unlock()
		muHeld = false
	}()

	log.Printf("[Agent] Received ApplyBundle request (hash: %s, timeout: %ds)", req.BundleHash, req.ConfirmTimeoutSeconds)

	// F4 quorum write fencing: DesiredState apply is a
	// control-plane write. Fenced (no quorum / not authority /
	// no decision yet) refuses before anything is written; reads
	// and status are untouched. Flag-off CheckWriteAllowed is nil.
	if err := s.haEngine.CheckWriteAllowed(); err != nil {
		unlockMu()
		return nil, status.Errorf(codes.FailedPrecondition, "%v", err)
	}

	if req.NftScript == "" {
		return nil, status.Error(codes.InvalidArgument, "nft_script cannot be empty")
	}

	if s.rollbackInProgress {
		return nil, status.Errorf(codes.FailedPrecondition, "a configuration rollback is currently in progress; retry after rollback completes")
	}

	// B-M1 (round 3): refuse an overlapping apply.
	if s.pendingConfirm {
		return nil, status.Errorf(codes.FailedPrecondition, "another configuration apply (job %s) is still pending confirmation; confirm that job or roll it back (or wait for its deadline at %s) before applying a new bundle", s.pendingJobID, s.confirmDeadline.Format(time.RFC3339))
	}

	wasPending := s.pendingConfirm
	bundleDir := s.bundleDir
	lastGoodScript := s.lastGoodScript
	unlockMu()

	// 1. Dry run syntax check using `nft -c -f` outside s.mu.
	var tmpFilePath string
	if currentRuntimeMode != engine.ModeCollector {
		tmpFile, err := os.CreateTemp("", "axonwall-candidate-*.nft")
		if err != nil {
			return nil, status.Errorf(codes.Internal, "failed to create temp candidate file: %v", err)
		}
		tmpFilePath = tmpFile.Name()
		defer os.Remove(tmpFilePath)

		if _, err := tmpFile.WriteString(req.NftScript); err != nil {
			_ = tmpFile.Close()
			return nil, status.Errorf(codes.Internal, "failed to write candidate script: %v", err)
		}
		_ = tmpFile.Close()

		validateCtx, validateCancel := context.WithTimeout(context.Background(), nftValidateTimeout)
		defer validateCancel()
		validateCmd := exec.CommandContext(validateCtx, "nft", "-c", "-f", tmpFilePath)
		if out, err := validateCmd.CombinedOutput(); err != nil {
			log.Printf("[Agent] nft validation error: %s", string(out))
			return &pb.ApplyBundleResponse{
				Success: false,
				Message: fmt.Sprintf("nftables syntax validation failed: %s", string(out)),
			}, nil
		}
	}

	// A-H2: validate every file before writing any of them.
	validatedFiles, err := validateBundleFiles(req.Files)
	if err != nil {
		return nil, err
	}

	// Snapshot verified configuration, external bundle files, and live kernel
	// network state BEFORE writing candidate changes (outside s.mu).
	if !wasPending {
		if currentRuntimeMode != engine.ModeCollector {
			if lastGoodScript == "" {
				lkgPath := filepath.Join(bundleDir, "last-known-good.nft")
				if data, rErr := os.ReadFile(lkgPath); rErr == nil && isSafeLkgNftScript(lkgPath, data) {
					h := sha256.Sum256(data)
					lockMu()
					s.lastGoodScript = string(data)
					s.lastGoodHash = hex.EncodeToString(h[:])
					unlockMu()
				} else if scriptStr, scriptHash, ok := captureLiveAxonwallLkgNft(lkgPath); ok {
					lockMu()
					s.lastGoodScript = scriptStr
					s.lastGoodHash = scriptHash
					unlockMu()
				}
			}
			captureLiveNetSnapshot(bundleDir)
		}
		if _, statErr := os.Stat(filepath.Join(bundleDir, "lkg-config")); os.IsNotExist(statErr) {
			snapshotLkgConfig(bundleDir)
		} else {
			log.Printf("[Agent] Preserving existing LKG config snapshot at %s (candidate YAML will not overwrite LKG until confirmed)", filepath.Join(bundleDir, "lkg-config"))
		}
	}
	snapshotExternalBundleFiles(bundleDir, validatedFiles, wasPending)

	var subsystemErr error
	var pendingApplies []pendingSubsystemApply
	var applyWarnings []string
	// R5-A-M1: capture the plugin manager once for the subsystem
	// gates below — a DesiredState apply must not (re)start the
	// harvester or the NetFlow collector while its plugin is
	// disabled.
	s.mu.Lock()
	bundlePM := s.pluginManager
	s.mu.Unlock()
	hostModeStopNgfw := false
	appliedVirt := false

	for _, vf := range validatedFiles {
		f := vf.file
		cleanPath := vf.cleanPath
		mode := vf.mode
		isSharedAxonwallCfg := vf.isSharedAxonwallCfg

		dirPerm := os.FileMode(0755)
		if strings.HasPrefix(cleanPath, "/run/eluvixos/tmp/") {
			dirPerm = 0700
		}
		file, err := openFileNoSymlinkParents(cleanPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode, dirPerm)
		if err != nil && errors.Is(err, os.ErrPermission) {
			// Under fs.protected_regular, root cannot open an existing file with
			// O_CREAT inside a sticky group-writable dir (e.g. /etc/eluvixos) if
			// the file is owned by another UID. Unlink non-symlink targets and
			// recreate safely with O_EXCL.
			if fi, lerr := os.Lstat(cleanPath); lerr == nil && fi.Mode().IsRegular() {
				if rerr := os.Remove(cleanPath); rerr == nil {
					file, err = openFileNoSymlinkParents(cleanPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode, dirPerm)
				}
			}
		}
		if err != nil {
			log.Printf("[Agent] Failed to open file %s safely: %v; rolling back", cleanPath, err)
			_ = s.rollbackUnlocked("bundle file write failed", &muHeld)
			return nil, status.Errorf(codes.Internal, "failed to open file %s: %v", cleanPath, err)
		}
		if _, err := file.Write([]byte(f.Content)); err != nil {
			file.Close()
			log.Printf("[Agent] Failed to write file %s: %v; rolling back", cleanPath, err)
			_ = s.rollbackUnlocked("bundle file write failed", &muHeld)
			return nil, status.Errorf(codes.Internal, "failed to write file %s: %v", cleanPath, err)
		}
		_ = file.Chmod(mode)
		file.Close()
		if isSharedAxonwallCfg {
			ensureSharedConfigPerm(cleanPath, mode)
		}

		// Mirror /etc/eluvixos/*.yaml, *.json, and interfaces.conf to /var/lib/eluvixos/etc-axonwall/ for A/B rootfs persistence.
		if strings.HasPrefix(cleanPath, "/etc/eluvixos/") &&
			(strings.HasSuffix(cleanPath, ".yaml") || strings.HasSuffix(cleanPath, ".yml") || strings.HasSuffix(cleanPath, ".json") || filepath.Base(cleanPath) == "interfaces.conf") {
			relPath := strings.TrimPrefix(cleanPath, "/etc/eluvixos/")
			persistPath := filepath.Join(axonwallStateDir(), "etc-axonwall", relPath)
			if err := mirrorBundleFile(persistPath, mode, []byte(f.Content), isSharedAxonwallCfg); err != nil {
				log.Printf("[Agent] ERROR: Failed to mirror bundle file %s to %s: %v; the live config is applied but will not survive an A/B slot switch", cleanPath, persistPath, err)
				applyWarnings = append(applyWarnings, fmt.Sprintf("mirror write failed for %s: %v", relPath, err))
			}
			if filepath.Base(cleanPath) == "state.json" {
				if err := mirrorBundleFile(filepath.Join(axonwallStateDir(), "state.json"), 0660, []byte(f.Content), true); err != nil {
					log.Printf("[Agent] ERROR: Failed to mirror state.json to %s: %v", filepath.Join(axonwallStateDir(), "state.json"), err)
					applyWarnings = append(applyWarnings, fmt.Sprintf("mirror write failed for state.json: %v", err))
				}
			}
		}

		// Mirror managed snmp configs to the persistent partition:
		// they live outside /etc/eluvixos, so without this an A/B
		// slot switch boots the standby slot's distro-default
		// loopback snmpd.conf and LibreNMS polling dies. Boot-apply
		// restores from this mirror (see snmp_bind.go).
		if mirrorPath, mirrorMode, ok := snmpConfigMirrorPath(axonwallStateDir(), cleanPath); ok {
			if err := mirrorBundleFile(mirrorPath, mirrorMode, []byte(f.Content), false); err != nil {
				log.Printf("[Agent] ERROR: Failed to mirror bundle file %s to %s: %v; the live config is applied but will not survive an A/B slot switch", cleanPath, mirrorPath, err)
				applyWarnings = append(applyWarnings, fmt.Sprintf("mirror write failed for %s: %v", cleanPath, err))
			}
		}

		if filepath.Base(cleanPath) == "firewall_config.json" {
			var fwCfg struct {
				Enabled bool `json:"enabled"`
			}
			if err := json.Unmarshal([]byte(f.Content), &fwCfg); err == nil && !fwCfg.Enabled {
				log.Printf("[Agent] Core-Firewall plugin is disabled (Host Mode); scheduling NGFW-only daemon stop")
				hostModeStopNgfw = true
			}
		}

		if filepath.Base(cleanPath) == "zero_trust_apps.json" {
			content := []byte(f.Content)
			pendingApplies = append(pendingApplies, pendingSubsystemApply{
				name: "IAP config",
				apply: func(ctx context.Context) error {
					return applyWithCtx(ctx, func() error { return s.iapManager.ApplyConfig(content) })
				},
			})
		}

		if filepath.Base(cleanPath) == "sdwan_config.json" {
			pendingApplies = append(pendingApplies, pendingSubsystemApply{
				name: "SD-WAN config",
				apply: func(ctx context.Context) error {
					return applyWithCtx(ctx, func() error { return s.sdwanProber.ReloadConfig(cleanPath) })
				},
			})
		}

		if filepath.Base(cleanPath) == "ha_config.json" {
			content := []byte(f.Content)
			pendingApplies = append(pendingApplies, pendingSubsystemApply{
				name: "HA config",
				apply: func(ctx context.Context) error {
					return applyWithCtx(ctx, func() error { return s.haEngine.ApplyFromJSON(content) })
				},
			})
		}

		if filepath.Base(cleanPath) == "nas_config.json" && s.nasManager != nil {
			content := []byte(f.Content)
			pendingApplies = append(pendingApplies, pendingSubsystemApply{
				name: "NAS config",
				apply: func(ctx context.Context) error {
					return applyWithCtx(ctx, func() error { return s.nasManager.ApplyConfig(content) })
				},
			})
		}

		if filepath.Base(cleanPath) == "k3s_config.json" && s.k3sManager != nil {
			content := []byte(f.Content)
			pendingApplies = append(pendingApplies, pendingSubsystemApply{
				name: "K3s config",
				apply: func(ctx context.Context) error {
					return applyWithCtx(ctx, func() error { return s.k3sManager.ApplyConfig(content) })
				},
			})
		}

		if filepath.Base(cleanPath) == "vigilante_config.json" && s.vigilanteManager != nil {
			content := []byte(f.Content)
			pendingApplies = append(pendingApplies, pendingSubsystemApply{
				name: "Vigilante config",
				apply: func(ctx context.Context) error {
					return applyWithCtx(ctx, func() error { return s.vigilanteManager.ApplyConfig(content) })
				},
			})
		}

		if filepath.Base(cleanPath) == "threat_harvester_config.json" && s.threatHarvesterManager != nil {
			content := []byte(f.Content)
			pendingApplies = append(pendingApplies, pendingSubsystemApply{
				name: "eBPF Threat Harvester config",
				apply: func(ctx context.Context) error {
					return applyWithCtx(ctx, func() error {
						// R5-A-M1: a DesiredState apply must not
						// start the Ring-0 harvester while its
						// plugin is disabled — force the config
						// disabled instead of applying
						// enabled:true from the bundle.
						c := content
						if bundlePM != nil && !bundlePM.IsPluginEnabled("ebpf-threat-harvester") {
							c = forceConfigDisabled(c)
						}
						return s.threatHarvesterManager.ApplyConfig(c)
					})
				},
			})
		}

		if filepath.Base(cleanPath) == "vow_config.json" && s.k3sManager != nil {
			content := []byte(f.Content)
			pendingApplies = append(pendingApplies, pendingSubsystemApply{
				name: "VOW config",
				apply: func(ctx context.Context) error {
					return applyWithCtx(ctx, func() error { return s.k3sManager.ApplyVowConfig(content) })
				},
			})
		}

		if filepath.Base(cleanPath) == "netbox_config.json" && s.netboxManager != nil {
			content := []byte(f.Content)
			nm := s.netboxManager
			pendingApplies = append(pendingApplies, pendingSubsystemApply{
				name: "NetBox config",
				apply: func(ctx context.Context) error {
					return applyWithCtx(ctx, func() error { return nm.ApplyConfig(content) })
				},
			})
		}

		if filepath.Base(cleanPath) == "mail_gateway_config.json" && s.mailGatewayManager != nil {
			content := []byte(f.Content)
			mm := s.mailGatewayManager
			pendingApplies = append(pendingApplies, pendingSubsystemApply{
				name: "Mail gateway config",
				apply: func(ctx context.Context) error {
					return applyWithCtx(ctx, func() error { return mm.ApplyConfig(content) })
				},
			})
		}

		if filepath.Base(cleanPath) == "freeipa_config.json" && s.freeIpaManager != nil {
			content := []byte(f.Content)
			fm := s.freeIpaManager
			pendingApplies = append(pendingApplies, pendingSubsystemApply{
				name: "FreeIPA config",
				apply: func(ctx context.Context) error {
					return applyWithCtx(ctx, func() error { return fm.ApplyConfig(content) })
				},
			})
		}

		if filepath.Base(cleanPath) == "eluvix_config.json" && s.eluvixManager != nil {
			content := []byte(f.Content)
			em := s.eluvixManager
			pendingApplies = append(pendingApplies, pendingSubsystemApply{
				name: "Eluvix Sovereign AI config",
				apply: func(ctx context.Context) error {
					return applyWithCtx(ctx, func() error {
						c := content
						if bundlePM != nil && !bundlePM.IsPluginEnabled("eluvix") {
							c = forceConfigDisabled(c)
						}
						return em.ApplyConfig(c)
					})
				},
			})
		}

		if filepath.Base(cleanPath) == "dns_authority_config.json" && s.dnsAuthorityManager != nil {
			content := []byte(f.Content)
			dm := s.dnsAuthorityManager
			pendingApplies = append(pendingApplies, pendingSubsystemApply{
				name: "DNS authority config",
				apply: func(ctx context.Context) error {
					return applyWithCtx(ctx, func() error { return dm.ApplyConfig(content) })
				},
			})
		}

		if filepath.Base(cleanPath) == "librenms_config.json" && s.librenmsManager != nil {
			content := []byte(f.Content)
			lm := s.librenmsManager
			pendingApplies = append(pendingApplies, pendingSubsystemApply{
				name: "LibreNMS config",
				apply: func(ctx context.Context) error {
					return applyWithCtx(ctx, func() error { return lm.ApplyConfig(content) })
				},
			})
		}

		if filepath.Base(cleanPath) == "topology_config.json" && s.topologyManager != nil {
			content := []byte(f.Content)
			tm := s.topologyManager
			pendingApplies = append(pendingApplies, pendingSubsystemApply{
				name: "Topology Studio config",
				apply: func(ctx context.Context) error {
					return applyWithCtx(ctx, func() error { return tm.ApplyConfig(content) })
				},
			})
		}

		if filepath.Base(cleanPath) == "netflow_config.json" && s.netflowManager != nil {
			content := []byte(f.Content)
			nfm := s.netflowManager
			pendingApplies = append(pendingApplies, pendingSubsystemApply{
				name: "NetFlow Collector config",
				apply: func(ctx context.Context) error {
					return applyWithCtx(ctx, func() error {
						// R5-A-M1: same gate as the harvester
						// above, for netflow-collector.
						c := content
						if bundlePM != nil && !bundlePM.IsPluginEnabled("netflow-collector") {
							c = forceConfigDisabled(c)
						}
						return nfm.ApplyConfig(c)
					})
				},
			})
		}

		if filepath.Base(cleanPath) == "observability_config.json" && s.observabilityManager != nil {
			content := []byte(f.Content)
			om := s.observabilityManager
			pendingApplies = append(pendingApplies, pendingSubsystemApply{
				name: "Observability & Offload config",
				apply: func(ctx context.Context) error {
					return applyWithCtx(ctx, func() error { return om.ApplyConfig(content) })
				},
			})
		}

		if filepath.Base(cleanPath) == "netdev_config.json" {
			content := []byte(f.Content)
			pendingApplies = append(pendingApplies, pendingSubsystemApply{
				name: "Netdev topology config",
				apply: func(ctx context.Context) error {
					return applyWithCtx(ctx, func() error { return engine.ApplyNetdevBundleJSON(content, json.Unmarshal) })
				},
			})
		}

		if filepath.Base(cleanPath) == "virt_config.json" && s.virtManager != nil {
			appliedVirt = true
			content := []byte(f.Content)
			vm := s.virtManager
			pendingApplies = append(pendingApplies, pendingSubsystemApply{
				name: "Virt hypervisor config",
				apply: func(ctx context.Context) error {
					return applyWithCtx(ctx, func() error { return vm.ApplyVirtBundleJSON(content) })
				},
			})
		}

		if filepath.Base(cleanPath) == "ddns_config.json" && s.ddnsManager != nil {
			content := []byte(f.Content)
			dm := s.ddnsManager
			pendingApplies = append(pendingApplies, pendingSubsystemApply{
				name: "Dynamic DNS config",
				apply: func(ctx context.Context) error {
					return applyWithCtx(ctx, func() error { return dm.ApplyConfigJSON(content) })
				},
			})
		}

		if filepath.Base(cleanPath) == "acme_config.json" && s.acmeManager != nil {
			content := []byte(f.Content)
			am := s.acmeManager
			pendingApplies = append(pendingApplies, pendingSubsystemApply{
				name: "ACME & TLS certificate config",
				apply: func(ctx context.Context) error {
					return applyWithCtx(ctx, func() error { return am.ApplyConfigJSON(content) })
				},
			})
		}

		if filepath.Base(cleanPath) == "headscale_wan_config.json" && s.headscaleWanGateManager != nil {
			content := []byte(f.Content)
			hwm := s.headscaleWanGateManager
			pendingApplies = append(pendingApplies, pendingSubsystemApply{
				name: "Headscale WAN invite gate config",
				apply: func(ctx context.Context) error {
					return applyWithCtx(ctx, func() error { return hwm.ApplyConfig(content) })
				},
			})
		}
	}

	if hostModeStopNgfw {
		if err := stopNgfwDaemons(); err != nil {
			subsystemErr = fmt.Errorf("failed to stop NGFW daemons for host mode: %w", err)
		}
	}

	// Enforce deterministic apply order so bridges (br-wan/br-lan) exist before
	// Hosted Edge VM 100 attaches, and Keepalived binds after VM 100 is staged.
	sort.SliceStable(pendingApplies, func(i, j int) bool {
		return subsystemApplyPriority(pendingApplies[i].name) < subsystemApplyPriority(pendingApplies[j].name)
	})

	// R5-B-M2: thread the request ctx into the subsystem applies
	// and watch any orphan a timeout/cancel leaves behind.
	var orphanApply *orphanedSubsystemApply
	if subsystemErr == nil && len(pendingApplies) > 0 {
		subsystemErr, orphanApply = runSubsystemApplies(ctx, pendingApplies)
	}

	if subsystemErr != nil {
		log.Printf("[Agent] Subsystem apply failed (%v); rolling back", subsystemErr)
		if rbErr := s.rollbackUnlocked("subsystem apply failed", &muHeld); rbErr != nil {
			log.Printf("[Agent] Rollback after subsystem failure also failed: %v", rbErr)
		}
		if orphanApply != nil {
			// muHeld is true here (rollbackUnlocked leaves it
			// held), so activeHash is the rolled-back hash.
			s.watchOrphanedSubsystemApply(orphanApply, s.activeHash)
		}
		return &pb.ApplyBundleResponse{
			Success: false,
			Message: fmt.Sprintf("subsystem apply failed: %v", subsystemErr),
		}, nil
	}

	if currentRuntimeMode != engine.ModeCollector {
		if err := applyBootInterfaces(); err != nil {
			log.Printf("[Agent] Failed to apply boot interfaces: %v; rolling back", err)
			_ = s.rollbackUnlocked("interface apply failed", &muHeld)
			return &pb.ApplyBundleResponse{
				Success: false,
				Message: fmt.Sprintf("failed to apply interfaces: %v", err),
			}, nil
		}
		if err := ReconcileStaticRoutes(); err != nil {
			log.Printf("[Agent] Warning: Static routes reconciliation: %v", err)
		}
	}

	if appliedVirt && s.virtManager != nil {
		go s.virtManager.AutostartAll()
	}

	if s.etckeeperManager != nil && len(req.Files) > 0 && currentRuntimeMode != engine.ModeCollector {
		commitMsg := fmt.Sprintf("EluvixOS configuration bundle applied (%s)", req.BundleHash)
		s.etckeeperManager.ScheduleCommit(commitMsg, "axonwall")
	}

	if currentRuntimeMode != engine.ModeCollector {
		if exec.Command("nft", "list", "flowtable", "inet", "axonwall", "ft_fastpath").Run() == nil {
			if rawTmp, rErr := os.ReadFile(tmpFilePath); rErr == nil {
				updatedTmp := strings.Replace(
					string(rawTmp),
					"flush table inet axonwall\n",
					"flush table inet axonwall\ndelete flowtable inet axonwall ft_fastpath\n",
					1,
				)
				if updatedTmp != string(rawTmp) {
					_ = os.WriteFile(tmpFilePath, []byte(updatedTmp), 0600)
				}
			}
		}
		applyCtx, applyCancel := context.WithTimeout(context.Background(), nftApplyTimeout)
		defer applyCancel()
		applyCmd := exec.CommandContext(applyCtx, "nft", "-f", tmpFilePath)
		if out, err := applyCmd.CombinedOutput(); err != nil {
			log.Printf("[Agent] Failed to apply nftables ruleset: %s; rolling back config files and services", string(out))
			if rbErr := s.rollbackUnlocked("nftables apply failed", &muHeld); rbErr != nil {
				log.Printf("[Agent] Rollback after nftables apply failure also failed: %v", rbErr)
			}
			return &pb.ApplyBundleResponse{
				Success: false,
				Message: fmt.Sprintf("failed to execute atomic nft application: %s", string(out)),
			}, nil
		}
	}

	// Re-populate dynamic Headscale WAN invite window elements after nft -f flush/recreate.
	lockMu()
	hwm := s.headscaleWanGateManager
	unlockMu()
	if hwm != nil {
		if err := hwm.Reconcile(); err != nil {
			log.Printf("[Agent] WARNING: Headscale WAN gate reconcile failed after nftables apply: %v", err)
			applyWarnings = append(applyWarnings, fmt.Sprintf("headscale WAN gate reconcile failed: %v", err))
		}
	}

	if currentRuntimeMode != engine.ModeCollector {
		// BH1-01: reload services derived from the written file
		// paths as well as the client-named ones, so a bundle that
		// overwrites service config without naming the service
		// still takes effect. The merged set is recorded in the
		// bundle meta so rollback replays it.
		reloadServices := append([]string(nil), req.ReloadServices...)
		{
			seen := make(map[string]bool, len(reloadServices))
			for _, svc := range reloadServices {
				seen[svc] = true
			}
			var writtenPaths []string
			for _, vf := range validatedFiles {
				writtenPaths = append(writtenPaths, vf.cleanPath)
			}
			for _, svc := range reloadServicesForConfigPaths(writtenPaths) {
				if !seen[svc] {
					seen[svc] = true
					reloadServices = append(reloadServices, svc)
				}
			}
		}
		if len(reloadServices) > 0 {
			recordPendingReloadServices(bundleDir, reloadServices)
		}
		for _, err := range reloadBundleServices(reloadServices) {
			applyWarnings = append(applyWarnings, err.Error())
		}
	}

	lockMu()
	s.candidateScript = req.NftScript
	// BH1-05: the client-supplied BundleHash used to be trusted
	// verbatim as activeHash (and then promoted to lastGoodHash on
	// Confirm), making drift detection and the orphan supersede
	// check meaningless on a wrong/stale hash. Always compute the
	// hash server-side from the applied script; a mismatch is
	// logged and surfaced as an apply warning.
	{
		h := sha256.Sum256([]byte(req.NftScript))
		s.activeHash = hex.EncodeToString(h[:])
		if req.BundleHash != "" && req.BundleHash != s.activeHash {
			log.Printf("[Agent] WARNING: client-supplied BundleHash %q does not match the applied nft script hash %q; using the server-computed hash", req.BundleHash, s.activeHash)
			applyWarnings = append(applyWarnings, fmt.Sprintf("client-supplied BundleHash %q did not match the applied script hash; using the server-computed hash", req.BundleHash))
		}
	}

	// 6. Setup Commit-Confirm deadline (clamped to 10-3600s, default 120s).
	timeoutSec := req.ConfirmTimeoutSeconds
	if timeoutSec == 0 {
		timeoutSec = 120
	}
	if timeoutSec < 10 {
		timeoutSec = 10
	}
	if timeoutSec > 3600 {
		timeoutSec = 3600
	}

	if s.rollbackTimer != nil {
		s.rollbackTimer.Stop()
	}

	s.pendingConfirm = true
	// Audit 2026-12-14 (L-17): the JobID is server-issued. A
	// client-supplied JobId is ignored — the issued ID is returned in
	// the Apply response (and via /v1/status pendingJobId) and Confirm
	// binds to it, consuming it on success. Any JobID the daemon did
	// not issue is rejected by Confirm's pendingJobID check.
	jobID := newServerJobID()
	if req.JobId != "" {
		log.Printf("[Agent] Ignoring client-supplied JobId %q; using server-issued job %s", req.JobId, jobID)
	}
	s.pendingJobID = jobID
	s.confirmDeadline = time.Now().Add(time.Duration(timeoutSec) * time.Second)
	_ = os.MkdirAll("/run/eluvixos", 0755)
	_ = os.WriteFile("/run/eluvixos/commit-confirm.pending", []byte(fmt.Sprintf("COMMIT-CONFIRM (%ds)", timeoutSec)), 0644)

	s.rollbackGen++
	rollbackGen := s.rollbackGen
	s.rollbackTimer = time.AfterFunc(time.Duration(timeoutSec)*time.Second, func() {
		s.triggerAutoRollback(jobID, rollbackGen)
	})
	if shouldGateConfirmWithForwardingProbe() {
		go func() {
			sCtx, sCancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer sCancel()
			if synced, syncErr := engine.SyncSubordinateEdgeWithCountViaController(sCtx); syncErr != nil {
				log.Printf("[SubordinateSync] Note: live mTLS sync to Hosted Edge UKI returned: %v", syncErr)
			} else if synced > 0 {
				log.Printf("[SubordinateSync] Pushed updated DesiredState over mTLS to %d Hosted Edge UKI subordinate(s)", synced)
			} else {
				log.Printf("[SubordinateSync] Note: 0 connected Hosted Edge UKI subordinates; DesiredState will push on next satellite check-in")
			}
		}()
	}
	schedulePostApplyForwardingProbe(s, jobID, rollbackGen, appliedVirt)

	if err := writePendingConfirmState(s.bundleDir, pendingConfirmState{
		JobID:        jobID,
		DeadlineUnix: s.confirmDeadline.Unix(),
		ActiveHash:   s.activeHash,
	}, s.candidateScript); err != nil {
		log.Printf("[Agent] WARNING: failed to persist pending-confirm state: %v (a restart will roll back to last-known-good)", err)
	}

	log.Printf("[Agent] Configuration applied successfully. Pending confirmation for job %s (deadline: %v)", jobID, s.confirmDeadline)

	applyMsg := "Configuration applied. Pending confirmation before timeout."
	if len(applyWarnings) > 0 {
		applyMsg += " Warnings: " + strings.Join(applyWarnings, "; ")
	}
	return &pb.ApplyBundleResponse{
		Success:             true,
		Message:             applyMsg,
		ConfirmDeadlineUnix: s.confirmDeadline.Unix(),
	}, nil
}

// clearPendingLocked drops the pending-confirm state. Callers hold
// s.mu. It is used on every rollback path, success or failure: a
// failed rollback must never leave a failed candidate confirmable
// (A-M1 — the old code returned before clearing on rollback failure,
// so a later Confirm for the previous job's ID promoted the failed
// candidate script to last-known-good).
var (
	postApplyProbeMu           sync.Mutex
	postApplyProbeCancel       context.CancelFunc
	runBridgeForwardingProbeFn = engine.RunBridgeClientForwardingProbe
	repairSubordinateEdgeFn    = func(ctx context.Context, vm *engine.VirtManager) error {
		log.Printf("[SubordinateHeal] Attempting encrypted mTLS self-repair of Hosted Edge UKI subordinate...")
		res, err := engine.RepairSubordinateEdgeViaController(ctx, true)
		if err == nil && res.Success {
			log.Printf("[SubordinateHeal] Encrypted mTLS REPAIR_EDGE succeeded on %s", res.SatelliteID)
			return nil
		}
		log.Printf("[SubordinateHeal] mTLS REPAIR_EDGE did not recover subordinate (%v); escalating to Hosted Edge VM 100 cold restart", err)
		if vm != nil {
			if rErr := vm.RestartHostedEdgeVM(); rErr != nil {
				return fmt.Errorf("mTLS repair failed (%v) and VM 100 restart failed: %w", err, rErr)
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(7 * time.Second):
			}
			_ = engine.SyncSubordinateEdgeViaController(ctx)
			return nil
		}
		return err
	}
	shouldGateConfirmWithForwardingProbe = func() bool {
		if _, err := os.Stat("/sys/class/net/br-lan"); err != nil {
			return false
		}
		_, err := os.Stat(hostedEdgeUserDataPath)
		return err == nil
	}
)

func schedulePostApplyForwardingProbe(s *AgentServer, jobID string, gen uint64, waitForVirt bool) {
	if _, err := os.Stat("/sys/class/net/br-lan"); err != nil {
		return
	}
	postApplyProbeMu.Lock()
	if postApplyProbeCancel != nil {
		postApplyProbeCancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	postApplyProbeCancel = cancel
	postApplyProbeMu.Unlock()

	// Caller (ApplyBundle) already holds s.mu via lockMu(); do not re-lock s.mu here.
	var virtMgr *engine.VirtManager
	if s != nil {
		virtMgr = s.virtManager
	}

	go func() {
		delay := 2 * time.Second
		if waitForVirt {
			delay = 15 * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		pCtx, pCancel := context.WithTimeout(ctx, 18*time.Second)
		defer pCancel()
		rep, err := runBridgeForwardingProbeFn(pCtx, engine.ForwardingProbeOptions{Bridge: "br-lan"})
		if (err != nil || !rep.Passed) && s != nil && shouldGateConfirmWithForwardingProbe() {
			log.Printf("[ForwardingProbe] Initial check failed on bridge=%s gw=%s err=%v; triggering subordinate UKI self-heal before rollback", rep.Bridge, rep.Gateway, err)
			healCtx, healCancel := context.WithTimeout(ctx, 25*time.Second)
			healErr := repairSubordinateEdgeFn(healCtx, virtMgr)
			healCancel()
			if healErr == nil {
				retryCtx, retryCancel := context.WithTimeout(ctx, 15*time.Second)
				rep, err = runBridgeForwardingProbeFn(retryCtx, engine.ForwardingProbeOptions{Bridge: "br-lan"})
				retryCancel()
			}
		}
		if err != nil || !rep.Passed {
			if shouldGateConfirmWithForwardingProbe() {
				dCtx, dCancel := context.WithTimeout(ctx, 5*time.Second)
				subDiag, _ := engine.DiagnoseSubordinateEdgeViaController(dCtx)
				dCancel()
				if engine.IsUpstreamISPOutageOnly(rep, subDiag) {
					log.Printf("[ForwardingProbe] LAN->UKI gateway (%s) is healthy; external WAN checks failed only because upstream ISP link is offline — skipping host rollback for job %s", rep.Gateway, jobID)
					return
				}
			}
			log.Printf("[ForwardingProbe] FAIL bridge=%s gw=%s err=%v checks=%+v", rep.Bridge, rep.Gateway, err, rep.Checks)
			if s != nil && jobID != "" && shouldGateConfirmWithForwardingProbe() {
				log.Printf("[ForwardingProbe] Initiating automatic rollback for unconfirmed job %s after LAN forwarding failure", jobID)
				s.triggerAutoRollback(jobID, gen)
			}
			return
		}
		log.Printf("[ForwardingProbe] PASS bridge=%s probeIp=%s gw=%s durationMs=%d", rep.Bridge, rep.ProbeIP, rep.Gateway, rep.DurationMs)
	}()
}

func (s *AgentServer) clearPendingLocked() {
	if s.rollbackTimer != nil {
		s.rollbackTimer.Stop()
		s.rollbackTimer = nil
	}
	s.pendingConfirm = false
	s.pendingJobID = ""
	s.candidateScript = ""
	_ = os.Remove("/run/eluvixos/commit-confirm.pending")
	// M3: drop the persisted pending-confirm record too, so a later
	// restart does not try to confirm or roll back a bundle that
	// already finished.
	clearPendingConfirmFiles(s.bundleDir)
	clearPendingRollbackSnapshots(s.bundleDir)
}

// pendingConfirmState is the on-disk record of an unconfirmed bundle
// (M3). Pending-confirm state used to live only in memory plus the
// /run marker file, which nothing read at startup — so a daemon
// restart silently promoted an unconfirmed bundle to last-known-good
// (NewAgentServer snapshotted the live files as LKG, and adopted the
// live ruleset as the LKG script when no LKG file existed yet). The
// record lives in the bundle dir (persistent, unlike /run) next to
// last-known-good.nft; the candidate script is stored alongside it
// so a restarted daemon can still confirm or roll back the pending
// bundle.
type pendingConfirmState struct {
	JobID        string `json:"jobId"`
	DeadlineUnix int64  `json:"deadlineUnix"`
	ActiveHash   string `json:"activeHash"`
}

func pendingConfirmStatePath(bundleDir string) string {
	return filepath.Join(bundleDir, "pending-confirm.json")
}

func pendingCandidatePath(bundleDir string) string {
	return filepath.Join(bundleDir, "candidate.nft")
}

// writePendingConfirmState persists a pending-confirm record and its
// candidate script. A failure to persist is reported but must not
// fail the apply itself: the in-memory state is still correct for
// this run, and the startup path treats a missing record as "roll
// back to last-known-good".
func writePendingConfirmState(bundleDir string, state pendingConfirmState, candidateScript string) error {
	if err := os.MkdirAll(bundleDir, 0700); err != nil {
		return err
	}
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	if err := os.WriteFile(pendingConfirmStatePath(bundleDir), data, 0600); err != nil {
		return err
	}
	if err := os.WriteFile(pendingCandidatePath(bundleDir), []byte(candidateScript), 0600); err != nil {
		_ = os.Remove(pendingConfirmStatePath(bundleDir))
		return err
	}
	return nil
}

// loadPendingConfirmState reads a persisted pending-confirm record.
// It reports ok=false when no confirm was pending or the record is
// unusable (missing/corrupt state or candidate); callers treat that
// as "no live pending bundle" and roll back if a record exists.
func loadPendingConfirmState(bundleDir string) (pendingConfirmState, string, bool) {
	var state pendingConfirmState
	data, err := os.ReadFile(pendingConfirmStatePath(bundleDir))
	if err != nil || len(data) == 0 {
		return state, "", false
	}
	if err := json.Unmarshal(data, &state); err != nil {
		return state, "", false
	}
	candidate, err := os.ReadFile(pendingCandidatePath(bundleDir))
	if err != nil || len(candidate) == 0 {
		return state, "", false
	}
	return state, string(candidate), true
}

// pendingConfirmFileExists reports whether a persisted pending-confirm state file exists on disk.
func pendingConfirmFileExists(bundleDir string) bool {
	_, err := os.Stat(pendingConfirmStatePath(bundleDir))
	return err == nil
}

// pendingConfirmIsLive reports whether a previous run left a pending
// confirm whose deadline is still in the future.
func pendingConfirmIsLive(bundleDir string) bool {
	state, _, ok := loadPendingConfirmState(bundleDir)
	if !ok {
		return false
	}
	return time.Now().Unix() < state.DeadlineUnix
}

func clearPendingConfirmFiles(bundleDir string) {
	_ = os.Remove(pendingConfirmStatePath(bundleDir))
	_ = os.Remove(pendingCandidatePath(bundleDir))
}

func readManagedOrRootConfig(etcDir, name string) ([]byte, error) {
	if !strings.Contains(name, "/") {
		if data, err := os.ReadFile(filepath.Join(etcDir, "managed", name)); err == nil && len(data) > 0 {
			return data, nil
		}
	}
	return os.ReadFile(filepath.Join(etcDir, name))
}

func subsystemApplyPriority(name string) int {
	switch name {
	case "Netdev topology config":
		return 0
	case "Virt hypervisor config":
		return 1
	case "HA config":
		return 2
	default:
		return 3
	}
}

func extractNetdevBridgeNames(rawJSON []byte) map[string]struct{} {
	names := make(map[string]struct{})
	if len(rawJSON) == 0 {
		return names
	}
	var cfg engine.NetdevConfigBundle
	if err := json.Unmarshal(rawJSON, &cfg); err != nil {
		return names
	}
	for _, br := range cfg.Bridges {
		if n := strings.TrimSpace(br.Name); n != "" && engine.ValidNetdevName(n) {
			names[n] = struct{}{}
		}
	}
	return names
}

func cleanupRemovedBridgesOnRollback(prevNetdevJSON, lkgNetdevJSON []byte) {
	prevBridges := extractNetdevBridgeNames(prevNetdevJSON)
	lkgBridges := extractNetdevBridgeNames(lkgNetdevJSON)
	// Also guard Hosted Edge default bridges when absent from LKG netdev_config.json
	for _, edgeBr := range []string{"br-wan", "br-lan"} {
		if _, inLkg := lkgBridges[edgeBr]; !inLkg {
			if _, err := os.Stat(filepath.Join("/sys/class/net", edgeBr)); err == nil {
				prevBridges[edgeBr] = struct{}{}
			}
		}
	}
	for br := range prevBridges {
		if _, keep := lkgBridges[br]; keep {
			continue
		}
		if entries, err := os.ReadDir(filepath.Join("/sys/class/net", br, "brif")); err == nil {
			for _, entry := range entries {
				member := entry.Name()
				if engine.ValidNetdevName(member) {
					_ = exec.Command("ip", "link", "set", "dev", member, "nomaster").Run()
					if br == "br-wan" && !strings.HasPrefix(member, "tap") && !strings.HasPrefix(member, "vnet") && !strings.HasPrefix(member, "tun") {
						if uErr := engine.UnhardenDelegatedWAN(member); uErr != nil {
							log.Printf("[Agent] Rollback: warning unharden delegated WAN %s: %v", member, uErr)
						} else {
							log.Printf("[Agent] Rollback: unhardened delegated WAN interface %s", member)
						}
					}
				}
			}
		}
		if err := exec.Command("ip", "link", "del", "dev", br).Run(); err == nil {
			log.Printf("[Agent] Rollback: removed bridge %s added by failed bundle", br)
		}
		if br == "br-wan" {
			engine.CleanupDelegatedWANBridgeTable()
			log.Printf("[Agent] Rollback: cleaned up bridge table axonwall_wan")
		}
	}
}

func reapplyRestoredNetdev() error {
	data, err := readManagedOrRootConfig(axonwallEtcDir(), "netdev_config.json")
	if err != nil || len(data) == 0 {
		return nil
	}
	return engine.ApplyNetdevBundleJSON(data, json.Unmarshal)
}

// applyNftScriptString applies an nftables script via a temp file,
// bounded by nftApplyTimeout like the apply/rollback execs (A-M2).
func applyNftScriptString(script string) error {
	tmpFile, err := os.CreateTemp("", "axonwall-script-*.nft")
	if err != nil {
		return fmt.Errorf("failed to create temp file: %w", err)
	}
	_ = tmpFile.Close()
	defer os.Remove(tmpFile.Name())

	if err := os.WriteFile(tmpFile.Name(), []byte(script), 0644); err != nil {
		return fmt.Errorf("failed to write temp file: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), nftApplyTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "nft", "-f", tmpFile.Name())
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft -f failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (s *AgentServer) runRollbackIO(reason, bundleDir, lastGoodScript, lastGoodHash string) (updatedLastGood, updatedActiveHash string, err error) {
	cancelPostBootVerification()
	var rollbackErrs []string

	updatedLastGood = lastGoodScript
	if updatedLastGood == "" {
		lkgPath := filepath.Join(bundleDir, "last-known-good.nft")
		if data, rErr := os.ReadFile(lkgPath); rErr == nil && isSafeLkgNftScript(lkgPath, data) {
			updatedLastGood = string(data)
		}
	}

	// Always restore LKG configuration files, external bundle files, netdev
	// topology, and live kernel network state BEFORE giving up on a
	// missing/failing nft script, so partial/broken candidate files, IPs, and
	// routes are never stranded live on the appliance.
	// Capture the failed bundle's netdev topology BEFORE restoreLkgConfig deletes it,
	// so rollback can un-enslave physical NICs and delete newly-added bridges (br-wan/br-lan).
	prevNetdevJSON, _ := readManagedOrRootConfig(axonwallEtcDir(), "netdev_config.json")
	restored := restoreLkgConfig(bundleDir)
	restoredServices, extRestored := restoreExternalBundleFiles(bundleDir)
	if currentRuntimeMode != engine.ModeCollector && (restored || extRestored) {
		lkgHaJSON, _ := readManagedOrRootConfig(axonwallEtcDir(), "ha_config.json")
		if len(lkgHaJSON) == 0 && s.haEngine != nil {
			log.Printf("[Agent] Rollback: stopping HA/Keepalived because LKG has no ha_config.json")
			_ = s.haEngine.ApplyFromJSON([]byte(`{"enabled":false}`))
		}
		if s.virtManager != nil {
			lkgVirtJSON, _ := readManagedOrRootConfig(axonwallEtcDir(), "virt_config.json")
			hasVM100 := false
			if len(lkgVirtJSON) > 0 {
				var lv struct {
					VMs []struct {
						VMID int `json:"vmid"`
					} `json:"vms"`
				}
				if json.Unmarshal(lkgVirtJSON, &lv) == nil {
					for _, vm := range lv.VMs {
						if vm.VMID == 100 {
							hasVM100 = true
							break
						}
					}
				}
			}
			if !hasVM100 {
				if upid, stopErr := s.virtManager.StopVM(100, true, "system@rollback"); stopErr == nil && upid != "" {
					log.Printf("[Agent] Rollback: stopping orphaned Hosted Edge VM 100 (absent from LKG virt_config.json)")
					time.Sleep(2 * time.Second)
				}
			}
		}
		lkgNetdevJSON, _ := readManagedOrRootConfig(axonwallEtcDir(), "netdev_config.json")
		cleanupRemovedBridgesOnRollback(prevNetdevJSON, lkgNetdevJSON)
		// Re-create restored VLANs/bonds/bridges BEFORE re-applying IPs/routes.
		if nErr := reapplyRestoredNetdev(); nErr != nil {
			log.Printf("[Agent] Rollback: netdev re-apply failed: %v", nErr)
			rollbackErrs = append(rollbackErrs, fmt.Sprintf("netdev_config.json: %v", nErr))
		}
	}
	netRestored := restoreLiveNetSnapshot(bundleDir)

	if updatedLastGood == "" {
		rollbackErrs = append(rollbackErrs, "no previous last-known-good configuration available for rollback")
	} else {
		if nErr := applyNftScriptString(updatedLastGood); nErr != nil {
			log.Printf("[Agent] ERROR applying rollback ruleset: %v", nErr)
			rollbackErrs = append(rollbackErrs, fmt.Sprintf("failed to execute rollback nftables application: %v", nErr))
		} else {
			if lastGoodHash != "" {
				updatedActiveHash = lastGoodHash
			} else {
				h := sha256.Sum256([]byte(updatedLastGood))
				updatedActiveHash = hex.EncodeToString(h[:])
			}
		}
	}

	if restored || extRestored || netRestored || updatedLastGood != "" {
		// A-M16: a rollback must not itself abort because one interface
		// re-apply failed; log and continue restoring the rest.
		if bErr := applyBootInterfaces(); bErr != nil {
			log.Printf("[Agent] Rollback: boot interfaces re-apply failed: %v", bErr)
		}
		if rErr := ReconcileStaticRoutes(); rErr != nil {
			log.Printf("[Agent] Rollback: static routes reconciliation: %v", rErr)
		}
		if len(restoredServices) > 0 {
			for _, rErr := range reloadBundleServices(restoredServices) {
				log.Printf("[Agent] Rollback: service reload warning: %v", rErr)
			}
		}

		// A-H1 (round 2): bound subsystem re-apply during rollback as well
		// so a slow/wedged subsystem cannot hang manual or auto-rollback.
		// Bughunt 2026-12-21 BH1-03: the old runWithTimeout call only
		// logged a timed-out re-apply's late result, so its side
		// effects stood after a "successful" rollback. Route it
		// through the orphan watcher like the ApplyBundle path.
		if subErr := s.runRollbackSubsystemReapply(updatedActiveHash, lastGoodHash); subErr != nil {
			rollbackErrs = append(rollbackErrs, subErr.Error())
		}
		if s.headscaleWanGateManager != nil {
			if hErr := s.headscaleWanGateManager.Reconcile(); hErr != nil {
				log.Printf("[Agent] Rollback: headscale WAN gate reconcile failed: %v", hErr)
				rollbackErrs = append(rollbackErrs, fmt.Sprintf("headscale WAN gate: %v", hErr))
			}
		}
		if nErr := s.restartNgfwDaemonsIfEnabled(); nErr != nil {
			log.Printf("[Agent] Rollback: %v", nErr)
			rollbackErrs = append(rollbackErrs, nErr.Error())
		}
	}

	if len(rollbackErrs) > 0 {
		return updatedLastGood, updatedActiveHash, fmt.Errorf("%s", strings.Join(rollbackErrs, "; "))
	}
	log.Printf("[Agent] Successfully rolled back to last known good configuration (reason: %s).", reason)
	return updatedLastGood, updatedActiveHash, nil
}

func (s *AgentServer) rollbackUnlocked(reason string, muHeld *bool) error {
	if *muHeld {
		s.mu.Unlock()
		*muHeld = false
	}
	s.mu.Lock()
	s.rollbackInProgress = true
	bundleDir := s.bundleDir
	lastGoodScript := s.lastGoodScript
	lastGoodHash := s.lastGoodHash
	s.mu.Unlock()

	updatedLastGood, updatedActiveHash, err := s.runRollbackIO(reason, bundleDir, lastGoodScript, lastGoodHash)

	s.mu.Lock()
	*muHeld = true
	s.rollbackInProgress = false
	if updatedLastGood != "" && s.lastGoodScript == "" {
		s.lastGoodScript = updatedLastGood
	}
	if updatedActiveHash != "" {
		s.activeHash = updatedActiveHash
	}
	s.clearPendingLocked()
	return err
}

// executeRollback performs a synchronous rollback for callers that already hold
// (or intentionally omit) external synchronization, such as direct tests.
func (s *AgentServer) executeRollback(reason string) error {
	updatedLastGood, updatedActiveHash, err := s.runRollbackIO(reason, s.bundleDir, s.lastGoodScript, s.lastGoodHash)
	if updatedLastGood != "" && s.lastGoodScript == "" {
		s.lastGoodScript = updatedLastGood
	}
	if updatedActiveHash != "" {
		s.activeHash = updatedActiveHash
	}
	s.clearPendingLocked()
	return err
}

// forceConfigDisabled returns rawJSON with its top-level "enabled"
// forced to false (R5-A-M1). Subsystem configs carry their own
// "enabled" flag (threat_harvester_config.json, netflow_config.json);
// when the owning plugin is disabled, callers apply the forced
// payload instead of the on-disk config so a reboot, DesiredState
// apply, or rollback cannot restart a collector the operator turned
// off. An empty or unparseable payload yields {"enabled":false}.
func forceConfigDisabled(rawJSON []byte) []byte {
	disabled := []byte(`{"enabled":false}`)
	var m map[string]any
	if err := json.Unmarshal(rawJSON, &m); err != nil {
		return disabled
	}
	m["enabled"] = false
	out, err := json.Marshal(m)
	if err != nil {
		return disabled
	}
	return out
}

// reapplyRestoredSubsystems re-applies the subsystem configs that
// restoreLkgConfig just put back, from the restored files on disk,
// mirroring the subsystem applies in ApplyBundle.
func (s *AgentServer) reapplyRestoredSubsystems() error {
	return s.reapplyRestoredSubsystemsImpl(true)
}

func (s *AgentServer) reapplyRestoredSubsystemsImpl(includeNetdev bool) error {
	var errs []string
	etcDir := axonwallEtcDir()
	applyOrDisable := func(name string, fn func([]byte) error, disabledPayload []byte) {
		data, err := readManagedOrRootConfig(etcDir, name)
		if err != nil {
			if os.IsNotExist(err) && len(disabledPayload) > 0 {
				if dErr := fn(disabledPayload); dErr != nil {
					errs = append(errs, fmt.Sprintf("%s (disable): %v", name, dErr))
					log.Printf("[Agent] Rollback: disabling absent %s failed: %v", name, dErr)
				} else {
					log.Printf("[Agent] Rollback: disabled %s (absent from LKG)", name)
				}
			}
			return
		}
		if err := fn(data); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", name, err))
			log.Printf("[Agent] Rollback: re-applying %s failed: %v", name, err)
		} else {
			log.Printf("[Agent] Rollback: re-applied %s", name)
		}
	}
	disabledJSON := []byte(`{"enabled":false}`)
	if includeNetdev {
		applyOrDisable("netdev_config.json", func(b []byte) error { return engine.ApplyNetdevBundleJSON(b, json.Unmarshal) }, nil)
	}
	if s.iapManager != nil {
		applyOrDisable("zero_trust_apps.json", func(b []byte) error { return s.iapManager.ApplyConfig(b) }, disabledJSON)
	}
	if s.sdwanProber != nil {
		// ReloadConfig reads the file from the path and stops the
		// prober when it is missing (correct: no config, no prober).
		sdwanPath := filepath.Join(etcDir, "managed", "sdwan_config.json")
		if _, err := os.Stat(sdwanPath); err != nil {
			sdwanPath = filepath.Join(etcDir, "sdwan_config.json")
		}
		if err := s.sdwanProber.ReloadConfig(sdwanPath); err != nil {
			errs = append(errs, fmt.Sprintf("sdwan_config.json: %v", err))
			log.Printf("[Agent] Rollback: re-applying sdwan_config.json failed: %v", err)
		} else {
			log.Printf("[Agent] Rollback: re-applied sdwan_config.json")
		}
	}
	if s.haEngine != nil {
		applyOrDisable("ha_config.json", func(b []byte) error { return s.haEngine.ApplyFromJSON(b) }, disabledJSON)
	}
	if s.nasManager != nil {
		applyOrDisable("nas_config.json", func(b []byte) error { return s.nasManager.ApplyConfig(b) }, nil)
	}
	if s.virtManager != nil {
		applyOrDisable("virt_config.json", func(b []byte) error { return s.virtManager.ApplyVirtBundleJSON(b) }, nil)
	}
	if s.k3sManager != nil {
		applyOrDisable("k3s_config.json", func(b []byte) error { return s.k3sManager.ApplyConfig(b) }, nil)
		applyOrDisable("vow_config.json", func(b []byte) error { return s.k3sManager.ApplyVowConfig(b) }, nil)
	}
	if s.netboxManager != nil {
		applyOrDisable("netbox_config.json", func(b []byte) error { return s.netboxManager.ApplyConfig(b) }, nil)
	}
	if s.librenmsManager != nil {
		applyOrDisable("librenms_config.json", func(b []byte) error { return s.librenmsManager.ApplyConfig(b) }, nil)
	}
	if s.dnsAuthorityManager != nil {
		applyOrDisable("dns_authority_config.json", func(b []byte) error { return s.dnsAuthorityManager.ApplyConfig(b) }, nil)
	}
	if s.mailGatewayManager != nil {
		applyOrDisable("mail_gateway_config.json", func(b []byte) error { return s.mailGatewayManager.ApplyConfig(b) }, nil)
	}
	if s.freeIpaManager != nil {
		applyOrDisable("freeipa_config.json", func(b []byte) error { return s.freeIpaManager.ApplyConfig(b) }, disabledJSON)
	}
	if s.topologyManager != nil {
		applyOrDisable("topology_config.json", func(b []byte) error { return s.topologyManager.ApplyConfig(b) }, nil)
	}
	if s.netflowManager != nil {
		applyOrDisable("netflow_config.json", func(b []byte) error {
			// R5-A-M1: a restored config must not restart the
			// collector while its plugin is disabled.
			if s.pluginManager != nil && !s.pluginManager.IsPluginEnabled("netflow-collector") {
				b = forceConfigDisabled(b)
			}
			return s.netflowManager.ApplyConfig(b)
		}, disabledJSON)
	}
	if s.observabilityManager != nil {
		applyOrDisable("observability_config.json", func(b []byte) error { return s.observabilityManager.ApplyConfig(b) }, nil)
	}
	if s.vigilanteManager != nil {
		applyOrDisable("vigilante_config.json", func(b []byte) error { return s.vigilanteManager.ApplyConfig(b) }, disabledJSON)
	}
	if s.threatHarvesterManager != nil {
		// R5-A-M1: pass the disabled payload, not nil — the old
		// nil left a running harvester running after a rollback
		// to a bundle without a harvester config, while netflow
		// next door correctly got {"enabled":false}. A present
		// config is likewise forced disabled while the plugin is
		// off, so a restored enabled:true cannot restart it.
		applyOrDisable("threat_harvester_config.json", func(b []byte) error {
			if s.pluginManager != nil && !s.pluginManager.IsPluginEnabled("ebpf-threat-harvester") {
				b = forceConfigDisabled(b)
			}
			return s.threatHarvesterManager.ApplyConfig(b)
		}, disabledJSON)
	}
	if s.ddnsManager != nil {
		applyOrDisable("ddns_config.json", func(b []byte) error { return s.ddnsManager.ApplyConfigJSON(b) }, disabledJSON)
	}
	if s.acmeManager != nil {
		applyOrDisable("acme_config.json", func(b []byte) error { return s.acmeManager.ApplyConfigJSON(b) }, disabledJSON)
	}
	if s.headscaleWanGateManager != nil {
		applyOrDisable("headscale_wan_config.json", func(b []byte) error {
			if err := s.headscaleWanGateManager.ApplyConfig(b); err != nil {
				return err
			}
			return s.headscaleWanGateManager.Reconcile()
		}, disabledJSON)
	}
	if len(errs) > 0 {
		return fmt.Errorf("subsystem re-apply failures: %s", strings.Join(errs, "; "))
	}
	return nil
}

// restartNgfwDaemonsIfEnabled restarts the NGFW-only daemons when the
// restored firewall config has the core firewall enabled. The failed
// bundle's apply loop stops these daemons when the bundle disables the
// firewall; a rollback to an enabled config must bring them back.
// No restored config, or one that disables the firewall, leaves the
// daemons as they are. `systemctl start` on an already-running unit is
// a no-op, so this is safe when the bundle never stopped them.
func (s *AgentServer) restartNgfwDaemonsIfEnabled() error {
	data, err := readManagedOrRootConfig(axonwallEtcDir(), "firewall_config.json")
	if err != nil {
		return nil
	}
	var fwCfg struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.Unmarshal(data, &fwCfg); err != nil || !fwCfg.Enabled {
		return nil
	}
	units := []string{"kea-dhcp4-server", "suricata", "frr", "conntrackd", "crowdsec-firewall-bouncer"}
	if !hasSystemdOrFakeSystemctl() {
		for _, u := range units {
			if (u == "kea-dhcp4-server" || u == "kea-dhcp4") && !keaHasActiveInterfaces() {
				continue
			}
			rcUnit := resolveOpenRCServiceName(u)
			if _, err := os.Stat(filepath.Join("/etc/init.d", rcUnit)); err != nil {
				continue
			}
			if _, err := reloadOrRestartService(u); err != nil {
				return fmt.Errorf("restarting OpenRC NGFW daemon %s after rollback: %w", rcUnit, err)
			}
		}
		log.Printf("[Agent] Rollback: restarted OpenRC NGFW daemons (restored firewall config is enabled)")
		return nil
	}
	sysPath, _ := exec.LookPath("systemctl")
	cleanSysPath := filepath.Clean(sysPath)
	isFakeSystemctl := cleanSysPath != "" && cleanSysPath != "/usr/bin/systemctl" && cleanSysPath != "/bin/systemctl"

	var unitsToStart []string
	for _, u := range units {
		if (u == "kea-dhcp4-server" || u == "kea-dhcp4") && !keaHasActiveInterfaces() {
			continue
		}
		resolved := resolveDistroServiceUnit(u)
		if !isFakeSystemctl {
			if !systemdUnitFileExists(resolved) {
				continue
			}
			if exec.Command("systemctl", "is-enabled", "--quiet", resolved).Run() != nil {
				continue
			}
		}
		unitsToStart = append(unitsToStart, resolved)
	}
	if len(unitsToStart) == 0 {
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), serviceCommandTimeout)
	defer cancel()
	args := append([]string{"--no-ask-password", "start"}, unitsToStart...)
	if err := exec.CommandContext(ctx, "systemctl", args...).Run(); err != nil {
		return fmt.Errorf("restarting NGFW daemons after rollback: %w", err)
	}
	log.Printf("[Agent] Rollback: restarted NGFW daemons (restored firewall config is enabled)")
	return nil
}

func (s *AgentServer) triggerAutoRollback(jobId string, gen uint64) {
	s.mu.Lock()
	if !s.pendingConfirm || jobId != s.pendingJobID || gen != s.rollbackGen {
		s.mu.Unlock()
		return
	}

	if s.applyInProgress || s.rollbackInProgress {
		log.Printf("[Agent] WARNING: Commit-confirm deadline expired for job %s, but an apply/rollback is in progress; deferring automatic rollback.", jobId)
		s.rollbackTimer = time.AfterFunc(autoRollbackDeferDelay, func() {
			s.triggerAutoRollback(jobId, gen)
		})
		s.mu.Unlock()
		return
	}

	s.rollbackInProgress = true
	bundleDir := s.bundleDir
	lastGoodScript := s.lastGoodScript
	lastGoodHash := s.lastGoodHash
	s.mu.Unlock()

	log.Printf("[Agent] WARNING: Commit-confirm deadline expired for job %s! Initiating automatic rollback.", jobId)
	updatedLastGood, updatedActiveHash, err := s.runRollbackIO(fmt.Sprintf("commit-confirm timeout for job %s", jobId), bundleDir, lastGoodScript, lastGoodHash)
	if err != nil {
		log.Printf("[Agent] Automatic rollback failed: %v", err)
	}

	s.mu.Lock()
	s.rollbackInProgress = false
	if updatedLastGood != "" && s.lastGoodScript == "" {
		s.lastGoodScript = updatedLastGood
	}
	if updatedActiveHash != "" {
		s.activeHash = updatedActiveHash
	}
	s.clearPendingLocked()
	s.mu.Unlock()
}

func (s *AgentServer) Confirm(ctx context.Context, req *pb.ConfirmRequest) (*pb.ConfirmResponse, error) {
	s.mu.Lock()
	locked := true
	defer func() {
		if locked {
			s.mu.Unlock()
		}
	}()

	log.Printf("[Agent] Received Confirm request for job %s", req.JobId)

	if s.applyInProgress {
		return &pb.ConfirmResponse{
			Success: false,
			Message: "Configuration apply in progress; retry the confirm after it completes.",
		}, nil
	}
	if s.rollbackInProgress {
		return &pb.ConfirmResponse{
			Success: false,
			Message: "Configuration rollback in progress; retry after it completes.",
		}, nil
	}

	if !s.pendingConfirm {
		return &pb.ConfirmResponse{
			Success: false,
			Message: "No pending configuration to confirm (already confirmed or rolled back).",
		}, nil
	}
	if req.JobId != s.pendingJobID {
		return &pb.ConfirmResponse{
			Success: false,
			Message: fmt.Sprintf("Job ID mismatch for pending confirmation: expected %s, got %s", s.pendingJobID, req.JobId),
		}, nil
	}

	if s.lastGoodScript != "" && shouldGateConfirmWithForwardingProbe() {
		gen := s.rollbackGen
		// BH1-08: capture the manager pointer while s.mu is held;
		// the read below used to happen after the unlock, racing
		// SetVirtManager.
		virtMgr := s.virtManager
		locked = false
		s.mu.Unlock()

		pCtx, pCancel := context.WithTimeout(ctx, 12*time.Second)
		rep, pErr := runBridgeForwardingProbeFn(pCtx, engine.ForwardingProbeOptions{Bridge: "br-lan"})
		pCancel()
		if pErr != nil || !rep.Passed {
			log.Printf("[ForwardingProbe] Confirm gate initial check failed (%v); attempting subordinate UKI self-heal", pErr)
			healCtx, healCancel := context.WithTimeout(ctx, 25*time.Second)
			healErr := repairSubordinateEdgeFn(healCtx, virtMgr)
			healCancel()
			if healErr == nil {
				retryCtx, retryCancel := context.WithTimeout(ctx, 12*time.Second)
				rep, pErr = runBridgeForwardingProbeFn(retryCtx, engine.ForwardingProbeOptions{Bridge: "br-lan"})
				retryCancel()
			}
		}

		s.mu.Lock()
		locked = true
		if s.applyInProgress {
			return &pb.ConfirmResponse{
				Success: false,
				Message: "Configuration apply in progress; retry the confirm after it completes.",
			}, nil
		}
		if s.rollbackInProgress {
			return &pb.ConfirmResponse{
				Success: false,
				Message: "Configuration rollback in progress; retry after it completes.",
			}, nil
		}
		if !s.pendingConfirm || req.JobId != s.pendingJobID {
			return &pb.ConfirmResponse{
				Success: false,
				Message: "No pending configuration to confirm (already confirmed or rolled back).",
			}, nil
		}
		if pErr != nil || !rep.Passed {
			dCtx, dCancel := context.WithTimeout(ctx, 5*time.Second)
			subDiag, _ := engine.DiagnoseSubordinateEdgeViaController(dCtx)
			dCancel()
			if engine.IsUpstreamISPOutageOnly(rep, subDiag) {
				log.Printf("[ForwardingProbe] Confirm allowed for job %s: LAN->UKI gateway (%s) is healthy and failure is upstream ISP WAN offline only", req.JobId, rep.Gateway)
				pErr = nil
				rep.Passed = true
			}
		}
		if pErr != nil || !rep.Passed {
			log.Printf("[ForwardingProbe] Rejecting Confirm for job %s on bridge=%s gw=%s err=%v checks=%+v", req.JobId, rep.Bridge, rep.Gateway, pErr, rep.Checks)
			go s.triggerAutoRollback(req.JobId, gen)
			detail := "connectivity checks failed"
			if pErr != nil {
				detail = pErr.Error()
			}
			return &pb.ConfirmResponse{
				Success: false,
				Message: fmt.Sprintf("Forwarding probe failed on br-lan (%s); initiating automatic rollback to last-known-good.", detail),
			}, nil
		}
		log.Printf("[ForwardingProbe] Confirmed LAN forwarding gate for job %s (bridge=%s probeIp=%s gw=%s durationMs=%d)", req.JobId, rep.Bridge, rep.ProbeIP, rep.Gateway, rep.DurationMs)
	}

	if s.rollbackTimer != nil {
		s.rollbackTimer.Stop()
		s.rollbackTimer = nil
	}

	s.pendingConfirm = false
	s.pendingJobID = ""
	_ = os.Remove("/run/eluvixos/commit-confirm.pending")
	clearPendingConfirmFiles(s.bundleDir)
	if s.candidateScript != "" {
		s.lastGoodScript = s.candidateScript
		if s.activeHash == "" {
			h := sha256.Sum256([]byte(s.lastGoodScript))
			s.activeHash = hex.EncodeToString(h[:])
		}
		s.lastGoodHash = s.activeHash
	}

	if err := os.MkdirAll(s.bundleDir, 0700); err != nil {
		log.Printf("[Agent] ERROR: Failed to create bundle directory for last-known-good persist: %v", err)
		return &pb.ConfirmResponse{
			Success: false,
			Message: fmt.Sprintf("Configuration confirmed in memory, but persisting last-known-good failed (%v); a daemon restart will fall back to the previous last-known-good bundle.", err),
		}, nil
	}
	lkgPath := filepath.Join(s.bundleDir, "last-known-good.nft")
	if err := os.WriteFile(lkgPath, []byte(s.lastGoodScript), 0600); err != nil {
		log.Printf("[Agent] ERROR: Failed to persist last-known-good configuration to %s: %v", lkgPath, err)
		return &pb.ConfirmResponse{
			Success: false,
			Message: fmt.Sprintf("Configuration confirmed in memory, but persisting last-known-good failed (%v); a daemon restart will fall back to the previous last-known-good bundle.", err),
		}, nil
	}
	log.Printf("[Agent] Persisted last-known-good configuration to %s", lkgPath)

	// Snapshot confirmed YAML configuration to LKG and clear transient rollback snapshots
	snapshotLkgConfig(s.bundleDir)
	clearPendingRollbackSnapshots(s.bundleDir)

	return &pb.ConfirmResponse{
		Success: true,
		Message: "Configuration confirmed and promoted to last-known-good.",
	}, nil
}

func (s *AgentServer) Rollback(ctx context.Context, req *pb.RollbackRequest) (*pb.RollbackResponse, error) {
	s.mu.Lock()
	log.Printf("[Agent] Manual Rollback requested: %s", req.Reason)

	if s.applyInProgress {
		s.mu.Unlock()
		return &pb.RollbackResponse{
			Success: false,
			Message: "Configuration apply in progress; retry the rollback after it completes.",
		}, nil
	}
	if s.rollbackInProgress {
		s.mu.Unlock()
		return &pb.RollbackResponse{
			Success: false,
			Message: "Configuration rollback already in progress; retry after it completes.",
		}, nil
	}

	if s.rollbackTimer != nil {
		s.rollbackTimer.Stop()
		s.rollbackTimer = nil
	}
	s.rollbackInProgress = true
	bundleDir := s.bundleDir
	lastGoodScript := s.lastGoodScript
	lastGoodHash := s.lastGoodHash
	s.mu.Unlock()

	updatedLastGood, updatedActiveHash, err := s.runRollbackIO(req.Reason, bundleDir, lastGoodScript, lastGoodHash)

	s.mu.Lock()
	s.rollbackInProgress = false
	if updatedLastGood != "" && s.lastGoodScript == "" {
		s.lastGoodScript = updatedLastGood
	}
	if updatedActiveHash != "" {
		s.activeHash = updatedActiveHash
	}
	s.clearPendingLocked()
	s.mu.Unlock()

	if err != nil {
		return &pb.RollbackResponse{
			Success: false,
			Message: err.Error(),
		}, nil
	}

	return &pb.RollbackResponse{
		Success: true,
		Message: "Successfully rolled back to last known good configuration.",
	}, nil
}

func (s *AgentServer) GetStatus(ctx context.Context, req *pb.GetStatusRequest) (*pb.GetStatusResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	uptime := uint64(time.Since(s.startTime).Seconds())

	// Gather network interfaces state
	var ifStates []*pb.InterfaceState
	interfaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range interfaces {
			isUp := (iface.Flags & net.FlagUp) != 0
			var addrs []string
			if ifAddrs, err := iface.Addrs(); err == nil {
				for _, a := range ifAddrs {
					addrs = append(addrs, a.String())
				}
			}

			ifStates = append(ifStates, &pb.InterfaceState{
				Name:        iface.Name,
				Device:      iface.Name,
				IsUp:        isUp,
				IpAddresses: addrs,
			})
		}
	}

	var deadlineUnix int64 = 0
	if s.pendingConfirm {
		deadlineUnix = s.confirmDeadline.Unix()
	}

	ver := "0.2.9"
	if data, err := os.ReadFile("/etc/eluvixos/version"); err == nil {
		if v := strings.TrimSpace(strings.Split(string(data), "\n")[0]); v != "" {
			ver = v
		}
	}

	return &pb.GetStatusResponse{
		NodeId:              s.nodeId,
		Version:             ver,
		UptimeSeconds:       uptime,
		ActiveBundleHash:    s.activeHash,
		PendingConfirm:      s.pendingConfirm,
		ConfirmDeadlineUnix: deadlineUnix,
		Interfaces:          ifStates,
	}, nil
}

func (s *AgentServer) ExecuteDiagnostic(ctx context.Context, req *pb.DiagnosticRequest) (*pb.DiagnosticResponse, error) {
	log.Printf("[Agent] Executing diagnostic %v on target %s", req.Type, req.Target)

	// Safe argument sanitation
	target := strings.TrimSpace(req.Target)
	if target == "" && int32(req.Type) != 5 {
		return nil, status.Error(codes.InvalidArgument, "target cannot be empty")
	}

	start := time.Now()

	// Special handling for Packet Capture diagnostic (Type 5 or target prefixed with pcap:)
	if int32(req.Type) == 5 || strings.HasPrefix(target, "pcap:") {
		s.mu.Lock()
		pm := s.pluginManager
		s.mu.Unlock()
		if pm != nil && !pm.IsPluginEnabled("packet-diagnostics") {
			return &pb.DiagnosticResponse{
				Success: false,
				Output:  "Packet Diagnostics plugin (packet-diagnostics) is disabled. Enable it in System -> Plugin Store & Roles first.",
			}, nil
		}
		filter := strings.TrimPrefix(target, "pcap:")
		if filter == "all" || filter == "any" {
			filter = ""
		}
		// Validate BPF filter against shell command injection
		if strings.ContainsAny(filter, ";|&$`\n\r<>(){}") {
			return nil, status.Error(codes.InvalidArgument, "invalid characters in packet capture filter")
		}
		captureCount := int(req.Count)
		if captureCount <= 0 || captureCount > 500 {
			captureCount = 50
		}
		iface := req.Interface
		if iface == "" {
			iface = "any"
		}
		res, err := s.pcapManager.RunCapture(ctx, iface, filter, captureCount)
		latency := time.Since(start).Milliseconds()
		if err != nil {
			return &pb.DiagnosticResponse{
				Success:   false,
				Output:    fmt.Sprintf("Packet capture failed: %v", err),
				LatencyMs: latency,
			}, nil
		}
		data, _ := json.Marshal(res)
		return &pb.DiagnosticResponse{
			Success:   true,
			Output:    string(data),
			LatencyMs: latency,
		}, nil
	}

	// Validate target to prevent flag injection (starts with '-') or command injection
	// Only allow valid hostnames or IP addresses.
	if strings.HasPrefix(target, "-") || strings.ContainsAny(target, ";&|\\$*{}[]()<>\"'") {
		return nil, status.Error(codes.InvalidArgument, "invalid target formatting")
	}

	count := req.Count
	if count <= 0 || count > 10 {
		count = 3
	}

	var cmd *exec.Cmd

	diagCtx, diagCancel := context.WithTimeout(ctx, 20*time.Second)
	defer diagCancel()

	switch req.Type {
	case pb.DiagnosticType_DIAGNOSTIC_TYPE_PING:
		cmd = exec.CommandContext(diagCtx, "ping", "-c", fmt.Sprintf("%d", count), "-W", "2", "--", target)
	case pb.DiagnosticType_DIAGNOSTIC_TYPE_TRACEROUTE:
		cmd = exec.CommandContext(diagCtx, "traceroute", "-m", "15", "-w", "2", "--", target)
	case pb.DiagnosticType_DIAGNOSTIC_TYPE_DNS_LOOKUP:
		cmd = exec.CommandContext(diagCtx, "host", "-W", "2", "--", target)
	case pb.DiagnosticType_DIAGNOSTIC_TYPE_PORT_PROBE:
		port := req.Port
		if port <= 0 || port > 65535 {
			port = 80
		}
		// Probe TCP port directly using net.DialTimeout
		d := net.Dialer{Timeout: 3 * time.Second}
		addr := net.JoinHostPort(target, strconv.Itoa(int(port)))
		conn, err := d.DialContext(ctx, "tcp", addr)
		latency := time.Since(start).Milliseconds()
		if err != nil {
			return &pb.DiagnosticResponse{
				Success:   false,
				Output:    fmt.Sprintf("Failed to connect to %s: %v", addr, err),
				LatencyMs: latency,
			}, nil
		}
		conn.Close()
		return &pb.DiagnosticResponse{
			Success:   true,
			Output:    fmt.Sprintf("Port %d on %s is OPEN (connected in %dms)", port, target, latency),
			LatencyMs: latency,
		}, nil
	default:
		return nil, status.Error(codes.InvalidArgument, "unsupported diagnostic type")
	}

	out, err := cmd.CombinedOutput()
	latency := time.Since(start).Milliseconds()

	return &pb.DiagnosticResponse{
		Success:   err == nil,
		Output:    string(out),
		LatencyMs: latency,
	}, nil
}

func sanitizeEtcNetworkInterfaces() {
	_ = os.Remove("/etc/network/interfaces.d/axonwall")
	ifData, err := os.ReadFile("/etc/network/interfaces")
	if err != nil {
		return
	}
	content := string(ifData)
	if !strings.Contains(content, "auto none") && !strings.Contains(content, "iface none") {
		return
	}
	var cleaned []string
	skipStanza := false
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "auto none" {
			continue
		}
		if strings.HasPrefix(trimmed, "iface none ") {
			skipStanza = true
			continue
		}
		if skipStanza {
			if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
				continue
			}
			skipStanza = false
		}
		cleaned = append(cleaned, line)
	}
	_ = os.WriteFile("/etc/network/interfaces", []byte(strings.Join(cleaned, "\n")), 0644)
}

type bootIfaceSpec struct {
	Name              string
	Role              string // "wan", "lan", or "wan-delegated"
	Device            string
	Mode              string // "dhcp" or "static"
	IPv4              string
	Gateway           string
	AllowDefaultRoute *bool
	HardwareMAC       string // identity MAC; device name may flip eth*/enp*
}

// bootNetdevExists reports whether dev is present in the kernel right
// now. A variable so tests can stub the host's device set.
var bootNetdevExists = func(dev string) bool {
	_, err := os.Stat(filepath.Join("/sys/class/net", dev))
	return err == nil
}

// specDeviceUsableAtBoot reports whether a boot spec's device can carry
// traffic. Bridges, bonds, and VLAN subinterfaces may not exist yet when
// boot-apply runs (they are created during apply), so they always count.
// A plain physical name that is absent (e.g. a leftover WAN=eth0 on a
// host whose NICs are enp2s0f0/enp2s0f1) can never lease or route, so it
// must not suppress the LAN DHCP gateway: that combination left lab
// hosts with no default route at all after a power outage.
func specDeviceUsableAtBoot(s bootIfaceSpec) bool {
	if bootNetdevExists(s.Device) {
		return true
	}
	return strings.HasPrefix(s.Device, "br-") ||
		strings.HasPrefix(s.Device, "bond") ||
		strings.Contains(s.Device, ".")
}

func specsHaveWan(specs []bootIfaceSpec) bool {
	for _, s := range specs {
		if (s.Role == "wan" || s.Role == "wan-delegated") && specDeviceUsableAtBoot(s) {
			return true
		}
	}
	return false
}

func specsHaveHostWan(specs []bootIfaceSpec) bool {
	for _, s := range specs {
		if s.Role == "wan" && specDeviceUsableAtBoot(s) {
			return true
		}
	}
	return false
}

func allowStaticBootDefaultRoute(spec bootIfaceSpec, hasWan, hasHostWan bool) bool {
	return spec.Role == "wan" || !hasWan || (spec.Mode == "static" && spec.Gateway != "" && !hasHostWan)
}

func loadAllBootInterfaces(config map[string]string) []bootIfaceSpec {
	validDev := func(dev string) string {
		if dev == "" || strings.HasPrefix(dev, "-") || isPlaceholderNetdev(dev) {
			return ""
		}
		for _, r := range dev {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '.' || r == '-') {
				return ""
			}
		}
		return dev
	}
	validIP := func(ip string) string {
		if net.ParseIP(ip) == nil {
			return ""
		}
		return ip
	}
	validCIDR := func(cidr string) string {
		cidr = strings.TrimSpace(cidr)
		if cidr == "" {
			return ""
		}
		if _, _, err := net.ParseCIDR(cidr); err == nil {
			return cidr
		}
		if ip := net.ParseIP(cidr); ip != nil {
			if ip.To4() != nil {
				return cidr + "/24"
			}
			return cidr + "/64"
		}
		return ""
	}

	byName := make(map[string]bootIfaceSpec)
	var order []string
	upsert := func(s bootIfaceSpec) {
		if s.Name == "" || s.Device == "" {
			return
		}
		s.Name = strings.ToLower(s.Name)
		s.Role = strings.ToLower(strings.TrimSpace(s.Role))
		if s.Role != "wan" && s.Role != "lan" && s.Role != "wan-delegated" {
			if strings.HasPrefix(s.Name, "wan") {
				s.Role = "wan"
			} else {
				s.Role = "lan"
			}
		}
		if s.Mode != "static" && s.Mode != "dhcp" {
			if s.Name == "lan" {
				s.Mode = "static"
			} else {
				s.Mode = "dhcp"
			}
		}
		if _, exists := byName[s.Name]; !exists {
			order = append(order, s.Name)
		}
		byName[s.Name] = s
	}
	remove := func(name string) {
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" {
			return
		}
		delete(byName, name)
	}

	// 1. Legacy 4-slot keys in interfaces.conf
	if d := validDev(config["WAN_INTERFACE"]); d != "" {
		wanRole := strings.ToLower(strings.TrimSpace(config["WAN_ROLE"]))
		if wanRole == "" {
			wanRole = "wan"
		}
		upsert(bootIfaceSpec{
			Name:    "wan",
			Role:    wanRole,
			Device:  d,
			Mode:    config["WAN_MODE"],
			IPv4:    validCIDR(config["WAN_IPV4_ADDRESS"]),
			Gateway: validIP(config["WAN_IPV4_GATEWAY"]),
		})
	}
	if d := validDev(config["LAN_INTERFACE"]); d != "" {
		lanMode := config["LAN_MODE"]
		if lanMode == "" {
			lanMode = "static"
		}
		lanIP := validCIDR(config["LAN_IPV4_ADDRESS"])
		if lanIP == "" && lanMode == "static" {
			lanIP = "192.168.1.1/24"
		}
		upsert(bootIfaceSpec{
			Name:    "lan",
			Role:    "lan",
			Device:  d,
			Mode:    lanMode,
			IPv4:    lanIP,
			Gateway: validIP(config["LAN_IPV4_GATEWAY"]),
		})
	}
	if d := validDev(config["OPT1_INTERFACE"]); d != "" {
		upsert(bootIfaceSpec{
			Name:    "opt1",
			Role:    "lan",
			Device:  d,
			Mode:    config["OPT1_MODE"],
			IPv4:    validCIDR(config["OPT1_IPV4_ADDRESS"]),
			Gateway: validIP(config["OPT1_IPV4_GATEWAY"]),
		})
	}
	if d := validDev(config["OPT2_INTERFACE"]); d != "" {
		upsert(bootIfaceSpec{
			Name:    "opt2",
			Role:    "lan",
			Device:  d,
			Mode:    config["OPT2_MODE"],
			IPv4:    validCIDR(config["OPT2_IPV4_ADDRESS"]),
			Gateway: validIP(config["OPT2_IPV4_GATEWAY"]),
		})
	}

	// 2. N-interface keys (IFACE_<NAME>_DEVICE, etc.) in interfaces.conf (sorted for deterministic order)
	var confKeys []string
	for k := range config {
		confKeys = append(confKeys, k)
	}
	sort.Strings(confKeys)
	for _, k := range confKeys {
		v := config[k]
		if strings.HasPrefix(k, "IFACE_") && strings.HasSuffix(k, "_DEVICE") {
			rawName := strings.TrimSuffix(strings.TrimPrefix(k, "IFACE_"), "_DEVICE")
			if rawName == "" {
				continue
			}
			prefix := "IFACE_" + rawName
			logicalName := strings.TrimSpace(config[prefix+"_NAME"])
			if logicalName == "" {
				logicalName = strings.ToLower(rawName)
			}
			dev := validDev(v)
			if dev == "" {
				remove(logicalName)
				continue
			}
			upsert(bootIfaceSpec{
				Name:    logicalName,
				Role:    strings.ToLower(config[prefix+"_ROLE"]),
				Device:  dev,
				Mode:    strings.ToLower(config[prefix+"_MODE"]),
				IPv4:    validCIDR(config[prefix+"_IPV4_ADDRESS"]),
				Gateway: validIP(config[prefix+"_IPV4_GATEWAY"]),
			})
		}
	}

	// 3. Merge interfaces from interfaces.yaml
	etcDir := axonwallEtcDir()
	stateDir := axonwallStateDir()
	confStat, errConfStat := os.Stat(filepath.Join(etcDir, "interfaces.conf"))
	yamlPaths := []string{filepath.Join(etcDir, "interfaces.yaml")}
	if etcDir == "/etc/eluvixos" {
		yamlPaths = append(yamlPaths, "/var/lib/eluvixos/etc-axonwall/interfaces.yaml")
	}
	yamlLoaded := false
	for _, yamlPath := range yamlPaths {
		yamlStat, errYamlStat := os.Stat(yamlPath)
		raw, err := os.ReadFile(yamlPath)
		if err != nil || len(raw) == 0 {
			continue
		}
		var parsed struct {
			Interfaces []struct {
				Name        string `yaml:"name"`
				Role        string `yaml:"role"`
				Device      string `yaml:"device"`
				Type        string `yaml:"type"`
				IPv4Mode    string `yaml:"ipv4Mode"`
				Enabled     *bool  `yaml:"enabled"`
				IPv4Address string `yaml:"ipv4Address"`
				IPv4Gateway string `yaml:"ipv4Gateway"`
				HardwareMAC string `yaml:"hardwareMac"`
			} `yaml:"interfaces"`
		}
		if yaml.Unmarshal(raw, &parsed) == nil && len(parsed.Interfaces) > 0 {
			yamlLoaded = true
			// If interfaces.yaml was modified more recently than interfaces.conf, treat interfaces.yaml
			// as authoritative and prune any stale interfaces from interfaces.conf that were deleted.
			if errYamlStat == nil && (errConfStat != nil || yamlStat.ModTime().After(confStat.ModTime().Add(2*time.Second))) {
				presentInYaml := make(map[string]bool)
				for _, yIface := range parsed.Interfaces {
					presentInYaml[strings.ToLower(strings.TrimSpace(yIface.Name))] = true
				}
				for existingName := range byName {
					if !presentInYaml[existingName] {
						remove(existingName)
					}
				}
			}
			for _, yIface := range parsed.Interfaces {
				if yIface.Enabled != nil && !*yIface.Enabled {
					remove(yIface.Name)
					continue
				}
				dev := validDev(yIface.Device)
				if dev == "" {
					remove(yIface.Name)
					continue
				}
				mode := yIface.Type
				if mode == "" {
					mode = yIface.IPv4Mode
				}
				upsert(bootIfaceSpec{
					Name:        yIface.Name,
					Role:        yIface.Role,
					Device:      dev,
					Mode:        mode,
					IPv4:        validCIDR(yIface.IPv4Address),
					Gateway:     validIP(yIface.IPv4Gateway),
					HardwareMAC: normalizeMAC(yIface.HardwareMAC),
				})
			}
			break
		}
	}

	// 4. Fall back to state.json only when interfaces.yaml was not loaded, so
	// an older state.json never overrides a freshly restored interfaces.yaml.
	if !yamlLoaded {
		for _, statePath := range []string{filepath.Join(etcDir, "state.json"), filepath.Join(stateDir, "state.json")} {
			raw, err := os.ReadFile(statePath)
			if err != nil {
				continue
			}
			var parsed struct {
				Interfaces []struct {
					Name        string `json:"name"`
					Role        string `json:"role"`
					Device      string `json:"device"`
					Type        string `json:"type"`
					Enabled     *bool  `json:"enabled"`
					IPv4Address string `json:"ipv4Address"`
					IPv4Gateway string `json:"ipv4Gateway"`
					HardwareMAC string `json:"hardwareMac"`
				} `json:"interfaces"`
			}
			if json.Unmarshal(raw, &parsed) == nil && len(parsed.Interfaces) > 0 {
				for _, stIface := range parsed.Interfaces {
					if stIface.Enabled != nil && !*stIface.Enabled {
						remove(stIface.Name)
						continue
					}
					dev := validDev(stIface.Device)
					if dev == "" {
						remove(stIface.Name)
						continue
					}
					upsert(bootIfaceSpec{
						Name:        stIface.Name,
						Role:        stIface.Role,
						Device:      dev,
						Mode:        stIface.Type,
						IPv4:        validCIDR(stIface.IPv4Address),
						Gateway:     validIP(stIface.IPv4Gateway),
						HardwareMAC: normalizeMAC(stIface.HardwareMAC),
					})
				}
				break
			}
		}
	}

	seenDev := make(map[string]bool)
	var specs []bootIfaceSpec
	for _, name := range order {
		s, ok := byName[name]
		if !ok || seenDev[s.Device] {
			continue
		}
		seenDev[s.Device] = true
		specs = append(specs, s)
	}
	return applyInterfaceRenameMap(specs)
}

// staleStaticAddrs parses `ip -4 addr show dev <device>` output and
// returns the global (non-secondary, non-link-local) addresses that are
// not the target address. A-M16: the old code ran `ip addr flush` on
// every WAN bundle apply, deleting keepalived VRRP VIPs (which live on
// the device as secondary addresses) along with the stale static
// address it meant to remove. Secondary addresses are therefore never
// returned here, so a VIP survives an unrelated bundle apply.
// bootAddrMatches reports whether `ip addr show` output already
// contains the exact CIDR in wantCIDR as a permanent (non-dynamic)
// address. L10: the old check also matched any prefix length for the
// same IP ("inet 192.168.1.1/"), so a prefix change (/24 -> /25) was
// silently accepted and the kernel kept the old prefix while the
// config said the new one. A bare IP without a prefix still matches
// any prefix for that IP. Dynamic DHCP leases are rejected so a live
// dhcp -> static switch on the same IP always runs `ip addr replace`
// to promote the address to valid_lft forever instead of dropping when
// the stopped DHCP client's lease expires.
func bootAddrMatches(addrShowOut, wantCIDR string) bool {
	for _, line := range strings.Split(addrShowOut, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 || fields[0] != "inet" {
			continue
		}
		isDynamic := false
		for _, tok := range fields[2:] {
			if tok == "dynamic" {
				isDynamic = true
				break
			}
		}
		if isDynamic {
			continue
		}
		if fields[1] == wantCIDR {
			return true
		}
		if !strings.Contains(wantCIDR, "/") && strings.Split(fields[1], "/")[0] == wantCIDR {
			return true
		}
	}
	return false
}

func staleStaticAddrs(addrShowOut string, targetCIDR string) []string {
	targetIP := strings.Split(targetCIDR, "/")[0]
	var stale []string
	for _, line := range strings.Split(addrShowOut, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "inet ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		addr := fields[1]
		ip := strings.Split(addr, "/")[0]
		if addr == targetCIDR || (!strings.Contains(targetCIDR, "/") && ip == targetIP) {
			continue
		}
		// Keepalived VIPs are secondary addresses; link-local
		// addresses are not stale statics either.
		if strings.Contains(line, " secondary") || strings.Contains(line, " scope link") {
			continue
		}
		if net.ParseIP(ip) == nil {
			continue
		}
		stale = append(stale, addr)
	}
	return stale
}

// staticWanGateway is one static WAN's default-route candidate.
type staticWanGateway struct {
	gateway string
	device  string
}

// ipRouteReplaceDefault installs the default route via one gateway.
// A variable so tests can simulate failing/succeeding gateways
// without touching kernel routes.
var ipRouteReplaceDefault = func(gateway, dev string) error {
	if err := exec.Command("ip", "route", "replace", "default", "via", gateway, "dev", dev).Run(); err != nil {
		return exec.Command("ip", "route", "replace", "default", "via", gateway, "dev", dev, "onlink").Run()
	}
	return nil
}

// installStaticDefaultRoute tries each static WAN gateway in order
// until one installs (M6). Pre-fix, the first attempt's error was
// discarded and the route was marked set regardless, so a second
// configured WAN gateway was never tried and the box could end up
// with no default route while a reachable gateway was configured.
func installStaticDefaultRoute(gateways []staticWanGateway) error {
	var lastErr error
	for _, gw := range gateways {
		if err := ipRouteReplaceDefault(gw.gateway, gw.device); err != nil {
			lastErr = err
			log.Printf("[Agent] Boot-apply: failed to install default route via %s on %s: %v", gw.gateway, gw.device, err)
			continue
		}
		return nil
	}
	if lastErr == nil {
		return nil
	}
	return fmt.Errorf("no static WAN gateway yielded a default route (last error: %w)", lastErr)
}

func isResolvConfSymlink() bool {
	fi, err := os.Lstat("/etc/resolv.conf")
	return err == nil && (fi.Mode()&os.ModeSymlink) != 0
}

func isSystemdUnitActive(unit string) bool {
	if !engine.IsSystemdRunning() {
		return false
	}
	return exec.Command("systemctl", "is-active", "--quiet", unit).Run() == nil
}

func isExternallyManagedHostIface(dev string) bool {
	if currentRuntimeMode == engine.ModeAppliance {
		return false
	}
	if isSystemdUnitActive("NetworkManager.service") {
		if out, err := exec.Command("nmcli", "-t", "-f", "DEVICE,STATE", "dev").Output(); err == nil {
			for _, line := range strings.Split(string(out), "\n") {
				parts := strings.SplitN(strings.TrimSpace(line), ":", 2)
				if len(parts) == 2 && parts[0] == dev {
					state := strings.ToLower(parts[1])
					if state != "unmanaged" && state != "" {
						return true
					}
				}
			}
		}
	}
	if isSystemdUnitActive("iwd.service") && strings.HasPrefix(dev, "wl") {
		return true
	}
	return false
}

func configureSystemdResolvedDNS(dnsServers []string) {
	if currentRuntimeMode == engine.ModeDev || len(dnsServers) == 0 || !isSystemdUnitActive("systemd-resolved.service") {
		return
	}
	_ = os.MkdirAll("/etc/systemd/resolved.conf.d", 0755)
	content := fmt.Sprintf("[Resolve]\nDNS=%s\n", strings.Join(dnsServers, " "))
	_ = os.WriteFile("/etc/systemd/resolved.conf.d/axonwall.conf", []byte(content), 0644)
	_ = exec.Command("systemctl", "--no-ask-password", "reload-or-restart", "systemd-resolved.service").Run()
}

func configureArchSystemdNetworkd(spec bootIfaceSpec, allowDefaultRoute bool) bool {
	if engine.DetectOSFamily() != string(engine.OSFamilyArch) || currentRuntimeMode == engine.ModeDev {
		return false
	}
	if _, err := os.Stat("/etc/network/interfaces"); err == nil {
		return false
	}
	if !isSystemdUnitActive("systemd-networkd.service") {
		return false
	}
	_ = os.MkdirAll("/etc/systemd/network", 0755)
	var b strings.Builder
	fmt.Fprintf(&b, "[Match]\nName=%s\n\n[Network]\n", spec.Device)
	if spec.Mode == "static" && spec.IPv4 != "" {
		fmt.Fprintf(&b, "Address=%s\n", spec.IPv4)
		if spec.Gateway != "" && allowDefaultRoute {
			fmt.Fprintf(&b, "Gateway=%s\n", spec.Gateway)
		}
	} else {
		b.WriteString("DHCP=ipv4\n")
		if !allowDefaultRoute {
			b.WriteString("\n[DHCPv4]\nUseRoutes=false\nUseDNS=false\n")
		}
	}
	_ = os.WriteFile(filepath.Join("/etc/systemd/network", "10-axonwall-"+spec.Device+".network"), []byte(b.String()), 0644)
	_ = exec.Command("networkctl", "reload").Run()
	_ = exec.Command("networkctl", "reconfigure", spec.Device).Run()
	return true
}

// discoverActiveNetIfaces returns up to 8 up, non-loopback interfaces
// for XDP attach. The cap is explicit: a host with more up interfaces
// (e.g. K3s bridges/veths) gets the first 8 only, and the truncation is
// logged (bughunt 2026-12-21 F12) so unenforced interfaces are visible
// instead of silent.
func discoverActiveNetIfaces() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []string
	truncated := false
	for _, ifa := range ifaces {
		if (ifa.Flags&net.FlagLoopback) != 0 || (ifa.Flags&net.FlagUp) == 0 {
			continue
		}
		if len(out) >= 8 {
			truncated = true
			continue
		}
		out = append(out, ifa.Name)
	}
	if truncated {
		log.Printf("[Agent] WARNING: more than 8 up non-loopback interfaces; XDP attach capped at 8 (%v) — extra interfaces get no XDP enforcement", out)
	}
	return out
}

func cidrMaskToDotted(cidr string) string {
	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil || ipNet == nil || len(ipNet.Mask) != 4 {
		return "255.255.255.0"
	}
	return fmt.Sprintf("%d.%d.%d.%d", ipNet.Mask[0], ipNet.Mask[1], ipNet.Mask[2], ipNet.Mask[3])
}

func reconcileDebianEtcNetworkInterfaces(specs []bootIfaceSpec) {
	if currentRuntimeMode != engine.ModeAppliance || axonwallEtcDir() != "/etc/eluvixos" {
		return
	}
	if _, err := os.Stat("/etc/network/interfaces"); err != nil {
		return
	}
	bridgedDevs := make(map[string]bool)
	if netdevRaw, err := readManagedOrRootConfig("/etc/eluvixos", "netdev_config.json"); err == nil && len(netdevRaw) > 0 {
		var cfg struct {
			Bridges []struct {
				Name    string `json:"name"`
				Members []struct {
					Interface string `json:"interface"`
				} `json:"members"`
			} `json:"bridges"`
		}
		if json.Unmarshal(netdevRaw, &cfg) == nil {
			for _, br := range cfg.Bridges {
				if br.Name != "" {
					bridgedDevs[strings.TrimSpace(br.Name)] = true
				}
				for _, m := range br.Members {
					if m.Interface != "" {
						bridgedDevs[strings.TrimSpace(m.Interface)] = true
					}
				}
			}
		}
	}
	for _, s := range specs {
		if s.Role == "wan-delegated" && s.Device != "" {
			bridgedDevs[s.Device] = true
		}
	}

	hasWan := specsHaveWan(specs)
	hasHostWan := specsHaveHostWan(specs)
	var b strings.Builder
	b.WriteString("# /etc/network/interfaces -- Generated by EluvixOS\n")
	b.WriteString("# This file is managed by EluvixOS. Manual changes will be overwritten.\n\n")
	b.WriteString("auto lo\niface lo inet loopback\n\n")
	seen := make(map[string]bool)
	for _, spec := range specs {
		if spec.Device == "" || spec.Role == "wan-delegated" || bridgedDevs[spec.Device] || strings.HasPrefix(spec.Device, "br-") {
			continue
		}
		if seen[spec.Device] {
			continue
		}
		seen[spec.Device] = true
		b.WriteString(fmt.Sprintf("# %s Interface\n", strings.ToUpper(spec.Name)))
		b.WriteString(fmt.Sprintf("auto %s\n", spec.Device))
		if spec.Mode == "static" && spec.IPv4 != "" {
			ip := strings.SplitN(spec.IPv4, "/", 2)[0]
			mask := cidrMaskToDotted(spec.IPv4)
			b.WriteString(fmt.Sprintf("iface %s inet static\n", spec.Device))
			b.WriteString(fmt.Sprintf("    address %s\n", ip))
			b.WriteString(fmt.Sprintf("    netmask %s\n", mask))
			if spec.Gateway != "" && allowStaticBootDefaultRoute(spec, hasWan, hasHostWan) {
				b.WriteString(fmt.Sprintf("    gateway %s\n", spec.Gateway))
			}
		} else {
			b.WriteString(fmt.Sprintf("iface %s inet dhcp\n", spec.Device))
		}
		b.WriteString("\n")
	}
	target := b.String()
	if existing, err := os.ReadFile("/etc/network/interfaces"); err == nil && string(existing) == target {
		return
	}
	_ = os.WriteFile("/etc/network/interfaces", []byte(target), 0644)
}

func startBootWireGuardServices() {
	etcDir := axonwallEtcDir()
	disabledInstances := make(map[string]bool)
	for _, p := range []string{filepath.Join(etcDir, "vpn.yaml"), "/var/lib/eluvixos/etc-axonwall/vpn.yaml"} {
		raw, err := os.ReadFile(p)
		if err != nil || len(raw) == 0 {
			continue
		}
		var parsed struct {
			WireGuard struct {
				Enabled             *bool `yaml:"enabled"`
				AdditionalInstances []struct {
					Name    string `yaml:"name"`
					Enabled *bool  `yaml:"enabled"`
				} `yaml:"additionalInstances"`
			} `yaml:"wireguard"`
		}
		if yaml.Unmarshal(raw, &parsed) == nil {
			if parsed.WireGuard.Enabled != nil && !*parsed.WireGuard.Enabled {
				return
			}
			for _, inst := range parsed.WireGuard.AdditionalInstances {
				if inst.Enabled != nil && !*inst.Enabled && inst.Name != "" {
					disabledInstances[strings.TrimSpace(inst.Name)] = true
				}
			}
			break
		}
	}
	entries, err := os.ReadDir(wireguardConfDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".conf") {
			continue
		}
		inst := strings.TrimSuffix(e.Name(), ".conf")
		if !isSafeInstanceToken(inst) || disabledInstances[inst] {
			continue
		}
		if _, err := reloadOrRestartService("wg-quick@" + inst); err != nil {
			log.Printf("[Agent] Boot-apply: wg-quick@%s start warning: %v", inst, err)
		}
	}
}

func applyBootInterfaces() error {
	if currentRuntimeMode == engine.ModeDev {
		return nil
	}
	sanitizeEtcNetworkInterfaces()

	config := make(map[string]string)
	if data, err := os.ReadFile(filepath.Join(axonwallEtcDir(), "interfaces.conf")); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "#") || !strings.Contains(line, "=") {
				continue
			}
			parts := strings.SplitN(line, "=", 2)
			config[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
		}
	}

	specs := loadAllBootInterfaces(config)
	if len(specs) == 0 {
		return nil
	}

	validIP := func(ip string) string {
		if net.ParseIP(ip) == nil {
			return ""
		}
		return ip
	}
	wanDNS1 := validIP(config["WAN_DNS1"])
	wanDNS2 := validIP(config["WAN_DNS2"])

	// Preserve systemd-resolved / NetworkManager stub symlinks in host mode
	if currentRuntimeMode == engine.ModeAppliance && !isResolvConfSymlink() {
		// Ensure fast DNS failover (1s timeout instead of 5s glibc default) and fallback resolvers
		_ = os.WriteFile("/etc/resolv.conf.head", []byte("options timeout:1 attempts:2\n"), 0644)
		{
			var tail strings.Builder
			if wanDNS1 != "" {
				tail.WriteString(fmt.Sprintf("nameserver %s\n", wanDNS1))
			} else {
				tail.WriteString("nameserver 1.1.1.1\n")
			}
			if wanDNS2 != "" {
				tail.WriteString(fmt.Sprintf("nameserver %s\n", wanDNS2))
			} else {
				tail.WriteString("nameserver 8.8.8.8\n")
			}
			_ = os.WriteFile("/etc/resolv.conf.tail", []byte(tail.String()), 0644)
		}
		if rData, rErr := os.ReadFile("/etc/resolv.conf"); rErr == nil && len(rData) > 0 && !strings.Contains(string(rData), "options timeout:") {
			_ = os.WriteFile("/etc/resolv.conf", []byte("options timeout:1 attempts:2\n"+string(rData)), 0644)
		}
	} else {
		var dnsList []string
		if wanDNS1 != "" {
			dnsList = append(dnsList, wanDNS1)
		}
		if wanDNS2 != "" {
			dnsList = append(dnsList, wanDNS2)
		}
		configureSystemdResolvedDNS(dnsList)
	}

	var dhcpSpecs []bootIfaceSpec
	// M6: static WAN gateways are collected during the loop and the
	// default route is installed afterwards by
	// installStaticDefaultRoute, which tries each in turn.
	var staticGateways []staticWanGateway
	// A-M16: the first static-WAN address failure is returned to the
	// caller (ApplyBundle fails the apply) instead of being logged
	// while the WAN is left address-less after a flush.
	var firstIfaceErr error

	hasWan := specsHaveWan(specs)
	hasHostWan := specsHaveHostWan(specs)

	for _, spec := range specs {
		if !specDeviceUsableAtBoot(spec) {
			log.Printf("[Agent] Boot-apply: WARNING %s device %s does not exist on this host; it cannot lease or route and will not suppress another interface's default route (fix the assignment or set it to none)", spec.Name, spec.Device)
		}
		if isExternallyManagedHostIface(spec.Device) {
			log.Printf("[Agent] Host mode: skipping externally managed interface %s (%s)", spec.Device, spec.Name)
			continue
		}
		if spec.Role == "wan-delegated" {
			log.Printf("[Agent] Boot-apply: delegating WAN device %s (%s) to br-wan (host L3 disabled)", spec.Device, spec.Name)
			stopDhcpClient(spec.Device)
			if err := engine.HardenDelegatedWAN(spec.Device, "br-wan"); err != nil {
				log.Printf("[Agent] Boot-apply: warning hardening delegated WAN %s: %v", spec.Device, err)
			}
			if err := engine.EnsureBridge(engine.BridgeSpec{
				Name:             "br-wan",
				Members:          []string{spec.Device},
				DisableNetfilter: true,
				IsolateHostStack: true,
			}); err != nil {
				log.Printf("[Agent] Boot-apply: warning ensuring br-wan for %s: %v", spec.Device, err)
			}
			continue
		}

		allowDefaultRoute := allowStaticBootDefaultRoute(spec, hasWan, hasHostWan)
		networkdManaged := configureArchSystemdNetworkd(spec, allowDefaultRoute)

		_ = exec.Command("ip", "link", "set", spec.Device, "up").Run()
		if spec.Mode == "static" && spec.IPv4 != "" {
			if dhcpClientRunning(spec.Device) {
				stopDhcpClient(spec.Device)
			}
			out, _ := exec.Command("ip", "-4", "addr", "show", "dev", spec.Device).CombinedOutput()
			if !bootAddrMatches(string(out), spec.IPv4) {
				log.Printf("[Agent] Boot-apply: configuring static IP %s on %s (%s, role=%s)", spec.IPv4, spec.Name, spec.Device, spec.Role)
				// Ensure promote_secondaries is enabled on Linux before removing stale
				// primary addresses so newly added same-subnet IPs and VIPs are preserved.
				if isValidNetdev(spec.Device) {
					_ = os.WriteFile(filepath.Join("/proc/sys/net/ipv4/conf", spec.Device, "promote_secondaries"), []byte("1\n"), 0644)
				}
				// Add/replace the target address FIRST so a failed assignment never leaves the interface
				// address-less, then remove stale non-secondary global addresses for ALL roles.
				if addOut, err := exec.Command("ip", "addr", "replace", spec.IPv4, "dev", spec.Device).CombinedOutput(); err != nil {
					log.Printf("[Agent] Boot-apply: failed to assign IP %s on %s: %s", spec.IPv4, spec.Device, string(addOut))
					if firstIfaceErr == nil {
						firstIfaceErr = fmt.Errorf("failed to assign IP %s on %s: %s", spec.IPv4, spec.Device, string(addOut))
					}
				} else {
					for _, stale := range staleStaticAddrs(string(out), spec.IPv4) {
						if delOut, err := exec.Command("ip", "addr", "del", stale, "dev", spec.Device).CombinedOutput(); err != nil {
							log.Printf("[Agent] Boot-apply: warning: failed to remove stale address %s on %s: %s", stale, spec.Device, string(delOut))
						}
					}
				}
			}
			if spec.Gateway != "" && allowDefaultRoute {
				staticGateways = append(staticGateways, staticWanGateway{gateway: spec.Gateway, device: spec.Device})
			}
			if currentRuntimeMode == engine.ModeAppliance && !isResolvConfSymlink() && allowDefaultRoute && (wanDNS1 != "" || wanDNS2 != "") {
				if rData, rErr := os.ReadFile("/etc/resolv.conf"); rErr != nil || len(strings.TrimSpace(string(rData))) == 0 {
					var resolv strings.Builder
					resolv.WriteString("# Generated by EluvixOS\noptions timeout:1 attempts:2\n")
					if wanDNS1 != "" {
						resolv.WriteString(fmt.Sprintf("nameserver %s\n", wanDNS1))
					}
					if wanDNS2 != "" {
						resolv.WriteString(fmt.Sprintf("nameserver %s\n", wanDNS2))
					}
					_ = os.WriteFile("/etc/resolv.conf", []byte(resolv.String()), 0644)
				}
			}
		} else if spec.Mode == "dhcp" {
			if networkdManaged {
				if dhcpClientRunning(spec.Device) {
					stopDhcpClient(spec.Device)
				}
				continue
			}
			adr := allowDefaultRoute
			specCopy := spec
			specCopy.AllowDefaultRoute = &adr
			dhcpSpecs = append(dhcpSpecs, specCopy)

			out, _ := exec.Command("ip", "-4", "addr", "show", "dev", spec.Device).CombinedOutput()
			var staleStaticOnDhcp []string
			for _, line := range strings.Split(string(out), "\n") {
				trimmed := strings.TrimSpace(line)
				if !strings.HasPrefix(trimmed, "inet ") || strings.Contains(trimmed, " secondary") || strings.Contains(trimmed, " scope link") || strings.Contains(trimmed, " dynamic") {
					continue
				}
				if fields := strings.Fields(trimmed); len(fields) >= 2 && strings.Contains(fields[1], "/") {
					staleStaticOnDhcp = append(staleStaticOnDhcp, fields[1])
				}
			}
			for _, stale := range staleStaticOnDhcp {
				if delOut, err := exec.Command("ip", "addr", "del", stale, "dev", spec.Device).CombinedOutput(); err != nil {
					log.Printf("[Agent] Boot-apply: warning removing stale static IP %s on DHCP %s: %s", stale, spec.Device, string(delOut))
				}
			}
			if len(staleStaticOnDhcp) > 0 || !strings.Contains(string(out), "inet ") || !dhcpClientRunning(spec.Device) || dhcpClientNeedsRebind(spec.Device, spec.Role, allowDefaultRoute) {
				log.Printf("[Agent] Boot-apply: starting DHCP client on %s (%s, role=%s, allowDefaultRoute=%v)", spec.Name, spec.Device, spec.Role, allowDefaultRoute)
				rebindOrStartDhcpClient(spec.Device, spec.Role, allowDefaultRoute)
			}
		}
	}

	// M6: install the default route from the first static WAN gateway
	// that accepts it. If no WAN yields one, the apply fails loudly
	// instead of reporting success with no default route.
	if len(staticGateways) > 0 {
		if err := installStaticDefaultRoute(staticGateways); err != nil {
			log.Printf("[Agent] Boot-apply: %v", err)
			if firstIfaceErr == nil {
				firstIfaceErr = err
			}
		}
	}

	reconcileDebianEtcNetworkInterfaces(specs)

	// Static routes configuration
	if err := ReconcileStaticRoutes(); err != nil {
		log.Printf("[Agent] Boot-apply: static routes reconciliation: %v", err)
	}

	// Post-boot DHCP & static route verification once networking.service settles
	if len(dhcpSpecs) > 0 {
		schedulePostBootVerification(dhcpSpecs)
	} else {
		cancelPostBootVerification()
	}

	return firstIfaceErr
}

// postBootVerificationDelays are the waits before each post-boot DHCP /
// static-route verification round. A variable (not constants) so tests
// can shrink them; production values are unchanged (8s, 20s).
var postBootVerificationDelays = []time.Duration{8 * time.Second, 20 * time.Second}

// postBootReconcileStaticRoutes is the reconcile step run by the
// post-boot verifier. A variable so tests can observe invocations
// without touching kernel routes; production always calls
// ReconcileStaticRoutes.
var postBootReconcileStaticRoutes = ReconcileStaticRoutes

var postBootVerificationMu sync.Mutex
var postBootVerificationCancel context.CancelFunc

// schedulePostBootVerification starts the post-boot DHCP/static-route
// verification goroutine, cancelling any previous one (A-M12). Every
// bundle apply that touches a DHCP interface used to spawn another
// goroutine, so an earlier goroutine's prune phase could delete a
// route the newer config just installed; now at most one verifier
// runs, and it is cancelled by the next apply.
func cancelPostBootVerification() {
	postBootVerificationMu.Lock()
	if postBootVerificationCancel != nil {
		postBootVerificationCancel()
		postBootVerificationCancel = nil
	}
	postBootVerificationMu.Unlock()
}

func schedulePostBootVerification(ifSpecs []bootIfaceSpec) {
	postBootVerificationMu.Lock()
	if postBootVerificationCancel != nil {
		postBootVerificationCancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	postBootVerificationCancel = cancel
	postBootVerificationMu.Unlock()
	go runPostBootVerification(ctx, ifSpecs)
}

func runPostBootVerification(ctx context.Context, ifSpecs []bootIfaceSpec) {
	hasWan := specsHaveWan(ifSpecs)
	for _, delay := range postBootVerificationDelays {
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		for _, sp := range ifSpecs {
			if ctx.Err() != nil {
				return
			}
			if sp.Role == "wan-delegated" {
				continue
			}
			allowDefaultRoute := sp.Role == "wan" || sp.Role == "wan-delegated" || !hasWan
			if sp.AllowDefaultRoute != nil {
				allowDefaultRoute = *sp.AllowDefaultRoute
			}
			out, _ := exec.Command("ip", "-4", "addr", "show", "dev", sp.Device).CombinedOutput()
			if !dhcpClientRunning(sp.Device) || !strings.Contains(string(out), "inet ") {
				log.Printf("[Agent] Post-boot check: ensuring DHCP client is active on %s", sp.Device)
				triggerDhcpClient(sp.Device, sp.Role, allowDefaultRoute)
			} else if dhcpClientNeedsRebind(sp.Device, sp.Role, allowDefaultRoute) {
				log.Printf("[Agent] Post-boot check: rebinding DHCP client on %s (role=%s, allowDefaultRoute=%v)", sp.Device, sp.Role, allowDefaultRoute)
				rebindOrStartDhcpClient(sp.Device, sp.Role, allowDefaultRoute)
			}
		}
		if ctx.Err() != nil {
			return
		}
		_ = postBootReconcileStaticRoutes()
	}
}

var bootLockdownNftPath = "/usr/share/eluvixos/lockdown.nft"

func findAntiLockoutAnchorHandle(rulesWithHandles string) string {
	anchorHandle := ""
	for _, line := range strings.Split(rulesWithHandles, "\n") {
		if !strings.Contains(line, "@blocked_ips") &&
			!strings.Contains(line, "@blocked_ips6") &&
			!strings.Contains(line, "ct state invalid drop") {
			continue
		}
		idx := strings.LastIndex(line, "# handle ")
		if idx < 0 {
			continue
		}
		h := strings.TrimSpace(line[idx+len("# handle "):])
		if fields := strings.Fields(h); len(fields) > 0 {
			if _, err := strconv.Atoi(fields[0]); err == nil {
				anchorHandle = fields[0]
			}
		}
	}
	return anchorHandle
}

func reconcileBootAntiLockoutNft(hasLkgBundle bool) {
	config := make(map[string]string)
	if data, err := os.ReadFile(filepath.Join(axonwallEtcDir(), "interfaces.conf")); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "#") || !strings.Contains(line, "=") {
				continue
			}
			parts := strings.SplitN(line, "=", 2)
			config[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
		}
	}

	specs := loadAllBootInterfaces(config)
	if len(specs) == 0 {
		return
	}

	var wanDevs []string
	wanDevSet := make(map[string]bool)
	var lanSpecs []bootIfaceSpec
	internalHasLink := false

	for _, s := range specs {
		if s.Role == "wan-delegated" {
			wanDevSet[s.Device] = true
			continue
		}
		if s.Role == "wan" {
			wanDevs = append(wanDevs, s.Device)
			wanDevSet[s.Device] = true
		} else {
			lanSpecs = append(lanSpecs, s)
			if cData, cErr := os.ReadFile(filepath.Join("/sys/class/net", s.Device, "carrier")); cErr == nil && strings.TrimSpace(string(cData)) == "1" {
				internalHasLink = true
			}
		}
	}

	// Update lockdown.nft so wan_interfaces matches actual multi-WAN topology
	lockdownPath := bootLockdownNftPath
	if lData, lErr := os.ReadFile(lockdownPath); lErr == nil {
		content := string(lData)
		elems := []string{`"wan0"`}
		if internalHasLink {
			for _, wd := range wanDevs {
				if wd != "" && wd != "wan0" {
					elems = append(elems, fmt.Sprintf("%q", wd))
				}
			}
		}
		newElements := fmt.Sprintf("elements = { %s }", strings.Join(elems, ", "))
		var updatedLines []string
		for _, line := range strings.Split(content, "\n") {
			if strings.Contains(line, "elements = {") {
				indent := line[:strings.Index(line, "elements")]
				updatedLines = append(updatedLines, indent+newElements)
			} else {
				updatedLines = append(updatedLines, line)
			}
		}
		_ = os.WriteFile(lockdownPath, []byte(strings.Join(updatedLines, "\n")), 0644)
		if !hasLkgBundle {
			_ = exec.Command("nft", "-f", lockdownPath).Run()
		}
	}

	// When an LKG bundle was applied cleanly, preserve its configured input policy
	// without injecting extra anti-lockout rules.
	if hasLkgBundle {
		return
	}

	// Fallback anti-lockout (no LKG bundle applied): insert ONLY for primary
	// "lan" interface, positioned after @blocked_ips / ct state invalid drop.
	currentRulesOut, _ := exec.Command("nft", "-a", "list", "chain", "inet", "axonwall", "input").CombinedOutput()
	currentRules := string(currentRulesOut)
	anchorHandle := findAntiLockoutAnchorHandle(currentRules)
	for _, entry := range lanSpecs {
		if entry.Name != "lan" || entry.Device == "" || wanDevSet[entry.Device] {
			continue
		}
		if !strings.Contains(currentRules, fmt.Sprintf(`iifname %q tcp dport`, entry.Device)) {
			var args []string
			if anchorHandle != "" {
				args = []string{
					"add", "rule", "inet", "axonwall", "input", "position", anchorHandle,
					"iifname", entry.Device,
					"tcp", "dport", "{ 22, 80, 443, 2966, 3000 }",
					"accept", "comment", fmt.Sprintf("\"anti-lockout-%s\"", entry.Name),
				}
			} else {
				args = []string{
					"insert", "rule", "inet", "axonwall", "input",
					"iifname", entry.Device,
					"tcp", "dport", "{ 22, 80, 443, 2966, 3000 }",
					"accept", "comment", fmt.Sprintf("\"anti-lockout-%s\"", entry.Name),
				}
			}
			_ = exec.Command("nft", args...).Run()
		}
		break
	}
}

func writeSyncedFile(targetPath string, data []byte, perm os.FileMode) {
	dir := filepath.Dir(targetPath)
	base := filepath.Base(targetPath)
	if err := os.MkdirAll(dir, 0770); err != nil {
		return
	}
	dirFD, err := openDirNoFollow(dir)
	if err != nil {
		return
	}
	defer syscall.Close(dirFD)

	var randBuf [8]byte
	_, _ = rand.Read(randBuf[:])
	tmpName := fmt.Sprintf(".%s.sync.%x", base, randBuf)
	tmpFD, err := syscall.Openat(dirFD, tmpName, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, uint32(perm.Perm()))
	if err != nil {
		return
	}
	tmpFile := os.NewFile(uintptr(tmpFD), filepath.Join(dir, tmpName))
	if _, werr := tmpFile.Write(data); werr != nil {
		_ = tmpFile.Close()
		_ = syscall.Unlinkat(dirFD, tmpName)
		return
	}
	_ = tmpFile.Chmod(perm.Perm())
	if cerr := tmpFile.Close(); cerr != nil {
		_ = syscall.Unlinkat(dirFD, tmpName)
		return
	}
	if rerr := syscall.Renameat(dirFD, tmpName, dirFD, base); rerr != nil {
		_ = syscall.Unlinkat(dirFD, tmpName)
		return
	}
	applyPerFilePolicyAt(dirFD, base, resolveAxonwallApiGid())
}

func syncFile(srcPath, dstPath string, perm os.FileMode) {
	srcF, err1 := openFileNoSymlinkParents(srcPath, os.O_RDONLY|syscall.O_NONBLOCK, 0, 0)
	var srcInfo os.FileInfo
	if err1 == nil {
		srcInfo, err1 = srcF.Stat()
		if err1 != nil || !srcInfo.Mode().IsRegular() {
			_ = srcF.Close()
			return
		}
		defer srcF.Close()
	}
	dstF, err2 := openFileNoSymlinkParents(dstPath, os.O_RDONLY|syscall.O_NONBLOCK, 0, 0)
	var dstInfo os.FileInfo
	if err2 == nil {
		dstInfo, err2 = dstF.Stat()
		if err2 != nil || !dstInfo.Mode().IsRegular() {
			_ = dstF.Close()
			return
		}
		defer dstF.Close()
	}
	if err1 != nil && err2 != nil {
		return
	}
	if err2 != nil || (err1 == nil && srcInfo.ModTime().After(dstInfo.ModTime())) {
		if data, err := io.ReadAll(io.LimitReader(srcF, 16<<20)); err == nil {
			writeSyncedFile(dstPath, data, perm)
		}
	} else if err1 != nil || dstInfo.ModTime().After(srcInfo.ModTime()) {
		if data, err := io.ReadAll(io.LimitReader(dstF, 16<<20)); err == nil {
			writeSyncedFile(srcPath, data, perm)
		}
	}
}

func syncPersistentYamlConfigs() {
	srcDir := filepath.Join(axonwallStateDir(), "etc-axonwall")
	dstDir := axonwallEtcDir()
	_ = os.MkdirAll(srcDir, 0775)
	_ = os.MkdirAll(dstDir, 0775)
	_ = os.MkdirAll(filepath.Join(srcDir, "conf.d"), 0775)
	_ = os.MkdirAll(filepath.Join(dstDir, "conf.d"), 0775)
	_ = os.MkdirAll(filepath.Join(srcDir, "managed"), 0775)
	_ = os.MkdirAll(filepath.Join(dstDir, "managed"), 0775)

	if entries, err := os.ReadDir(srcDir); err == nil {
		for _, entry := range entries {
			name := entry.Name()
			if entry.IsDir() {
				if name == "conf.d" {
					if confEntries, err := os.ReadDir(filepath.Join(srcDir, "conf.d")); err == nil {
						for _, ce := range confEntries {
							if ce.IsDir() {
								continue
							}
							cName := ce.Name()
							if strings.HasSuffix(cName, ".yaml") || strings.HasSuffix(cName, ".yml") {
								syncFile(filepath.Join(srcDir, "conf.d", cName), filepath.Join(dstDir, "conf.d", cName), 0660)
							}
						}
					}
				} else if name == "managed" {
					if mgEntries, err := os.ReadDir(filepath.Join(srcDir, "managed")); err == nil {
						for _, me := range mgEntries {
							if me.IsDir() {
								continue
							}
							if strings.HasSuffix(me.Name(), ".json") {
								syncFile(filepath.Join(srcDir, "managed", me.Name()), filepath.Join(dstDir, "managed", me.Name()), 0600)
							}
						}
					}
				}
				continue
			}

			if strings.HasSuffix(name, ".yaml") || strings.HasSuffix(name, ".yml") || name == "state.json" {
				syncFile(filepath.Join(srcDir, name), filepath.Join(dstDir, name), 0660)
			}
		}
	}

	// Ensure administrative credentials, secrets, MCP configs, controller configs, and interface assignments are synced bidirectionally
	agentTokenPerm := os.FileMode(0600)
	if resolveSocketGroupGID() >= 0 {
		agentTokenPerm = 0640
	}
	syncFile(filepath.Join(srcDir, "admin.env"), filepath.Join(dstDir, "admin.env"), 0600)
	syncFile(filepath.Join(srcDir, "axonwall.env"), filepath.Join(dstDir, "axonwall.env"), 0600)
	syncFile(filepath.Join(srcDir, "mfa.env"), filepath.Join(dstDir, "mfa.env"), 0600)
	syncFile(filepath.Join(srcDir, "controller.env"), filepath.Join(dstDir, "controller.env"), 0640)
	syncFile(filepath.Join(srcDir, "agent.token"), filepath.Join(dstDir, "agent.token"), agentTokenPerm)
	syncFile(filepath.Join(srcDir, "slapd.seed"), filepath.Join(dstDir, "slapd.seed"), 0600)
	syncFile(filepath.Join(srcDir, "mcp-keys.json"), filepath.Join(dstDir, "mcp-keys.json"), 0660)
	syncFile(filepath.Join(srcDir, "mcp-settings.json"), filepath.Join(dstDir, "mcp-settings.json"), 0640)
	syncFile(filepath.Join(srcDir, "interfaces.conf"), filepath.Join(dstDir, "interfaces.conf"), 0664)

	// Heal /etc-only files (including managed/*.json and conf.d/) back into the persistent mirror.
	mirrorable := func(name string) bool {
		return strings.HasSuffix(name, ".yaml") || strings.HasSuffix(name, ".yml") ||
			strings.HasSuffix(name, ".json") || name == "interfaces.conf"
	}
	if etcEntries, err := os.ReadDir(dstDir); err == nil {
		for _, entry := range etcEntries {
			if entry.IsDir() {
				switch entry.Name() {
				case "conf.d":
					if confEntries, err := os.ReadDir(filepath.Join(dstDir, "conf.d")); err == nil {
						for _, ce := range confEntries {
							if ce.IsDir() || !mirrorable(ce.Name()) {
								continue
							}
							if _, err := os.Lstat(filepath.Join(srcDir, "conf.d", ce.Name())); os.IsNotExist(err) {
								syncFile(filepath.Join(srcDir, "conf.d", ce.Name()), filepath.Join(dstDir, "conf.d", ce.Name()), 0660)
							}
						}
					}
				case "managed":
					if mgEntries, err := os.ReadDir(filepath.Join(dstDir, "managed")); err == nil {
						for _, me := range mgEntries {
							if me.IsDir() || !strings.HasSuffix(me.Name(), ".json") {
								continue
							}
							if _, err := os.Lstat(filepath.Join(srcDir, "managed", me.Name())); os.IsNotExist(err) {
								syncFile(filepath.Join(srcDir, "managed", me.Name()), filepath.Join(dstDir, "managed", me.Name()), 0600)
							}
						}
					}
				}
				continue
			}
			if !mirrorable(entry.Name()) {
				continue
			}
			if _, err := os.Lstat(filepath.Join(srcDir, entry.Name())); os.IsNotExist(err) {
				perm := os.FileMode(0660)
				if entry.Name() == "mcp-settings.json" || entry.Name() == "user-session-epochs.json" {
					perm = 0640
				} else if strings.HasSuffix(entry.Name(), ".json") && entry.Name() != "state.json" && entry.Name() != "mcp-keys.json" {
					perm = 0600
				} else if entry.Name() == "interfaces.conf" {
					perm = 0664
				}
				syncFile(filepath.Join(srcDir, entry.Name()), filepath.Join(dstDir, entry.Name()), perm)
			}
		}
	}
	normalizeConfigTreePermissions()
}

func ensureStandardPath() {
	// Hunt S3-17: PATH is set to the fixed standard list, not
	// merged with the inherited environment. The root daemon
	// execs bare names (nft, systemctl, ...) throughout; a
	// poisoned service environment with a writable directory
	// first in PATH previously planted the binary it ran.
	required := []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"}
	_ = os.Setenv("PATH", strings.Join(required, string(os.PathListSeparator)))
}

const defaultMaxHTTPBodyBytes int64 = 4 << 20

func httpMaxBodyMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch:
			if r.Body != nil {
				limit := defaultMaxHTTPBodyBytes
				if r.URL.Path == "/v1/apply" {
					limit = 64 << 20
				}
				r.Body = http.MaxBytesReader(w, r.Body, limit)
			}
		}
		next.ServeHTTP(w, r)
	})
}

// httpErrorInternal logs an internal error server-side and returns a
// generic 500 body to the client (audit 2026-12-14 L-27): internal Go
// errors (file paths, internal state, wrapped causes) must not be
// returned verbatim to API clients, even token-authenticated ones on
// the Unix socket.
func httpErrorInternal(w http.ResponseWriter, r *http.Request, err error) {
	log.Printf("[Agent] HTTP %s %s: internal error: %v", r.Method, r.URL.Path, err)
	http.Error(w, "internal server error", http.StatusInternalServerError)
}

// httpErrorDaemonStatus surfaces operator-actionable daemon status
// errors (lab 2026-12-15): a bundle rejected for a disallowed
// destination path or a pending-confirmation conflict used to reach
// the CLI as an opaque "internal server error", so the poisoned
// path/job was only visible in the daemon journal. PermissionDenied,
// InvalidArgument, and FailedPrecondition messages are written for
// the operator (they name the path/job and the remedy) and are
// returned verbatim; every other error keeps the generic 500.
func httpErrorDaemonStatus(w http.ResponseWriter, r *http.Request, err error) {
	var httpCode int
	switch status.Code(err) {
	case codes.PermissionDenied:
		httpCode = http.StatusForbidden
	case codes.InvalidArgument:
		httpCode = http.StatusBadRequest
	case codes.FailedPrecondition:
		httpCode = http.StatusConflict
	default:
		httpErrorInternal(w, r, err)
		return
	}
	log.Printf("[Agent] HTTP %s %s: %v", r.Method, r.URL.Path, err)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(httpCode)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"success": false,
		"message": status.Convert(err).Message(),
	})
}

func unmarshalApplyBundleHTTP(bodyBytes []byte, req *pb.ApplyBundleRequest) error {
	unmarshaler := protojson.UnmarshalOptions{DiscardUnknown: true}
	if err := unmarshaler.Unmarshal(bodyBytes, req); err == nil {
		return nil
	} else {
		req.Reset()
		if errJson := json.Unmarshal(bodyBytes, req); errJson != nil {
			return err
		}
		var camel struct {
			JobID                 string   `json:"jobId"`
			BundleHash            string   `json:"bundleHash"`
			NftScript             string   `json:"nftScript"`
			ReloadServices        []string `json:"reloadServices"`
			ConfirmTimeoutSeconds uint32   `json:"confirmTimeoutSeconds"`
			Signature             string   `json:"signature"`
			Files                 []struct {
				Path     string `json:"path"`
				FileMode uint32 `json:"fileMode"`
			} `json:"files"`
		}
		if json.Unmarshal(bodyBytes, &camel) == nil {
			if req.JobId == "" && camel.JobID != "" {
				req.JobId = camel.JobID
			}
			if req.BundleHash == "" && camel.BundleHash != "" {
				req.BundleHash = camel.BundleHash
			}
			if req.NftScript == "" && camel.NftScript != "" {
				req.NftScript = camel.NftScript
			}
			if len(req.ReloadServices) == 0 && len(camel.ReloadServices) > 0 {
				req.ReloadServices = camel.ReloadServices
			}
			if req.ConfirmTimeoutSeconds == 0 && camel.ConfirmTimeoutSeconds != 0 {
				req.ConfirmTimeoutSeconds = camel.ConfirmTimeoutSeconds
			}
			if req.Signature == "" && camel.Signature != "" {
				req.Signature = camel.Signature
			}
			for i, rawF := range camel.Files {
				if i < len(req.Files) && req.Files[i].FileMode == 0 && rawF.FileMode != 0 {
					req.Files[i].FileMode = rawF.FileMode
				}
			}
		}
		return nil
	}
}

func handleAgentConfirmHTTP(w http.ResponseWriter, r *http.Request, agentServer *AgentServer) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	bodyBytes, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, fmt.Sprintf("failed to read body: %v", err), http.StatusBadRequest)
		return
	}
	var req pb.ConfirmRequest
	if len(strings.TrimSpace(string(bodyBytes))) > 0 {
		unmarshaler := protojson.UnmarshalOptions{DiscardUnknown: true}
		if err := unmarshaler.Unmarshal(bodyBytes, &req); err != nil {
			req.Reset()
			if errJson := json.Unmarshal(bodyBytes, &req); errJson != nil {
				http.Error(w, fmt.Sprintf("invalid json payload: %v", errJson), http.StatusBadRequest)
				return
			}
			var camel struct {
				JobID string `json:"jobId"`
			}
			if json.Unmarshal(bodyBytes, &camel) == nil && req.JobId == "" && camel.JobID != "" {
				req.JobId = camel.JobID
			}
		}
	}
	resp, err := agentServer.Confirm(r.Context(), &req)
	if err != nil {
		httpErrorInternal(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func handleAgentRollbackHTTP(w http.ResponseWriter, r *http.Request, agentServer *AgentServer) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	bodyBytes, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, fmt.Sprintf("failed to read body: %v", err), http.StatusBadRequest)
		return
	}
	var req pb.RollbackRequest
	if len(strings.TrimSpace(string(bodyBytes))) > 0 {
		unmarshaler := protojson.UnmarshalOptions{DiscardUnknown: true}
		if err := unmarshaler.Unmarshal(bodyBytes, &req); err != nil {
			req.Reset()
			if errJson := json.Unmarshal(bodyBytes, &req); errJson != nil {
				http.Error(w, fmt.Sprintf("invalid json payload: %v", errJson), http.StatusBadRequest)
				return
			}
		}
	}
	resp, err := agentServer.Rollback(r.Context(), &req)
	if err != nil {
		httpErrorInternal(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func handleHeadscaleWanSyncHTTP(w http.ResponseWriter, r *http.Request, mgr *engine.HeadscaleWanGateManager) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	st, err := mgr.SyncFromInvites()
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": false,
			"error":   err.Error(),
			"data":    st,
		})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"success": true,
		"data":    st,
	})
}

func main() {
	ensureStandardPath()
	notifyState := flag.String("notify", "", "Send state change notification to running axonwalld HA engine (MASTER/BACKUP/FAULT)")
	socketPath := flag.String("socket", "/run/eluvixos/agent.sock", "Path to agent Unix socket")
	bundleDir := flag.String("bundle-dir", "/var/lib/eluvixos/bundles", "Directory for storing last-known-good bundles")
	bootApply := flag.Bool("boot-apply", false, "Apply last-known-good configuration immediately on boot")
	modeFlag := flag.String("mode", "auto", "Runtime mode: auto, appliance, host, dev, or collector")
	devFlag := flag.Bool("dev", false, "Run in non-destructive local development mode (equivalent to --mode=dev)")
	socketGroupFlag := flag.String("socket-group", "", "Group name or GID granted access to agent sockets and token")
	verifyPluginFlag := flag.String("verify-plugin", "", "Verify a plugin's bundled binaries and systemd unit binaries, then exit (Audit D7; used as ExecStartPre by daemon-written units)")
	breakGlassFlag := flag.Bool("ha-break-glass", false, "Open the local 30-minute quorum-fencing break-glass write window (F9; local root socket only, audited)")
	breakGlassEndFlag := flag.Bool("ha-break-glass-end", false, "Close the local break-glass write window early")
	breakGlassActor := flag.String("ha-break-glass-actor", "", "Break-glass actor name for the audit record (required)")
	breakGlassReason := flag.String("ha-break-glass-reason", "", "Break-glass reason for the audit record (required)")
	breakGlassConfirm := flag.String("ha-break-glass-confirm", "", "Typed break-glass confirmation phrase: "+HaBreakGlassConfirmPhrase)
	flag.Parse()

	if *breakGlassFlag || *breakGlassEndFlag {
		if err := sendHABreakGlass(*breakGlassActor, *breakGlassReason, *breakGlassConfirm, *breakGlassEndFlag); err != nil {
			log.Fatalf("Break-glass request failed: %v", err)
		}
		log.Printf("Break-glass request accepted by axonwalld")
		os.Exit(0)
	}

	// Audit D7: the ExecStartPre hook for plugin systemd units.
	// Exits 0 only if the plugin's bundled record and every binary
	// its units execute check out; a swapped or unrecorded binary
	// exits 1, and systemd refuses to start the unit.
	if *verifyPluginFlag != "" {
		pm := engine.NewPluginManager(axonwallStateDir())
		if err := pm.VerifyPluginBundledBinaries(*verifyPluginFlag); err != nil {
			fmt.Fprintf(os.Stderr, "axonwalld: plugin %q verification failed: %v\n", *verifyPluginFlag, err)
			os.Exit(1)
		}
		fmt.Printf("axonwalld: plugin %q verified\n", *verifyPluginFlag)
		os.Exit(0)
	}

	if *notifyState != "" {
		if err := sendHANotification(*notifyState); err != nil {
			log.Fatalf("Failed to send HA notification: %v", err)
		}
		log.Printf("Successfully notified axonwalld of HA state: %s", *notifyState)
		os.Exit(0)
	}

	runtimeMode, modeErr := engine.ParseRuntimeMode(*modeFlag, *devFlag, *bootApply || engine.HasAxonwallMarker("/"))
	if modeErr != nil {
		log.Fatalf("Invalid runtime mode: %v", modeErr)
	}
	currentRuntimeMode = runtimeMode
	runtimeSocketGroup = strings.TrimSpace(*socketGroupFlag)

	if runtimeMode == engine.ModeDev {
		devDir := resolveRepoDevDir()
		if os.Getenv("AXONWALL_ETC_DIR") == "" {
			_ = os.Setenv("AXONWALL_ETC_DIR", filepath.Join(devDir, "etc"))
		}
		if os.Getenv("AXONWALL_STATE_DIR") == "" {
			_ = os.Setenv("AXONWALL_STATE_DIR", filepath.Join(devDir, "var"))
		}
		if *socketPath == "/run/eluvixos/agent.sock" {
			*socketPath = filepath.Join(devDir, "run", "agent.sock")
		}
		if *bundleDir == "/var/lib/eluvixos/bundles" {
			*bundleDir = filepath.Join(axonwallStateDir(), "bundles")
		}
		_ = os.MkdirAll(axonwallEtcDir(), 0750)
		_ = os.MkdirAll(axonwallStateDir(), 0750)
	} else if runtimeMode == engine.ModeCollector {
		_ = os.MkdirAll(axonwallEtcDir(), 0750)
		_ = os.MkdirAll(axonwallStateDir(), 0750)
		_ = os.MkdirAll(*bundleDir, 0750)
	}

	osInfo := engine.DetectOSInfo("/")
	log.Printf("Starting EluvixOS Privileged Agent (axonwalld) [os=%s family=%s mode=%s]", osInfo.ID, osInfo.Family, runtimeMode)
	if runtimeMode == engine.ModeAppliance {
		syncPersistentYamlConfigs()
	}

	// If boot-apply is requested in appliance mode, load last-known-good configuration
	bootNetdevApplied := false
	if *bootApply && runtimeMode == engine.ModeAppliance {
		if pendingConfirmFileExists(*bundleDir) && !pendingConfirmIsLive(*bundleDir) {
			log.Printf("[Agent] Early-boot: expired/corrupt pending-confirm bundle detected; deferring boot interface/firewall apply until startup rollback restores last-known-good")
		} else {
			if data, err := readManagedOrRootConfig(axonwallEtcDir(), "netdev_config.json"); err == nil && len(data) > 0 {
				if err := engine.ApplyNetdevBundleJSON(data, json.Unmarshal); err != nil {
					log.Printf("[Agent] Boot-apply: netdev topology failed: %v", err)
				}
			}
			bootNetdevApplied = true
			// A-M16: log a failed interface apply at boot; boot itself
			// must not abort on one interface (the post-boot checks and
			// later bundle applies still run).
			if err := applyBootInterfaces(); err != nil {
				log.Printf("[Agent] Boot-apply: boot interfaces failed: %v", err)
			}

			lkgPath := filepath.Join(*bundleDir, "last-known-good.nft")
			hasLkg := false
			if pendingConfirmIsLive(*bundleDir) {
				// M3: a confirm is still pending from the previous run
				// with time left on its deadline. ExecStartPre installed
				// lockdown.nft before starting axonwalld, so re-apply the
				// live pending candidate script now while preserving the
				// remaining deadline in NewAgentServer.
				if _, candidate, ok := loadPendingConfirmState(*bundleDir); ok {
					log.Printf("[Agent] Early-boot: restoring active pending-confirm candidate ruleset (deadline still in future)")
					if err := applyNftScriptString(candidate); err != nil {
						log.Printf("[Agent] Failed to apply pending candidate ruleset at boot: %v", err)
					} else {
						hasLkg = true
					}
				}
			} else if _, err := os.Stat(lkgPath); err == nil {
				log.Printf("[Agent] Early-boot: applying last-known-good bundle from %s", lkgPath)
				cmd := exec.Command("nft", "-f", lkgPath)
				if out, err := cmd.CombinedOutput(); err != nil {
					log.Printf("[Agent] Failed to apply boot bundle: %s", string(out))
				} else {
					log.Printf("[Agent] Boot bundle applied successfully.")
					hasLkg = true
				}
			}
			reconcileBootAntiLockoutNft(hasLkg)
			if err := ReconcileStaticRoutes(); err != nil {
				log.Printf("[Agent] Early-boot: static routes reconciliation: %v", err)
			}
			hostModeDisabledFw := false
			if fwData, fwErr := readManagedOrRootConfig(axonwallEtcDir(), "firewall_config.json"); fwErr == nil {
				var fwCfg struct {
					Enabled bool `json:"enabled"`
				}
				if json.Unmarshal(fwData, &fwCfg) == nil && !fwCfg.Enabled {
					hostModeDisabledFw = true
				}
			}
			if !hostModeDisabledFw {
				maskAndStopLxcNet()
				if keaHasActiveInterfaces() {
					_, _ = reloadOrRestartService("kea-dhcp4-server")
				}
				if keaHasActiveInterfaces6() {
					_, _ = reloadOrRestartService("kea-dhcp6-server")
				}
				if unboundHasManagedConfig() {
					ensureUnboundDropInInclude()
					_, _ = reloadOrRestartService("unbound")
				}
				// SNMP: restore managed configs lost to an A/B slot
				// switch, then restart (never reload — SIGHUP does
				// not rebind agentAddress) now that boot interfaces
				// are assigned, mirroring kea/unbound above.
				restoreManagedSnmpConfigs(axonwallStateDir())
				if snmpHasManagedConfigAt("/etc/snmp/snmpd.conf") {
					if err := restartSnmpdService(); err != nil {
						log.Printf("[Agent] Boot-apply: snmpd restart warning: %v", err)
					}
				}
				startBootWireGuardServices()
			}
		}
	}

	// Ensure directory for socket exists
	sockDir := filepath.Dir(*socketPath)
	if err := os.MkdirAll(sockDir, 0750); err != nil {
		log.Fatalf("Failed to create socket directory %s: %v", sockDir, err)
	}
	chownSocketToAPIGroup(sockDir, 0750)
	_ = os.Remove(*socketPath)

	listener, err := net.Listen("unix", *socketPath)
	if err != nil {
		log.Fatalf("Failed to listen on unix socket %s: %v", *socketPath, err)
	}
	defer os.Remove(*socketPath)

	// Socket permissions: 0660 root:<group> so control plane group can access
	chownSocketToAPIGroup(*socketPath, 0660)

	// Agent API authentication: every gRPC call and every HTTP REST
	// call must carry the per-install agent token (see agent_auth.go).
	agentToken, agentTokenSource := resolveAgentToken()
	writeRuntimeTokenCopy(sockDir, agentToken)
	log.Printf("[Agent] Agent API token authentication enabled (source: %s)", agentTokenSource)

	grpcServer := grpc.NewServer(
		grpc.MaxRecvMsgSize(64<<20),
		grpc.UnaryInterceptor(agentTokenUnaryInterceptor(agentToken)),
		grpc.StreamInterceptor(agentTokenStreamInterceptor(agentToken)),
	)

	iapManager := engine.NewIAPManager()
	nasManager := engine.NewNasManager()
	k3sManager := engine.NewK3sManager()
	haEngine := NewHAEngine(nasManager)
	if sockDir != "/run/eluvixos" {
		haEngine.sockPath = filepath.Join(sockDir, "ha.sock")
	}
	haEngine.SetK3sManager(k3sManager)
	if err := haEngine.StartSocketListener(); err != nil {
		log.Printf("[Agent] Warning: Failed to start HA socket listener: %v", err)
	}

	sdwanProber := NewSDWanProber()
	pcapManager := engine.NewPacketCaptureManager()
	packetStreamMgr := engine.NewPacketStreamManager(pcapManager)
	hardwareMgr := engine.NewHardwareManager()
	kernelStudioMgr := engine.NewKernelStudioManager()
	ukiStudioMgr := engine.NewUkiStudioManager()
	terminalMgr := engine.NewTerminalManager()
	taskManager := engine.NewTaskManager()
	virtManager := engine.NewVirtManager(taskManager, nasManager)
	vfioManager := engine.NewVFIOManager()
	consoleProxy := engine.NewConsoleProxy()
	watchdog := engine.NewWatchdogEngine()
	kexecMgr := engine.NewKexecManager(watchdog)
	autoUpdater := engine.NewAutoUpdater(watchdog, kexecMgr)
	if err := engine.EnsureLdapsK3sNftRule(context.Background()); err != nil {
		log.Printf("[Agent] Startup LDAPS/k3s nftables check warning: %v", err)
	}
	if runtimeMode == engine.ModeAppliance {
		watchdog.Start()
		// Automatic updates default ON: jittered channel checks,
		// staged slot/BE, kexec warmboot only where reboot policy
		// allows (wizards stage-only). See docs/automatic-updates.md.
		autoUpdater.Start()
	} else {
		log.Printf("[Agent] Mode %s: skipping hardware boot watchdog takeover", runtimeMode)
	}
	stateDir := axonwallStateDir()
	etcDir := axonwallEtcDir()
	fleetPairMgr := engine.NewFleetPairingManager(ukiStudioMgr, func(in engine.FleetPairingUpsertNodeInput) error {
		stateCandidates := []string{
			filepath.Join(stateDir, "state.json"),
			filepath.Join(etcDir, "state.json"),
			filepath.Join(stateDir, "etc-axonwall", "state.json"),
		}
		return engine.UpsertPairedSatelliteIntoStateFiles(stateCandidates, in, func(p string) {
			ensureSharedConfigPerm(p, 0660)
		})
	})
	vigilanteManager := engine.NewVigilanteManager(filepath.Join(stateDir, "vigilante"))
	etckeeperManager := engine.NewEtckeeperManager("/etc")
	userManager := engine.NewUserManager(etckeeperManager)
	directoryManager := engine.NewDirectoryManager(userManager, etckeeperManager)
	if data, err := readManagedOrRootConfig(etcDir, "ha_config.json"); err == nil && len(data) > 0 {
		SeedDirectoryHAStateFromJSON(directoryManager, data)
	}
	if err := directoryManager.EnsureDaemonBind(); err != nil {
		log.Printf("[Directory] Startup daemon bind check warning: %v", err)
	}
	vigilSyncCoordinator := engine.NewVigilSyncCoordinator(directoryManager)
	directoryManager.SetVigilSyncCoordinator(vigilSyncCoordinator)
	pluginManager := engine.NewPluginManager(stateDir)
	pluginManager.SetDirectoryManager(directoryManager)
	virtManager.SetPluginManager(pluginManager)
	if runtimeMode != engine.ModeCollector {
		virtManager.StartHAWatchdog(15 * time.Second)
		virtManager.StartBackupScheduler(60 * time.Second)
		go func() {
			virtManager.AutostartAll()
			if *bootApply && runtimeMode == engine.ModeAppliance {
				if err := applyBootInterfaces(); err != nil {
					log.Printf("[Agent] Post-autostart boot interface reconcile warning: %v", err)
				}
				if err := ReconcileStaticRoutes(); err != nil {
					log.Printf("[Agent] Post-autostart static route reconcile warning: %v", err)
				}
			}
		}()
	}
	if runtimeMode == engine.ModeAppliance {
		pluginManager.RunUpgradePreservation(etcDir)
	}
	if runtimeMode == engine.ModeAppliance && pluginManager.IsPluginEnabled("etckeeper-audit") && etckeeperManager.IsInstalled() {
		_ = etckeeperManager.Init()
	}
	// Shell PATH: repair plugin snippets after a reboot, a zshenv wipe,
	// or a crashed lifecycle call. Soft-fail: log + continue.
	if runtimeMode != engine.ModeCollector {
		if err := engine.RebuildPluginShellPaths(pluginManager); err != nil {
			log.Printf("[PluginManager] Warning: failed to rebuild plugin shell PATHs at startup: %v", err)
		}
	}
	mcpTrafficManager := engine.NewMcpTrafficManager()
	haEngine.SetDirectoryManager(directoryManager)
	haEngine.SetPluginManager(pluginManager)

	if err := directoryManager.SetBackend(pluginManager.ResolveIdentityBackend()); err != nil {
		log.Printf("[Directory] ERROR: %v; directory consumers will report unbound", err)
	}
	if runtimeMode == engine.ModeAppliance {
		go func() {
			if err := engine.ApplyPendingLocalGitHubKeys(); err != nil {
				log.Printf("[Directory] Warning applying pending local GitHub SSH keys: %v", err)
			}
		}()
	}
	if runtimeMode == engine.ModeAppliance && directoryManager.HasExternalLDAPConfig() {
		go func() {
			if err := directoryManager.BootstrapExternalLDAP(); err != nil {
				log.Printf("[Directory] Warning during external LDAP bootstrap: %v", err)
			}
		}()
	} else if runtimeMode == engine.ModeAppliance && directoryManager.Backend() == engine.DirectoryBackendFreeIPA {
		// Explicit, not silent: OpenLDAP bootstrap is skipped; the
		// FreeIPA provider (slice 4.8, spike-gated live) is
		// configured from the applied freeipa bundle below, and
		// consumers report unbound until it is reachable.
		log.Printf("[Directory] identity.backend is freeipa; OpenLDAP bootstrap skipped, FreeIPA provider is spike-gated (D18) and consumers report unbound until the realm is reachable")
	} else if runtimeMode == engine.ModeAppliance && pluginManager.IsPluginEnabled("directory-ldap") {
		domain, serverID := pluginManager.ResolveDirectoryBootstrapParams()
		go func(dom string, sid int) {
			if err := directoryManager.Bootstrap(dom, sid); err != nil {
				log.Printf("[Directory] Warning during initial OpenLDAP bootstrap: %v", err)
			}
		}(domain, serverID)
	} else {
		log.Printf("[Agent] Skipping automatic OpenLDAP/sshd directory bootstrap (mode=%s, directory-ldap=%v)", runtimeMode, pluginManager.IsPluginEnabled("directory-ldap"))
	}

	agentServer := NewAgentServer(*bundleDir, iapManager, haEngine, sdwanProber, pcapManager, watchdog, nasManager, k3sManager, vigilanteManager, etckeeperManager, directoryManager)
	agentServer.SetPluginManager(pluginManager)
	agentServer.SetVirtManager(virtManager)
	netboxManager := engine.NewNetBoxManager(filepath.Join(etcDir, "netbox"), k3sManager, virtManager)
	agentServer.SetNetBoxManager(netboxManager)
	librenmsManager := engine.NewLibreNMSManager(filepath.Join(etcDir, "librenms"), k3sManager, netboxManager)
	agentServer.SetLibreNMSManager(librenmsManager)
	dnsAuthorityManager := engine.NewDnsAuthorityManager(filepath.Join(etcDir, "dns-authority"))
	agentServer.SetDnsAuthorityManager(dnsAuthorityManager)
	mailGatewayManager := engine.NewMailGatewayManager()
	agentServer.SetMailGatewayManager(mailGatewayManager)
	freeIpaManager := engine.NewFreeIpaManager(filepath.Join(etcDir, "freeipa"))
	agentServer.SetFreeIpaManager(freeIpaManager)
	eluvixManager := engine.NewEluvixManager(filepath.Join(etcDir, "eluvix"), filepath.Join(axonwallStateDir(), "secrets", "eluvix"))
	agentServer.SetEluvixManager(eluvixManager)
	freeIpaManager.SetMigrationHooks(directoryManager, nil)
	freeIpaManager.SetOnApply(func(bundle *engine.FreeIpaRuntimeBundle) {
		if bundle.Enabled {
			directoryManager.SetFreeIpaProviderConfig(bundle.ProviderConfig())
		}
	})
	quickCertsManager := engine.NewQuickCertsManager("")
	topologyManager := engine.NewTopologyManager(filepath.Join(etcDir, "topology"), k3sManager, virtManager, hardwareMgr, netboxManager, librenmsManager)
	agentServer.SetTopologyManager(topologyManager)
	pb.RegisterAgentServiceServer(grpcServer, agentServer)

	go func() {
		if !bootNetdevApplied {
			if data, err := readManagedOrRootConfig(etcDir, "netdev_config.json"); err == nil && len(data) > 0 {
				if err := engine.ApplyNetdevBundleJSON(data, json.Unmarshal); err != nil {
					log.Printf("[Agent] Startup netdev config load warning: %v", err)
				}
			}
		}
		if data, err := readManagedOrRootConfig(etcDir, "ha_config.json"); err == nil && len(data) > 0 {
			if err := haEngine.ApplyFromJSON(data); err != nil {
				log.Printf("[Agent] Startup HA config load warning: %v", err)
			}
		}
		sdwanPath := filepath.Join(etcDir, "managed", "sdwan_config.json")
		if _, err := os.Stat(sdwanPath); err != nil {
			sdwanPath = filepath.Join(etcDir, "sdwan_config.json")
		}
		if _, err := os.Stat(sdwanPath); err == nil {
			if err := sdwanProber.ReloadConfig(sdwanPath); err != nil {
				log.Printf("[Agent] Startup SD-WAN config load warning: %v", err)
			}
		}
		if data, err := readManagedOrRootConfig(etcDir, "zero_trust_apps.json"); err == nil {
			if err := iapManager.ApplyConfig(data); err != nil {
				log.Printf("[Agent] Startup IAP config load warning: %v", err)
			}
		}
		if data, err := readManagedOrRootConfig(etcDir, "ddns_config.json"); err == nil {
			if err := agentServer.ddnsManager.ApplyConfigJSON(data); err != nil {
				log.Printf("[Agent] Startup DDNS config load warning: %v", err)
			}
		}
		if agentServer.acmeManager != nil {
			if data, err := readManagedOrRootConfig(etcDir, "acme_config.json"); err == nil {
				if err := agentServer.acmeManager.ApplyConfigJSON(data); err != nil {
					log.Printf("[Agent] Startup ACME config load warning: %v", err)
				}
			}
		}
		if data, err := readManagedOrRootConfig(etcDir, "vigilante_config.json"); err == nil {
			if err := vigilanteManager.ApplyConfig(data); err != nil {
				log.Printf("[Agent] Startup Vigilante config load warning: %v", err)
			}
		}
		if data, err := readManagedOrRootConfig(etcDir, "vow_config.json"); err == nil {
			if err := k3sManager.ApplyVowConfig(data); err != nil {
				log.Printf("[Agent] Startup VOW config load warning: %v", err)
			}
		}
		if data, err := readManagedOrRootConfig(etcDir, "nas_config.json"); err == nil {
			if err := nasManager.ApplyConfig(data); err != nil {
				log.Printf("[Agent] Startup NAS config load warning: %v", err)
			}
		}
		if data, err := readManagedOrRootConfig(etcDir, "virt_config.json"); err == nil {
			if err := virtManager.ApplyVirtBundleJSON(data); err != nil {
				log.Printf("[Agent] Startup virt config load warning: %v", err)
			}
		}
		if data, err := readManagedOrRootConfig(etcDir, "k3s_config.json"); err == nil {
			k3sManager.LoadSavedConfig(data)
		}
		if data, err := readManagedOrRootConfig(etcDir, "netbox_config.json"); err == nil {
			if err := netboxManager.ApplyConfig(data); err != nil {
				log.Printf("[Agent] Startup NetBox config load warning: %v", err)
			}
		}
		if data, err := readManagedOrRootConfig(etcDir, "freeipa_config.json"); err == nil {
			if err := freeIpaManager.ApplyConfig(data); err != nil {
				log.Printf("[Agent] Startup FreeIPA config load warning: %v", err)
			}
		}
		if data, err := readManagedOrRootConfig(etcDir, "librenms_config.json"); err == nil {
			if err := librenmsManager.ApplyConfig(data); err != nil {
				log.Printf("[Agent] Startup LibreNMS config load warning: %v", err)
			}
		}
		if data, err := readManagedOrRootConfig(etcDir, "topology_config.json"); err == nil {
			if err := topologyManager.ApplyConfig(data); err != nil {
				log.Printf("[Agent] Startup Topology Studio config load warning: %v", err)
			}
		}
	}()

	// Start eBPF Manager across real UP non-loopback host interfaces
	ebpfManager := engine.NewEBPFManager()
	if runtimeMode == engine.ModeCollector {
		log.Printf("[Agent] Collector mode: skipping XDP/eBPF interface attach")
	} else if runtimeMode == engine.ModeDev && strings.TrimSpace(os.Getenv("AXONWALL_DEV_EBPF")) != "1" {
		log.Printf("[Agent] Dev mode: skipping automatic XDP/eBPF interface attach (set AXONWALL_DEV_EBPF=1 to enable)")
	} else if activeIfaces := discoverActiveNetIfaces(); len(activeIfaces) > 0 {
		if err := ebpfManager.Start(activeIfaces); err != nil {
			// Bughunt 2026-12-21 F1: total attach failure used to
			// be a single warning line while the daemon kept
			// serving with nftables as the only enforcement and
			// no degraded state recorded. Treat it like the
			// LSM-guard path: alert, and record degraded state
			// on the manager (surfaced in the dataplane
			// snapshot) so health/status shows XDP is absent.
			log.Printf("[Agent] ALERT [DEGRADED SECURITY]: eBPF XDP attach failed on all interfaces (%v): %v — XDP blocklist / SYN-flood / L7 guard are NOT enforced; nftables is the only enforcement", activeIfaces, err)
		}
	} else {
		// Bughunt 2026-12-21 F12: zero up interfaces used to skip
		// eBPF with no log line at all.
		log.Printf("[Agent] WARNING: no up non-loopback interfaces found; eBPF XDP attach skipped — no XDP enforcement")
		ebpfManager.RecordAttachFailure(fmt.Errorf("no up non-loopback interfaces found for XDP attach"))
	}

	// Start in-kernel BPF-LSM Preventive Guard only in appliance mode or when explicitly enabled
	lsmGuardManager := engine.NewLsmGuardManager()
	lsmGuardManager.SetStateDir(stateDir)
	if runtimeMode != engine.ModeCollector && (runtimeMode == engine.ModeAppliance || strings.TrimSpace(os.Getenv("AXONWALL_LSM_ENFORCE")) == "1") {
		if err := lsmGuardManager.Start(engine.DefaultLsmGuardPolicyConfig()); err != nil {
			log.Printf("[Agent] ALERT [DEGRADED SECURITY]: Failed to start BPF-LSM guard: %v", err)
			lsmGuardManager.RecordDegradedState(err)
		}
	} else {
		log.Printf("[Agent] Mode %s: skipping BPF-LSM enforcing attachment (set AXONWALL_LSM_ENFORCE=1 to enable)", runtimeMode)
	}

	threatHarvesterManager := engine.NewThreatHarvesterManager(ebpfManager, lsmGuardManager, vigilanteManager, mcpTrafficManager)
	agentServer.SetThreatHarvesterManager(threatHarvesterManager)
	// R4-A-M4: wire the harvester into the plugin manager so the
	// ebpf-threat-harvester toggle actually starts/stops it.
	pluginManager.SetThreatHarvesterManager(threatHarvesterManager)

	netflowManager := engine.NewNetFlowManager(filepath.Join(etcDir, "netflow"), ebpfManager, vigilanteManager, k3sManager, netboxManager, librenmsManager)
	agentServer.SetNetFlowManager(netflowManager)
	topologyManager.SetNetFlowManager(netflowManager)
	netflowManager.SetTopologyManager(topologyManager)
	pluginManager.SetNetFlowManager(netflowManager)
	// R5-A-M5: wire the TopologyManager into the plugin manager so
	// disabling/uninstalling topology-studio stops lldpd through it
	// instead of only deleting its config file.
	pluginManager.SetTopologyManager(topologyManager)

	observabilityManager := engine.NewObservabilityManager(ebpfManager, hardwareMgr, nasManager, netflowManager, sdwanProber.Snapshot)
	agentServer.SetObservabilityManager(observabilityManager)

	headscaleWanGateManager := engine.NewHeadscaleWanGateManager(stateDir, runtimeMode == engine.ModeDev || runtimeMode == engine.ModeCollector || os.Geteuid() != 0)
	agentServer.SetHeadscaleWanGateManager(headscaleWanGateManager)
	if data, err := readManagedOrRootConfig(etcDir, "headscale_wan_config.json"); err == nil && len(data) > 0 {
		if err := headscaleWanGateManager.ApplyConfig(data); err != nil {
			log.Printf("[Agent] Startup Headscale WAN gate config warning: %v", err)
		}
	}
	if err := headscaleWanGateManager.Reconcile(); err != nil {
		log.Printf("[Agent] Startup Headscale WAN gate reconcile warning: %v", err)
	}
	headscaleWanGateManager.Start()

	go func() {
		loadedNetFlow := false
		if data, err := readManagedOrRootConfig(etcDir, "netflow_config.json"); err == nil && len(data) > 0 {
			loadedNetFlow = true
			// R5-A-M1: the on-disk config must not restart the
			// collector after a reboot while its plugin is
			// disabled — force it disabled (settings are kept,
			// collection stays off).
			if runtimeMode != engine.ModeCollector && !pluginManager.IsPluginEnabled("netflow-collector") {
				data = forceConfigDisabled(data)
				log.Printf("[Agent] Startup NetFlow Collector config: netflow-collector plugin is disabled; applying config with collection disabled")
			}
			if err := netflowManager.ApplyConfig(data); err != nil {
				log.Printf("[Agent] Startup NetFlow Collector config warning: %v", err)
			}
		}
		if (runtimeMode == engine.ModeCollector || pluginManager.IsPluginEnabled("netflow-collector")) && (!loadedNetFlow || !netflowManager.GetStatus().Running) {
			if err := netflowManager.SetEnabled(true); err != nil {
				log.Printf("[Agent] Warning: netflow-collector plugin is enabled but failed to start: %v", err)
			}
		}
		if data, err := readManagedOrRootConfig(etcDir, "observability_config.json"); err == nil && len(data) > 0 {
			if err := observabilityManager.ApplyConfig(data); err != nil {
				log.Printf("[Agent] Startup Observability config warning: %v", err)
			}
		}
	}()
	go func() {
		for _, cand := range []string{
			filepath.Join(etcDir, "managed", "threat_harvester_config.json"),
			filepath.Join(etcDir, "threat_harvester_config.json"),
		} {
			if data, err := os.ReadFile(cand); err == nil && len(data) > 0 {
				// R5-A-M1: same gate as NetFlow above — a reboot
				// must not re-attach a disabled Ring-0 harvester.
				if !pluginManager.IsPluginEnabled("ebpf-threat-harvester") {
					data = forceConfigDisabled(data)
					log.Printf("[Agent] Startup Threat Harvester config: ebpf-threat-harvester plugin is disabled; applying config with collection disabled")
				}
				if err := threatHarvesterManager.ApplyConfig(data); err != nil {
					log.Printf("[Agent] Startup Threat Harvester config warning (%s): %v", cand, err)
				}
				break
			}
		}
		// R4-A-M4: if the plugin was left enabled (e.g. from a prior
		// boot), the harvester must be running — force-enable it
		// after the config load. A failure is logged, not fatal:
		// the plugin toggle reports the true state via
		// SnapshotStatus (BpfLoadError) and the next enable attempt
		// fails closed instead of claiming success.
		if runtimeMode != engine.ModeCollector && pluginManager.IsPluginEnabled("ebpf-threat-harvester") {
			if err := threatHarvesterManager.SetEnabled(true); err != nil {
				log.Printf("[Agent] Warning: ebpf-threat-harvester plugin is enabled but the harvester failed to start: %v", err)
			}
		}
	}()

	// Start HTTP REST listener over Unix socket for local UI and management tooling
	apiSocketPath := filepath.Join(sockDir, "agent-api.sock")
	_ = os.Remove(apiSocketPath)
	apiListener, err := net.Listen("unix", apiSocketPath)
	var apiServer *http.Server
	if err != nil {
		log.Printf("[Agent] Warning: Failed to listen on API unix socket %s: %v", apiSocketPath, err)
	} else {
		chownSocketToAPIGroup(apiSocketPath, 0660)
		mux := http.NewServeMux()
		requirePluginEnabled := func(w http.ResponseWriter, pluginID string) bool {
			if pluginManager != nil && !pluginManager.IsPluginEnabled(pluginID) {
				msg := fmt.Sprintf("Plugin '%s' is disabled. Enable it in System -> Plugin Store & Roles first.", pluginID)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": false,
					"error":   msg,
					"message": msg,
				})
				return false
			}
			return true
		}
		mux.HandleFunc("/v1/status", func(w http.ResponseWriter, r *http.Request) {
			resp, err := agentServer.GetStatus(r.Context(), &pb.GetStatusRequest{})
			if err != nil {
				httpErrorInternal(w, r, err)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			agentServer.mu.Lock()
			currentPendingJobID := agentServer.pendingJobID
			agentServer.mu.Unlock()
			statusMap := map[string]interface{}{
				"node_id":               resp.NodeId,
				"nodeId":                resp.NodeId,
				"version":               resp.Version,
				"uptime_seconds":        resp.UptimeSeconds,
				"active_bundle_hash":    resp.ActiveBundleHash,
				"activeBundleHash":      resp.ActiveBundleHash,
				"pending_confirm":       resp.PendingConfirm,
				"pendingConfirm":        resp.PendingConfirm,
				"confirm_deadline_unix": resp.ConfirmDeadlineUnix,
				"confirmDeadlineUnix":   resp.ConfirmDeadlineUnix,
				"pending_job_id":        currentPendingJobID,
				"pendingJobId":          currentPendingJobID,
				"interfaces":            resp.Interfaces,
				"os_name":               osInfo.PrettyName,
				"os_id":                 osInfo.ID,
				"os_family":             osInfo.Family,
				"kernel_version":        readHostKernelRelease(),
				"runtime_mode":          string(currentRuntimeMode),
			}
			_ = json.NewEncoder(w).Encode(statusMap)
		})
		mux.HandleFunc("/v1/apply", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 64<<20)
			bodyBytes, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, fmt.Sprintf("failed to read body: %v", err), http.StatusBadRequest)
				return
			}
			var req pb.ApplyBundleRequest
			if err := unmarshalApplyBundleHTTP(bodyBytes, &req); err != nil {
				http.Error(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
				return
			}
			resp, err := agentServer.ApplyBundle(r.Context(), &req)
			if err != nil {
				httpErrorDaemonStatus(w, r, err)
				return
			}
			// L-17: the Apply response carries the server-issued
			// JobID (single-use nonce); the client must Confirm
			// with this ID, fetched here or from /v1/status.
			agentServer.mu.Lock()
			issuedJobID := agentServer.pendingJobID
			agentServer.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"success":               resp.Success,
				"message":               resp.Message,
				"confirmDeadlineUnix":   resp.ConfirmDeadlineUnix,
				"confirm_deadline_unix": resp.ConfirmDeadlineUnix,
				"jobId":                 issuedJobID,
				"job_id":                issuedJobID,
			})
		})
		mux.HandleFunc("/v1/routes/reconcile", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			if err := ReconcileStaticRoutes(); err != nil {
				httpErrorInternal(w, r, err)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"success": true, "message": "Static routes reconciled successfully"})
		})
		mux.HandleFunc("/v1/confirm", func(w http.ResponseWriter, r *http.Request) {
			handleAgentConfirmHTTP(w, r, agentServer)
		})
		mux.HandleFunc("/v1/rollback", func(w http.ResponseWriter, r *http.Request) {
			handleAgentRollbackHTTP(w, r, agentServer)
		})
		mux.HandleFunc("/v1/diagnostic", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req pb.DiagnosticRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
				return
			}
			resp, err := agentServer.ExecuteDiagnostic(r.Context(), &req)
			if err != nil {
				httpErrorInternal(w, r, err)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)
		})
		mux.HandleFunc("/v1/system/partitions", func(w http.ResponseWriter, r *http.Request) {
			status := watchdog.GetStatus()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(status)
		})
		mux.HandleFunc("/v1/system/zbm", func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				bes, err := watchdog.ListBootEnvironments()
				if err != nil {
					httpErrorInternal(w, r, err)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success":          true,
					"bootEnvironments": bes,
					"status":           watchdog.GetStatus(),
				})
				return
			}
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				Action    string `json:"action"` // "list", "snapshot", "clone", "activate", "delete"
				BeName    string `json:"beName,omitempty"`
				Label     string `json:"label,omitempty"`
				Snapshot  string `json:"snapshot,omitempty"`
				NewBeName string `json:"newBeName,omitempty"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
				return
			}
			action := strings.ToLower(strings.TrimSpace(req.Action))
			switch action {
			case "list":
				bes, err := watchdog.ListBootEnvironments()
				if err != nil {
					httpErrorInternal(w, r, err)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success":          true,
					"bootEnvironments": bes,
				})
			case "snapshot":
				snap, err := watchdog.CreateBootEnvironmentSnapshot(req.BeName, req.Label)
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				var clonedDataset string
				if strings.TrimSpace(req.NewBeName) != "" {
					target, cloneErr := watchdog.CloneSnapshotToBootEnvironment(snap, req.NewBeName)
					if cloneErr != nil {
						http.Error(w, fmt.Sprintf("Created snapshot %s, but cloning to BE failed: %v", snap, cloneErr), http.StatusBadRequest)
						return
					}
					clonedDataset = target
				}
				bes, _ := watchdog.ListBootEnvironments()
				w.Header().Set("Content-Type", "application/json")
				msg := fmt.Sprintf("Created snapshot %s", snap)
				if clonedDataset != "" {
					msg = fmt.Sprintf("Created snapshot %s and cloned to Boot Environment %s", snap, clonedDataset)
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success":          true,
					"message":          msg,
					"snapshot":         snap,
					"dataset":          clonedDataset,
					"bootEnvironments": bes,
				})
			case "delete-snapshot":
				if err := watchdog.DeleteBootEnvironmentSnapshot(req.Snapshot); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				bes, _ := watchdog.ListBootEnvironments()
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success":          true,
					"message":          fmt.Sprintf("Deleted snapshot %s", req.Snapshot),
					"bootEnvironments": bes,
				})
			case "rollback-snapshot":
				if err := watchdog.RollbackBootEnvironmentSnapshot(req.Snapshot); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				bes, _ := watchdog.ListBootEnvironments()
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success":          true,
					"message":          fmt.Sprintf("Rolled back to snapshot %s", req.Snapshot),
					"bootEnvironments": bes,
				})
			case "clone":
				target, err := watchdog.CloneSnapshotToBootEnvironment(req.Snapshot, req.NewBeName)
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				bes, _ := watchdog.ListBootEnvironments()
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success":          true,
					"message":          fmt.Sprintf("Cloned snapshot %s to Boot Environment %s", req.Snapshot, target),
					"dataset":          target,
					"bootEnvironments": bes,
				})
			case "activate":
				if err := watchdog.ActivateBootEnvironment(req.BeName); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				bes, _ := watchdog.ListBootEnvironments()
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success":          true,
					"message":          fmt.Sprintf("Boot Environment %s armed for next boot", req.BeName),
					"bootEnvironments": bes,
				})
			case "delete":
				if err := watchdog.DeleteBootEnvironment(req.BeName); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				bes, _ := watchdog.ListBootEnvironments()
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success":          true,
					"message":          fmt.Sprintf("Boot Environment %s deleted", req.BeName),
					"bootEnvironments": bes,
				})
			default:
				http.Error(w, fmt.Sprintf("unknown action: %s", action), http.StatusBadRequest)
			}
		})
		mux.HandleFunc("/v1/system/btrfs", func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				snaps, err := watchdog.ListBtrfsSnapshots()
				if err != nil {
					httpErrorInternal(w, r, err)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success":   true,
					"snapshots": snaps,
					"status":    watchdog.GetStatus(),
				})
				return
			}
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				Action      string `json:"action"` // "list", "snapshot", "delete-snapshot", "rollback-snapshot", "sync-grub"
				Description string `json:"description,omitempty"`
				Important   bool   `json:"important,omitempty"`
				SnapshotID  int    `json:"snapshotId,omitempty"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
				return
			}
			action := strings.ToLower(strings.TrimSpace(req.Action))
			switch action {
			case "list":
				snaps, err := watchdog.ListBtrfsSnapshots()
				if err != nil {
					httpErrorInternal(w, r, err)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success":   true,
					"snapshots": snaps,
				})
			case "snapshot":
				id, err := watchdog.CreateBtrfsSnapshot(req.Description, req.Important)
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				snaps, _ := watchdog.ListBtrfsSnapshots()
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success":    true,
					"message":    fmt.Sprintf("Created Btrfs Snapper snapshot #%d and updated GRUB snapshot menu.", id),
					"snapshotId": id,
					"snapshots":  snaps,
				})
			case "delete-snapshot":
				if err := watchdog.DeleteBtrfsSnapshot(req.SnapshotID); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				snaps, _ := watchdog.ListBtrfsSnapshots()
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success":   true,
					"message":   fmt.Sprintf("Deleted Btrfs Snapper snapshot #%d.", req.SnapshotID),
					"snapshots": snaps,
				})
			case "rollback-snapshot":
				msg, err := watchdog.RollbackBtrfsSnapshot(req.SnapshotID)
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				snaps, _ := watchdog.ListBtrfsSnapshots()
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success":   true,
					"message":   msg,
					"snapshots": snaps,
				})
			case "sync-grub":
				if err := watchdog.SyncBtrfsGrubMenu(); err != nil {
					httpErrorInternal(w, r, err)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": true,
					"message": "Regenerated /boot/grub/btrfs-snapshots.cfg from current Snapper snapshots.",
				})
			default:
				http.Error(w, fmt.Sprintf("unknown action: %s", action), http.StatusBadRequest)
			}
		})
		mux.HandleFunc("/v1/system/slot/activate", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				Slot string `json:"slot"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
				return
			}
			if err := watchdog.ActivateSlot(req.Slot); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"message": fmt.Sprintf("Slot %s armed as active slot for next boot", req.Slot),
			})
		})
		mux.HandleFunc("/v1/system/health/verify", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			status := watchdog.RunVerification()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(status)
		})
		mux.HandleFunc("/v1/system/update", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				Slot    string `json:"slot"`
				Version string `json:"version"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
				return
			}
			msg, err := watchdog.ApplyFirmwareUpdate(req.Slot, req.Version)
			if err != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": false,
					"message": err.Error(),
				})
				return
			}
			effectiveSlot := strings.ToUpper(strings.TrimSpace(req.Slot))
			curMode := watchdog.GetStatus().InstallMode
			if curMode == "zbm" {
				effectiveSlot = "B"
			} else if curMode == "btrfs" || curMode == "rolling" {
				effectiveSlot = "A"
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success":    true,
				"message":    msg,
				"targetSlot": effectiveSlot,
				"newVersion": strings.TrimSpace(strings.TrimPrefix(req.Version, "v")),
			})
		})
		mux.HandleFunc("/v1/system/release-channel", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.Method == http.MethodGet {
				ch, err := watchdog.GetReleaseChannel()
				if err != nil {
					w.WriteHeader(http.StatusPreconditionFailed)
					_ = json.NewEncoder(w).Encode(map[string]any{
						"success": false,
						"channel": nil,
						"error":   err.Error(),
					})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": true,
					"channel": ch,
				})
				return
			}
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				Channel string `json:"channel"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "message": "invalid json payload"})
				return
			}
			if err := watchdog.SetReleaseChannel(req.Channel); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "message": err.Error()})
				return
			}
			ch, _ := watchdog.GetReleaseChannel()
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "channel": ch})
		})
		mux.HandleFunc("/v1/system/auto-update", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.Method == http.MethodGet {
				_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "status": autoUpdater.Status()})
				return
			}
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				Config   *engine.AutoUpdateConfig `json:"config,omitempty"`
				CheckNow bool                     `json:"checkNow,omitempty"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "message": "invalid json payload"})
				return
			}
			if req.Config != nil {
				status, err := autoUpdater.SetConfig(*req.Config)
				if err != nil {
					w.WriteHeader(http.StatusBadRequest)
					_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "message": err.Error()})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "status": status})
				return
			}
			if req.CheckNow {
				status, err := autoUpdater.CheckOnce()
				if err != nil {
					_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "message": err.Error(), "status": status})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "status": status})
				return
			}
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "message": "config or checkNow required"})
		})
		mux.HandleFunc("/v1/system/kexec/status", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(kexecMgr.InspectStatus())
		})
		mux.HandleFunc("/v1/system/power", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				Action string `json:"action"` // "reboot" | "poweroff" | "shutdown"
				Slot   string `json:"slot"`   // optional "A" | "B"
				Mode   string `json:"mode"`   // optional "auto" | "kexec" | "cold"
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
				return
			}
			action := strings.ToLower(strings.TrimSpace(req.Action))
			if action != "reboot" && action != "poweroff" && action != "shutdown" {
				http.Error(w, "invalid power action, must be 'reboot' or 'poweroff'", http.StatusBadRequest)
				return
			}
			mode := strings.ToLower(strings.TrimSpace(req.Mode))
			if mode == "" {
				mode = "auto"
			}
			if mode != "auto" && mode != "kexec" && mode != "cold" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": false,
					"message": fmt.Sprintf("invalid reboot mode %q, must be 'auto', 'kexec', or 'cold'", mode),
				})
				return
			}

			targetSlot := strings.ToUpper(strings.TrimSpace(req.Slot))

			// L8: the handler used to answer success and only then fire
			// a goroutine that discarded every command error, so a
			// box without working reboot/poweroff commands stayed up
			// while the caller believed a reboot was in progress.
			// Verify at least one command exists before responding.
			var powerCmds []string
			if action == "reboot" {
				powerCmds = []string{"systemctl", "/sbin/reboot", "reboot"}
			} else {
				powerCmds = []string{"systemctl", "/sbin/poweroff", "poweroff", "/sbin/halt", "halt"}
			}
			powerAvailable := false
			for _, cmd := range powerCmds {
				if _, err := exec.LookPath(cmd); err == nil {
					powerAvailable = true
					break
				}
			}
			if !powerAvailable {
				http.Error(w, fmt.Sprintf("no %s command available on this system", action), http.StatusInternalServerError)
				return
			}

			usedKexec := false
			var stageRes *engine.KexecStageResult
			if action == "reboot" && (mode == "kexec" || mode == "auto") {
				if _, err := exec.LookPath("systemctl"); err != nil {
					if mode == "kexec" {
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(http.StatusBadRequest)
						_ = json.NewEncoder(w).Encode(map[string]any{
							"success": false,
							"message": "systemctl is required for safe kexec teardown on full appliances",
						})
						return
					}
					log.Printf("[Agent] Kexec unavailable (systemctl missing); falling back to cold reboot")
				} else {
					res, kerr := kexecMgr.StageForReboot(targetSlot)
					if kerr != nil {
						if mode == "kexec" {
							w.Header().Set("Content-Type", "application/json")
							w.WriteHeader(http.StatusBadRequest)
							_ = json.NewEncoder(w).Encode(map[string]any{
								"success": false,
								"message": fmt.Sprintf("kexec staging failed: %v", kerr),
							})
							return
						}
						log.Printf("[Agent] Kexec staging unavailable (%v); falling back to cold reboot", kerr)
					} else {
						usedKexec = true
						stageRes = res
						log.Printf("[Agent] Staged signed kexec kernel %s for %s", filepath.Base(res.KernelPath), res.Target)
					}
				}
			}

			if targetSlot == "A" || targetSlot == "B" {
				if err := watchdog.ActivateSlot(targetSlot); err != nil {
					http.Error(w, fmt.Sprintf("failed to activate target slot %s: %v", targetSlot, err), http.StatusBadRequest)
					return
				}
				log.Printf("[Agent] Armed Slot %s in bootloader before reboot", targetSlot)
			}

			effectiveMode := "cold"
			msg := fmt.Sprintf("System %s command accepted. Performing clean shutdown...", action)
			if action == "reboot" && usedKexec && stageRes != nil {
				effectiveMode = "kexec"
				msg = fmt.Sprintf("Fast kexec reboot armed (%s -> %s). Skipping BIOS POST after clean unit teardown...", filepath.Base(stageRes.KernelPath), stageRes.Target)
			}

			respPayload := map[string]any{
				"success": true,
				"message": msg,
				"action":  action,
				"slot":    targetSlot,
				"mode":    effectiveMode,
			}
			if stageRes != nil {
				respPayload["kernel"] = filepath.Base(stageRes.KernelPath)
				respPayload["target"] = stageRes.Target
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(respPayload)

			go func() {
				time.Sleep(500 * time.Millisecond)
				// Log each attempt's failure instead of discarding
				// it, and stop after the first command that
				// succeeds: on a real box the reboot/poweroff then
				// proceeds and the later fallbacks never run.
				runPower := func(name string, args ...string) bool {
					if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
						log.Printf("[Agent] System %s via %s failed: %v (%s)", action, name, err, strings.TrimSpace(string(out)))
						return false
					}
					return true
				}
				if action == "reboot" {
					if usedKexec {
						log.Printf("[Agent] System kexec reboot initiated via API")
						if runPower("systemctl", "--no-ask-password", "kexec") {
							return
						}
						log.Printf("[Agent] systemctl kexec failed; unloading kexec image and falling back to cold reboot")
						_ = kexecMgr.Unload()
					}
					log.Printf("[Agent] System reboot initiated via API")
					if runPower("systemctl", "--no-ask-password", "reboot") {
						return
					}
					if runPower("/sbin/reboot") {
						return
					}
					runPower("reboot")
				} else {
					log.Printf("[Agent] System poweroff initiated via API")
					if runPower("systemctl", "--no-ask-password", "poweroff") {
						return
					}
					if runPower("/sbin/poweroff") {
						return
					}
					if runPower("poweroff") {
						return
					}
					if runPower("/sbin/halt", "-p") {
						return
					}
					runPower("halt", "-p")
				}
			}()
		})
		mux.HandleFunc("/v1/events/packets", func(w http.ResponseWriter, r *http.Request) {
			if !requirePluginEnabled(w, "packet-diagnostics") {
				return
			}
			packetStreamMgr.HandleStreamSSE(w, r)
		})
		mux.HandleFunc("/v1/system/telemetry/hardware", func(w http.ResponseWriter, r *http.Request) {
			telem, err := hardwareMgr.CollectTelemetry()
			if err != nil {
				httpErrorInternal(w, r, err)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(telem)
		})
		mux.HandleFunc("/v1/system/kernel/studio", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			if !requirePluginEnabled(w, "custom-kernel-studio") {
				return
			}
			upid := strings.TrimSpace(r.URL.Query().Get("upid"))
			state := kernelStudioMgr.InspectStudioState(watchdog, taskManager, upid)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(state)
		})
		mux.HandleFunc("/v1/system/kernel/build", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			if !requirePluginEnabled(w, "custom-kernel-studio") {
				return
			}
			var req engine.KernelBuildRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
				return
			}
			upid, buildID, err := kernelStudioMgr.StartBuild(taskManager, req, "api@axonwall")
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"upid":    upid,
				"buildId": buildID,
				"message": "Kernel build task started",
			})
		})
		mux.HandleFunc("/v1/system/kernel/install", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			if !requirePluginEnabled(w, "custom-kernel-studio") {
				return
			}
			var req struct {
				ArtifactName string `json:"artifactName"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
				return
			}
			upid, installMode, safetyNote, err := kernelStudioMgr.InstallArtifactSafely(taskManager, watchdog, req.ArtifactName, "api@axonwall")
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success":     true,
				"upid":        upid,
				"installMode": installMode,
				"safetyNote":  safetyNote,
				"message":     fmt.Sprintf("Safe kernel install staged (%s)", installMode),
			})
		})
		mux.HandleFunc("/v1/terminal/exec", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			if !requirePluginEnabled(w, "web-terminal") {
				return
			}
			var req engine.TerminalExecRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
				return
			}
			resp, err := terminalMgr.Execute(r.Context(), req)
			if err != nil {
				httpErrorInternal(w, r, err)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)
		})
		mux.HandleFunc("/v1/nas/disks", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"disks": nasManager.DiscoverDisks(),
			})
		})
		mux.HandleFunc("/v1/nas/pools", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"pools": nasManager.ListPools(),
			})
		})
		mux.HandleFunc("/v1/nas/snapshots", func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				var req struct {
					Dataset string `json:"dataset"`
					Label   string `json:"label"`
				}
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				snap, err := nasManager.CreateSnapshot(req.Dataset, req.Label)
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success":  true,
					"snapshot": snap,
				})
				return
			}
			if r.Method == http.MethodDelete {
				snap := strings.TrimSpace(r.URL.Query().Get("snapshot"))
				if snap == "" {
					var req struct {
						Snapshot string `json:"snapshot"`
					}
					_ = json.NewDecoder(r.Body).Decode(&req)
					snap = strings.TrimSpace(req.Snapshot)
				}
				if err := nasManager.DeleteSnapshot(snap); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success":  true,
					"snapshot": snap,
				})
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"snapshots": nasManager.ListSnapshots(),
			})
		})
		mux.HandleFunc("/v1/nas/snapshots/rollback", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				Snapshot     string `json:"snapshot"`
				DestroyNewer bool   `json:"destroyNewer"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if err := nasManager.RollbackSnapshot(req.Snapshot, req.DestroyNewer); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"message": fmt.Sprintf("Rolled back ZFS snapshot %s", req.Snapshot),
			})
		})
		mux.HandleFunc("/v1/nas/scrub", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				Pool string `json:"pool"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if err := nasManager.ScrubPool(req.Pool); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"message": fmt.Sprintf("Started ZFS scrub on pool %s", req.Pool),
			})
		})
		mux.HandleFunc("/v1/nas/trim", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				Pool string `json:"pool"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if err := nasManager.TrimPool(req.Pool); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"message": fmt.Sprintf("Started ZFS TRIM on pool %s", req.Pool),
			})
		})
		mux.HandleFunc("/v1/nas/checkpoint", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				Pool    string `json:"pool"`
				Discard bool   `json:"discard"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if err := nasManager.CheckpointPool(req.Pool, req.Discard); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			msg := fmt.Sprintf("Created ZFS pool checkpoint on %s", req.Pool)
			if req.Discard {
				msg = fmt.Sprintf("Discarded ZFS pool checkpoint on %s", req.Pool)
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"message": msg,
			})
		})
		mux.HandleFunc("/v1/nas/encryption", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				Dataset     string `json:"dataset"`
				Action      string `json:"action"`
				KeyMaterial string `json:"keyMaterial"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if err := nasManager.DatasetKeyAction(req.Dataset, req.Action, req.KeyMaterial); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"message": fmt.Sprintf("Completed ZFS encryption key action %q on %s", req.Action, req.Dataset),
			})
		})
		mux.HandleFunc("/v1/nas/smart-test", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				Device   string `json:"device"`
				TestType string `json:"testType"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			output, err := nasManager.RunSmartTest(req.Device, req.TestType)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"output":  output,
			})
		})
		mux.HandleFunc("/v1/smart/status", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			if !requirePluginEnabled(w, "smartmontools") {
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(engine.CollectSmartFleetSummary())
		})
		mux.HandleFunc("/v1/smart/test", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			if !requirePluginEnabled(w, "smartmontools") {
				return
			}
			var req struct {
				Device   string `json:"device"`
				TestType string `json:"testType"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			output, err := engine.RunSmartSelfTest(req.Device, req.TestType)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"output":  output,
			})
		})
		mux.HandleFunc("/v1/zfs/overview", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(nasManager.GetZfsManagementOverview())
		})
		mux.HandleFunc("/v1/zfs/pools/import", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req engine.ZfsImportRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			out, err := nasManager.ImportZfsPool(req)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"message": fmt.Sprintf("Imported ZFS pool %s", req.PoolOrID),
				"output":  out,
			})
		})
		mux.HandleFunc("/v1/zfs/pools/export", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				Pool  string `json:"pool"`
				Force bool   `json:"force"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			out, err := nasManager.ExportZfsPool(req.Pool, req.Force)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"message": fmt.Sprintf("Exported ZFS pool %s", req.Pool),
				"output":  out,
			})
		})
		mux.HandleFunc("/v1/zfs/pools/scrub", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				Pool string `json:"pool"`
				Stop bool   `json:"stop"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			out, err := nasManager.ScrubZfsPoolAdvanced(req.Pool, req.Stop)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			action := "Started"
			if req.Stop {
				action = "Stopped"
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"message": fmt.Sprintf("%s scrub on pool %s", action, req.Pool),
				"output":  out,
			})
		})
		mux.HandleFunc("/v1/zfs/pools/trim", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				Pool string `json:"pool"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if err := nasManager.TrimPool(req.Pool); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"message": fmt.Sprintf("Started TRIM on pool %s", req.Pool),
			})
		})
		mux.HandleFunc("/v1/zfs/pools/clear", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				Pool string `json:"pool"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			out, err := nasManager.ClearZfsPoolErrors(req.Pool)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"message": fmt.Sprintf("Cleared errors on pool %s", req.Pool),
				"output":  out,
			})
		})
		mux.HandleFunc("/v1/zfs/pools/property", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				Pool     string `json:"pool"`
				Property string `json:"property"`
				Value    string `json:"value"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if err := nasManager.SetZfsPoolProperty(req.Pool, req.Property, req.Value); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"message": fmt.Sprintf("Set %s=%s on pool %s", req.Property, req.Value, req.Pool),
			})
		})
		mux.HandleFunc("/v1/zfs/pools/create", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req engine.ZfsCreatePoolRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			out, err := nasManager.CreateZfsPoolDirect(req)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"message": fmt.Sprintf("Created ZFS pool %s", req.Name),
				"output":  out,
			})
		})
		mux.HandleFunc("/v1/zfs/datasets/create", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req engine.ZfsCreateDatasetRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if err := nasManager.CreateZfsDatasetDirect(req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"message": fmt.Sprintf("Created ZFS dataset %s", req.Name),
			})
		})
		mux.HandleFunc("/v1/zfs/datasets", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodDelete {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			ds := strings.TrimSpace(r.URL.Query().Get("name"))
			if ds == "" {
				var req struct {
					Name string `json:"name"`
				}
				_ = json.NewDecoder(r.Body).Decode(&req)
				ds = strings.TrimSpace(req.Name)
			}
			if err := nasManager.DestroyZfsDatasetDirect(ds); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"message": fmt.Sprintf("Destroyed ZFS dataset %s", ds),
			})
		})
		handleCloudSync := func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				TaskName string `json:"taskName"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			output, err := nasManager.RunCloudSyncTask(req.TaskName)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"output":  output,
			})
		}
		mux.HandleFunc("/v1/nas/cloudsync", handleCloudSync)
		mux.HandleFunc("/v1/nas/cloud-sync", handleCloudSync)
		handleDdnsStatus := func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.Method == http.MethodPost {
				_ = json.NewEncoder(w).Encode(agentServer.ddnsManager.TriggerSyncNow())
				return
			}
			_ = json.NewEncoder(w).Encode(agentServer.ddnsManager.GetStatus())
		}
		mux.HandleFunc("/v1/ddns/status", handleDdnsStatus)
		mux.HandleFunc("/v1/ddns/sync", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(agentServer.ddnsManager.TriggerSyncNow())
		})
		mux.HandleFunc("/v1/acme/status", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if agentServer.acmeManager == nil {
				_ = json.NewEncoder(w).Encode(map[string]any{"enabled": false, "certificates": []any{}})
				return
			}
			if r.Method == http.MethodPost {
				_ = json.NewEncoder(w).Encode(agentServer.acmeManager.TriggerRenewNow())
				return
			}
			_ = json.NewEncoder(w).Encode(agentServer.acmeManager.Status())
		})
		mux.HandleFunc("/v1/k3s/status", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(k3sManager.GetStatus())
		})
		mux.HandleFunc("/v1/k3s/etcd-snapshots", func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				var req struct {
					Action string `json:"action"` // "save" or "restore"
					Name   string `json:"name"`
				}
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				switch strings.ToLower(strings.TrimSpace(req.Action)) {
				case "save", "":
					saved, err := k3sManager.SaveEtcdSnapshot(req.Name)
					if err != nil {
						http.Error(w, err.Error(), http.StatusBadRequest)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{
						"success":   true,
						"snapshot":  saved,
						"snapshots": k3sManager.ListEtcdSnapshots(),
					})
				case "restore":
					if err := k3sManager.RestoreEtcdSnapshot(req.Name); err != nil {
						http.Error(w, err.Error(), http.StatusBadRequest)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{
						"success": true,
						"message": fmt.Sprintf("Restored K3s embedded etcd from %s", req.Name),
					})
				default:
					http.Error(w, "unknown action: expected save or restore", http.StatusBadRequest)
				}
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"snapshots": k3sManager.ListEtcdSnapshots(),
			})
		})
		mux.HandleFunc("/v1/k3s/nodes/scheduling", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.Method != http.MethodPost {
				w.WriteHeader(http.StatusMethodNotAllowed)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": false,
					"error":   "Method not allowed: expected POST",
				})
				return
			}
			var req engine.K3sNodeUpdateRequest
			dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024))
			if err := dec.Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": false,
					"error":   fmt.Sprintf("Invalid JSON request body: %v", err),
				})
				return
			}
			node, err := k3sManager.UpdateNodeScheduling(req)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": false,
					"error":   err.Error(),
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"message": fmt.Sprintf("Updated scheduling roles and taints on node %s", req.NodeName),
				"node":    node,
			})
		})
		mux.HandleFunc("/v1/ha/sync-trust", func(w http.ResponseWriter, r *http.Request) {
			if !requirePluginEnabled(w, "high-availability") {
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if haEngine == nil {
				_ = json.NewEncoder(w).Encode(map[string]any{"pkiEnrolled": false})
				return
			}
			_ = json.NewEncoder(w).Encode(haEngine.SyncTrustStatus())
		})
		mux.HandleFunc("/v1/k3s/join", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				PeerIp    string `json:"peerIp"`
				SyncPort  int    `json:"syncPort"`
				AuthToken string `json:"authToken"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if err := k3sManager.TriggerAutoJoin(req.PeerIp, req.SyncPort, req.AuthToken); err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"message": fmt.Sprintf("Auto-joined K3s cluster at %s", net.JoinHostPort(req.PeerIp, "6443")),
			})
		})
		registerK3sPairingRoutes(mux, k3sManager)
		registerFleetPairingAndUkiRoutes(mux, fleetPairMgr, ukiStudioMgr, taskManager, requirePluginEnabled)
		mux.HandleFunc("/v1/k3s/pulse", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.Method != http.MethodGet {
				w.WriteHeader(http.StatusMethodNotAllowed)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "Method not allowed: expected GET"})
				return
			}
			pulse, err := k3sManager.GetClusterPulse(r.Context())
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				_ = json.NewEncoder(w).Encode(map[string]any{"available": false, "error": err.Error()})
				return
			}
			_ = json.NewEncoder(w).Encode(pulse)
		})
		mux.HandleFunc("/v1/k3s/api-resources", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.Method != http.MethodGet {
				w.WriteHeader(http.StatusMethodNotAllowed)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "Method not allowed: expected GET"})
				return
			}
			resources, err := k3sManager.ListAPIResources(r.Context())
			if err != nil {
				w.WriteHeader(http.StatusBadGateway)
				_ = json.NewEncoder(w).Encode(map[string]any{"resources": []engine.K3sAPIResource{}, "error": err.Error()})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"resources": resources})
		})
		mux.HandleFunc("/v1/k3s/namespaces", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.Method != http.MethodGet {
				w.WriteHeader(http.StatusMethodNotAllowed)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "Method not allowed: expected GET"})
				return
			}
			namespaces, err := k3sManager.ListNamespaces(r.Context())
			if err != nil {
				w.WriteHeader(http.StatusBadGateway)
				_ = json.NewEncoder(w).Encode(map[string]any{"namespaces": []engine.K3sNamespaceSummary{}, "error": err.Error()})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"namespaces": namespaces})
		})
		mux.HandleFunc("/v1/k3s/resources", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.Method != http.MethodGet {
				w.WriteHeader(http.StatusMethodNotAllowed)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "Method not allowed: expected GET"})
				return
			}
			q := r.URL.Query()
			res, err := k3sManager.ListResources(r.Context(), q.Get("resource"), q.Get("namespace"), q.Get("labelSelector"))
			if err != nil {
				statusCode := http.StatusBadRequest
				if res != nil && res.Error != "" {
					statusCode = http.StatusBadGateway
				}
				w.WriteHeader(statusCode)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"resource":  q.Get("resource"),
					"namespace": q.Get("namespace"),
					"items":     []engine.K3sResourceItem{},
					"count":     0,
					"error":     err.Error(),
				})
				return
			}
			_ = json.NewEncoder(w).Encode(res)
		})
		mux.HandleFunc("/v1/k3s/resource/inspect", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.Method != http.MethodGet {
				w.WriteHeader(http.StatusMethodNotAllowed)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "Method not allowed: expected GET"})
				return
			}
			q := r.URL.Query()
			decode := q.Get("decode") == "true" || q.Get("decode") == "1"
			res, err := k3sManager.InspectResource(r.Context(), q.Get("resource"), q.Get("namespace"), q.Get("name"), decode)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
				return
			}
			_ = json.NewEncoder(w).Encode(res)
		})
		mux.HandleFunc("/v1/k3s/logs", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.Method != http.MethodGet {
				w.WriteHeader(http.StatusMethodNotAllowed)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "Method not allowed: expected GET"})
				return
			}
			q := r.URL.Query()
			tail, _ := strconv.Atoi(q.Get("tail"))
			since, _ := strconv.Atoi(q.Get("sinceSeconds"))
			logsResp, err := k3sManager.GetPodLogs(r.Context(), engine.K3sLogsRequest{
				Namespace:    q.Get("namespace"),
				Name:         q.Get("name"),
				Resource:     q.Get("resource"),
				Container:    q.Get("container"),
				Tail:         tail,
				Previous:     q.Get("previous") == "true" || q.Get("previous") == "1",
				Timestamps:   q.Get("timestamps") == "true" || q.Get("timestamps") == "1",
				SinceSeconds: since,
			})
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
				return
			}
			_ = json.NewEncoder(w).Encode(logsResp)
		})
		mux.HandleFunc("/v1/k3s/logs/stream", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			k3sManager.StreamPodLogsSSE(w, r)
		})
		mux.HandleFunc("/v1/k3s/action", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.Method != http.MethodPost {
				w.WriteHeader(http.StatusMethodNotAllowed)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": "Method not allowed: expected POST"})
				return
			}
			var req engine.K3sActionRequest
			dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2*1024*1024))
			if err := dec.Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": fmt.Sprintf("Invalid JSON request body: %v", err)})
				return
			}
			resp, err := k3sManager.ExecuteK3sAction(r.Context(), req)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": err.Error()})
				return
			}
			if !resp.Success {
				w.WriteHeader(http.StatusBadGateway)
			}
			_ = json.NewEncoder(w).Encode(resp)
		})

		// Virt / Hypervisor APIs
		mux.HandleFunc("/v1/virt/vms", func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				var req struct {
					Action string                 `json:"action"` // "start", "stop", "reset", "pause", "resume", "register"
					VMID   int                    `json:"vmid"`
					Force  bool                   `json:"force"`
					Spec   *engine.CompiledVmSpec `json:"spec,omitempty"`
				}
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				if req.Action == "register" && req.Spec != nil {
					// A-M26: surface a rejected spec instead of reporting
					// success for a register that stored nothing.
					if err := virtManager.RegisterVMSpec(*req.Spec); err != nil {
						http.Error(w, err.Error(), http.StatusBadRequest)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
					return
				}
				if req.Action == "unregister" {
					virtManager.UnregisterVMSpec(req.VMID)
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
					return
				}
				user := "root@axonwall"
				switch req.Action {
				case "start":
					upid, err := virtManager.StartVM(req.VMID, user)
					if err != nil {
						httpErrorInternal(w, r, err)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "upid": upid})
				case "stop":
					upid, err := virtManager.StopVM(req.VMID, req.Force, user)
					if err != nil {
						httpErrorInternal(w, r, err)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "upid": upid})
				case "reset":
					if err := virtManager.ResetVM(req.VMID); err != nil {
						httpErrorInternal(w, r, err)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
				case "pause":
					if err := virtManager.PauseVM(req.VMID); err != nil {
						httpErrorInternal(w, r, err)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
				case "resume":
					if err := virtManager.ResumeVM(req.VMID); err != nil {
						httpErrorInternal(w, r, err)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
				default:
					http.Error(w, "Unknown VM action: "+req.Action, http.StatusBadRequest)
				}
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"vms": virtManager.ListVMs(),
			})
		})

		mux.HandleFunc("/v1/virt/containers", func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				var req struct {
					Action string                 `json:"action"` // "start", "stop", "register"
					CTID   int                    `json:"ctid"`
					Force  bool                   `json:"force"`
					Spec   *engine.CompiledCtSpec `json:"spec,omitempty"`
				}
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				if req.Action == "register" && req.Spec != nil {
					if err := virtManager.RegisterCTSpecValidated(*req.Spec); err != nil {
						http.Error(w, err.Error(), http.StatusBadRequest)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
					return
				}
				user := "root@axonwall"
				switch req.Action {
				case "start":
					upid, err := virtManager.StartContainer(req.CTID, user)
					if err != nil {
						httpErrorInternal(w, r, err)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "upid": upid})
				case "stop":
					upid, err := virtManager.StopContainer(req.CTID, req.Force, user)
					if err != nil {
						httpErrorInternal(w, r, err)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "upid": upid})
				default:
					http.Error(w, "Unknown container action: "+req.Action, http.StatusBadRequest)
				}
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"containers": virtManager.ListContainers(),
			})
		})

		mux.HandleFunc("/v1/virt/pci", func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				var req struct {
					Action string `json:"action"` // "bind", "unbind", "sriov"
					BDF    string `json:"bdf"`
					NumVfs int    `json:"numVfs"`
				}
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				switch req.Action {
				case "bind":
					if err := vfioManager.BindVfio(req.BDF); err != nil {
						httpErrorInternal(w, r, err)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
				case "unbind":
					if err := vfioManager.UnbindVfio(req.BDF); err != nil {
						httpErrorInternal(w, r, err)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
				case "sriov":
					if err := vfioManager.ConfigureSriov(req.BDF, req.NumVfs); err != nil {
						httpErrorInternal(w, r, err)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
				default:
					http.Error(w, "Unknown PCI action: "+req.Action, http.StatusBadRequest)
				}
				return
			}
			devices, err := vfioManager.DiscoverPciDevices()
			if err != nil {
				httpErrorInternal(w, r, err)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"devices": devices})
		})

		mux.HandleFunc("/v1/virt/isos", func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				var req struct {
					URL      string `json:"url"`
					Filename string `json:"filename"`
					Pool     string `json:"pool"`
					Sha256   string `json:"sha256"`
				}
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				user := "root@axonwall"
				upid, err := virtManager.DownloadISO(req.URL, req.Filename, req.Pool, req.Sha256, user)
				if err != nil {
					httpErrorInternal(w, r, err)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "upid": upid})
				return
			}
			if r.Method == http.MethodDelete {
				pool := r.URL.Query().Get("pool")
				filename := r.URL.Query().Get("filename")
				if filename == "" {
					var req struct {
						Pool     string `json:"pool"`
						Filename string `json:"filename"`
					}
					_ = json.NewDecoder(r.Body).Decode(&req)
					if pool == "" {
						pool = req.Pool
					}
					filename = req.Filename
				}
				if err := virtManager.DeleteISO(pool, filename); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
				return
			}
			pool := r.URL.Query().Get("pool")
			isos := virtManager.ListISOs(pool)
			w.Header().Set("Content-Type", "application/json")
			if isos == nil {
				_ = json.NewEncoder(w).Encode(map[string]any{"isos": []any{}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"isos": isos,
			})
		})

		mux.HandleFunc("/v1/virt/backups", func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				var req struct {
					Action      string `json:"action"` // "", "run", "restore", "prune"
					ArchiveName string `json:"archiveName"`
					KeepLast    int    `json:"keepLast"`
					TargetType  string `json:"targetType"` // "vm" or "lxc"
					TargetID    int    `json:"targetId"`
					Pool        string `json:"pool"`
					DestType    string `json:"destType"`
				}
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				user := "root@axonwall"
				switch strings.ToLower(strings.TrimSpace(req.Action)) {
				case "restore":
					upid, err := virtManager.RestoreBackup(req.ArchiveName, req.TargetType, req.TargetID, req.Pool, user)
					if err != nil {
						http.Error(w, err.Error(), http.StatusBadRequest)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "upid": upid})
				case "prune":
					deleted, err := virtManager.PruneBackupsGFS(req.Pool, req.KeepLast)
					if err != nil {
						http.Error(w, err.Error(), http.StatusBadRequest)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "deleted": deleted})
				default:
					upid, err := virtManager.RunBackup(req.TargetType, req.TargetID, req.Pool, req.DestType, user)
					if err != nil {
						httpErrorInternal(w, r, err)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "upid": upid})
				}
				return
			}
			pool := r.URL.Query().Get("pool")
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"backups": virtManager.ListBackups(pool),
			})
		})

		mux.HandleFunc("/v1/virt/backup-schedules", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.Method {
			case http.MethodGet:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"schedules": virtManager.ListBackupSchedules(),
				})
			case http.MethodPost:
				var sched engine.VirtBackupSchedule
				if err := json.NewDecoder(r.Body).Decode(&sched); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				saved, err := virtManager.UpsertBackupSchedule(sched)
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "schedule": saved})
			case http.MethodDelete:
				id := strings.TrimSpace(r.URL.Query().Get("id"))
				if id == "" {
					var req struct {
						ID string `json:"id"`
					}
					_ = json.NewDecoder(r.Body).Decode(&req)
					id = strings.TrimSpace(req.ID)
				}
				if err := virtManager.DeleteBackupSchedule(id); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
			default:
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			}
		})

		mux.HandleFunc("/v1/virt/import/proxmox", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req engine.ProxmoxImportRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			res, err := virtManager.ImportProxmoxVM(req, "root@axonwall")
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(res)
		})

		mux.HandleFunc("/v1/virt/qga", func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				var req struct {
					VMID   int    `json:"vmid"`
					Action string `json:"action"` // "freeze" or "thaw"
				}
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				var err error
				switch strings.ToLower(strings.TrimSpace(req.Action)) {
				case "freeze":
					err = virtManager.QgaFsFreeze(req.VMID)
				case "thaw":
					err = virtManager.QgaFsThaw(req.VMID)
				default:
					http.Error(w, "unknown QGA action: expected freeze or thaw", http.StatusBadRequest)
					return
				}
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadGateway)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
				return
			}
			vmid, _ := strconv.Atoi(r.URL.Query().Get("vmid"))
			ifaces, err := virtManager.QueryQgaInterfaces(vmid)
			if err != nil {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"available": false, "error": err.Error(), "interfaces": []any{}})
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"available": true, "interfaces": ifaces})
		})

		mux.HandleFunc("/v1/virt/snapshots", func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				var req struct {
					Action     string `json:"action"` // "create" or "rollback"
					TargetType string `json:"targetType"`
					TargetID   int    `json:"targetId"`
					Label      string `json:"label"`
				}
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				switch strings.ToLower(strings.TrimSpace(req.Action)) {
				case "rollback":
					if err := virtManager.RollbackWorkloadSnapshot(req.TargetType, req.TargetID, req.Label); err != nil {
						http.Error(w, err.Error(), http.StatusBadRequest)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "rolledBackTo": req.Label})
				default:
					snaps, err := virtManager.CreateWorkloadSnapshot(req.TargetType, req.TargetID, req.Label)
					if err != nil {
						http.Error(w, err.Error(), http.StatusBadRequest)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "snapshots": snaps})
				}
				return
			}
			tType := r.URL.Query().Get("targetType")
			if tType == "" {
				tType = "vm"
			}
			tID, _ := strconv.Atoi(r.URL.Query().Get("targetId"))
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"snapshots": virtManager.ListWorkloadSnapshots(tType, tID),
			})
		})

		mux.HandleFunc("/v1/virt/clone", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				SourceVMID int    `json:"sourceVmid"`
				NewVMID    int    `json:"newVmid"`
				NewName    string `json:"newName"`
				Linked     bool   `json:"linked"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			spec, err := virtManager.CloneVM(req.SourceVMID, req.NewVMID, req.NewName, req.Linked)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "vm": spec})
		})

		mux.HandleFunc("/v1/virt/migrate", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				VMID         int    `json:"vmid"`
				TargetPeerIP string `json:"targetPeerIp"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			upid, err := virtManager.LiveMigrateVM(req.VMID, req.TargetPeerIP, "root@axonwall")
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "upid": upid})
		})

		mux.HandleFunc("/v1/virt/migrate-runtime", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				VMID          int    `json:"vmid"`
				TargetRuntime string `json:"targetRuntime"`
				Restart       *bool  `json:"restart,omitempty"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			restart := true
			if req.Restart != nil {
				restart = *req.Restart
			}
			res, err := virtManager.MigrateVMRuntime(req.VMID, req.TargetRuntime, restart, "root@axonwall")
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(res)
		})

		mux.HandleFunc("/v1/virt/libvirt-xml", func(w http.ResponseWriter, r *http.Request) {
			vmid, _ := strconv.Atoi(r.URL.Query().Get("vmid"))
			if vmid <= 0 {
				var all []map[string]any
				for _, vm := range virtManager.ListVMs() {
					xmlStr, _ := virtManager.ExportLibvirtXML(vm.VMID)
					all = append(all, map[string]any{
						"vmid":       vm.VMID,
						"name":       vm.Name,
						"libvirtXml": xmlStr,
					})
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"domains": all})
				return
			}
			xmlStr, err := virtManager.ExportLibvirtXML(vmid)
			if err != nil {
				http.Error(w, err.Error(), http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"vmid": vmid, "libvirtXml": xmlStr})
		})

		mux.HandleFunc("/v1/virt/console/ws", consoleProxy.ServeHTTP)

		mux.HandleFunc("/v1/tasks", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tasks": taskManager.ListTasks(50),
			})
		})

		mux.HandleFunc("/v1/tasks/log", taskManager.HandleStreamTaskLogSSE)

		// Mail gateway status (slice 3.5)
		mux.HandleFunc("/v1/mail-gateway/status", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(mailGatewayManager.GetStatus())
		})

		// FreeIPA status + break-glass (slice 4.7). Reveal is
		// admin-gated by the console action; the daemon never logs
		// the credential. Runtime spike-gated (D18).
		mux.HandleFunc("/v1/freeipa/status", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(freeIpaManager.GetStatus(r.Context()))
		})
		mux.HandleFunc("/v1/freeipa/break-glass", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			creds, err := freeIpaManager.GetBreakGlassCredentials(r.URL.Query().Get("reveal") == "true")
			if err != nil {
				httpErrorInternal(w, r, err)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(creds)
		})

		// FreeIPA migration state machine (slice 4.10). Transitions
		// are admin-gated by the console action; migrate-ds
		// execution is spike-gated on the 0B proof.
		mux.HandleFunc("/v1/freeipa/migration", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.Method == http.MethodGet {
				_ = json.NewEncoder(w).Encode(freeIpaManager.MigrationStatus())
				return
			}
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				Action   string `json:"action"`
				Username string `json:"username"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, "invalid migration request", http.StatusBadRequest)
				return
			}
			status, err := freeIpaManager.MigrationTransition(req.Action, req.Username)
			if err != nil {
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error(), "status": status})
				return
			}
			_ = json.NewEncoder(w).Encode(status)
		})

		// DNS authority (BIND9) status
		mux.HandleFunc("/v1/dns-authority/status", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(dnsAuthorityManager.GetStatus(r.Context()))
		})

		// mkcert quick certs (slices 1.9-1.10). Admin authorisation
		// is enforced by the console action; the daemon enforces
		// purpose + SAN policy for every caller.
		mux.HandleFunc("/v1/quickcerts/status", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(quickCertsManager.GetStatus())
		})
		mux.HandleFunc("/v1/quickcerts/root-ca", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			pem, err := quickCertsManager.RootCertPEM()
			if err != nil {
				httpErrorInternal(w, r, err)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"rootCaPem": pem})
		})
		mux.HandleFunc("/v1/quickcerts/mint", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req engine.QuickCertsMintRequest
			if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
				http.Error(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
				return
			}
			res, err := quickCertsManager.Mint(req)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(res)
		})
		mux.HandleFunc("/v1/quickcerts/rotate", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			if err := quickCertsManager.RotateRoot(); err != nil {
				httpErrorInternal(w, r, err)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(quickCertsManager.GetStatus())
		})

		// NetBox DCIM & IPAM APIs
		mux.HandleFunc("/v1/netbox/status", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(netboxManager.GetStatus(r.Context()))
		})

		mux.HandleFunc("/v1/netbox/sync", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req engine.NetBoxSyncRequest
			if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
				http.Error(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
				return
			}
			res, err := netboxManager.SyncInventory(r.Context(), &req)
			if err != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadGateway)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": false,
					"error":   err.Error(),
					"result":  res,
				})
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(res)
		})

		mux.HandleFunc("/v1/netbox/credentials", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			reveal := r.URL.Query().Get("reveal") == "true"
			creds, err := netboxManager.GetBootstrapCredentials(reveal)
			if err != nil {
				httpErrorInternal(w, r, err)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(creds)
		})

		mux.HandleFunc("/v1/netbox/export", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(netboxManager.ExportInventory(r.Context(), r.URL.Query().Get("endpoint")))
		})

		mux.HandleFunc("/v1/netbox/cables-sync", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req engine.NetBoxCablesSyncRequest
			if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
				http.Error(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
				return
			}
			res, err := netboxManager.UpsertCablesAndDevices(r.Context(), &req)
			if err != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadGateway)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": err.Error(), "result": res})
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(res)
		})

		// LibreNMS SNMP, LLDP & Alerting APIs
		mux.HandleFunc("/v1/librenms/status", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(librenmsManager.GetStatus(r.Context()))
		})

		mux.HandleFunc("/v1/librenms/sync", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req engine.LibreNMSSyncRequest
			if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
				http.Error(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
				return
			}
			res, err := librenmsManager.SyncDevices(r.Context(), &req)
			if err != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadGateway)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": err.Error(), "result": res})
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(res)
		})

		mux.HandleFunc("/v1/librenms/credentials", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			reveal := r.URL.Query().Get("reveal") == "true"
			creds, err := librenmsManager.GetBootstrapCredentials(reveal)
			if err != nil {
				httpErrorInternal(w, r, err)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(creds)
		})

		mux.HandleFunc("/v1/librenms/topology", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(librenmsManager.GetTopologySnapshot(r.Context(), r.URL.Query().Get("endpoint")))
		})

		mux.HandleFunc("/v1/librenms/netbox-sync", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req engine.LibreNMSNetBoxSyncRequest
			if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
				http.Error(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
				return
			}
			res, err := librenmsManager.SyncWithNetBox(r.Context(), &req)
			if err != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadGateway)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": err.Error(), "result": res})
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(res)
		})

		mux.HandleFunc("/v1/librenms/webhook", func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodGet:
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"alerts": librenmsManager.ListWebhookAlerts()})
			case http.MethodPost:
				secret := strings.TrimSpace(r.Header.Get("X-Axonwall-Webhook-Secret"))
				if secret == "" {
					authz := strings.TrimSpace(r.Header.Get("Authorization"))
					if strings.HasPrefix(strings.ToLower(authz), "bearer ") {
						secret = strings.TrimSpace(authz[7:])
					}
				}
				bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
				if err != nil {
					http.Error(w, fmt.Sprintf("failed reading body: %v", err), http.StatusBadRequest)
					return
				}
				alert, recErr := librenmsManager.RecordWebhookAlert(secret, bodyBytes)
				if recErr != nil {
					code := http.StatusBadRequest
					if strings.Contains(recErr.Error(), "unauthorized") {
						code = http.StatusUnauthorized
					}
					http.Error(w, recErr.Error(), code)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "alert": alert})
			default:
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			}
		})

		// Topology Studio Fabric, Multi-Host Probe & Phased Apply APIs
		mux.HandleFunc("/v1/topology/probe", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(topologyManager.ProbeLocal(r.Context()))
		})

		mux.HandleFunc("/v1/topology/fabric", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(topologyManager.ProbeFabric(r.Context()))
		})

		mux.HandleFunc("/v1/topology/apply", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req engine.TopologyApplyRequest
			if err := json.NewDecoder(io.LimitReader(r.Body, 8<<20)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
				http.Error(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
				return
			}
			res, err := topologyManager.ApplyFabricPlan(r.Context(), &req, nil)
			if err != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadGateway)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": err.Error(), "result": res})
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(res)
		})

		// NetFlow / IPFIX / sFlow Collector & Analytics APIs
		mux.HandleFunc("/v1/netflow/status", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(netflowManager.GetStatus())
		})

		mux.HandleFunc("/v1/netflow/query", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req engine.FlowQueryRequest
			if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
				http.Error(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(netflowManager.QueryFlows(req))
		})

		mux.HandleFunc("/v1/netflow/stream", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			netflowManager.StreamSSE(w, r)
		})

		mux.HandleFunc("/v1/netflow/exporters", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"timestamp": time.Now().UTC().Format(time.RFC3339),
				"exporters": netflowManager.GetExporters(),
			})
		})

		mux.HandleFunc("/v1/netflow/templates", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"timestamp": time.Now().UTC().Format(time.RFC3339),
				"templates": netflowManager.GetTemplates(),
			})
		})

		mux.HandleFunc("/v1/netflow/alerts", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"timestamp": time.Now().UTC().Format(time.RFC3339),
				"alerts":    netflowManager.ListAlerts(),
			})
		})

		mux.HandleFunc("/v1/netflow/alerts/ack", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				ID string `json:"id"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
				http.Error(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
				return
			}
			ok := netflowManager.AckAlert(req.ID)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"success": ok})
		})

		mux.HandleFunc("/v1/netflow/test-inject", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				Protocol string `json:"protocol"`
				Count    int    `json:"count"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
				http.Error(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
				return
			}
			n, err := netflowManager.InjectTestBurst(req.Protocol, req.Count)
			if err != nil {
				httpErrorInternal(w, r, err)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "injected": n})
		})

		mux.HandleFunc("/v1/netflow/metrics", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
			netflowManager.WritePrometheusMetrics(w)
		})

		mux.HandleFunc("/v1/netflow/reports", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			q := r.URL.Query()
			days, _ := strconv.Atoi(q.Get("rangeDays"))
			if days <= 0 {
				days = 7
			}
			req := engine.NetFlowReportRequest{
				RangeDays: days,
				GroupBy:   q.Get("groupBy"),
				Format:    q.Get("format"),
			}
			if req.Format == "" {
				req.Format = "json"
			}
			rep := netflowManager.GetReport(req)
			if q.Get("raw") == "1" && (req.Format == "csv" || req.Format == "markdown") {
				if req.Format == "csv" {
					w.Header().Set("Content-Type", "text/csv; charset=utf-8")
				} else {
					w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
				}
				_, _ = w.Write([]byte(rep.Rendered))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(rep)
		})

		mux.HandleFunc("/v1/netflow/reports/generate", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req engine.NetFlowReportRequest
			if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
				http.Error(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
				return
			}
			rep, savedPath, err := netflowManager.GenerateAndSaveReport(req)
			if err != nil {
				httpErrorInternal(w, r, err)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "savedPath": savedPath, "report": rep})
		})

		mux.HandleFunc("/v1/netflow/baselines", func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodGet:
				limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
				entries := netflowManager.GetBaselines(limit)
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"timestamp": time.Now().UTC().Format(time.RFC3339),
					"count":     len(entries),
					"entries":   entries,
				})
			case http.MethodDelete:
				if err := netflowManager.ResetBaselines(); err != nil {
					httpErrorInternal(w, r, err)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
			default:
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			}
		})

		mux.HandleFunc("/v1/netflow/geoip/update", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			err := netflowManager.TriggerGeoIPUpdate(r.Context())
			w.Header().Set("Content-Type", "application/json")
			if err != nil {
				w.WriteHeader(http.StatusBadGateway)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": err.Error()})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "status": netflowManager.GetStatus()})
		})

		mux.HandleFunc("/v1/observability/status", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(observabilityManager.GetStatus())
		})

		mux.HandleFunc("/v1/observability/metrics", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
			observabilityManager.WritePrometheusMetrics(w)
		})

		mux.HandleFunc("/v1/observability/mitigate", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req engine.RemoteMitigateRequest
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "accepted": false, "error": err.Error()})
				return
			}
			resp, err := observabilityManager.HandleRemoteMitigate(req)
			w.Header().Set("Content-Type", "application/json")
			if err != nil {
				code := http.StatusForbidden
				if strings.Contains(err.Error(), "invalid targetIp") {
					code = http.StatusBadRequest
				}
				w.WriteHeader(code)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "accepted": false, "error": err.Error()})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success":  true,
				"accepted": resp.Accepted,
				"targetIp": resp.TargetIP,
				"ttlSec":   resp.TTLSec,
				"message":  resp.Message,
			})
		})

		mux.HandleFunc("/v1/netflow/metadata-sync", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req engine.RemoteNodeMetadataPayload
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&req); err != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": err.Error()})
				return
			}
			if strings.TrimSpace(req.ExporterIP) == "" {
				if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
					parts := strings.Split(xff, ",")
					req.ExporterIP = strings.TrimSpace(parts[0])
				}
			}
			netflowManager.ApplyRemoteNodeMetadata(req)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "nodeId": req.NodeID})
		})

		mux.HandleFunc("/v1/netflow/ingest-batch", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				NodeID     string              `json:"nodeId"`
				Hostname   string              `json:"hostname"`
				ExporterIP string              `json:"exporterIp"`
				Flows      []engine.FlowRecord `json:"flows"`
			}
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<20)).Decode(&req); err != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": err.Error()})
				return
			}
			ingested := netflowManager.IngestExternalBatch(req.NodeID, req.Hostname, req.ExporterIP, req.Flows)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "ingested": ingested})
		})

		mux.HandleFunc("/v1/netflow/nodes", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"nodes": netflowManager.ListNodes()})
		})

		mux.HandleFunc("/v1/topology/sync/netbox", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				Action          string                          `json:"action"` // "preview" | "push" | "pull"
				DryRun          bool                            `json:"dryRun"`
				OverwriteLabels bool                            `json:"overwriteLabels,omitempty"`
				Devices         []engine.NetBoxUpsertDeviceSpec `json:"devices,omitempty"`
				Cables          []engine.NetBoxUpsertCableSpec  `json:"cables,omitempty"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
				http.Error(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if strings.EqualFold(req.Action, "pull") {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success":   true,
					"action":    "pull",
					"inventory": netboxManager.ExportInventory(r.Context()),
				})
				return
			}
			dry := req.DryRun || strings.EqualFold(req.Action, "preview") || req.Action == ""
			res, err := netboxManager.UpsertCablesAndDevices(r.Context(), &engine.NetBoxCablesSyncRequest{
				DryRun:          dry,
				Devices:         req.Devices,
				Cables:          req.Cables,
				OverwriteLabels: req.OverwriteLabels,
			})
			if err != nil {
				w.WriteHeader(http.StatusBadGateway)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": err.Error(), "result": res})
				return
			}
			_ = json.NewEncoder(w).Encode(res)
		})

		mux.HandleFunc("/v1/topology/multidc/netbox", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			type pushTarget struct {
				SourceID string                          `json:"sourceId"`
				Devices  []engine.NetBoxUpsertDeviceSpec `json:"devices,omitempty"`
				Cables   []engine.NetBoxUpsertCableSpec  `json:"cables,omitempty"`
			}
			var req struct {
				Action          string                              `json:"action"` // "pull-all" | "pull" | "test" | "preview" | "push"
				SourceID        string                              `json:"sourceId,omitempty"`
				Source          *engine.TopologyNetBoxSourcePayload `json:"source,omitempty"`
				DryRun          bool                                `json:"dryRun,omitempty"`
				OverwriteLabels bool                                `json:"overwriteLabels,omitempty"`
				Devices         []engine.NetBoxUpsertDeviceSpec     `json:"devices,omitempty"`
				Cables          []engine.NetBoxUpsertCableSpec      `json:"cables,omitempty"`
				Targets         []pushTarget                        `json:"targets,omitempty"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 8<<20)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
				http.Error(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			sources, tokens := topologyManager.ListNetBoxSourcesWithTokens()
			findSource := func(id string) (engine.TopologyNetBoxSourcePayload, bool) {
				for _, s := range sources {
					if s.ID == id {
						return s, true
					}
				}
				return engine.TopologyNetBoxSourcePayload{}, false
			}

			action := strings.ToLower(strings.TrimSpace(req.Action))
			if action == "" {
				action = "pull-all"
			}

			switch action {
			case "pull-all":
				if len(sources) == 0 {
					sources = []engine.TopologyNetBoxSourcePayload{{
						ID:         "local",
						Name:       "Local NetBox",
						Datacenter: "LocalDC",
						Color:      "#38bdf8",
						IsLocal:    true,
						Enabled:    true,
					}}
				}
				snap := netboxManager.ExportMultiDcInventories(r.Context(), sources, tokens, topologyManager.BuildNetBoxSourceHTTPClient)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success":  true,
					"action":   "pull-all",
					"snapshot": snap,
				})
				return
			case "pull":
				src, ok := findSource(req.SourceID)
				if !ok {
					w.WriteHeader(http.StatusNotFound)
					_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": fmt.Sprintf("unknown netbox source %q", req.SourceID)})
					return
				}
				snap := netboxManager.ExportMultiDcInventories(r.Context(), []engine.TopologyNetBoxSourcePayload{src}, tokens, topologyManager.BuildNetBoxSourceHTTPClient)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success":  true,
					"action":   "pull",
					"snapshot": snap,
				})
				return
			case "test":
				var src engine.TopologyNetBoxSourcePayload
				var tok string
				if req.Source != nil {
					src = *req.Source
					tok = strings.TrimSpace(src.APIToken)
					if tok == "" || tok == "********" {
						tok = tokens[src.ID]
					}
				} else {
					var ok bool
					src, ok = findSource(req.SourceID)
					if !ok {
						w.WriteHeader(http.StatusNotFound)
						_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": fmt.Sprintf("unknown netbox source %q", req.SourceID)})
						return
					}
					tok = tokens[src.ID]
				}
				testTokens := map[string]string{src.ID: tok}
				snap := netboxManager.ExportMultiDcInventories(r.Context(), []engine.TopologyNetBoxSourcePayload{src}, testTokens, topologyManager.BuildNetBoxSourceHTTPClient)
				ok := len(snap.Sources) > 0 && snap.Sources[0].Inventory != nil && snap.Sources[0].Inventory.Available
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success":  ok,
					"action":   "test",
					"snapshot": snap,
				})
				return
			case "preview", "push":
				dry := req.DryRun || action == "preview"
				targets := req.Targets
				if len(targets) == 0 && req.SourceID != "" {
					targets = []pushTarget{{SourceID: req.SourceID, Devices: req.Devices, Cables: req.Cables}}
				}
				results := make([]engine.MultiDcNetBoxPushResult, 0, len(targets))
				allOK := true
				for _, t := range targets {
					src, ok := findSource(t.SourceID)
					if !ok {
						allOK = false
						results = append(results, engine.MultiDcNetBoxPushResult{
							SourceID: t.SourceID,
							Error:    fmt.Sprintf("unknown netbox source %q", t.SourceID),
						})
						continue
					}
					var hc *http.Client
					var hcErr error
					if !src.IsLocal && strings.TrimSpace(src.APIURL) != "" {
						hc, hcErr = topologyManager.BuildNetBoxSourceHTTPClient(src)
					}
					if hcErr != nil {
						allOK = false
						results = append(results, engine.MultiDcNetBoxPushResult{
							SourceID:   src.ID,
							Name:       src.Name,
							Datacenter: src.Datacenter,
							Error:      hcErr.Error(),
						})
						continue
					}
					res, err := netboxManager.SyncMultiDcNetBoxSource(r.Context(), src, tokens[src.ID], hc, &engine.NetBoxCablesSyncRequest{
						DryRun:          dry,
						OverwriteLabels: req.OverwriteLabels,
						Devices:         t.Devices,
						Cables:          t.Cables,
					})
					entry := engine.MultiDcNetBoxPushResult{
						SourceID:   src.ID,
						Name:       src.Name,
						Datacenter: src.Datacenter,
						Result:     res,
					}
					if err != nil {
						allOK = false
						entry.Error = err.Error()
					}
					results = append(results, entry)
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": allOK,
					"action":  action,
					"dryRun":  dry,
					"results": results,
				})
				return
			default:
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": fmt.Sprintf("unsupported action %q", action)})
				return
			}
		})

		mux.HandleFunc("/v1/topology/sync/librenms", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				Action          string `json:"action"` // "preview" | "push" | "pull" | "enroll"
				DryRun          bool   `json:"dryRun"`
				OverwriteLabels bool   `json:"overwriteLabels,omitempty"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
				http.Error(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if strings.EqualFold(req.Action, "enroll") {
				res, err := librenmsManager.SyncDevices(r.Context(), &engine.LibreNMSSyncRequest{DryRun: req.DryRun})
				if err != nil {
					w.WriteHeader(http.StatusBadGateway)
					_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": err.Error(), "result": res})
					return
				}
				_ = json.NewEncoder(w).Encode(res)
				return
			}
			res, err := librenmsManager.SyncWithNetBox(r.Context(), &engine.LibreNMSNetBoxSyncRequest{
				Action:          req.Action,
				DryRun:          req.DryRun,
				OverwriteLabels: req.OverwriteLabels,
			})
			if err != nil {
				w.WriteHeader(http.StatusBadGateway)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": err.Error(), "result": res})
				return
			}
			_ = json.NewEncoder(w).Encode(res)
		})

		// Vigilante Cyber Defense / SOAR APIs
		mux.HandleFunc("/v1/vigilante/soar/block-ip", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				IP         string `json:"ip"`
				TimeoutSec int    `json:"timeoutSec"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
				return
			}
			if err := vigilanteManager.BlockIP(req.IP, req.TimeoutSec); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"message": fmt.Sprintf("Successfully quarantined and blocked IP %s", req.IP),
			})
		})

		mux.HandleFunc("/v1/vigilante/soar/unblock-ip", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				IP string `json:"ip"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
				return
			}
			if err := vigilanteManager.UnblockIP(req.IP); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"message": fmt.Sprintf("Successfully unblocked IP %s", req.IP),
			})
		})

		mux.HandleFunc("/v1/vigilante/soar/blocked-ips", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"blockedIPs": vigilanteManager.ListBlockedIPs(),
			})
		})

		mux.HandleFunc("/v1/vigilante/vault/provision", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				Pool    string `json:"pool"`
				Dataset string `json:"dataset"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
				return
			}
			if err := vigilanteManager.ProvisionEvidenceVault(req.Pool, req.Dataset); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"message": "Vigilante evidence vault provisioned successfully",
			})
		})

		mux.HandleFunc("/v1/vigilante/vault/snapshot", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				Pool       string `json:"pool"`
				Dataset    string `json:"dataset"`
				IncidentID string `json:"incidentId"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
				return
			}
			snap, err := vigilanteManager.CreateIncidentSnapshot(req.Pool, req.Dataset, req.IncidentID)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success":  true,
				"snapshot": snap,
			})
		})

		// C-D14: real listing of the @incident-<id> snapshots of the
		// evidence vault, from ZFS via the daemon. A daemon error is a
		// 400, never a silent empty list — an empty "snapshots" means
		// no incident snapshots exist.
		mux.HandleFunc("/v1/vigilante/vault/snapshots", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			pool := strings.TrimSpace(r.URL.Query().Get("pool"))
			dataset := strings.TrimSpace(r.URL.Query().Get("dataset"))
			snaps, err := vigilanteManager.ListIncidentSnapshots(pool, dataset)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"snapshots": snaps,
			})
		})

		// C-D14: real hash/immutability verification of one incident
		// snapshot — it must exist and be read-only.
		mux.HandleFunc("/v1/vigilante/vault/snapshots/verify", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				Snapshot string `json:"snapshot"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
				return
			}
			ver, err := vigilanteManager.VerifyIncidentSnapshot(req.Snapshot)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success":      true,
				"verification": ver,
			})
		})

		mux.HandleFunc("/v1/vigilante/telemetry/stream", vigilanteManager.StreamLiveTelemetry)

		mux.HandleFunc("/v1/vigilante/vigil-soc/sync", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			result, err := vigilSyncCoordinator.SyncNow(r.Context(), "manual-api")
			w.Header().Set("Content-Type", "application/json")
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": false,
					"message": err.Error(),
					"status":  vigilSyncCoordinator.GetStatus(),
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  result,
				"status":  vigilSyncCoordinator.GetStatus(),
			})
		})

		mux.HandleFunc("/v1/vigilante/vigil-soc/sync/status", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(vigilSyncCoordinator.GetStatus())
		})

		// Etckeeper /etc change tracking & configuration APIs
		mux.HandleFunc("/v1/system/etckeeper/status", func(w http.ResponseWriter, r *http.Request) {
			if !requirePluginEnabled(w, "etckeeper-audit") {
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(etckeeperManager.GetStatus())
		})

		mux.HandleFunc("/v1/system/etckeeper/init", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			if !requirePluginEnabled(w, "etckeeper-audit") {
				return
			}
			if err := etckeeperManager.Init(); err != nil {
				httpErrorInternal(w, r, err)
				return
			}
			_ = etckeeperManager.Commit("Initial /etc baseline commit via EluvixOS", "admin")
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"message": "Initialized etckeeper repository in /etc",
				"status":  etckeeperManager.GetStatus(),
			})
		})

		mux.HandleFunc("/v1/system/etckeeper/config", func(w http.ResponseWriter, r *http.Request) {
			if !requirePluginEnabled(w, "etckeeper-audit") {
				return
			}
			switch r.Method {
			case http.MethodGet:
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(etckeeperManager.GetConfig())
			case http.MethodPost, http.MethodPut:
				var req engine.EtckeeperConfig
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					http.Error(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
					return
				}
				updated, err := etckeeperManager.UpdateConfig(req)
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": true,
					"message": "Saved /etc/etckeeper/etckeeper.conf and updated ignore rules",
					"config":  updated,
				})
			default:
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			}
		})

		mux.HandleFunc("/v1/system/etckeeper/commit", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			if !requirePluginEnabled(w, "etckeeper-audit") {
				return
			}
			var req struct {
				Message string `json:"message"`
				Author  string `json:"author"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
				return
			}
			if err := etckeeperManager.Commit(req.Message, req.Author); err != nil {
				httpErrorInternal(w, r, err)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"message": "Committed /etc changes to etckeeper successfully",
			})
		})

		mux.HandleFunc("/v1/system/etckeeper/history", func(w http.ResponseWriter, r *http.Request) {
			if !requirePluginEnabled(w, "etckeeper-audit") {
				return
			}
			limit := 50
			if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
				if parsed, err := strconv.Atoi(rawLimit); err == nil && parsed > 0 && parsed <= 200 {
					limit = parsed
				}
			}
			pathFilter := strings.TrimSpace(r.URL.Query().Get("path"))
			history, err := etckeeperManager.GetHistoryFiltered(limit, pathFilter)
			if err != nil {
				httpErrorInternal(w, r, err)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"history": history,
			})
		})

		mux.HandleFunc("/v1/system/etckeeper/diff", func(w http.ResponseWriter, r *http.Request) {
			if !requirePluginEnabled(w, "etckeeper-audit") {
				return
			}
			commitHash := r.URL.Query().Get("commit")
			diff, err := etckeeperManager.GetDiff(commitHash)
			if err != nil {
				httpErrorInternal(w, r, err)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"diff": diff,
			})
		})

		// OpenLDAP Identity Directory & POSIX Group Management APIs
		writeDirError := func(w http.ResponseWriter, msg string, code int) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": false,
				"error":   msg,
				"message": msg,
			})
		}

		mux.HandleFunc("/v1/system/users", func(w http.ResponseWriter, r *http.Request) {
			ldapEnabled := directoryManager.IsDirectoryActive(pluginManager)
			switch r.Method {
			case http.MethodGet:
				var (
					users []engine.LocalUser
					err   error
				)
				if ldapEnabled {
					users, err = directoryManager.ListUsers()
				} else {
					users, err = userManager.ParsePasswd()
				}
				if err != nil {
					writeDirError(w, err.Error(), http.StatusInternalServerError)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"users": users})
			case http.MethodPost:
				var req engine.CreateUserRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					writeDirError(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
					return
				}
				if req.Password != "" && directoryManager != nil {
					if err := engine.ValidatePasswordWithPolicy(req.Password, directoryManager.GetPolicy()); err != nil {
						writeDirError(w, err.Error(), http.StatusBadRequest)
						return
					}
				}
				var err error
				if ldapEnabled {
					err = directoryManager.CreateUser(req)
				} else {
					err = userManager.CreateUser(req)
				}
				if err != nil {
					writeDirError(w, err.Error(), http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": true,
					"message": fmt.Sprintf("Created user %s successfully", req.Username),
				})
			default:
				writeDirError(w, "Method not allowed", http.StatusMethodNotAllowed)
			}
		})

		mux.HandleFunc("/v1/system/users/auth", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				writeDirError(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req engine.AuthUserRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeDirError(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
				return
			}
			var resp engine.AuthUserResponse
			if directoryManager.IsDirectoryActive(pluginManager) {
				resp = directoryManager.Authenticate(req)
			} else {
				resp = userManager.Authenticate(req)
			}
			w.Header().Set("Content-Type", "application/json")
			if !resp.Success {
				w.WriteHeader(http.StatusUnauthorized)
			}
			_ = json.NewEncoder(w).Encode(resp)
		})

		mux.HandleFunc("/v1/system/users/change-password", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				writeDirError(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				Username        string `json:"username"`
				CurrentPassword string `json:"currentPassword"`
				NewPassword     string `json:"newPassword"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 1024*1024)).Decode(&req); err != nil {
				writeDirError(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
				return
			}
			var chErr error
			if directoryManager.IsDirectoryActive(pluginManager) {
				chErr = directoryManager.ChangeOwnPassword(req.Username, req.CurrentPassword, req.NewPassword)
			} else {
				authResp := userManager.Authenticate(engine.AuthUserRequest{
					Username: req.Username,
					Password: req.CurrentPassword,
				})
				if !authResp.Success {
					chErr = fmt.Errorf("invalid credentials: %s", authResp.Message)
				} else {
					chErr = userManager.SetPassword(req.Username, req.NewPassword)
				}
			}
			if chErr != nil {
				status := http.StatusBadRequest
				msg := strings.ToLower(chErr.Error())
				if strings.Contains(msg, "invalid credentials") || strings.Contains(msg, "verification failed") || strings.Contains(msg, "locked") {
					status = http.StatusUnauthorized
				}
				writeDirError(w, chErr.Error(), status)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"message": "Password updated successfully",
			})
		})

		mux.HandleFunc("/v1/system/users/", func(w http.ResponseWriter, r *http.Request) {
			username := strings.TrimPrefix(r.URL.Path, "/v1/system/users/")
			username = strings.TrimSpace(username)
			if username == "" {
				writeDirError(w, "Username required in path", http.StatusBadRequest)
				return
			}
			ldapEnabled := directoryManager.IsDirectoryActive(pluginManager)

			switch r.Method {
			case http.MethodPut:
				var req engine.UpdateUserRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					writeDirError(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
					return
				}
				var err error
				if ldapEnabled {
					err = directoryManager.UpdateUser(username, req)
				} else {
					err = userManager.UpdateUser(username, req)
				}
				if err != nil {
					writeDirError(w, err.Error(), http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": true,
					"message": fmt.Sprintf("Updated user %s successfully", username),
				})
			case http.MethodDelete:
				removeHome := r.URL.Query().Get("removeHome") == "true"
				var err error
				if ldapEnabled {
					err = directoryManager.DeleteUser(username, removeHome)
				} else {
					err = userManager.DeleteUser(username, removeHome)
				}
				if err != nil {
					writeDirError(w, err.Error(), http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": true,
					"message": fmt.Sprintf("Deleted user %s successfully", username),
				})
			default:
				writeDirError(w, "Method not allowed", http.StatusMethodNotAllowed)
			}
		})

		mux.HandleFunc("/v1/system/groups", func(w http.ResponseWriter, r *http.Request) {
			ldapEnabled := directoryManager.IsDirectoryActive(pluginManager)
			switch r.Method {
			case http.MethodGet:
				var (
					groups []engine.LocalGroup
					err    error
				)
				if ldapEnabled {
					groups, err = directoryManager.ListGroups()
				} else {
					groups, err = userManager.ParseGroups()
				}
				if err != nil {
					writeDirError(w, err.Error(), http.StatusInternalServerError)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"groups": groups})
			case http.MethodPost:
				var req struct {
					Name string `json:"name"`
				}
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					writeDirError(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
					return
				}
				var err error
				if ldapEnabled {
					_, err = directoryManager.EnsureLDAPGroupExists(req.Name, 0)
				} else {
					err = userManager.EnsureGroupExists(req.Name)
				}
				if err != nil {
					writeDirError(w, err.Error(), http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": true,
					"message": fmt.Sprintf("Group %s ensured successfully", req.Name),
				})
			default:
				writeDirError(w, "Method not allowed", http.StatusMethodNotAllowed)
			}
		})

		mux.HandleFunc("/v1/system/directory/status", func(w http.ResponseWriter, r *http.Request) {
			// No plugin gate (slice 2.6): status is the
			// anti-silent-skip surface and must report the
			// backend/provider/consumers even when directory-ldap
			// is disabled or identity.backend is freeipa.
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(directoryManager.GetStatus())
		})

		mux.HandleFunc("/v1/system/directory/policy", func(w http.ResponseWriter, r *http.Request) {
			if !requirePluginEnabled(w, "directory-ldap") {
				return
			}
			if r.Method != http.MethodPut && r.Method != http.MethodPost {
				writeDirError(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var policy engine.PasswordPolicyConfig
			if err := json.NewDecoder(r.Body).Decode(&policy); err != nil {
				writeDirError(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
				return
			}
			if err := directoryManager.UpdatePasswordPolicy(policy); err != nil {
				writeDirError(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"message": "OpenLDAP password policy updated successfully",
				"policy":  policy,
			})
		})

		mux.HandleFunc("/v1/system/directory/migrate", func(w http.ResponseWriter, r *http.Request) {
			if !requirePluginEnabled(w, "directory-ldap") {
				return
			}
			if r.Method != http.MethodPost {
				writeDirError(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			migrated, err := directoryManager.MigrateLocalHumanUsers()
			if err != nil {
				writeDirError(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success":  true,
				"migrated": migrated,
				"message":  fmt.Sprintf("Migrated %d local human account(s) into OpenLDAP", len(migrated)),
			})
		})

		resetTokenMgr := engine.NewPasswordResetTokenManager(engine.DefaultPasswordResetTokensPath)

		mux.HandleFunc("/v1/system/directory/reset-links/validate", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				writeDirError(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				Token string `json:"token"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
				writeDirError(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
				return
			}
			username, expiresAt, err := resetTokenMgr.ValidateToken(req.Token)
			if err != nil {
				writeDirError(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"valid":     true,
				"username":  username,
				"expiresAt": expiresAt,
			})
		})

		mux.HandleFunc("/v1/system/directory/reset-links/redeem", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				writeDirError(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				Token       string `json:"token"`
				NewPassword string `json:"newPassword"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
				writeDirError(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
				return
			}
			policy := directoryManager.GetPolicy()
			username, err := resetTokenMgr.RedeemToken(
				req.Token,
				req.NewPassword,
				func(p string) error { return engine.ValidatePasswordWithPolicy(p, policy) },
				func(user, newPass string) error {
					skip := true
					if pluginManager != nil && pluginManager.IsPluginEnabled("directory-ldap") {
						return directoryManager.UpdateUser(user, engine.UpdateUserRequest{
							Password:       &newPass,
							SkipForceReset: &skip,
						})
					}
					return userManager.SetPassword(user, newPass)
				},
			)
			if err != nil {
				writeDirError(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success":  true,
				"username": username,
				"message":  fmt.Sprintf("Password updated for %s", username),
			})
		})

		mux.HandleFunc("/v1/system/directory/reset-links/", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodDelete {
				writeDirError(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			id := strings.TrimPrefix(r.URL.Path, "/v1/system/directory/reset-links/")
			removed, err := resetTokenMgr.RevokeToken(id)
			if err != nil {
				writeDirError(w, err.Error(), http.StatusInternalServerError)
				return
			}
			if !removed {
				writeDirError(w, "Reset token not found", http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
		})

		mux.HandleFunc("/v1/system/directory/reset-links", func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodGet:
				tokens, err := resetTokenMgr.ListActiveTokens()
				if err != nil {
					writeDirError(w, err.Error(), http.StatusInternalServerError)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"tokens": tokens})
			case http.MethodPost:
				var req struct {
					Username   string `json:"username"`
					CreatedBy  string `json:"createdBy"`
					TtlMinutes int    `json:"ttlMinutes"`
				}
				if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
					writeDirError(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
					return
				}
				if req.TtlMinutes <= 0 {
					req.TtlMinutes = directoryManager.GetPolicy().ResetLinkTtlMinutes
				}
				created, err := resetTokenMgr.CreateToken(req.Username, req.CreatedBy, req.TtlMinutes)
				if err != nil {
					writeDirError(w, err.Error(), http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": true,
					"token":   created,
				})
			default:
				writeDirError(w, "Method not allowed", http.StatusMethodNotAllowed)
			}
		})

		// Extension Plugins Lifecycle & Management APIs
		mux.HandleFunc("/v1/system/plugins", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"plugins":  pluginManager.ListPlugins(),
				"osFamily": engine.DetectOSFamily(),
			})
		})

		mux.HandleFunc("/v1/system/plugins/action", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			// R5-A-L4: bound the request body like the rest of the
			// daemon API (e.g. 16 KiB for episodes/review) —
			// PluginActionRequest is two short strings, so an
			// unbounded body only lets a token-holder force the
			// daemon to scan arbitrarily large input.
			var req engine.PluginActionRequest
			if err := json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&req); err != nil {
				http.Error(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
				return
			}
			var resp engine.PluginActionResponse
			switch req.Action {
			case "install":
				resp = pluginManager.InstallPlugin(req.PluginID)
			case "uninstall", "remove":
				resp = pluginManager.UninstallPlugin(req.PluginID)
			case "reconfigure", "re-sync":
				resp = pluginManager.ReconfigurePlugin(req.PluginID)
			case "enable":
				resp = pluginManager.EnablePlugin(req.PluginID)
			case "disable":
				resp = pluginManager.DisablePlugin(req.PluginID)
			default:
				resp = engine.PluginActionResponse{
					Success: false,
					Message: fmt.Sprintf("Unsupported action '%s'", req.Action),
				}
			}
			w.Header().Set("Content-Type", "application/json")
			if !resp.Success {
				w.WriteHeader(http.StatusBadRequest)
			}
			_ = json.NewEncoder(w).Encode(resp)
		})

		// =====================================================================
		// Security AI / VigilSOC MCP Tactical Traffic Control & Forensics APIs
		// =====================================================================
		writeMcpJSON := func(w http.ResponseWriter, status int, payload any) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(payload)
		}

		checkMcpEnabled := func(w http.ResponseWriter) bool {
			if pluginManager != nil && !pluginManager.IsPluginEnabled("mcp-ai-control") {
				writeMcpJSON(w, http.StatusForbidden, map[string]any{
					"success": false,
					"error":   "MCP Security AI Control plugin (mcp-ai-control) is disabled. Enable it in System -> Plugin Store & Roles first.",
				})
				return false
			}
			if enabled, reason := engine.IsMcpSubsystemEnabled(); !enabled {
				writeMcpJSON(w, http.StatusServiceUnavailable, map[string]any{
					"success": false,
					"error":   reason,
				})
				return false
			}
			return true
		}

		mux.HandleFunc("/v1/mcp/posture", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				writeMcpJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "error": "Method not allowed"})
				return
			}
			if !checkMcpEnabled(w) {
				return
			}
			writeMcpJSON(w, http.StatusOK, map[string]any{
				"success": true,
				"posture": engine.DiscoverProtectedPosture(),
				"leases":  mcpTrafficManager.ListLeases(),
				// M9: a failed kernel rebuild leaves enforcement
				// stale; say so instead of listing leases as if
				// they were enforced.
				"reconcileDirty": mcpTrafficManager.ReconcileDirty(),
			})
		})

		mux.HandleFunc("/v1/mcp/leases", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				writeMcpJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "error": "Method not allowed"})
				return
			}
			if !checkMcpEnabled(w) {
				return
			}
			writeMcpJSON(w, http.StatusOK, map[string]any{
				"success": true,
				"leases":  mcpTrafficManager.ListLeases(),
				// M9: see the posture endpoint above.
				"reconcileDirty": mcpTrafficManager.ReconcileDirty(),
			})
		})

		mux.HandleFunc("/v1/mcp/blackhole", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				writeMcpJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "error": "Method not allowed"})
				return
			}
			if !checkMcpEnabled(w) {
				return
			}
			var req engine.McpBlackholeReq
			if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
				writeMcpJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": fmt.Sprintf("invalid json: %v", err)})
				return
			}
			lease, err := mcpTrafficManager.BlackholeTraffic(req)
			if err != nil {
				writeMcpJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": err.Error()})
				return
			}
			writeMcpJSON(w, http.StatusOK, map[string]any{"success": true, "lease": lease})
		})

		mux.HandleFunc("/v1/mcp/shape", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				writeMcpJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "error": "Method not allowed"})
				return
			}
			if !checkMcpEnabled(w) {
				return
			}
			var req engine.McpShapeReq
			if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
				writeMcpJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": fmt.Sprintf("invalid json: %v", err)})
				return
			}
			lease, err := mcpTrafficManager.ShapeTraffic(req)
			if err != nil {
				writeMcpJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": err.Error()})
				return
			}
			writeMcpJSON(w, http.StatusOK, map[string]any{"success": true, "lease": lease})
		})

		mux.HandleFunc("/v1/mcp/redirect", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				writeMcpJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "error": "Method not allowed"})
				return
			}
			if !checkMcpEnabled(w) {
				return
			}
			var req engine.McpRedirectReq
			if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
				writeMcpJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": fmt.Sprintf("invalid json: %v", err)})
				return
			}
			lease, err := mcpTrafficManager.RedirectTraffic(req)
			if err != nil {
				writeMcpJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": err.Error()})
				return
			}
			writeMcpJSON(w, http.StatusOK, map[string]any{"success": true, "lease": lease})
		})

		mux.HandleFunc("/v1/mcp/sinkhole-dns", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				writeMcpJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "error": "Method not allowed"})
				return
			}
			if !checkMcpEnabled(w) {
				return
			}
			var req engine.McpDnsSinkholeReq
			if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
				writeMcpJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": fmt.Sprintf("invalid json: %v", err)})
				return
			}
			lease, err := mcpTrafficManager.SinkholeDNS(req)
			if err != nil {
				writeMcpJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": err.Error()})
				return
			}
			writeMcpJSON(w, http.StatusOK, map[string]any{"success": true, "lease": lease})
		})

		mux.HandleFunc("/v1/mcp/revert", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				writeMcpJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "error": "Method not allowed"})
				return
			}
			if !checkMcpEnabled(w) {
				return
			}
			var req struct {
				LeaseID string `json:"leaseId"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil || req.LeaseID == "" {
				writeMcpJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": "leaseId is required"})
				return
			}
			lease, err := mcpTrafficManager.RevertLease(req.LeaseID)
			if err != nil {
				// A-M6: a revert whose record was removed but whose
				// tc/ip cleanup failed is a 500, not a 404 — the
				// lease existed and was reverted.
				if errors.Is(err, engine.ErrMcpKernelCleanupFailed) {
					writeMcpJSON(w, http.StatusInternalServerError, map[string]any{"success": false, "error": err.Error()})
					return
				}
				writeMcpJSON(w, http.StatusNotFound, map[string]any{"success": false, "error": err.Error()})
				return
			}
			writeMcpJSON(w, http.StatusOK, map[string]any{"success": true, "revertedLease": lease})
		})

		mux.HandleFunc("/v1/mcp/flush", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				writeMcpJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "error": "Method not allowed"})
				return
			}
			if !checkMcpEnabled(w) {
				return
			}
			cleared, flushErr := mcpTrafficManager.FlushAllLeases()
			if flushErr != nil {
				writeMcpJSON(w, http.StatusInternalServerError, map[string]any{"success": false, "error": flushErr.Error(), "clearedCount": cleared})
				return
			}
			writeMcpJSON(w, http.StatusOK, map[string]any{"success": true, "clearedCount": cleared})
		})

		mux.HandleFunc("/v1/mcp/flows", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				writeMcpJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "error": "Method not allowed"})
				return
			}
			if !checkMcpEnabled(w) {
				return
			}
			q := r.URL.Query()
			port, _ := strconv.Atoi(q.Get("port"))
			minBytes, _ := strconv.ParseUint(q.Get("minBytes"), 10, 64)
			limit, _ := strconv.Atoi(q.Get("limit"))
			flows := mcpTrafficManager.QueryActiveFlows(
				q.Get("srcIp"),
				q.Get("dstIp"),
				q.Get("protocol"),
				q.Get("state"),
				port,
				minBytes,
				limit,
			)
			writeMcpJSON(w, http.StatusOK, map[string]any{"success": true, "flows": flows})
		})

		mux.HandleFunc("/v1/mcp/host-context", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				writeMcpJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "error": "Method not allowed"})
				return
			}
			if !checkMcpEnabled(w) {
				return
			}
			ip := r.URL.Query().Get("ip")
			ctxData, err := mcpTrafficManager.InspectHostContext(ip)
			if err != nil {
				writeMcpJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": err.Error()})
				return
			}
			writeMcpJSON(w, http.StatusOK, map[string]any{"success": true, "context": ctxData})
		})

		mux.HandleFunc("/v1/mcp/pcap-sample", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				writeMcpJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "error": "Method not allowed"})
				return
			}
			if !checkMcpEnabled(w) {
				return
			}
			if !requirePluginEnabled(w, "packet-diagnostics") {
				return
			}
			var req struct {
				Interface       string `json:"interface"`
				SrcIP           string `json:"srcIp"`
				DstIP           string `json:"dstIp"`
				Protocol        string `json:"protocol"`
				Port            int    `json:"port"`
				MaxPackets      int    `json:"maxPackets"`
				DurationSeconds int    `json:"durationSeconds"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
				writeMcpJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": fmt.Sprintf("invalid json: %v", err)})
				return
			}
			packets, err := mcpTrafficManager.CapturePacketSample(
				req.Interface,
				req.SrcIP,
				req.DstIP,
				req.Protocol,
				req.Port,
				req.MaxPackets,
				req.DurationSeconds,
			)
			if err != nil {
				writeMcpJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": err.Error()})
				return
			}
			writeMcpJSON(w, http.StatusOK, map[string]any{"success": true, "packets": packets})
		})

		// =====================================================================
		// Rosenpass Post-Quantum Hybrid Dual-KEM (Classic McEliece + ML-KEM) APIs
		// =====================================================================
		mux.HandleFunc("/v1/vpn/rosenpass/status", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			wgDev := r.URL.Query().Get("wgDevice")
			if wgDev == "" {
				wgDev = "wg0"
			}
			st := engine.GetRosenpassStatus(engine.DefaultRosenpassDir, wgDev)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(st)
		})

		mux.HandleFunc("/v1/vpn/rosenpass/keygen", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				Force bool `json:"force"`
			}
			_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req)
			if err := engine.ProvisionRosenpassEnvironment(engine.DefaultRosenpassDir); err != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusInternalServerError)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": err.Error()})
				return
			}
			shaHex, sizeBytes, err := engine.GenerateRosenpassKeypair(engine.DefaultRosenpassDir, req.Force)
			if err != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusInternalServerError)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": err.Error()})
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success":       true,
				"publicKeyPath": "/etc/rosenpass/pq.pk",
				"sizeBytes":     sizeBytes,
				"sha256":        shaHex,
			})
		})

		mux.HandleFunc("/v1/vpn/rosenpass/pubkey", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			pkPath := filepath.Join(engine.DefaultRosenpassDir, "pq.pk")
			data, err := os.ReadFile(pkPath)
			if err != nil || len(data) == 0 {
				// Auto-provision if missing
				if _, _, genErr := engine.GenerateRosenpassKeypair(engine.DefaultRosenpassDir, false); genErr == nil {
					data, err = os.ReadFile(pkPath)
				}
			}
			if err != nil {
				http.Error(w, fmt.Sprintf("public key not found: %v", err), http.StatusNotFound)
				return
			}
			sum := sha256.Sum256(data)
			shaHex := hex.EncodeToString(sum[:])
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success":         true,
				"publicKeyBase64": base64.StdEncoding.EncodeToString(data),
				"sizeBytes":       len(data),
				"sha256":          shaHex,
			})
		})

		mux.HandleFunc("/v1/vpn/rosenpass/peer-pubkey", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				PeerName        string `json:"peerName"`
				PublicKeyBase64 string `json:"publicKeyBase64"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 2*1024*1024)).Decode(&req); err != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": fmt.Sprintf("invalid json: %v", err)})
				return
			}
			rawKey, err := base64.StdEncoding.DecodeString(strings.TrimSpace(req.PublicKeyBase64))
			if err != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": "invalid base64 publicKeyBase64 payload"})
				return
			}
			savedPath, shaHex, sizeBytes, err := engine.SaveRosenpassPeerPublicKey(engine.DefaultRosenpassDir, req.PeerName, rawKey)
			if err != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": err.Error()})
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success":   true,
				"path":      savedPath,
				"sha256":    shaHex,
				"sizeBytes": sizeBytes,
			})
		})

		mux.HandleFunc("/v1/vpn/headscale/sync-config", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				ServerURL      string `json:"serverUrl"`
				MagicDNSDomain string `json:"magicDnsDomain"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 1024*1024)).Decode(&req); err != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": fmt.Sprintf("invalid json: %v", err)})
				return
			}
			changed, err := engine.SyncHeadscaleConfig("/etc/headscale/config.yaml", req.ServerURL, req.MagicDNSDomain)
			if err != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": err.Error()})
				return
			}
			reloaded := false
			if changed {
				headscaleActive := false
				if hasSystemdOrFakeSystemctl() {
					headscaleActive = exec.Command("systemctl", "is-active", "--quiet", "headscale").Run() == nil
				} else if _, statErr := os.Stat("/run/headscale/headscale.sock"); statErr == nil {
					headscaleActive = true
				}
				if headscaleActive {
					if out, relErr := reloadOrRestartService("headscale"); relErr != nil {
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(http.StatusInternalServerError)
						_ = json.NewEncoder(w).Encode(map[string]any{
							"success": false,
							"changed": true,
							"error":   fmt.Sprintf("updated /etc/headscale/config.yaml, but failed to restart headscale: %s (%v)", strings.TrimSpace(string(out)), relErr),
						})
						return
					}
					reloaded = true
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success":  true,
				"changed":  changed,
				"reloaded": reloaded,
				"message":  "Synced /etc/headscale/config.yaml",
			})
		})

		mux.HandleFunc("/v1/vpn/headscale/wan-window/status", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data":    headscaleWanGateManager.Status(),
			})
		})

		mux.HandleFunc("/v1/vpn/headscale/wan-window/sync", func(w http.ResponseWriter, r *http.Request) {
			handleHeadscaleWanSyncHTTP(w, r, headscaleWanGateManager)
		})

		mux.HandleFunc("/v1/vpn/headscale/wan-window/arm", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				DurationSec int `json:"durationSec"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": fmt.Sprintf("invalid json: %v", err)})
				return
			}
			st, err := headscaleWanGateManager.ArmManual(req.DurationSec)
			w.Header().Set("Content-Type", "application/json")
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": err.Error(), "data": st})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": st})
		})

		// =====================================================================
		// Host Malware, Rootkit & Ghost-in-the-Ring Kernel Telemetry APIs
		// =====================================================================
		mux.HandleFunc("/v1/security/rootkit/status", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			audit := engine.RunHostRootkitAudit()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(audit)
		})

		mux.HandleFunc("/v1/security/rootkit/scan", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			audit := engine.RunHostRootkitAudit()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(audit)
		})

		mux.HandleFunc("/v1/security/fail2ban/status", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(engine.GetFail2banStatus(r.Context()))
		})

		mux.HandleFunc("/v1/security/fail2ban/ban", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				Jail string `json:"jail"`
				IP   string `json:"ip"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
				http.Error(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if err := engine.BanFail2banIP(r.Context(), req.Jail, req.IP); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "message": err.Error()})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "message": "IP banned"})
		})

		mux.HandleFunc("/v1/security/fail2ban/unban", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				Jail string `json:"jail"`
				IP   string `json:"ip"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
				http.Error(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if err := engine.UnbanFail2banIP(r.Context(), req.Jail, req.IP); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "message": err.Error()})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "message": "IP unbanned"})
		})

		// =====================================================================
		// Unified eBPF Dataplane, Linux 6.9+ BPF_TOKEN Delegation & Cross-Duty Telemetry
		// =====================================================================
		mux.HandleFunc("/v1/ebpf/overview", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
			if limit <= 0 {
				limit = 100
			}
			cacheAge := 3 * time.Second
			capsAge := 30 * time.Second
			if r.URL.Query().Get("fresh") == "1" {
				cacheAge = 0
				capsAge = 0
				ebpfManager.InvalidateSnapshotCache()
			}
			lsmAttached, lsmHooks, lsmAllowlist, lsmEvents := lsmGuardManager.Snapshot()
			tokMgr := engine.GetDefaultBpfTokenManager()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"dataplane": ebpfManager.GetDataplaneSnapshot(limit),
				"fastPath":  ebpfManager.GetFastPathSummary(),
				"rustL7":    ebpfManager.GetL7GuardSnapshot(),
				"lsm": map[string]any{
					"attached":      lsmAttached,
					"attachedHooks": lsmHooks,
					"allowlist":     lsmAllowlist,
					"recentEvents":  lsmEvents,
				},
				"bpfTokens": map[string]any{
					"capabilities": engine.ProbeBpfTokenCapabilitiesCached(capsAge),
					"presets":      engine.GetBpfTokenPresets(),
					"profiles":     tokMgr.ListProfiles(),
					"activeMounts": engine.DiscoverDelegatedBpffsMounts(),
				},
				"bpfInventory":    engine.CollectKernelBpfInventoryCached(cacheAge),
				"kernelRca":       engine.CollectKernelRcaTelemetry(),
				"softnet":         engine.CollectSoftnetTelemetry(),
				"sockets":         engine.CollectKernelSocketTelemetryCached(cacheAge),
				"virt":            virtManager.GetEbpfTelemetry(),
				"k3s":             k3sManager.GetEbpfTelemetry(),
				"nas":             nasManager.GetDeepTelemetry(),
				"threatHarvester": threatHarvesterManager.GetCompactSummary(),
			})
		})

		mux.HandleFunc("/v1/ebpf/l7/policy", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req engine.RustL7PolicyConfig
			if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req); err != nil {
				http.Error(w, "Invalid JSON body", http.StatusBadRequest)
				return
			}
			if err := ebpfManager.SetL7GuardPolicy(req); err != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": err.Error()})
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"rustL7":  ebpfManager.GetL7GuardSnapshot(),
			})
		})

		mux.HandleFunc("/v1/ebpf/l7/domain-block", func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodGet:
				snap := ebpfManager.GetL7GuardSnapshot()
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"blockedDomains": snap.BlockedDomains,
					"stats":          snap.Stats,
				})
			case http.MethodPost:
				var req struct {
					Domain     string `json:"domain"`
					TTLSeconds int    `json:"ttlSeconds"`
					Reason     string `json:"reason"`
				}
				if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req); err != nil {
					http.Error(w, "Invalid JSON body", http.StatusBadRequest)
					return
				}
				if err := ebpfManager.AddL7DomainBlock(req.Domain, req.TTLSeconds, req.Reason); err != nil {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusBadRequest)
					_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": err.Error()})
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success":        true,
					"blockedDomains": ebpfManager.GetL7GuardSnapshot().BlockedDomains,
				})
			case http.MethodDelete:
				dom := strings.TrimSpace(r.URL.Query().Get("domain"))
				if dom == "" {
					var req struct {
						Domain string `json:"domain"`
					}
					_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req)
					dom = strings.TrimSpace(req.Domain)
				}
				if err := ebpfManager.RemoveL7DomainBlock(dom); err != nil {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusBadRequest)
					_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": err.Error()})
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": true,
					"domain":  dom,
				})
			default:
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			}
		})

		mux.HandleFunc("/v1/ebpf/test-run", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req engine.XdpPacketSimRequest
			if err := json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&req); err != nil {
				http.Error(w, "Invalid JSON body", http.StatusBadRequest)
				return
			}
			res, err := ebpfManager.RunXdpPacketSimulation(req)
			if err != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": err.Error()})
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  res,
			})
		})

		mux.HandleFunc("/v1/ebpf/bpf-stats", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				Enabled bool `json:"enabled"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
				http.Error(w, "Invalid JSON body", http.StatusBadRequest)
				return
			}
			if err := engine.SetKernelBpfStatsEnabled(req.Enabled); err != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusInternalServerError)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": err.Error()})
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success":      true,
				"statsEnabled": req.Enabled,
			})
		})

		// =====================================================================
		// EluvixOS Blackbox: eBPF Threat-LLM Harvester REST APIs
		// =====================================================================
		mux.HandleFunc("/v1/security/threat-harvester/status", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(threatHarvesterManager.SnapshotStatus())
		})

		mux.HandleFunc("/v1/security/threat-harvester/config", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, 256*1024))
			if err != nil {
				http.Error(w, "Failed to read config body", http.StatusBadRequest)
				return
			}
			// R5-A-M1: the config endpoint must not (re)start the
			// Ring-0 harvester while its plugin is disabled — the
			// same requirePluginEnabled gate the /v1/mcp/*
			// endpoints use. A config that disables collection
			// (enabled:false, or no enabled field) is still
			// accepted: turning the collector OFF must never
			// require the plugin to be on.
			var enableCheck struct {
				Enabled *bool `json:"enabled"`
			}
			if json.Unmarshal(bodyBytes, &enableCheck) == nil && enableCheck.Enabled != nil && *enableCheck.Enabled {
				if !requirePluginEnabled(w, "ebpf-threat-harvester") {
					return
				}
			}
			if err := threatHarvesterManager.ApplyConfig(bodyBytes); err != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": err.Error()})
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"status":  threatHarvesterManager.SnapshotStatus(),
			})
		})

		mux.HandleFunc("/v1/security/threat-harvester/episodes", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			tier := r.URL.Query().Get("tier")
			reviewStatus := r.URL.Query().Get("reviewStatus")
			limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
			eps := threatHarvesterManager.ListEpisodes(tier, reviewStatus, limit)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"episodes": eps,
				"total":    len(eps),
			})
		})

		mux.HandleFunc("/v1/security/threat-harvester/episodes/review", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				ID           string `json:"id"`
				Action       string `json:"action"`
				ReviewStatus string `json:"reviewStatus"`
				Delete       bool   `json:"delete"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&req); err != nil {
				http.Error(w, "Invalid JSON body", http.StatusBadRequest)
				return
			}
			act := strings.TrimSpace(req.Action)
			if req.Delete {
				act = "delete"
			} else if act == "" {
				act = strings.TrimSpace(req.ReviewStatus)
			}
			ep, err := threatHarvesterManager.ReviewEpisode(req.ID, act)
			if err != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": err.Error()})
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "episode": ep})
		})

		mux.HandleFunc("/v1/security/threat-harvester/episodes/annotate", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				ID string `json:"id"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req); err != nil {
				http.Error(w, "Invalid JSON body", http.StatusBadRequest)
				return
			}
			ep, err := threatHarvesterManager.AnnotateEpisodeWithTeacherLLM(r.Context(), req.ID)
			if err != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": err.Error()})
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "episode": ep})
		})

		mux.HandleFunc("/v1/security/threat-harvester/ingest-satellite", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				SatelliteID string                           `json:"satelliteId"`
				Site        string                           `json:"site"`
				Events      []engine.SatelliteHarvesterEvent `json:"events"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 512*1024)).Decode(&req); err != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": "Invalid JSON body"})
				return
			}
			res, err := threatHarvesterManager.IngestSatelliteEvents(req.SatelliteID, req.Site, req.Events)
			if err != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": err.Error()})
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success":    true,
				"accepted":   res.Accepted,
				"dropped":    res.Dropped,
				"episodeIds": res.EpisodeIDs,
			})
		})

		mux.HandleFunc("/v1/security/threat-harvester/simulate", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				Scenario string `json:"scenario"`
			}
			_ = json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req)
			ep, err := threatHarvesterManager.InjectSimulatedEpisode(req.Scenario)
			if err != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusInternalServerError)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": err.Error()})
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "episode": ep})
		})

		mux.HandleFunc("/v1/security/threat-harvester/export", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			anonParam := strings.TrimSpace(strings.ToLower(r.URL.Query().Get("anonymize")))
			anonymize := threatHarvesterManager.SnapshotStatus().Config.AnonymizeOnExport
			if anonParam == "false" || anonParam == "0" {
				anonymize = false
			} else if anonParam == "true" || anonParam == "1" {
				anonymize = true
			}
			w.Header().Set("Content-Type", "application/zstd")
			w.Header().Set("Content-Disposition", `attachment; filename="axonwall-threat-corpus.tar.zst"`)
			if err := threatHarvesterManager.ExportCorpusTarZst(w, anonymize); err != nil {
				log.Printf("[ThreatHarvester] Export stream error: %v", err)
			}
		})

		mux.HandleFunc("/v1/security/threat-harvester/ship", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			keyName, err := threatHarvesterManager.ShipCorpusToS3(r.Context())
			if err != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": err.Error()})
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "objectKey": keyName})
		})

		mux.HandleFunc("/v1/ebpf/xdp/block", func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodGet:
				snap := ebpfManager.GetDataplaneSnapshot(50)
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"activeBlocks": snap.ActiveBlocks,
					"stats":        snap.Stats,
				})
			case http.MethodPost:
				var req struct {
					IP         string `json:"ip"`
					TTLSeconds int    `json:"ttlSeconds"`
					ReasonCode uint32 `json:"reasonCode"`
					Reason     string `json:"reason"`
				}
				if err := json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&req); err != nil {
					http.Error(w, "Invalid JSON body", http.StatusBadRequest)
					return
				}
				if err := ebpfManager.AddXdpBlock(req.IP, req.TTLSeconds, req.ReasonCode, req.Reason); err != nil {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusBadRequest)
					_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": err.Error()})
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success":    true,
					"ip":         req.IP,
					"ttlSeconds": req.TTLSeconds,
					"blocks":     ebpfManager.GetDataplaneSnapshot(10).ActiveBlocks,
				})
			case http.MethodDelete:
				ipParam := strings.TrimSpace(r.URL.Query().Get("ip"))
				if ipParam == "" {
					var req struct {
						IP       string `json:"ip"`
						ClearAll bool   `json:"clearAll"`
					}
					_ = json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req)
					if req.ClearAll {
						ebpfManager.ClearBlocklist()
						w.Header().Set("Content-Type", "application/json")
						_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "clearedAll": true})
						return
					}
					ipParam = strings.TrimSpace(req.IP)
				}
				if err := ebpfManager.RemoveXdpBlock(ipParam); err != nil {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusBadRequest)
					_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": err.Error()})
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "ip": ipParam})
			default:
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			}
		})

		mux.HandleFunc("/v1/ebpf/xdp/syn-limit", func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodGet:
				synLimit, stats := ebpfManager.GetSynFloodLimitAndStats()
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"synFloodLimitPps": synLimit,
					"stats":            stats,
				})
			case http.MethodPost:
				var req struct {
					MaxSynPps uint64 `json:"maxSynPps"`
				}
				if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req); err != nil {
					http.Error(w, "Invalid JSON body", http.StatusBadRequest)
					return
				}
				if err := ebpfManager.SetSynFloodLimitPps(req.MaxSynPps); err != nil {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusBadRequest)
					_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": err.Error()})
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success":          true,
					"synFloodLimitPps": req.MaxSynPps,
				})
			default:
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			}
		})

		mux.HandleFunc("/v1/ebpf/tokens", func(w http.ResponseWriter, r *http.Request) {
			tokMgr := engine.GetDefaultBpfTokenManager()
			switch r.Method {
			case http.MethodGet:
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"capabilities": engine.ProbeBpfTokenCapabilities(),
					"presets":      engine.GetBpfTokenPresets(),
					"profiles":     tokMgr.ListProfiles(),
					"activeMounts": engine.DiscoverDelegatedBpffsMounts(),
				})
			case http.MethodPost:
				var req engine.BpfTokenDelegationProfile
				if err := json.NewDecoder(io.LimitReader(r.Body, 32768)).Decode(&req); err != nil {
					http.Error(w, "Invalid JSON body", http.StatusBadRequest)
					return
				}
				saved, err := tokMgr.UpsertProfile(req)
				if err != nil {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusBadRequest)
					_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": err.Error()})
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "profile": saved})
			case http.MethodDelete:
				idParam := strings.TrimSpace(r.URL.Query().Get("id"))
				if idParam == "" {
					idParam = strings.TrimSpace(r.URL.Query().Get("name"))
				}
				if idParam == "" {
					var req struct {
						ID   string `json:"id"`
						Name string `json:"name"`
					}
					_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req)
					idParam = strings.TrimSpace(req.ID)
					if idParam == "" {
						idParam = strings.TrimSpace(req.Name)
					}
				}
				if err := tokMgr.DeleteProfile(idParam); err != nil {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusNotFound)
					_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": err.Error()})
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "deletedId": idParam})
			default:
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			}
		})

		mux.HandleFunc("/v1/ebpf/tokens/render-k3s", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				ProfileID    string                           `json:"profileId"`
				Profile      engine.BpfTokenDelegationProfile `json:"profile"`
				WorkloadName string                           `json:"workloadName"`
				Namespace    string                           `json:"namespace"`
				Image        string                           `json:"image"`
				Kind         string                           `json:"kind"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 32768)).Decode(&req); err != nil {
				http.Error(w, "Invalid JSON body", http.StatusBadRequest)
				return
			}
			prof := req.Profile
			if req.ProfileID != "" {
				if existing, ok := engine.GetDefaultBpfTokenManager().GetProfile(req.ProfileID); ok {
					prof = existing
				} else if prof.ID == "" {
					prof.ID = req.ProfileID
				}
			}
			manifest, err := engine.RenderK3sUserNsPodManifest(prof, req.WorkloadName, req.Namespace, req.Image, req.Kind)
			if err != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": err.Error()})
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "manifestYaml": manifest})
		})

		mux.HandleFunc("/v1/nas/telemetry", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(nasManager.GetDeepTelemetry())
		})

		mux.HandleFunc("/v1/virt/telemetry", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(virtManager.GetEbpfTelemetry())
		})

		mux.HandleFunc("/v1/k3s/telemetry", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(k3sManager.GetEbpfTelemetry())
		})

		mux.HandleFunc("/v1/diagnostics/forwarding-probe", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.Method == http.MethodGet {
				rep := engine.GetLastForwardingProbeReport()
				if rep == nil {
					_ = json.NewEncoder(w).Encode(map[string]any{"passed": false, "status": "not_run_yet"})
					return
				}
				_ = json.NewEncoder(w).Encode(rep)
				return
			}
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			pCtx, pCancel := context.WithTimeout(r.Context(), 15*time.Second)
			defer pCancel()
			rep, pErr := engine.RunBridgeClientForwardingProbe(pCtx, engine.ForwardingProbeOptions{Bridge: "br-lan"})
			if pErr != nil && !rep.Passed {
				w.WriteHeader(http.StatusBadGateway)
			}
			_ = json.NewEncoder(w).Encode(rep)
		})

		lookingGlassSem := make(chan struct{}, 4)
		mux.HandleFunc("/v1/routing/looking-glass", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			if !pluginManager.IsPluginEnabled("bgp-looking-glass") {
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(engine.LookingGlassResponse{
					OK:    false,
					Error: "BGP Looking Glass plugin is disabled",
				})
				return
			}
			select {
			case lookingGlassSem <- struct{}{}:
				defer func() { <-lookingGlassSem }()
			default:
				w.WriteHeader(http.StatusTooManyRequests)
				_ = json.NewEncoder(w).Encode(engine.LookingGlassResponse{
					OK:    false,
					Error: "Too many concurrent Looking Glass queries",
				})
				return
			}
			var req engine.LookingGlassRequest
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(engine.LookingGlassResponse{
					OK:    false,
					Error: "Invalid JSON request body",
				})
				return
			}
			res := engine.RunLookingGlassQuery(r.Context(), req)
			if !res.OK && res.Error != "" && res.Output == "" {
				w.WriteHeader(http.StatusBadRequest)
			}
			_ = json.NewEncoder(w).Encode(res)
		})

		mux.HandleFunc("/v1/edge/subordinate/diagnose", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			dCtx, dCancel := context.WithTimeout(r.Context(), 12*time.Second)
			defer dCancel()
			res, err := engine.DiagnoseSubordinateEdgeViaController(dCtx)
			if err != nil && !res.Success {
				w.WriteHeader(http.StatusBadGateway)
			}
			_ = json.NewEncoder(w).Encode(res)
		})

		mux.HandleFunc("/v1/edge/subordinate/repair", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			rCtx, rCancel := context.WithTimeout(r.Context(), 35*time.Second)
			defer rCancel()
			res, err := engine.RepairSubordinateEdgeViaController(rCtx, true)
			if (err != nil || !res.Success) && virtManager != nil {
				if vmErr := virtManager.RestartHostedEdgeVM(); vmErr == nil {
					time.Sleep(6 * time.Second)
					_ = engine.SyncSubordinateEdgeViaController(rCtx)
					res, err = engine.DiagnoseSubordinateEdgeViaController(rCtx)
				}
			}
			probeRep, probeErr := engine.RunBridgeClientForwardingProbe(rCtx, engine.ForwardingProbeOptions{Bridge: "br-lan"})
			out := map[string]any{
				"subordinate":     res,
				"forwardingProbe": probeRep,
				"success":         probeErr == nil && probeRep.Passed,
			}
			if probeErr != nil || !probeRep.Passed {
				w.WriteHeader(http.StatusBadGateway)
			}
			_ = json.NewEncoder(w).Encode(out)
		})

		apiServer = &http.Server{
			Handler:           agentTokenHTTPMiddleware(agentToken, httpMaxBodyMiddleware(mux)),
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() {
			log.Printf("[Agent] Listening on REST Unix socket: %s", apiSocketPath)
			if err := apiServer.Serve(apiListener); err != nil && err != http.ErrServerClosed {
				log.Printf("[Agent] REST Unix socket server stopped: %v", err)
			}
		}()
	}

	// Graceful shutdown
	daemonCtx, daemonCancel := context.WithCancel(context.Background())
	if runtimeMode != engine.ModeDev && runtimeMode != engine.ModeCollector {
		fixSuricataLogrotateAt("/etc/logrotate.d/suricata")
		fixCrowdSecLapiAt("/etc/crowdsec/config.yaml", "/etc/crowdsec/local_api_credentials.yaml", "/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml")
		fixChkrootkitConfAt("/etc/chkrootkit/chkrootkit.conf", hasExecutableOnPath("mail"))
		if isRealSystemctlBinary() && !suricataIsConfigured() && systemdUnitFileExists("suricata") {
			_ = exec.Command("systemctl", "--no-ask-password", "disable", "--now", "suricata").Run()
			_ = exec.Command("systemctl", "--no-ask-password", "reset-failed", "suricata").Run()
		}
		go startKeaInterfaceSocketWatcher(daemonCtx)
	}
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigChan
		log.Println("[Agent] Shutting down agent daemon...")
		daemonCancel()
		if apiServer != nil {
			_ = apiServer.Close()
			_ = os.Remove(apiSocketPath)
		}
		watchdog.Stop()
		k3sManager.StopPairingReconciler()
		iapManager.Stop()
		haEngine.Stop()
		sdwanProber.stop()
		headscaleWanGateManager.Stop()
		if agentServer.acmeManager != nil {
			agentServer.acmeManager.Stop()
		}
		observabilityManager.Stop()
		netflowManager.Stop()
		lsmGuardManager.Stop()
		threatHarvesterManager.Stop()
		ebpfManager.Stop()
		etckeeperManager.Close()
		grpcServer.GracefulStop()
		_ = os.Remove(*socketPath)
		os.Exit(0)
	}()

	log.Printf("[Agent] Listening on gRPC Unix socket: %s", *socketPath)
	if err := grpcServer.Serve(listener); err != nil {
		log.Fatalf("gRPC server failed: %v", err)
	}
}

func extractPairingClientIP(r *http.Request) string {
	remote := strings.TrimSpace(r.RemoteAddr)
	isTrustedLocalCaller := remote == "" || remote == "@"
	if !isTrustedLocalCaller {
		host := remote
		if h, _, err := net.SplitHostPort(remote); err == nil {
			host = h
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			isTrustedLocalCaller = true
		} else if host != "" {
			return host
		}
	}
	if isTrustedLocalCaller {
		if hdr := strings.TrimSpace(r.Header.Get("X-Axonwall-Client-IP")); hdr != "" {
			return hdr
		}
	}
	return "127.0.0.1"
}

func writeK3sPairingError(w http.ResponseWriter, err error) {
	statusCode := http.StatusInternalServerError
	var pairErr *engine.K3sPairingError
	if errors.As(err, &pairErr) && pairErr.StatusCode >= 400 {
		statusCode = pairErr.StatusCode
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"success": false,
		"error":   err.Error(),
	})
}

func registerK3sPairingRoutes(mux *http.ServeMux, k3sManager *engine.K3sManager) {
	mux.HandleFunc("/v1/k3s/pair/sessions", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			if id := strings.TrimSpace(r.URL.Query().Get("id")); id != "" {
				view, err := k3sManager.GetPairingSession(id)
				if err != nil {
					writeK3sPairingError(w, err)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"session": view,
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sessions": k3sManager.ListPairingSessions(),
			})
		case http.MethodPost:
			var req engine.K3sPairCreateRequest
			dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024))
			if err := dec.Decode(&req); err != nil && !errors.Is(err, io.EOF) {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": false,
					"error":   fmt.Sprintf("Invalid JSON request body: %v", err),
				})
				return
			}
			view, err := k3sManager.CreatePairingSession(req)
			if err != nil {
				writeK3sPairingError(w, err)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"session": view,
			})
		case http.MethodDelete:
			id := strings.TrimSpace(r.URL.Query().Get("id"))
			if id == "" {
				var req struct {
					ID string `json:"id"`
				}
				if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&req); err == nil {
					id = strings.TrimSpace(req.ID)
				}
			}
			view, err := k3sManager.RevokePairingSession(id)
			if err != nil {
				writeK3sPairingError(w, err)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"session": view,
			})
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": false,
				"error":   "Method not allowed: expected GET, POST, or DELETE",
			})
		}
	})

	mux.HandleFunc("/v1/k3s/pair/redeem", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": false,
				"error":   "Method not allowed: expected POST",
			})
			return
		}
		var req engine.K3sPairRedeemRequest
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024))
		if err := dec.Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": false,
				"error":   fmt.Sprintf("Invalid JSON request body: %v", err),
			})
			return
		}
		resp, err := k3sManager.RedeemPairingSession(req, extractPairingClientIP(r))
		if err != nil {
			writeK3sPairingError(w, err)
			return
		}
		_ = json.NewEncoder(w).Encode(resp)
	})

	mux.HandleFunc("/v1/k3s/pair/binary", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusMethodNotAllowed)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": false,
				"error":   "Method not allowed: expected GET",
			})
			return
		}
		auth := strings.TrimSpace(r.Header.Get("Authorization"))
		var ticket string
		if len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
			ticket = strings.TrimSpace(auth[7:])
		}
		binPath, sha256Hex, err := k3sManager.ConsumeBinaryTicket(ticket, extractPairingClientIP(r))
		if err != nil {
			writeK3sPairingError(w, err)
			return
		}
		f, err := os.Open(binPath)
		if err != nil {
			writeK3sPairingError(w, fmt.Errorf("failed to open bundled k3s binary: %w", err))
			return
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			writeK3sPairingError(w, fmt.Errorf("failed to stat bundled k3s binary: %w", err))
			return
		}
		w.Header().Set("X-Axonwall-K3s-SHA256", sha256Hex)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="k3s"`)
		http.ServeContent(w, r, "k3s", info.ModTime(), f)
	})
}

func writeFleetPairingError(w http.ResponseWriter, err error) {
	statusCode := http.StatusInternalServerError
	if fErr, ok := err.(*engine.FleetPairingError); ok && fErr.StatusCode > 0 {
		statusCode = fErr.StatusCode
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"success": false,
		"error":   err.Error(),
	})
}

func registerFleetPairingAndUkiRoutes(
	mux *http.ServeMux,
	fleetPairMgr *engine.FleetPairingManager,
	ukiStudioMgr *engine.UkiStudioManager,
	taskManager *engine.TaskManager,
	requirePluginEnabled func(http.ResponseWriter, string) bool,
) {
	mux.HandleFunc("/v1/fleet/pair/sessions", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if !requirePluginEnabled(w, "fleet-controller") {
			return
		}
		switch r.Method {
		case http.MethodGet:
			if id := strings.TrimSpace(r.URL.Query().Get("id")); id != "" {
				view, err := fleetPairMgr.GetPairingSession(id)
				if err != nil {
					writeFleetPairingError(w, err)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"session": view})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"sessions": fleetPairMgr.ListPairingSessions()})
		case http.MethodPost:
			var req engine.FleetPairCreateRequest
			dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024))
			if err := dec.Decode(&req); err != nil && !errors.Is(err, io.EOF) {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": fmt.Sprintf("Invalid JSON body: %v", err)})
				return
			}
			view, err := fleetPairMgr.CreatePairingSession(req)
			if err != nil {
				writeFleetPairingError(w, err)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "session": view})
		case http.MethodDelete:
			id := strings.TrimSpace(r.URL.Query().Get("id"))
			view, err := fleetPairMgr.RevokePairingSession(id)
			if err != nil {
				writeFleetPairingError(w, err)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "session": view})
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
			_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": "Method not allowed"})
		}
	})

	mux.HandleFunc("/v1/fleet/pair/redeem", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": "Method not allowed: expected POST"})
			return
		}
		if !requirePluginEnabled(w, "fleet-controller") {
			return
		}
		var req engine.FleetPairRedeemRequest
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024))
		if err := dec.Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": fmt.Sprintf("Invalid JSON body: %v", err)})
			return
		}
		resp, err := fleetPairMgr.RedeemPairingSession(req, extractPairingClientIP(r))
		if err != nil {
			writeFleetPairingError(w, err)
			return
		}
		_ = json.NewEncoder(w).Encode(resp)
	})

	mux.HandleFunc("/v1/fleet/pair/uki", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusMethodNotAllowed)
			_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": "Method not allowed: expected GET"})
			return
		}
		if !requirePluginEnabled(w, "fleet-controller") {
			return
		}
		auth := strings.TrimSpace(r.Header.Get("Authorization"))
		var ticket string
		if len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
			ticket = strings.TrimSpace(auth[7:])
		}
		efiPath, shaHex, fname, err := fleetPairMgr.ConsumeUkiBinaryTicket(ticket, extractPairingClientIP(r))
		if err != nil {
			writeFleetPairingError(w, err)
			return
		}
		f, err := os.Open(efiPath)
		if err != nil {
			writeFleetPairingError(w, fmt.Errorf("failed opening UKI binary: %w", err))
			return
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			writeFleetPairingError(w, fmt.Errorf("failed stating UKI binary: %w", err))
			return
		}
		if fname == "" {
			fname = "axonwall-edge.efi"
		}
		w.Header().Set("X-Axonwall-UKI-SHA256", shaHex)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filepath.Base(fname)))
		http.ServeContent(w, r, fname, info.ModTime(), f)
	})

	mux.HandleFunc("/v1/fleet/uki/studio", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !requirePluginEnabled(w, "fleet-controller") {
			return
		}
		upid := strings.TrimSpace(r.URL.Query().Get("upid"))
		state := ukiStudioMgr.InspectCatalog(taskManager, upid)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(state)
	})

	mux.HandleFunc("/v1/fleet/uki/preview", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !requirePluginEnabled(w, "fleet-controller") {
			return
		}
		var req engine.UkiBuildRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024)).Decode(&req); err != nil {
			http.Error(w, fmt.Sprintf("invalid json: %v", err), http.StatusBadRequest)
			return
		}
		_, preview, err := ukiStudioMgr.CompileRecipe(req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(preview)
	})

	mux.HandleFunc("/v1/fleet/uki/build", func(w http.ResponseWriter, r *http.Request) {
		if !requirePluginEnabled(w, "fleet-controller") {
			return
		}
		if r.Method == http.MethodDelete {
			id := strings.TrimSpace(r.URL.Query().Get("id"))
			if err := ukiStudioMgr.DeleteArtifact(id); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req engine.UkiBuildRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024)).Decode(&req); err != nil {
			http.Error(w, fmt.Sprintf("invalid json: %v", err), http.StatusBadRequest)
			return
		}
		upid, buildID, err := ukiStudioMgr.StartBuild(taskManager, req, "api@axonwall")
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"upid":    upid,
			"buildId": buildID,
			"message": "Edge UKI build started",
		})
	})

	mux.HandleFunc("/v1/fleet/uki/download", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !requirePluginEnabled(w, "fleet-controller") {
			return
		}
		id := strings.TrimSpace(r.URL.Query().Get("id"))
		efiPath, shaHex, fname, err := ukiStudioMgr.ResolveEfiArtifact(id)
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		f, err := os.Open(efiPath)
		if err != nil {
			httpErrorInternal(w, r, err)
			return
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			httpErrorInternal(w, r, err)
			return
		}
		w.Header().Set("X-Axonwall-UKI-SHA256", shaHex)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filepath.Base(fname)))
		http.ServeContent(w, r, fname, info.ModTime(), f)
	})
}
