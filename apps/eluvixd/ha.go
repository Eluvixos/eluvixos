package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Eluvixos/eluvixos/apps/eluvixd/engine"
)

// keepalivedConfPath and conntrackdConfPath are the generated daemon
// configs. Package variables (not constants) so tests can redirect
// them into temp dirs; the production values are unchanged.
var (
	keepalivedConfPath                = "/etc/keepalived/keepalived.conf"
	conntrackdConfPath                = "/etc/conntrackd/conntrackd.conf"
	edgeCheckScriptPath               = "/usr/local/bin/axonwall-check-edge-down"
	hostedEdgeUserDataPath            = "/run/eluvixos/edge/user-data"
	haEnsurePKICertsFn                = engine.EnsureHAPKICerts
	haEnsurePKICertsForNodesFn        = engine.EnsureHAPKICertsForNodes
	haEnrollPKIFromPeerFn             = engine.EnrollPKIFromPeer
	haEnrollPKIFromPeerWithExtraIPsFn = engine.EnrollPKIFromPeerWithExtraIPs
	haConfigureSyncreplFn             = engine.ConfigureMultiProviderSyncrepl
	haConfigureSyncreplPeersFn        = engine.ConfigureMultiProviderSyncreplPeers
)

func parseHostedEdgeEth1IPs(userDataRaw string) []string {
	var ips []string
	seen := make(map[string]bool)
	addIP := func(raw string) {
		token := strings.TrimSpace(strings.Trim(raw, `"'`))
		token = strings.TrimPrefix(token, "- ")
		token = strings.TrimSpace(strings.Trim(token, `"'`))
		if token == "" || strings.EqualFold(token, "dhcp") {
			return
		}
		if ipOnly, _, hasSlash := strings.Cut(token, "/"); hasSlash {
			token = ipOnly
		}
		parsed := net.ParseIP(strings.TrimSpace(token))
		if parsed == nil {
			return
		}
		s := parsed.String()
		if !seen[s] {
			seen[s] = true
			ips = append(ips, s)
		}
	}

	inInterfaces := false
	inEth1 := false
	inExtra := false
	for _, rawLine := range strings.Split(strings.ReplaceAll(userDataRaw, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if len(rawLine) > 0 && rawLine[0] != ' ' && rawLine[0] != '\t' {
			if trimmed == "interfaces:" {
				inInterfaces = true
				continue
			}
			if trimmed != "axonwall:" {
				inInterfaces = false
				inEth1 = false
				inExtra = false
			}
			continue
		}
		indent := len(rawLine) - len(strings.TrimLeft(rawLine, " \t"))
		if indent <= 2 && trimmed == "interfaces:" {
			inInterfaces = true
			inEth1 = false
			inExtra = false
			continue
		}
		if !inInterfaces {
			continue
		}
		if strings.HasPrefix(trimmed, "- ") && indent <= 4 {
			inEth1 = false
			inExtra = false
			if strings.Contains(trimmed, "device:") && strings.Contains(trimmed, "eth1") {
				inEth1 = true
			}
			continue
		}
		if strings.HasPrefix(trimmed, "device:") {
			val := strings.TrimSpace(strings.Trim(strings.TrimPrefix(trimmed, "device:"), `"'`))
			inEth1 = val == "eth1"
			inExtra = false
			continue
		}
		if !inEth1 {
			continue
		}
		if strings.HasPrefix(trimmed, "address:") {
			inExtra = false
			addIP(strings.TrimPrefix(trimmed, "address:"))
			continue
		}
		if trimmed == "extra_addresses:" {
			inExtra = true
			continue
		}
		if inExtra {
			if strings.HasPrefix(trimmed, "- ") {
				addIP(trimmed)
			} else if strings.Contains(trimmed, ":") {
				inExtra = false
			}
		}
	}
	return ips
}

func inferHostedEdgeGuardForVRRP(inst VRRPInstanceConfig, userDataRaw string) (trackIP string, useEdgeVmProcCheck bool) {
	if strings.TrimSpace(inst.TrackHostedEdgeIP) != "" || strings.TrimSpace(userDataRaw) == "" {
		return "", false
	}
	eth1IPs := parseHostedEdgeEth1IPs(userDataRaw)
	if len(eth1IPs) == 0 {
		return "", false
	}
	eth1Set := make(map[string]bool, len(eth1IPs))
	for _, ip := range eth1IPs {
		eth1Set[ip] = true
	}
	for _, vip := range inst.VirtualIps {
		fields := strings.Fields(strings.TrimSpace(vip))
		if len(fields) == 0 {
			continue
		}
		addrOnly, _, _ := strings.Cut(fields[0], "/")
		parsed := net.ParseIP(strings.TrimSpace(addrOnly))
		if parsed == nil {
			continue
		}
		vipStr := parsed.String()
		if !eth1Set[vipStr] {
			continue
		}
		for _, candidate := range eth1IPs {
			if candidate != vipStr {
				return candidate, false
			}
		}
		return "", true
	}
	return "", false
}

type VRRPInstanceConfig struct {
	Name              string   `json:"name"`
	Vrid              int      `json:"vrid"`
	Interface         string   `json:"interface"`
	Priority          int      `json:"priority"`
	IndependentSync   bool     `json:"independentSync,omitempty"`
	VirtualIps        []string `json:"virtualIps"`
	AuthPassword      string   `json:"authPassword"`
	TrackHostedEdgeIP string   `json:"trackHostedEdgeIp,omitempty"`
	// Site restricts which HA Config Masters bind these VIPs (e.g. "kaus").
	// Config syncs everywhere; only masters whose HAConfig.Site matches bind it.
	Site string `json:"site,omitempty"`
}

// filterVRRPInstancesForSite drops VRRP instances pinned to another site so a
// site-bound floating VIP (e.g. kaus's public 148.135.193.200) is only ever
// bound by HA Config Masters on that site's L2 segment.
func filterVRRPInstancesForSite(instances []VRRPInstanceConfig, localSite string) []VRRPInstanceConfig {
	site := strings.TrimSpace(localSite)
	out := make([]VRRPInstanceConfig, 0, len(instances))
	for _, inst := range instances {
		s := strings.TrimSpace(inst.Site)
		if s == "" || (site != "" && strings.EqualFold(s, site)) {
			out = append(out, inst)
		}
	}
	return out
}

func hasTrackHostedEdgeIP(cfg HAConfig) bool {
	for _, inst := range cfg.VRRPInstances {
		if strings.TrimSpace(inst.TrackHostedEdgeIP) != "" {
			return true
		}
	}
	if len(cfg.VRRPInstances) == 0 && keepalivedConfPath != "" {
		if data, err := os.ReadFile(keepalivedConfPath); err == nil && strings.Contains(string(data), "chk_edge_down_") {
			return true
		}
	}
	return false
}

type ConntrackSyncConfig struct {
	Enabled         bool     `json:"enabled"`
	Interface       string   `json:"interface"`
	Protocol        string   `json:"protocol"`
	PeerAddress     string   `json:"peerAddress"`
	Port            int      `json:"port"`
	MulticastGroup  string   `json:"multicastGroup,omitempty"`
	BufferSize      int      `json:"bufferSize,omitempty"`
	FilterIgnoreIps []string `json:"filterIgnoreIps,omitempty"`
	Mode            string   `json:"mode,omitempty"`
}

// HAVirtualIP is a top-level virtualIps[] entry (DesiredState
// shape), the fencing VIP fallback after vrrpInstances.
type HAVirtualIP struct {
	IP string `json:"ip"`
}

type HAConfig struct {
	Enabled bool `json:"enabled"`
	// Fencing is quorum write fencing (F1-F10, default off).
	// Validated fail-closed in Apply; enforcement is slice 3.
	Fencing engine.HaFencingConfig `json:"fencing"`
	// NodeId/Nodes declare the N-node topology (slice 4.13). When
	// Nodes is non-empty it is the topology source of truth: role,
	// primary peer, and serverID derive from it. Legacy pair
	// shapes (PeerAddress/NodeRole only) are untouched.
	NodeId        string                  `json:"nodeId"`
	Nodes         []engine.HaNodeConfig   `json:"nodes"`
	Role          string                  `json:"role"`     // "master" or "secondary" / "backup"
	NodeRole      string                  `json:"nodeRole"` // "master" or "backup"
	Vrid          int                     `json:"vrid"`
	SyncInterface string                  `json:"syncInterface"`
	PeerIp        string                  `json:"peerIp"`
	PeerAddress   string                  `json:"peerAddress"`
	SyncPassword  string                  `json:"syncPassword"`
	Site          string                  `json:"site,omitempty"`
	VRRPInstances []VRRPInstanceConfig    `json:"vrrpInstances"`
	VirtualIps    []HAVirtualIP           `json:"virtualIps,omitempty"`
	ConntrackSync ConntrackSyncConfig     `json:"conntrackSync"`
	SqliteSync    engine.SqliteSyncConfig `json:"sqliteSync"`
}

type haNotifyItem struct {
	state string
	done  chan struct{}
}

type HAEngine struct {
	mu               sync.Mutex
	applyMu          sync.Mutex
	transitionMu     sync.Mutex
	config           HAConfig
	sqliteSync       *engine.SqliteSyncManager
	nasManager       *engine.NasManager
	directoryManager *engine.DirectoryManager
	pluginManager    *engine.PluginManager
	listener         net.Listener
	sockPath         string
	notifyCh         chan haNotifyItem
	workerStop       chan struct{}
	workerDone       chan struct{}
	// Quorum write fencing (slice 3): fenceMu serializes machine
	// ticks/decisions; fenceProbeFn is the heartbeat test seam.
	fenceMu      sync.Mutex
	fence        *fencingState
	fenceProbeFn func(ctx context.Context, node engine.HaNodeConfig, port int) bool
}

func NewHAEngine(nasMgr *engine.NasManager) *HAEngine {
	syncMgr := engine.NewSqliteSyncManager()
	syncMgr.SetNasManager(nasMgr)
	return &HAEngine{
		sqliteSync: syncMgr,
		nasManager: nasMgr,
		sockPath:   "/run/eluvixos/ha.sock",
	}
}

func (e *HAEngine) SetK3sManager(km *engine.K3sManager) {
	if e.sqliteSync != nil {
		e.sqliteSync.SetK3sManager(km)
	}
}

func (e *HAEngine) SetDirectoryManager(dm *engine.DirectoryManager) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.directoryManager = dm
}

func (e *HAEngine) SetPluginManager(pm *engine.PluginManager) {
	e.mu.Lock()
	e.pluginManager = pm
	syncMgr := e.sqliteSync
	e.mu.Unlock()
	if syncMgr != nil {
		syncMgr.SetPluginManager(pm)
	}
}

func formatLdapsPeerURI(peerIP string) string {
	if strings.TrimSpace(peerIP) == "" {
		return ""
	}
	return "ldaps://" + net.JoinHostPort(strings.TrimSpace(peerIP), "636")
}

func isSlapdActive() bool {
	if exec.Command("systemctl", "is-active", "--quiet", "slapd").Run() == nil {
		return true
	}
	return exec.Command("pgrep", "-x", "slapd").Run() == nil
}

var haIsSlapdActiveFn = isSlapdActive

// haIsLDAPConfiguredForSyncFn is a test seam for the LDAP-sync
// gate in Apply (the production check stats absolute secret paths).
var haIsLDAPConfiguredForSyncFn = func(e *HAEngine) bool { return e.isLDAPConfiguredForSync() }

func (e *HAEngine) isLDAPConfiguredForSync() bool {
	e.mu.Lock()
	dm := e.directoryManager
	pm := e.pluginManager
	e.mu.Unlock()

	if pm != nil {
		if !pm.IsPluginEnabled("directory-ldap") {
			return false
		}
		_, replErr := os.Stat(engine.LDAPReplPassFile)
		return haIsSlapdActiveFn() || replErr == nil
	}
	if dm == nil {
		return false
	}
	_, replErr := os.Stat(engine.LDAPReplPassFile)
	return haIsSlapdActiveFn() && replErr == nil
}

func (e *HAEngine) StartSocketListener() error {
	e.mu.Lock()
	oldListener := e.listener
	oldStop := e.workerStop
	oldDone := e.workerDone
	e.listener = nil
	e.workerStop = nil
	e.workerDone = nil
	e.notifyCh = nil
	sockPath := e.sockPath
	e.mu.Unlock()

	if oldListener != nil {
		_ = oldListener.Close()
	}
	if oldStop != nil {
		close(oldStop)
		if oldDone != nil {
			<-oldDone
		}
	}

	_ = os.MkdirAll(filepath.Dir(sockPath), 0755)
	_ = os.Remove(sockPath)

	l, err := net.Listen("unix", sockPath)
	if err != nil {
		return fmt.Errorf("failed to listen on ha socket %s: %w", sockPath, err)
	}
	_ = os.Chown(sockPath, 0, 0)
	_ = os.Chmod(sockPath, 0600)

	notifyCh := make(chan haNotifyItem, 64)
	workerStop := make(chan struct{})
	workerDone := make(chan struct{})

	e.mu.Lock()
	e.listener = l
	e.notifyCh = notifyCh
	e.workerStop = workerStop
	e.workerDone = workerDone
	e.mu.Unlock()

	go e.runNotifyWorker(notifyCh, workerStop, workerDone)

	slog.Info("HA Engine state transition socket listening", "path", sockPath)

	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go e.handleNotificationConn(conn, notifyCh, workerStop)
		}
	}()

	return nil
}

func (e *HAEngine) runNotifyWorker(notifyCh <-chan haNotifyItem, stopCh <-chan struct{}, doneCh chan<- struct{}) {
	defer close(doneCh)
	for {
		select {
		case <-stopCh:
			return
		case item := <-notifyCh:
			e.OnTransition(item.state)
			close(item.done)
		}
	}
}

// haExpectedPeerUID restricts HA notify socket callers to UID 0 (root) in production;
// overridden strictly in unit tests running unprivileged.
var haExpectedPeerUID uint32

func (e *HAEngine) handleNotificationConn(conn net.Conn, notifyCh chan<- haNotifyItem, stopCh <-chan struct{}) {
	defer conn.Close()

	// Verify peer credentials: only expected UID (root UID 0 in production) is allowed to send transitions
	if uconn, ok := conn.(*net.UnixConn); ok {
		raw, err := uconn.SyscallConn()
		if err != nil {
			slog.Warn("Rejecting HA socket connection: failed to access raw conn", "error", err)
			_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
			_, _ = conn.Write([]byte("ERR: unauthorized\n"))
			return
		}
		var credErr error
		authorized := false
		expectedUID := haExpectedPeerUID
		if ctrlErr := raw.Control(func(fd uintptr) {
			ucred, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
			if err != nil {
				credErr = err
				return
			}
			if ucred.Uid != expectedUID {
				credErr = fmt.Errorf("unauthorized caller uid %d, expected %d", ucred.Uid, expectedUID)
				return
			}
			authorized = true
		}); ctrlErr != nil && credErr == nil {
			credErr = ctrlErr
		}
		if credErr != nil || !authorized {
			slog.Warn("Rejecting HA socket connection from unauthorized peer", "error", credErr)
			_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
			_, _ = conn.Write([]byte("ERR: unauthorized\n"))
			return
		}
	}

	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	scanner := bufio.NewScanner(io.LimitReader(conn, 4096))
	if scanner.Scan() {
		rawLine := strings.TrimSpace(scanner.Text())
		// F9 break-glass: local root-only socket only, never the
		// remote console API.
		if reply, handled := e.handleFencingSocketCommand(rawLine); handled {
			_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
			_, _ = conn.Write([]byte(reply))
			return
		}
		state := strings.ToUpper(rawLine)
		if state == "MASTER" || state == "BACKUP" || state == "FAULT" {
			slog.Info("Received HA state transition from notify socket", "state", state)
			item := haNotifyItem{state: state, done: make(chan struct{})}
			select {
			case notifyCh <- item:
			case <-stopCh:
				_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
				_, _ = conn.Write([]byte("ERR: shutting down\n"))
				return
			}
			select {
			case <-item.done:
				_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
				_, _ = conn.Write([]byte("OK\n"))
			case <-stopCh:
				_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
				_, _ = conn.Write([]byte("ERR: shutting down\n"))
			}
		} else {
			slog.Warn("Ignoring unrecognized state transition", "state", state)
			_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
			_, _ = conn.Write([]byte("ERR: invalid state\n"))
		}
	}
}

func (e *HAEngine) OnTransition(state string) {
	e.transitionMu.Lock()
	defer e.transitionMu.Unlock()

	e.mu.Lock()
	cfg := e.config
	dm := e.directoryManager
	e.mu.Unlock()

	slog.Info("HAEngine handling transition", "state", state)
	isSingleNodeEdgeGuard := hasTrackHostedEdgeIP(cfg) && strings.TrimSpace(cfg.PeerIp) == "" && strings.TrimSpace(cfg.PeerAddress) == ""
	if isSingleNodeEdgeGuard {
		slog.Info("Single-node Hosted Edge VRRP guard transition", "state", state)
		if state == "FAULT" || state == "BACKUP" {
			if currentRuntimeMode == engine.ModeAppliance {
				for _, inst := range cfg.VRRPInstances {
					iface := strings.TrimSpace(inst.Interface)
					if iface == "" {
						iface = "br-lan"
					}
					for _, vip := range inst.VirtualIps {
						addrTok := strings.Fields(strings.TrimSpace(vip))
						if len(addrTok) == 0 {
							continue
						}
						vipIP := strings.SplitN(addrTok[0], "/", 2)[0]
						if net.ParseIP(vipIP) != nil {
							_ = exec.Command("ip", "neigh", "flush", "to", vipIP, "dev", iface).Run()
						}
					}
				}
				if err := applyBootInterfaces(); err != nil {
					slog.Warn("Post-VRRP single-node boot interface reconcile warning", "error", err)
				}
				if err := ReconcileStaticRoutes(); err != nil {
					slog.Warn("Post-VRRP single-node static route reconcile warning", "error", err)
				}
				go func() {
					ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
					defer cancel()
					_ = engine.SyncSubordinateEdgeViaController(ctx)
				}()
			}
		}
		return
	}
	if !hasTrackHostedEdgeIP(cfg) {
		if state == "BACKUP" || state == "FAULT" {
			if err := engine.SetEdgeWanPortGate("tap-edge-wan", false); err != nil {
				slog.Debug("HA WAN port gate disable skipped or failed", "error", err)
			}
		} else if state == "MASTER" {
			if err := engine.SetEdgeWanPortGate("tap-edge-wan", true); err != nil {
				slog.Debug("HA WAN port gate enable skipped or failed", "error", err)
			}
		}
	} else {
		slog.Debug("Preserving tap-edge-wan forwarding for local Hosted Edge failover", "state", state)
	}

	if cfg.Enabled && cfg.ConntrackSync.Enabled {
		if _, err := exec.LookPath("conntrackd"); err == nil {
			ctCtx, ctCancel := context.WithTimeout(context.Background(), 5*time.Second)
			if state == "MASTER" {
				for _, arg := range []string{"-c", "-f", "-R"} {
					if err := exec.CommandContext(ctCtx, "conntrackd", arg).Run(); err != nil {
						slog.Debug("conntrackd master transition skipped or failed", "flag", arg, "error", err)
					}
				}
			} else if state == "BACKUP" || state == "FAULT" {
				for _, arg := range []string{"-t", "-n"} {
					if err := exec.CommandContext(ctCtx, "conntrackd", arg).Run(); err != nil {
						slog.Debug("conntrackd backup transition skipped or failed", "flag", arg, "error", err)
					}
				}
			}
			ctCancel()
		}
	}

	e.sqliteSync.OnStateChange(state)
	if dm != nil {
		serverID := 1
		if strings.ToLower(cfg.Role) == "secondary" || strings.ToLower(cfg.Role) == "backup" {
			serverID = 2
		}
		if topology, err := engine.ResolveHaTopology(cfg.Enabled, cfg.NodeId, cfg.Nodes, cfg.PeerAddress, cfg.PeerIp); err == nil && topology.Declared {
			serverID = topology.ServerID
		}
		peerURI := formatLdapsPeerURI(cfg.PeerIp)
		dm.SetHAState(cfg.Enabled, state, serverID, peerURI)
	}
	if e.nasManager != nil {
		if state == "MASTER" {
			e.nasManager.PromoteFailoverMaster()
		} else if state == "BACKUP" || state == "FAULT" {
			e.nasManager.DemoteFailoverBackup()
		}
	}
}

// SyncTrustStatus reports the HA sync trust state (PKI enrollment,
// transports, payload-signing policy) for the agent API (D-04 Phase 3).
func (e *HAEngine) SyncTrustStatus() engine.SyncTrustStatus {
	var st engine.SyncTrustStatus
	if e.sqliteSync != nil {
		st = e.sqliteSync.TrustStatus()
	}
	e.mu.Lock()
	cfg := e.config
	e.mu.Unlock()
	if topology, err := engine.ResolveHaTopology(cfg.Enabled, cfg.NodeId, cfg.Nodes, cfg.PeerAddress, cfg.PeerIp); err == nil {
		status := topology.Status()
		st.Topology = &status
	}
	st.Fencing = e.FencingStatus()
	return st
}

func (e *HAEngine) Apply(cfg HAConfig) error {
	e.applyMu.Lock()
	defer e.applyMu.Unlock()

	// Quorum write fencing config (F1-F10) is validated
	// fail-closed before anything else, including the disabled-HA
	// path: fencing enabled on a disabled HA / legacy pair /
	// VIP-less topology is a silent no-op the TS schema fences,
	// and out-of-bounds timeouts are rejected either way.
	hasVip := false
	for _, inst := range cfg.VRRPInstances {
		for _, vip := range inst.VirtualIps {
			if strings.TrimSpace(vip) != "" {
				hasVip = true
			}
		}
	}
	for _, vip := range cfg.VirtualIps {
		if strings.TrimSpace(vip.IP) != "" {
			hasVip = true
		}
	}
	wasFencingEndpoint := engine.FencingDirectoryURI() != ""
	fencing, err := engine.ValidateHaFencingConfig(cfg.Enabled, len(cfg.Nodes), hasVip, cfg.Fencing)
	if err != nil {
		return err
	}
	cfg.Fencing = fencing

	if !cfg.Enabled {
		e.configureFencing(cfg, engine.ResolvedHaTopology{})
		e.mu.Lock()
		e.config = cfg
		dm := e.directoryManager
		e.mu.Unlock()

		slog.Info("High Availability is disabled. Stopping Keepalived, Conntrackd, and SQLite sync.")
		_, _ = stopSystemService("keepalived")
		_, _ = stopSystemService("conntrackd")
		e.sqliteSync.Stop()
		if dm != nil {
			dm.SetHAState(false, "MASTER", 1, "")
		}
		return nil
	}

	slog.Info("Applying High Availability (HA) Configuration", "role", cfg.Role, "nodeRole", cfg.NodeRole, "vrid", cfg.Vrid)

	// N-node topology (4.13): a declared topology is validated
	// fail-closed before any service is touched, and is the source
	// of truth for role/primary peer/serverID. Invalid topologies
	// fail the apply; a degraded 2-node topology only warns (N5).
	topology, err := engine.ResolveHaTopology(cfg.Enabled, cfg.NodeId, cfg.Nodes, cfg.PeerAddress, cfg.PeerIp)
	if err != nil {
		return fmt.Errorf("ha topology: %w", err)
	}
	for _, warning := range topology.Assessment.Warnings {
		slog.Warn("HA topology assessment", "label", topology.Assessment.Label, "warning", warning)
	}
	if topology.Declared {
		cfg.Role = topology.Local.Role
		cfg.NodeRole = topology.Local.Role
		if cfg.PeerIp == "" {
			cfg.PeerIp = topology.PrimaryPeer
		}
		slog.Info("HA declared topology",
			"label", topology.Assessment.Label,
			"nodeId", topology.Local.ID,
			"nodeCount", topology.Assessment.NodeCount,
			"quorumSize", topology.Assessment.QuorumSize,
			"serverId", topology.ServerID,
			"primaryPeer", topology.PrimaryPeer)
	}

	// F5 SSSD VIP endpoint must be set before the syncrepl
	// configurator renders SSSD below; flag-off clears it.
	if cfg.Fencing.Enabled {
		engine.SetFencingDirectoryEndpoint(true, e.fencingVIP(cfg))
	} else {
		engine.SetFencingDirectoryEndpoint(false, "")
	}

	// Normalize Role / NodeRole
	role := strings.ToLower(cfg.Role)
	if role == "" {
		role = strings.ToLower(cfg.NodeRole)
	}
	if role == "" {
		role = "master"
	}
	cfg.Role = role

	// Normalize PeerIp / PeerAddress
	if cfg.PeerIp == "" && cfg.PeerAddress != "" {
		cfg.PeerIp = cfg.PeerAddress
	}
	if cfg.ConntrackSync.PeerAddress == "" && cfg.PeerIp != "" {
		cfg.ConntrackSync.PeerAddress = cfg.PeerIp
	}
	if cfg.ConntrackSync.Interface == "" && cfg.SyncInterface != "" {
		cfg.ConntrackSync.Interface = cfg.SyncInterface
	}

	if cfg.Fencing.Enabled && len(cfg.VRRPInstances) == 0 && cfg.SyncInterface == "" && cfg.PeerIp == "" {
		return fmt.Errorf("ha.fencing.enabled but HA is unconfigured (no VRRP instances, syncInterface, or peerIp): fencing that never runs is a silent no-op")
	}
	if !topology.Declared && cfg.SyncInterface == "" && cfg.PeerIp == "" && len(cfg.VRRPInstances) == 0 && cfg.ConntrackSync.Interface == "" {
		e.configureFencing(cfg, topology)
		e.mu.Lock()
		e.config = cfg
		dm := e.directoryManager
		e.mu.Unlock()

		slog.Info("High Availability is enabled in plugin manifest but unconfigured (no VRRP instances, syncInterface, or peerIp); leaving keepalived and conntrackd stopped until configured.")
		_, _ = stopSystemService("keepalived")
		_, _ = stopSystemService("conntrackd")
		e.sqliteSync.Stop()
		if dm != nil {
			dm.SetHAState(false, "MASTER", 1, "")
		}
		return nil
	}

	devMap := loadInterfaceDeviceMap()
	// M4: a configured interface that resolves to nothing (a
	// placeholder name like "auto", or a logical name whose mapping
	// was deleted/disabled) used to be stored back as "" and then
	// silently replaced by "eth0" in the generators — VRRP and
	// conntrackd bound to the wrong interface while Apply returned
	// nil. Only an UNSET interface may fall back to eth0; a
	// set-but-unresolvable one fails the apply instead.
	if cfg.SyncInterface != "" {
		if resolved := resolveInterfaceDevice(cfg.SyncInterface, devMap); resolved == "" {
			return fmt.Errorf("HA sync interface %q does not resolve to a network device", cfg.SyncInterface)
		} else {
			cfg.SyncInterface = resolved
		}
	}
	if cfg.ConntrackSync.Interface != "" {
		if resolved := resolveInterfaceDevice(cfg.ConntrackSync.Interface, devMap); resolved == "" {
			return fmt.Errorf("HA conntrack sync interface %q does not resolve to a network device", cfg.ConntrackSync.Interface)
		} else {
			cfg.ConntrackSync.Interface = resolved
		}
	}
	for i := range cfg.VRRPInstances {
		if cfg.VRRPInstances[i].Interface != "" {
			if resolved := resolveInterfaceDevice(cfg.VRRPInstances[i].Interface, devMap); resolved == "" {
				return fmt.Errorf("HA VRRP instance %d interface %q does not resolve to a network device", i, cfg.VRRPInstances[i].Interface)
			} else {
				cfg.VRRPInstances[i].Interface = resolved
			}
		}
	}

	for _, field := range []string{cfg.SyncInterface, cfg.PeerIp, cfg.SyncPassword, cfg.ConntrackSync.Interface, cfg.ConntrackSync.PeerAddress} {
		if strings.ContainsAny(field, "\n\r\"'{};#! \t") {
			return fmt.Errorf("invalid characters in HA configuration: %q", field)
		}
	}
	if cfg.PeerIp != "" && net.ParseIP(cfg.PeerIp) == nil {
		return fmt.Errorf("invalid HA peer IP address: %q", cfg.PeerIp)
	}
	if cfg.ConntrackSync.PeerAddress != "" && net.ParseIP(cfg.ConntrackSync.PeerAddress) == nil {
		return fmt.Errorf("invalid conntrack sync peer IP address: %q", cfg.ConntrackSync.PeerAddress)
	}

	if err := e.generateKeepalived(cfg); err != nil {
		return fmt.Errorf("keepalived: %w", err)
	}

	if cfg.ConntrackSync.Enabled {
		if err := e.generateConntrackd(cfg); err != nil {
			return fmt.Errorf("conntrackd: %w", err)
		}
	}

	e.mu.Lock()
	e.config = cfg
	dm := e.directoryManager
	e.mu.Unlock()

	// A-M3: HA component failures are returned, not merely logged.
	// ApplyBundle fails the bundle on this error instead of entering
	// pending-confirm and promoting a configuration whose VRRP,
	// syncrepl, or sync daemon never actually applied.
	var applyErrs []error

	slog.Info("Restarting HA services (Keepalived & Conntrackd)")
	if out, err := reloadOrRestartService("keepalived"); err != nil {
		slog.Warn("Failed to reload keepalived", "error", err, "output", string(out))
		applyErrs = append(applyErrs, fmt.Errorf("keepalived reload: %w (output: %s)", err, strings.TrimSpace(string(out))))
	}

	if cfg.ConntrackSync.Enabled {
		if out, err := reloadOrRestartService("conntrackd"); err != nil {
			slog.Warn("Failed to reload conntrackd", "error", err, "output", string(out))
			applyErrs = append(applyErrs, fmt.Errorf("conntrackd reload: %w (output: %s)", err, strings.TrimSpace(string(out))))
		}
	} else {
		_, _ = stopSystemService("conntrackd")
	}

	// Configure Chrony NTP peering with HA peers to keep CSN clocks strictly synchronized
	chronyPeers := []string{cfg.PeerIp}
	if topology.Declared {
		chronyPeers = topology.PeerAddresses()
	}
	if cfg.PeerIp != "" {
		chronyDir := "/etc/chrony/conf.d"
		if _, err := os.Stat(chronyDir); os.IsNotExist(err) {
			if st, err2 := os.Stat("/etc/chrony.d"); err2 == nil && st.IsDir() {
				chronyDir = "/etc/chrony.d"
			}
		}
		_ = os.MkdirAll(chronyDir, 0755)
		chronyPeerConf := engine.ChronyHaPeerConf(chronyPeers)
		_ = os.WriteFile(filepath.Join(chronyDir, "axonwall-ha.conf"), []byte(chronyPeerConf), 0644)
		_, _ = reloadOrRestartService("chrony")
	}

	// Configure OpenLDAP Multi-Provider syncrepl over mTLS (ldaps://<peerIp>:636)
	serverID := 1
	haState := "MASTER"
	if cfg.Role == "secondary" || cfg.Role == "backup" {
		serverID = 2
		haState = "BACKUP"
	}
	if topology.Declared {
		// Unique per node; the pair case keeps legacy 1/2.
		serverID = topology.ServerID
	}
	peerURI := formatLdapsPeerURI(cfg.PeerIp)
	if dm != nil {
		dm.SetHAState(true, haState, serverID, peerURI)
	}
	if cfg.PeerIp != "" {
		localSyncIP := resolveInterfaceIPForPeer(cfg.SyncInterface, cfg.PeerIp)
		if serverID == 1 {
			var pkiErr error
			if topology.Declared {
				// SANs for the sync interface address plus every
				// declared node, so mTLS validates to any peer.
				sanIPs := append([]string{localSyncIP, topology.Local.Address}, topology.PeerAddresses()...)
				// Slice 4: fencing adds the directory VIP as a
				// SAN so LDAPS to the VIP validates (F5).
				sanIPs = engine.HaPkiSanIPs(sanIPs, cfg.Fencing.Enabled, e.fencingVIP(cfg))
				pkiErr = haEnsurePKICertsForNodesFn("axonwall-ha", sanIPs)
			} else {
				pkiErr = haEnsurePKICertsFn("axonwall-ha", localSyncIP, cfg.PeerIp)
			}
			if err := pkiErr; err != nil {
				slog.Warn("Failed to ensure HA PKI certificates", "error", err)
				applyErrs = append(applyErrs, fmt.Errorf("ha pki certs: %w", err))
			}
		} else {
			peerPort := cfg.SqliteSync.PeerPort
			if peerPort <= 0 {
				peerPort = cfg.SqliteSync.ListenPort
			}
			if peerPort <= 0 {
				peerPort = 9876
			}
			authToken := cfg.SqliteSync.AuthToken
			if authToken == "" && cfg.SyncPassword != "" {
				authToken = cfg.SyncPassword
			}
			if _, err := os.Stat(engine.HAPKIPeerCertPath); os.IsNotExist(err) {
				var enrollErr error
				if topology.Declared {
					extraIPs := append([]string{topology.Local.Address}, topology.PeerAddresses()...)
					extraIPs = engine.HaPkiSanIPs(extraIPs, cfg.Fencing.Enabled, e.fencingVIP(cfg))
					_, enrollErr = haEnrollPKIFromPeerWithExtraIPsFn(cfg.PeerIp, peerPort, authToken, extraIPs)
				} else {
					_, enrollErr = haEnrollPKIFromPeerFn(cfg.PeerIp, peerPort, authToken)
				}
				if enrollErr != nil {
					slog.Warn("Initial HA PKI enrollment from peer deferred (backup poller will retry)", "peer", cfg.PeerIp, "error", enrollErr)
				} else {
					slog.Info("Enrolled HA PKI from primary peer during HA apply", "peer", cfg.PeerIp)
				}
			}
		}
		if haIsLDAPConfiguredForSyncFn(e) {
			baseDN, _, _ := engine.ResolveOrCreateBaseDN("axonwall.local")
			if serverID == 1 || engine.HasHAPKI() {
				var syncreplErr error
				if topology.Declared {
					syncreplErr = haConfigureSyncreplPeersFn(serverID, topology.PeerAddresses(), baseDN)
				} else {
					syncreplErr = haConfigureSyncreplFn(serverID, cfg.PeerIp, baseDN)
				}
				if err := syncreplErr; err != nil {
					slog.Warn("Failed to configure OpenLDAP multi-provider syncrepl", "error", err)
					applyErrs = append(applyErrs, fmt.Errorf("syncrepl: %w", err))
				}
			}
		} else {
			slog.Debug("Skipping OpenLDAP syncrepl configuration: OpenLDAP directory sync is not enabled/configured")
		}
	}

	// Apply Distributed SQLite Sync
	if cfg.Fencing.Enabled && !cfg.SqliteSync.Enabled {
		// Heartbeat-only sync manager: mTLS status server (F7
		// target) without enabling the data pulls sqliteSync
		// being off turned off.
		hb := cfg.SqliteSync
		hb.Enabled = true
		hb.HeartbeatOnly = true
		hb.FencingEnabled = true
		hb.FencingNodeID = topology.Local.ID
		hb.FencingVip = e.fencingVIP(cfg)
		hb.NodeRole = topology.Local.Role
		if hb.PeerAddress == "" {
			hb.PeerAddress = cfg.PeerIp
		}
		if hb.AuthToken == "" {
			hb.AuthToken = cfg.SyncPassword
		}
		if hb.AuthToken == "" {
			slog.Warn("HA fencing heartbeat has no sync token configured; peers will not count toward quorum until sqliteSync.authToken/syncPassword is set")
		}
		if err := e.sqliteSync.ApplyConfig(hb); err != nil {
			slog.Error("Failed to start fencing heartbeat server", "error", err)
			applyErrs = append(applyErrs, fmt.Errorf("fencing heartbeat: %w", err))
		}
	} else if cfg.SqliteSync.Enabled {
		cfg.SqliteSync.FencingEnabled = cfg.Fencing.Enabled
		cfg.SqliteSync.FencingNodeID = topology.Local.ID
		cfg.SqliteSync.FencingVip = e.fencingVIP(cfg)
		if topology.Declared {
			cfg.SqliteSync.NodeRole = topology.Local.Role
			cfg.SqliteSync.ServerID = topology.ServerID
			cfg.SqliteSync.SyncreplPeerAddresses = topology.PeerAddresses()
			if cfg.SqliteSync.LocalAddress == "" {
				cfg.SqliteSync.LocalAddress = topology.Local.Address
			}
			if cfg.Fencing.Enabled && len(cfg.SqliteSync.Peers) == 0 {
				// F5: sync source follows the effective authority,
				// which may be any declared peer, not just the
				// primary; the epoch guard picks among candidates.
				for _, peer := range topology.Peers {
					cfg.SqliteSync.Peers = append(cfg.SqliteSync.Peers, engine.SyncPeerEndpoint{Address: peer.Address, Name: peer.ID})
				}
			}
		}
		if cfg.SqliteSync.NodeRole == "" {
			if cfg.Role == "master" || cfg.Role == "primary" {
				cfg.SqliteSync.NodeRole = "master"
			} else {
				cfg.SqliteSync.NodeRole = "backup"
			}
		}
		if cfg.SqliteSync.PeerAddress == "" && cfg.PeerIp != "" {
			cfg.SqliteSync.PeerAddress = cfg.PeerIp
		}
		if cfg.SqliteSync.AuthToken == "" && cfg.SyncPassword != "" {
			cfg.SqliteSync.AuthToken = cfg.SyncPassword
		}
		if err := e.sqliteSync.ApplyConfig(cfg.SqliteSync); err != nil {
			slog.Error("Failed to apply SQLite sync config", "error", err)
			applyErrs = append(applyErrs, fmt.Errorf("sqlite sync: %w", err))
		}
	} else if !cfg.Fencing.Enabled {
		e.sqliteSync.Stop()
	}
	if (cfg.Fencing.Enabled || wasFencingEndpoint) && dm != nil {
		// On: render VIP. On->off transition: render today's
		// endpoint back (endpoint already cleared above).
		if err := dm.RefreshSSSDForFencing(); err != nil {
			slog.Warn("HA fencing SSSD VIP render failed", "error", err)
			applyErrs = append(applyErrs, fmt.Errorf("fencing sssd vip: %w", err))
		}
	}
	// Arm/tear down fencing last: hooks + heartbeat goroutine see
	// the final sync config and topology.
	e.configureFencing(cfg, topology)

	// The chrony NTP peering reload above stays best-effort: a stale
	// NTP peer does not invalidate the HA configuration itself.
	if len(applyErrs) > 0 {
		return errors.Join(applyErrs...)
	}
	return nil
}

func (e *HAEngine) ApplyFromJSON(content []byte) error {
	var cfg HAConfig
	if err := json.Unmarshal(content, &cfg); err != nil {
		return fmt.Errorf("failed to parse HA config json: %w", err)
	}
	return e.Apply(cfg)
}

// SeedDirectoryHAStateFromJSON sets the DirectoryManager's initial HA role,
// server ID, and peer URI from persisted ha_config.json before startup bind
// checks or OpenLDAP bootstrap run, so a BACKUP node never performs directory
// mutations during the window before HAEngine.Apply completes.
func SeedDirectoryHAStateFromJSON(dm *engine.DirectoryManager, content []byte) {
	if dm == nil || len(content) == 0 {
		return
	}
	var cfg HAConfig
	if err := json.Unmarshal(content, &cfg); err != nil || !cfg.Enabled {
		return
	}
	serverID := 1
	haState := "MASTER"
	if strings.EqualFold(cfg.Role, "secondary") || strings.EqualFold(cfg.Role, "backup") {
		serverID = 2
		haState = "BACKUP"
	}
	if topology, err := engine.ResolveHaTopology(cfg.Enabled, cfg.NodeId, cfg.Nodes, cfg.PeerAddress, cfg.PeerIp); err == nil && topology.Declared {
		serverID = topology.ServerID
		if strings.EqualFold(topology.Local.Role, "backup") {
			haState = "BACKUP"
		} else {
			haState = "MASTER"
		}
	}
	dm.SetHAState(true, haState, serverID, formatLdapsPeerURI(cfg.PeerIp))
}

func (e *HAEngine) generateKeepalived(cfg HAConfig) error {
	// Declared topology (4.13) is the source of truth for role and
	// default priority, and switches >2-node instances to unicast
	// peer lists (mirrors the TS compiler). Legacy shapes keep
	// today's multicast output byte-for-byte.
	topology, err := engine.ResolveHaTopology(cfg.Enabled, cfg.NodeId, cfg.Nodes, cfg.PeerAddress, cfg.PeerIp)
	if err != nil {
		return fmt.Errorf("ha topology: %w", err)
	}
	state := "MASTER"
	defaultPriority := 100
	if cfg.Role == "secondary" || cfg.Role == "backup" {
		state = "BACKUP"
		defaultPriority = 50
	}
	if topology.Declared {
		if topology.Local.Role == "backup" {
			state = "BACKUP"
		} else {
			state = "MASTER"
		}
		defaultPriority = topology.Local.VrrpPriority
	}

	instances := filterVRRPInstancesForSite(cfg.VRRPInstances, cfg.Site)
	if len(instances) == 0 && len(cfg.VRRPInstances) == 0 {
		vrid := cfg.Vrid
		if vrid == 0 {
			vrid = 1
		}
		iface := cfg.SyncInterface
		if iface == "" {
			iface = "eth0"
		}
		instances = []VRRPInstanceConfig{
			{
				Name:         "VI_1",
				Vrid:         vrid,
				Interface:    iface,
				Priority:     defaultPriority,
				VirtualIps:   []string{"10.0.99.1/24"},
				AuthPassword: cfg.SyncPassword,
			},
		}
	}

	var conf strings.Builder
	conf.WriteString(`global_defs {
    router_id AXONWALL_HA_NODE
    script_user root
    enable_script_security
}

`)

	sanitizeRe := regexp.MustCompile(`[^a-zA-Z0-9_]`)
	usedNames := make(map[string]bool, len(instances))
	var groupInstances []string
	for i, inst := range instances {
		instName := sanitizeRe.ReplaceAllString(strings.TrimSpace(inst.Name), "_")
		if strings.Trim(instName, "_") == "" {
			instName = fmt.Sprintf("VI_%d", i+1)
		}
		base := instName
		suffix := 2
		for usedNames[instName] {
			instName = fmt.Sprintf("%s_%d", base, suffix)
			suffix++
		}
		usedNames[instName] = true
		groupInstances = append(groupInstances, instName)
	}

	var hostedEdgeUserDataRaw string
	if hostedEdgeUserDataPath != "" {
		if b, rErr := os.ReadFile(hostedEdgeUserDataPath); rErr == nil {
			hostedEdgeUserDataRaw = string(b)
		}
	}

	wroteEdgeCheckScript := false
	scriptNames := make([]string, len(instances))
	for i, inst := range instances {
		rawTrack := strings.TrimSpace(inst.TrackHostedEdgeIP)
		useEdgeVmProcCheck := false
		if rawTrack == "" {
			rawTrack, useEdgeVmProcCheck = inferHostedEdgeGuardForVRRP(inst, hostedEdgeUserDataRaw)
			if rawTrack != "" {
				slog.Info("HA auto-inferred Hosted Edge health track IP for VRRP instance", "instance", groupInstances[i], "trackIp", rawTrack)
			} else if useEdgeVmProcCheck {
				slog.Warn("HA auto-protected Hosted Edge VIP using VM process health check", "instance", groupInstances[i])
			}
		}
		if rawTrack == "" && !useEdgeVmProcCheck {
			continue
		}
		if useEdgeVmProcCheck {
			scriptName := "chk_edge_down_" + groupInstances[i]
			scriptNames[i] = scriptName
			conf.WriteString(fmt.Sprintf(`vrrp_script %s {
    script "/bin/sh -c '! /usr/bin/pgrep -f axonwall-vm-100 >/dev/null 2>&1'"
    interval 2
    fall 1
    rise 2
}

`, scriptName))
			continue
		}
		if strings.ContainsAny(rawTrack, "\n\r\"'{};#! \t") {
			return fmt.Errorf("invalid VRRP instance %s trackHostedEdgeIp %q", groupInstances[i], inst.TrackHostedEdgeIP)
		}
		trackIP, _, _ := strings.Cut(rawTrack, "/")
		parsedTrack := net.ParseIP(strings.TrimSpace(trackIP))
		if parsedTrack == nil {
			return fmt.Errorf("invalid VRRP instance %s trackHostedEdgeIp %q", groupInstances[i], inst.TrackHostedEdgeIP)
		}
		if !wroteEdgeCheckScript {
			if err := ensureEdgeCheckScript(); err != nil {
				return err
			}
			wroteEdgeCheckScript = true
		}
		scriptName := "chk_edge_down_" + groupInstances[i]
		scriptNames[i] = scriptName
		conf.WriteString(fmt.Sprintf(`vrrp_script %s {
    script "%s %s"
    interval 2
    fall 1
    rise 2
}

`, scriptName, edgeCheckScriptPath, parsedTrack.String()))
	}

	var syncGroupInstances []string
	for i, inst := range instances {
		if !inst.IndependentSync {
			syncGroupInstances = append(syncGroupInstances, groupInstances[i])
		}
	}
	if len(syncGroupInstances) >= 2 {
		conf.WriteString("vrrp_sync_group VG1 {\n    group {\n")
		for _, name := range syncGroupInstances {
			conf.WriteString(fmt.Sprintf("        %s\n", name))
		}
		conf.WriteString(`    }
    notify_master "/usr/local/bin/axonwall-ha-notify MASTER"
    notify_backup "/usr/local/bin/axonwall-ha-notify BACKUP"
    notify_fault  "/usr/local/bin/axonwall-ha-notify FAULT"
}

`)
	}

	validKeepalivedDevRe := regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,14}$`)
	for i, inst := range instances {
		instName := groupInstances[i]
		iface := inst.Interface
		if iface == "" {
			iface = cfg.SyncInterface
		}
		if iface == "" {
			iface = "eth0"
		}
		vrid := inst.Vrid
		if vrid == 0 {
			vrid = cfg.Vrid
		}
		if vrid == 0 {
			vrid = i + 1
		}
		if vrid < 1 || vrid > 255 {
			return fmt.Errorf("invalid VRRP instance %s virtual_router_id %d: must be between 1 and 255", instName, vrid)
		}
		prio := inst.Priority
		if prio == 0 {
			prio = defaultPriority
		} else {
			if prio < 1 || prio > 255 {
				return fmt.Errorf("invalid VRRP instance %s priority %d: must be between 1 and 255", instName, prio)
			}
			if !topology.Declared && (cfg.Role == "secondary" || cfg.Role == "backup") {
				// Legacy pair cap: a backup must not outrank the
				// master. With a declared topology the unique
				// priorities define deterministic failover order
				// across backups, so capping every backup at 50
				// would destroy it.
				if prio >= 100 {
					prio = 50
				}
			}
		}
		pass := inst.AuthPassword
		if pass == "" {
			pass = cfg.SyncPassword
		}
		if strings.ContainsAny(iface+pass, "\n\r\"'{};#! \t") {
			return fmt.Errorf("invalid characters in VRRP instance %s", instName)
		}

		vips := inst.VirtualIps
		if len(vips) == 0 {
			vips = []string{"10.0.99.1/24"}
		}

		authBlock := ""
		if pass != "" {
			authBlock = fmt.Sprintf(`
    authentication {
        auth_type PASS
        auth_pass %s
    }
`, pass)
		}

		unicastBlock := ""
		if topology.Declared && len(topology.Nodes) > 2 {
			var ub strings.Builder
			fmt.Fprintf(&ub, "    unicast_src_ip %s\n    unicast_peer {\n", topology.Local.Address)
			for _, peer := range topology.PeerAddresses() {
				fmt.Fprintf(&ub, "        %s\n", peer)
			}
			ub.WriteString("    }\n")
			unicastBlock = ub.String()
		}

		instState := state
		if inst.IndependentSync {
			instState = "BACKUP"
		}
		conf.WriteString(fmt.Sprintf(`vrrp_instance %s {
    state %s
    interface %s
    virtual_router_id %d
    priority %d
    advert_int 1
%s%s`, instName, instState, iface, vrid, prio, unicastBlock, authBlock))

		var vipLines []string
		for _, vip := range vips {
			vip = strings.TrimSpace(vip)
			if vip == "" || strings.ContainsAny(vip, "\n\r\"'{};#") {
				continue
			}
			fields := strings.Fields(vip)
			if len(fields) == 0 {
				continue
			}
			addrToken := fields[0]
			if _, _, err := net.ParseCIDR(addrToken); err != nil && net.ParseIP(addrToken) == nil {
				continue
			}
			targetDev := iface
			if len(fields) == 3 && fields[1] == "dev" && validKeepalivedDevRe.MatchString(fields[2]) && !strings.Contains(fields[2], "..") {
				targetDev = fields[2]
			} else if len(fields) != 1 {
				continue
			}
			vipLines = append(vipLines, fmt.Sprintf("        %s dev %s\n", addrToken, targetDev))
		}
		if len(vipLines) > 0 {
			conf.WriteString("\n    virtual_ipaddress {\n")
			for _, line := range vipLines {
				conf.WriteString(line)
			}
			conf.WriteString("    }\n")
		}
		if scriptNames[i] != "" {
			conf.WriteString(fmt.Sprintf("\n    track_script {\n        %s\n    }\n", scriptNames[i]))
		}
		if len(syncGroupInstances) < 2 && !inst.IndependentSync {
			conf.WriteString(`    notify_master "/usr/local/bin/axonwall-ha-notify MASTER"
    notify_backup "/usr/local/bin/axonwall-ha-notify BACKUP"
    notify_fault  "/usr/local/bin/axonwall-ha-notify FAULT"
`)
		}

		conf.WriteString("}\n\n")
	}

	if err := os.MkdirAll(filepath.Dir(keepalivedConfPath), 0755); err != nil {
		return err
	}

	f, err := os.OpenFile(keepalivedConfPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return fmt.Errorf("failed to open keepalived.conf safely: %w", err)
	}
	defer f.Close()
	_, err = f.WriteString(conf.String())
	return err
}

func ensureEdgeCheckScript() error {
	if err := os.MkdirAll(filepath.Dir(edgeCheckScriptPath), 0755); err != nil {
		return fmt.Errorf("failed to prepare edge check script dir: %w", err)
	}
	scriptBody := `#!/bin/sh
IP="$1"
[ -n "$IP" ] || exit 1
case "$IP" in
  *:*) ! /usr/bin/ping -6 -c 1 -W 1 "$IP" >/dev/null 2>&1 ;;
  *)   ! /usr/bin/ping -c 1 -W 1 "$IP" >/dev/null 2>&1 ;;
esac
`
	f, err := os.OpenFile(edgeCheckScriptPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0755)
	if err != nil {
		return fmt.Errorf("failed to write %s: %w", edgeCheckScriptPath, err)
	}
	defer f.Close()
	if _, err := f.WriteString(scriptBody); err != nil {
		return err
	}
	return f.Chmod(0755)
}

func resolveInterfaceIP(ifaceName string, wantV6 bool) string {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return ""
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return ""
	}
	for _, addr := range addrs {
		var ip net.IP
		switch v := addr.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil || ip.IsLoopback() {
			continue
		}
		if wantV6 {
			if ip.To4() == nil && !ip.IsLinkLocalUnicast() {
				return ip.String()
			}
		} else if v4 := ip.To4(); v4 != nil {
			return v4.String()
		}
	}
	return ""
}

func resolveInterfaceIPv4(ifaceName string) string {
	return resolveInterfaceIP(ifaceName, false)
}

func resolveInterfaceIPForPeer(ifaceName, peerIP string) string {
	parsed := net.ParseIP(strings.TrimSpace(peerIP))
	if parsed != nil && parsed.To4() == nil {
		if v6 := resolveInterfaceIP(ifaceName, true); v6 != "" {
			return v6
		}
	}
	return resolveInterfaceIP(ifaceName, false)
}

func (e *HAEngine) generateConntrackd(cfg HAConfig) error {
	syncIface := cfg.ConntrackSync.Interface
	if syncIface == "" {
		syncIface = cfg.SyncInterface
	}
	if syncIface == "" {
		syncIface = "eth0"
	}
	peerIp := cfg.ConntrackSync.PeerAddress
	if peerIp == "" {
		peerIp = cfg.PeerIp
	}

	for _, field := range []string{syncIface, peerIp, cfg.ConntrackSync.Protocol, cfg.ConntrackSync.Mode, cfg.ConntrackSync.MulticastGroup} {
		if strings.ContainsAny(field, "\n\r\"'{};#! \t") {
			return fmt.Errorf("invalid characters in conntrackd configuration: %q", field)
		}
	}
	if peerIp != "" && net.ParseIP(peerIp) == nil {
		return fmt.Errorf("invalid conntrackd peer address: %q", peerIp)
	}
	if cfg.ConntrackSync.MulticastGroup != "" && net.ParseIP(cfg.ConntrackSync.MulticastGroup) == nil {
		return fmt.Errorf("invalid conntrackd multicast group: %q", cfg.ConntrackSync.MulticastGroup)
	}

	port := cfg.ConntrackSync.Port
	if port == 0 {
		port = 3780
	}
	if port < 1 || port > 65535 {
		return fmt.Errorf("invalid conntrackd port %d: must be between 1 and 65535", port)
	}
	bufSize := cfg.ConntrackSync.BufferSize
	if bufSize <= 0 {
		bufSize = 1249280
	}

	proto := strings.ToLower(strings.TrimSpace(cfg.ConntrackSync.Protocol))
	mode := strings.ToLower(strings.TrimSpace(cfg.ConntrackSync.Mode))
	transportBlock := ""

	switch {
	case proto == "udp" || proto == "tcp" || proto == "unicast" || (proto == "" && (mode == "unicast" || (mode != "multicast" && peerIp != ""))):
		if peerIp == "" {
			return fmt.Errorf("conntrackd unicast transport requires peer address")
		}
		blockName := "UDP"
		if proto == "tcp" {
			blockName = "TCP"
		}
		parsedPeer := net.ParseIP(peerIp)
		isV6 := parsedPeer != nil && parsedPeer.To4() == nil
		localIP := resolveInterfaceIP(syncIface, isV6)
		var addrLines strings.Builder
		if isV6 {
			if localIP != "" {
				addrLines.WriteString(fmt.Sprintf("        IPv6_address %s\n", localIP))
			}
			addrLines.WriteString(fmt.Sprintf("        IPv6_Destination_Address %s\n", peerIp))
		} else {
			if localIP != "" {
				addrLines.WriteString(fmt.Sprintf("        IPv4_address %s\n", localIP))
			}
			addrLines.WriteString(fmt.Sprintf("        IPv4_Destination_Address %s\n", peerIp))
		}
		transportBlock = fmt.Sprintf(`    %s {
%s        Port %d
        Interface %s
        SndSocketBuffer %d
        RcvSocketBuffer %d
        Checksum on
    }`, blockName, addrLines.String(), port, syncIface, bufSize, bufSize)
	case proto == "multicast" || proto == "":
		mcastAddr := strings.TrimSpace(cfg.ConntrackSync.MulticastGroup)
		if mcastAddr == "" {
			mcastAddr = "225.0.0.50"
		}
		parsedMcast := net.ParseIP(mcastAddr)
		isV6 := parsedMcast != nil && parsedMcast.To4() == nil
		localIP := resolveInterfaceIP(syncIface, isV6)
		var mcastLines strings.Builder
		if isV6 {
			mcastLines.WriteString(fmt.Sprintf("        IPv6_address %s\n", mcastAddr))
			if localIP != "" {
				mcastLines.WriteString(fmt.Sprintf("        IPv6_interface %s\n", localIP))
			}
		} else {
			mcastLines.WriteString(fmt.Sprintf("        IPv4_address %s\n", mcastAddr))
			if localIP != "" {
				mcastLines.WriteString(fmt.Sprintf("        IPv4_interface %s\n", localIP))
			}
		}
		transportBlock = fmt.Sprintf(`    Multicast {
%s        Interface %s
        SndSocketBuffer %d
        RcvSocketBuffer %d
        Checksum on
    }`, mcastLines.String(), syncIface, bufSize, bufSize)
	default:
		return fmt.Errorf("unsupported conntrackd protocol %q", cfg.ConntrackSync.Protocol)
	}

	ignoreEntries := []string{
		"            IPv4_address 127.0.0.1",
		"            IPv6_address ::1",
	}
	for _, ipStr := range cfg.ConntrackSync.FilterIgnoreIps {
		ipStr = strings.TrimSpace(ipStr)
		if ipStr == "" || strings.ContainsAny(ipStr, "\n\r\"'{};#! \t") {
			continue
		}
		if ipStr == "127.0.0.1" || ipStr == "::1" {
			continue
		}
		var parsed net.IP
		if ip, _, err := net.ParseCIDR(ipStr); err == nil {
			parsed = ip
		} else {
			parsed = net.ParseIP(ipStr)
		}
		if parsed == nil {
			continue
		}
		if parsed.To4() != nil {
			ignoreEntries = append(ignoreEntries, fmt.Sprintf("            IPv4_address %s", ipStr))
		} else {
			ignoreEntries = append(ignoreEntries, fmt.Sprintf("            IPv6_address %s", ipStr))
		}
	}

	conf := fmt.Sprintf(`Sync {
    Mode FTFW {
        DisableExternalCache Off
        CommitTimeout 1800
        PurgeTimeout 5
    }
    
%s
}

General {
    HashSize 32768
    HashLimit 131072
    LogFile on
    Syslog on
    LockFile /var/lock/conntrack.lock
    UNIX {
        Path /var/run/conntrackd.ctl
        Backlog 20
    }
    NetlinkBufferSize 2097152
    NetlinkBufferSizeMaxGrowth 8388608
    Filter From Userspace {
        Protocol Accept {
            TCP
            UDP
            ICMP
        }
        Address Ignore {
%s
        }
    }
}
`, transportBlock, strings.Join(ignoreEntries, "\n"))

	if err := os.MkdirAll(filepath.Dir(conntrackdConfPath), 0755); err != nil {
		return err
	}

	f, err := os.OpenFile(conntrackdConfPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return fmt.Errorf("failed to open conntrackd.conf safely: %w", err)
	}
	defer f.Close()
	_, err = f.Write([]byte(conf))
	return err
}

func (e *HAEngine) Stop() {
	e.teardownFencing()
	e.mu.Lock()
	l := e.listener
	sockPath := e.sockPath
	stopCh := e.workerStop
	doneCh := e.workerDone
	e.listener = nil
	e.notifyCh = nil
	e.workerStop = nil
	e.workerDone = nil
	e.mu.Unlock()

	if l != nil {
		_ = l.Close()
		_ = os.Remove(sockPath)
	}
	if stopCh != nil {
		close(stopCh)
		if doneCh != nil {
			<-doneCh
		}
	}
	e.sqliteSync.Stop()
}

func sendHANotification(state string) error {
	return sendHASocketLine(state)
}

func sendHASocketLine(line string) error {
	conn, err := net.DialTimeout("unix", "/run/eluvixos/ha.sock", 3*time.Second)
	if err != nil {
		return fmt.Errorf("failed to connect to axonwalld ha socket: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := fmt.Fprintf(conn, "%s\n", line); err != nil {
		return fmt.Errorf("failed to send notification: %w", err)
	}

	scanner := bufio.NewScanner(conn)
	if scanner.Scan() {
		reply := scanner.Text()
		if strings.HasPrefix(reply, "OK") {
			return nil
		}
		return fmt.Errorf("server reply: %s", reply)
	}
	// L7: a dropped connection (no reply) used to return nil, so the
	// keepalived notify path exited 0 and the MASTER/BACKUP/FAULT
	// transition was treated as delivered while the daemon never ran
	// OnTransition. A missing reply is a delivery failure.
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("no reply from axonwalld ha socket: %w", err)
	}
	return fmt.Errorf("no reply from axonwalld ha socket: connection closed without a reply")
}
