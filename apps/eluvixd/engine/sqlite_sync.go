package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type SqliteSyncConfig struct {
	Enabled               bool     `json:"enabled"`
	NodeRole              string   `json:"nodeRole"` // "master" or "backup"
	Mode                  string   `json:"mode"`     // "direct_stream" or "litestream"
	Databases             []string `json:"databases"`
	SyncIntervalSeconds   int      `json:"syncIntervalSeconds"`
	ListenPort            int      `json:"listenPort"`
	PeerAddress           string   `json:"peerAddress"`
	PeerPort              int      `json:"peerPort"`
	AuthToken             string   `json:"authToken"`
	Transport             string   `json:"transport"`             // "token-http" = legacy shared token over HTTP; "" or "mtls" = HA PKI mutual TLS (D-04 P1; default since P4)
	RequireSignedPayloads bool     `json:"requireSignedPayloads"` // reject unsigned /db and /state payloads from the peer (D-04 P2)
	LocalAddress          string   `json:"localAddress"`
	// TokenHTTPEnrollmentWindowSeconds bounds the cleartext token-HTTP
	// bootstrap (audit 2026-12-14 H-02): seconds after the first
	// token-HTTP start during which the pair may still serve token-HTTP
	// while HA PKI enrollment is pending. Zero selects the 24h default.
	TokenHTTPEnrollmentWindowSeconds int  `json:"tokenHttpEnrollmentWindowSeconds,omitempty"`
	AutoPromoteHeadscale             bool `json:"autoPromoteHeadscale"`
	CheckpointOnSync                 bool `json:"checkpointOnSync"`
	// ServerID is this node's unique OpenLDAP olcServerID in a
	// declared N-node topology (master 1, backups 2..N). Zero keeps
	// the legacy pair assignment (backup enrolls as serverID 2).
	ServerID int `json:"serverId,omitempty"`
	// SyncreplPeerAddresses lists every declared peer for
	// multi-provider syncrepl after PKI enrollment. Empty keeps
	// the legacy single-peer stanza against PeerAddress.
	SyncreplPeerAddresses []string `json:"syncreplPeerAddresses,omitempty"`
	// Peers lists additional HA Config Masters. The backup poller pulls from
	// whichever candidate (peerAddress + peers) reports nodeRole=master, so the
	// current VRRP MASTER is the single config writer for N masters.
	Peers []SyncPeerEndpoint `json:"peers,omitempty"`
	// LiveApply (default true) stages the master's cluster-scoped config for
	// live apply on backups via the console reconciler instead of only at failover.
	LiveApply *bool `json:"liveApply,omitempty"`
	// SyncPlugins (default true) mirrors cluster-scoped plugin enablement.
	SyncPlugins *bool `json:"syncPlugins,omitempty"`
	// FencingEnabled/FencingNodeID are set by the HA engine from
	// ha.fencing + the declared topology (slice 3), never from
	// DesiredState JSON directly. Enabled makes every node serve
	// the mTLS sync-status endpoint (the F7 heartbeat target) and
	// makes the poller accept sync only from the effective
	// authority at a current epoch (F5). Off = today's behaviour.
	FencingEnabled bool   `json:"-"`
	FencingNodeID  string `json:"-"`
	// FencingVip is the directory VIP (slice 4): enrollment
	// requests it as an extra IP SAN so LDAPS to the VIP
	// validates. Empty / fencing off = today's SAN set.
	FencingVip string `json:"-"`
	// HeartbeatOnly runs only the mTLS status server (F7 target)
	// when fencing is on but sqlite sync is disabled: no poller,
	// no state/db/zfs pulls the operator turned off.
	HeartbeatOnly bool `json:"-"`
}

// SyncPeerEndpoint is one additional HA Config Master.
type SyncPeerEndpoint struct {
	Address string `json:"address"`
	Port    int    `json:"port,omitempty"`
	Name    string `json:"name,omitempty"`
}

func boolDefaultTrue(b *bool) bool { return b == nil || *b }

type DatabaseStatus struct {
	Path    string `json:"path"`
	Size    int64  `json:"size"`
	Sha256  string `json:"sha256"`
	ModTime int64  `json:"modTime"`
}

type SyncStatusResponse struct {
	NodeRole  string           `json:"nodeRole"`
	Timestamp int64            `json:"timestamp"`
	Transport string           `json:"transport"`
	Databases []DatabaseStatus `json:"databases"`
	// SignsPayloads advertises that this node signs its /db and /state
	// payloads (audit D-04 Phase 4b). Peers require signatures from a
	// node that advertises signing, which lets enforcement distinguish
	// a current master from a pre-signing one. Absent (false) in
	// responses from pre-P4b builds.
	SignsPayloads      bool     `json:"signsPayloads"`
	ReplicatedDatasets []string `json:"replicatedDatasets,omitempty"`
	// Fencing identity (slice 3): heartbeat peers bind liveness to
	// the declared node id, and the sync epoch guard compares
	// FencingEpoch. Absent from pre-fencing builds / flag-off.
	NodeID         string `json:"nodeId,omitempty"`
	FencingEnabled bool   `json:"fencingEnabled,omitempty"`
	FencingEpoch   uint64 `json:"fencingEpoch,omitempty"`
}

// masterServerRetryDelay is the pause between bind retries of the HA
// sync master server (A-M7). Package variable so tests can shorten it.
var masterServerRetryDelay = 5 * time.Second

type SqliteSyncManager struct {
	mu                 sync.Mutex
	cfg                SqliteSyncConfig
	server             *http.Server
	serverGen          uint64 // generation of the running master server; stop/replace bumps it so a stale retry loop retires (A-M7)
	stopPoller         chan struct{}
	pollerRunning      bool
	pollerDone         chan struct{} // closed by the poller goroutine on exit; waited on by ApplyConfig/OnStateChange/Stop
	pollerCancel       context.CancelFunc
	litestreamCmd      *exec.Cmd
	k3sManager         *K3sManager
	nasManager         *NasManager
	lastZfsSync        time.Time
	lastZfsAttempt     time.Time
	zfsRetryBackoff    time.Duration
	effectiveTransport string // transport the master server is actually serving ("token-http" or "mtls")
	peerSignsPayloads  bool   // capability from the peer's latest sync status (D-04 P4b); set by the poller each round before any payload fetch
	roundPeer          string // HA Config Master selected as the active writer for the current poll round
	pluginManager         *PluginManager
	lastPluginSyncSha     string
	lastServiceSecretsSha string
	replicaSha            string
	replicaPeer        string
	replicaAt          time.Time
	pluginSyncAt       time.Time
	pluginSyncResult   []string
	// Fencing hooks (slice 3), installed by the HA engine; nil =
	// flag off, poller/status behaviour unchanged.
	fencingGuard    func(epoch uint64, sourceNodeID string) error
	fencingIdentity func() (nodeID string, epoch uint64, enabled bool)
	// tokenHTTPMu guards mtlsEnrolledOnce, tokenHTTPDeadlineAt and
	// tokenHTTPDeadlineLoaded. It is deliberately separate from m.mu:
	// startMasterServer is called with m.mu held (ApplyConfig,
	// OnStateChange, and the Batch4 test all hold it), and the
	// token-HTTP checks run from inside it — sharing m.mu deadlocked
	// the test suite (20-minute timeout, goroutine blocked in
	// tokenHTTPAllowed). No tokenHTTPMu-guarded code ever takes m.mu.
	tokenHTTPMu sync.Mutex
	// mtlsEnrolledOnce records that HA PKI mTLS has succeeded at least
	// once on this node. Audit 2026-12-14 (H-02): once enrollment has
	// succeeded, the node must never fall back to token-HTTP, even if
	// the PKI material later goes missing.
	mtlsEnrolledOnce bool
	// tokenHTTPDeadline is the cached end of the token-HTTP bootstrap
	// window (H-02), persisted in tokenHTTPDeadlineFile so restarts do
	// not extend it. tokenHTTPDeadlineLoaded reports whether the cached
	// value was read/computed.
	tokenHTTPDeadlineAt     time.Time
	tokenHTTPDeadlineLoaded bool
	// replicaStateVersion is the stateVersion of the last verified peer
	// state replica written by the poller (H-03); it becomes the local
	// version when the replica is promoted to the live state file.
	replicaStateVersion uint64
	// stateVersionMu serialises stateVersion record read/bump/write
	// (H-03) across the /state handler and the poller.
	stateVersionMu sync.Mutex
}

// hostScopedPlugins mirror packages/eluvixos_lib/src/compile/ha/sync-scope.ts:
// per-host duties (hypervisor, k3s/storage, attached UPS, workstation tools)
// that are NEVER synced between HA Config Masters.
var hostScopedPlugins = map[string]bool{
	"core-k3s":             true,
	"libvirt":              true,
	"lxc":                  true,
	"virt-manager":         true,
	"nut-ups":              true,
	"custom-kernel-studio": true,
	"cli-workstation":      true,
	"cli-emacs":            true,
	"cli-emacs-doom":       true,
	"cli-emacs-spacemacs":  true,
	"smartmontools":        true,
}

var (
	haHostScopedSections = []string{
		"capabilities",
		"virt",
		"hostedEdge",
		"ups",
		"nas",
		"k3s",
		"vow",
	}
	haPhysicalNetSections = []string{"interfaces", "vlans", "bridges", "bonds", "vrfs"}
	haSyncSectionGroups   = map[string][]string{
		"firewall": {"rules", "nat", "trafficShaper", "geoip", "crowdsec", "suricata", "tlsDecryption", "captivePortal"},
		"aliases":  {"aliases"},
		"dhcp":     {"dhcp"},
		"dns":      {"dns", "ddns", "mdnsReflector"},
		"vpn":      {"wireguard", "rosenpass", "ipsec", "openvpn", "headscale"},
	}
	haHostKeys = []string{
		"role", "nodeRole", "peerIp", "peerAddress", "peerPort",
		"syncInterface", "mtlsCert", "mtlsKey", "site", "maintenanceMode",
	}
	haSqliteSyncHostKeys = []string{"peerAddress", "peerPort", "peers", "localAddress", "listenPort"}
	haVrrpHostKeys       = []string{"priority", "interface", "nopreempt", "trackHostedEdgeIp"}
)

type SyncPluginEntry struct {
	ID      string `json:"id"`
	Enabled bool   `json:"enabled"`
}

type SyncPluginsResponse struct {
	Timestamp int64             `json:"timestamp"`
	Plugins   []SyncPluginEntry `json:"plugins"`
}

func NewSqliteSyncManager() *SqliteSyncManager {
	return &SqliteSyncManager{
		stopPoller: make(chan struct{}),
	}
}

// activePeerLocked returns the HA Config Master chosen for this poll round,
// falling back to the configured peerAddress. Caller holds m.mu.
func (m *SqliteSyncManager) activePeerLocked() string {
	if m.roundPeer != "" {
		return m.roundPeer
	}
	return m.cfg.PeerAddress
}

// SetPluginManager wires plugin enablement sync (master serves, backups mirror).
func (m *SqliteSyncManager) SetPluginManager(pm *PluginManager) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pluginManager = pm
}

func (m *SqliteSyncManager) SetK3sManager(km *K3sManager) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.k3sManager = km
}

func (m *SqliteSyncManager) SetNasManager(nm *NasManager) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nasManager = nm
}

// SetFencingHooks installs the epoch guard + identity provider.
// Passing nils (flag off) restores today's sync behaviour.
func (m *SqliteSyncManager) SetFencingHooks(guard func(epoch uint64, sourceNodeID string) error, identity func() (string, uint64, bool)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.fencingGuard = guard
	m.fencingIdentity = identity
}

// FencingHooks returns the installed fencing hooks (nil flag-off).
func (m *SqliteSyncManager) FencingHooks() (func(uint64, string) error, func() (string, uint64, bool)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.fencingGuard, m.fencingIdentity
}

// PeerHeartbeat probes one peer's sync-status endpoint over the
// existing HA PKI mTLS peer client (F7: no parallel PKI). It
// returns the status and the scheme actually used; the caller
// counts liveness only over https with a matching node id, so an
// unenrolled/token-http peer never counts toward quorum.
func (m *SqliteSyncManager) PeerHeartbeat(ctx context.Context, address string, port int) (*SyncStatusResponse, string, error) {
	m.mu.Lock()
	authToken := m.cfg.AuthToken
	m.mu.Unlock()
	if port <= 0 {
		port = 9876
	}
	client, scheme := m.peerClient(3 * time.Second)
	st, _, err := m.probePeerStatus(ctx, client, scheme, SyncPeerEndpoint{Address: address, Port: port}, authToken)
	return st, scheme, err
}

func (m *SqliteSyncManager) ApplyConfig(cfg SqliteSyncConfig) error {
	slog.Info("Applying SQLite Sync Configuration",
		"enabled", cfg.Enabled,
		"role", cfg.NodeRole,
		"mode", cfg.Mode,
		"databases", cfg.Databases,
	)

	// Stop existing services, then JOIN the old poller before starting
	// anything new. The wait runs without
	// holding m.mu: the winding-down poller still needs m.mu for its
	// snapshots, so waiting under the lock would deadlock.
	m.mu.Lock()
	m.stopInternal()
	done := m.pollerDone
	m.cfg = cfg
	m.mu.Unlock()
	if done != nil {
		<-done
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if !cfg.Enabled {
		slog.Info("SQLite Sync is disabled.")
		return nil
	}

	if cfg.HeartbeatOnly {
		return m.startMasterServer()
	}
	if cfg.Mode == "litestream" {
		if cfg.NodeRole == "master" {
			return m.startLitestream()
		}
		return nil
	}

	if cfg.NodeRole == "master" {
		return m.startMasterServer()
	}
	if cfg.FencingEnabled {
		// F7 heartbeat target on every node: a backup must answer
		// mTLS status probes or it never counts as live. Serving
		// is read-only; receivers enforce direction+epoch (F5),
		// so a fenced/stale node serving data cannot inject it.
		if err := m.startMasterServer(); err != nil {
			return err
		}
	}
	return m.startBackupPoller()
}

func (m *SqliteSyncManager) OnStateChange(state string) {
	// A-H3: stop the backup poller and JOIN it before starting the
	// master server. Previously stopInternal only closed the stop
	// channel, so a pollAndSync already in flight (status check, DB
	// download up to 60s) ran to completion and could rename a peer
	// database over the live one — and drop its WAL — after this node
	// had already started serving as master. The join waits without
	// holding m.mu (the poller needs m.mu while winding down), and
	// pollAndSync itself is stop/context-aware so the join cannot wait
	// out a hung download: cancelling the poller context aborts the
	// in-flight HTTP requests. The invariant this buys: every poller
	// database apply happens-before the master server starts, so no
	// apply can land after MASTER takeover.
	m.mu.Lock()
	enabled := m.cfg.Enabled
	m.stopInternal()
	done := m.pollerDone
	databases := append([]string(nil), m.cfg.Databases...)
	mode := m.cfg.Mode
	autoPromote := m.cfg.AutoPromoteHeadscale
	m.mu.Unlock()
	if done != nil {
		<-done
	}

	if !enabled {
		return
	}

	slog.Info("HA State transition notification received in SqliteSyncManager", "state", state)

	if state == "MASTER" {
		m.mu.Lock()
		m.cfg.NodeRole = "master"
		m.mu.Unlock()

		// Run SQLite checkpoint before taking over
		for _, db := range databases {
			if _, err := os.Stat(db); err == nil {
				_ = exec.Command("sqlite3", db, "PRAGMA wal_checkpoint(TRUNCATE);").Run()
			}
		}

		// A-M8: promote the verified peer state replica to the live
		// path now that the databases are checkpointed, before the
		// master server starts serving. The old code downloaded,
		// checksummed, and signature-verified peer state.json on
		// every poll and then never read it back, so a failover
		// served the new master's own stale state instead of the
		// peer's latest. A promotion failure is logged, not fatal:
		// refusing takeover entirely would leave no master at all,
		// which is worse than serving the local state.
		for _, livePath := range []string{"/etc/eluvixos/state.json", "/var/lib/eluvixos/state.json"} {
			// Bughunt 2026-12-21 DI-03: the poll path refuses peer
			// state with version <= local, but takeover used to
			// promote unconditionally, so a local edit made after
			// the last poll was overwritten at failover by the older
			// replica. Compare first; a replica that is not newer
			// than the local state is skipped. Version 0 means the
			// peer is pre-H-03 and carries no version: keep the old
			// compat behaviour (promote) in that case.
			m.mu.Lock()
			replicaVersion := m.replicaStateVersion
			m.mu.Unlock()
			if replicaVersion != 0 {
				if localVersion := m.localStateVersion(livePath); replicaVersion <= localVersion {
					slog.Warn("HA sync: skipping MASTER takeover promotion of stale peer state replica (version <= local version); keeping local state", "live", livePath, "replicaVersion", replicaVersion, "localVersion", localVersion)
					continue
				}
			}
			promoted, err := promoteStateReplicaFile(livePath, livePath+".ha-replica")
			if err != nil {
				slog.Warn("HA sync: failed to promote verified peer state replica", "live", livePath, "error", err)
			} else if promoted {
				// H-03: the promoted live file adopts the verified
				// replica's version, so this node does not serve a
				// stale version for state it just took over.
				m.setLocalStateVersion(livePath, replicaVersion)
				slog.Info("HA sync: promoted verified peer state replica to live state", "live", livePath)
			}
		}

		if autoPromote {
			slog.Info("Promoting local Headscale service to Active Master...")
			if _, err := exec.LookPath("systemctl"); err == nil {
				_ = exec.Command("systemctl", "--no-ask-password", "try-reload-or-restart", "headscale").Run()
			}
		}

		m.mu.Lock()
		defer m.mu.Unlock()
		if mode == "litestream" {
			if err := m.startLitestream(); err != nil {
				slog.Error("Failed to start litestream on transition to MASTER", "error", err)
			}
		} else {
			if err := m.startMasterServer(); err != nil {
				slog.Error("Failed to start master sync server on transition to MASTER", "error", err)
			}
		}
	} else if state == "BACKUP" || state == "FAULT" {
		m.mu.Lock()
		m.cfg.NodeRole = "backup"
		m.mu.Unlock()

		if autoPromote {
			slog.Info("Demoting local node to Standby: stopping Headscale to prevent split-brain writes...")
			if _, err := exec.LookPath("systemctl"); err == nil {
				_ = exec.Command("systemctl", "--no-ask-password", "stop", "headscale").Run()
			}
		}

		if mode != "litestream" {
			m.mu.Lock()
			defer m.mu.Unlock()
			if m.cfg.FencingEnabled {
				if err := m.startMasterServer(); err != nil {
					slog.Error("Failed to start fencing heartbeat server on transition to BACKUP", "error", err)
				}
			}
			if !m.cfg.HeartbeatOnly {
				if err := m.startBackupPoller(); err != nil {
					slog.Error("Failed to start backup poller on transition to BACKUP", "error", err)
				}
			}
		}
	}
}

// authorized reports whether a sync request carries the configured shared
// token. It fails closed: when no auth token is configured, every request
// is rejected. The sync endpoints serve the headscale database, appliance
// state, ZFS send streams and the K3s join token, so an unset token must
// never silently mean "no authentication".
func (m *SqliteSyncManager) authorized(r *http.Request) bool {
	m.mu.Lock()
	authToken := m.cfg.AuthToken
	m.mu.Unlock()
	if authToken == "" {
		return false
	}
	provided := r.Header.Get("X-Axonwall-Sync-Token")
	return subtle.ConstantTimeCompare([]byte(provided), []byte(authToken)) == 1
}

func (m *SqliteSyncManager) requireMTLSClientCert(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		effective := m.effectiveTransport
		m.mu.Unlock()
		if (r.TLS != nil || effective == "mtls") && (r.TLS == nil || len(r.TLS.VerifiedChains) == 0) {
			http.Error(w, "Client certificate required", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

// syncMux builds the sync endpoint set shared by the plain and mTLS
// listeners (and by tests).
func (m *SqliteSyncManager) syncMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/sync/status", m.requireMTLSClientCert(m.handleStatus))
	mux.HandleFunc("/api/v1/sync/db", m.requireMTLSClientCert(m.handleDownloadDb))
	mux.HandleFunc("/api/v1/sync/state", m.requireMTLSClientCert(m.handleDownloadState))
	mux.HandleFunc("/api/v1/sync/plugins", m.requireMTLSClientCert(m.handleSyncPlugins))
	mux.HandleFunc("/api/v1/sync/service-secrets", m.requireMTLSClientCert(m.handleSyncServiceSecrets))
	mux.HandleFunc("/api/v1/sync/zfs", m.requireMTLSClientCert(m.handleZfsSendStream))
	mux.HandleFunc("/api/v1/sync/k3s-token", m.requireMTLSClientCert(m.handleK3sToken))
	mux.HandleFunc("/api/v1/sync/pki-enroll", m.handlePkiEnroll)
	return mux
}

// SyncTrustStatus is the operator-facing view of the HA sync trust state
// (audit D-04 Phase 3), served by the daemon's agent API at
// /v1/ha/sync-trust and rendered on the HA settings page.
type SyncTrustStatus struct {
	NodeRole              string `json:"nodeRole"`
	TransportConfigured   string `json:"transportConfigured"`
	TransportEffective    string `json:"transportEffective"`
	RequireSignedPayloads bool   `json:"requireSignedPayloads"`
	PKIEnrolled           bool   `json:"pkiEnrolled"`
	NodeCertFingerprint   string `json:"nodeCertFingerprint,omitempty"`
	CACertFingerprint     string `json:"caCertFingerprint,omitempty"`
	NodeCertSubject       string `json:"nodeCertSubject,omitempty"`
	NodeCertExpiresAt     string `json:"nodeCertExpiresAt,omitempty"`
	// Topology is the daemon-resolved HA topology assessment
	// (quorum math, degraded labelling), enriched by HAEngine.
	Topology         *HaTopologyStatus `json:"topology,omitempty"`
	ActiveWriterPeer string            `json:"activeWriterPeer,omitempty"`
	ReplicaSha       string            `json:"replicaSha,omitempty"`
	ReplicaAt        string            `json:"replicaAt,omitempty"`
	PluginSyncAt     string            `json:"pluginSyncAt,omitempty"`
	PluginSyncResult []string          `json:"pluginSyncResult,omitempty"`
	// Fencing is the quorum write-fencing status (slice 3),
	// enriched by HAEngine; absent when fencing is off.
	Fencing *HaFencingStatus `json:"fencing,omitempty"`
}

// buildSyncTrustStatus assembles the trust status from the sync config,
// the transport actually in effect, and the pair's certificates (nil when
// the node has not enrolled). Both pair members share one CA and one node
// certificate, so the fingerprints shown are the pair's identity: the two
// nodes should display identical values.
// resolvedTransport maps a configured transport value onto the product
// default (audit D-04 Phase 4): only an explicit "token-http" selects the
// legacy shared-token transport; "mtls" and the empty value (configs
// written before the field existed, or by hand) both mean mTLS.
func resolvedTransport(configured string) string {
	if configured == "token-http" {
		return "token-http"
	}
	return "mtls"
}

func buildSyncTrustStatus(cfg SqliteSyncConfig, effectiveTransport string, caCert, nodeCert *x509.Certificate) SyncTrustStatus {
	configured := resolvedTransport(cfg.Transport)
	if effectiveTransport != "mtls" && effectiveTransport != "token-http" {
		effectiveTransport = configured
	}
	st := SyncTrustStatus{
		NodeRole:              cfg.NodeRole,
		TransportConfigured:   configured,
		TransportEffective:    effectiveTransport,
		RequireSignedPayloads: cfg.RequireSignedPayloads,
	}
	if caCert != nil && nodeCert != nil {
		st.PKIEnrolled = true
		st.NodeCertFingerprint = certFingerprintSHA256(nodeCert)
		st.CACertFingerprint = certFingerprintSHA256(caCert)
		st.NodeCertSubject = nodeCert.Subject.CommonName
		st.NodeCertExpiresAt = nodeCert.NotAfter.UTC().Format(time.RFC3339)
	}
	return st
}

// TrustStatus reports this node's HA sync trust state.
func (m *SqliteSyncManager) TrustStatus() SyncTrustStatus {
	m.mu.Lock()
	cfg := m.cfg
	effective := m.effectiveTransport
	activePeer := m.replicaPeer
	if activePeer == "" {
		activePeer = m.roundPeer
	}
	replicaSha := m.replicaSha
	replicaAt := m.replicaAt
	pluginSyncAt := m.pluginSyncAt
	pluginSyncResult := append([]string(nil), m.pluginSyncResult...)
	m.mu.Unlock()

	caCert, _ := loadHACACert()
	nodeCert, _ := loadHANodeCert()
	if cfg.NodeRole != "master" {
		// A backup has no master server; its effective transport is what
		// the poller can resolve: mTLS only once PKI material exists.
		if resolvedTransport(cfg.Transport) == "mtls" && nodeCert != nil {
			effective = "mtls"
		} else {
			effective = "token-http"
		}
	}
	st := buildSyncTrustStatus(cfg, effective, caCert, nodeCert)
	st.ActiveWriterPeer = activePeer
	st.ReplicaSha = replicaSha
	if !replicaAt.IsZero() {
		st.ReplicaAt = replicaAt.UTC().Format(time.RFC3339)
	}
	if !pluginSyncAt.IsZero() {
		st.PluginSyncAt = pluginSyncAt.UTC().Format(time.RFC3339)
	}
	st.PluginSyncResult = pluginSyncResult
	return st
}

// mtlsRequested reports whether the configuration resolves to the HA
// PKI mutual-TLS transport (audit D-04 Phases 1+4): everything except an
// explicit "token-http" opt-out.
func (m *SqliteSyncManager) mtlsRequested() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return resolvedTransport(m.cfg.Transport) == "mtls"
}

// tokenHTTPDeadlineFile persists the token-HTTP enrollment deadline so a
// daemon restart cannot reset the bootstrap window (audit 2026-12-14
// H-02). Package variable so tests can point it at a temp dir.
var tokenHTTPDeadlineFile = "/var/lib/eluvixos/ha-token-http-enrollment-deadline"

// tokenHTTPWindowFromSeconds converts the configured bootstrap window
// (seconds; <= 0 means the 24h default) to a duration.
func tokenHTTPWindowFromSeconds(secs int) time.Duration {
	if secs <= 0 {
		return 24 * time.Hour
	}
	return time.Duration(secs) * time.Second
}

// tokenHTTPEnrollmentWindow returns the configured token-HTTP bootstrap
// window, defaulting to 24h.
func (m *SqliteSyncManager) tokenHTTPEnrollmentWindow() time.Duration {
	m.mu.Lock()
	secs := m.cfg.TokenHTTPEnrollmentWindowSeconds
	m.mu.Unlock()
	return tokenHTTPWindowFromSeconds(secs)
}

// tokenHTTPDeadline returns the end of this node's token-HTTP bootstrap
// window: the persisted deadline when one exists, otherwise now + the
// enrollment window, persisted for future starts/restarts.
func (m *SqliteSyncManager) tokenHTTPDeadline() (time.Time, error) {
	return m.tokenHTTPDeadlineWithWindow(m.tokenHTTPEnrollmentWindow())
}

// tokenHTTPDeadlineWithWindow is tokenHTTPDeadline with the window
// supplied by the caller. startMasterServer runs with m.mu held, so it
// passes the window directly instead of this wrapper, which would try
// to take m.mu again. The cached deadline state is guarded by
// tokenHTTPMu, never m.mu.
func (m *SqliteSyncManager) tokenHTTPDeadlineWithWindow(window time.Duration) (time.Time, error) {
	m.tokenHTTPMu.Lock()
	cached := m.tokenHTTPDeadlineAt
	loaded := m.tokenHTTPDeadlineLoaded
	m.tokenHTTPMu.Unlock()
	if loaded {
		return cached, nil
	}
	if data, err := os.ReadFile(tokenHTTPDeadlineFile); err == nil {
		deadline, perr := time.Parse(time.RFC3339, strings.TrimSpace(string(data)))
		if perr != nil {
			return time.Time{}, fmt.Errorf("token-HTTP enrollment deadline file %s is corrupt (%v); refusing token-HTTP fallback — delete the file to re-bootstrap, or enroll HA PKI", tokenHTTPDeadlineFile, perr)
		}
		m.tokenHTTPMu.Lock()
		m.tokenHTTPDeadlineAt = deadline
		m.tokenHTTPDeadlineLoaded = true
		m.tokenHTTPMu.Unlock()
		return deadline, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return time.Time{}, fmt.Errorf("cannot read token-HTTP enrollment deadline file %s: %w", tokenHTTPDeadlineFile, err)
	}
	deadline := time.Now().Add(window)
	if err := os.MkdirAll(filepath.Dir(tokenHTTPDeadlineFile), 0755); err == nil {
		_ = writeSecretFile(tokenHTTPDeadlineFile, []byte(deadline.UTC().Format(time.RFC3339)+"\n"), 0600)
	}
	m.tokenHTTPMu.Lock()
	m.tokenHTTPDeadlineAt = deadline
	m.tokenHTTPDeadlineLoaded = true
	m.tokenHTTPMu.Unlock()
	return deadline, nil
}

// markMTLSEnrolled records that HA PKI mTLS has succeeded at least once.
func (m *SqliteSyncManager) markMTLSEnrolled() {
	m.tokenHTTPMu.Lock()
	m.mtlsEnrolledOnce = true
	m.tokenHTTPMu.Unlock()
}

// tokenHTTPAllowed reports whether cleartext token-HTTP bootstrap may
// still be used (audit 2026-12-14 H-02): never once mTLS enrollment has
// succeeded, and never after the enrollment deadline (24h from the
// first token-HTTP start by default). Callers fail closed when false.
func (m *SqliteSyncManager) tokenHTTPAllowed() (bool, string) {
	return m.tokenHTTPAllowedWithWindow(m.tokenHTTPEnrollmentWindow())
}

// tokenHTTPAllowedWithWindow is tokenHTTPAllowed with the window
// supplied by the caller; see tokenHTTPDeadlineWithWindow for why
// startMasterServer uses this form.
func (m *SqliteSyncManager) tokenHTTPAllowedWithWindow(window time.Duration) (bool, string) {
	m.tokenHTTPMu.Lock()
	enrolled := m.mtlsEnrolledOnce
	m.tokenHTTPMu.Unlock()
	if enrolled {
		return false, "HA PKI mTLS enrollment has already succeeded; token-HTTP fallback is permanently disabled"
	}
	deadline, err := m.tokenHTTPDeadlineWithWindow(window)
	if err != nil {
		return false, err.Error()
	}
	if time.Now().After(deadline) {
		return false, fmt.Sprintf("token-HTTP enrollment window expired at %s; enroll HA PKI (mTLS) to restore sync", deadline.UTC().Format(time.RFC3339))
	}
	return true, ""
}

// --- Appliance-state versioning (audit 2026-12-14 H-03) ---
//
// state.json has no version of its own, so a stale, rolled-back, or
// compromised peer's state used to overwrite newer local config. The
// daemon tracks a monotonic stateVersion in a sidecar file
// `<statePath>.version` (JSON: {"version": N, "sha256": "<hex>"}), served
// on /api/v1/sync/state as the X-Axonwall-State-Version header and bound
// into the payload signature (M-01). The record also stores the SHA-256
// of the state file it was computed from: the console (not the daemon)
// authors state.json, so when the file's content changes without a
// version bump the version is incremented on next read — a local write
// is always a newer version. A peer state with version <= the local
// version is refused.

// stateVersionRecord is the persisted H-03 version for one state file.
type stateVersionRecord struct {
	Version uint64 `json:"version"`
	SHA256  string `json:"sha256"`
}

func stateVersionFilePath(statePath string) string { return statePath + ".version" }

func readStateVersionRecord(statePath string) (stateVersionRecord, bool) {
	var rec stateVersionRecord
	data, err := os.ReadFile(stateVersionFilePath(statePath))
	if err != nil {
		return rec, false
	}
	if err := json.Unmarshal(data, &rec); err != nil {
		return stateVersionRecord{}, false
	}
	return rec, true
}

func writeStateVersionRecord(statePath string, rec stateVersionRecord) error {
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	dir := filepath.Dir(stateVersionFilePath(statePath))
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".state-version-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		_ = tmp.Close()
		return err
	}
	_ = tmp.Chmod(0600)
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, stateVersionFilePath(statePath))
}

// --- HA database generation (bughunt 2026-12-21 DI-01) ---
//
// The state path got the H-03 monotonic-version fix; the DB path did not:
// pollAndSync compared only SHA inequality, so a master that was
// restored/rolled back (or a split-brain second master) silently
// replaced a newer local DB with its older one. A database has no
// version of its own, so the daemon tracks a monotonic generation in a
// sidecar file `<dbPath>.ha-db-generation` (JSON: {"modTime": N,
// "sha256": "<hex>"}): the Unix mtime of the newest DB content this node
// has seen, bound to its SHA. A local content change bumps the recorded
// generation to the local file's mtime; a peer DB whose advertised
// ModTime is older than the recorded generation is refused. The
// comparison uses mtime (not a counter) because the peer already
// advertises ModTime in DatabaseStatus and the two nodes' clocks are
// NTP-synced on an appliance; a peer that sends ModTime 0 (pre-fix
// build) falls back to the old SHA-only behaviour with a warning.
type dbGenerationRecord struct {
	ModTime int64  `json:"modTime"`
	SHA256  string `json:"sha256"`
}

func dbGenerationFilePath(dbPath string) string { return dbPath + ".ha-db-generation" }

func readDbGenerationRecord(dbPath string) (dbGenerationRecord, bool) {
	var rec dbGenerationRecord
	data, err := os.ReadFile(dbGenerationFilePath(dbPath))
	if err != nil {
		return rec, false
	}
	if err := json.Unmarshal(data, &rec); err != nil {
		return dbGenerationRecord{}, false
	}
	return rec, true
}

func writeDbGenerationRecord(dbPath string, rec dbGenerationRecord) error {
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	dir := filepath.Dir(dbGenerationFilePath(dbPath))
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".db-generation-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		_ = tmp.Close()
		return err
	}
	_ = tmp.Chmod(0600)
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, dbGenerationFilePath(dbPath))
}

// localDbGeneration returns the mtime of the newest DB content this node
// has seen for dbPath, bumping (and persisting) the record when the local
// file's content changed since the record was written. A missing file
// yields 0.
func (m *SqliteSyncManager) localDbGeneration(dbPath string) int64 {
	info, err := os.Stat(dbPath)
	if err != nil {
		return 0
	}
	sha := computeFileSha256(dbPath)
	if rec, ok := readDbGenerationRecord(dbPath); ok && rec.SHA256 == sha {
		return rec.ModTime
	}
	// Content changed (or first sight): the local file is newer than
	// anything recorded, so the generation is its mtime.
	gen := info.ModTime().Unix()
	if err := writeDbGenerationRecord(dbPath, dbGenerationRecord{ModTime: gen, SHA256: sha}); err != nil {
		slog.Warn("HA sync: failed to persist DB generation record; using local file mtime", "path", dbPath, "error", err)
	}
	return gen
}

// localStateVersion returns the monotonic version for the state file at
// statePath, bumping (and persisting) it when the file's content changed
// since the version record was written. A missing file yields version 0.
func (m *SqliteSyncManager) localStateVersion(statePath string) uint64 {
	m.stateVersionMu.Lock()
	defer m.stateVersionMu.Unlock()
	return localStateVersionLocked(statePath)
}

func localStateVersionLocked(statePath string) uint64 {
	data, err := os.ReadFile(statePath)
	if err != nil || len(data) == 0 {
		if rec, ok := readStateVersionRecord(statePath); ok {
			return rec.Version
		}
		return 0
	}
	sum := sha256.Sum256(data)
	sha := hex.EncodeToString(sum[:])
	rec, ok := readStateVersionRecord(statePath)
	if ok && rec.SHA256 == sha {
		return rec.Version
	}
	next := uint64(1)
	if ok {
		next = rec.Version + 1
	}
	if err := writeStateVersionRecord(statePath, stateVersionRecord{Version: next, SHA256: sha}); err != nil {
		// Persisting failed: stay at the recorded version rather
		// than advertising a version that will not survive restart.
		slog.Warn("HA sync: failed to persist state version record; serving recorded version", "path", statePath, "error", err)
		if ok {
			return rec.Version
		}
		return 0
	}
	return next
}

// setLocalStateVersion records version as the version of the state file
// at statePath (used when a verified peer state is promoted: the live
// file adopts the peer's version). It never moves the version backwards,
// regardless of whether the file's SHA changed since the record was
// written: a local edit after the last poll bumps the local version, and
// adopting an older peer version would then let the next stale peer
// state (version between the two) be accepted as "newer" (bughunt
// 2026-12-21 DI-03 / BH1-06).
func (m *SqliteSyncManager) setLocalStateVersion(statePath string, version uint64) {
	if version == 0 {
		return
	}
	m.stateVersionMu.Lock()
	defer m.stateVersionMu.Unlock()
	data, err := os.ReadFile(statePath)
	if err != nil || len(data) == 0 {
		return
	}
	sum := sha256.Sum256(data)
	sha := hex.EncodeToString(sum[:])
	if rec, ok := readStateVersionRecord(statePath); ok && rec.Version >= version {
		return
	}
	if err := writeStateVersionRecord(statePath, stateVersionRecord{Version: version, SHA256: sha}); err != nil {
		slog.Warn("HA sync: failed to persist promoted state version record", "path", statePath, "version", version, "error", err)
	}
}

// verifyPeerPayload applies the payload-signature policy (audit D-04
// Phase 2, capability gate Phase 4b) to one downloaded payload. digest
// is the SHA-256 the receiver computed over the received bytes (already
// cross-checked against the peer's declared checksum by the caller). A
// signature that is present but invalid is always refused. A missing
// signature is refused when requireSignedPayloads is configured, or
// when the peer advertised payload signing in its sync status — the
// advertisement is what distinguishes a current master (whose unsigned
// payload means stripping or misconfiguration) from a pre-signing one
// (whose unsigned payloads are still applied, with a warning).
func (m *SqliteSyncManager) verifyPeerPayload(what string, digest []byte, sigHeader string) error {
	return m.verifyPeerPayloadVersioned(what, digest, sigHeader, "")
}

// verifyPeerPayloadVersioned is verifyPeerPayload with the payload
// version the receiver independently expects (e.g. the peer
// stateVersion for appliance state, "" for /db and /plugins). The
// version is bound into v1 signatures (M-01); it is never taken from
// the signature itself.
func (m *SqliteSyncManager) verifyPeerPayloadVersioned(what string, digest []byte, sigHeader string, version string) error {
	m.mu.Lock()
	require := m.cfg.RequireSignedPayloads
	peerSigns := m.peerSignsPayloads
	m.mu.Unlock()

	if sigHeader == "" {
		if require {
			return fmt.Errorf("%s: peer did not sign the payload and requireSignedPayloads is set; refusing to apply", what)
		}
		if peerSigns {
			return fmt.Errorf("%s: peer advertises payload signing but did not sign the payload; refusing to apply", what)
		}
		slog.Warn("SECURITY: HA sync payload is unsigned; applying because the peer does not advertise signing and requireSignedPayloads is off — enable requireSignedPayloads once the pair has enrolled (audit 2026-12-14 H-02/M-01)", "payload", what)
		return nil
	}
	if !haVerifyPayloadSignatureVersioned(digest, sigHeader, version) {
		return fmt.Errorf("%s: payload signature verification FAILED; refusing to apply", what)
	}
	return nil
}

var (
	syncHAPKICACertPath   = HAPKICACertPath
	syncHAPKINodeCertPath = HAPKINodeCertPath
	syncHAPKINodeKeyPath  = HAPKINodeKeyPath
)

type errRoundTripper struct {
	err error
}

func (rt errRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, rt.err
}

func validateCertNotExpired(label string, der []byte, now time.Time) error {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return fmt.Errorf("corrupt %s certificate: %w", label, err)
	}
	if now.Before(cert.NotBefore) {
		return fmt.Errorf("%s certificate not valid until %s", label, cert.NotBefore.UTC().Format(time.RFC3339))
	}
	if now.After(cert.NotAfter) {
		return fmt.Errorf("%s certificate expired at %s", label, cert.NotAfter.UTC().Format(time.RFC3339))
	}
	return nil
}

// loadValidatedHAPKIConfig loads and validates the HA PKI TLS config.
// It distinguishes genuinely un-enrolled nodes (missingEnrollment=true) from
// corrupt, expired, partial, or unreadable PKI files (missingEnrollment=false).
func loadValidatedHAPKIConfig() (*tls.Config, bool, error) {
	_, caStatErr := os.Stat(syncHAPKICACertPath)
	_, certStatErr := os.Stat(syncHAPKINodeCertPath)
	_, keyStatErr := os.Stat(syncHAPKINodeKeyPath)

	caMissing := caStatErr != nil && errors.Is(caStatErr, os.ErrNotExist)
	certMissing := certStatErr != nil && errors.Is(certStatErr, os.ErrNotExist)
	keyMissing := keyStatErr != nil && errors.Is(keyStatErr, os.ErrNotExist)

	// If neither node cert nor key exists, the node has not completed enrollment.
	// Still validate ca.crt if present so a corrupt CA fails closed rather than downgrading.
	if certMissing && keyMissing {
		if caMissing {
			return nil, true, os.ErrNotExist
		}
		if caStatErr != nil {
			return nil, false, caStatErr
		}
		caBytes, err := os.ReadFile(syncHAPKICACertPath)
		if err != nil {
			return nil, false, err
		}
		now := time.Now()
		var parsedAny bool
		for rest := caBytes; len(rest) > 0; {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			if block.Type == "CERTIFICATE" {
				if err := validateCertNotExpired("HA CA", block.Bytes, now); err != nil {
					return nil, false, err
				}
				parsedAny = true
			}
		}
		if !parsedAny {
			return nil, false, fmt.Errorf("failed to parse HA CA certificate")
		}
		// CA certificate is already staged; do not downgrade mTLS to cleartext HTTP.
		return nil, false, os.ErrNotExist
	}

	tlsCfg, err := LoadHAPKITLSConfigFromPaths(syncHAPKICACertPath, syncHAPKINodeCertPath, syncHAPKINodeKeyPath)
	if err != nil {
		return nil, false, err
	}

	now := time.Now()
	caBytes, err := os.ReadFile(syncHAPKICACertPath)
	if err != nil {
		return nil, false, err
	}
	var parsedCA bool
	for rest := caBytes; len(rest) > 0; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			if err := validateCertNotExpired("HA CA", block.Bytes, now); err != nil {
				return nil, false, err
			}
			parsedCA = true
		}
	}
	if !parsedCA {
		return nil, false, fmt.Errorf("failed to parse HA CA certificate")
	}

	if len(tlsCfg.Certificates) == 0 || len(tlsCfg.Certificates[0].Certificate) == 0 {
		return nil, false, fmt.Errorf("HA node certificate missing")
	}
	if err := validateCertNotExpired("HA node", tlsCfg.Certificates[0].Certificate[0], now); err != nil {
		return nil, false, err
	}
	return tlsCfg, false, nil
}

// peerClient returns the HTTP client and URL scheme the backup poller
// should use for peer data endpoints. When mTLS is requested AND the HA
// PKI material is present, the client presents the node certificate and
// verifies the peer against the shared HA CA. When PKI files are genuinely
// un-enrolled (os.ErrNotExist), it falls back to the plain token-authenticated
// client so enrollment can proceed. When PKI files exist but are corrupt or
// expired, it fails closed over https without downgrading to cleartext http://.
func (m *SqliteSyncManager) peerClient(timeout time.Duration) (*http.Client, string) {
	if m.mtlsRequested() {
		tlsCfg, missingEnrollment, err := loadValidatedHAPKIConfig()
		if err == nil {
			m.markMTLSEnrolled()
			return &http.Client{Timeout: timeout, Transport: &http.Transport{TLSClientConfig: tlsCfg}}, "https"
		}
		if !missingEnrollment {
			slog.Error("HA sync transport 'mtls' requested and PKI material exists but failed validation; refusing cleartext http:// downgrade", "error", err)
			return &http.Client{
				Timeout:   timeout,
				Transport: errRoundTripper{err: fmt.Errorf("HA sync mTLS fail-closed: %w", err)},
			}, "https"
		}
		// Genuinely unenrolled: token-HTTP only inside the bootstrap
		// window, and never after mTLS has succeeded once (H-02).
		if ok, reason := m.tokenHTTPAllowed(); !ok {
			slog.Error("HA sync peer client refusing cleartext token-HTTP fallback", "reason", reason)
			return &http.Client{
				Timeout:   timeout,
				Transport: errRoundTripper{err: fmt.Errorf("HA sync token-HTTP refused: %s", reason)},
			}, "https"
		}
	}
	// Explicit token-http transport is time-boxed the same way (H-02).
	if !m.mtlsRequested() {
		if ok, reason := m.tokenHTTPAllowed(); !ok {
			slog.Error("HA sync peer client refusing cleartext token-HTTP (enrollment window expired)", "reason", reason)
			return &http.Client{
				Timeout:   timeout,
				Transport: errRoundTripper{err: fmt.Errorf("HA sync token-HTTP refused: %s", reason)},
			}, "https"
		}
	}
	return &http.Client{Timeout: timeout}, "http"
}

func (m *SqliteSyncManager) startMasterServer() error {
	listenPort := m.cfg.ListenPort
	if listenPort <= 0 {
		listenPort = 9876
	}
	// Audit 2026-12-14 (H-02): the sync listener binds loopback by
	// default (127.0.0.1), not 0.0.0.0 — the sync endpoints serve the
	// headscale DB, appliance state, ZFS streams and the K3s join
	// token. An explicit LocalAddress (e.g. the HA interface address)
	// still overrides the default.
	listenAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(listenPort))
	if m.cfg.LocalAddress != "" {
		listenAddr = net.JoinHostPort(m.cfg.LocalAddress, strconv.Itoa(listenPort))
	}

	m.server = &http.Server{
		Addr:              listenAddr,
		Handler:           m.syncMux(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      300 * time.Second,
	}

	if m.cfg.AuthToken == "" {
		slog.Error("HA sync master server has NO auth token configured: every sync request will be rejected (fail-closed) until sqliteSync.authToken is set")
	}

	// Callers (ApplyConfig, OnStateChange) hold m.mu, so the window is
	// read from cfg directly here and passed to the WithWindow
	// token-HTTP checks, which must not take m.mu (see tokenHTTPMu).
	tokenWindow := tokenHTTPWindowFromSeconds(m.cfg.TokenHTTPEnrollmentWindowSeconds)

	// D-04 Phase 1: serve mutual TLS when the operator selected the mtls
	// transport AND HA PKI material exists. Only fall back to token-http
	// when enrollment certs are genuinely absent (os.ErrNotExist); if PKI
	// files exist and are corrupt, expired, or mismatched, fail closed.
	serveTLS := false
	if resolvedTransport(m.cfg.Transport) == "mtls" {
		tlsCfg, missingEnrollment, err := loadValidatedHAPKIConfig()
		if err == nil {
			// Verify client certificates when presented (rejecting foreign CAs at handshake)
			// while allowing unenrolled backup nodes to reach /api/v1/sync/pki-enroll over HTTPS
			// with X-Axonwall-Sync-Token; requireMTLSClientCert gates all data endpoints.
			tlsCfg.ClientAuth = tls.VerifyClientCertIfGiven
			m.server.TLSConfig = tlsCfg
			serveTLS = true
			// Audit 2026-12-14 (H-02): mTLS enrollment has now
			// succeeded — token-HTTP must never be used again on
			// this node, even if the PKI material later goes missing.
			m.markMTLSEnrolled()
		} else if !missingEnrollment {
			slog.Error("HA sync transport 'mtls' requested and PKI material exists but failed validation; refusing cleartext token-http downgrade", "error", err)
			m.effectiveTransport = "mtls"
			return fmt.Errorf("HA sync mTLS fail-closed (invalid or expired PKI material): %w", err)
		} else {
			// Audit 2026-12-14 (H-02): token-HTTP is a time-boxed
			// bootstrap only. Once the enrollment window has
			// expired (or mTLS has succeeded before), serving
			// token-HTTP fails closed instead of serving the sync
			// database in cleartext indefinitely.
			if ok, reason := m.tokenHTTPAllowedWithWindow(tokenWindow); !ok {
				slog.Error("HA sync transport 'mtls' requested but HA PKI material is unavailable and token-HTTP bootstrap is no longer allowed; failing closed", "reason", reason, "error", err)
				m.effectiveTransport = "mtls"
				return fmt.Errorf("HA sync token-HTTP bootstrap refused: %s", reason)
			}
			deadline, _ := m.tokenHTTPDeadlineWithWindow(tokenWindow)
			slog.Error("HA sync transport 'mtls' requested but HA PKI material is unavailable; serving token-http until the pair has enrolled or the enrollment window expires (check /api/v1/sync/status transport field)", "error", err, "tokenHttpDeadline", deadline.UTC().Format(time.RFC3339))
		}
	}
	// An explicitly configured token-http transport is time-boxed the
	// same way (H-02): cleartext sync must not run indefinitely.
	if !serveTLS {
		if ok, reason := m.tokenHTTPAllowedWithWindow(tokenWindow); !ok {
			slog.Error("HA sync token-HTTP transport refused; failing closed", "reason", reason)
			m.effectiveTransport = "token-http"
			return fmt.Errorf("HA sync token-HTTP refused: %s", reason)
		}
	}
	// Callers (ApplyConfig, OnStateChange) hold m.mu.
	if serveTLS {
		m.effectiveTransport = "mtls"
	} else {
		m.effectiveTransport = "token-http"
	}

	slog.Info("Starting Unified HA Sync Master Server (SQLite + State + ZFS + K3s + Identity PKI)", "addr", listenAddr, "transport", m.effectiveTransport)
	// A-M7: this server object belongs to exactly one generation.
	// stopInternal bumps serverGen, so a retry loop whose server was
	// stopped (node demoted to BACKUP, HA disabled, config replaced)
	// can never bind later and serve the sync database from a node
	// that is no longer master. The old code only exited on
	// ErrServerClosed, and Close on a never-listening server was a
	// no-op, so the loop resurrected the stopped server on retry.
	// Callers hold m.mu here (ApplyConfig, OnStateChange), so the
	// bump is safe.
	m.serverGen++
	gen := m.serverGen
	srv := m.server
	go func() {
		// The HA sync interface address may not be assigned yet at boot;
		// keep retrying the bind instead of giving up on the first error.
		for {
			m.mu.Lock()
			retired := gen != m.serverGen
			m.mu.Unlock()
			if retired {
				slog.Info("SQLite Sync master server retry loop retiring: server was stopped or replaced", "addr", listenAddr)
				return
			}
			var err error
			if serveTLS {
				err = srv.ListenAndServeTLS("", "")
			} else {
				err = srv.ListenAndServe()
			}
			if err == nil || err == http.ErrServerClosed {
				return
			}
			slog.Error("SQLite Sync server error; retrying", "addr", listenAddr, "error", err, "retryDelay", masterServerRetryDelay)
			time.Sleep(masterServerRetryDelay)
		}
	}()

	return nil
}

func (m *SqliteSyncManager) handlePkiEnroll(w http.ResponseWriter, r *http.Request) {
	if !m.authorized(r) {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	hasVerifiedPeer := r.TLS != nil && len(r.TLS.VerifiedChains) > 0
	if !hasVerifiedPeer {
		m.mu.Lock()
		window := tokenHTTPWindowFromSeconds(m.cfg.TokenHTTPEnrollmentWindowSeconds)
		m.mu.Unlock()
		if ok, reason := m.tokenHTTPAllowedWithWindow(window); !ok {
			http.Error(w, "Enrollment is locked ("+reason+"); verified client certificate required", http.StatusForbidden)
			return
		}
	}
	peerIP, _, _ := net.SplitHostPort(r.RemoteAddr)
	localIP := ""
	if la, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok && la != nil {
		localIP, _, _ = net.SplitHostPort(la.String())
	}
	if r.Method == http.MethodPost {
		var csrReq HAPKICSRRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&csrReq); err != nil || csrReq.CSRPEM == "" {
			http.Error(w, "Invalid CSR enrollment request", http.StatusBadRequest)
			return
		}
		// Only allow operator-declared HA peer IPs and connection endpoints; ignore untrusted caller ExtraIPs.
		var extraIPs []string
		m.mu.Lock()
		if m.cfg.PeerAddress != "" {
			extraIPs = append(extraIPs, m.cfg.PeerAddress)
		}
		if m.cfg.LocalAddress != "" {
			extraIPs = append(extraIPs, m.cfg.LocalAddress)
		}
		for _, peer := range m.cfg.Peers {
			if peer.Address != "" {
				extraIPs = append(extraIPs, peer.Address)
			}
		}
		m.mu.Unlock()
		if peerIP != "" {
			extraIPs = append(extraIPs, peerIP)
		}
		if localIP != "" {
			extraIPs = append(extraIPs, localIP)
		}
		csrResp, err := SignHAPKICSR([]byte(csrReq.CSRPEM), extraIPs)
		if err != nil {
			http.Error(w, fmt.Sprintf("Failed to sign HA PKI CSR: %v", err), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(csrResp)
		return
	}
	bundle, err := ExportHAPKIBundle(peerIP)
	if err != nil {
		http.Error(w, fmt.Sprintf("Failed to export HA PKI bundle: %v", err), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(bundle)
}

// peerEnrollmentCAPaths are the local files that may hold the peer HA CA
// certificate used to verify the enrollment endpoint. The CA is
// provisioned out of band (HA PKI bundle import, or a previous
// enrollment); enrollment never trusts a CA received over the same
// connection it is trying to verify.
var peerEnrollmentCAPaths = []string{HAPKICACertPath, "/etc/eluvixos/pki/ca.crt"}

// enrollPKIClient builds the HTTPS client for HA PKI enrollment. It
// verifies the peer against the locally provisioned HA CA and fails
// closed when no CA material exists: enrollment must never downgrade
// to plaintext HTTP or skip verification, because the CSR response
// carries the LDAP replication secret (which deterministically derives
// the SSSD bind password).
func enrollPKIClient(caCertPaths []string) (*http.Client, error) {
	pool := x509.NewCertPool()
	found := false
	for _, p := range caCertPaths {
		pemBytes, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		if pool.AppendCertsFromPEM(pemBytes) {
			found = true
		}
	}
	if !found {
		return nil, fmt.Errorf("refusing HA PKI enrollment: no peer HA CA certificate found in %v; import the HA PKI bundle (peer CA) before enrolling — enrollment never falls back to plaintext HTTP or unverified TLS", caCertPaths)
	}
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		},
	}, nil
}

// EnrollPKIFromPeer generates a local HA node CSR, submits it to the primary peer's
// /api/v1/sync/pki-enroll endpoint, and installs the returned certificates and LDAP secret.
//
// R4-A-H2: enrollment is verified HTTPS only, against the peer CA
// provisioned locally. The old code tried HTTPS with
// InsecureSkipVerify and fell back to plain HTTP on any error, so
// anyone who could make the HTTPS attempt fail harvested the LDAP
// replication secret in cleartext. If no CA can be established the
// enrollment fails closed instead of downgrading.
func EnrollPKIFromPeer(peerAddr string, peerPort int, authToken string) (*HAPKICSRResponse, error) {
	return enrollPKIFromPeerWithCA(peerAddr, peerPort, authToken, nil, peerEnrollmentCAPaths)
}

// EnrollPKIFromPeerWithExtraIPs enrolls with additional IP SANs
// requested on the issued certificate. A declared N-node topology
// passes every node address: a CSR-enrolled node holds no CA key
// and cannot reissue its leaf later, so the SAN set must be
// complete at enrollment time.
func EnrollPKIFromPeerWithExtraIPs(peerAddr string, peerPort int, authToken string, extraIPs []string) (*HAPKICSRResponse, error) {
	return enrollPKIFromPeerWithCA(peerAddr, peerPort, authToken, extraIPs, peerEnrollmentCAPaths)
}

func enrollPKIFromPeerWithCA(peerAddr string, peerPort int, authToken string, extraIPs []string, caCertPaths []string) (*HAPKICSRResponse, error) {
	csrPEM, err := GenerateHAPKICSR(extraIPs)
	if err != nil {
		return nil, err
	}
	payload, err := json.Marshal(HAPKICSRRequest{CSRPEM: string(csrPEM), ExtraIPs: extraIPs})
	if err != nil {
		return nil, err
	}
	client, err := enrollPKIClient(caCertPaths)
	if err != nil {
		return nil, err
	}
	enrollURL := fmt.Sprintf("https://%s/api/v1/sync/pki-enroll", net.JoinHostPort(peerAddr, strconv.Itoa(peerPort)))
	req, err := http.NewRequest(http.MethodPost, enrollURL, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if authToken != "" {
		req.Header.Set("X-Axonwall-Sync-Token", authToken)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("pki-enroll (https) failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("pki-enroll (https) returned status %d", resp.StatusCode)
	}
	var csrResp HAPKICSRResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256*1024)).Decode(&csrResp); err != nil {
		return nil, err
	}
	if err := InstallHAPKICSRResponse(&csrResp); err != nil {
		return nil, err
	}
	return &csrResp, nil
}

func (m *SqliteSyncManager) handleStatus(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	nodeRole := m.cfg.NodeRole
	transport := m.effectiveTransport
	databases := append([]string(nil), m.cfg.Databases...)
	nm := m.nasManager
	m.mu.Unlock()

	if !m.authorized(r) {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	var dbStatuses []DatabaseStatus
	for _, dbPath := range databases {
		if walInfo, walErr := os.Stat(dbPath + "-wal"); walErr == nil && walInfo.Size() > 0 {
			_ = exec.Command("sqlite3", dbPath, "PRAGMA wal_checkpoint(PASSIVE);").Run()
		}
		info, err := os.Stat(dbPath)
		if err != nil {
			continue
		}

		hashStr := computeFileSha256(dbPath)
		dbStatuses = append(dbStatuses, DatabaseStatus{
			Path:    dbPath,
			Size:    info.Size(),
			Sha256:  hashStr,
			ModTime: info.ModTime().Unix(),
		})
	}

	var replicatedDatasets []string
	if nm != nil {
		replicatedDatasets = nm.GetReplicatedDatasets()
	}

	resp := SyncStatusResponse{
		NodeRole:           nodeRole,
		Timestamp:          time.Now().Unix(),
		Transport:          transport,
		Databases:          dbStatuses,
		SignsPayloads:      haPayloadSigningAvailable(),
		ReplicatedDatasets: replicatedDatasets,
	}
	if _, identity := m.FencingHooks(); identity != nil {
		resp.NodeID, resp.FencingEpoch, resp.FencingEnabled = identity()
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (m *SqliteSyncManager) handleDownloadDb(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	databases := append([]string(nil), m.cfg.Databases...)
	m.mu.Unlock()

	if !m.authorized(r) {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	targetPath := r.URL.Query().Get("path")
	if targetPath == "" {
		http.Error(w, "Missing path parameter", http.StatusBadRequest)
		return
	}

	// Verify requested path is in configured allowed databases
	allowed := false
	for _, p := range databases {
		if p == targetPath {
			allowed = true
			break
		}
	}
	if !allowed {
		http.Error(w, "Access to requested database path denied", http.StatusForbidden)
		return
	}

	if _, err := os.Stat(targetPath); err != nil {
		http.Error(w, "Database file not found", http.StatusNotFound)
		return
	}

	// Create a safe, point-in-time snapshot whose SHA-256 matches handleStatus.
	// Audit 2026-12-14 (L-11): the temp name is allocated with
	// os.CreateTemp (O_EXCL, unpredictable suffix) instead of a
	// guessable UnixNano suffix opened with O_TRUNC, so a pre-planted
	// symlink cannot redirect the daemon's DB snapshot write.
	tmpSnap, err := os.CreateTemp(filepath.Dir(targetPath), ".snap-*")
	if err != nil {
		http.Error(w, "Failed to create database snapshot", http.StatusInternalServerError)
		return
	}
	tmpBackup := tmpSnap.Name()
	_ = tmpSnap.Close()
	defer os.Remove(tmpBackup)

	// Bughunt 2026-12-21 DI-06: the primary snapshot method is the
	// sqlite3 online backup API, which produces a consistent copy of
	// a live WAL-mode DB. A raw file copy after only a PASSIVE
	// checkpoint can be torn while the writer is active, and the
	// receiver's integrity check then rejects it every poll — a
	// retry loop that never converges. Raw copy is kept only as a
	// fallback when the sqlite3 CLI is absent.
	snapshotErr := func() error {
		if _, err := exec.LookPath("sqlite3"); err != nil {
			return err
		}
		// The sqlite3 dot-command argument is a single-quoted string literal;
		// escape embedded quotes by doubling (audit D-S04) so a configured DB
		// path containing ' cannot break out into further dot-commands.
		backupCmd := exec.Command("sqlite3", targetPath, fmt.Sprintf(".backup '%s'", strings.ReplaceAll(tmpBackup, "'", "''")))
		return backupCmd.Run()
	}()
	if snapshotErr != nil {
		if walInfo, walErr := os.Stat(targetPath + "-wal"); walErr == nil && walInfo.Size() > 0 {
			_ = exec.Command("sqlite3", targetPath, "PRAGMA wal_checkpoint(PASSIVE);").Run()
		}
		if copyErr := copyFile(targetPath, tmpBackup); copyErr != nil {
			http.Error(w, fmt.Sprintf("Failed to generate database snapshot: backup API failed (%v) and raw copy failed (%v)", snapshotErr, copyErr), http.StatusInternalServerError)
			return
		}
		slog.Warn("HA sync: sqlite3 .backup unavailable; serving raw-copy DB snapshot (may be torn under write load)", "db", targetPath, "error", snapshotErr)
	}

	checksum := computeFileSha256(tmpBackup)
	w.Header().Set("Content-Type", "application/x-sqlite3")
	w.Header().Set("X-Checksum-SHA256", checksum)
	// D-04 Phase 2: sign the payload digest with the HA node key when the
	// pair has enrolled. Unenrolled pairs serve unsigned; the receiver's
	// requireSignedPayloads policy decides whether that is acceptable.
	if digestBytes, err := hex.DecodeString(checksum); err == nil {
		if sig, err := haSignPayloadDigest(digestBytes); err == nil {
			w.Header().Set("X-Axonwall-Payload-Signature", sig)
		}
	}

	f, err := os.Open(tmpBackup)
	if err != nil {
		http.Error(w, "Failed to read snapshot", http.StatusInternalServerError)
		return
	}
	defer f.Close()

	_, _ = io.Copy(w, f)
}

// pollerStopped reports whether the poller generation that owns stopCh
// has been stopped. Every apply step in pollAndSync checks it first.
func pollerStopped(stopCh <-chan struct{}) bool {
	select {
	case <-stopCh:
		return true
	default:
		return false
	}
}

func (m *SqliteSyncManager) startBackupPoller() error {
	m.stopPoller = make(chan struct{})
	pollerCtx, cancel := context.WithCancel(context.Background())
	m.pollerCancel = cancel
	m.pollerDone = make(chan struct{})
	m.pollerRunning = true

	interval := m.cfg.SyncIntervalSeconds
	if interval < 1 {
		interval = 5
	}

	slog.Info("Starting SQLite Sync Backup Poller", "intervalSeconds", interval, "peer", m.cfg.PeerAddress)

	stopCh := m.stopPoller
	done := m.pollerDone
	go func() {
		defer close(done)
		ticker := time.NewTicker(time.Duration(interval) * time.Second)
		defer ticker.Stop()

		// Run an immediate sync on startup
		m.pollAndSync(stopCh, pollerCtx)

		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				m.pollAndSync(stopCh, pollerCtx)
			}
		}
	}()

	return nil
}

func (m *SqliteSyncManager) tryEnrollPKIFromPeer(peerAddress string, peerPort int, authToken string) bool {
	_, errCA := os.Stat(HAPKICACertPath)
	_, errPeer := os.Stat(HAPKIPeerCertPath)
	if !os.IsNotExist(errCA) && !os.IsNotExist(errPeer) {
		return false
	}
	m.mu.Lock()
	cfg := m.cfg
	m.mu.Unlock()
	// Declared N-node topology: unique serverID per node (legacy
	// pair keeps backup=2), syncrepl against every peer, and the
	// full node SAN set requested at enrollment.
	serverID := cfg.ServerID
	if serverID < 1 {
		serverID = 2
	}
	syncreplPeers := cfg.SyncreplPeerAddresses
	if len(syncreplPeers) == 0 {
		syncreplPeers = []string{peerAddress}
	}
	extraIPs := append([]string{}, syncreplPeers...)
	if cfg.LocalAddress != "" {
		extraIPs = append(extraIPs, cfg.LocalAddress)
	}
	extraIPs = HaPkiSanIPs(extraIPs, cfg.FencingEnabled, cfg.FencingVip)
	csrResp, err := EnrollPKIFromPeerWithExtraIPs(peerAddress, peerPort, authToken, extraIPs)
	if err != nil || csrResp == nil {
		return false
	}
	slog.Info("HA Backup Poller: Enrolled HA PKI via CSR & LDAP replication credentials from primary peer")
	if _, err := EnsureOpenLDAPBootstrapped(csrResp.LDAPBaseDN, serverID, DefaultPasswordPolicyConfig()); err != nil {
		slog.Error("HA Backup Poller: OpenLDAP bootstrap after PKI enrollment failed", "error", err)
	}
	if err := ConfigureMultiProviderSyncreplPeers(serverID, syncreplPeers, csrResp.LDAPBaseDN); err != nil {
		slog.Error("HA Backup Poller: syncrepl configuration after PKI enrollment failed", "error", err)
	}
	return true
}

// candidatePeers builds the deduplicated ordered list of HA Config Master
// candidates from cfg.PeerAddress and cfg.Peers, defaulting empty ports.
func candidatePeers(cfg SqliteSyncConfig) []SyncPeerEndpoint {
	defaultPort := cfg.PeerPort
	if defaultPort <= 0 {
		defaultPort = cfg.ListenPort
	}
	if defaultPort <= 0 {
		defaultPort = 9876
	}
	seen := make(map[string]bool)
	var out []SyncPeerEndpoint
	add := func(addr string, port int, name string) {
		addr = strings.TrimSpace(addr)
		if addr == "" {
			return
		}
		if port <= 0 {
			port = defaultPort
		}
		key := net.JoinHostPort(addr, strconv.Itoa(port))
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, SyncPeerEndpoint{Address: addr, Port: port, Name: strings.TrimSpace(name)})
	}
	add(cfg.PeerAddress, cfg.PeerPort, "")
	for _, p := range cfg.Peers {
		add(p.Address, p.Port, p.Name)
	}
	return out
}

func (m *SqliteSyncManager) probePeerStatus(ctx context.Context, client *http.Client, scheme string, peer SyncPeerEndpoint, authToken string) (*SyncStatusResponse, int, error) {
	statusUrl := fmt.Sprintf("%s://%s/api/v1/sync/status", scheme, net.JoinHostPort(peer.Address, strconv.Itoa(peer.Port)))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, statusUrl, nil)
	if err != nil {
		return nil, 0, err
	}
	if authToken != "" {
		req.Header.Set("X-Axonwall-Sync-Token", authToken)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, fmt.Errorf("status HTTP %d", resp.StatusCode)
	}
	var statusResp SyncStatusResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4*1024*1024)).Decode(&statusResp); err != nil {
		return nil, resp.StatusCode, err
	}
	return &statusResp, resp.StatusCode, nil
}

func (m *SqliteSyncManager) pollAndSync(stopCh <-chan struct{}, pollerCtx context.Context) {
	m.mu.Lock()
	cfg := m.cfg
	m.mu.Unlock()

	candidates := candidatePeers(cfg)
	if len(candidates) == 0 {
		return
	}

	if m.mtlsRequested() {
		// Attempt CA-verified HTTPS enrollment before polling /api/v1/sync/status
		// so a backup node with a staged CA cert enrolls without sending tokens over HTTP.
		for _, c := range candidates {
			if m.tryEnrollPKIFromPeer(c.Address, c.Port, cfg.AuthToken) {
				break
			}
		}
	}

	client, scheme := m.peerClient(10 * time.Second)
	// F5 sync direction: with fencing on, the source is the
	// effective authority at a current epoch (guard), whatever
	// VRRP role it reports; flag-off keeps first-master selection.
	fenceGuard, fenceIdentity := m.FencingHooks()
	fencingOn := false
	if fenceGuard != nil && fenceIdentity != nil {
		_, _, fencingOn = fenceIdentity()
	}
	var selectedPeer SyncPeerEndpoint
	var statusResp *SyncStatusResponse
	var firstReachable *SyncPeerEndpoint
	for _, c := range candidates {
		if pollerStopped(stopCh) {
			return
		}
		st, code, err := m.probePeerStatus(pollerCtx, client, scheme, c, cfg.AuthToken)
		if err != nil {
			if code != 0 {
				slog.Warn("Peer sync status check non-200", "peer", c.Address, "statusCode", code)
			} else {
				slog.Debug("Peer sync status check unreachable", "peer", c.Address, "error", err)
			}
			m.tryEnrollPKIFromPeer(c.Address, c.Port, cfg.AuthToken)
			continue
		}
		if firstReachable == nil {
			cp := c
			firstReachable = &cp
		}
		if fencingOn {
			if err := fenceGuard(st.FencingEpoch, st.NodeID); err != nil {
				slog.Warn("HA fencing: rejecting sync source", "peer", c.Address, "nodeId", st.NodeID, "epoch", st.FencingEpoch, "error", err)
				continue
			}
			selectedPeer = c
			statusResp = st
			break
		}
		if strings.EqualFold(st.NodeRole, "master") {
			selectedPeer = c
			statusResp = st
			break
		}
	}

	if statusResp == nil {
		// No candidate currently advertises nodeRole=master (for example,
		// all masters temporarily demoted during election); clear stale
		// roundPeer and do not pull config from a backup peer.
		m.mu.Lock()
		m.roundPeer = ""
		m.mu.Unlock()
		if firstReachable != nil {
			m.tryEnrollPKIFromPeer(firstReachable.Address, firstReachable.Port, cfg.AuthToken)
		}
		return
	}

	peerPort := selectedPeer.Port

	// D-04 Phase 4b: record the active master peer and advertised signing
	// capability for this round before any payload fetch below.
	m.mu.Lock()
	m.roundPeer = selectedPeer.Address
	m.peerSignsPayloads = statusResp.SignsPayloads
	m.mu.Unlock()

	// Compare peer databases against local copies. Each apply step is
	// gated on the poller still being current: once this node stops
	// being a backup, no step below may write anything.
	for _, peerDb := range statusResp.Databases {
		if pollerStopped(stopCh) {
			return
		}
		localSha := computeFileSha256(peerDb.Path)
		if localSha != peerDb.Sha256 {
			// DI-01: SHA inequality alone cannot tell a newer peer
			// DB from a stale/rolled-back one. Refuse a peer DB
			// whose ModTime predates the newest local content.
			if peerDb.ModTime == 0 {
				slog.Warn("Peer database carries no ModTime (pre-DI-01 peer); applying on SHA difference without a staleness check — upgrade the peer", "peer", selectedPeer.Address, "database", peerDb.Path)
			} else if localGen := m.localDbGeneration(peerDb.Path); localGen > 0 && peerDb.ModTime < localGen {
				slog.Warn("Peer database is older than the local database (ModTime < local generation); refusing to overwrite newer local data", "peer", selectedPeer.Address, "database", peerDb.Path, "peerModTime", peerDb.ModTime, "localGeneration", localGen)
				continue
			}
			slog.Info("Database update detected on peer. Synchronizing...",
				"peer", selectedPeer.Address,
				"database", peerDb.Path,
				"peerSha256", peerDb.Sha256,
				"localSha256", localSha,
			)

			dbClient, _ := m.peerClient(60 * time.Second)
			if err := m.fetchAndApplyDb(peerDb.Path, peerDb.ModTime, peerPort, dbClient, scheme, stopCh, pollerCtx); err != nil {
				slog.Error("Failed to synchronize database from peer", "peer", selectedPeer.Address, "path", peerDb.Path, "error", err)
			} else {
				slog.Info("Successfully synchronized database from peer", "peer", selectedPeer.Address, "path", peerDb.Path)
			}
		}
	}

	if pollerStopped(stopCh) {
		return
	}

	// Synchronize non-K3s appliance state (/etc/eluvixos/state.json or /var/lib/eluvixos/state.json)
	m.syncApplianceStateFromPeer(peerPort, client, scheme, stopCh, pollerCtx)

	if pollerStopped(stopCh) {
		return
	}

	// Synchronize cluster-scoped plugin enablement from active master
	m.syncPluginsFromPeer(peerPort, client, scheme, stopCh, pollerCtx)

	if pollerStopped(stopCh) {
		return
	}

	// Synchronize HA-shared LDAP plugin secrets and app secrets.json over mTLS only
	m.syncServiceSecretsFromPeer(peerPort, client, scheme, stopCh, pollerCtx)

	if pollerStopped(stopCh) {
		return
	}

	// Automatically enroll HA PKI + OpenLDAP multi-provider syncrepl secret if not yet enrolled.
	m.tryEnrollPKIFromPeer(selectedPeer.Address, peerPort, cfg.AuthToken)

	if pollerStopped(stopCh) {
		return
	}

	// Automatically fetch K3s cluster join token if not yet present on backup node
	if _, err := os.Stat("/var/lib/eluvixos/k3s-join.token"); err != nil {
		if tok, err := FetchPeerClusterTokenWithClient(selectedPeer.Address, peerPort, cfg.AuthToken, client, scheme); err == nil && tok != "" {
			// L19: the token write and the k3s reload used to
			// discard their errors. A failed write self-heals
			// next round (the stat check re-runs), but it must
			// still be logged, not silently skipped.
			if err := os.MkdirAll("/var/lib/eluvixos", 0755); err != nil {
				slog.Error("HA Backup Poller: Failed to create directory for K3s join token", "error", err)
			} else if err := writeSecretFile("/var/lib/eluvixos/k3s-join.token", []byte(tok+"\n"), 0600); err != nil {
				slog.Error("HA Backup Poller: Failed to persist K3s join token", "error", err)
			} else {
				slog.Info("HA Backup Poller: Automatically retrieved K3s cluster join token from primary peer", "peer", selectedPeer.Address)
				m.mu.Lock()
				km := m.k3sManager
				m.mu.Unlock()
				// A-H2 (round 3): the latch used to be set here, on
				// token possession alone, BEFORE the reload below —
				// and the reload hardcoded unit "k3s" instead of
				// the configured unit, so on a k3s-agent edition it
				// restarted the wrong unit while reporting joined.
				// Restart first (via the manager, which resolves
				// the unit); latch only if the restart succeeds.
				_, cfgErr := os.Stat("/etc/rancher/k3s/config.yaml")
				if (km != nil && km.IsEnabled()) || cfgErr == nil {
					if km != nil {
						if err := km.RestartK3sAfterTokenFetch(); err != nil {
							slog.Error("HA Backup Poller: Failed to reload k3s after retrieving join token; not marking node as joined", "error", err)
						} else {
							km.MarkHaAutoJoined(selectedPeer.Address)
						}
					} else if err := exec.Command("systemctl", "--no-ask-password", "reload-or-restart", "k3s").Run(); err != nil {
						slog.Error("HA Backup Poller: Failed to reload k3s after retrieving join token", "error", err)
					}
				}
			}
		}
	}

	if pollerStopped(stopCh) {
		return
	}

	// Synchronize HA-replicated ZFS datasets over incremental /api/v1/sync/zfs streams
	m.syncZfsDatasetsFromPeer(peerPort, statusResp.ReplicatedDatasets, scheme, stopCh, pollerCtx)
}

func (m *SqliteSyncManager) handleDownloadState(w http.ResponseWriter, r *http.Request) {
	if !m.authorized(r) {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	statePath := "/etc/eluvixos/state.json"
	data, err := os.ReadFile(statePath)
	if err != nil {
		statePath = "/var/lib/eluvixos/state.json"
		data, err = os.ReadFile(statePath)
		if err != nil {
			http.Error(w, "state.json not found", http.StatusNotFound)
			return
		}
	}

	sum := sha256.Sum256(data)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Checksum-SHA256", hex.EncodeToString(sum[:]))
	// Audit 2026-12-14 (H-03): serve the monotonic stateVersion so a
	// peer can refuse stale/rolled-back state (version <= its local
	// version). The version is also bound into the payload signature
	// (M-01), so a captured signed payload cannot be replayed against
	// a newer local version.
	stateVersion := m.localStateVersion(statePath)
	w.Header().Set("X-Axonwall-State-Version", strconv.FormatUint(stateVersion, 10))
	// D-04 Phase 2: see handleDownloadDb.
	if sig, err := haSignPayloadDigestVersioned(sum[:], strconv.FormatUint(stateVersion, 10)); err == nil {
		w.Header().Set("X-Axonwall-Payload-Signature", sig)
	}
	_, _ = w.Write(data)
}

func (m *SqliteSyncManager) handleSyncPlugins(w http.ResponseWriter, r *http.Request) {
	if !m.authorized(r) {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	m.mu.Lock()
	pm := m.pluginManager
	m.mu.Unlock()
	if pm == nil {
		http.Error(w, "Plugin manager not attached", http.StatusServiceUnavailable)
		return
	}
	statuses := pm.ListPlugins()
	entries := make([]SyncPluginEntry, 0, len(statuses))
	for _, st := range statuses {
		if hostScopedPlugins[st.ID] {
			continue
		}
		entries = append(entries, SyncPluginEntry{
			ID:      st.ID,
			Enabled: st.Enabled,
		})
	}
	payload := SyncPluginsResponse{
		Timestamp: time.Now().Unix(),
		Plugins:   entries,
	}
	data, err := json.Marshal(payload)
	if err != nil {
		http.Error(w, "Failed to encode plugin sync payload", http.StatusInternalServerError)
		return
	}
	sum := sha256.Sum256(data)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Checksum-SHA256", hex.EncodeToString(sum[:]))
	if sig, err := haSignPayloadDigest(sum[:]); err == nil {
		w.Header().Set("X-Axonwall-Payload-Signature", sig)
	}
	_, _ = w.Write(data)
}

func (m *SqliteSyncManager) syncPluginsFromPeer(peerPort int, client *http.Client, scheme string, stopCh <-chan struct{}, pollerCtx context.Context) {
	m.mu.Lock()
	peerAddr := m.activePeerLocked()
	authToken := m.cfg.AuthToken
	pm := m.pluginManager
	syncPlugins := boolDefaultTrue(m.cfg.SyncPlugins)
	lastSha := m.lastPluginSyncSha
	m.mu.Unlock()

	if !syncPlugins || pm == nil || peerAddr == "" {
		return
	}

	pluginUrl := fmt.Sprintf("%s://%s/api/v1/sync/plugins", scheme, net.JoinHostPort(peerAddr, strconv.Itoa(peerPort)))
	req, err := http.NewRequestWithContext(pollerCtx, http.MethodGet, pluginUrl, nil)
	if err != nil {
		return
	}
	if authToken != "" {
		req.Header.Set("X-Axonwall-Sync-Token", authToken)
	}
	resp, err := client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil || len(body) == 0 {
		return
	}
	sum := sha256.Sum256(body)
	actualSha := hex.EncodeToString(sum[:])
	if peerSha := strings.TrimSpace(resp.Header.Get("X-Checksum-SHA256")); peerSha != "" && peerSha != actualSha {
		slog.Warn("Peer plugin state checksum mismatch, skipping sync", "peerSha", peerSha, "actualSha", actualSha)
		return
	}
	if err := m.verifyPeerPayload("plugins", sum[:], resp.Header.Get("X-Axonwall-Payload-Signature")); err != nil {
		slog.Warn("Peer plugin state signature check failed, skipping sync", "error", err)
		return
	}
	if pollerStopped(stopCh) {
		return
	}

	var parsed SyncPluginsResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		slog.Warn("Peer plugin state JSON parse failed", "error", err)
		return
	}

	// Hash only the deterministic plugins array so Timestamp does not re-trigger work every poll.
	pluginsBytes, _ := json.Marshal(parsed.Plugins)
	contentSum := sha256.Sum256(pluginsBytes)
	contentSha := hex.EncodeToString(contentSum[:])
	if lastSha == contentSha {
		return
	}

	localByID := make(map[string]PluginStatus)
	for _, st := range pm.ListPlugins() {
		localByID[st.ID] = st
	}

	var changed []string
	allSucceeded := true
	for _, p := range parsed.Plugins {
		if pollerStopped(stopCh) {
			return
		}
		if hostScopedPlugins[p.ID] {
			continue
		}
		localSt, ok := localByID[p.ID]
		if !ok || localSt.Enabled == p.Enabled {
			continue
		}
		if p.Enabled && !localSt.Installed {
			// Bughunt 2026-12-21 DI-11: this used to count as
			// success, so the SHA was latched and installing the
			// plugin later never re-triggered the enable.
			allSucceeded = false
			slog.Warn("HA plugin sync: peer has plugin enabled but plugin binaries/packages are not installed locally", "plugin", p.ID)
			changed = append(changed, p.ID+":missing-local-install")
			continue
		}
		doneCh := make(chan PluginActionResponse, 1)
		go func(id string, enable bool) {
			if enable {
				doneCh <- pm.EnablePlugin(id)
			} else {
				doneCh <- pm.DisablePlugin(id)
			}
		}(p.ID, p.Enabled)

		select {
		case res := <-doneCh:
			if res.Success {
				action := "disabled"
				if p.Enabled {
					action = "enabled"
				}
				slog.Info("HA plugin sync updated plugin", "plugin", p.ID, "state", action)
				changed = append(changed, p.ID+":"+action)
			} else {
				allSucceeded = false
				slog.Warn("HA plugin sync action failed", "plugin", p.ID, "desiredEnabled", p.Enabled, "message", res.Message)
				changed = append(changed, p.ID+":failed")
			}
		case <-time.After(20 * time.Second):
			allSucceeded = false
			slog.Warn("HA plugin sync action timed out", "plugin", p.ID, "desiredEnabled", p.Enabled)
			changed = append(changed, p.ID+":timeout")
		case <-stopCh:
			return
		}
	}

	// Bughunt 2026-12-21 DI-11: a plugin removed from the peer's list
	// used to stay enabled locally forever. Disable local plugins
	// absent from the peer list (excluding host-scoped ones, which are
	// never synced). Only when the peer sent a non-empty list, so a
	// truncated/empty peer response can never wipe local plugins.
	if len(parsed.Plugins) > 0 {
		peerByID := make(map[string]bool, len(parsed.Plugins))
		for _, p := range parsed.Plugins {
			peerByID[p.ID] = true
		}
		for id, localSt := range localByID {
			if peerByID[id] || hostScopedPlugins[id] || !localSt.Enabled {
				continue
			}
			if pollerStopped(stopCh) {
				return
			}
			doneCh := make(chan PluginActionResponse, 1)
			go func(pid string) {
				doneCh <- pm.DisablePlugin(pid)
			}(id)
			select {
			case res := <-doneCh:
				if res.Success {
					slog.Info("HA plugin sync disabled plugin removed from peer", "plugin", id)
					changed = append(changed, id+":disabled-removed-from-peer")
				} else {
					allSucceeded = false
					slog.Warn("HA plugin sync failed to disable plugin removed from peer", "plugin", id, "message", res.Message)
					changed = append(changed, id+":failed-disable-removed")
				}
			case <-time.After(20 * time.Second):
				allSucceeded = false
				slog.Warn("HA plugin sync disable of removed plugin timed out", "plugin", id)
				changed = append(changed, id+":timeout-disable-removed")
			case <-stopCh:
				return
			}
		}
	}

	m.mu.Lock()
	if allSucceeded {
		m.lastPluginSyncSha = contentSha
	}
	m.pluginSyncAt = time.Now().UTC()
	m.pluginSyncResult = changed
	m.mu.Unlock()
}

func validZfsSnapshotName(name string) bool {
	if name == "" || strings.HasPrefix(name, "-") || strings.Contains(name, "..") {
		return false
	}
	parts := strings.Split(name, "@")
	if len(parts) != 2 {
		return false
	}
	return validZfsPath(parts[0], true) && validZfsPath(parts[1], false)
}

func (m *SqliteSyncManager) handleZfsSendStream(w http.ResponseWriter, r *http.Request) {
	if !m.authorized(r) {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	dataset := r.URL.Query().Get("dataset")
	fromSnap := r.URL.Query().Get("from")
	if !validZfsPath(dataset, true) {
		http.Error(w, "Invalid dataset parameter", http.StatusBadRequest)
		return
	}
	if fromSnap != "" && (!validZfsSnapshotName(fromSnap) || !strings.HasPrefix(fromSnap, dataset+"@")) {
		http.Error(w, "Invalid from snapshot parameter", http.StatusBadRequest)
		return
	}

	if strings.HasPrefix(dataset, "zroot/ROOT") || strings.Contains(dataset, "/ROOT/") {
		http.Error(w, "Access to root boot environment dataset denied", http.StatusForbidden)
		return
	}

	m.mu.Lock()
	nm := m.nasManager
	m.mu.Unlock()
	var allowedDatasets []string
	if nm != nil {
		allowedDatasets = nm.GetReplicatedDatasets()
	}
	allowed := false
	for _, ds := range allowedDatasets {
		if ds == dataset {
			allowed = true
			break
		}
	}
	if !allowed {
		http.Error(w, "Access to requested ZFS dataset denied", http.StatusForbidden)
		return
	}

	snapTag := fmt.Sprintf("ha-sync-%d", time.Now().UTC().UnixNano())
	targetSnap := fmt.Sprintf("%s@%s", dataset, snapTag)

	if out, err := exec.Command("zfs", "snapshot", targetSnap).CombinedOutput(); err != nil {
		http.Error(w, fmt.Sprintf("zfs snapshot failed: %s", string(out)), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Zfs-Snapshot", targetSnap)
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	var sendArgs []string
	if fromSnap != "" {
		sendArgs = []string{"send", "-w", "-I", fromSnap, targetSnap}
	} else {
		sendArgs = []string{"send", "-w", targetSnap}
	}

	cmd := exec.CommandContext(r.Context(), "zfs", sendArgs...)
	cmd.Stdout = w
	if err := cmd.Run(); err != nil {
		slog.Warn("zfs send stream finished with error", "dataset", dataset, "error", err)
		_ = exec.Command("zfs", "destroy", targetSnap).Run()
		pruneHaSyncSnapshots(dataset, 3)
		return
	}
	pruneHaSyncSnapshots(dataset, 3)
}

func pruneHaSyncSnapshots(dataset string, keepCount int) {
	if !validZfsPath(dataset, true) || keepCount <= 0 {
		return
	}
	out, err := exec.Command("zfs", "list", "-H", "-t", "snapshot", "-o", "name", "-s", "creation", dataset).Output()
	if err != nil {
		return
	}
	var haSnaps []string
	prefix := dataset + "@ha-sync-"
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		snap := strings.TrimSpace(line)
		if strings.HasPrefix(snap, prefix) {
			haSnaps = append(haSnaps, snap)
		}
	}
	if len(haSnaps) <= keepCount {
		return
	}
	for _, oldSnap := range haSnaps[:len(haSnaps)-keepCount] {
		_ = exec.Command("zfs", "destroy", oldSnap).Run()
	}
}

func latestLocalHaSyncSnapshot(dataset string) string {
	if !validZfsPath(dataset, true) {
		return ""
	}
	out, err := exec.Command("zfs", "list", "-H", "-t", "snapshot", "-o", "name", "-s", "creation", dataset).Output()
	if err != nil {
		return ""
	}
	prefix := dataset + "@ha-sync-"
	var latest string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		snap := strings.TrimSpace(line)
		if strings.HasPrefix(snap, prefix) {
			latest = snap
		}
	}
	return latest
}

func (m *SqliteSyncManager) syncZfsDatasetsFromPeer(peerPort int, peerDatasets []string, scheme string, stopCh <-chan struct{}, pollerCtx context.Context) {
	if _, err := exec.LookPath("zfs"); err != nil {
		return
	}
	m.mu.Lock()
	peerAddr := m.activePeerLocked()
	authToken := m.cfg.AuthToken
	nm := m.nasManager
	lastSync := m.lastZfsSync
	lastAttempt := m.lastZfsAttempt
	retryBackoff := m.zfsRetryBackoff
	m.mu.Unlock()

	if peerAddr == "" {
		return
	}

	seen := make(map[string]bool)
	var datasets []string
	for _, ds := range peerDatasets {
		if validZfsPath(ds, true) && strings.Contains(ds, "/") && !seen[ds] {
			seen[ds] = true
			datasets = append(datasets, ds)
		}
	}
	if nm != nil {
		for _, ds := range nm.GetReplicatedDatasets() {
			if validZfsPath(ds, true) && strings.Contains(ds, "/") && !seen[ds] {
				seen[ds] = true
				datasets = append(datasets, ds)
			}
		}
	}
	if len(datasets) == 0 {
		return
	}

	// Rate-limit ZFS snapshot streaming to once every 60s unless a dataset has never been synced locally.
	// When an initial sync fails, apply exponential backoff instead of polling tightly.
	needsInitialSync := false
	for _, ds := range datasets {
		if latestLocalHaSyncSnapshot(ds) == "" {
			needsInitialSync = true
			break
		}
	}
	if needsInitialSync {
		if retryBackoff > 0 && !lastAttempt.IsZero() && time.Since(lastAttempt) < retryBackoff {
			return
		}
	} else if !lastSync.IsZero() && time.Since(lastSync) < 60*time.Second {
		return
	}

	zfsClient, zfsScheme := m.peerClient(120 * time.Second)
	if m.mtlsRequested() && zfsScheme != "https" {
		slog.Error("Refusing HA ZFS replication over cleartext HTTP when mTLS transport is configured", "scheme", zfsScheme)
		return
	}
	anyFailed := false
	anySynced := false
	for _, ds := range datasets {
		if pollerStopped(stopCh) {
			return
		}
		poolName := strings.SplitN(ds, "/", 2)[0]
		if err := exec.Command("zpool", "list", "-H", poolName).Run(); err != nil {
			continue
		}
		fromSnap := latestLocalHaSyncSnapshot(ds)
		if err := m.receiveZfsStream(zfsClient, zfsScheme, peerAddr, peerPort, authToken, ds, fromSnap, pollerCtx); err != nil && fromSnap != "" {
			// Bughunt 2026-12-21 DI-02: a full-stream receive
			// runs `zfs receive -F`, which rolls the destination
			// back and destroys local snapshots not on the peer —
			// including newer local data when the peer was rolled
			// back or rebuilt. Refuse the destructive fallback
			// while this node holds any ha-sync snapshot; the
			// dataset can only be re-seeded by operator action.
			// A full stream is still allowed for initial sync
			// (no local ha-sync snapshot exists).
			slog.Error("Incremental ZFS HA receive failed; refusing destructive full-stream fallback while local ha-sync snapshots exist (stale/rebuilt peer would destroy newer local data); operator intervention required", "dataset", ds, "from", fromSnap, "error", err)
			anyFailed = true
			continue
		} else if err != nil {
			slog.Error("ZFS HA receive failed", "dataset", ds, "error", err)
			anyFailed = true
			continue
		}
		anySynced = true
		pruneHaSyncSnapshots(ds, 3)
	}

	now := time.Now()
	m.mu.Lock()
	m.lastZfsAttempt = now
	if anyFailed {
		if m.zfsRetryBackoff <= 0 {
			m.zfsRetryBackoff = 5 * time.Second
		} else {
			m.zfsRetryBackoff *= 2
			if m.zfsRetryBackoff > 60*time.Second {
				m.zfsRetryBackoff = 60 * time.Second
			}
		}
	} else if anySynced {
		m.lastZfsSync = now
		m.zfsRetryBackoff = 0
	}
	m.mu.Unlock()
}

func (m *SqliteSyncManager) receiveZfsStream(client *http.Client, scheme, peerAddr string, peerPort int, authToken, dataset, fromSnap string, pollerCtx context.Context) error {
	if m.mtlsRequested() && scheme != "https" {
		return fmt.Errorf("refusing ZFS receive over %q when mTLS transport is configured", scheme)
	}
	q := url.Values{}
	q.Set("dataset", dataset)
	if fromSnap != "" {
		q.Set("from", fromSnap)
	}
	streamUrl := fmt.Sprintf("%s://%s/api/v1/sync/zfs?%s", scheme, net.JoinHostPort(peerAddr, strconv.Itoa(peerPort)), q.Encode())
	req, err := http.NewRequestWithContext(pollerCtx, http.MethodGet, streamUrl, nil)
	if err != nil {
		return err
	}
	if authToken != "" {
		req.Header.Set("X-Axonwall-Sync-Token", authToken)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("peer returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	poolName := strings.SplitN(dataset, "/", 2)[0]
	_ = exec.Command("zfs", "mount", poolName).Run()

	recvCmd := exec.CommandContext(pollerCtx, "zfs", "receive", "-F", "-u", dataset)
	recvCmd.Stdin = resp.Body
	var stderr bytes.Buffer
	recvCmd.Stderr = &stderr
	if err := recvCmd.Run(); err != nil {
		return fmt.Errorf("zfs receive -F -u %s: %v (%s)", dataset, err, strings.TrimSpace(stderr.String()))
	}
	_ = exec.Command("zfs", "set", "readonly=on", dataset).Run()
	_ = exec.Command("zfs", "mount", dataset).Run()
	slog.Info("HA Backup Poller: Synchronized ZFS dataset from primary peer", "dataset", dataset, "snapshot", resp.Header.Get("X-Zfs-Snapshot"))
	return nil
}

func (m *SqliteSyncManager) handleK3sToken(w http.ResponseWriter, r *http.Request) {
	if !m.authorized(r) {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	m.mu.Lock()
	km := m.k3sManager
	m.mu.Unlock()
	if km == nil {
		km = NewK3sManager()
	}
	tok, err := km.GetClusterNodeToken()
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"token": tok,
	})
}

// promoteStateReplicaFile atomically replaces the live appliance state
// file with the verified peer replica written by the backup poller
// (A-M8). The replica was checksum- and signature-verified when it
// was downloaded, but it is re-checked here for non-empty valid JSON
// so a torn local file can never become the live state. The swap is
// a rename within the live file's directory, so readers never observe
// a half-written state.json; the live file's mode and ownership are
// preserved. A missing replica is not an error — it only means the
// poller never fetched peer state — and the replica file itself is
// kept as the backup copy.
// mergePeerReplicaPreservingLocalIdentity overlays the verified peer state
// replica onto the local node while preserving node-local identity fields
// (system.hostname, interface device/IPs/gateway/MACs, and HA role/peer/VRRP
// priorities) so promoting a peer replica on failover never overwrites the
// node's own LAN/WAN/keepalivenet IPs or creates an IP/VRRP split-brain.
func mergePeerReplicaPreservingLocalIdentity(localBytes, replicaBytes []byte) ([]byte, error) {
	if len(replicaBytes) == 0 || !json.Valid(replicaBytes) {
		return nil, fmt.Errorf("peer state replica is empty or not valid JSON")
	}
	var replicaMap map[string]any
	if err := json.Unmarshal(replicaBytes, &replicaMap); err != nil {
		return nil, fmt.Errorf("failed to parse peer state replica JSON: %w", err)
	}

	preserved := false
	preserveWholeSection := func(localMap map[string]any, sec string) {
		if lv, exists := localMap[sec]; exists {
			replicaMap[sec] = lv
			preserved = true
		} else if _, repExists := replicaMap[sec]; repExists {
			delete(replicaMap, sec)
			preserved = true
		}
	}

	if len(localBytes) > 0 {
		var localMap map[string]any
		if err := json.Unmarshal(localBytes, &localMap); err == nil {
			// Determine effective syncSections (local operator toggle takes precedence).
			var syncSections map[string]any
			if localHA, ok := localMap["ha"].(map[string]any); ok {
				if ss, ok := localHA["syncSections"].(map[string]any); ok {
					syncSections = ss
				}
			}
			if syncSections == nil {
				if repHA, ok := replicaMap["ha"].(map[string]any); ok {
					if ss, ok := repHA["syncSections"].(map[string]any); ok {
						syncSections = ss
					}
				}
			}

			// 0. Always keep whole host-scoped sections purely local.
			for _, sec := range haHostScopedSections {
				preserveWholeSection(localMap, sec)
			}

			// 0b. Keep gated section groups local when explicitly disabled in ha.syncSections.
			for group, sections := range haSyncSectionGroups {
				if enabled, has := syncSections[group].(bool); has && !enabled {
					for _, sec := range sections {
						preserveWholeSection(localMap, sec)
					}
				}
			}

			// 1. Preserve system.hostname
			if localSys, ok := localMap["system"].(map[string]any); ok {
				if localHost, ok := localSys["hostname"].(string); ok && strings.TrimSpace(localHost) != "" {
					repSys, ok := replicaMap["system"].(map[string]any)
					if !ok || repSys == nil {
						repSys = make(map[string]any)
						replicaMap["system"] = repSys
					}
					repSys["hostname"] = localHost
					preserved = true
				}
			}

			// 2. Physical network sections (interfaces, vlans, bridges, bonds, vrfs).
			// When ha.syncSections.interfaces is explicitly false, keep all local
			// network definitions verbatim; otherwise overlay per-interface identity.
			interfacesFlag, hasInterfacesFlag := syncSections["interfaces"].(bool)
			if hasInterfacesFlag && !interfacesFlag {
				for _, sec := range haPhysicalNetSections {
					preserveWholeSection(localMap, sec)
				}
			} else {
				// Keep auxiliary L2/L3 physical constructs local unless interfaces sync is explicitly true.
				if !hasInterfacesFlag || !interfacesFlag {
					for _, sec := range []string{"vlans", "bridges", "bonds", "vrfs"} {
						preserveWholeSection(localMap, sec)
					}
				}
				if localIfaces, ok := localMap["interfaces"].([]any); ok {
					localByName := make(map[string]map[string]any)
					localByDev := make(map[string]map[string]any)
					for _, item := range localIfaces {
						m, ok := item.(map[string]any)
						if !ok {
							continue
						}
						if n, _ := m["name"].(string); n != "" {
							localByName[n] = m
						}
						if d, _ := m["device"].(string); d != "" {
							localByDev[d] = m
						}
					}
					if repIfaces, ok := replicaMap["interfaces"].([]any); ok {
						preservedKeys := []string{"device", "ipv4Address", "ipv6Address", "address", "gateway", "ipv6Gateway", "macAddress"}
						hasLocalIfaces := len(localByName) > 0 || len(localByDev) > 0
						kept := make([]any, 0, len(repIfaces))
						for _, item := range repIfaces {
							rm, ok := item.(map[string]any)
							if !ok {
								continue
							}
							var lm map[string]any
							if n, _ := rm["name"].(string); n != "" {
								lm = localByName[n]
							}
							if lm == nil {
								if d, _ := rm["device"].(string); d != "" {
									lm = localByDev[d]
								}
							}
							if lm == nil {
								// Bughunt 2026-12-21 DI-04: a peer-only
								// interface used to be dropped whenever
								// the node had any local interfaces,
								// while the peer's rules/DHCP/DNS
								// sections referencing it still synced
								// — dangling references in the promoted
								// state. Keep it; only identity keys of
								// matched interfaces are preserved
								// locally (see below).
								kept = append(kept, rm)
								continue
							}
							for _, k := range preservedKeys {
								if v, exists := lm[k]; exists {
									rm[k] = v
								}
							}
							preserved = true
							kept = append(kept, rm)
						}
						if hasLocalIfaces {
							replicaMap["interfaces"] = kept
							preserved = true
						}
					}
				}
			}

			// 3. Preserve local HA identity keys, sqliteSync peer pointers, and VRRP host keys.
			if localHA, ok := localMap["ha"].(map[string]any); ok {
				repHA, ok := replicaMap["ha"].(map[string]any)
				if !ok || repHA == nil {
					repHA = make(map[string]any)
					replicaMap["ha"] = repHA
				}
				for _, k := range haHostKeys {
					if v, exists := localHA[k]; exists {
						repHA[k] = v
						preserved = true
					} else if k == "site" || k == "maintenanceMode" {
						if _, repExists := repHA[k]; repExists {
							delete(repHA, k)
							preserved = true
						}
					}
				}
				if localSync, ok := localHA["sqliteSync"].(map[string]any); ok {
					repSync, ok := repHA["sqliteSync"].(map[string]any)
					if !ok || repSync == nil {
						repSync = make(map[string]any)
						repHA["sqliteSync"] = repSync
					}
					for _, k := range haSqliteSyncHostKeys {
						if v, exists := localSync[k]; exists {
							repSync[k] = v
							preserved = true
						} else if k == "peers" || k == "peerAddress" || k == "localAddress" {
							if _, repExists := repSync[k]; repExists {
								delete(repSync, k)
								preserved = true
							}
						}
					}
				}
				if localVrrp, ok := localHA["vrrpInstances"].([]any); ok {
					localVrrpByName := make(map[string]map[string]any)
					localVrrpByVrid := make(map[string]map[string]any)
					for _, item := range localVrrp {
						vm, ok := item.(map[string]any)
						if !ok {
							continue
						}
						if n, _ := vm["name"].(string); n != "" {
							localVrrpByName[n] = vm
						}
						if vrid, exists := vm["vrid"]; exists && vrid != nil {
							localVrrpByVrid[fmt.Sprintf("%v", vrid)] = vm
						}
					}
					if repVrrp, ok := repHA["vrrpInstances"].([]any); ok {
						for _, item := range repVrrp {
							rvm, ok := item.(map[string]any)
							if !ok {
								continue
							}
							var lvm map[string]any
							if n, _ := rvm["name"].(string); n != "" {
								lvm = localVrrpByName[n]
							}
							if lvm == nil {
								if vrid, exists := rvm["vrid"]; exists && vrid != nil {
									lvm = localVrrpByVrid[fmt.Sprintf("%v", vrid)]
								}
							}
							if lvm == nil {
								continue
							}
							for _, vk := range haVrrpHostKeys {
								if v, exists := lvm[vk]; exists {
									rvm[vk] = v
									preserved = true
								}
							}
						}
					}
				}
			}

			// 4. Preserve host-scoped entries in desired-state plugins[] while syncing cluster plugins.
			if repPlugins, ok := replicaMap["plugins"].([]any); ok {
				mergedPlugins := make([]any, 0, len(repPlugins))
				for _, item := range repPlugins {
					pm, ok := item.(map[string]any)
					if !ok {
						continue
					}
					id, _ := pm["id"].(string)
					if hostScopedPlugins[id] {
						preserved = true
						continue
					}
					mergedPlugins = append(mergedPlugins, pm)
				}
				if localPlugins, ok := localMap["plugins"].([]any); ok {
					for _, item := range localPlugins {
						pm, ok := item.(map[string]any)
						if !ok {
							continue
						}
						id, _ := pm["id"].(string)
						if hostScopedPlugins[id] {
							mergedPlugins = append(mergedPlugins, pm)
							preserved = true
						}
					}
				}
				replicaMap["plugins"] = mergedPlugins
			} else if localPlugins, ok := localMap["plugins"].([]any); ok {
				replicaMap["plugins"] = localPlugins
				preserved = true
			}
		}
	}

	if !preserved {
		return replicaBytes, nil
	}

	out, err := json.MarshalIndent(replicaMap, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// validateMergedStateDocument is a structural guard for a merged HA
// state document: the top level must be an object and the sections the
// daemon and console dereference must have the expected shapes, so a
// corrupt merge can never become the live state.json. It is not a full
// DesiredState schema check (no Go-side schema validator exists); it
// catches type confusion and dangling-reference shapes at the boundary.
func validateMergedStateDocument(data []byte) error {
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("merged state is not a JSON object: %w", err)
	}
	arraySections := []string{"interfaces", "firewallRules", "natRules", "vlans", "bridges", "bonds", "vrfs", "plugins"}
	for _, sec := range arraySections {
		if v, ok := doc[sec]; ok && v != nil {
			if _, ok := v.([]any); !ok {
				return fmt.Errorf("merged state section %q must be an array", sec)
			}
		}
	}
	if ifaces, ok := doc["interfaces"].([]any); ok {
		for i, item := range ifaces {
			im, ok := item.(map[string]any)
			if !ok {
				return fmt.Errorf("merged state interfaces[%d] must be an object", i)
			}
			if name, _ := im["name"].(string); strings.TrimSpace(name) == "" {
				return fmt.Errorf("merged state interfaces[%d] has no name", i)
			}
		}
	}
	objectSections := []string{"system", "ha", "dns", "dhcp", "wireguard", "vpn"}
	for _, sec := range objectSections {
		if v, ok := doc[sec]; ok && v != nil {
			if _, ok := v.(map[string]any); !ok {
				return fmt.Errorf("merged state section %q must be an object", sec)
			}
		}
	}
	return nil
}

func promoteStateReplicaFile(livePath, replicaPath string) (bool, error) {
	data, err := os.ReadFile(replicaPath)
	if err != nil {
		return false, nil
	}
	if len(data) == 0 || !json.Valid(data) {
		return false, fmt.Errorf("peer state replica %s is empty or not valid JSON; refusing to promote", replicaPath)
	}
	localBytes, _ := os.ReadFile(livePath)
	mergedData, err := mergePeerReplicaPreservingLocalIdentity(localBytes, data)
	if err != nil {
		return false, fmt.Errorf("failed to merge peer state replica %s safely: %w", replicaPath, err)
	}
	// Bughunt 2026-12-21 DI-04: the merged document used to be
	// promoted with only a json.Valid check. Validate its structure
	// before it becomes the live state.
	if err := validateMergedStateDocument(mergedData); err != nil {
		return false, fmt.Errorf("merged peer state replica %s failed structural validation; refusing to promote: %w", replicaPath, err)
	}
	dir := filepath.Dir(livePath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return false, err
	}
	tmp, err := os.CreateTemp(dir, ".state-promote-*")
	if err != nil {
		return false, err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(mergedData); err != nil {
		_ = tmp.Close()
		return false, err
	}
	if fi, err := os.Stat(livePath); err == nil {
		_ = tmp.Chmod(fi.Mode().Perm())
	} else {
		_ = tmp.Chmod(0600)
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	preserveFileOwnership(tmpName, livePath)
	if err := os.Rename(tmpName, livePath); err != nil {
		return false, err
	}
	return true, nil
}

func (m *SqliteSyncManager) syncApplianceStateFromPeer(peerPort int, client *http.Client, scheme string, stopCh <-chan struct{}, pollerCtx context.Context) {
	m.mu.Lock()
	peerAddr := m.activePeerLocked()
	authToken := m.cfg.AuthToken
	liveApply := boolDefaultTrue(m.cfg.LiveApply)
	m.mu.Unlock()

	if peerAddr == "" {
		return
	}

	stateUrl := fmt.Sprintf("%s://%s/api/v1/sync/state", scheme, net.JoinHostPort(peerAddr, strconv.Itoa(peerPort)))
	req, err := http.NewRequestWithContext(pollerCtx, http.MethodGet, stateUrl, nil)
	if err != nil {
		return
	}
	if authToken != "" {
		req.Header.Set("X-Axonwall-Sync-Token", authToken)
	}

	resp, err := client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return
	}

	peerSha := resp.Header.Get("X-Checksum-SHA256")
	localPath := "/etc/eluvixos/state.json"
	if _, err := os.Stat(localPath); err != nil {
		if _, errVar := os.Stat("/var/lib/eluvixos/state.json"); errVar == nil {
			localPath = "/var/lib/eluvixos/state.json"
		}
	}
	localSha := computeFileSha256(localPath)
	replicaPath := localPath + ".ha-replica"
	replicaSha := computeFileSha256(replicaPath)
	if peerSha != "" && (peerSha == localSha || peerSha == replicaSha) {
		return
	}

	// Audit 2026-12-14 (H-03): refuse peer state whose version is not
	// newer than the local version — a stale, rolled-back, or
	// compromised peer must not overwrite newer local config, and two
	// masters must not flap state back and forth. A peer that does not
	// send a version (pre-H-03 build) is still accepted, with a
	// warning, until the fleet is upgraded.
	peerVersionStr := strings.TrimSpace(resp.Header.Get("X-Axonwall-State-Version"))
	var peerVersion uint64
	if peerVersionStr != "" {
		if v, err := strconv.ParseUint(peerVersionStr, 10, 64); err == nil {
			peerVersion = v
		} else {
			slog.Warn("Peer state version header is not a valid integer; ignoring version check for this round", "header", peerVersionStr)
			peerVersionStr = ""
		}
	}
	localVersion := m.localStateVersion(localPath)
	if peerVersionStr != "" && localVersion > 0 && peerVersion <= localVersion {
		slog.Warn("Peer appliance state is stale (version <= local version); refusing to apply", "peerVersion", peerVersion, "localVersion", localVersion, "peer", peerAddr)
		return
	}
	if peerVersionStr == "" {
		slog.Warn("Peer appliance state carries no state version (pre-H-03 peer); applying without a version check — upgrade the peer so stale state is refused")
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
	if err != nil || len(body) == 0 {
		return
	}
	actualSum := sha256.Sum256(body)
	actualSha := hex.EncodeToString(actualSum[:])
	if peerSha != "" && actualSha != peerSha {
		slog.Warn("Peer state checksum mismatch, skipping sync", "peerSha", peerSha, "actualSha", actualSha)
		return
	}
	// D-04 Phase 2: verify the payload signature before the replica is
	// written; an unverifiable payload changes nothing on this node.
	// The signature is bound to the peer stateVersion (M-01), so a
	// replayed signed payload for an older version fails here.
	if err := m.verifyPeerPayloadVersioned("appliance state", actualSum[:], resp.Header.Get("X-Axonwall-Payload-Signature"), peerVersionStr); err != nil {
		slog.Warn("Peer state signature check failed, skipping sync", "error", err)
		return
	}
	if pollerStopped(stopCh) {
		return
	}
	_ = os.MkdirAll(filepath.Dir(localPath), 0755)
	if err := writeSecretFile(replicaPath, body, 0600); err != nil {
		slog.Warn("Failed to persist HA state replica", "path", replicaPath, "error", err)
		return
	}

	m.mu.Lock()
	m.replicaSha = actualSha
	m.replicaPeer = peerAddr
	m.replicaAt = time.Now().UTC()
	// H-03: remember the verified peer version so the live file adopts
	// it when this replica is promoted (here or at MASTER takeover).
	m.replicaStateVersion = peerVersion
	m.mu.Unlock()

	if liveApply {
		if promoted, err := promoteStateReplicaFile(localPath, replicaPath); err != nil {
			slog.Warn("HA sync liveApply: failed to merge cluster state onto local state.json", "path", localPath, "error", err)
		} else if promoted {
			m.setLocalStateVersion(localPath, peerVersion)
			slog.Info("HA sync liveApply: updated cluster-scoped config in live state.json while preserving local host identity", "path", localPath, "writer", peerAddr)
		}
	}
}

// preserveFileOwnership best-effort chowns newPath to the owner of the
// file at targetPath — or, when the target does not exist yet, to the
// owner of its directory. The sync daemon runs as root, so a database
// it applies would otherwise land root-owned and the service that owns
// it (headscale runs as its own user since the B-12 follow-up split)
// would lose write access to its own database after the first sync.
// Failures are logged, not fatal — but loudly, for that reason.
func preserveFileOwnership(newPath, targetPath string) {
	stat, err := os.Lstat(targetPath)
	if err == nil && (stat.Mode()&os.ModeSymlink) != 0 {
		return
	}
	if err != nil {
		stat, err = os.Lstat(filepath.Dir(targetPath))
		if err != nil || (stat.Mode()&os.ModeSymlink) != 0 {
			return
		}
	}
	sys, ok := stat.Sys().(*syscall.Stat_t)
	if !ok {
		return
	}
	if err := os.Lchown(newPath, int(sys.Uid), int(sys.Gid)); err != nil {
		slog.Warn("HA sync: could not preserve ownership on applied database", "path", targetPath, "error", err)
	}
}

func (m *SqliteSyncManager) fetchAndApplyDb(dbPath string, peerModTime int64, peerPort int, client *http.Client, scheme string, stopCh <-chan struct{}, pollerCtx context.Context) error {
	m.mu.Lock()
	peerAddr := m.activePeerLocked()
	authToken := m.cfg.AuthToken
	allowedDbs := append([]string(nil), m.cfg.Databases...)
	m.mu.Unlock()

	// Verify target dbPath is within local allowlist (cfg.Databases) and resides strictly within /var/lib/eluvixos/
	cleanDbPath := filepath.Clean(dbPath)
	isAllowed := false
	for _, p := range allowedDbs {
		if filepath.Clean(p) == cleanDbPath {
			isAllowed = true
			break
		}
	}
	if !isAllowed || !strings.HasPrefix(cleanDbPath, "/var/lib/eluvixos/") {
		return fmt.Errorf("refusing to apply database to unallowed or unsafe path: %s", cleanDbPath)
	}
	dbPath = cleanDbPath
	if info, lerr := os.Lstat(dbPath); lerr == nil && (info.Mode()&os.ModeSymlink) != 0 {
		return fmt.Errorf("refusing to overwrite symlink database path: %s", dbPath)
	}

	downloadUrl := fmt.Sprintf("%s://%s/api/v1/sync/db?path=%s", scheme, net.JoinHostPort(peerAddr, strconv.Itoa(peerPort)), url.QueryEscape(dbPath))
	req, err := http.NewRequestWithContext(pollerCtx, "GET", downloadUrl, nil)
	if err != nil {
		return err
	}
	if authToken != "" {
		req.Header.Set("X-Axonwall-Sync-Token", authToken)
	}

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("http download failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("server returned error %d", resp.StatusCode)
	}

	expectedSha := strings.TrimSpace(resp.Header.Get("X-Checksum-SHA256"))
	if expectedSha == "" {
		return fmt.Errorf("server response missing required X-Checksum-SHA256 header")
	}

	// Ensure destination directory exists
	dir := filepath.Dir(dbPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("failed to create db directory: %w", err)
	}

	// Audit 2026-12-14 (L-11): allocate the staging file with
	// os.CreateTemp (O_EXCL, unpredictable suffix) instead of a
	// guessable UnixNano name opened with O_TRUNC, so a pre-planted
	// symlink cannot redirect the daemon's DB write; it is renamed
	// into place below.
	out, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("failed to create temp db file: %w", err)
	}
	tmpFile := out.Name()
	// CreateTemp yields 0600; the replaced database was staged 0640.
	_ = out.Chmod(0640)

	hasher := sha256.New()
	writer := io.MultiWriter(out, hasher)

	if _, err := io.Copy(writer, io.LimitReader(resp.Body, 256*1024*1024)); err != nil {
		out.Close()
		os.Remove(tmpFile)
		return fmt.Errorf("failed to stream db payload: %w", err)
	}
	out.Close()

	actualSha := hex.EncodeToString(hasher.Sum(nil))
	if actualSha != expectedSha {
		os.Remove(tmpFile)
		return fmt.Errorf("checksum mismatch: expected %s, got %s", expectedSha, actualSha)
	}

	// D-04 Phase 2: verify the payload signature before the downloaded
	// database is allowed to replace the local one.
	if err := m.verifyPeerPayload("database "+dbPath, hasher.Sum(nil), resp.Header.Get("X-Axonwall-Payload-Signature")); err != nil {
		os.Remove(tmpFile)
		return err
	}

	// A-H3: final stop gate before the destructive step. The caller
	// (OnStateChange/ApplyConfig) joins the poller before starting the
	// master server, so any rename that happens here still
	// happens-before MASTER takeover; this gate additionally aborts
	// promptly instead of renaming a database this node no longer
	// wants as a backup.
	if pollerStopped(stopCh) {
		os.Remove(tmpFile)
		return fmt.Errorf("sync stopped before applying database %s", dbPath)
	}

	// A-M17: validate the downloaded bytes are a usable SQLite database
	// before they replace the live one. The checksum only proves the
	// bytes arrived as the peer sent them; the peer's own fallback serves
	// a raw copy of a live DB when `.backup` fails, so a torn copy can
	// arrive with a valid checksum and signature.
	if err := validateSqliteDbFile(tmpFile); err != nil {
		os.Remove(tmpFile)
		return fmt.Errorf("downloaded database %s failed validation: %w", dbPath, err)
	}

	// A-M17: pause the local consumer while its database file is
	// replaced underneath it. With autoPromoteHeadscale off, headscale
	// keeps the DB open while its WAL is deleted and the file replaced,
	// corrupting the local daemon or killing it at next access. Only a
	// service that is actually active is stopped, and it is restarted
	// on every exit path below.
	//
	// Bughunt 2026-12-21 DI-05: the consumer MUST be stopped before
	// the .bak is taken — the old order copied a live WAL-mode DB
	// (torn backup) and deleted the WAL before the rename, so a
	// failed rename lost committed WAL transactions with no usable
	// backup.
	headscaleWasActive := false
	if strings.Contains(filepath.Base(dbPath), "headscale") {
		headscaleWasActive = stopServiceIfActive("headscale")
	}
	if headscaleWasActive {
		defer func() {
			if err := exec.Command("systemctl", "--no-ask-password", "start", "headscale").Run(); err != nil {
				slog.Error("HA sync: FAILED to restart headscale after database replace; service is down", "error", err)
			}
		}()
	}

	// A-M17: keep a backup of the database being replaced, so a bad
	// apply can be undone. The previous .bak (if any) is overwritten.
	// Written via temp+rename (copyFileAtomic) so a pre-planted
	// symlink cannot redirect the copy and a torn copy never lands
	// as the .bak.
	if _, err := os.Stat(dbPath); err == nil {
		if err := copyFileAtomic(dbPath, dbPath+".bak"); err != nil {
			slog.Warn("HA sync: failed to back up replaced database", "db", dbPath, "error", err)
		}
	}

	// Keep the replaced database's ownership on the downloaded copy
	// (see preserveFileOwnership) before it becomes the live file.
	preserveFileOwnership(tmpFile, dbPath)

	// Atomically replace database
	if err := os.Rename(tmpFile, dbPath); err != nil {
		os.Remove(tmpFile)
		return fmt.Errorf("failed to rename temp file to %s: %w", dbPath, err)
	}

	// DI-05: only now that the rename has succeeded is it safe to
	// drop the old WAL/SHM — before the rename they belong to the
	// live database that is still in place on failure.
	_ = os.Remove(dbPath + "-wal")
	_ = os.Remove(dbPath + "-shm")

	// DI-01: record the applied generation so a later stale peer DB
	// (ModTime older than this apply) is refused.
	appliedGen := peerModTime
	if appliedGen <= 0 {
		appliedGen = time.Now().Unix()
	}
	if err := writeDbGenerationRecord(dbPath, dbGenerationRecord{ModTime: appliedGen, SHA256: actualSha}); err != nil {
		slog.Warn("HA sync: failed to persist applied DB generation record", "db", dbPath, "error", err)
	}

	return nil
}

// validateSqliteDbFile checks a downloaded database file is a usable
// SQLite database: the 16-byte header magic, plus a full
// `PRAGMA integrity_check` when the sqlite3 CLI is available. A torn or
// non-SQLite payload must never replace the live database (A-M17).
func validateSqliteDbFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var magic [16]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		return fmt.Errorf("cannot read SQLite header: %w", err)
	}
	if string(magic[:]) != "SQLite format 3\x00" {
		return fmt.Errorf("not a SQLite database (bad header magic)")
	}
	if _, err := exec.LookPath("sqlite3"); err != nil {
		// Bughunt 2026-12-21 DI-16: header-magic-only validation
		// lets a torn DB with an intact 16-byte header replace the
		// live one. Fail the apply instead of accepting it
		// unvalidated; the HA appliance image ships sqlite3.
		return fmt.Errorf("sqlite3 CLI not found; refusing to apply database without PRAGMA integrity_check")
	}
	out, err := exec.Command("sqlite3", path, "PRAGMA integrity_check;").CombinedOutput()
	if err != nil {
		return fmt.Errorf("PRAGMA integrity_check failed: %s (%w)", strings.TrimSpace(string(out)), err)
	}
	if strings.TrimSpace(string(out)) != "ok" {
		return fmt.Errorf("PRAGMA integrity_check reported corruption: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

// stopServiceIfActive stops a systemd service only if it is currently
// active, reporting whether it stopped one (so the caller can restart
// exactly what it stopped). It returns false when systemctl is absent,
// the service is not active, or the stop fails (A-M17).
func stopServiceIfActive(unit string) bool {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return false
	}
	if err := exec.Command("systemctl", "is-active", "--quiet", unit).Run(); err != nil {
		return false
	}
	if err := exec.Command("systemctl", "--no-ask-password", "stop", unit).Run(); err != nil {
		slog.Warn("HA sync: failed to stop service before database replace", "service", unit, "error", err)
		return false
	}
	return true
}

func (m *SqliteSyncManager) startLitestream() error {
	configPath := "/etc/litestream.yml"
	if _, err := os.Stat(configPath); err != nil {
		return fmt.Errorf("litestream config %s does not exist: %w", configPath, err)
	}

	cmd := exec.Command("litestream", "replicate", "-config", configPath)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	if err := cmd.Start(); err != nil {
		slog.Warn("Failed to start litestream daemon (binary may not be installed)", "error", err)
		return err
	}

	m.litestreamCmd = cmd
	slog.Info("Litestream SQLite replication daemon started successfully")
	return nil
}

// stopInternal initiates shutdown of the master server, the backup
// poller and litestream. Callers hold m.mu. It deliberately does NOT
// wait for the poller goroutine: the goroutine needs m.mu while it
// winds down, so joining here would deadlock. Callers that must not
// proceed until the poller has exited (ApplyConfig, OnStateChange,
// Stop) capture m.pollerDone, release m.mu, and wait on it — the join
// that A-H3 requires, placed where it cannot deadlock.
func (m *SqliteSyncManager) stopInternal() {
	// A-M7: retire the master server object. Bumping the generation
	// makes the old retry loop exit after its sleep instead of
	// binding on a later retry; Close alone cannot do that, because
	// Close on a server that never started listening is a no-op.
	m.serverGen++
	if m.server != nil {
		_ = m.server.Close()
		m.server = nil
	}

	if m.pollerRunning {
		close(m.stopPoller)
		if m.pollerCancel != nil {
			// Aborts in-flight poller HTTP requests (status check,
			// DB download) so the join below is prompt, not 60s.
			m.pollerCancel()
			m.pollerCancel = nil
		}
		m.pollerRunning = false
	}

	if m.litestreamCmd != nil && m.litestreamCmd.Process != nil {
		_ = m.litestreamCmd.Process.Kill()
		_ = m.litestreamCmd.Wait()
		m.litestreamCmd = nil
	}
}

func (m *SqliteSyncManager) Stop() {
	m.mu.Lock()
	m.stopInternal()
	done := m.pollerDone
	m.mu.Unlock()
	if done != nil {
		<-done
	}
}

func computeFileSha256(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

func copyFile(src, dst string) error {
	// BH1-10: refuse to follow a pre-planted symlink at the
	// destination (O_EXCL via CreateTemp + rename is used by
	// copyFileAtomic); copyFile keeps its plain-copy semantics for
	// callers that stage into a fresh temp path, but never truncates
	// through a symlink.
	if info, err := os.Lstat(dst); err == nil && (info.Mode()&os.ModeSymlink) != 0 {
		return fmt.Errorf("refusing to copy through symlink destination: %s", dst)
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0640)
	if err != nil {
		return err
	}
	defer out.Close()

	_, err = io.Copy(out, in)
	return err
}

// copyFileAtomic copies src to dst via a temp file in the destination
// directory plus rename, so the destination is never truncated in place
// and a pre-planted symlink at dst cannot redirect the copy (DI-05).
func copyFileAtomic(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	dir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dir, ".copy-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := io.Copy(tmp, in); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if fi, err := os.Stat(src); err == nil {
		_ = os.Chmod(tmpName, fi.Mode().Perm())
	}
	preserveFileOwnership(tmpName, dst)
	return os.Rename(tmpName, dst)
}
