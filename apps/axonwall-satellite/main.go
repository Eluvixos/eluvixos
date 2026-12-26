package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/axonwall/axonwall/apps/axonwall-satellite/engine"
	"github.com/gorilla/websocket"
)

const defaultCoreURL = "wss://axonwall.local:2966/ws/satellite"

var (
	coreURL           = flag.String("core", defaultCoreURL, "URL of the Axonwall Core Hub")
	token             = flag.String("token", "", "Zero-Touch Provisioning (ZTP) Token")
	satID             = flag.String("id", "", "Satellite Hardware ID (MAC or Serial)")
	watchdogTimeout   = flag.Int("watchdog", 60, "Watchdog timeout in seconds before rolling back nftables")
	pid1Mode          = flag.Bool("pid1", false, "Force Super-Slim Edge NGFW PID 1 (/init) bootstrap mode")
	apiListen         = flag.String("api-listen", "", "Bind address (<ip>:<port>) for inbound TLS 1.3 UKI REST/OpenAPI v1 API")
	apiCert           = flag.String("api-cert", "/etc/axonwall/certs/api.crt", "TLS server certificate for inbound UKI API")
	apiKey            = flag.String("api-key", "/etc/axonwall/certs/api.key", "TLS server private key for inbound UKI API")
	apiCA             = flag.String("api-ca", "", "Client CA PEM for mutual TLS authentication on inbound UKI API")
	apiToken          = flag.String("api-token", "", "Bearer token for inbound UKI API (or AXONWALL_API_TOKEN / /etc/axonwall/api.token)")
	apiAllowAny       = flag.Bool("api-allow-any", false, "Permit wildcard api-listen bindings (0.0.0.0 / ::)")
	standaloneMode    = flag.Bool("standalone", false, "Run as standalone Axonwall UKI appliance without dialing a Hub WebSocket")
	insecureBootstrap = flag.Bool("insecure-bootstrap", false, "INSECURE, provisioning only: skip hub TLS verification when no CA certificate is provisioned. Anyone able to intercept the connection can impersonate the hub, receive the ZTP token, and push arbitrary firewall/WireGuard commands that execute as root.")
)

type EnvelopeMessage struct {
	Type      string          `json:"type"`
	Payload   json.RawMessage `json:"payload"`
	CommandID string          `json:"commandId,omitempty"`
	Seq       uint64          `json:"seq,omitempty"`
	Revision  uint64          `json:"revision,omitempty"`
}

// checkMonotonicCommandSeq enforces strictly increasing per-connection command
// sequence numbers when the hub includes a positive seq (Audit #218 / B18).
// A legacy hub omitting seq (seq == 0) remains accepted only until the
// first sequenced command arrives: after that, seq == 0 is a replay /
// downgrade attempt and is rejected (Hunt S3-18). Requiring seq > 0
// unconditionally needs a hub guarantee that every command carries
// one; until then this keeps legacy hubs working without letting a
// sequenced session be bypassed by omitting seq.
func checkMonotonicCommandSeq(lastSeq *uint64, seq uint64) error {
	if lastSeq == nil {
		return nil
	}
	if seq == 0 {
		if *lastSeq > 0 {
			return fmt.Errorf("command without seq after seq %d was accepted; rejecting possible replay", *lastSeq)
		}
		return nil
	}
	if seq <= *lastSeq {
		return fmt.Errorf("stale or replayed command seq %d <= last accepted seq %d", seq, *lastSeq)
	}
	*lastSeq = seq
	return nil
}

// Hunt2 S2-5(c): fleet-sync revision enforcement satellite-side.
// The hub stamps SYNC_NFTABLES/SYNC_INTERFACES/SYNC_ROUTES/SYNC_VRRP
// with the DesiredState revision; the satellite used to ignore it
// entirely (and seq resets per connection, seq=0 accepted), so a
// replayed stale sync applied cleanly after reconnect. Now: sync
// commands must carry seq > 0, a revision below the highest seen
// is rejected, and the highest revision persists across reconnects
// and restarts (best-effort file; equal revision is allowed so an
// idempotent re-sync/retry at the same revision still applies).
var lastSyncRevision atomic.Uint64

func syncRevisionStatePath() string {
	if dir := os.Getenv("AXONWALL_SATELLITE_STATE_DIR"); dir != "" {
		return filepath.Join(dir, "last-sync-revision")
	}
	return "/var/lib/axonwall-satellite/last-sync-revision"
}

func loadLastSyncRevision() {
	data, err := os.ReadFile(syncRevisionStatePath())
	if err != nil {
		return
	}
	if rev, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64); err == nil {
		lastSyncRevision.Store(rev)
	}
}

func persistLastSyncRevision(rev uint64) {
	path := syncRevisionStatePath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		slog.Warn("Could not persist last sync revision", "error", err)
		return
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(strconv.FormatUint(rev, 10)+"\n"), 0o600); err != nil {
		slog.Warn("Could not persist last sync revision", "error", err)
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		slog.Warn("Could not persist last sync revision", "error", err)
	}
}

func checkSyncRevision(env EnvelopeMessage) error {
	switch env.Type {
	case "SYNC_NFTABLES", "SYNC_INTERFACES", "SYNC_ROUTES", "SYNC_VRRP":
	default:
		return nil
	}
	if env.Seq == 0 {
		return fmt.Errorf("sync command %s without sequence number rejected", env.Type)
	}
	if env.Revision == 0 {
		// Unversioned sync (first enrollment / disk state): only
		// acceptable before any explicit revision was applied.
		if last := lastSyncRevision.Load(); last > 0 {
			return fmt.Errorf("unversioned %s rejected: explicit sync revision %d already applied", env.Type, last)
		}
		return nil
	}
	if last := lastSyncRevision.Load(); env.Revision < last {
		return fmt.Errorf("stale sync revision %d < last applied revision %d", env.Revision, last)
	}
	return nil
}

func commitSyncRevision(revision uint64) {
	if revision == 0 {
		return
	}
	for {
		last := lastSyncRevision.Load()
		if revision <= last {
			return
		}
		if lastSyncRevision.CompareAndSwap(last, revision) {
			break
		}
	}
	persistLastSyncRevision(revision)
}

// CommandAckPayload is the per-command acknowledgement the satellite
// sends back over the same socket (A-M9). The hub previously could
// not distinguish "applied" from "failed to apply": every handler
// failure was only logged locally. The hub's message handler ignores
// unknown envelope types, so COMMAND_ACK is backward compatible with
// a hub that does not consume it yet. CommandID is echoed when the
// hub supplies one; hub commands today carry no id, so the ack is
// correlated by command type until the hub starts sending ids.
type CommandAckPayload struct {
	Command     string          `json:"command"`
	CommandID   string          `json:"commandId,omitempty"`
	SatelliteID string          `json:"satelliteId"`
	Success     bool            `json:"success"`
	Error       string          `json:"error,omitempty"`
	Data        json.RawMessage `json:"data,omitempty"`
	Timestamp   int64           `json:"timestamp"`
}

type NftablesSyncPayload struct {
	Script string `json:"script"`
}

type HeadscaleSyncPayload struct {
	ServerURL string `json:"serverUrl"`
	AuthKey   string `json:"authKey"`
}

type SyncWiFiPayload struct {
	Configs []engine.WiFiConfig `json:"configs"`
}

type SyncInterfacesPayload struct {
	Interfaces []engine.EdgeInterfaceSpec `json:"interfaces"`
}

type SyncRoutesPayload struct {
	Routes []engine.EdgeRouteSpec `json:"routes"`
	// B2-M7: routes the controller pushed on an earlier sync that
	// are no longer in the enabled set — delete them from the
	// kernel instead of letting them linger forever.
	RoutesToDelete []engine.EdgeRouteSpec `json:"routesToDelete,omitempty"`
}

type BlockTargetPayload struct {
	Target string `json:"target"`
	IsMac  bool   `json:"isMac"`
	// B-H1 (round 3): lease TTL in seconds, carried from the hub
	// (MCP blackhole ttlSeconds or /fleet/block ttlSeconds). 0 or
	// absent means no expiry (explicit permanent block, as before).
	// Old satellites ignore the unknown field; old hubs never send
	// it, so both directions stay compatible.
	TtlSeconds int `json:"ttlSeconds,omitempty"`
}

type TelemetryReportPayload struct {
	SatelliteID string                  `json:"satelliteId"`
	Metrics     engine.SatelliteMetrics `json:"metrics"`
	// LastApplyError carries the most recent hub-command failure for
	// hubs that do not consume COMMAND_ACK yet (A-M9 fallback). It is
	// empty when the last command succeeded.
	LastApplyError string `json:"lastApplyError,omitempty"`
	// HeadscaleEnrolled is the node's live tailscale login state
	// (B-H4 residual): the hub must not trust its latched
	// headscaleEnrolled flag alone, because a wiped/reimaged
	// satellite reconnects with the same ID and is never
	// re-provisioned. Nil when the state cannot be determined, so
	// the hub ignores the field instead of acting on a guess.
	HeadscaleEnrolled      *bool    `json:"headscaleEnrolled,omitempty"`
	Capabilities           []string `json:"capabilities,omitempty"`
	HarvesterSupported     bool     `json:"harvesterSupported"`
	HarvesterActive        bool     `json:"harvesterActive"`
	HarvesterError         string   `json:"harvesterError,omitempty"`
	HarvesterEventsShipped uint64   `json:"harvesterEventsShipped,omitempty"`
	HarvesterEventsDropped uint64   `json:"harvesterEventsDropped,omitempty"`
}

// parseTailscaleBackendState maps `tailscale status --json`
// BackendState to a Headscale enrollment verdict: Running means
// logged in; NeedsLogin/NoState/Stopped/NeedsMachineAuth mean
// not enrolled; anything else (Starting, unparsable output, an
// unknown state) is indeterminate and returns nil.
func parseTailscaleBackendState(data []byte) *bool {
	var status struct {
		BackendState string `json:"BackendState"`
	}
	if err := json.Unmarshal(data, &status); err != nil {
		return nil
	}
	switch status.BackendState {
	case "Running":
		enrolled := true
		return &enrolled
	case "NeedsLogin", "NoState", "Stopped", "NeedsMachineAuth":
		enrolled := false
		return &enrolled
	default:
		return nil
	}
}

// headscaleEnrolledStatus asks tailscaled whether this node is
// logged in, via `tailscale status --json`. The result is cached
// for a minute: the check runs from the 15 s telemetry loop, and
// forking the tailscale CLI on every tick would be wasteful.
var (
	headscaleStatusCache     *bool
	headscaleStatusCheckedAt time.Time
)

func headscaleEnrolledStatus() *bool {
	if !headscaleStatusCheckedAt.IsZero() && time.Since(headscaleStatusCheckedAt) < time.Minute {
		return headscaleStatusCache
	}
	headscaleStatusCheckedAt = time.Now()
	if _, lookErr := exec.LookPath("tailscale"); lookErr != nil {
		headscaleStatusCache = nil
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "tailscale", "status", "--json").Output()
	if err != nil {
		headscaleStatusCache = nil
		return nil
	}
	headscaleStatusCache = parseTailscaleBackendState(out)
	return headscaleStatusCache
}

// exitOrHalt exits normally, except as PID 1 where exiting would panic the kernel.
func exitOrHalt(code int) {
	if engine.IsPID1() {
		engine.HaltForever("fatal error (exit code " + strconv.Itoa(code) + ")")
	}
	os.Exit(code)
}

func main() {
	flag.Parse()
	loadLastSyncRevision()

	// As PID 1, returning from main panics the kernel ("Attempted to kill init!").
	defer func() {
		if engine.IsPID1() {
			engine.HaltForever("main returned")
		}
	}()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelDebug}))
	slog.SetDefault(logger)

	netEngine := engine.NewEdgeNetworkEngine()
	nftEngine := engine.NewNftablesEngine()
	wgEngine := engine.NewWireGuardEngine()
	wifiEngine := engine.NewWiFiEngine()
	flowStreamer := engine.NewEdgeFlowStreamer()
	harvesterSensor := engine.NewHarvesterSensor()
	defer harvesterSensor.Close()

	// Super-Slim Edge NGFW PID 1 (/init) bootstrap
	var bootCfg engine.EdgeBootConfig
	var pid1Deps pid1BootstrapDeps
	var baselineScript string
	var baselineApplied bool
	if engine.IsPID1() || *pid1Mode {
		var err error
		bootCfg, err = engine.BootstrapPID1()
		if err != nil {
			slog.Error("PID 1 bootstrap error", "error", err)
		}
		_ = netEngine.BringUpLoopback()

		pid1Deps = defaultPID1BootstrapDeps(netEngine, nftEngine)

		// Apply a fail-closed baseline nftables ruleset BEFORE bringing up WAN DHCPv4
		// or probing link-local IMDS so unsolicited inbound traffic is dropped while
		// bootstrapping, and pre-existing firewall policy (/etc/nftables.conf) is active.
		baselineHubURL := *coreURL
		if bootCfg.HubURL != "" && *coreURL == defaultCoreURL {
			baselineHubURL = bootCfg.HubURL
		}
		baselineScript, baselineApplied = applyPID1BaselineNft(baselineHubURL, pid1Deps)

		bootstrapPID1InterfacesAndIMDS(&bootCfg, *coreURL, *token, pid1Deps)
	} else if cmdlineBytes, err := os.ReadFile("/proc/cmdline"); err == nil {
		bootCfg = engine.ParseKernelCmdline(string(cmdlineBytes))
	}

	// Apply /proc/cmdline & Cloud-Init parameters when CLI flags were not explicitly set
	if bootCfg.HubURL != "" && *coreURL == defaultCoreURL {
		*coreURL = bootCfg.HubURL
	}
	if bootCfg.APIListen != "" && *apiListen == "" {
		*apiListen = bootCfg.APIListen
	}
	if bootCfg.Standalone {
		*standaloneMode = true
	}
	if strings.EqualFold(*coreURL, "standalone") || strings.EqualFold(*coreURL, "none") {
		*standaloneMode = true
	}
	if *apiToken == "" {
		*apiToken = strings.TrimSpace(os.Getenv("AXONWALL_API_TOKEN"))
	}
	if *apiToken == "" {
		if raw, err := os.ReadFile("/etc/axonwall/api.token"); err == nil {
			*apiToken = strings.TrimSpace(string(raw))
		}
	}
	if *apiCA == "" {
		if _, err := os.Stat("/etc/axonwall/certs/ca.crt"); err == nil {
			*apiCA = "/etc/axonwall/certs/ca.crt"
		}
	}
	if *satID == "" && bootCfg.SatelliteID != "" {
		*satID = bootCfg.SatelliteID
	}
	if *token == "" && bootCfg.ZtpToken != "" {
		*token = bootCfg.ZtpToken
	}
	// Hunt S4 suspected: -token is visible in ps and axonwall.token on
	// the kernel cmdline is world-readable via /proc/cmdline. Prefer a
	// root-only token file (AXONWALL_ZTP_TOKEN_FILE, default
	// /etc/axonwall/ztp.token when present) so operators can provision
	// the fleet token without exposing it in argv/cmdline. An explicit
	// -token flag still wins for compatibility.
	if *token == "" {
		tokenFile := os.Getenv("AXONWALL_ZTP_TOKEN_FILE")
		if tokenFile == "" {
			tokenFile = "/etc/axonwall/ztp.token"
		}
		if raw, err := os.ReadFile(tokenFile); err == nil {
			if tok := strings.TrimSpace(string(raw)); tok != "" {
				*token = tok
			}
		}
	}
	if bootCfg.WatchdogSec > 0 && *watchdogTimeout == 60 {
		*watchdogTimeout = bootCfg.WatchdogSec
	}
	if *watchdogTimeout < 10 {
		*watchdogTimeout = 10
	} else if *watchdogTimeout > 3600 {
		*watchdogTimeout = 3600
	}
	if !*insecureBootstrap && bootCfg.InsecureBootstrap {
		*insecureBootstrap = true
	}

	// Fallback hardware SatelliteID derived from primary NIC MAC if not explicitly provided
	if *satID == "" {
		if primaryNIC := engine.DiscoverPrimaryNIC("/sys/class/net"); primaryNIC != "" {
			if macBytes, err := os.ReadFile(filepath.Join("/sys/class/net", primaryNIC, "address")); err == nil {
				macClean := strings.ReplaceAll(strings.TrimSpace(string(macBytes)), ":", "")
				if macClean != "" && macClean != "000000000000" {
					*satID = "edge-" + macClean
					slog.Info("Derived deterministic SatelliteID from primary NIC MAC", "id", *satID, "device", primaryNIC)
				}
			}
		}
	}

	if engine.IsPID1() || *pid1Mode {
		finalizePID1Nft(*coreURL, baselineScript, baselineApplied, pid1Deps)
	}

	slog.Info("Starting Axonwall Satellite / Edge NGFW Agent", "version", "0.34.0", "id", *satID, "pid1", engine.IsPID1() || *pid1Mode)

	if !*standaloneMode && (*satID == "" || *token == "") {
		slog.Error("Missing required ZTP parameters. Must provide -id and -token (or axonwall.id / axonwall.token on kernel cmdline).")
		if engine.IsPID1() {
			engine.HaltForever("missing ZTP parameters")
		}
		exitOrHalt(1)
	}
	if *standaloneMode && *satID == "" {
		*satID = "axonwall-standalone"
	}

	interrupt := make(chan os.Signal, 1)
	signal.Notify(interrupt, os.Interrupt, syscall.SIGTERM)

	kmsgStop := make(chan struct{})
	defer close(kmsgStop)
	flowStreamer.StartKmsgReader(kmsgStop)
	engine.StartHardwareWatchdog(kmsgStop)
	haEngine := engine.NewEdgeHAEngine("hosted", "active")
	vrrpEngine := engine.NewEdgeVrrpEngine()
	defer vrrpEngine.Stop()
	if bootCfg.Vrrp != nil && bootCfg.Vrrp.Enabled {
		if vErr := vrrpEngine.Apply(netEngine, *bootCfg.Vrrp); vErr != nil {
			slog.Warn("Boot VRRP initialization warning", "error", vErr)
		}
	}

	ukiManifest, manifestErr := engine.LoadUkiEmbeddedManifest(engine.DefaultUkiManifestPath)
	if manifestErr != nil {
		slog.Warn("Failed loading UKI embedded manifest", "error", manifestErr)
	}
	companionSup := engine.NewCompanionSupervisor(ukiManifest)
	defer companionSup.Stop()
	if cErr := companionSup.ApplyDesiredEnabled(bootCfg.EnabledCompanions, bootCfg.DisabledCompanions); cErr != nil {
		slog.Warn("Companion supervisor startup warning", "error", cErr)
	}

	certPath := "/etc/axonwall/certs/satellite.crt"
	keyPath := "/etc/axonwall/certs/satellite.key"

	// The hub connection carries the fleet ZTP token and receives
	// nftables/WireGuard commands that execute as root, so hub TLS is
	// verified in every mode by default. When the appliance CA has been
	// provisioned at /etc/axonwall/certs/ca.crt it is pinned as the root
	// pool; otherwise the system roots are used. Skipping verification
	// requires the explicit -insecure-bootstrap opt-in and is intended
	// only for first-boot provisioning on a trusted network: nothing in
	// the ZTP flow installs the client certificate automatically, so
	// the old unconditional bootstrap mode was effectively permanent.
	caCertPool, _ := x509.SystemCertPool()
	// Hunt S4-7/S2-15: a provisioned-but-invalid CA must fail closed.
	// The old code silently kept the system roots when ca.crt existed
	// but did not parse, widening hub verification to public CAs.
	if _, statErr := os.Stat("/etc/axonwall/certs/ca.crt"); statErr == nil {
		caCert, err := os.ReadFile("/etc/axonwall/certs/ca.crt")
		if err != nil || len(caCert) == 0 {
			slog.Error("Provisioned appliance CA is unreadable or empty; refusing to fall back to system roots", "path", "/etc/axonwall/certs/ca.crt", "error", err)
			exitOrHalt(1)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caCert) {
			slog.Error("Provisioned appliance CA is not valid PEM; refusing to fall back to system roots", "path", "/etc/axonwall/certs/ca.crt")
			exitOrHalt(1)
		}
		caCertPool = pool
		slog.Info("Pinning hub TLS verification to the appliance CA", "path", "/etc/axonwall/certs/ca.crt")
	} else if !os.IsNotExist(statErr) {
		slog.Error("Cannot stat provisioned appliance CA; refusing to guess trust roots", "path", "/etc/axonwall/certs/ca.crt", "error", statErr)
		exitOrHalt(1)
	}

	tlsConfig := &tls.Config{RootCAs: caCertPool}
	if _, err := os.Stat(certPath); err == nil {
		cert, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			slog.Error("Failed to load mTLS certificates", "error", err)
			exitOrHalt(1)
		}
		tlsConfig.Certificates = []tls.Certificate{cert}
		slog.Info("Running in secure mTLS mode")
	} else if *insecureBootstrap {
		tlsConfig.RootCAs = nil
		tlsConfig.InsecureSkipVerify = true // explicit operator opt-in, see flag help
		slog.Warn("Running in INSECURE ZTP bootstrap mode: hub TLS is NOT verified (-insecure-bootstrap). A network attacker can impersonate the hub, capture the ZTP token, and push arbitrary firewall/WireGuard configuration.")
	} else {
		slog.Info("Running with verified hub TLS (ZTP token auth; no client certificate provisioned)")
	}

	dialer := websocket.Dialer{
		TLSClientConfig:  tlsConfig,
		HandshakeTimeout: 10 * time.Second,
	}
	kexecEngine := engine.NewKexecEngine(tlsConfig)
	var kexecInProgress atomic.Bool

	var edgeVault *engine.EdgeVaultEngine
	if vaultDev := engine.DiscoverEdgeVaultDevice(""); vaultDev != "" {
		if ve, err := engine.OpenEdgeVault(vaultDev, true); err != nil {
			slog.Warn("Edge Vault partition detected but failed to open", "device", vaultDev, "error", err)
		} else {
			ve.SetVrrpRoleProvider(func() string {
				st, _ := vrrpEngine.Status()
				return st
			})
			edgeVault = ve
			defer func() { _ = edgeVault.Close() }()
		}
	}

	ukiAPI := engine.NewUkiAPIServer(engine.UkiAPIDeps{
		NodeID:     *satID,
		Version:    "0.27.0",
		SkuProfile: bootCfg.SkuProfile,
		Pid1Mode:   engine.IsPID1() || *pid1Mode,
		APIToken:   *apiToken,
		Net:        netEngine,
		Nft:        nftEngine,
		WG:         wgEngine,
		WiFi:       wifiEngine,
		HA:         haEngine,
		Vrrp:       vrrpEngine,
		Kexec:      kexecEngine,
		Companions: companionSup,
		Harvester:  harvesterSensor,
		Flows:      flowStreamer,
		Vault:      edgeVault,
		OnKexecExecute: func() {
			companionSup.Stop()
		},
	})
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = ukiAPI.Shutdown(ctx)
	}()
	if strings.TrimSpace(*apiListen) != "" {
		certFile := *apiCert
		keyFile := *apiKey
		if _, err := os.Stat(certFile); os.IsNotExist(err) {
			if _, sErr := os.Stat(certPath); sErr == nil {
				certFile, keyFile = certPath, keyPath
			}
		}
		if err := ukiAPI.StartTLS(*apiListen, certFile, keyFile, *apiCA, *apiAllowAny); err != nil {
			slog.Error("Failed to start inbound UKI API server", "addr", *apiListen, "error", err)
			exitOrHalt(1)
		}
	}

	if *standaloneMode {
		if strings.TrimSpace(*apiListen) == "" {
			slog.Error("Standalone mode requires -api-listen (or axonwall.api=<ip>:<port>)")
			exitOrHalt(1)
		}
		slog.Info("Running in standalone Axonwall UKI mode (Hub WebSocket disabled)", "id", *satID, "apiListen", *apiListen)
		<-interrupt
		slog.Info("Interrupt received, shutting down standalone Axonwall UKI...")
		return
	}

	u, err := url.Parse(*coreURL)
	if err != nil {
		slog.Error("Invalid core URL", "error", err)
		exitOrHalt(1)
	}
	// Audit C2: the hub URL was never scheme-validated, so a ws:// URL
	// sent the long-lived ZTP token in plaintext and let a MITM
	// impersonate the hub. Only wss:// is accepted; anything else fails
	// closed before any token is sent. (bootCfg.InsecureBootstrap can
	// only come from the kernel cmdline / -insecure-bootstrap flag —
	// cloud-init payloads can never set it, see cloudinit.go — so there
	// is no plaintext path left via a pushed hub URL.)
	if u.Scheme != "wss" || u.Host == "" || u.User != nil {
		slog.Error("Refusing non-wss hub URL", "url", u.Redacted())
		exitOrHalt(1)
	}

	headers := make(map[string][]string)
	headers["X-Axonwall-Satellite-ID"] = []string{*satID}
	headers["X-Axonwall-ZTP-Token"] = []string{*token}

	// A-M10: install the fail-closed emergency lockdown as the
	// rollback target when no baseline or confirmed ruleset exists
	// yet. In PID 1 mode the initial ruleset was already applied and
	// confirmed above, so this is a no-op there; in hub-managed mode
	// it guarantees a watchdog rollback escapes a bad first ruleset
	// instead of restoring it.
	nftEngine.SetEmergencyFallback(engine.BuildEmergencyLockdownNft(*coreURL))

	backoff := 2 * time.Second
	const maxBackoff = 60 * time.Second

	for {
		select {
		case <-interrupt:
			slog.Info("Interrupt received, shutting down satellite...")
			return
		default:
		}

		slog.Info("Connecting to Axonwall Core Hub...", "url", u.String())
		c, _, err := dialer.Dial(u.String(), headers)
		if err != nil {
			slog.Warn("Failed to connect to core hub, retrying...", "error", err, "backoff", backoff)
			select {
			case <-interrupt:
				return
			case <-time.After(backoff):
			}
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
			continue
		}

		// Connected successfully: reset backoff
		backoff = 2 * time.Second
		slog.Info("Connected to Axonwall Core Hub. Engines initialized.")

		done := make(chan struct{})
		var lastHeardUnix atomic.Int64
		lastHeardUnix.Store(time.Now().Unix())

		var writeMu sync.Mutex
		writeWS := func(messageType int, data []byte) error {
			writeMu.Lock()
			defer writeMu.Unlock()
			// A-H4: a write deadline so a send into a dead socket
			// fails instead of blocking the telemetry loop forever.
			_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
			return c.WriteMessage(messageType, data)
		}

		// A-H4: read deadlines are what turn a TCP blackhole (hub
		// crash, NAT state loss, no FIN/RST) into a read error so
		// the outer reconnect loop runs. The deadline is armed here
		// for the no-pong-at-all case and re-armed on every pong and
		// on every received message below.
		readDeadline := time.Duration(2*(*watchdogTimeout)) * time.Second
		_ = c.SetReadDeadline(time.Now().Add(readDeadline))
		// Hunt S3-18: bound hub message size. ReadMessage had no
		// limit, so a compromised/MITM hub (insecure-bootstrap)
		// could OOM the satellite with one giant frame. 16MiB is
		// far above any legitimate sync payload (nftables script
		// included).
		c.SetReadLimit(16 << 20)

		c.SetPongHandler(func(appData string) error {
			lastHeardUnix.Store(time.Now().Unix())
			_ = c.SetReadDeadline(time.Now().Add(readDeadline))
			return nil
		})

		// Last hub-command failure, for the COMMAND_ACK envelope and
		// the telemetry fallback (A-M9).
		var lastApplyErrMu sync.Mutex
		var lastApplyError string
		sendAckWithData := func(command, commandID string, err error, data any) {
			lastApplyErrMu.Lock()
			if err != nil {
				lastApplyError = err.Error()
			} else {
				lastApplyError = ""
			}
			lastApplyErrMu.Unlock()
			ack := CommandAckPayload{
				Command:     command,
				CommandID:   commandID,
				SatelliteID: *satID,
				Success:     err == nil,
				Timestamp:   time.Now().Unix(),
			}
			if err != nil {
				ack.Error = err.Error()
			}
			if data != nil {
				if rawData, dErr := json.Marshal(data); dErr == nil {
					ack.Data = rawData
				}
			}
			payloadBytes, mErr := json.Marshal(ack)
			if mErr != nil {
				return
			}
			msg := EnvelopeMessage{Type: "COMMAND_ACK", Payload: payloadBytes}
			if msgBytes, mErr := json.Marshal(msg); mErr == nil {
				if wErr := writeWS(websocket.TextMessage, msgBytes); wErr != nil {
					slog.Warn("Failed to send command ack", "command", command, "error", wErr)
				}
			}
		}
		sendAck := func(command, commandID string, err error) {
			sendAckWithData(command, commandID, err, nil)
		}

		// Watchdog routine: triggers rollback if connectivity to Core is lost
		go func() {
			ticker := time.NewTicker(5 * time.Second)
			defer ticker.Stop()

			for {
				select {
				case <-done:
					return
				case <-ticker.C:
					elapsed := time.Now().Unix() - lastHeardUnix.Load()
					if elapsed > int64(*watchdogTimeout) {
						slog.Warn("Watchdog triggered: no heartbeat from Core Hub!", "elapsedSeconds", elapsed, "timeout", *watchdogTimeout)
						if err := nftEngine.Rollback(); err != nil {
							slog.Error("Watchdog rollback error", "error", err)
						}
						// A-H4: closing the connection is what ends
						// the session. The old code only rolled back
						// and reset lastHeard, so on a half-open
						// connection the read loop never errored, the
						// reconnect loop never ran, and the satellite
						// rolled back forever while staying
						// "connected". Reset lastHeard as well so a
						// tick that races the close cannot roll back
						// a second time.
						_ = c.Close()
						lastHeardUnix.Store(time.Now().Unix())
					}
				}
			}
		}()

		// Incoming message processing loop
		go func() {
			defer close(done)
			var lastCommandSeq uint64
			for {
				_, rawMsg, err := c.ReadMessage()
				if err != nil {
					slog.Error("Disconnected from Core Hub", "error", err)
					return
				}

				lastHeardUnix.Store(time.Now().Unix())
				// A-H4: a data message proves liveness as surely as a
				// pong does, so it re-arms the read deadline too.
				_ = c.SetReadDeadline(time.Now().Add(readDeadline))

				var env EnvelopeMessage
				if err := json.Unmarshal(rawMsg, &env); err != nil {
					slog.Error("Malformed envelope received", "error", err)
					continue
				}
				if seqErr := checkMonotonicCommandSeq(&lastCommandSeq, env.Seq); seqErr != nil {
					slog.Warn("Rejected out-of-order hub command", "type", env.Type, "commandId", env.CommandID, "error", seqErr)
					sendAck(env.Type, env.CommandID, seqErr)
					continue
				}
				if revErr := checkSyncRevision(env); revErr != nil {
					slog.Warn("Rejected stale hub sync", "type", env.Type, "commandId", env.CommandID, "revision", env.Revision, "error", revErr)
					sendAck(env.Type, env.CommandID, revErr)
					continue
				}

				// A-M9: every acted-on command gets a COMMAND_ACK
				// (success or failure) so the hub stops showing
				// failed applies as pushed/synced.
				switch env.Type {
				case "SYNC_NFTABLES":
					var p NftablesSyncPayload
					if err := json.Unmarshal(env.Payload, &p); err != nil {
						slog.Error("Malformed nftables sync payload", "error", err)
						sendAck(env.Type, env.CommandID, err)
					} else if p.Script == "" {
						sendAck(env.Type, env.CommandID, errors.New("empty nftables script"))
					} else {
						slog.Info("Applying updated nftables ruleset from Core Hub...")
						if err := nftEngine.Apply(p.Script); err != nil {
							slog.Error("Failed to apply nftables script", "error", err)
							sendAck(env.Type, env.CommandID, err)
						} else {
							// A-L38: the old code discarded the
							// SetForwarding error and acked success
							// anyway, so the hub believed the
							// router was live with the new ruleset
							// while the box was not forwarding at
							// all. A forwarding failure fails the
							// command.
							if err := engine.SetForwarding("", true); err != nil {
								slog.Error("Failed to enable IP forwarding after nftables apply", "error", err)
								sendAck(env.Type, env.CommandID, fmt.Errorf("nftables ruleset applied but IP forwarding could not be enabled: %w", err))
							} else {
								// B-H1 (round 3): a full ruleset
								// Apply replaces the table and wipes
								// fleet-block set elements, so
								// re-insert the persisted TTL-bounded
								// blocks (and re-arm their timers)
								// after the new ruleset lands.
								nftEngine.RestoreFleetBlocks()
								commitSyncRevision(env.Revision)
								slog.Info("nftables ruleset applied successfully")
								sendAck(env.Type, env.CommandID, nil)
							}
						}
					}

				case "SYNC_WIREGUARD":
					var wgCfg engine.WireGuardConfig
					if err := json.Unmarshal(env.Payload, &wgCfg); err != nil {
						slog.Error("Malformed WireGuard sync payload", "error", err)
						sendAck(env.Type, env.CommandID, err)
					} else {
						slog.Info("Applying WireGuard mesh tunnel configuration...")
						if err := wgEngine.ConfigureMesh(wgCfg); err != nil {
							slog.Error("Failed to configure WireGuard mesh", "error", err)
							sendAck(env.Type, env.CommandID, err)
						} else {
							commitSyncRevision(env.Revision)
							sendAck(env.Type, env.CommandID, nil)
						}
					}

				case "SYNC_WIFI":
					var wfCfg SyncWiFiPayload
					if err := json.Unmarshal(env.Payload, &wfCfg); err != nil {
						slog.Error("Malformed Wi-Fi sync payload", "error", err)
						sendAck(env.Type, env.CommandID, err)
					} else {
						slog.Info("Applying Wi-Fi radio configurations...")
						var errs []error
						for _, c := range wfCfg.Configs {
							if err := wifiEngine.Configure(c); err != nil {
								slog.Error("Failed to configure Wi-Fi radio", "radio", c.Radio, "error", err)
								errs = append(errs, err)
							} else {
								slog.Info("Wi-Fi configured successfully", "radio", c.Radio, "ssid", c.SSID)
							}
						}
						joined := errors.Join(errs...)
						if joined == nil {
							commitSyncRevision(env.Revision)
						}
						sendAck(env.Type, env.CommandID, joined)
					}

				case "SYNC_INTERFACES":
					var ifPayload SyncInterfacesPayload
					if err := json.Unmarshal(env.Payload, &ifPayload); err != nil {
						slog.Error("Malformed interfaces sync payload", "error", err)
						sendAck(env.Type, env.CommandID, err)
					} else {
						slog.Info("Applying edge network interface configurations...", "count", len(ifPayload.Interfaces), "haRole", haEngine.Role())
						var errs []error
						for _, iface := range ifPayload.Interfaces {
							if err := haEngine.ApplySyncedInterface(netEngine, iface); err != nil {
								slog.Error("Failed to configure edge interface", "device", iface.Device, "error", err)
								errs = append(errs, err)
							}
						}
						joined := errors.Join(errs...)
						if joined == nil {
							commitSyncRevision(env.Revision)
						}
						sendAck(env.Type, env.CommandID, joined)
					}

				case "SYNC_ROUTES":
					var rtPayload SyncRoutesPayload
					if err := json.Unmarshal(env.Payload, &rtPayload); err != nil {
						slog.Error("Malformed routes sync payload", "error", err)
						sendAck(env.Type, env.CommandID, err)
					} else {
						slog.Info("Applying edge kernel routes...", "count", len(rtPayload.Routes), "deleteCount", len(rtPayload.RoutesToDelete))
						var errs []error
						for _, rt := range rtPayload.Routes {
							if err := netEngine.AddRoute(rt); err != nil {
								slog.Error("Failed to add edge route", "destination", rt.Destination, "error", err)
								errs = append(errs, err)
							}
						}
						// B2-M7: routes removed from DesiredState.
						for _, rt := range rtPayload.RoutesToDelete {
							if err := netEngine.RemoveRoute(rt); err != nil {
								slog.Error("Failed to delete edge route", "destination", rt.Destination, "error", err)
								errs = append(errs, err)
							}
						}
						joined := errors.Join(errs...)
						if joined == nil {
							commitSyncRevision(env.Revision)
						}
						sendAck(env.Type, env.CommandID, joined)
					}

				case "CONFIRM_CONFIG", "CONFIRM_NFTABLES":
					nftEngine.Confirm()
					slog.Info("Confirmed active nftables ruleset as last-known-good")
					sendAck(env.Type, env.CommandID, nil)

				case "SYNC_HEADSCALE":
					var hsCfg HeadscaleSyncPayload
					if err := json.Unmarshal(env.Payload, &hsCfg); err != nil {
						slog.Error("Malformed Headscale sync payload", "error", err)
						sendAck(env.Type, env.CommandID, err)
					} else if strings.TrimSpace(hsCfg.AuthKey) == "" {
						sendAck(env.Type, env.CommandID, errors.New("missing Headscale authKey"))
					} else {
						hsURL := strings.TrimSpace(hsCfg.ServerURL)
						hsKey := strings.TrimSpace(hsCfg.AuthKey)
						parsedHS, urlErr := url.Parse(hsURL)
						// Audit C10: a Headscale login server must be https://.
						// http:// used to pass, sending the auth key in plaintext.
						if urlErr != nil || parsedHS.Scheme != "https" || parsedHS.Host == "" ||
							strings.HasPrefix(hsURL, "-") || strings.ContainsAny(hsURL, " \t\r\n") ||
							strings.HasPrefix(hsKey, "-") || strings.ContainsAny(hsKey, " \t\r\n") {
							slog.Error("Rejected invalid Headscale serverUrl or authKey")
							sendAck(env.Type, env.CommandID, errors.New("invalid Headscale serverUrl or authKey"))
							continue
						}
						slog.Info("Enrolling in Headscale mesh via tailscaled...", "serverUrl", hsURL)
						// A-M42 (round 2): this exec used to run
						// unbounded inline in the websocket read
						// loop — the only goroutine that reads hub
						// messages or processes pongs — so a hung
						// tailscale invocation wedged all command
						// processing and the reconnect loop. Bound
						// it to 30s; on timeout the command is
						// killed and the failure is acked to the hub
						// instead of stalling the session.
						hsCtx, hsCancel := context.WithTimeout(context.Background(), 30*time.Second)
						out, err := runTailscaleUp(hsCtx, hsURL, hsKey)
						hsCancel()
						if err != nil {
							slog.Error("Failed to join Headscale mesh", "error", err, "output", string(out))
							sendAck(env.Type, env.CommandID, err)
						} else {
							slog.Info("Successfully joined Headscale mesh!")
							sendAck(env.Type, env.CommandID, nil)
						}
					}

				case "BLOCK_TARGET":
					var bp BlockTargetPayload
					if err := json.Unmarshal(env.Payload, &bp); err != nil {
						slog.Error("Malformed block target payload", "error", err)
						sendAck(env.Type, env.CommandID, err)
					} else if bp.Target == "" {
						sendAck(env.Type, env.CommandID, errors.New("empty block target"))
					} else {
						slog.Info("Received AI Copilot block request...", "target", bp.Target, "ttlSeconds", bp.TtlSeconds)
						if err := nftEngine.BlockTarget(bp.Target, bp.IsMac, bp.TtlSeconds); err != nil {
							slog.Error("Failed to apply micro-segmentation block", "error", err)
							sendAck(env.Type, env.CommandID, err)
						} else {
							commitSyncRevision(env.Revision)
							sendAck(env.Type, env.CommandID, nil)
						}
					}

				case "UNBLOCK_TARGET":
					// B-H1 (round 3): the unblock half of
					// BLOCK_TARGET. The hub sends it when a blackhole
					// lease is reverted or all leases are flushed
					// (or an operator calls /fleet/unblock), so a
					// block whose hub lease is gone does not live on
					// in the fleet forever.
					var bp BlockTargetPayload
					if err := json.Unmarshal(env.Payload, &bp); err != nil {
						slog.Error("Malformed unblock target payload", "error", err)
						sendAck(env.Type, env.CommandID, err)
					} else if bp.Target == "" {
						sendAck(env.Type, env.CommandID, errors.New("empty unblock target"))
					} else {
						slog.Info("Received AI Copilot unblock request...", "target", bp.Target)
						if err := nftEngine.UnblockTarget(bp.Target, bp.IsMac); err != nil {
							slog.Error("Failed to remove micro-segmentation block", "error", err)
							sendAck(env.Type, env.CommandID, err)
						} else {
							commitSyncRevision(env.Revision)
							sendAck(env.Type, env.CommandID, nil)
						}
					}

				case "PROMOTE":
					var hp engine.EdgeHATransitionPayload
					if err := json.Unmarshal(env.Payload, &hp); err != nil {
						slog.Error("Malformed promote payload", "error", err)
						sendAck(env.Type, env.CommandID, err)
					} else if err := haEngine.Promote(netEngine, hp); err != nil {
						slog.Error("Failed to promote Edge NGFW to active", "error", err)
						sendAck(env.Type, env.CommandID, err)
					} else {
						sendAck(env.Type, env.CommandID, nil)
					}

				case "DEMOTE":
					var hp engine.EdgeHATransitionPayload
					if err := json.Unmarshal(env.Payload, &hp); err != nil {
						slog.Error("Malformed demote payload", "error", err)
						sendAck(env.Type, env.CommandID, err)
					} else if err := haEngine.Demote(netEngine, hp); err != nil {
						slog.Error("Failed to demote Edge NGFW to standby", "error", err)
						sendAck(env.Type, env.CommandID, err)
					} else {
						sendAck(env.Type, env.CommandID, nil)
					}

				case "SYNC_VRRP":
					var vp engine.EdgeVrrpSpec
					if err := json.Unmarshal(env.Payload, &vp); err != nil {
						slog.Error("Malformed VRRP sync payload", "error", err)
						sendAck(env.Type, env.CommandID, err)
					} else if err := vrrpEngine.Apply(netEngine, vp); err != nil {
						slog.Error("Failed to apply VRRP configuration", "error", err)
						sendAck(env.Type, env.CommandID, err)
					} else {
						sendAck(env.Type, env.CommandID, nil)
					}

				case "KEXEC_UPDATE":
					var kp engine.KexecUpdatePayload
					if err := json.Unmarshal(env.Payload, &kp); err != nil {
						slog.Error("Malformed KEXEC_UPDATE payload", "error", err)
						sendAck(env.Type, env.CommandID, err)
					} else if !kexecInProgress.CompareAndSwap(false, true) {
						sendAck(env.Type, env.CommandID, errors.New("kexec update already in progress"))
					} else {
						go func(payload engine.KexecUpdatePayload, cmdID string) {
							defer kexecInProgress.Store(false)
							kctx, kcancel := context.WithTimeout(context.Background(), 120*time.Second)
							defer kcancel()
							resolvedCmdline, err := kexecEngine.StageUpdate(kctx, payload)
							if err != nil {
								slog.Error("KEXEC_UPDATE staging failed", "error", err)
								sendAck("KEXEC_UPDATE", cmdID, err)
								return
							}
							if payload.DryRun {
								slog.Info("KEXEC_UPDATE dry-run passed", "cmdline", resolvedCmdline)
								sendAck("KEXEC_UPDATE", cmdID, nil)
								return
							}
							slog.Info("KEXEC_UPDATE staged signed kernel; executing kexec jump", "cmdline", resolvedCmdline)
							sendAck("KEXEC_UPDATE", cmdID, nil)
							companionSup.Stop()
							_ = writeWS(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, "kexec rebooting"))
							time.Sleep(250 * time.Millisecond)
							if err := kexecEngine.ExecuteKexec(); err != nil {
								slog.Error("ExecuteKexec failed; unloading staged image", "error", err)
								_ = kexecEngine.Unload()
							}
						}(kp, env.CommandID)
					}

				case "DIAGNOSE_EDGE":
					var dp struct {
						WanDevice string `json:"wanDevice,omitempty"`
						LanDevice string `json:"lanDevice,omitempty"`
					}
					if len(env.Payload) > 0 {
						_ = json.Unmarshal(env.Payload, &dp)
					}
					diag := engine.CollectEdgeDiagnostics(nftEngine, haEngine, dp.WanDevice, dp.LanDevice)
					hStatus := harvesterSensor.Status()
					diag.HarvesterSupported = hStatus.Supported
					diag.HarvesterActive = hStatus.Active
					diag.HarvesterError = hStatus.Error
					diag.HarvesterEventsShipped = hStatus.EventsShipped
					diag.HarvesterEventsDropped = hStatus.EventsDropped
					sendAckWithData("DIAGNOSE_EDGE", env.CommandID, nil, diag)

				case "SYNC_HARVESTER_CONFIG":
					var hc engine.HarvesterConfig
					if len(env.Payload) > 0 {
						if err := json.Unmarshal(env.Payload, &hc); err != nil {
							sendAckWithData("SYNC_HARVESTER_CONFIG", env.CommandID, err, harvesterSensor.Status())
							continue
						}
					}
					hErr := harvesterSensor.ApplyConfig(hc)
					sendAckWithData("SYNC_HARVESTER_CONFIG", env.CommandID, hErr, harvesterSensor.Status())

				case "REPAIR_EDGE":
					var rp engine.EdgeRepairPayload
					if len(env.Payload) > 0 {
						if err := json.Unmarshal(env.Payload, &rp); err != nil {
							slog.Error("Malformed REPAIR_EDGE payload", "error", err)
							sendAck("REPAIR_EDGE", env.CommandID, err)
							continue
						}
					}
					diag, repairErr := engine.RepairEdgeSubordinate(netEngine, nftEngine, haEngine, rp)
					if repairErr != nil {
						slog.Error("Subordinate UKI self-repair completed with errors", "error", repairErr)
					} else {
						slog.Info("Subordinate UKI self-repair succeeded", "healthy", diag.Healthy)
					}
					sendAckWithData("REPAIR_EDGE", env.CommandID, repairErr, diag)

				case "COMMIT_UKI_SLOT":
					res, commitErr := engine.CommitPendingUKISlotOnESP()
					if commitErr != nil {
						slog.Error("COMMIT_UKI_SLOT failed", "error", commitErr)
					}
					sendAckWithData("COMMIT_UKI_SLOT", env.CommandID, commitErr, res)

				case "SYNC_COMPANIONS":
					var cp struct {
						Enable  []string `json:"enable,omitempty"`
						Disable []string `json:"disable,omitempty"`
					}
					if err := json.Unmarshal(env.Payload, &cp); err != nil {
						sendAck(env.Type, env.CommandID, err)
					} else {
						cErr := companionSup.ApplyDesiredEnabled(cp.Enable, cp.Disable)
						sendAck(env.Type, env.CommandID, cErr)
					}

				case "UKI_API_REQUEST":
					var req engine.UkiTunnelRequest
					if err := json.Unmarshal(env.Payload, &req); err != nil {
						sendAck(env.Type, env.CommandID, err)
					} else {
						func() {
							defer func() {
								if r := recover(); r != nil {
									slog.Error("Recovered panic in UKI_API_REQUEST handler", "panic", r)
									sendAck(env.Type, env.CommandID, fmt.Errorf("internal UKI API panic: %v", r))
								}
							}()
							resp := ukiAPI.DispatchTunnelRequest(req)
							sendAckWithData(env.Type, env.CommandID, nil, resp)
						}()
					}

				case "PING":
					// Heartbeat ack from Hub
					lastHeardUnix.Store(time.Now().Unix())

				default:
					slog.Debug("Unhandled message type", "type", env.Type)
				}
			}
		}()

		// Telemetry & Keepalive loop
		telemetryTicker := time.NewTicker(15 * time.Second)

		sessionActive := true
		for sessionActive {
			select {
			case <-done:
				slog.Warn("Core connection closed. Entering autonomous edge mode and scheduling reconnect...")
				sessionActive = false

			case <-telemetryTicker.C:
				// 1. Send Ping
				_ = writeWS(websocket.PingMessage, []byte{})

				// 2. Gather kernel telemetry and push to Core
				metrics := engine.CollectMetrics()
				if plugins := companionSup.EmbeddedPlugins(); len(plugins) > 0 {
					metrics.EmbeddedPlugins = plugins
				}
				if running := companionSup.RunningCount(); running > 0 {
					metrics.RunningCompanions = running
				}
				vState, vMaster := vrrpEngine.Status()
				if vState != "" && vState != "DISABLED" {
					metrics.VrrpState = vState
					metrics.VrrpMasterIP = vMaster
				}
				lastApplyErrMu.Lock()
				lastErr := lastApplyError
				lastApplyErrMu.Unlock()
				hStatus := harvesterSensor.Status()
				var caps []string
				if hStatus.Supported {
					caps = append(caps, "threat-harvester")
				}
				report := TelemetryReportPayload{
					SatelliteID:            *satID,
					Metrics:                metrics,
					LastApplyError:         lastErr,
					HeadscaleEnrolled:      headscaleEnrolledStatus(),
					Capabilities:           caps,
					HarvesterSupported:     hStatus.Supported,
					HarvesterActive:        hStatus.Active,
					HarvesterError:         hStatus.Error,
					HarvesterEventsShipped: hStatus.EventsShipped,
					HarvesterEventsDropped: hStatus.EventsDropped,
				}

				payloadBytes, err := json.Marshal(report)
				if err == nil {
					msg := EnvelopeMessage{
						Type:    "TELEMETRY_REPORT",
						Payload: payloadBytes,
					}
					if msgBytes, err := json.Marshal(msg); err == nil {
						_ = writeWS(websocket.TextMessage, msgBytes)
					}
				}

				// 3. Stream stateless conntrack flows & firewall logs to Core Hub (zero local storage)
				flowBatch := flowStreamer.DrainBatch(*satID, 50)
				if len(flowBatch.Flows) > 0 || len(flowBatch.FirewallLogs) > 0 {
					if batchBytes, err := json.Marshal(flowBatch); err == nil {
						flowMsg := EnvelopeMessage{
							Type:    "EDGE_FLOW_BATCH",
							Payload: batchBytes,
						}
						if msgBytes, err := json.Marshal(flowMsg); err == nil {
							_ = writeWS(websocket.TextMessage, msgBytes)
						}
					}
				}

				// 4. Stream bounded opt-in UKI Threat Harvester batches over mTLS (zero local storage)
				if harvesterSensor.Supported() {
					harvesterBatch := harvesterSensor.DrainBatch(*satID, 256)
					if len(harvesterBatch.Events) > 0 {
						if hBytes, err := json.Marshal(harvesterBatch); err == nil {
							hMsg := EnvelopeMessage{
								Type:    "HARVESTER_EVENTS",
								Payload: hBytes,
							}
							if msgBytes, err := json.Marshal(hMsg); err == nil {
								_ = writeWS(websocket.TextMessage, msgBytes)
							}
						}
					}
				}

			case <-interrupt:
				slog.Info("Interrupt received, cleanly disconnecting satellite...")
				_ = writeWS(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, "agent stopping"))
				select {
				case <-done:
				case <-time.After(time.Second):
				}
				_ = c.Close()
				telemetryTicker.Stop()
				return
			}
		}

		telemetryTicker.Stop()
		_ = c.Close()
		select {
		case <-interrupt:
			return
		case <-time.After(3 * time.Second):
		}
	}
}

type pid1BootstrapDeps struct {
	applyNft           func(script string) error
	confirmNft         func()
	restoreFleet       func()
	setForwarding      func(enabled bool) error
	discoverPrimaryNIC func() string
	configureInterface func(engine.EdgeInterfaceSpec) error
	addRoute           func(engine.EdgeRouteSpec) error
	fetchIMDS          func(context.Context, string) (engine.CloudInitPayload, bool)
	mergeCloudInit     func(*engine.EdgeBootConfig, engine.CloudInitPayload, string) error
	setHostname        func([]byte) error
	nftConfPath        string
	rootDir            string
}

func defaultPID1BootstrapDeps(netEngine *engine.EdgeNetworkEngine, nftEngine *engine.NftablesEngine) pid1BootstrapDeps {
	return pid1BootstrapDeps{
		applyNft:           nftEngine.Apply,
		confirmNft:         nftEngine.Confirm,
		restoreFleet:       nftEngine.RestoreFleetBlocks,
		setForwarding:      func(enabled bool) error { return engine.SetForwarding("", enabled) },
		discoverPrimaryNIC: func() string { return engine.DiscoverPrimaryNIC("/sys/class/net") },
		configureInterface: netEngine.ConfigureInterface,
		addRoute:           netEngine.AddRoute,
		fetchIMDS:          engine.FetchIMDSCloudInit,
		mergeCloudInit:     engine.MergeCloudInitIntoBootConfig,
		setHostname:        syscall.Sethostname,
		nftConfPath:        "/etc/nftables.conf",
		rootDir:            "/",
	}
}

func selectInitialNftScript(hubURL, nftConfPath string) (string, bool) {
	if nftConfPath != "" {
		if ciNftBytes, err := os.ReadFile(nftConfPath); err == nil && hasNonCommentForwardChain(string(ciNftBytes)) {
			return string(ciNftBytes), true
		}
	}
	return engine.BuildEmergencyLockdownNft(hubURL), false
}

func shouldProbeIMDS(bootCfg engine.EdgeBootConfig, flagCoreURL, flagToken string) bool {
	probeCfg := bootCfg
	if probeCfg.HubURL == "" && flagCoreURL != defaultCoreURL {
		probeCfg.HubURL = flagCoreURL
	}
	if probeCfg.ZtpToken == "" && flagToken != "" {
		probeCfg.ZtpToken = flagToken
	}
	return engine.ShouldProbeIMDS(probeCfg)
}

func applyPID1BaselineNft(hubURL string, deps pid1BootstrapDeps) (string, bool) {
	baselineScript, fromConf := selectInitialNftScript(hubURL, deps.nftConfPath)
	if fromConf {
		slog.Info("Loading pre-existing baseline router nftables ruleset before WAN/IMDS bootstrap", "path", deps.nftConfPath)
	} else {
		slog.Info("Loading fail-closed emergency lockdown nftables ruleset before WAN/IMDS bootstrap")
	}
	if err := deps.applyNft(baselineScript); err != nil {
		slog.Error("Baseline nftables ruleset failed before WAN/IMDS bootstrap; keeping IP forwarding disabled", "error", err)
		_ = deps.setForwarding(false)
		return baselineScript, false
	}
	deps.confirmNft()
	deps.restoreFleet()
	// Keep forwarding disabled until interface/route/boot setup completes.
	_ = deps.setForwarding(false)
	return baselineScript, true
}

func bootstrapPID1InterfacesAndIMDS(bootCfg *engine.EdgeBootConfig, flagCoreURL, flagToken string, deps pid1BootstrapDeps) {
	if bootCfg == nil {
		return
	}

	// If neither /proc/cmdline nor local Cloud-Init cidata specified interfaces,
	// automatically discover the primary NIC (e.g. eth0) and acquire a DHCPv4 lease
	// so the appliance can reach Cloud IMDS (169.254.169.254) and the Axonwall Hub.
	if len(bootCfg.Interfaces) == 0 {
		if primaryNIC := deps.discoverPrimaryNIC(); primaryNIC != "" {
			slog.Info("No static boot interfaces specified; auto-configuring primary NIC via DHCPv4", "device", primaryNIC)
			bootCfg.Interfaces = append(bootCfg.Interfaces, engine.EdgeInterfaceSpec{
				Name:    "wan",
				Device:  primaryNIC,
				Address: "dhcp",
				MTU:     1500,
				Enabled: true,
			})
		}
	}

	for _, iface := range bootCfg.Interfaces {
		if err := deps.configureInterface(iface); err != nil {
			slog.Warn("Boot interface config warning", "device", iface.Device, "error", err)
		}
	}
	for _, rt := range bootCfg.Routes {
		if err := deps.addRoute(rt); err != nil {
			slog.Warn("Boot route config warning", "destination", rt.Destination, "error", err)
		}
	}

	if shouldProbeIMDS(*bootCfg, flagCoreURL, flagToken) {
		imdsCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if imdsPayload, ok := deps.fetchIMDS(imdsCtx, "http://169.254.169.254"); ok {
			if bootCfg.CloudInitSource == "" {
				bootCfg.CloudInitSource = imdsPayload.Datasource
			}
			if err := deps.mergeCloudInit(bootCfg, imdsPayload, deps.rootDir); err != nil {
				slog.Warn("Cloud-Init IMDS merge warning", "source", imdsPayload.Datasource, "error", err)
			} else {
				slog.Info("Applied autonomous Cloud-Init IMDS configuration", "source", imdsPayload.Datasource, "id", bootCfg.SatelliteID, "hostname", bootCfg.Hostname)
				if bootCfg.Hostname != "" {
					_ = deps.setHostname([]byte(bootCfg.Hostname))
				} else if bootCfg.SatelliteID != "" {
					_ = deps.setHostname([]byte(bootCfg.SatelliteID))
				}
				for _, iface := range bootCfg.Interfaces {
					_ = deps.configureInterface(iface)
				}
				for _, rt := range bootCfg.Routes {
					_ = deps.addRoute(rt)
				}
			}
		}
		cancel()
	}
}

func finalizePID1Nft(hubURL, baselineScript string, baselineApplied bool, deps pid1BootstrapDeps) {
	finalScript, fromConf := selectInitialNftScript(hubURL, deps.nftConfPath)
	if !baselineApplied || finalScript != baselineScript {
		if fromConf {
			slog.Info("Loading Cloud-Init baseline router nftables ruleset from /etc/nftables.conf")
		}
		if err := deps.applyNft(finalScript); err != nil {
			slog.Error("Initial nftables ruleset failed; keeping IP forwarding disabled", "error", err)
			_ = deps.setForwarding(false)
			return
		}
		deps.confirmNft()
		// B-H1 (round 3): a full ruleset Apply replaces the table, so re-insert
		// any persisted TTL-bounded blocks after every Apply.
		deps.restoreFleet()
	}
	if err := deps.setForwarding(true); err != nil {
		slog.Warn("Failed to enable IP forwarding", "error", err)
	}
}

// runTailscaleUp enrolls the node in Headscale using an ephemeral 0600 temp file
// for the auth key so the secret is never exposed in /proc/<pid>/cmdline.
func runTailscaleUp(ctx context.Context, serverURL, authKey string) ([]byte, error) {
	tmpFile, err := os.CreateTemp("", "axonwall-tailscale-authkey-*")
	if err != nil {
		return nil, fmt.Errorf("create tailscale authkey temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)

	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		return nil, fmt.Errorf("chmod tailscale authkey temp file: %w", err)
	}
	if _, err := tmpFile.WriteString(authKey); err != nil {
		_ = tmpFile.Close()
		return nil, fmt.Errorf("write tailscale authkey temp file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return nil, fmt.Errorf("close tailscale authkey temp file: %w", err)
	}

	cmd := exec.CommandContext(ctx, "tailscale", "up", "--login-server="+serverURL, "--authkey=file:"+tmpPath, "--reset")
	return cmd.CombinedOutput()
}

func hasNonCommentForwardChain(nftContent string) bool {
	for _, rawLine := range strings.Split(nftContent, "\n") {
		if idx := strings.IndexByte(rawLine, '#'); idx >= 0 {
			rawLine = rawLine[:idx]
		}
		if strings.Contains(rawLine, "chain forward") {
			return true
		}
	}
	return false
}
