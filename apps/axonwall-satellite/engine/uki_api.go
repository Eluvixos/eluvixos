package engine

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	ukiAPIMaxBodyBytes = 1 << 20 // 1 MiB
	ukiAuthErrMsg      = "Unauthorized: valid mTLS client certificate or API bearer token required"
)

type trustedTunnelCtxKey struct{}

// UkiAPIDeps supplies the pure-Go engines exposed by the Axonwall UKI API.
type UkiAPIDeps struct {
	NodeID            string
	Version           string
	SkuProfile        string
	Pid1Mode          bool
	APIToken          string
	AllowedClientCNs  []string
	RequireClientCert bool
	APIListenPort     int
	Net               *EdgeNetworkEngine
	Nft               *NftablesEngine
	WG                *WireGuardEngine
	WiFi              *WiFiEngine
	HA                *EdgeHAEngine
	Vrrp              *EdgeVrrpEngine
	Kexec             *KexecEngine
	Companions        *CompanionSupervisor
	Harvester         HarvesterSensor
	Flows             *EdgeFlowStreamer
	Vault             *EdgeVaultEngine
	OnKexecExecute    func()
}

// UkiTunnelRequest represents an API call tunneled over the mTLS Hub WebSocket.
type UkiTunnelRequest struct {
	Method  string            `json:"method"`
	Path    string            `json:"path"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    json.RawMessage   `json:"body,omitempty"`
}

// UkiTunnelResponse carries the HTTP response returned across the Hub WebSocket tunnel.
type UkiTunnelResponse struct {
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    json.RawMessage   `json:"body,omitempty"`
}

// UkiAPIServer serves the standalone Axonwall UKI API over TLS 1.3 and in-memory Hub tunneling.
type UkiAPIServer struct {
	deps            UkiAPIDeps
	handler         http.Handler
	mu              sync.Mutex
	activeConfig    *UkiDesiredConfig
	confirmTimer    *time.Timer
	confirmDeadline time.Time
	kexecBusy       atomic.Bool
	httpServer      *http.Server
}

// ValidateAPIListenAddr refuses wildcard bindings unless allowAny is explicitly enabled.
func ValidateAPIListenAddr(addr string, allowAny bool) (string, int, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return "", 0, fmt.Errorf("invalid api-listen address %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("invalid api-listen port %q", portStr)
	}
	if !allowAny {
		if host == "" || host == "0.0.0.0" || host == "::" {
			return "", 0, fmt.Errorf("refusing wildcard api-listen %q without -api-allow-any (bind a LAN/mgmt IP)", addr)
		}
	}
	return host, port, nil
}

// NewUkiAPIServer constructs a UkiAPIServer with auth middleware and all /api/v1/* handlers.
func NewUkiAPIServer(deps UkiAPIDeps) *UkiAPIServer {
	s := &UkiAPIServer{deps: deps}
	mux := http.NewServeMux()
	mux.HandleFunc("/openapi.json", s.handleOpenAPI)
	mux.HandleFunc("/api/v1/openapi.json", s.handleOpenAPI)
	mux.HandleFunc("/api/v1/status", s.handleStatus)
	mux.HandleFunc("/api/v1/manifest", s.handleManifest)
	mux.HandleFunc("/api/v1/config", s.handleConfig)
	mux.HandleFunc("/api/v1/config/compile", s.handleConfigCompile)
	mux.HandleFunc("/api/v1/config/confirm", s.handleConfigConfirm)
	mux.HandleFunc("/api/v1/config/rollback", s.handleConfigRollback)
	mux.HandleFunc("/api/v1/nftables", s.handleNftables)
	mux.HandleFunc("/api/v1/firewall/block", s.handleFirewallBlock)
	mux.HandleFunc("/api/v1/firewall/unblock", s.handleFirewallUnblock)
	mux.HandleFunc("/api/v1/interfaces", s.handleInterfaces)
	mux.HandleFunc("/api/v1/routes", s.handleRoutes)
	mux.HandleFunc("/api/v1/wireguard", s.handleWireGuard)
	mux.HandleFunc("/api/v1/vrrp", s.handleVrrp)
	mux.HandleFunc("/api/v1/ha/promote", s.handleHAPromote)
	mux.HandleFunc("/api/v1/ha/demote", s.handleHADemote)
	mux.HandleFunc("/api/v1/companions", s.handleCompanions)
	mux.HandleFunc("/api/v1/harvester", s.handleHarvester)
	mux.HandleFunc("/api/v1/harvester/drain", s.handleHarvesterDrain)
	mux.HandleFunc("/api/v1/diagnostics", s.handleDiagnostics)
	mux.HandleFunc("/api/v1/repair", s.handleRepair)
	mux.HandleFunc("/api/v1/kexec", s.handleKexec)
	mux.HandleFunc("/api/v1/slot/commit", s.handleSlotCommit)
	mux.HandleFunc("/api/v1/flows", s.handleFlows)
	s.registerVaultRoutes(mux)
	s.handler = s.authMiddleware(mux)
	return s
}

// Handler returns the authenticated HTTP handler (useful for unit tests and custom listeners).
func (s *UkiAPIServer) Handler() http.Handler { return s.handler }

func (s *UkiAPIServer) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Context().Value(trustedTunnelCtxKey{}) == true {
			next.ServeHTTP(w, r)
			return
		}
		if s.isRequestAuthorized(r) {
			next.ServeHTTP(w, r)
			return
		}
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": ukiAuthErrMsg})
	})
}

func (s *UkiAPIServer) isAllowedClientCert(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	if len(s.deps.AllowedClientCNs) == 0 {
		// Default deny sibling satellite certs signed by the shared fleet CA unless CN matches hub identity.
		cn := strings.ToLower(strings.TrimSpace(cert.Subject.CommonName))
		if cn == "axonwall-hub" || cn == "eluvix-hub" || strings.HasPrefix(cn, "hub-") {
			return true
		}
		for _, uri := range cert.URIs {
			if strings.EqualFold(uri.String(), "urn:axonwall:hub") || strings.EqualFold(uri.String(), "urn:eluvix:hub") {
				return true
			}
		}
		return false
	}
	cn := strings.TrimSpace(cert.Subject.CommonName)
	for _, allowed := range s.deps.AllowedClientCNs {
		a := strings.TrimSpace(allowed)
		if a != "" && strings.EqualFold(cn, a) {
			return true
		}
	}
	return false
}

func (s *UkiAPIServer) isRequestAuthorized(r *http.Request) bool {
	if r.TLS != nil && len(r.TLS.VerifiedChains) > 0 && s.isAllowedClientCert(r.TLS.VerifiedChains[0][0]) {
		return true
	}
	expected := strings.TrimSpace(s.deps.APIToken)
	if expected == "" || s.deps.RequireClientCert {
		return false
	}
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(authz, "Bearer ") {
		return false
	}
	presented := strings.TrimSpace(strings.TrimPrefix(authz, "Bearer "))
	if len(presented) != len(expected) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(presented), []byte(expected)) == 1
}

// StartTLS starts the inbound TLS 1.3 HTTPS server on addr.
func (s *UkiAPIServer) StartTLS(addr, certPath, keyPath, caPath string, allowAny bool) error {
	_, port, err := ValidateAPIListenAddr(addr, allowAny)
	if err != nil {
		return err
	}
	if s.deps.APIListenPort == 0 {
		s.deps.APIListenPort = port
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return fmt.Errorf("load API TLS keypair: %w", err)
	}
	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}
	if strings.TrimSpace(caPath) != "" {
		caPEM, err := os.ReadFile(caPath)
		if err != nil {
			return fmt.Errorf("read API client CA %s: %w", caPath, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return fmt.Errorf("invalid API client CA PEM %s", caPath)
		}
		tlsCfg.ClientCAs = pool
		if s.deps.RequireClientCert || strings.TrimSpace(s.deps.APIToken) == "" {
			tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
		} else {
			tlsCfg.ClientAuth = tls.VerifyClientCertIfGiven
		}
	} else if strings.TrimSpace(s.deps.APIToken) == "" {
		return errors.New("refusing to start UKI API without client CA (-api-ca) or bearer token (-api-token)")
	}
	ln, err := tls.Listen("tcp", addr, tlsCfg)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: s.handler, ReadHeaderTimeout: 10 * time.Second}
	s.mu.Lock()
	s.httpServer = srv
	s.mu.Unlock()
	slog.Info("Axonwall UKI API listening", "addr", addr, "clientAuth", tlsCfg.ClientAuth.String())
	go func() {
		if serveErr := srv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			slog.Error("Axonwall UKI API server error", "error", serveErr)
		}
	}()
	return nil
}

// Shutdown gracefully stops the inbound HTTPS server and cancels any confirm timer.
func (s *UkiAPIServer) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	if s.confirmTimer != nil {
		s.confirmTimer.Stop()
		s.confirmTimer = nil
	}
	srv := s.httpServer
	s.mu.Unlock()
	if srv == nil {
		return nil
	}
	return srv.Shutdown(ctx)
}

// DispatchTunnelRequest routes an already mTLS-authenticated Hub WebSocket request in-memory.
func (s *UkiAPIServer) DispatchTunnelRequest(req UkiTunnelRequest) UkiTunnelResponse {
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodGet
	}
	switch method {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete:
	default:
		return UkiTunnelResponse{Status: http.StatusBadRequest, Body: json.RawMessage(`{"error":"invalid UKI API method"}`)}
	}
	target := strings.TrimSpace(req.Path)
	if strings.ContainsAny(target, " \t\r\n\x00\\#") || strings.Contains(target, "..") {
		return UkiTunnelResponse{Status: http.StatusBadRequest, Body: json.RawMessage(`{"error":"invalid UKI API path"}`)}
	}
	lowerTarget := strings.ToLower(target)
	if strings.Contains(lowerTarget, "%2e") || strings.Contains(lowerTarget, "%2f") || strings.Contains(lowerTarget, "%5c") {
		return UkiTunnelResponse{Status: http.StatusBadRequest, Body: json.RawMessage(`{"error":"invalid UKI API path"}`)}
	}
	parsedTarget, err := url.ParseRequestURI(target)
	if err != nil || parsedTarget.Scheme != "" || parsedTarget.Host != "" ||
		(parsedTarget.Path != "/openapi.json" && !strings.HasPrefix(parsedTarget.Path, "/api/v1/")) {
		return UkiTunnelResponse{Status: http.StatusBadRequest, Body: json.RawMessage(`{"error":"invalid UKI API path"}`)}
	}
	var bodyReader io.Reader
	if len(req.Body) > 0 {
		bodyReader = bytes.NewReader(req.Body)
	}
	httpReq, err := http.NewRequest(method, target, bodyReader)
	if err != nil {
		return UkiTunnelResponse{Status: http.StatusBadRequest, Body: json.RawMessage(`{"error":"invalid UKI API request"}`)}
	}
	httpReq.RequestURI = target
	httpReq = httpReq.WithContext(context.WithValue(httpReq.Context(), trustedTunnelCtxKey{}, true))
	httpReq.Header.Set("Content-Type", "application/json")
	for k, v := range req.Headers {
		if strings.EqualFold(k, "Content-Type") {
			httpReq.Header.Set(k, v)
		}
	}
	rec := httptest.NewRecorder()
	s.handler.ServeHTTP(rec, httpReq)
	respBytes := bytes.TrimSpace(rec.Body.Bytes())
	var rawBody json.RawMessage
	if json.Valid(respBytes) {
		rawBody = append(json.RawMessage(nil), respBytes...)
	} else if len(respBytes) > 0 {
		encoded, _ := json.Marshal(string(respBytes))
		rawBody = encoded
	}
	return UkiTunnelResponse{
		Status:  rec.Code,
		Headers: map[string]string{"Content-Type": rec.Header().Get("Content-Type")},
		Body:    rawBody,
	}
}

func (s *UkiAPIServer) handleOpenAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w)
		return
	}
	writeJSON(w, http.StatusOK, BuildUkiOpenAPISpec(s.deps.Version))
}

func (s *UkiAPIServer) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w)
		return
	}
	hasActive, hasConfirmed, activeBytes := false, false, 0
	if s.deps.Nft != nil {
		hasActive, hasConfirmed, activeBytes = s.deps.Nft.Status()
	}
	haRole := "standalone"
	if s.deps.HA != nil {
		haRole = s.deps.HA.Role()
	}
	vState, vMaster := "", ""
	if s.deps.Vrrp != nil {
		vState, vMaster = s.deps.Vrrp.Status()
	}
	var hStatus HarvesterStatus
	if s.deps.Harvester != nil {
		hStatus = s.deps.Harvester.Status()
	}
	s.mu.Lock()
	pendingConfirm := s.confirmTimer != nil
	deadline := s.confirmDeadline
	s.mu.Unlock()
	resp := map[string]any{
		"nodeId":           s.deps.NodeID,
		"version":          s.deps.Version,
		"skuProfile":       s.deps.SkuProfile,
		"pid1Mode":         s.deps.Pid1Mode,
		"haRole":           haRole,
		"vrrpState":        vState,
		"vrrpMasterIp":     vMaster,
		"nftActive":        hasActive,
		"nftConfirmed":     hasConfirmed,
		"nftBytes":         activeBytes,
		"confirmPending":   pendingConfirm,
		"harvester":        hStatus,
		"companions":       s.deps.Companions.StatusList(),
		"embeddedPlugins":  s.deps.Companions.EmbeddedPlugins(),
		"edgeVault":        s.deps.Vault.Status(),
		"metrics":          CollectMetrics(),
	}
	if pendingConfirm && !deadline.IsZero() {
		resp["confirmDeadline"] = deadline.UTC().Format(time.RFC3339)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *UkiAPIServer) handleManifest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w)
		return
	}
	man := s.deps.Companions.Manifest()
	if man == nil {
		writeJSON(w, http.StatusOK, map[string]any{"manifest": nil, "binaries": []any{}, "services": []any{}})
		return
	}
	writeJSON(w, http.StatusOK, man)
}

func (s *UkiAPIServer) handleConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.mu.Lock()
		cfg := s.activeConfig
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"config": cfg})
	case http.MethodPut:
		var cfg UkiDesiredConfig
		if err := readJSON(r, &cfg); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": err.Error()})
			return
		}
		nftScript, err := s.resolveAndValidateConfigScript(cfg)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": err.Error()})
			return
		}
		if err := s.applyDesiredConfig(cfg, nftScript); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"success": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"success":           true,
			"nftBytes":          len(nftScript),
			"confirmTimeoutSec": cfg.ConfirmTimeoutSec,
		})
	default:
		writeMethodNotAllowed(w)
	}
}

func (s *UkiAPIServer) resolveAndValidateConfigScript(cfg UkiDesiredConfig) (string, error) {
	if err := ValidateUkiDesiredConfig(cfg); err != nil {
		return "", err
	}
	if strings.TrimSpace(cfg.RawNftOverride) != "" {
		return cfg.RawNftOverride, nil
	}
	return CompileUkiFirewallNft(cfg, s.deps.APIListenPort)
}

func (s *UkiAPIServer) applyDesiredConfig(cfg UkiDesiredConfig, nftScript string) error {
	if s.deps.Net != nil {
		for _, iface := range cfg.Interfaces {
			if err := s.applyInterface(iface); err != nil {
				return err
			}
		}
		for _, rt := range cfg.Routes {
			if err := s.deps.Net.AddRoute(rt); err != nil {
				return err
			}
		}
	}
	if s.deps.Nft != nil {
		if err := s.deps.Nft.Apply(nftScript); err != nil {
			return err
		}
		if err := SetForwarding("", true); err != nil {
			_ = s.deps.Nft.Rollback()
			return fmt.Errorf("nftables applied but IP forwarding failed: %w", err)
		}
		s.deps.Nft.RestoreFleetBlocks()
	}
	if cfg.WireGuard != nil && s.deps.WG != nil {
		if err := s.deps.WG.ConfigureMesh(*cfg.WireGuard); err != nil {
			return err
		}
	}
	if cfg.Vrrp != nil && s.deps.Vrrp != nil && s.deps.Net != nil {
		if err := s.deps.Vrrp.Apply(s.deps.Net, *cfg.Vrrp); err != nil {
			return err
		}
	}
	if cfg.Companions != nil && s.deps.Companions != nil {
		if err := s.deps.Companions.ApplyDesiredEnabled(cfg.Companions.Enable, cfg.Companions.Disable); err != nil {
			return err
		}
	}
	if cfg.Harvester != nil && s.deps.Harvester != nil {
		_ = s.deps.Harvester.ApplyConfig(*cfg.Harvester)
	}
	if cfg.EdgeVault != nil && s.deps.Vault != nil {
		if err := s.deps.Vault.ApplyPolicy(*cfg.EdgeVault); err != nil {
			return err
		}
	}
	s.armConfirmTimer(&cfg)
	return nil
}

func (s *UkiAPIServer) applyInterface(iface EdgeInterfaceSpec) error {
	if s.deps.HA != nil {
		return s.deps.HA.ApplySyncedInterface(s.deps.Net, iface)
	}
	return s.deps.Net.ConfigureInterface(iface)
}

func (s *UkiAPIServer) armConfirmTimer(cfg *UkiDesiredConfig) {
	s.mu.Lock()
	defer s.mu.Unlock()
	copied := *cfg
	s.activeConfig = &copied
	if s.confirmTimer != nil {
		s.confirmTimer.Stop()
		s.confirmTimer = nil
		s.confirmDeadline = time.Time{}
	}
	if cfg.ConfirmTimeoutSec <= 0 || s.deps.Nft == nil {
		if s.deps.Nft != nil {
			s.deps.Nft.Confirm()
		}
		return
	}
	dur := time.Duration(cfg.ConfirmTimeoutSec) * time.Second
	s.confirmDeadline = time.Now().Add(dur)
	s.confirmTimer = time.AfterFunc(dur, func() {
		slog.Warn("UKI API config confirm deadline expired; rolling back nftables")
		s.mu.Lock()
		s.confirmTimer = nil
		s.confirmDeadline = time.Time{}
		s.mu.Unlock()
		_ = s.deps.Nft.Rollback()
	})
}

func (s *UkiAPIServer) handleConfigCompile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w)
		return
	}
	var cfg UkiDesiredConfig
	if err := readJSON(r, &cfg); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"valid": false, "error": err.Error()})
		return
	}
	script, err := CompileUkiFirewallNft(cfg, s.deps.APIListenPort)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"valid": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"valid": true, "nftScript": script})
}

func (s *UkiAPIServer) handleConfigConfirm(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w)
		return
	}
	s.mu.Lock()
	if s.confirmTimer != nil {
		s.confirmTimer.Stop()
		s.confirmTimer = nil
		s.confirmDeadline = time.Time{}
	}
	s.mu.Unlock()
	if s.deps.Nft != nil {
		s.deps.Nft.Confirm()
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "confirmed": true})
}

func (s *UkiAPIServer) handleConfigRollback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w)
		return
	}
	s.mu.Lock()
	if s.confirmTimer != nil {
		s.confirmTimer.Stop()
		s.confirmTimer = nil
		s.confirmDeadline = time.Time{}
	}
	s.mu.Unlock()
	if s.deps.Nft == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"success": false, "error": "nftables engine unavailable"})
		return
	}
	if err := s.deps.Nft.Rollback(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"success": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "rolledBack": true})
}

func (s *UkiAPIServer) handleNftables(w http.ResponseWriter, r *http.Request) {
	if s.deps.Nft == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "nftables engine unavailable"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		active, confirmed, bytesLen := s.deps.Nft.Status()
		writeJSON(w, http.StatusOK, map[string]any{
			"active": active, "confirmed": confirmed, "bytes": bytesLen, "script": s.deps.Nft.CurrentScript(),
		})
	case http.MethodPut:
		var req struct {
			Script  string `json:"script"`
			Confirm bool   `json:"confirm,omitempty"`
		}
		if err := readJSON(r, &req); err != nil || strings.TrimSpace(req.Script) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": "non-empty nftables script required"})
			return
		}
		if err := s.deps.Nft.Apply(req.Script); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": err.Error()})
			return
		}
		if err := SetForwarding("", true); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"success": false, "error": err.Error()})
			return
		}
		s.deps.Nft.RestoreFleetBlocks()
		if req.Confirm {
			s.deps.Nft.Confirm()
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "bytes": len(req.Script)})
	default:
		writeMethodNotAllowed(w)
	}
}

func (s *UkiAPIServer) handleFirewallBlock(w http.ResponseWriter, r *http.Request) {
	s.handleBlockMutation(w, r, true)
}

func (s *UkiAPIServer) handleFirewallUnblock(w http.ResponseWriter, r *http.Request) {
	s.handleBlockMutation(w, r, false)
}

func (s *UkiAPIServer) handleBlockMutation(w http.ResponseWriter, r *http.Request, block bool) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w)
		return
	}
	if s.deps.Nft == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"success": false, "error": "nftables engine unavailable"})
		return
	}
	var req struct {
		Target     string `json:"target"`
		IsMac      bool   `json:"isMac"`
		TtlSeconds int    `json:"ttlSeconds,omitempty"`
	}
	if err := readJSON(r, &req); err != nil || strings.TrimSpace(req.Target) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": "target required"})
		return
	}
	var err error
	if block {
		err = s.deps.Nft.BlockTarget(req.Target, req.IsMac, req.TtlSeconds)
	} else {
		err = s.deps.Nft.UnblockTarget(req.Target, req.IsMac)
	}
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "target": req.Target})
}

func (s *UkiAPIServer) handleInterfaces(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		writeMethodNotAllowed(w)
		return
	}
	if s.deps.Net == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"success": false, "error": "network engine unavailable"})
		return
	}
	var req struct {
		Interfaces []EdgeInterfaceSpec `json:"interfaces"`
	}
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": err.Error()})
		return
	}
	var errs []error
	for _, iface := range req.Interfaces {
		if err := s.applyInterface(iface); err != nil {
			errs = append(errs, err)
		}
	}
	if err := errors.Join(errs...); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"success": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "applied": len(req.Interfaces)})
}

func (s *UkiAPIServer) handleRoutes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		writeMethodNotAllowed(w)
		return
	}
	if s.deps.Net == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"success": false, "error": "network engine unavailable"})
		return
	}
	var req struct {
		Routes         []EdgeRouteSpec `json:"routes"`
		RoutesToDelete []EdgeRouteSpec `json:"routesToDelete,omitempty"`
	}
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": err.Error()})
		return
	}
	var errs []error
	for _, rt := range req.Routes {
		if err := s.deps.Net.AddRoute(rt); err != nil {
			errs = append(errs, err)
		}
	}
	for _, rt := range req.RoutesToDelete {
		if err := s.deps.Net.RemoveRoute(rt); err != nil {
			errs = append(errs, err)
		}
	}
	if err := errors.Join(errs...); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"success": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "applied": len(req.Routes), "deleted": len(req.RoutesToDelete)})
}

func (s *UkiAPIServer) handleWireGuard(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		writeMethodNotAllowed(w)
		return
	}
	if s.deps.WG == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"success": false, "error": "wireguard engine unavailable"})
		return
	}
	var cfg WireGuardConfig
	if err := readJSON(r, &cfg); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": err.Error()})
		return
	}
	if err := s.deps.WG.ConfigureMesh(cfg); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"success": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true})
}

func (s *UkiAPIServer) handleVrrp(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		writeMethodNotAllowed(w)
		return
	}
	if s.deps.Vrrp == nil || s.deps.Net == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"success": false, "error": "vrrp engine unavailable"})
		return
	}
	var spec EdgeVrrpSpec
	if err := readJSON(r, &spec); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": err.Error()})
		return
	}
	if err := s.deps.Vrrp.Apply(s.deps.Net, spec); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"success": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true})
}

func (s *UkiAPIServer) handleHAPromote(w http.ResponseWriter, r *http.Request) {
	s.handleHATransition(w, r, true)
}

func (s *UkiAPIServer) handleHADemote(w http.ResponseWriter, r *http.Request) {
	s.handleHATransition(w, r, false)
}

func (s *UkiAPIServer) handleHATransition(w http.ResponseWriter, r *http.Request, promote bool) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w)
		return
	}
	if s.deps.HA == nil || s.deps.Net == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"success": false, "error": "HA engine unavailable"})
		return
	}
	var payload EdgeHATransitionPayload
	if err := readJSON(r, &payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": err.Error()})
		return
	}
	var err error
	if promote {
		err = s.deps.HA.Promote(s.deps.Net, payload)
	} else {
		err = s.deps.HA.Demote(s.deps.Net, payload)
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"success": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "role": s.deps.HA.Role()})
}

func (s *UkiAPIServer) handleCompanions(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"companions": s.deps.Companions.StatusList()})
	case http.MethodPost:
		var req UkiCompanionsToggle
		if err := readJSON(r, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": err.Error()})
			return
		}
		err := s.deps.Companions.ApplyDesiredEnabled(req.Enable, req.Disable)
		status := http.StatusOK
		if err != nil {
			status = http.StatusBadRequest
		}
		resp := map[string]any{"success": err == nil, "companions": s.deps.Companions.StatusList()}
		if err != nil {
			resp["error"] = err.Error()
		}
		writeJSON(w, status, resp)
	default:
		writeMethodNotAllowed(w)
	}
}

func (s *UkiAPIServer) handleHarvester(w http.ResponseWriter, r *http.Request) {
	if s.deps.Harvester == nil {
		writeJSON(w, http.StatusOK, HarvesterStatus{Supported: false, Active: false})
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.deps.Harvester.Status())
	case http.MethodPut:
		var cfg HarvesterConfig
		if err := readJSON(r, &cfg); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": err.Error()})
			return
		}
		err := s.deps.Harvester.ApplyConfig(cfg)
		writeJSON(w, http.StatusOK, map[string]any{"success": err == nil, "status": s.deps.Harvester.Status()})
	default:
		writeMethodNotAllowed(w)
	}
}

func (s *UkiAPIServer) handleHarvesterDrain(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w)
		return
	}
	if s.deps.Harvester == nil {
		writeJSON(w, http.StatusOK, HarvesterBatch{SatelliteID: s.deps.NodeID})
		return
	}
	var req struct {
		Max int `json:"max"`
	}
	_ = readJSON(r, &req)
	writeJSON(w, http.StatusOK, s.deps.Harvester.DrainBatch(s.deps.NodeID, req.Max))
}

func (s *UkiAPIServer) handleDiagnostics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w)
		return
	}
	wan := r.URL.Query().Get("wanDevice")
	lan := r.URL.Query().Get("lanDevice")
	diag := CollectEdgeDiagnostics(s.deps.Nft, s.deps.HA, wan, lan)
	if s.deps.Harvester != nil {
		st := s.deps.Harvester.Status()
		diag.HarvesterSupported = st.Supported
		diag.HarvesterActive = st.Active
		diag.HarvesterError = st.Error
		diag.HarvesterEventsShipped = st.EventsShipped
		diag.HarvesterEventsDropped = st.EventsDropped
	}
	writeJSON(w, http.StatusOK, diag)
}

func (s *UkiAPIServer) handleRepair(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w)
		return
	}
	var payload EdgeRepairPayload
	if err := readJSON(r, &payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": err.Error()})
		return
	}
	diag, err := RepairEdgeSubordinate(s.deps.Net, s.deps.Nft, s.deps.HA, payload)
	resp := map[string]any{"success": err == nil, "diagnostics": diag}
	if err != nil {
		resp["error"] = err.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *UkiAPIServer) handleKexec(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w)
		return
	}
	if s.deps.Kexec == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"success": false, "error": "kexec engine unavailable"})
		return
	}
	var payload KexecUpdatePayload
	if err := readJSON(r, &payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": err.Error()})
		return
	}
	if !s.kexecBusy.CompareAndSwap(false, true) {
		writeJSON(w, http.StatusConflict, map[string]any{"success": false, "error": "kexec update already in progress"})
		return
	}
	if payload.DryRun {
		defer s.kexecBusy.Store(false)
		ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
		defer cancel()
		cmdline, err := s.deps.Kexec.StageUpdate(ctx, payload)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "dryRun": true, "cmdline": cmdline})
		return
	}
	go func() {
		defer s.kexecBusy.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()
		if _, err := s.deps.Kexec.StageUpdate(ctx, payload); err != nil {
			slog.Error("UKI API kexec staging failed", "error", err)
			return
		}
		if s.deps.OnKexecExecute != nil {
			s.deps.OnKexecExecute()
		}
		time.Sleep(250 * time.Millisecond)
		if err := s.deps.Kexec.ExecuteKexec(); err != nil {
			slog.Error("UKI API kexec execution failed", "error", err)
			_ = s.deps.Kexec.Unload()
		}
	}()
	writeJSON(w, http.StatusAccepted, map[string]any{"success": true, "accepted": true})
}

func (s *UkiAPIServer) handleSlotCommit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w)
		return
	}
	res, err := CommitPendingUKISlotOnESP()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"success": false, "error": err.Error(), "result": res})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "result": res})
}

func (s *UkiAPIServer) handleFlows(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w)
		return
	}
	if s.deps.Flows == nil {
		writeJSON(w, http.StatusOK, EdgeFlowBatchPayload{SatelliteID: s.deps.NodeID})
		return
	}
	maxFlows, _ := strconv.Atoi(r.URL.Query().Get("max"))
	writeJSON(w, http.StatusOK, s.deps.Flows.DrainBatch(s.deps.NodeID, maxFlows))
}

func readJSON(r *http.Request, dst any) error {
	if r.Body == nil {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, ukiAPIMaxBodyBytes))
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	return json.Unmarshal(raw, dst)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeMethodNotAllowed(w http.ResponseWriter) {
	writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "Method not allowed"})
}
