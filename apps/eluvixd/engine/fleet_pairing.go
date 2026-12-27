package engine

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	fleetPairDefaultTTLSeconds = 600
	fleetPairMinTTLSeconds     = 300
	fleetPairMaxTTLSeconds     = 1800
	fleetPairMaxFailedAttempts = 5
	fleetPairRateLimitMax      = 3
	fleetPairRateLimitWindow   = 60 * time.Second
	fleetPairBinaryTicketTTL   = 5 * time.Minute
)

var allowedFleetEdgeRoles = map[string]bool{
	"primary":     true,
	"standby":     true,
	"break-glass": true,
	"standalone":  true,
}

type FleetPairingError struct {
	StatusCode int
	Message    string
}

func (e *FleetPairingError) Error() string { return e.Message }

func newFleetPairingError(statusCode int, format string, args ...any) error {
	return &FleetPairingError{
		StatusCode: statusCode,
		Message:    fmt.Sprintf(format, args...),
	}
}

type FleetPairVrrpRequest struct {
	Enabled      bool     `json:"enabled"`
	Vrid         int      `json:"vrid"`
	Interface    string   `json:"interface,omitempty"`
	Priority     int      `json:"priority"`
	Nopreempt    bool     `json:"nopreempt,omitempty"`
	AdvertIntSec int      `json:"advertIntSec,omitempty"`
	VirtualIps   []string `json:"virtualIps"`
}

type FleetPairCreateRequest struct {
	EdgeRole              string                `json:"edgeRole"` // "primary", "standby", "break-glass", "standalone"
	NodeID                string                `json:"nodeId,omitempty"`
	SkuProfile            string                `json:"skuProfile,omitempty"`
	UkiBuildID            string                `json:"ukiBuildId,omitempty"`
	HubURL                string                `json:"hubUrl,omitempty"`
	WanInterface          string                `json:"wanInterface,omitempty"`
	LanInterface          string                `json:"lanInterface,omitempty"`
	SyncInterface         string                `json:"syncInterface,omitempty"`
	WanAddress            string                `json:"wanAddress,omitempty"` // e.g. "dhcp" or "148.135.193.204/24"
	WanGateway            string                `json:"wanGateway,omitempty"`
	LanAddress            string                `json:"lanAddress,omitempty"`
	SyncAddress           string                `json:"syncAddress,omitempty"`
	Vrrp                  *FleetPairVrrpRequest `json:"vrrp,omitempty"`
	ClonePortForwardsFrom string                `json:"clonePortForwardsFrom,omitempty"`
	TtlSeconds            int                   `json:"ttlSeconds,omitempty"`
	AllowRemoteSource     bool                  `json:"allowRemoteSource,omitempty"`
	RequestedBy           string                `json:"requestedBy,omitempty"`
}

type FleetPairingSessionView struct {
	ID                    string                `json:"id"`
	Code                  string                `json:"code"`
	EdgeRole              string                `json:"edgeRole"`
	NodeID                string                `json:"nodeId,omitempty"`
	SkuProfile            string                `json:"skuProfile"`
	UkiBuildID            string                `json:"ukiBuildId,omitempty"`
	Status                string                `json:"status"`
	CreatedAt             string                `json:"createdAt"`
	ExpiresAt             string                `json:"expiresAt"`
	TtlRemainingSeconds   int                   `json:"ttlRemainingSeconds"`
	FailedAttempts        int                   `json:"failedAttempts"`
	MaxAttempts           int                   `json:"maxAttempts"`
	AllowRemoteSource     bool                  `json:"allowRemoteSource"`
	TlsSas                string                `json:"tlsSas"`
	TlsFingerprints       []string              `json:"tlsFingerprints"`
	HubURL                string                `json:"hubUrl"`
	WanInterface          string                `json:"wanInterface"`
	LanInterface          string                `json:"lanInterface"`
	SyncInterface         string                `json:"syncInterface,omitempty"`
	Vrrp                  *FleetPairVrrpRequest `json:"vrrp,omitempty"`
	ClonePortForwardsFrom string                `json:"clonePortForwardsFrom,omitempty"`
	RedeemedByHostname    string                `json:"redeemedByHostname,omitempty"`
	RedeemedByIp          string                `json:"redeemedByIp,omitempty"`
	RedeemedAt            string                `json:"redeemedAt,omitempty"`
}

type FleetPairRedeemRequest struct {
	Code                  string `json:"code"`
	ObservedTlsCertSha256 string `json:"observedTlsCertSha256"`
	Hostname              string `json:"hostname"`
	NodeIp                string `json:"nodeIp,omitempty"`
	Arch                  string `json:"arch,omitempty"`
}

type FleetPairRedeemResponse struct {
	SessionID          string                `json:"sessionId"`
	NodeID             string                `json:"nodeId"`
	EdgeRole           string                `json:"edgeRole"`
	SkuProfile         string                `json:"skuProfile"`
	HubURL             string                `json:"hubUrl"`
	ZtpToken           string                `json:"ztpToken"`
	CaCertPem          string                `json:"caCertPem"`
	CaCertSha256       string                `json:"caCertSha256"`
	ClientCertPem      string                `json:"clientCertPem"`
	ClientKeyPem       string                `json:"clientKeyPem"`
	UkiBinaryAvailable bool                  `json:"ukiBinaryAvailable"`
	UkiBinaryTicket    string                `json:"ukiBinaryTicket,omitempty"`
	UkiBinaryExpiresAt string                `json:"ukiBinaryExpiresAt,omitempty"`
	UkiSha256          string                `json:"ukiSha256,omitempty"`
	UkiFilename        string                `json:"ukiFilename,omitempty"`
	OfficialReleaseURL string                `json:"officialReleaseUrl"`
	WanInterface       string                `json:"wanInterface"`
	LanInterface       string                `json:"lanInterface"`
	SyncInterface      string                `json:"syncInterface,omitempty"`
	WanAddress         string                `json:"wanAddress,omitempty"`
	WanGateway         string                `json:"wanGateway,omitempty"`
	LanAddress         string                `json:"lanAddress,omitempty"`
	SyncAddress        string                `json:"syncAddress,omitempty"`
	Vrrp               *FleetPairVrrpRequest `json:"vrrp,omitempty"`
}

type fleetPairingSession struct {
	id                    string
	normalizedCode        string
	formattedCode         string
	edgeRole              string
	nodeID                string
	skuProfile            string
	ukiBuildID            string
	hubURL                string
	wanInterface          string
	lanInterface          string
	syncInterface         string
	wanAddress            string
	wanGateway            string
	lanAddress            string
	syncAddress           string
	vrrp                  *FleetPairVrrpRequest
	clonePortForwardsFrom string
	status                string
	createdAt             time.Time
	expiresAt             time.Time
	failedAttempts        int
	maxAttempts           int
	allowRemoteSource     bool
	requestedBy           string
	redeemedByHostname    string
	redeemedByIp          string
	redeemedAt            time.Time
	ukiPath               string
	ukiSha256             string
	ukiFilename           string
	binaryTicket          string
	binaryTicketBoundIP   string
	binaryTicketExpiresAt time.Time
	binaryTicketUsed      bool
}

type FleetPairingUpsertNodeInput struct {
	NodeID                string
	EdgeRole              string
	SkuProfile            string
	Arch                  string
	IP                    string
	WanInterface          string
	LanInterface          string
	SyncInterface         string
	WanAddress            string
	WanGateway            string
	LanAddress            string
	SyncAddress           string
	Vrrp                  *FleetPairVrrpRequest
	ClonePortForwardsFrom string
}

const DefaultAxonwallUkiVersion = "0.30.1"

type FleetPairingHooks struct {
	now                   func() time.Time
	certsDir              string
	controllerEnvPath     string
	ztpTokenPath          string
	releaseVersion        string
	ukiReleaseVersion     string
	caddyCertDirs         []string
	loopbackDialFn        func() ([]string, error)
	localAddrsFn          func() ([]net.Addr, error)
	resolveUkiArtifactFn  func(buildIDOrSKU string) (path string, sha256Hex string, filename string, err error)
	upsertNodeFn          func(FleetPairingUpsertNodeInput) error
	syncControllerFn      func(context.Context) error
}

type FleetPairingManager struct {
	mu           sync.Mutex
	sessions     map[string]*fleetPairingSession
	order        []string
	rateAttempts map[string][]time.Time
	hooks        FleetPairingHooks
}

func NewFleetPairingManager(ukiStudio *UkiStudioManager, upsertFn func(FleetPairingUpsertNodeInput) error) *FleetPairingManager {
	etcDir := "/etc/eluvixos"
	if v := strings.TrimSpace(os.Getenv("AXONWALL_ETC_DIR")); v != "" {
		etcDir = v
	}
	releaseVer := "0.19.5"
	for _, vp := range []string{"VERSION", "../../VERSION", filepath.Join(etcDir, "version"), "/etc/eluvixos/version"} {
		if raw, err := os.ReadFile(vp); err == nil {
			if s := strings.TrimPrefix(strings.TrimSpace(string(raw)), "v"); s != "" {
				releaseVer = s
				break
			}
		}
	}
	ukiReleaseVer := DefaultAxonwallUkiVersion
	if envUkiVer := strings.TrimPrefix(strings.TrimSpace(os.Getenv("AXONWALL_UKI_VERSION")), "v"); envUkiVer != "" {
		ukiReleaseVer = envUkiVer
	} else {
		for _, uvp := range []string{
			filepath.Join(etcDir, "uki-version"),
			"/etc/eluvixos/uki-version",
			"AXONWALL_UKI_VERSION",
			"../../AXONWALL_UKI_VERSION",
		} {
			if raw, err := os.ReadFile(uvp); err == nil {
				if s := strings.TrimPrefix(strings.TrimSpace(string(raw)), "v"); s != "" {
					ukiReleaseVer = s
					break
				}
			}
		}
	}

	resolveFn := func(string) (string, string, string, error) {
		return "", "", "", fmt.Errorf("no uki studio attached")
	}
	if ukiStudio != nil {
		resolveFn = ukiStudio.ResolveEfiArtifact
	}

	return &FleetPairingManager{
		sessions:     make(map[string]*fleetPairingSession),
		rateAttempts: make(map[string][]time.Time),
		hooks: FleetPairingHooks{
			now:               time.Now,
			certsDir:          filepath.Join(etcDir, "certs"),
			controllerEnvPath: filepath.Join(etcDir, "controller.env"),
			ztpTokenPath:      filepath.Join(etcDir, "ztp.token"),
			releaseVersion:    releaseVer,
			ukiReleaseVersion: ukiReleaseVer,
			caddyCertDirs: []string{
				"/var/lib/caddy/.local/share/caddy/certificates",
				"/var/lib/caddy/certificates",
				"/etc/caddy/certs",
			},
			loopbackDialFn:       dialLocalhostTLSFingerprints,
			localAddrsFn:         net.InterfaceAddrs,
			resolveUkiArtifactFn: resolveFn,
			upsertNodeFn:         upsertFn,
			syncControllerFn:     SyncSubordinateEdgeViaController,
		},
	}
}

func (m *FleetPairingManager) k3sCompatHooks() k3sPairingHooks {
	return k3sPairingHooks{
		certsDir:       m.hooks.certsDir,
		caddyCertDirs:  m.hooks.caddyCertDirs,
		loopbackDialFn: m.hooks.loopbackDialFn,
		localAddrsFn:   m.hooks.localAddrsFn,
	}
}

func (m *FleetPairingManager) expirePendingLocked(now time.Time) {
	for _, sess := range m.sessions {
		if sess.status == k3sPairStatusPending && !now.Before(sess.expiresAt) {
			sess.status = k3sPairStatusExpired
		}
	}
}

func (m *FleetPairingManager) checkAndRecordRateLimitLocked(ip string, now time.Time) error {
	cutoff := now.Add(-fleetPairRateLimitWindow)
	prev := m.rateAttempts[ip]
	var kept []time.Time
	for _, t := range prev {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= fleetPairRateLimitMax {
		m.rateAttempts[ip] = kept
		return newFleetPairingError(http.StatusTooManyRequests, "too many pairing attempts from %s (max %d per 60s); try again shortly", ip, fleetPairRateLimitMax)
	}
	kept = append(kept, now)
	m.rateAttempts[ip] = kept
	return nil
}

func (m *FleetPairingManager) deriveDefaultHubURL() string {
	compat := m.k3sCompatHooks()
	urlStr := deriveServerURL(compat, "")
	host := strings.TrimPrefix(urlStr, "https://")
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSpace(strings.Trim(host, "[]"))
	if host == "" || host == "127.0.0.1" {
		host = "axonwall.local"
	}
	if strings.Contains(host, ":") {
		return fmt.Sprintf("wss://[%s]:2966/ws/satellite", host)
	}
	return fmt.Sprintf("wss://%s:2966/ws/satellite", host)
}

func (m *FleetPairingManager) CreatePairingSession(req FleetPairCreateRequest) (FleetPairingSessionView, error) {
	role := strings.ToLower(strings.TrimSpace(req.EdgeRole))
	if role == "" {
		role = "standby"
	}
	if !allowedFleetEdgeRoles[role] {
		return FleetPairingSessionView{}, newFleetPairingError(http.StatusBadRequest, "invalid edgeRole %q (want primary, standby, break-glass, or standalone)", req.EdgeRole)
	}

	sku := strings.TrimSpace(req.SkuProfile)
	if sku == "" {
		sku = "sku-vm-virtio"
	}
	if _, ok := allowedUkiSKUs[sku]; !ok {
		return FleetPairingSessionView{}, newFleetPairingError(http.StatusBadRequest, "invalid skuProfile %q", req.SkuProfile)
	}

	nodeID := strings.TrimSpace(req.NodeID)
	if nodeID != "" {
		if len(nodeID) > 64 || !ukiBuildNameRe.MatchString(nodeID) {
			return FleetPairingSessionView{}, newFleetPairingError(http.StatusBadRequest, "invalid nodeId %q", req.NodeID)
		}
	}

	ttl := req.TtlSeconds
	if ttl == 0 {
		ttl = fleetPairDefaultTTLSeconds
	}
	if ttl < fleetPairMinTTLSeconds || ttl > fleetPairMaxTTLSeconds {
		return FleetPairingSessionView{}, newFleetPairingError(http.StatusBadRequest, "ttlSeconds must be between %d and %d", fleetPairMinTTLSeconds, fleetPairMaxTTLSeconds)
	}

	wanIf := strings.TrimSpace(req.WanInterface)
	if wanIf == "" {
		wanIf = "eth0"
	}
	lanIf := strings.TrimSpace(req.LanInterface)
	if lanIf == "" {
		lanIf = "eth1"
	}
	syncIf := strings.TrimSpace(req.SyncInterface)

	var vrrpCopy *FleetPairVrrpRequest
	if req.Vrrp != nil {
		cp := *req.Vrrp
		if cp.Vrid <= 0 {
			cp.Vrid = 51
		}
		if cp.Priority <= 0 {
			if role == "primary" {
				cp.Priority = 200
			} else if role == "standby" {
				cp.Priority = 175
			} else {
				cp.Priority = 100
			}
		}
		if cp.AdvertIntSec <= 0 {
			cp.AdvertIntSec = 1
		}
		cp.VirtualIps = append([]string(nil), req.Vrrp.VirtualIps...)
		vrrpCopy = &cp
	} else if role == "primary" || role == "standby" {
		prio := 200
		if role == "standby" {
			prio = 175
		}
		vrrpCopy = &FleetPairVrrpRequest{
			Enabled:      true,
			Vrid:         51,
			Interface:    wanIf,
			Priority:     prio,
			AdvertIntSec: 1,
		}
	}

	hubURL := strings.TrimSpace(req.HubURL)
	if hubURL == "" {
		hubURL = m.deriveDefaultHubURL()
	}
	if !strings.HasPrefix(hubURL, "wss://") {
		return FleetPairingSessionView{}, newFleetPairingError(http.StatusBadRequest, "hubUrl must start with wss://")
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.hooks.now().UTC()
	m.expirePendingLocked(now)

	var rawDigits, formatted string
	for attempt := 0; attempt < 16; attempt++ {
		n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
		if err != nil {
			return FleetPairingSessionView{}, err
		}
		rawDigits = fmt.Sprintf("%06d", n.Int64())
		formatted = rawDigits[:3] + "-" + rawDigits[3:]
		collision := false
		for _, s := range m.sessions {
			if s.status == k3sPairStatusPending && s.normalizedCode == rawDigits {
				collision = true
				break
			}
		}
		if !collision {
			break
		}
	}

	idBytes := make([]byte, 8)
	_, _ = rand.Read(idBytes)
	sessID := "fpair-" + hex.EncodeToString(idBytes)

	sess := &fleetPairingSession{
		id:                    sessID,
		normalizedCode:        rawDigits,
		formattedCode:         formatted,
		edgeRole:              role,
		nodeID:                nodeID,
		skuProfile:            sku,
		ukiBuildID:            strings.TrimSpace(req.UkiBuildID),
		hubURL:                hubURL,
		wanInterface:          wanIf,
		lanInterface:          lanIf,
		syncInterface:         syncIf,
		wanAddress:            strings.TrimSpace(req.WanAddress),
		wanGateway:            strings.TrimSpace(req.WanGateway),
		lanAddress:            strings.TrimSpace(req.LanAddress),
		syncAddress:           strings.TrimSpace(req.SyncAddress),
		vrrp:                  vrrpCopy,
		clonePortForwardsFrom: strings.TrimSpace(req.ClonePortForwardsFrom),
		status:                k3sPairStatusPending,
		createdAt:             now,
		expiresAt:             now.Add(time.Duration(ttl) * time.Second),
		maxAttempts:           fleetPairMaxFailedAttempts,
		allowRemoteSource:     req.AllowRemoteSource,
		requestedBy:           strings.TrimSpace(req.RequestedBy),
	}

	m.sessions[sessID] = sess
	m.order = append([]string{sessID}, m.order...)
	if len(m.order) > 50 {
		dropID := m.order[len(m.order)-1]
		m.order = m.order[:50]
		delete(m.sessions, dropID)
	}

	fps := collectApplianceTlsFingerprints(m.k3sCompatHooks())
	// The create response is the one place the pending code is
	// revealed (to the admin who just minted it).
	return m.buildSessionView(sess, fps, now, true), nil
}

// ListPairingSessions returns all pairing sessions newest-first with
// pending codes masked (audit 2026-12-24 #1): a list response must
// never carry a redeemable code.
func (m *FleetPairingManager) ListPairingSessions() []FleetPairingSessionView {
	fps := collectApplianceTlsFingerprints(m.k3sCompatHooks())
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.hooks.now().UTC()
	m.expirePendingLocked(now)
	out := make([]FleetPairingSessionView, 0, len(m.order))
	for _, id := range m.order {
		if sess, ok := m.sessions[id]; ok {
			out = append(out, m.buildSessionView(sess, fps, now, false))
		}
	}
	return out
}

func (m *FleetPairingManager) GetPairingSession(id string) (FleetPairingSessionView, error) {
	fps := collectApplianceTlsFingerprints(m.k3sCompatHooks())
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.hooks.now().UTC()
	m.expirePendingLocked(now)
	sess, ok := m.sessions[strings.TrimSpace(id)]
	if !ok {
		return FleetPairingSessionView{}, newFleetPairingError(http.StatusNotFound, "pairing session %q not found", id)
	}
	return m.buildSessionView(sess, fps, now, false), nil
}

func (m *FleetPairingManager) RevokePairingSession(id string) (FleetPairingSessionView, error) {
	fps := collectApplianceTlsFingerprints(m.k3sCompatHooks())
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.hooks.now().UTC()
	m.expirePendingLocked(now)
	sess, ok := m.sessions[strings.TrimSpace(id)]
	if !ok {
		return FleetPairingSessionView{}, newFleetPairingError(http.StatusNotFound, "pairing session %q not found", id)
	}
	if sess.status == k3sPairStatusPending {
		sess.status = k3sPairStatusRevoked
	}
	return m.buildSessionView(sess, fps, now, false), nil
}

func (m *FleetPairingManager) buildSessionView(sess *fleetPairingSession, fps []string, now time.Time, revealCode bool) FleetPairingSessionView {
	rem := int(sess.expiresAt.Sub(now).Seconds())
	if rem < 0 || sess.status != k3sPairStatusPending {
		rem = 0
	}
	code := sess.formattedCode
	if !revealCode {
		// Audit 2026-12-24 #1: never return a pending (redeemable)
		// code outside the create response — same mask as k3s pairing.
		code = "•••-•••"
	} else if sess.status != k3sPairStatusPending && len(code) >= 7 {
		code = code[:3] + "-***"
	}
	v := FleetPairingSessionView{
		ID:                    sess.id,
		Code:                  code,
		EdgeRole:              sess.edgeRole,
		NodeID:                sess.nodeID,
		SkuProfile:            sess.skuProfile,
		UkiBuildID:            sess.ukiBuildID,
		Status:                sess.status,
		CreatedAt:             sess.createdAt.Format(time.RFC3339),
		ExpiresAt:             sess.expiresAt.Format(time.RFC3339),
		TtlRemainingSeconds:   rem,
		FailedAttempts:        sess.failedAttempts,
		MaxAttempts:           sess.maxAttempts,
		AllowRemoteSource:     sess.allowRemoteSource,
		TlsSas:                formatTlsSas(fps),
		TlsFingerprints:       append([]string(nil), fps...),
		HubURL:                sess.hubURL,
		WanInterface:          sess.wanInterface,
		LanInterface:          sess.lanInterface,
		SyncInterface:         sess.syncInterface,
		ClonePortForwardsFrom: sess.clonePortForwardsFrom,
		RedeemedByHostname:    sess.redeemedByHostname,
		RedeemedByIp:          sess.redeemedByIp,
	}
	if sess.vrrp != nil {
		cp := *sess.vrrp
		cp.VirtualIps = append([]string(nil), sess.vrrp.VirtualIps...)
		v.Vrrp = &cp
	}
	if !sess.redeemedAt.IsZero() {
		v.RedeemedAt = sess.redeemedAt.Format(time.RFC3339)
	}
	return v
}

func (m *FleetPairingManager) readZtpToken() (string, error) {
	if env := strings.TrimSpace(os.Getenv("AXONWALL_ZTP_TOKEN")); env != "" {
		return env, nil
	}
	if m.hooks.controllerEnvPath != "" {
		if tok := readControllerEnvValue(m.hooks.controllerEnvPath, "AXONWALL_ZTP_TOKEN"); tok != "" {
			return tok, nil
		}
	}
	if m.hooks.ztpTokenPath != "" {
		if raw, err := os.ReadFile(m.hooks.ztpTokenPath); err == nil {
			if tok := strings.TrimSpace(string(raw)); tok != "" {
				return tok, nil
			}
		}
	}
	// Fallback: derive deterministic fleet ZTP token from fleet-admin or generate-if-absent in ztp.token
	if m.hooks.ztpTokenPath != "" {
		if err := os.MkdirAll(filepath.Dir(m.hooks.ztpTokenPath), 0o755); err == nil {
			rnd := make([]byte, 24)
			if _, rErr := rand.Read(rnd); rErr == nil {
				tok := "ztp_" + hex.EncodeToString(rnd)
				if wErr := os.WriteFile(m.hooks.ztpTokenPath, []byte(tok+"\n"), 0o600); wErr == nil {
					return tok, nil
				}
			}
		}
	}
	return "", errors.New("AXONWALL_ZTP_TOKEN not configured on Hub")
}

func (m *FleetPairingManager) mintSatelliteClientCert(nodeID string) (caPem, caSha256, clientCertPem, clientKeyPem string, err error) {
	caCertPath := filepath.Join(m.hooks.certsDir, "ca.crt")
	caKeyPath := filepath.Join(m.hooks.certsDir, "ca.key")
	caCertRaw, err := os.ReadFile(caCertPath)
	if err != nil {
		return "", "", "", "", fmt.Errorf("read Hub CA certificate %s: %w", caCertPath, err)
	}
	caKeyRaw, err := os.ReadFile(caKeyPath)
	if err != nil {
		return "", "", "", "", fmt.Errorf("read Hub CA private key %s: %w", caKeyPath, err)
	}

	caBlock, _ := pem.Decode(caCertRaw)
	if caBlock == nil {
		return "", "", "", "", errors.New("invalid Hub ca.crt PEM")
	}
	caCert, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		return "", "", "", "", fmt.Errorf("parse Hub ca.crt: %w", err)
	}
	keyBlock, _ := pem.Decode(caKeyRaw)
	if keyBlock == nil {
		return "", "", "", "", errors.New("invalid Hub ca.key PEM")
	}

	var caSigner any
	if pk, kErr := x509.ParsePKCS8PrivateKey(keyBlock.Bytes); kErr == nil {
		caSigner = pk
	} else if ek, kErr := x509.ParseECPrivateKey(keyBlock.Bytes); kErr == nil {
		caSigner = ek
	} else if rk, kErr := x509.ParsePKCS1PrivateKey(keyBlock.Bytes); kErr == nil {
		caSigner = rk
	} else {
		return "", "", "", "", errors.New("unsupported Hub CA key format")
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", "", "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return "", "", "", "", err
	}
	now := m.hooks.now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   nodeID,
			Organization: []string{"Axonwall Edge Fleet"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:                  []*url.URL{{Scheme: "urn", Opaque: "axonwall:satellite:" + nodeID}},
		BasicConstraintsValid: true,
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &leafKey.PublicKey, caSigner)
	if err != nil {
		return "", "", "", "", fmt.Errorf("sign satellite leaf certificate: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return "", "", "", "", err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	caSum := sha256SumBytes(caBlock.Bytes)
	return strings.TrimSpace(string(caCertRaw)) + "\n", caSum, string(certPEM), string(keyPEM), nil
}

func sha256SumBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func (m *FleetPairingManager) RedeemPairingSession(req FleetPairRedeemRequest, clientIP string) (FleetPairRedeemResponse, error) {
	parsedIP, normIP, ok := parsePairingIP(clientIP)
	if !ok {
		return FleetPairRedeemResponse{}, newFleetPairingError(http.StatusBadRequest, "cannot determine client IP address for pairing")
	}

	m.mu.Lock()
	now := m.hooks.now().UTC()
	if err := m.checkAndRecordRateLimitLocked(normIP, now); err != nil {
		m.mu.Unlock()
		return FleetPairRedeemResponse{}, err
	}

	m.expirePendingLocked(now)
	var pending []*fleetPairingSession
	for _, id := range m.order {
		if sess, exists := m.sessions[id]; exists && sess.status == k3sPairStatusPending {
			pending = append(pending, sess)
		}
	}
	if len(pending) == 0 {
		m.mu.Unlock()
		return FleetPairRedeemResponse{}, newFleetPairingError(http.StatusNotFound, "no active Edge UKI pairing session")
	}

	normCode := normalizePairingCode(req.Code)
	validSyntax := isSixDigits(normCode)
	probeCode := normCode
	if !validSyntax {
		probeCode = "------"
	}
	var matched *fleetPairingSession
	for _, sess := range pending {
		eq := subtle.ConstantTimeCompare([]byte(probeCode), []byte(sess.normalizedCode))
		if validSyntax && eq == 1 && matched == nil {
			matched = sess
		}
	}
	if matched == nil {
		burnedAny := false
		for _, sess := range pending {
			sess.failedAttempts++
			if sess.failedAttempts >= sess.maxAttempts {
				sess.status = k3sPairStatusBurned
				burnedAny = true
			}
		}
		m.mu.Unlock()
		if burnedAny {
			return FleetPairRedeemResponse{}, newFleetPairingError(http.StatusForbidden, "invalid pairing code; active pairing sessions burned after %d failed attempts", fleetPairMaxFailedAttempts)
		}
		return FleetPairRedeemResponse{}, newFleetPairingError(http.StatusForbidden, "invalid pairing code")
	}

	if !matched.allowRemoteSource && !isPrivateOrLocalPairingIP(parsedIP) {
		m.mu.Unlock()
		return FleetPairRedeemResponse{}, newFleetPairingError(http.StatusForbidden, "remote source IP %s is not permitted for this pairing session", normIP)
	}
	m.mu.Unlock()

	fps := collectApplianceTlsFingerprints(m.k3sCompatHooks())
	observed := strings.ToLower(strings.TrimSpace(req.ObservedTlsCertSha256))
	if err := verifyObservedTlsFingerprint(fps, observed); err != nil {
		m.mu.Lock()
		if matched.status == k3sPairStatusPending {
			matched.status = k3sPairStatusBurned
		}
		m.mu.Unlock()
		return FleetPairRedeemResponse{}, newFleetPairingError(http.StatusForbidden, "%s; pairing session burned", err.Error())
	}

	hostname := sanitizePairingHostname(req.Hostname)
	nodeID := matched.nodeID
	if nodeID == "" {
		nodeID = hostname
	}
	if nodeID == "" {
		nodeID = "edge-" + strings.ReplaceAll(normIP, ".", "-")
	}
	if len(nodeID) > 64 || !ukiBuildNameRe.MatchString(nodeID) {
		return FleetPairRedeemResponse{}, newFleetPairingError(http.StatusBadRequest, "invalid nodeId %q", nodeID)
	}

	// Atomically claim the pending session under m.mu before minting certs or reading ZTP token.
	m.mu.Lock()
	now = m.hooks.now().UTC()
	if matched.status != k3sPairStatusPending || now.After(matched.expiresAt) {
		if matched.status == k3sPairStatusPending {
			matched.status = k3sPairStatusExpired
		}
		m.mu.Unlock()
		return FleetPairRedeemResponse{}, newFleetPairingError(http.StatusForbidden, "pairing session is no longer active (%s)", matched.status)
	}
	for _, s := range m.sessions {
		if s.id != matched.id && strings.EqualFold(s.nodeID, nodeID) &&
			(s.status == k3sPairStatusRedeemed || s.status == k3sPairStatusBinaryStreamed || s.status == k3sPairStatusJoined) {
			m.mu.Unlock()
			return FleetPairRedeemResponse{}, newFleetPairingError(http.StatusConflict, "nodeId %q is already enrolled", nodeID)
		}
	}
	matched.status = "redeeming"
	m.mu.Unlock()

	if matched.nodeID == "" && fleetNodeIDExistsInStateFiles(nodeID) {
		m.mu.Lock()
		if matched.status == "redeeming" {
			matched.status = k3sPairStatusPending
		}
		m.mu.Unlock()
		return FleetPairRedeemResponse{}, newFleetPairingError(http.StatusConflict, "nodeId %q already exists in fleet state", nodeID)
	}

	rollbackPending := func() {
		m.mu.Lock()
		if matched.status == "redeeming" {
			matched.status = k3sPairStatusPending
		}
		m.mu.Unlock()
	}

	ztpToken, err := m.readZtpToken()
	if err != nil {
		rollbackPending()
		return FleetPairRedeemResponse{}, newFleetPairingError(http.StatusServiceUnavailable, "fleet ZTP token unavailable: %v", err)
	}
	caPem, caSha, clientCertPem, clientKeyPem, err := m.mintSatelliteClientCert(nodeID)
	if err != nil {
		rollbackPending()
		return FleetPairRedeemResponse{}, newFleetPairingError(http.StatusServiceUnavailable, "failed minting mTLS identity: %v", err)
	}

	effectiveNodeIP := normIP
	if parsedNodeIP, normNodeIP, okNodeIP := parsePairingIP(req.NodeIp); okNodeIP {
		if matched.allowRemoteSource || isPrivateOrLocalPairingIP(parsedNodeIP) {
			effectiveNodeIP = normNodeIP
		}
	}

	// Check whether Hub has the target `.efi` locally (custom build or cached SKU)
	lookupTarget := matched.ukiBuildID
	if lookupTarget == "" {
		lookupTarget = matched.skuProfile
	}
	var (
		ukiAvail   bool
		ukiPath    string
		ukiSha     string
		ukiFname   string
		ticket     string
		ticketExp  time.Time
	)
	if m.hooks.resolveUkiArtifactFn != nil {
		if p, s, fn, rErr := m.hooks.resolveUkiArtifactFn(lookupTarget); rErr == nil && p != "" && s != "" {
			tb := make([]byte, 32)
			if _, rErr := rand.Read(tb); rErr == nil {
				ukiAvail = true
				ukiPath = p
				ukiSha = s
				ukiFname = fn
				ticket = hex.EncodeToString(tb)
			}
		}
	}

	ukiVer := strings.TrimPrefix(strings.TrimSpace(m.hooks.ukiReleaseVersion), "v")
	if ukiVer == "" {
		ukiVer = DefaultAxonwallUkiVersion
	}
	officialURL := fmt.Sprintf("https://github.com/axonwall/axonwall/releases/download/v%s/axonwall-edge-%s.efi",
		ukiVer, matched.skuProfile)

	m.mu.Lock()
	now = m.hooks.now().UTC()
	if matched.status != "redeeming" || now.After(matched.expiresAt) {
		if matched.status == "redeeming" || matched.status == k3sPairStatusPending {
			matched.status = k3sPairStatusExpired
		}
		m.mu.Unlock()
		return FleetPairRedeemResponse{}, newFleetPairingError(http.StatusForbidden, "pairing session is no longer active (%s)", matched.status)
	}
	matched.nodeID = nodeID
	matched.status = k3sPairStatusRedeemed
	matched.redeemedByHostname = hostname
	matched.redeemedByIp = effectiveNodeIP
	matched.redeemedAt = now
	if ukiAvail {
		ticketExp = now.Add(fleetPairBinaryTicketTTL)
		matched.ukiPath = ukiPath
		matched.ukiSha256 = ukiSha
		matched.ukiFilename = ukiFname
		matched.binaryTicket = ticket
		matched.binaryTicketBoundIP = normIP
		matched.binaryTicketExpiresAt = ticketExp
		matched.binaryTicketUsed = false
	}

	arch := strings.TrimSpace(req.Arch)
	if arch == "" {
		if matched.skuProfile == "sku-arm64-router" {
			arch = "arm64"
		} else {
			arch = "amd64"
		}
	}
	upsertInput := FleetPairingUpsertNodeInput{
		NodeID:                nodeID,
		EdgeRole:              matched.edgeRole,
		SkuProfile:            matched.skuProfile,
		Arch:                  arch,
		IP:                    effectiveNodeIP,
		WanInterface:          matched.wanInterface,
		LanInterface:          matched.lanInterface,
		SyncInterface:         matched.syncInterface,
		WanAddress:            matched.wanAddress,
		WanGateway:            matched.wanGateway,
		LanAddress:            matched.lanAddress,
		SyncAddress:           matched.syncAddress,
		Vrrp:                  matched.vrrp,
		ClonePortForwardsFrom: matched.clonePortForwardsFrom,
	}

	resp := FleetPairRedeemResponse{
		SessionID:          matched.id,
		NodeID:             nodeID,
		EdgeRole:           matched.edgeRole,
		SkuProfile:         matched.skuProfile,
		HubURL:             matched.hubURL,
		ZtpToken:           ztpToken,
		CaCertPem:          caPem,
		CaCertSha256:       caSha,
		ClientCertPem:      clientCertPem,
		ClientKeyPem:       clientKeyPem,
		UkiBinaryAvailable: ukiAvail,
		UkiBinaryTicket:    ticket,
		UkiSha256:          ukiSha,
		UkiFilename:        ukiFname,
		OfficialReleaseURL: officialURL,
		WanInterface:       matched.wanInterface,
		LanInterface:       matched.lanInterface,
		SyncInterface:      matched.syncInterface,
		WanAddress:         matched.wanAddress,
		WanGateway:         matched.wanGateway,
		LanAddress:         matched.lanAddress,
		SyncAddress:        matched.syncAddress,
	}
	if !ticketExp.IsZero() {
		resp.UkiBinaryExpiresAt = ticketExp.Format(time.RFC3339)
	}
	if matched.vrrp != nil {
		cp := *matched.vrrp
		cp.VirtualIps = append([]string(nil), matched.vrrp.VirtualIps...)
		resp.Vrrp = &cp
	}
	m.mu.Unlock()

	// Register paired node in state.json & push fleet sync to controller (outside lock).
	if m.hooks.upsertNodeFn != nil {
		if uErr := m.hooks.upsertNodeFn(upsertInput); uErr != nil {
			return FleetPairRedeemResponse{}, newFleetPairingError(http.StatusInternalServerError, "failed registering paired node in fleet state: %v", uErr)
		}
		if m.hooks.syncControllerFn != nil {
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
				defer cancel()
				_ = m.hooks.syncControllerFn(ctx)
			}()
		}
	}

	return resp, nil
}

func (m *FleetPairingManager) ConsumeUkiBinaryTicket(ticket, clientIP string) (string, string, string, error) {
	cleanTicket := strings.TrimSpace(ticket)
	if cleanTicket == "" {
		return "", "", "", newFleetPairingError(http.StatusUnauthorized, "missing UKI binary download ticket")
	}
	parsedIP, _, ok := parsePairingIP(clientIP)
	if !ok {
		return "", "", "", newFleetPairingError(http.StatusBadRequest, "cannot verify client IP for UKI ticket")
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.hooks.now().UTC()
	for _, id := range m.order {
		sess, exists := m.sessions[id]
		if !exists || sess.binaryTicket == "" {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(cleanTicket), []byte(sess.binaryTicket)) != 1 {
			continue
		}
		if sess.binaryTicketUsed {
			return "", "", "", newFleetPairingError(http.StatusForbidden, "UKI binary ticket already used")
		}
		if now.After(sess.binaryTicketExpiresAt) {
			return "", "", "", newFleetPairingError(http.StatusForbidden, "UKI binary ticket expired")
		}
		if !isSameClientOrSubnet(parsedIP, sess.binaryTicketBoundIP) {
			return "", "", "", newFleetPairingError(http.StatusForbidden, "UKI binary ticket bound to a different source IP")
		}
		if sess.ukiPath == "" || sess.ukiSha256 == "" {
			return "", "", "", newFleetPairingError(http.StatusNotFound, "no UKI binary attached to pairing session")
		}
		sess.binaryTicketUsed = true
		sess.status = k3sPairStatusBinaryStreamed
		return sess.ukiPath, sess.ukiSha256, sess.ukiFilename, nil
	}
	return "", "", "", newFleetPairingError(http.StatusUnauthorized, "invalid or unknown UKI binary ticket")
}

// UpsertPairedSatelliteIntoStateFiles atomically adds or updates the paired Edge UKI node inside
// DesiredState JSON files (`state.json`) and optionally clones portForwards from an existing primary edge node.
func UpsertPairedSatelliteIntoStateFiles(statePaths []string, in FleetPairingUpsertNodeInput, normalizeOwnership func(string)) error {
	for _, sp := range statePaths {
		if strings.TrimSpace(sp) == "" {
			continue
		}
		raw, err := os.ReadFile(sp)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return err
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			return fmt.Errorf("parse %s: %w", sp, err)
		}
		fleetMap, _ := doc["fleet"].(map[string]any)
		if fleetMap == nil {
			fleetMap = map[string]any{
				"enabled":                     true,
				"listenPort":                  2966,
				"defaultHeartbeatIntervalSec": 30,
				"watchdogTimeoutSec":          60,
				"nodes":                       []any{},
			}
			doc["fleet"] = fleetMap
		}
		nodesRaw, _ := fleetMap["nodes"].([]any)

		var clonedForwards any
		if in.ClonePortForwardsFrom != "" {
			for _, nr := range nodesRaw {
				if nm, ok := nr.(map[string]any); ok {
					if idStr, _ := nm["id"].(string); idStr == in.ClonePortForwardsFrom {
						clonedForwards = nm["portForwards"]
						break
					}
				}
			}
		}

		haState := "standalone"
		if in.EdgeRole == "primary" {
			haState = "active"
		} else if in.EdgeRole == "standby" {
			haState = "standby"
		}

		nodeObj := map[string]any{
			"id":                  in.NodeID,
			"name":                in.NodeID,
			"role":                "edge-ngfw",
			"edgePlacement":       "dedicated",
			"edgeRole":            in.EdgeRole,
			"haState":             haState,
			"skuProfile":          in.SkuProfile,
			"fastpathOffload":     true,
			"wanInterface":        in.WanInterface,
			"lanInterface":        in.LanInterface,
			"arch":                in.Arch,
			"os":                  "Axonwall Edge UKI Linux",
			"ip":                  in.IP,
			"status":              "enrolling",
			"activePolicyVersion": 1,
		}
		if in.SyncInterface != "" {
			nodeObj["syncInterface"] = in.SyncInterface
		}
		if in.WanAddress != "" {
			nodeObj["wanAddress"] = in.WanAddress
		}
		if in.WanGateway != "" {
			nodeObj["wanGateway"] = in.WanGateway
		}
		if in.LanAddress != "" {
			nodeObj["lanAddress"] = in.LanAddress
		}
		if in.SyncAddress != "" {
			nodeObj["syncAddress"] = in.SyncAddress
		}
		if in.Vrrp != nil {
			nodeObj["vrrp"] = map[string]any{
				"enabled":      in.Vrrp.Enabled,
				"vrid":         in.Vrrp.Vrid,
				"interface":    in.Vrrp.Interface,
				"priority":     in.Vrrp.Priority,
				"nopreempt":    in.Vrrp.Nopreempt,
				"advertIntSec": in.Vrrp.AdvertIntSec,
				"virtualIps":   in.Vrrp.VirtualIps,
			}
		}
		if clonedForwards != nil {
			nodeObj["portForwards"] = clonedForwards
		}

		replaced := false
		for i, nr := range nodesRaw {
			if nm, ok := nr.(map[string]any); ok {
				if idStr, _ := nm["id"].(string); strings.EqualFold(idStr, in.NodeID) {
					// Preserve any existing portForwards unless clone was requested
					if clonedForwards == nil && nm["portForwards"] != nil {
						nodeObj["portForwards"] = nm["portForwards"]
					}
					nodesRaw[i] = nodeObj
					replaced = true
					break
				}
			}
		}
		if !replaced {
			nodesRaw = append(nodesRaw, nodeObj)
		}
		fleetMap["nodes"] = nodesRaw

		outBytes, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			return err
		}
		outBytes = append(outBytes, '\n')
		tmp := sp + ".pair.tmp"
		if err := os.WriteFile(tmp, outBytes, 0o660); err != nil {
			return err
		}
		if normalizeOwnership != nil {
			normalizeOwnership(tmp)
		}
		if err := os.Rename(tmp, sp); err != nil {
			_ = os.Remove(tmp)
			return err
		}
		if normalizeOwnership != nil {
			normalizeOwnership(sp)
		}
	}
	return nil
}

func fleetNodeIDExistsInStateFiles(nodeID string) bool {
	if strings.TrimSpace(nodeID) == "" {
		return false
	}
	for _, sp := range []string{"/etc/eluvixos/state.json", "/var/lib/eluvixos/state.json"} {
		raw, err := os.ReadFile(sp)
		if err != nil {
			continue
		}
		var doc struct {
			Fleet struct {
				Nodes []struct {
					ID string `json:"id"`
				} `json:"nodes"`
			} `json:"fleet"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			continue
		}
		for _, n := range doc.Fleet.Nodes {
			if strings.EqualFold(strings.TrimSpace(n.ID), nodeID) {
				return true
			}
		}
	}
	return false
}
