package engine

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	k3sPairPresetWorkerStorage = "worker-storage"
	k3sPairPresetWorkerCompute = "worker-compute"
	k3sPairPresetHAServer      = "ha-server"

	k3sPairStatusPending        = "pending"
	k3sPairStatusRedeemed       = "redeemed"
	k3sPairStatusBinaryStreamed = "binary-streamed"
	k3sPairStatusJoined         = "joined"
	k3sPairStatusBurned         = "burned"
	k3sPairStatusRevoked        = "revoked"
	k3sPairStatusExpired        = "expired"

	k3sPairDefaultTTLSeconds = 600
	k3sPairMinTTLSeconds     = 300
	k3sPairMaxTTLSeconds     = 1800
	k3sPairMaxFailedAttempts = 5
	k3sPairRateLimitMax      = 3
	k3sPairRateLimitWindow   = 60 * time.Second
	k3sPairBinaryTicketTTL   = 5 * time.Minute
	k3sPairReconcileInterval = 10 * time.Second
	k3sPairReconcileMaxAge   = 30 * time.Minute
)

// K3sPairingError carries an HTTP status code for pairing route mapping.
type K3sPairingError struct {
	StatusCode int
	Message    string
}

func (e *K3sPairingError) Error() string {
	return e.Message
}

func newK3sPairingError(statusCode int, format string, args ...any) error {
	return &K3sPairingError{
		StatusCode: statusCode,
		Message:    fmt.Sprintf(format, args...),
	}
}

type K3sPairCreateRequest struct {
	Preset                  string   `json:"preset"`
	TtlSeconds              int      `json:"ttlSeconds"`
	AllowRemoteSource       bool     `json:"allowRemoteSource"`
	PropagateAdminSshKeys   *bool    `json:"propagateAdminSshKeys,omitempty"`
	EnableServiceLb         *bool    `json:"enableServiceLb,omitempty"`
	ConfigureRegistryMirror *bool    `json:"configureRegistryMirror,omitempty"`
	CustomLabels            []string `json:"customLabels,omitempty"`
	CustomTaints            []string `json:"customTaints,omitempty"`
	RequestedBy             string   `json:"requestedBy,omitempty"`
}

type K3sPairingSessionView struct {
	ID                      string   `json:"id"`
	Code                    string   `json:"code"`
	Preset                  string   `json:"preset"`
	Role                    string   `json:"role"`
	Status                  string   `json:"status"`
	CreatedAt               string   `json:"createdAt"`
	ExpiresAt               string   `json:"expiresAt"`
	TtlRemainingSeconds     int      `json:"ttlRemainingSeconds"`
	FailedAttempts          int      `json:"failedAttempts"`
	MaxAttempts             int      `json:"maxAttempts"`
	AllowRemoteSource       bool     `json:"allowRemoteSource"`
	EnableServiceLb         bool     `json:"enableServiceLb"`
	PropagateAdminSshKeys   bool     `json:"propagateAdminSshKeys"`
	ConfigureRegistryMirror bool     `json:"configureRegistryMirror"`
	TlsSas                  string   `json:"tlsSas"`
	TlsFingerprints         []string `json:"tlsFingerprints"`
	RedeemedByHostname      string   `json:"redeemedByHostname,omitempty"`
	RedeemedByIp            string   `json:"redeemedByIp,omitempty"`
	RedeemedAt              string   `json:"redeemedAt,omitempty"`
	JoinedNodeName          string   `json:"joinedNodeName,omitempty"`
	JoinedAt                string   `json:"joinedAt,omitempty"`
	ServerUrl               string   `json:"serverUrl"`
	NodeLabels              []string `json:"nodeLabels"`
	NodeTaints              []string `json:"nodeTaints"`
}

type K3sPairRedeemRequest struct {
	Code                  string `json:"code"`
	ObservedTlsCertSha256 string `json:"observedTlsCertSha256"`
	Hostname              string `json:"hostname"`
	NodeIp                string `json:"nodeIp,omitempty"`
	Arch                  string `json:"arch,omitempty"`
}

type K3sPairRedeemResponse struct {
	SessionID              string   `json:"sessionId"`
	ClusterName            string   `json:"clusterName"`
	Role                   string   `json:"role"`
	Preset                 string   `json:"preset"`
	ServerUrl              string   `json:"serverUrl"`
	JoinToken              string   `json:"joinToken"`
	ServerCaPem            string   `json:"serverCaPem"`
	ServerCaSha256         string   `json:"serverCaSha256"`
	K3sBinarySha256        string   `json:"k3sBinarySha256"`
	BinaryTicket           string   `json:"binaryTicket"`
	BinaryTicketExpiresAt  string   `json:"binaryTicketExpiresAt"`
	RegistriesYaml         string   `json:"registriesYaml"`
	ClusterCidrs           []string `json:"clusterCidrs"`
	NodeLabels             []string `json:"nodeLabels"`
	NodeTaints             []string `json:"nodeTaints"`
	EnableServiceLb        bool     `json:"enableServiceLb"`
	AdminSshAuthorizedKeys []string `json:"adminSshAuthorizedKeys"`
}

type k3sPairingSession struct {
	id                      string
	normalizedCode          string
	formattedCode           string
	preset                  string
	role                    string
	status                  string
	createdAt               time.Time
	expiresAt               time.Time
	failedAttempts          int
	maxAttempts             int
	allowRemoteSource       bool
	enableServiceLb         bool
	propagateAdminSshKeys   bool
	configureRegistryMirror bool
	requestedBy             string
	schedulingRoles         []string
	customLabelsMap         map[string]string
	nodeLabels              []string
	parsedTaints            []K3sNodeTaint
	nodeTaints              []string
	serverUrl               string
	redeemedByHostname      string
	redeemedByIp            string
	redeemedAt              time.Time
	existingNodesAtRedeem   map[string]bool
	joinedNodeName          string
	joinedAt                time.Time
	binaryTicket            string
	binaryTicketBoundIP     string
	binaryTicketExpiresAt   time.Time
	binaryTicketUsed        bool
}

type k3sPairingHooks struct {
	now                    func() time.Time
	k3sServerDir           string
	certsDir               string
	caddyCertDirs          []string
	sshAuthKeyGlobs        []string
	loopbackDialFn         func() ([]string, error)
	localAddrsFn           func() ([]net.Addr, error)
	probeNodesFn           func(ctx context.Context) ([]K3sNodeInfo, error)
	updateNodeSchedulingFn func(req K3sNodeUpdateRequest) (*K3sNodeInfo, error)
	reconcileInterval      time.Duration
}

type k3sPairingState struct {
	mu                sync.Mutex
	sessions          map[string]*k3sPairingSession
	order             []string
	ipAttempts        map[string][]time.Time
	reconcilerRunning bool
	stopCh            chan struct{}
	hooks             k3sPairingHooks
}

func defaultK3sPairingHooks(m *K3sManager) k3sPairingHooks {
	return k3sPairingHooks{
		now:          time.Now,
		k3sServerDir: "/var/lib/rancher/k3s/server",
		certsDir:     defaultAcmeCertsDir,
		caddyCertDirs: []string{
			"/var/lib/caddy/.local/share/caddy/certificates",
			"/root/.local/share/caddy/certificates",
		},
		sshAuthKeyGlobs: []string{
			"/root/.ssh/authorized_keys",
		},
		loopbackDialFn:         dialLocalhostTLSFingerprints,
		localAddrsFn:           net.InterfaceAddrs,
		probeNodesFn:           probeK3sNodes,
		updateNodeSchedulingFn: m.UpdateNodeScheduling,
		reconcileInterval:      k3sPairReconcileInterval,
	}
}

func newK3sPairingState(m *K3sManager) *k3sPairingState {
	return &k3sPairingState{
		sessions:   make(map[string]*k3sPairingSession),
		ipAttempts: make(map[string][]time.Time),
		stopCh:     make(chan struct{}),
		hooks:      defaultK3sPairingHooks(m),
	}
}

func (m *K3sManager) pairingState() *k3sPairingState {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pairing == nil {
		m.pairing = newK3sPairingState(m)
	}
	return m.pairing
}

// StopPairingReconciler stops the background node-reconciliation goroutine if running.
func (m *K3sManager) StopPairingReconciler() {
	m.mu.Lock()
	p := m.pairing
	m.mu.Unlock()
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stopCh != nil {
		select {
		case <-p.stopCh:
		default:
			close(p.stopCh)
		}
		p.stopCh = make(chan struct{})
		p.reconcilerRunning = false
	}
}

// CreatePairingSession creates a new 6-digit single-use pairing session and returns
// its view with the cleartext code populated (subsequent List calls redact the code).
func (m *K3sManager) CreatePairingSession(req K3sPairCreateRequest) (K3sPairingSessionView, error) {
	p := m.pairingState()

	preset := strings.ToLower(strings.TrimSpace(req.Preset))
	if preset == "" {
		preset = k3sPairPresetWorkerStorage
	}
	var role string
	var schedulingRoles []string
	var defaultServiceLb bool
	switch preset {
	case k3sPairPresetWorkerStorage:
		role = "agent"
		schedulingRoles = []string{"worker", "storage"}
		defaultServiceLb = true
	case k3sPairPresetWorkerCompute:
		role = "agent"
		schedulingRoles = []string{"worker"}
		defaultServiceLb = true
	case k3sPairPresetHAServer:
		role = "server"
		schedulingRoles = nil
		defaultServiceLb = false
	default:
		return K3sPairingSessionView{}, newK3sPairingError(http.StatusBadRequest, "unsupported pairing preset %q: expected worker-storage, worker-compute, or ha-server", req.Preset)
	}

	ttl := req.TtlSeconds
	if ttl <= 0 {
		ttl = k3sPairDefaultTTLSeconds
	}
	if ttl < k3sPairMinTTLSeconds {
		ttl = k3sPairMinTTLSeconds
	}
	if ttl > k3sPairMaxTTLSeconds {
		ttl = k3sPairMaxTTLSeconds
	}

	propagateSSH := true
	if req.PropagateAdminSshKeys != nil {
		propagateSSH = *req.PropagateAdminSshKeys
	}
	enableLB := defaultServiceLb
	if req.EnableServiceLb != nil {
		enableLB = *req.EnableServiceLb
	}
	configureMirror := true
	if req.ConfigureRegistryMirror != nil {
		configureMirror = *req.ConfigureRegistryMirror
	}

	customLabelsMap, customLabelList, err := parseAndValidatePairingLabels(req.CustomLabels)
	if err != nil {
		return K3sPairingSessionView{}, newK3sPairingError(http.StatusBadRequest, "%s", err.Error())
	}
	parsedTaints, normalizedTaintList, err := parseAndValidatePairingTaints(req.CustomTaints)
	if err != nil {
		return K3sPairingSessionView{}, newK3sPairingError(http.StatusBadRequest, "%s", err.Error())
	}

	nodeLabels := buildPairingNodeLabels(preset, enableLB, customLabelList)

	codeNum, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		return K3sPairingSessionView{}, fmt.Errorf("failed to generate pairing code: %w", err)
	}
	n := int(codeNum.Int64())
	normalizedCode := fmt.Sprintf("%06d", n)
	formattedCode := fmt.Sprintf("%03d-%03d", n/1000, n%1000)

	idBytes := make([]byte, 8)
	if _, err := rand.Read(idBytes); err != nil {
		return K3sPairingSessionView{}, fmt.Errorf("failed to generate session ID: %w", err)
	}
	sessionID := "k3s-pair-" + hex.EncodeToString(idBytes)

	p.mu.Lock()
	hooks := p.hooks
	now := hooks.now().UTC()
	p.mu.Unlock()

	fps := collectApplianceTlsFingerprints(hooks)
	sas := formatTlsSas(fps)
	serverURL := deriveServerURL(hooks, "")

	sess := &k3sPairingSession{
		id:                      sessionID,
		normalizedCode:          normalizedCode,
		formattedCode:           formattedCode,
		preset:                  preset,
		role:                    role,
		status:                  k3sPairStatusPending,
		createdAt:               now,
		expiresAt:               now.Add(time.Duration(ttl) * time.Second),
		maxAttempts:             k3sPairMaxFailedAttempts,
		allowRemoteSource:       req.AllowRemoteSource,
		enableServiceLb:         enableLB,
		propagateAdminSshKeys:   propagateSSH,
		configureRegistryMirror: configureMirror,
		requestedBy:             strings.TrimSpace(req.RequestedBy),
		schedulingRoles:         schedulingRoles,
		customLabelsMap:         customLabelsMap,
		nodeLabels:              nodeLabels,
		parsedTaints:            parsedTaints,
		nodeTaints:              normalizedTaintList,
		serverUrl:               serverURL,
	}

	p.mu.Lock()
	p.expirePendingLocked(now)
	p.sessions[sessionID] = sess
	p.order = append(p.order, sessionID)
	view := p.sessionViewLocked(sess, now, sas, fps, true)
	p.mu.Unlock()

	return view, nil
}

// ListPairingSessions returns all pairing sessions newest-first with codes redacted.
func (m *K3sManager) ListPairingSessions() []K3sPairingSessionView {
	p := m.pairingState()
	p.mu.Lock()
	hooks := p.hooks
	now := hooks.now().UTC()
	p.expirePendingLocked(now)
	p.mu.Unlock()

	fps := collectApplianceTlsFingerprints(hooks)
	sas := formatTlsSas(fps)

	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]K3sPairingSessionView, 0, len(p.order))
	for i := len(p.order) - 1; i >= 0; i-- {
		if sess, ok := p.sessions[p.order[i]]; ok {
			out = append(out, p.sessionViewLocked(sess, now, sas, fps, false))
		}
	}
	return out
}

// GetPairingSession returns a single pairing session view with its code redacted.
func (m *K3sManager) GetPairingSession(id string) (K3sPairingSessionView, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return K3sPairingSessionView{}, newK3sPairingError(http.StatusBadRequest, "pairing session id is required")
	}
	p := m.pairingState()
	p.mu.Lock()
	hooks := p.hooks
	now := hooks.now().UTC()
	p.expirePendingLocked(now)
	p.mu.Unlock()

	fps := collectApplianceTlsFingerprints(hooks)
	sas := formatTlsSas(fps)

	p.mu.Lock()
	defer p.mu.Unlock()
	sess, ok := p.sessions[id]
	if !ok {
		return K3sPairingSessionView{}, newK3sPairingError(http.StatusNotFound, "pairing session %q not found", id)
	}
	return p.sessionViewLocked(sess, now, sas, fps, false), nil
}

// RevokePairingSession revokes an active pairing session and invalidates any pending binary ticket.
func (m *K3sManager) RevokePairingSession(id string) (K3sPairingSessionView, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return K3sPairingSessionView{}, newK3sPairingError(http.StatusBadRequest, "pairing session id is required")
	}
	p := m.pairingState()
	p.mu.Lock()
	hooks := p.hooks
	now := hooks.now().UTC()
	p.expirePendingLocked(now)
	sess, ok := p.sessions[id]
	if !ok {
		p.mu.Unlock()
		return K3sPairingSessionView{}, newK3sPairingError(http.StatusNotFound, "pairing session %q not found", id)
	}
	switch sess.status {
	case k3sPairStatusJoined:
		p.mu.Unlock()
		return K3sPairingSessionView{}, newK3sPairingError(http.StatusBadRequest, "pairing session %q has already completed join", id)
	case k3sPairStatusBurned, k3sPairStatusRevoked, k3sPairStatusExpired:
		// Idempotent or keep terminal state
	default:
		sess.status = k3sPairStatusRevoked
		sess.binaryTicketUsed = true
		sess.binaryTicket = ""
	}
	p.mu.Unlock()

	fps := collectApplianceTlsFingerprints(hooks)
	sas := formatTlsSas(fps)

	p.mu.Lock()
	defer p.mu.Unlock()
	return p.sessionViewLocked(sess, now, sas, fps, false), nil
}

// RedeemPairingSession validates a 6-digit pairing code, enforces rate limits, IP allowlist,
// global 5-attempt lockout, and anti-MITM TLS fingerprint pinning before issuing K3s join credentials.
func (m *K3sManager) RedeemPairingSession(req K3sPairRedeemRequest, clientIP string) (K3sPairRedeemResponse, error) {
	parsedIP, normIP, ok := parsePairingIP(clientIP)
	if !ok {
		return K3sPairRedeemResponse{}, newK3sPairingError(http.StatusForbidden, "unrecognized client IP %q", clientIP)
	}

	p := m.pairingState()
	p.mu.Lock()
	hooks := p.hooks
	now := hooks.now().UTC()

	// 1. Per-IP rate limiter (3 attempts per 60s).
	if err := p.checkAndRecordRateLimitLocked(normIP, now); err != nil {
		p.mu.Unlock()
		return K3sPairRedeemResponse{}, err
	}

	// 2. Expire overdue pending sessions and collect active pending sessions.
	p.expirePendingLocked(now)
	var pending []*k3sPairingSession
	for _, id := range p.order {
		if sess, exists := p.sessions[id]; exists && sess.status == k3sPairStatusPending {
			pending = append(pending, sess)
		}
	}
	if len(pending) == 0 {
		p.mu.Unlock()
		return K3sPairRedeemResponse{}, newK3sPairingError(http.StatusNotFound, "no active pairing session")
	}

	// 3. Constant-time comparison against all active pending sessions.
	normCode := normalizePairingCode(req.Code)
	validSyntax := isSixDigits(normCode)
	probeCode := normCode
	if !validSyntax {
		probeCode = "------"
	}

	var matched *k3sPairingSession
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
		p.mu.Unlock()
		if burnedAny {
			return K3sPairRedeemResponse{}, newK3sPairingError(http.StatusForbidden, "invalid pairing code; active pairing sessions burned after %d failed attempts", k3sPairMaxFailedAttempts)
		}
		return K3sPairRedeemResponse{}, newK3sPairingError(http.StatusForbidden, "invalid pairing code")
	}

	// 4. Enforce private/local IP unless allowRemoteSource == true.
	if !matched.allowRemoteSource && !isPrivateOrLocalPairingIP(parsedIP) {
		p.mu.Unlock()
		return K3sPairRedeemResponse{}, newK3sPairingError(http.StatusForbidden, "remote source IP %s is not permitted for this pairing session", normIP)
	}
	p.mu.Unlock()

	// 5. Anti-MITM TLS certificate binding check (outside p.mu to avoid blocking during dial/I/O).
	fps := collectApplianceTlsFingerprints(hooks)
	observed := strings.ToLower(strings.TrimSpace(req.ObservedTlsCertSha256))
	if err := verifyObservedTlsFingerprint(fps, observed); err != nil {
		p.mu.Lock()
		if matched.status == k3sPairStatusPending {
			matched.status = k3sPairStatusBurned
		}
		p.mu.Unlock()
		return K3sPairRedeemResponse{}, newK3sPairingError(http.StatusForbidden, "%s; pairing session burned", err.Error())
	}

	// 6. Gather cluster join materials (outside p.mu).
	joinToken, err := readClusterJoinTokenForPairing(m, hooks)
	if err != nil {
		return K3sPairRedeemResponse{}, newK3sPairingError(http.StatusServiceUnavailable, "cluster join token unavailable: %v", err)
	}

	caPem, caSha256, err := readServerCAForPairing(hooks)
	if err != nil {
		return K3sPairRedeemResponse{}, newK3sPairingError(http.StatusServiceUnavailable, "cluster server CA unavailable: %v", err)
	}

	k3sSHA256 := coreK3sExpectedSHA256()
	ticketBytes := make([]byte, 32)
	if _, err := rand.Read(ticketBytes); err != nil {
		return K3sPairRedeemResponse{}, fmt.Errorf("failed to generate binary ticket: %w", err)
	}
	ticket := hex.EncodeToString(ticketBytes)

	serverURL := deriveServerURL(hooks, normIP)
	registriesYaml := ""
	if matched.configureRegistryMirror {
		registriesYaml = loadOrBuildRegistriesYaml()
	}
	clusterCidrs := deriveClusterCidrs(hooks, parsedIP)
	var sshKeys []string
	if matched.propagateAdminSshKeys {
		sshKeys = collectSanitizedAdminSSHKeys(hooks.sshAuthKeyGlobs)
	}

	hostname := sanitizePairingHostname(req.Hostname)
	// Always bind reconciliation IP to the observed peer IP, never unverified req.NodeIp.
	effectiveNodeIP := normIP
	var existingNodes map[string]bool
	if hooks.probeNodesFn != nil {
		if curNodes, err := hooks.probeNodesFn(context.Background()); err == nil {
			existingNodes = make(map[string]bool, len(curNodes))
			for _, n := range curNodes {
				if n.Name != "" {
					existingNodes[n.Name] = true
				}
			}
		}
	}

	clusterName, _ := os.Hostname()
	clusterName = strings.TrimSpace(clusterName)
	if clusterName == "" {
		clusterName = "axonwall-k3s"
	}

	// 7. Atomically transition session to redeemed.
	p.mu.Lock()
	now = hooks.now().UTC()
	if matched.status != k3sPairStatusPending || now.After(matched.expiresAt) {
		if matched.status == k3sPairStatusPending {
			matched.status = k3sPairStatusExpired
		}
		p.mu.Unlock()
		return K3sPairRedeemResponse{}, newK3sPairingError(http.StatusForbidden, "pairing session is no longer active (%s)", matched.status)
	}
	ticketExpiresAt := now.Add(k3sPairBinaryTicketTTL)
	matched.status = k3sPairStatusRedeemed
	matched.redeemedByHostname = hostname
	matched.redeemedByIp = effectiveNodeIP
	matched.redeemedAt = now
	matched.existingNodesAtRedeem = existingNodes
	matched.serverUrl = serverURL
	matched.binaryTicket = ticket
	matched.binaryTicketBoundIP = normIP
	matched.binaryTicketExpiresAt = ticketExpiresAt
	matched.binaryTicketUsed = false

	nodeLabels := append([]string(nil), matched.nodeLabels...)
	nodeTaints := append([]string(nil), matched.nodeTaints...)
	resp := K3sPairRedeemResponse{
		SessionID:              matched.id,
		ClusterName:            clusterName,
		Role:                   matched.role,
		Preset:                 matched.preset,
		ServerUrl:              serverURL,
		JoinToken:              joinToken,
		ServerCaPem:            caPem,
		ServerCaSha256:         caSha256,
		K3sBinarySha256:        k3sSHA256,
		BinaryTicket:           ticket,
		BinaryTicketExpiresAt:  ticketExpiresAt.Format(time.RFC3339),
		RegistriesYaml:         registriesYaml,
		ClusterCidrs:           clusterCidrs,
		NodeLabels:             nodeLabels,
		NodeTaints:             nodeTaints,
		EnableServiceLb:        matched.enableServiceLb,
		AdminSshAuthorizedKeys: sshKeys,
	}
	p.ensureReconcilerRunningLocked(m)
	p.mu.Unlock()

	return resp, nil
}

// ConsumeBinaryTicket validates a single-use bearer ticket, verifies the bundled k3s binary
// against its pinned SHA-256, marks the session as binary-streamed, and returns the binary path and digest.
func (m *K3sManager) ConsumeBinaryTicket(ticket, clientIP string) (string, string, error) {
	ticket = strings.TrimSpace(ticket)
	if ticket == "" {
		return "", "", newK3sPairingError(http.StatusUnauthorized, "missing binary download bearer ticket")
	}
	parsedIP, _, ok := parsePairingIP(clientIP)
	if !ok {
		return "", "", newK3sPairingError(http.StatusForbidden, "unrecognized client IP %q", clientIP)
	}

	p := m.pairingState()
	p.mu.Lock()
	hooks := p.hooks
	now := hooks.now().UTC()

	var matched *k3sPairingSession
	for _, id := range p.order {
		sess, exists := p.sessions[id]
		if !exists || sess.binaryTicket == "" {
			continue
		}
		if len(ticket) == len(sess.binaryTicket) &&
			subtle.ConstantTimeCompare([]byte(ticket), []byte(sess.binaryTicket)) == 1 {
			matched = sess
		}
	}

	if matched == nil {
		p.mu.Unlock()
		return "", "", newK3sPairingError(http.StatusUnauthorized, "invalid binary download ticket")
	}
	if matched.status == k3sPairStatusBurned || matched.status == k3sPairStatusRevoked {
		p.mu.Unlock()
		return "", "", newK3sPairingError(http.StatusForbidden, "pairing session is %s", matched.status)
	}
	if matched.binaryTicketUsed {
		p.mu.Unlock()
		return "", "", newK3sPairingError(http.StatusForbidden, "binary download ticket has already been used")
	}
	if now.After(matched.binaryTicketExpiresAt) {
		p.mu.Unlock()
		return "", "", newK3sPairingError(http.StatusForbidden, "binary download ticket expired")
	}
	if !isSameClientOrSubnet(parsedIP, matched.binaryTicketBoundIP) {
		p.mu.Unlock()
		return "", "", newK3sPairingError(http.StatusForbidden, "binary download ticket is not valid from IP %s", parsedIP.String())
	}
	p.mu.Unlock()

	// Verify bundled k3s binary against bundled.json and manifest pin before consuming ticket.
	binPath := coreK3sBinaryPath()
	if !isExecutableFile(binPath) {
		return "", "", newK3sPairingError(http.StatusServiceUnavailable, "bundled k3s binary not staged at %s", binPath)
	}
	pluginDir := filepath.Dir(filepath.Dir(binPath))
	if err := verifyBundledBinaryFile(pluginDir, "core-k3s", "k3s", filepath.Join("bin", "k3s")); err != nil {
		return "", "", newK3sPairingError(http.StatusServiceUnavailable, "bundled k3s binary failed verification: %v", err)
	}
	verifiedSum, err := sha256File(binPath)
	if err != nil {
		return "", "", newK3sPairingError(http.StatusServiceUnavailable, "failed to hash k3s binary: %v", err)
	}

	p.mu.Lock()
	if matched.binaryTicketUsed {
		p.mu.Unlock()
		return "", "", newK3sPairingError(http.StatusForbidden, "binary download ticket has already been used")
	}
	matched.binaryTicketUsed = true
	if matched.status == k3sPairStatusRedeemed {
		matched.status = k3sPairStatusBinaryStreamed
	}
	p.mu.Unlock()

	return binPath, verifiedSum, nil
}

// ReconcilePairedNodesOnce executes a single pass matching active redeemed/binary-streamed
// sessions against live cluster nodes and applying roles, enablelb, custom labels, and taints.
func (m *K3sManager) ReconcilePairedNodesOnce(ctx context.Context) bool {
	p := m.pairingState()
	p.mu.Lock()
	hooks := p.hooks
	now := hooks.now().UTC()
	type pendingTarget struct {
		sess      *k3sPairingSession
		nodeRoles []string
		labels    map[string]string
		taints    []K3sNodeTaint
	}
	var targets []pendingTarget
	stillActive := false
	for _, id := range p.order {
		sess, exists := p.sessions[id]
		if !exists {
			continue
		}
		if sess.status != k3sPairStatusRedeemed && sess.status != k3sPairStatusBinaryStreamed {
			continue
		}
		if !sess.redeemedAt.IsZero() && now.Sub(sess.redeemedAt) > k3sPairReconcileMaxAge {
			continue
		}
		stillActive = true
		labelsCopy := make(map[string]string, len(sess.customLabelsMap)+1)
		for k, v := range sess.customLabelsMap {
			labelsCopy[k] = v
		}
		if sess.enableServiceLb {
			labelsCopy["svccontroller.k3s.cattle.io/enablelb"] = "true"
		} else {
			labelsCopy["svccontroller.k3s.cattle.io/enablelb"] = "false"
		}
		taintsCopy := append([]K3sNodeTaint(nil), sess.parsedTaints...)
		rolesCopy := append([]string(nil), sess.schedulingRoles...)
		targets = append(targets, pendingTarget{
			sess:      sess,
			nodeRoles: rolesCopy,
			labels:    labelsCopy,
			taints:    taintsCopy,
		})
	}
	p.mu.Unlock()

	if !stillActive || len(targets) == 0 {
		return false
	}

	nodes, err := hooks.probeNodesFn(ctx)
	if err != nil {
		return true
	}

	for _, t := range targets {
		matchedNode, ok := matchK3sNodeForSessionExcluding(nodes, t.sess.redeemedByIp, t.sess.redeemedByHostname, t.sess.existingNodesAtRedeem)
		if !ok {
			continue
		}
		req := K3sNodeUpdateRequest{
			NodeName:     matchedNode.Name,
			Roles:        t.nodeRoles,
			CustomLabels: t.labels,
			Taints:       t.taints,
		}
		if _, err := hooks.updateNodeSchedulingFn(req); err != nil {
			slog.Warn("K3s pairing reconciler failed to label/taint joined node",
				"sessionId", t.sess.id, "node", matchedNode.Name, "error", err)
			continue
		}
		p.mu.Lock()
		if t.sess.status == k3sPairStatusRedeemed || t.sess.status == k3sPairStatusBinaryStreamed {
			t.sess.status = k3sPairStatusJoined
			t.sess.joinedNodeName = matchedNode.Name
			t.sess.joinedAt = hooks.now().UTC()
		}
		p.mu.Unlock()
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	nowAfter := hooks.now().UTC()
	for _, id := range p.order {
		sess, exists := p.sessions[id]
		if !exists {
			continue
		}
		if (sess.status == k3sPairStatusRedeemed || sess.status == k3sPairStatusBinaryStreamed) &&
			(sess.redeemedAt.IsZero() || nowAfter.Sub(sess.redeemedAt) <= k3sPairReconcileMaxAge) {
			return true
		}
	}
	return false
}

func (p *k3sPairingState) ensureReconcilerRunningLocked(m *K3sManager) {
	if p.reconcilerRunning {
		return
	}
	p.reconcilerRunning = true
	stopCh := p.stopCh
	interval := p.hooks.reconcileInterval
	if interval <= 0 {
		interval = k3sPairReconcileInterval
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
				keepRunning := m.ReconcilePairedNodesOnce(ctx)
				cancel()
				if !keepRunning {
					p.mu.Lock()
					p.reconcilerRunning = false
					p.mu.Unlock()
					return
				}
			}
		}
	}()
}

func (p *k3sPairingState) expirePendingLocked(now time.Time) {
	for _, sess := range p.sessions {
		if sess.status == k3sPairStatusPending && !now.Before(sess.expiresAt) {
			sess.status = k3sPairStatusExpired
		}
	}
}

func (p *k3sPairingState) checkAndRecordRateLimitLocked(ip string, now time.Time) error {
	cutoff := now.Add(-k3sPairRateLimitWindow)
	if len(p.ipAttempts) > 1024 {
		for k, times := range p.ipAttempts {
			var kept []time.Time
			for _, ts := range times {
				if ts.After(cutoff) {
					kept = append(kept, ts)
				}
			}
			if len(kept) == 0 {
				delete(p.ipAttempts, k)
			} else {
				p.ipAttempts[k] = kept
			}
		}
	}
	var recent []time.Time
	for _, ts := range p.ipAttempts[ip] {
		if ts.After(cutoff) {
			recent = append(recent, ts)
		}
	}
	if len(recent) >= k3sPairRateLimitMax {
		p.ipAttempts[ip] = recent
		return newK3sPairingError(http.StatusTooManyRequests, "rate limit exceeded: maximum %d pairing attempts per %s from %s", k3sPairRateLimitMax, k3sPairRateLimitWindow, ip)
	}
	recent = append(recent, now)
	p.ipAttempts[ip] = recent
	return nil
}

func (p *k3sPairingState) sessionViewLocked(sess *k3sPairingSession, now time.Time, sas string, fps []string, includeCode bool) K3sPairingSessionView {
	code := "•••-•••"
	if includeCode {
		code = sess.formattedCode
	}
	ttlRemaining := 0
	if sess.status == k3sPairStatusPending || sess.status == k3sPairStatusRedeemed || sess.status == k3sPairStatusBinaryStreamed {
		if sess.expiresAt.After(now) {
			ttlRemaining = int(math.Ceil(sess.expiresAt.Sub(now).Seconds()))
		}
	}
	var redeemedAt, joinedAt string
	if !sess.redeemedAt.IsZero() {
		redeemedAt = sess.redeemedAt.Format(time.RFC3339)
	}
	if !sess.joinedAt.IsZero() {
		joinedAt = sess.joinedAt.Format(time.RFC3339)
	}
	fpsCopy := make([]string, len(fps))
	copy(fpsCopy, fps)
	labelsCopy := append([]string{}, sess.nodeLabels...)
	taintsCopy := append([]string{}, sess.nodeTaints...)
	if labelsCopy == nil {
		labelsCopy = []string{}
	}
	if taintsCopy == nil {
		taintsCopy = []string{}
	}
	return K3sPairingSessionView{
		ID:                      sess.id,
		Code:                    code,
		Preset:                  sess.preset,
		Role:                    sess.role,
		Status:                  sess.status,
		CreatedAt:               sess.createdAt.Format(time.RFC3339),
		ExpiresAt:               sess.expiresAt.Format(time.RFC3339),
		TtlRemainingSeconds:     ttlRemaining,
		FailedAttempts:          sess.failedAttempts,
		MaxAttempts:             sess.maxAttempts,
		AllowRemoteSource:       sess.allowRemoteSource,
		EnableServiceLb:         sess.enableServiceLb,
		PropagateAdminSshKeys:   sess.propagateAdminSshKeys,
		ConfigureRegistryMirror: sess.configureRegistryMirror,
		TlsSas:                  sas,
		TlsFingerprints:         fpsCopy,
		RedeemedByHostname:      sess.redeemedByHostname,
		RedeemedByIp:            sess.redeemedByIp,
		RedeemedAt:              redeemedAt,
		JoinedNodeName:          sess.joinedNodeName,
		JoinedAt:                joinedAt,
		ServerUrl:               sess.serverUrl,
		NodeLabels:              labelsCopy,
		NodeTaints:              taintsCopy,
	}
}

func coreK3sExpectedSHA256() string {
	def, ok := lookupPluginDefinition("core-k3s")
	if !ok {
		return ""
	}
	for _, b := range def.Binaries {
		if b.Name == "k3s" {
			return strings.ToLower(strings.TrimSpace(b.SHA256))
		}
	}
	return ""
}

func parseAndValidatePairingLabels(raw []string) (map[string]string, []string, error) {
	if len(raw) == 0 {
		return nil, nil, nil
	}
	labelMap := make(map[string]string, len(raw))
	var list []string
	for _, entry := range raw {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" {
			continue
		}
		k, v, hasEq := strings.Cut(trimmed, "=")
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if !hasEq {
			return nil, nil, fmt.Errorf("invalid custom label %q: expected key=value", entry)
		}
		if !validK8sLabelOrTaintKey(k) {
			return nil, nil, fmt.Errorf("invalid custom label key %q", k)
		}
		if isProtectedSystemLabelKey(k) {
			return nil, nil, fmt.Errorf("cannot modify protected system label %q", k)
		}
		if !validK8sLabelOrTaintValue(v) {
			return nil, nil, fmt.Errorf("invalid custom label value %q for key %q", v, k)
		}
		labelMap[k] = v
		list = append(list, k+"="+v)
	}
	return labelMap, list, nil
}

func parseAndValidatePairingTaints(raw []string) ([]K3sNodeTaint, []string, error) {
	if len(raw) == 0 {
		return nil, nil, nil
	}
	var taints []K3sNodeTaint
	var list []string
	for _, entry := range raw {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" {
			continue
		}
		lastColon := strings.LastIndex(trimmed, ":")
		if lastColon <= 0 || lastColon == len(trimmed)-1 {
			return nil, nil, fmt.Errorf("invalid custom taint %q: expected key=value:Effect or key:Effect", entry)
		}
		keyVal := trimmed[:lastColon]
		effect := strings.TrimSpace(trimmed[lastColon+1:])
		key, val, _ := strings.Cut(keyVal, "=")
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		if !validK8sLabelOrTaintKey(key) {
			return nil, nil, fmt.Errorf("invalid custom taint key %q", key)
		}
		if isSystemManagedConditionTaintKey(key) {
			return nil, nil, fmt.Errorf("cannot modify system-managed taint %q", key)
		}
		if !validK8sLabelOrTaintValue(val) {
			return nil, nil, fmt.Errorf("invalid custom taint value %q for key %q", val, key)
		}
		if !validK8sTaintEffect(effect) {
			return nil, nil, fmt.Errorf("invalid custom taint effect %q for key %q", effect, key)
		}
		taints = append(taints, K3sNodeTaint{Key: key, Value: val, Effect: effect})
		if val == "" {
			list = append(list, fmt.Sprintf("%s:%s", key, effect))
		} else {
			list = append(list, fmt.Sprintf("%s=%s:%s", key, val, effect))
		}
	}
	return taints, list, nil
}

func buildPairingNodeLabels(preset string, enableLB bool, customLabels []string) []string {
	var labels []string
	switch preset {
	case k3sPairPresetWorkerStorage:
		labels = append(labels,
			"node-role.kubernetes.io/worker=worker",
			"node-role.kubernetes.io/storage=storage",
			"axonwall.io/role=k3s-storage",
		)
	case k3sPairPresetWorkerCompute:
		labels = append(labels,
			"node-role.kubernetes.io/worker=worker",
			"axonwall.io/role=k3s-compute",
		)
	}
	if enableLB {
		labels = append(labels, "svccontroller.k3s.cattle.io/enablelb=true")
	} else {
		labels = append(labels, "svccontroller.k3s.cattle.io/enablelb=false")
	}
	labels = append(labels, customLabels...)
	return labels
}

func normalizePairingCode(raw string) string {
	cleaned := strings.TrimSpace(raw)
	cleaned = strings.ReplaceAll(cleaned, "-", "")
	cleaned = strings.ReplaceAll(cleaned, " ", "")
	return cleaned
}

func isSixDigits(s string) bool {
	if len(s) != 6 {
		return false
	}
	for i := 0; i < 6; i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func parsePairingIP(raw string) (net.IP, string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, "", false
	}
	if idx := strings.IndexByte(s, ','); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	ip := net.ParseIP(s)
	if ip == nil {
		return nil, "", false
	}
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	return ip, ip.String(), true
}

var cgnatIPNet = func() *net.IPNet {
	_, ipNet, _ := net.ParseCIDR("100.64.0.0/10")
	return ipNet
}()

func isPrivateOrLocalPairingIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil && cgnatIPNet != nil && cgnatIPNet.Contains(ip4) {
		return true
	}
	return false
}

func isSameClientOrSubnet(clientIP net.IP, boundIPStr string) bool {
	boundIP, _, ok := parsePairingIP(boundIPStr)
	if !ok || clientIP == nil {
		return false
	}
	if clientIP.Equal(boundIP) {
		return true
	}
	c4, b4 := clientIP.To4(), boundIP.To4()
	if c4 != nil && b4 != nil {
		return c4[0] == b4[0] && c4[1] == b4[1] && c4[2] == b4[2]
	}
	c16, b16 := clientIP.To16(), boundIP.To16()
	if c16 != nil && b16 != nil && c4 == nil && b4 == nil {
		return bytes.Equal(c16[:8], b16[:8])
	}
	return false
}

func collectApplianceTlsFingerprints(hooks k3sPairingHooks) []string {
	seen := make(map[string]bool)
	var out []string
	addFP := func(fp string) {
		fp = strings.ToLower(strings.TrimSpace(fp))
		if len(fp) != 64 || seen[fp] {
			return
		}
		seen[fp] = true
		out = append(out, fp)
	}

	if hooks.certsDir != "" {
		for _, pattern := range []string{"*.crt", "*.pem"} {
			matches, err := filepath.Glob(filepath.Join(hooks.certsDir, pattern))
			if err != nil {
				continue
			}
			sort.Strings(matches)
			for _, p := range matches {
				base := strings.ToLower(filepath.Base(p))
				if base == "ca.crt" || base == "ca.pem" ||
					strings.HasPrefix(base, "ui-client.") ||
					strings.HasPrefix(base, "release-signing") ||
					strings.HasPrefix(base, "uki-sign") {
					continue
				}
				for _, fp := range extractLeafCertSHA256FromPEMFile(p) {
					addFP(fp)
				}
			}
		}
	}

	for _, dir := range hooks.caddyCertDirs {
		if dir == "" {
			continue
		}
		_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
			if err != nil || d == nil || d.IsDir() {
				return nil
			}
			ext := strings.ToLower(filepath.Ext(d.Name()))
			if ext != ".crt" && ext != ".pem" {
				return nil
			}
			for _, fp := range extractLeafCertSHA256FromPEMFile(path) {
				addFP(fp)
			}
			return nil
		})
	}

	if hooks.loopbackDialFn != nil {
		if fps, err := hooks.loopbackDialFn(); err == nil {
			for _, fp := range fps {
				addFP(fp)
			}
		}
	}

	return out
}

func extractLeafCertSHA256FromPEMFile(path string) []string {
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 {
		return nil
	}
	var allCerts []*x509.Certificate
	var leafCerts []*x509.Certificate
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		allCerts = append(allCerts, cert)
		if !cert.IsCA {
			leafCerts = append(leafCerts, cert)
		}
	}
	// If the file contains non-CA leaf certs (e.g. a fullchain PEM), prefer them;
	// if it has a single self-signed cert (openssl req -x509 defaults to CA:TRUE), accept it.
	chosen := leafCerts
	if len(chosen) == 0 && len(allCerts) == 1 {
		chosen = allCerts
	}
	out := make([]string, 0, len(chosen))
	for _, c := range chosen {
		sum := sha256.Sum256(c.Raw)
		out = append(out, hex.EncodeToString(sum[:]))
	}
	return out
}

func dialLocalhostTLSFingerprints() ([]string, error) {
	dialer := &net.Dialer{Timeout: 1 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", "127.0.0.1:443", &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // probing local appliance leaf cert fingerprint for anti-MITM pinning
	})
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil, fmt.Errorf("no peer certificates on 127.0.0.1:443")
	}
	sum := sha256.Sum256(certs[0].Raw)
	return []string{hex.EncodeToString(sum[:])}, nil
}

func formatTlsSas(fps []string) string {
	if len(fps) == 0 || len(fps[0]) < 12 {
		return ""
	}
	fp := strings.ToUpper(fps[0])
	return fp[0:4] + "-" + fp[4:8] + "-" + fp[8:12]
}

func verifyObservedTlsFingerprint(activeFPs []string, observed string) error {
	if len(activeFPs) == 0 {
		if observed == "" {
			// HTTP-only dev box with no local TLS certificates: allow only when caller also observed no TLS.
			return nil
		}
		return errors.New("unexpected TLS certificate observed on HTTP-only appliance (possible MITM)")
	}
	if observed == "" {
		return errors.New("observedTlsCertSha256 is required when appliance TLS certificates are active")
	}
	if len(observed) != 64 {
		return errors.New("invalid observedTlsCertSha256 format: expected 64 hex characters")
	}
	matched := false
	for _, fp := range activeFPs {
		if len(fp) == 64 && subtle.ConstantTimeCompare([]byte(observed), []byte(fp)) == 1 {
			matched = true
		}
	}
	if !matched {
		return errors.New("observedTlsCertSha256 does not match any active appliance TLS certificate")
	}
	return nil
}

func readClusterJoinTokenForPairing(m *K3sManager, hooks k3sPairingHooks) (string, error) {
	if hooks.k3sServerDir != "" && hooks.k3sServerDir != "/var/lib/rancher/k3s/server" {
		for _, p := range []string{
			filepath.Join(hooks.k3sServerDir, "node-token"),
			filepath.Join(hooks.k3sServerDir, "token"),
			filepath.Join(k3sStateDir, "k3s-join.token"),
		} {
			if data, err := os.ReadFile(p); err == nil {
				if tok := strings.TrimSpace(string(data)); tok != "" {
					return tok, nil
				}
			}
		}
		return "", fmt.Errorf("k3s node-token not yet generated")
	}
	return m.GetClusterNodeToken()
}

func readServerCAForPairing(hooks k3sPairingHooks) (string, string, error) {
	serverDir := hooks.k3sServerDir
	if serverDir == "" {
		serverDir = "/var/lib/rancher/k3s/server"
	}
	caPath := filepath.Join(serverDir, "tls", "server-ca.crt")
	data, err := os.ReadFile(caPath)
	if err != nil {
		return "", "", err
	}
	pemStr := strings.TrimSpace(string(data))
	if pemStr == "" {
		return "", "", fmt.Errorf("server-ca.crt is empty")
	}
	if block, _ := pem.Decode(data); block != nil && block.Type == "CERTIFICATE" {
		sum := sha256.Sum256(block.Bytes)
		return pemStr + "\n", hex.EncodeToString(sum[:]), nil
	}
	sum := sha256.Sum256([]byte(pemStr))
	return pemStr + "\n", hex.EncodeToString(sum[:]), nil
}

func loadOrBuildRegistriesYaml() string {
	regPath := filepath.Join(k3sEtcDir, "registries.yaml")
	if data, err := os.ReadFile(regPath); err == nil {
		trimmed := strings.TrimSpace(string(data))
		if trimmed != "" {
			return trimmed + "\n"
		}
	}
	return "mirrors:\n  \"localhost:5001\":\n    endpoint:\n      - \"http://127.0.0.1:5001\"\n"
}

func deriveServerURL(hooks k3sPairingHooks, clientIP string) string {
	parsedClient, _, okClient := parsePairingIP(clientIP)
	var fallbackIP string
	var sameSubnetIP string

	if hooks.localAddrsFn != nil {
		if addrs, err := hooks.localAddrsFn(); err == nil {
			for _, addr := range addrs {
				ipNet, ok := addr.(*net.IPNet)
				if !ok || ipNet.IP == nil || ipNet.IP.IsLoopback() || ipNet.IP.IsLinkLocalUnicast() || ipNet.IP.IsLinkLocalMulticast() {
					continue
				}
				ip4 := ipNet.IP.To4()
				if ip4 == nil {
					continue
				}
				if fallbackIP == "" {
					fallbackIP = ip4.String()
				}
				if okClient && ipNet.Contains(parsedClient) {
					sameSubnetIP = ip4.String()
					break
				}
			}
		}
	}

	host := sameSubnetIP
	if host == "" {
		if okClient && parsedClient.IsLoopback() {
			host = "127.0.0.1"
		} else if fallbackIP != "" {
			host = fallbackIP
		} else {
			host = "127.0.0.1"
		}
	}
	return "https://" + net.JoinHostPort(host, "6443")
}

func deriveClusterCidrs(hooks k3sPairingHooks, clientIP net.IP) []string {
	seen := make(map[string]bool)
	var cidrs []string
	addCIDR := func(c string) {
		if c != "" && !seen[c] {
			seen[c] = true
			cidrs = append(cidrs, c)
		}
	}

	if hooks.localAddrsFn != nil {
		if addrs, err := hooks.localAddrsFn(); err == nil {
			for _, addr := range addrs {
				ipNet, ok := addr.(*net.IPNet)
				if !ok || ipNet.IP == nil || ipNet.IP.IsLoopback() || ipNet.IP.IsLinkLocalUnicast() || ipNet.IP.IsLinkLocalMulticast() {
					continue
				}
				network := (&net.IPNet{IP: ipNet.IP.Mask(ipNet.Mask), Mask: ipNet.Mask}).String()
				addCIDR(network)
			}
		}
	}

	if clientIP != nil && !clientIP.IsLoopback() && !clientIP.IsLinkLocalUnicast() {
		covered := false
		for _, c := range cidrs {
			if _, ipNet, err := net.ParseCIDR(c); err == nil && ipNet.Contains(clientIP) {
				covered = true
				break
			}
		}
		if !covered {
			if ip4 := clientIP.To4(); ip4 != nil {
				mask := net.CIDRMask(24, 32)
				addCIDR((&net.IPNet{IP: ip4.Mask(mask), Mask: mask}).String())
			} else if ip16 := clientIP.To16(); ip16 != nil {
				mask := net.CIDRMask(64, 128)
				addCIDR((&net.IPNet{IP: ip16.Mask(mask), Mask: mask}).String())
			}
		}
	}

	sort.Strings(cidrs)
	if cidrs == nil {
		cidrs = []string{}
	}
	return cidrs
}

var allowedSSHKeyTypes = map[string]bool{
	"ssh-ed25519":                        true,
	"ssh-rsa":                            true,
	"ecdsa-sha2-nistp256":                true,
	"ecdsa-sha2-nistp384":                true,
	"ecdsa-sha2-nistp521":                true,
	"sk-ssh-ed25519@openssh.com":         true,
	"sk-ecdsa-sha2-nistp256@openssh.com": true,
	"ssh-dss":                            true,
}

func sanitizeSSHAuthorizedKeyLine(raw string) (string, bool) {
	line := strings.TrimSpace(raw)
	if line == "" || strings.HasPrefix(line, "#") {
		return "", false
	}
	for _, r := range line {
		if r < 0x20 || r == 0x7f {
			return "", false
		}
	}
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return "", false
	}
	keyType := fields[0]
	if !allowedSSHKeyTypes[keyType] {
		return "", false
	}
	b64 := fields[1]
	decoded, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(decoded) < 16 {
		return "", false
	}
	if len(fields) == 2 {
		return keyType + " " + b64, true
	}
	comment := strings.Join(fields[2:], " ")
	if len(comment) > 128 {
		comment = comment[:128]
	}
	return keyType + " " + b64 + " " + comment, true
}

type verifiedSSHKeySource struct {
	path        string
	expectedUID uint32
	checkUID    bool
}

func resolvePrivilegedAdminSSHKeySources() []verifiedSSHKeySource {
	adminUsers := map[string]bool{"root": true}
	if grpData, err := os.ReadFile("/etc/group"); err == nil {
		scanner := bufio.NewScanner(bytes.NewReader(grpData))
		for scanner.Scan() {
			parts := strings.Split(strings.TrimSpace(scanner.Text()), ":")
			if len(parts) < 4 {
				continue
			}
			switch parts[0] {
			case "axonwall-admin", "sudo", "wheel":
				for _, m := range strings.Split(parts[3], ",") {
					if u := strings.TrimSpace(m); u != "" {
						adminUsers[u] = true
					}
				}
			}
		}
	}
	var sources []verifiedSSHKeySource
	if pwData, err := os.ReadFile("/etc/passwd"); err == nil {
		scanner := bufio.NewScanner(bytes.NewReader(pwData))
		for scanner.Scan() {
			parts := strings.Split(strings.TrimSpace(scanner.Text()), ":")
			if len(parts) < 6 || !adminUsers[parts[0]] {
				continue
			}
			uid, err := strconv.ParseUint(parts[2], 10, 32)
			if err != nil {
				continue
			}
			home := strings.TrimSpace(parts[5])
			if home == "" || !filepath.IsAbs(home) {
				continue
			}
			sources = append(sources, verifiedSSHKeySource{
				path:        filepath.Join(home, ".ssh", "authorized_keys"),
				expectedUID: uint32(uid),
				checkUID:    true,
			})
		}
	}
	return sources
}

func readSafeAuthorizedKeysFile(src verifiedSSHKeySource) ([]byte, bool) {
	sshDir := filepath.Dir(src.path)
	homeDir := filepath.Dir(sshDir)
	for _, d := range []string{homeDir, sshDir} {
		di, err := os.Lstat(d)
		if err != nil || di.Mode()&os.ModeSymlink != 0 || !di.IsDir() {
			return nil, false
		}
	}
	f, err := os.OpenFile(src.path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o022 != 0 {
		return nil, false
	}
	if src.checkUID {
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != src.expectedUID {
			return nil, false
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return nil, false
	}
	return data, true
}

func collectSanitizedAdminSSHKeys(globs []string) []string {
	seen := make(map[string]bool)
	var out []string
	var sources []verifiedSSHKeySource
	seenPath := make(map[string]bool)
	addSrc := func(s verifiedSSHKeySource) {
		if s.path != "" && !seenPath[s.path] {
			seenPath[s.path] = true
			sources = append(sources, s)
		}
	}
	isDefaultOnly := len(globs) == 1 && globs[0] == "/root/.ssh/authorized_keys"
	if isDefaultOnly || len(globs) == 0 {
		for _, s := range resolvePrivilegedAdminSSHKeySources() {
			addSrc(s)
		}
	}
	for _, g := range globs {
		if g == "" || strings.Contains(g, "/home/*/") {
			continue
		}
		if matches, err := filepath.Glob(g); err == nil {
			sort.Strings(matches)
			for _, m := range matches {
				checkUID := m == "/root/.ssh/authorized_keys"
				addSrc(verifiedSSHKeySource{path: m, expectedUID: 0, checkUID: checkUID})
			}
		}
	}
	for _, src := range sources {
		data, ok := readSafeAuthorizedKeysFile(src)
		if !ok {
			continue
		}
		scanner := bufio.NewScanner(bytes.NewReader(data))
		for scanner.Scan() {
			if clean, ok := sanitizeSSHAuthorizedKeyLine(scanner.Text()); ok && !seen[clean] {
				seen[clean] = true
				out = append(out, clean)
			}
		}
	}
	if out == nil {
		out = []string{}
	}
	return out
}

func sanitizePairingHostname(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) > 253 {
		s = s[:253]
	}
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '.' || r == '_' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func shortHostname(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	if idx := strings.IndexByte(s, '.'); idx > 0 {
		return s[:idx]
	}
	return s
}

func matchK3sNodeForSession(nodes []K3sNodeInfo, redeemedIP, redeemedHostname string) (K3sNodeInfo, bool) {
	return matchK3sNodeForSessionExcluding(nodes, redeemedIP, redeemedHostname, nil)
}

func matchK3sNodeForSessionExcluding(nodes []K3sNodeInfo, redeemedIP, redeemedHostname string, exclude map[string]bool) (K3sNodeInfo, bool) {
	if redeemedIP != "" {
		for _, n := range nodes {
			if exclude != nil && exclude[n.Name] {
				continue
			}
			if n.InternalIp == redeemedIP || n.IpAddress == redeemedIP {
				return n, true
			}
		}
	}
	if redeemedHostname != "" {
		for _, n := range nodes {
			if exclude != nil && exclude[n.Name] {
				continue
			}
			if strings.EqualFold(n.Name, redeemedHostname) {
				return n, true
			}
		}
	}
	return K3sNodeInfo{}, false
}
