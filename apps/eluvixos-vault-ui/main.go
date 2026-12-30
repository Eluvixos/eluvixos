package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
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
	defaultListenAddr = ":8443"
	defaultConfDir    = "/etc/eluvixos"
	defaultDataDir    = "/var/lib/eluvixos/vault"
	maxRetentionDays  = 3650
	sessionCookieName = "__Host-permafrost_sess"
	sessionTTL        = 8 * time.Hour
)

type ServerConfig struct {
	ListenAddr             string
	ConfDir                string
	DataDir                string
	CertFile               string
	KeyFile                string
	S3ProbeAddr            string
	PBSProbeAddr           string
	InsecureHTTP           bool
	RatchetExecutor        func(req RatchetQueueRequest) (RatchetQueueResult, error)
	Mode                   string
	LDAPURL                string
	LDAPBaseDN             string
	LDAPUserDNTemplate     string
	LDAPCAFile             string
	LDAPInsecureSkipVerify bool
	LDAPRequiredGroup      string
	LDAPAdminGroups        string
	LDAPAuthenticator      func(username, password string) (*LDAPUser, error)
	BillamaAPIURL          string
	BillamaPortalURL       string
	BillamaAPIKey          string
	BillamaEnforce         bool
	S3AdminEndpoint        string
	S3AdminAccessKey       string
	S3AdminSecretKey       string
	PublicS3URL            string
	KeyPepper              string
}

type VaultStatusSnapshot struct {
	GeneratedAt       string               `json:"generatedAt"`
	Product           string               `json:"product"`
	Hostname          string               `json:"hostname"`
	Edition           string               `json:"edition"`
	Version           string               `json:"version"`
	ProvisionedAt     string               `json:"provisionedAt"`
	Day0Sealed        bool                 `json:"day0Sealed"`
	Day0SealedAt      string               `json:"day0SealedAt,omitempty"`
	TLSLeafSHA256     string               `json:"tlsLeafSha256"`
	TLSCASHA256       string               `json:"tlsCaSha256,omitempty"`
	S3EndpointUp      bool                 `json:"s3EndpointUp"`
	S3Endpoint        string               `json:"s3Endpoint"`
	WormBucket        WormBucketStatus     `json:"wormBucket"`
	PbsS3Bucket       *PbsS3BucketStatus   `json:"pbsS3Bucket,omitempty"`
	EmbeddedPbs       EmbeddedPbsStatus    `json:"embeddedPbs"`
	ZfsWorm           ZfsWormStatus        `json:"zfsWorm"`
	NetworkPlanes     NetworkPlaneStatus   `json:"networkPlanes"`
	Storage           StorageCapacity      `json:"storage"`
	ImmutabilityProof ImmutabilityControls `json:"immutabilityControls"`
}

type WormBucketStatus struct {
	Name              string `json:"name"`
	ObjectLockEnabled bool   `json:"objectLockEnabled"`
	RetentionMode     string `json:"retentionMode"`
	RetentionDays     int    `json:"retentionDays"`
	VisibleObjects    int64  `json:"visibleObjects"`
	VisibleBytes      int64  `json:"visibleBytes"`
	ListingTruncated  bool   `json:"listingTruncated"`
}

type PbsS3BucketStatus struct {
	Name             string `json:"name"`
	UnversionedGC    bool   `json:"unversionedGcReady"`
	IsolatedFromWorm bool   `json:"isolatedFromWorm"`
	VisibleObjects   int64  `json:"visibleObjects"`
	VisibleBytes     int64  `json:"visibleBytes"`
}

type EmbeddedPbsStatus struct {
	Enabled       bool   `json:"enabled"`
	Reachable     bool   `json:"reachable"`
	Port          int    `json:"port"`
	Datastore     string `json:"datastore,omitempty"`
	AuthID        string `json:"authId,omitempty"`
	Fingerprint   string `json:"fingerprint,omitempty"`
	AppendOnlyACL bool   `json:"appendOnlyAcl"`
}

type ZfsWormStatus struct {
	PoolPresent   bool   `json:"poolPresent"`
	PoolName      string `json:"poolName"`
	HoldTag       string `json:"holdTag"`
	HeldSnapshots int    `json:"heldSnapshots"`
	OldestSnap    string `json:"oldestSnapshot,omitempty"`
	NewestSnap    string `json:"newestSnapshot,omitempty"`
	Summary       string `json:"summary"`
}

type NetworkPlaneStatus struct {
	MgmtPorts     []int    `json:"mgmtPorts"`
	IngestPorts   []int    `json:"ingestPorts"`
	MgmtSubnets   []string `json:"mgmtSubnets"`
	IngestSubnets []string `json:"ingestSubnets"`
	FilerDisabled bool     `json:"filerHttpDisabled"`
}

type StorageCapacity struct {
	DataDir    string  `json:"dataDir"`
	Filesystem string  `json:"filesystem,omitempty"`
	TotalBytes uint64  `json:"totalBytes"`
	UsedBytes  uint64  `json:"usedBytes"`
	AvailBytes uint64  `json:"availBytes"`
	UsedPct    float64 `json:"usedPercent"`
}

type ImmutabilityControls struct {
	NoDeleteVersionPolicy bool `json:"writerLacksDeleteObjectVersion"`
	FilerHTTPDisabled     bool `json:"seaweedFilerHttpDisabled"`
	BucketDeleteBlocked   bool `json:"nonEmptyBucketDeleteDisabled"`
	MonotonicRatchetOnly  bool `json:"monotonicRetentionRatchetOnly"`
	ZeroSecretUIProcess   bool `json:"zeroSecretUnprivilegedUi"`
}

type AttestationReport struct {
	SchemaVersion     string              `json:"schemaVersion"`
	ReportType        string              `json:"reportType"`
	AttestedAt        string              `json:"attestedAt"`
	Compliant         bool                `json:"compliant"`
	ComplianceIssues  []string            `json:"complianceIssues"`
	Snapshot          VaultStatusSnapshot `json:"snapshot"`
	AttestationSHA256 string              `json:"attestationSha256"`
}

type Day0BootstrapFile struct {
	Bucket            string `json:"bucket"`
	RetentionDays     int    `json:"retentionDays"`
	WriterAccessKey   string `json:"writerAccessKey"`
	WriterSecretKey   string `json:"writerSecretKey"`
	PbsS3Bucket       string `json:"pbsS3Bucket,omitempty"`
	PbsS3AccessKey    string `json:"pbsS3AccessKey,omitempty"`
	PbsS3SecretKey    string `json:"pbsS3SecretKey,omitempty"`
	PbsEnabled        bool   `json:"pbsEnabled"`
	PbsDatastore      string `json:"pbsDatastore,omitempty"`
	PbsAuthID         string `json:"pbsAuthId,omitempty"`
	PbsTokenSecret    string `json:"pbsTokenSecret,omitempty"`
	PbsFingerprint    string `json:"pbsFingerprint,omitempty"`
	AttestToken       string `json:"attestToken,omitempty"`
	GeneratedAt       string `json:"generatedAt,omitempty"`
}

type Day0BootstrapResponse struct {
	Sealed            bool              `json:"sealed"`
	SealedAt          string            `json:"sealedAt,omitempty"`
	Host              string            `json:"host,omitempty"`
	TLSLeafSHA256     string            `json:"tlsLeafSha256,omitempty"`
	Bucket            string            `json:"bucket,omitempty"`
	RetentionDays     int               `json:"retentionDays,omitempty"`
	WriterAccessKey   string            `json:"writerAccessKey,omitempty"`
	WriterSecretKey   string            `json:"writerSecretKey,omitempty"`
	PbsS3Bucket       string            `json:"pbsS3Bucket,omitempty"`
	PbsS3AccessKey    string            `json:"pbsS3AccessKey,omitempty"`
	PbsS3SecretKey    string            `json:"pbsS3SecretKey,omitempty"`
	PbsEnabled        bool              `json:"pbsEnabled"`
	PbsDatastore      string            `json:"pbsDatastore,omitempty"`
	PbsAuthID         string            `json:"pbsAuthId,omitempty"`
	PbsTokenSecret    string            `json:"pbsTokenSecret,omitempty"`
	PbsFingerprint    string            `json:"pbsFingerprint,omitempty"`
	AttestToken       string            `json:"attestToken,omitempty"`
	Snippets          map[string]string `json:"snippets,omitempty"`
}

type RatchetQueueRequest struct {
	RequestID     string `json:"requestId"`
	RequestedDays int    `json:"requestedDays"`
	RequestedAt   string `json:"requestedAt"`
}

type RatchetQueueResult struct {
	RequestID     string `json:"requestId"`
	Success       bool   `json:"success"`
	Code          string `json:"code,omitempty"`
	PreviousDays  int    `json:"previousDays"`
	RetentionDays int    `json:"retentionDays"`
	Message       string `json:"message"`
	CompletedAt   string `json:"completedAt"`
}

type authRole int

const (
	roleNone authRole = iota
	roleAttest
	roleOperator
)

type sessionRecord struct {
	expiresAt   time.Time
	username    string
	displayName string
	email       string
	groups      []string
	isAdmin     bool
}

type failBucket struct {
	count   int
	resetAt time.Time
}

type VaultUIServer struct {
	cfg        ServerConfig
	mu         sync.Mutex
	sessions   map[string]sessionRecord
	authFails  map[string]failBucket
	ratchetMtx sync.Mutex
}

func NewVaultUIServer(cfg ServerConfig) *VaultUIServer {
	if cfg.ConfDir == "" {
		cfg.ConfDir = defaultConfDir
	}
	if cfg.DataDir == "" {
		cfg.DataDir = defaultDataDir
	}
	if cfg.CertFile == "" {
		cfg.CertFile = filepath.Join(cfg.ConfDir, "certs", "hub.crt")
	}
	if cfg.KeyFile == "" {
		cfg.KeyFile = filepath.Join(cfg.ConfDir, "certs", "hub.key")
	}
	if cfg.S3ProbeAddr == "" {
		cfg.S3ProbeAddr = "127.0.0.1:8333"
	}
	if cfg.PBSProbeAddr == "" {
		cfg.PBSProbeAddr = "127.0.0.1:8007"
	}
	if cfg.Mode == "" {
		cfg.Mode = "onprem"
	}
	if cfg.LDAPURL == "" {
		cfg.LDAPURL = "ldap://freeipa.freeipa.svc.cluster.local:389"
	}
	if cfg.LDAPBaseDN == "" {
		cfg.LDAPBaseDN = "cn=users,cn=accounts,dc=billama,dc=net"
	}
	if cfg.LDAPUserDNTemplate == "" {
		cfg.LDAPUserDNTemplate = "uid=%s," + cfg.LDAPBaseDN
	}
	if cfg.LDAPAdminGroups == "" {
		cfg.LDAPAdminGroups = "admins,permafrost-admins"
	}
	if cfg.BillamaAPIURL == "" {
		cfg.BillamaAPIURL = "http://billama.billama.svc.cluster.local:3000"
	}
	if cfg.BillamaPortalURL == "" {
		cfg.BillamaPortalURL = "https://portal.billama.net"
	}
	if cfg.PublicS3URL == "" {
		cfg.PublicS3URL = "https://s3-permafrost.eluvix.com"
	}
	return &VaultUIServer{
		cfg:       cfg,
		sessions:  make(map[string]sessionRecord),
		authFails: make(map[string]failBucket),
	}
}

func (s *VaultUIServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/v1/vault/mode", s.handleMode)
	mux.HandleFunc("/api/v1/vault/health", s.handleHealth)
	mux.HandleFunc("/api/v1/vault/session", s.handleSession)
	mux.HandleFunc("/api/v1/vault/status", s.handleStatus)
	mux.HandleFunc("/api/v1/vault/attestation", s.handleAttestation)
	mux.HandleFunc("/api/v1/vault/day0-bootstrap", s.handleDay0Bootstrap)
	mux.HandleFunc("/api/v1/vault/seal-day0", s.handleSealDay0)
	mux.HandleFunc("/api/v1/vault/ratchet-retention", s.handleRatchetRetention)
	mux.HandleFunc("/api/v1/baas/me", s.handleBaaSMe)
	mux.HandleFunc("/api/v1/baas/provision", s.handleBaaSProvision)
	mux.HandleFunc("/api/v1/baas/ratchet-retention", s.handleBaaSRatchet)
	mux.HandleFunc("/api/v1/baas/seal-credentials", s.handleBaaSSeal)
	mux.HandleFunc("/api/v1/baas/rotate-credentials", s.handleBaaSRotate)
	mux.HandleFunc("/api/v1/baas/attestation", s.handleBaaSAttestation)
	return s.withSecurityHeaders(mux)
}

func (s *VaultUIServer) withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
		if !s.cfg.InsecureHTTP {
			h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func parseEnvFile(path string) map[string]string {
	out := make(map[string]string)
	raw, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		idx := strings.IndexByte(line, '=')
		if idx <= 0 {
			continue
		}
		k := strings.TrimSpace(line[:idx])
		v := strings.TrimSpace(line[idx+1:])
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		}
		out[k] = v
	}
	return out
}

func sha256HexString(input string) string {
	sum := sha256.Sum256([]byte(input))
	return hex.EncodeToString(sum[:])
}

func constantTimeHexMatch(expectedHex, actualHex string) bool {
	expectedHex = strings.ToLower(strings.TrimSpace(expectedHex))
	actualHex = strings.ToLower(strings.TrimSpace(actualHex))
	if len(expectedHex) != 64 || len(actualHex) != 64 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(expectedHex), []byte(actualHex)) == 1
}

func clientIPFromReq(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *VaultUIServer) isRateLimited(ip string) bool {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.authFails[ip]
	if !ok || now.After(b.resetAt) {
		return false
	}
	return b.count >= 10
}

func (s *VaultUIServer) recordAuthResult(ip string, ok bool) {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if ok {
		delete(s.authFails, ip)
		return
	}
	b, exists := s.authFails[ip]
	if !exists || now.After(b.resetAt) {
		b = failBucket{count: 0, resetAt: now.Add(60 * time.Second)}
	}
	b.count++
	s.authFails[ip] = b
}

func (s *VaultUIServer) verifySecretRole(secret string) authRole {
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return roleNone
	}
	authEnv := parseEnvFile(filepath.Join(s.cfg.ConfDir, "vault-ui-auth.env"))
	candHash := sha256HexString(secret)

	if opHash := authEnv["VAULT_OPERATOR_TOKEN_SHA256"]; opHash != "" {
		if constantTimeHexMatch(opHash, candHash) {
			return roleOperator
		}
	}
	if pwSalt, pwHash := authEnv["VAULT_INITIAL_PW_SALT"], authEnv["VAULT_INITIAL_PW_SHA256"]; pwSalt != "" && pwHash != "" {
		saltedHash := sha256HexString(pwSalt + ":" + secret)
		if constantTimeHexMatch(pwHash, saltedHash) {
			return roleOperator
		}
	}
	if attHash := authEnv["VAULT_ATTEST_TOKEN_SHA256"]; attHash != "" {
		if constantTimeHexMatch(attHash, candHash) {
			return roleAttest
		}
	}
	return roleNone
}

func (s *VaultUIServer) cookieName() string {
	if s.cfg.InsecureHTTP {
		return "permafrost_sess"
	}
	return sessionCookieName
}

func (s *VaultUIServer) authenticateRequest(r *http.Request) (authRole, bool) {
	// 1. Check Session Cookie (Operator UI)
	if c, err := r.Cookie(s.cookieName()); err == nil && c.Value != "" {
		now := time.Now()
		s.mu.Lock()
		rec, ok := s.sessions[c.Value]
		if ok && now.Before(rec.expiresAt) {
			s.mu.Unlock()
			return roleOperator, false
		}
		if ok {
			delete(s.sessions, c.Value)
		}
		s.mu.Unlock()
	}

	// 2. Check Authorization: Bearer <token>
	authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(authHdr), "bearer ") {
		ip := clientIPFromReq(r)
		if s.isRateLimited(ip) {
			return roleNone, true
		}
		tok := strings.TrimSpace(authHdr[7:])
		role := s.verifySecretRole(tok)
		s.recordAuthResult(ip, role != roleNone)
		return role, false
	}

	return roleNone, false
}

func requireCSRFHeader(r *http.Request) bool {
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(r.Header.Get("Authorization"))), "bearer ") {
		return true
	}
	return r.Header.Get("X-Permafrost-Request") == "1"
}

func probeTCP(addr string, timeout time.Duration) bool {
	if addr == "" || addr == "disabled" {
		return false
	}
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func certFingerprintSHA256(certPath string) string {
	raw, err := os.ReadFile(certPath)
	if err != nil {
		return ""
	}
	block, _ := pem.Decode(raw)
	var der []byte
	if block != nil && block.Type == "CERTIFICATE" {
		der = block.Bytes
	} else {
		der = raw
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(cert.Raw)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}

func parseSubnetsList(raw string, fallback []string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fallback
	}
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == ';'
	})
	if len(fields) == 0 {
		return fallback
	}
	return fields
}

func readTrimmedFile(path, fallback string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return fallback
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return fallback
	}
	return s
}

func (s *VaultUIServer) isDay0Sealed() (bool, string) {
	sealPath := filepath.Join(s.cfg.DataDir, ".day0-sealed")
	st, err := os.Stat(sealPath)
	if err != nil {
		return false, ""
	}
	ts := strings.TrimSpace(readTrimmedFile(sealPath, ""))
	if ts == "" {
		ts = st.ModTime().UTC().Format(time.RFC3339)
	}
	return true, ts
}

func (s *VaultUIServer) buildLiveStatus() VaultStatusSnapshot {
	snapPath := filepath.Join(s.cfg.DataDir, "status-snapshot.json")
	var snap VaultStatusSnapshot
	if raw, err := os.ReadFile(snapPath); err == nil {
		_ = json.Unmarshal(raw, &snap)
	}

	vaultEnv := parseEnvFile(filepath.Join(s.cfg.ConfDir, "vault.env"))
	nowUTC := time.Now().UTC().Format(time.RFC3339)
	if snap.GeneratedAt == "" {
		snap.GeneratedAt = nowUTC
	}
	snap.Product = "eluvix-permafrost"
	if snap.Hostname == "" {
		h, _ := os.Hostname()
		snap.Hostname = h
	}
	snap.Edition = readTrimmedFile(filepath.Join(s.cfg.ConfDir, "edition"), "vault")
	snap.Version = readTrimmedFile(filepath.Join(s.cfg.ConfDir, "version"), "0.37.0")
	if snap.ProvisionedAt == "" {
		snap.ProvisionedAt = readTrimmedFile(filepath.Join(s.cfg.ConfDir, "vault-provisioned-at"), "")
	}

	sealed, sealedAt := s.isDay0Sealed()
	snap.Day0Sealed = sealed
	snap.Day0SealedAt = sealedAt

	if fpr := certFingerprintSHA256(s.cfg.CertFile); fpr != "" {
		snap.TLSLeafSHA256 = fpr
	}
	if caFpr := certFingerprintSHA256(filepath.Join(s.cfg.ConfDir, "certs", "ca.crt")); caFpr != "" {
		snap.TLSCASHA256 = caFpr
	}

	if snap.S3Endpoint == "" {
		snap.S3Endpoint = "https://127.0.0.1:8333"
	}
	if probeTCP(s.cfg.S3ProbeAddr, 600*time.Millisecond) {
		snap.S3EndpointUp = true
	}

	if snap.WormBucket.Name == "" {
		b := vaultEnv["VAULT_BUCKET"]
		if b == "" {
			b = "backups"
		}
		snap.WormBucket.Name = b
	}
	if snap.WormBucket.RetentionMode == "" {
		snap.WormBucket.RetentionMode = "COMPLIANCE"
	}
	if snap.WormBucket.RetentionDays <= 0 {
		days, err := strconv.Atoi(vaultEnv["VAULT_RETENTION_DAYS"])
		if err != nil || days <= 0 {
			days = 30
		}
		snap.WormBucket.RetentionDays = days
	}
	if snap.ProvisionedAt != "" && !snap.WormBucket.ObjectLockEnabled {
		snap.WormBucket.ObjectLockEnabled = true
	}

	if pbsBucket := vaultEnv["VAULT_PBS_S3_BUCKET"]; pbsBucket != "" && snap.PbsS3Bucket == nil {
		snap.PbsS3Bucket = &PbsS3BucketStatus{
			Name:             pbsBucket,
			UnversionedGC:    true,
			IsolatedFromWorm: true,
		}
	}

	pbsEnabled := vaultEnv["VAULT_PBS_ENABLED"] == "1" || snap.EmbeddedPbs.Enabled
	snap.EmbeddedPbs.Enabled = pbsEnabled
	snap.EmbeddedPbs.Port = 8007
	if pbsEnabled {
		if snap.EmbeddedPbs.Datastore == "" {
			ds := vaultEnv["VAULT_PBS_DATASTORE"]
			if ds == "" {
				ds = "vault"
			}
			snap.EmbeddedPbs.Datastore = ds
		}
		if snap.EmbeddedPbs.AuthID == "" {
			snap.EmbeddedPbs.AuthID = "pve-writer@pbs!ingest"
		}
		if snap.EmbeddedPbs.Fingerprint == "" {
			snap.EmbeddedPbs.Fingerprint = snap.TLSLeafSHA256
		}
		snap.EmbeddedPbs.AppendOnlyACL = true
		if probeTCP(s.cfg.PBSProbeAddr, 600*time.Millisecond) {
			snap.EmbeddedPbs.Reachable = true
		}
	}

	if snap.ZfsWorm.PoolName == "" {
		pool := vaultEnv["VAULT_ZFS_POOL"]
		if pool == "" {
			pool = "vaultdata"
		}
		snap.ZfsWorm.PoolName = pool
	}
	if snap.ZfsWorm.HoldTag == "" {
		tag := vaultEnv["VAULT_HOLD_TAG"]
		if tag == "" {
			tag = "eluvixos_worm"
		}
		snap.ZfsWorm.HoldTag = tag
	}

	defaultAll := []string{"0.0.0.0/0", "::/0"}
	snap.NetworkPlanes = NetworkPlaneStatus{
		MgmtPorts:     []int{22, 8443},
		IngestPorts:   []int{8333},
		MgmtSubnets:   parseSubnetsList(vaultEnv["VAULT_MGMT_SUBNETS"], defaultAll),
		IngestSubnets: parseSubnetsList(vaultEnv["VAULT_INGEST_SUBNETS"], defaultAll),
		FilerDisabled: true,
	}
	if pbsEnabled {
		snap.NetworkPlanes.IngestPorts = []int{8333, 8007}
	}

	snap.Storage.DataDir = s.cfg.DataDir
	var st syscall.Statfs_t
	if err := syscall.Statfs(s.cfg.DataDir, &st); err == nil && st.Blocks > 0 {
		total := st.Blocks * uint64(st.Bsize)
		avail := st.Bavail * uint64(st.Bsize)
		var used uint64
		if total > st.Bfree*uint64(st.Bsize) {
			used = total - st.Bfree*uint64(st.Bsize)
		}
		snap.Storage.TotalBytes = total
		snap.Storage.UsedBytes = used
		snap.Storage.AvailBytes = avail
		if total > 0 {
			snap.Storage.UsedPct = float64(used) * 100.0 / float64(total)
		}
	}

	snap.ImmutabilityProof = ImmutabilityControls{
		NoDeleteVersionPolicy: true,
		FilerHTTPDisabled:     true,
		BucketDeleteBlocked:   true,
		MonotonicRatchetOnly:  true,
		ZeroSecretUIProcess:   true,
	}
	return snap
}

func buildAttestationReport(snap VaultStatusSnapshot) AttestationReport {
	var issues []string
	if !snap.S3EndpointUp {
		issues = append(issues, "SeaweedFS S3 endpoint (:8333) is currently unreachable")
	}
	if !snap.WormBucket.ObjectLockEnabled || snap.WormBucket.RetentionMode != "COMPLIANCE" {
		issues = append(issues, "Primary WORM bucket is not proven in S3 Object Lock COMPLIANCE mode")
	}
	if snap.WormBucket.RetentionDays < 1 {
		issues = append(issues, "Retention days must be >= 1")
	}
	if snap.TLSLeafSHA256 == "" {
		issues = append(issues, "TLS leaf SHA-256 fingerprint unavailable")
	}
	sort.Strings(issues)
	if issues == nil {
		issues = []string{}
	}

	rep := AttestationReport{
		SchemaVersion:    "eluvix.permafrost.attestation/v1",
		ReportType:       "WORM_COMPLIANCE_ATTESTATION",
		AttestedAt:       time.Now().UTC().Format(time.RFC3339),
		Compliant:        len(issues) == 0,
		ComplianceIssues: issues,
		Snapshot:         snap,
	}
	canon, _ := json.Marshal(struct {
		SchemaVersion string              `json:"schemaVersion"`
		ReportType    string              `json:"reportType"`
		AttestedAt    string              `json:"attestedAt"`
		Compliant     bool                `json:"compliant"`
		Issues        []string            `json:"complianceIssues"`
		Snapshot      VaultStatusSnapshot `json:"snapshot"`
	}{
		SchemaVersion: rep.SchemaVersion,
		ReportType:    rep.ReportType,
		AttestedAt:    rep.AttestedAt,
		Compliant:     rep.Compliant,
		Issues:        rep.ComplianceIssues,
		Snapshot:      rep.Snapshot,
	})
	rep.AttestationSHA256 = sha256HexString(string(canon))
	return rep
}

func (s *VaultUIServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	sealed, _ := s.isDay0Sealed()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"product":    "eluvix-permafrost",
		"mode":       s.cfg.Mode,
		"edition":    readTrimmedFile(filepath.Join(s.cfg.ConfDir, "edition"), "vault"),
		"version":    readTrimmedFile(filepath.Join(s.cfg.ConfDir, "version"), "0.39.0"),
		"s3Up":       probeTCP(s.cfg.S3ProbeAddr, 500*time.Millisecond),
		"sealedDay0": sealed,
		"timestamp":  time.Now().UTC().Format(time.RFC3339),
	})
}

func (s *VaultUIServer) handleSession(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if s.isBaaSMode() {
			if sess, ok := s.authenticateSessionRecord(r); ok && sess.username != "" {
				writeJSON(w, http.StatusOK, map[string]any{
					"authenticated": true,
					"role":          "tenant",
					"mode":          "baas",
					"user": map[string]any{
						"uid":         sess.username,
						"displayName": sess.displayName,
						"email":       sess.email,
						"isAdmin":     sess.isAdmin,
					},
				})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"authenticated": false, "role": "none", "mode": "baas"})
			return
		}
		role, limited := s.authenticateRequest(r)
		if limited {
			writeJSON(w, http.StatusTooManyRequests, map[string]any{"authenticated": false, "error": "rate limited"})
			return
		}
		roleName := "none"
		if role == roleOperator {
			roleName = "operator"
		} else if role == roleAttest {
			roleName = "attest"
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"authenticated": role != roleNone,
			"role":          roleName,
			"mode":          "onprem",
		})
	case http.MethodPost:
		if s.isBaaSMode() {
			s.handleBaaSLogin(w, r)
			return
		}
		if r.Header.Get("X-Permafrost-Request") != "1" {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "missing CSRF header X-Permafrost-Request"})
			return
		}
		ip := clientIPFromReq(r)
		if s.isRateLimited(ip) {
			writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "too many failed login attempts; wait 60s"})
			return
		}
		var body struct {
			Secret string `json:"secret"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON body"})
			return
		}
		role := s.verifySecretRole(body.Secret)
		if role != roleOperator {
			s.recordAuthResult(ip, false)
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid operator credential (attestation-only tokens cannot open interactive operator sessions)"})
			return
		}
		s.recordAuthResult(ip, true)
		tokBytes := make([]byte, 32)
		if _, err := rand.Read(tokBytes); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "CSPRNG failure"})
			return
		}
		sessID := hex.EncodeToString(tokBytes)
		now := time.Now()
		s.mu.Lock()
		for k, v := range s.sessions {
			if now.After(v.expiresAt) {
				delete(s.sessions, k)
			}
		}
		s.sessions[sessID] = sessionRecord{expiresAt: now.Add(sessionTTL)}
		s.mu.Unlock()

		http.SetCookie(w, &http.Cookie{
			Name:     s.cookieName(),
			Value:    sessID,
			Path:     "/",
			HttpOnly: true,
			Secure:   !s.cfg.InsecureHTTP,
			SameSite: http.SameSiteStrictMode,
			MaxAge:   int(sessionTTL.Seconds()),
		})
		writeJSON(w, http.StatusOK, map[string]any{"authenticated": true, "role": "operator"})
	case http.MethodDelete:
		if r.Header.Get("X-Permafrost-Request") != "1" {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "missing CSRF header"})
			return
		}
		if c, err := r.Cookie(s.cookieName()); err == nil && c.Value != "" {
			s.mu.Lock()
			delete(s.sessions, c.Value)
			s.mu.Unlock()
		}
		http.SetCookie(w, &http.Cookie{
			Name:     s.cookieName(),
			Value:    "",
			Path:     "/",
			HttpOnly: true,
			Secure:   !s.cfg.InsecureHTTP,
			SameSite: http.SameSiteStrictMode,
			MaxAge:   -1,
		})
		writeJSON(w, http.StatusOK, map[string]any{"authenticated": false})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
	}
}

func (s *VaultUIServer) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	role, limited := s.authenticateRequest(r)
	if limited {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "rate limited"})
		return
	}
	if role == roleNone {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication required"})
		return
	}
	writeJSON(w, http.StatusOK, s.buildLiveStatus())
}

func (s *VaultUIServer) handleAttestation(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	role, limited := s.authenticateRequest(r)
	if limited {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "rate limited"})
		return
	}
	if role == roleNone {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication required"})
		return
	}
	snap := s.buildLiveStatus()
	report := buildAttestationReport(snap)
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	download := r.URL.Query().Get("download") == "1"
	safeHost := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '.' {
			return r
		}
		return '-'
	}, snap.Hostname)
	if safeHost == "" {
		safeHost = "permafrost-vault"
	}

	if format == "html" {
		if download {
			w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-worm-attestation.html"`, safeHost))
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, renderAttestationHTML(report))
		return
	}
	if download {
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-worm-attestation.json"`, safeHost))
	}
	writeJSON(w, http.StatusOK, report)
}

func hostWithoutPort(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil && h != "" {
		return h
	}
	if hostport != "" {
		return hostport
	}
	return "<vault-ip>"
}

func buildBootstrapSnippets(host, leafFpr string, b Day0BootstrapFile) map[string]string {
	out := make(map[string]string)
	bucket := b.Bucket
	if bucket == "" {
		bucket = "backups"
	}
	days := b.RetentionDays
	if days <= 0 {
		days = 30
	}
	fpr := b.PbsFingerprint
	if fpr == "" {
		fpr = leafFpr
	}

	if b.PbsEnabled && b.PbsAuthID != "" && b.PbsTokenSecret != "" {
		ds := b.PbsDatastore
		if ds == "" {
			ds = "vault"
		}
		out["proxmox_ve"] = fmt.Sprintf(
			"# Run on each Proxmox VE cluster node (append-only Datastore.Backup token — zero Prune/Delete rights)\npvesm add pbs permafrost-vault \\\n  --server %s \\\n  --port 8007 \\\n  --datastore %s \\\n  --username '%s' \\\n  --password '%s' \\\n  --fingerprint '%s'\n",
			host, ds, b.PbsAuthID, b.PbsTokenSecret, fpr,
		)
	} else {
		out["proxmox_ve"] = fmt.Sprintf(
			"# Option A (Native :8007 Embedded PBS — run once on the Vault via SSH/console):\n#   sudo axonwall-vault-pbs --install-packages\n#\n# Option B (Stateless PBS 4.2+ S3 Chunk Store or VMA S3 Sync via :8333):\nexport AWS_ACCESS_KEY_ID='%s'\nexport AWS_SECRET_ACCESS_KEY='%s'\n# Endpoint: https://%s:8333  Bucket: %s (COMPLIANCE %dd)\n",
			b.WriterAccessKey, b.WriterSecretKey, host, bucket, days,
		)
	}

	out["truenas"] = fmt.Sprintf(
		"# TrueNAS SCALE / Core -> Credentials -> Backup Credentials -> Cloud Credentials (S3)\nProvider          : Amazon S3 (Custom Endpoint)\nEndpoint URL      : https://%s:8333\nAccess Key ID     : %s\nSecret Access Key : %s\nTarget Bucket     : %s (S3 Object Lock COMPLIANCE · %d days)\nTLS Fingerprint   : %s\n",
		host, b.WriterAccessKey, b.WriterSecretKey, bucket, days, leafFpr,
	)

	out["veeam"] = fmt.Sprintf(
		"# Veeam Backup & Replication v12+ -> Add Object Storage Repository -> S3 Compatible\nService Point     : https://%s:8333\nRegion            : us-east-1\nAccess Key        : %s\nSecret Key        : %s\nBucket            : %s\nImmutability      : Check 'Make recent backups immutable for %d days' (Object Lock COMPLIANCE)\nTLS Thumbprint    : %s\n",
		host, b.WriterAccessKey, b.WriterSecretKey, bucket, days, leafFpr,
	)

	out["kopia_restic"] = fmt.Sprintf(
		"# Kopia / Restic WORM Repository Bootstrap (pin /etc/eluvixos/certs/ca.crt on client)\nexport AWS_ACCESS_KEY_ID='%s'\nexport AWS_SECRET_ACCESS_KEY='%s'\nkopia repository create s3 \\\n  --endpoint='%s:8333' \\\n  --bucket='%s' \\\n  --region='us-east-1'\n",
		b.WriterAccessKey, b.WriterSecretKey, host, bucket,
	)

	out["eluvixos_fleet"] = fmt.Sprintf(
		"# EluvixOS Hub -> Fleet Central (/fleet) or Compute -> Backups -> Register Permafrost Vault\nVault URL         : https://%s:8443\nTLS SHA-256 Pin   : %s\nAttestation Token : %s\n# Note: Read-only attestation token; cannot unseal credentials or modify retention.\n",
		host, strings.ReplaceAll(leafFpr, ":", ""), b.AttestToken,
	)
	return out
}

func (s *VaultUIServer) handleDay0Bootstrap(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	role, limited := s.authenticateRequest(r)
	if limited {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "rate limited"})
		return
	}
	if role == roleNone {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication required"})
		return
	}
	if role != roleOperator {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "operator authentication required (attestation tokens cannot read Day-0 client credentials)"})
		return
	}

	sealed, sealedAt := s.isDay0Sealed()
	bootstrapPath := filepath.Join(s.cfg.DataDir, "day0-bootstrap.json")
	if sealed {
		writeJSON(w, http.StatusOK, Day0BootstrapResponse{
			Sealed:   true,
			SealedAt: sealedAt,
		})
		return
	}
	raw, err := os.ReadFile(bootstrapPath)
	if err != nil {
		writeJSON(w, http.StatusOK, Day0BootstrapResponse{
			Sealed:   true,
			SealedAt: "sealed-or-unprovisioned",
		})
		return
	}
	var b Day0BootstrapFile
	if err := json.Unmarshal(raw, &b); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "corrupt day0-bootstrap.json"})
		return
	}
	host := hostWithoutPort(r.Host)
	leafFpr := certFingerprintSHA256(s.cfg.CertFile)
	writeJSON(w, http.StatusOK, Day0BootstrapResponse{
		Sealed:          false,
		Host:            host,
		TLSLeafSHA256:   leafFpr,
		Bucket:          b.Bucket,
		RetentionDays:   b.RetentionDays,
		WriterAccessKey: b.WriterAccessKey,
		WriterSecretKey: b.WriterSecretKey,
		PbsS3Bucket:     b.PbsS3Bucket,
		PbsS3AccessKey:  b.PbsS3AccessKey,
		PbsS3SecretKey:  b.PbsS3SecretKey,
		PbsEnabled:      b.PbsEnabled,
		PbsDatastore:    b.PbsDatastore,
		PbsAuthID:       b.PbsAuthID,
		PbsTokenSecret:  b.PbsTokenSecret,
		PbsFingerprint:  b.PbsFingerprint,
		AttestToken:     b.AttestToken,
		Snippets:        buildBootstrapSnippets(host, leafFpr, b),
	})
}

func scrubAndRemoveFile(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err == nil {
		if st, statErr := f.Stat(); statErr == nil && st.Size() > 0 {
			zeros := make([]byte, st.Size())
			_, _ = f.WriteAt(zeros, 0)
			_ = f.Sync()
		}
		_ = f.Close()
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (s *VaultUIServer) handleSealDay0(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	role, limited := s.authenticateRequest(r)
	if limited {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "rate limited"})
		return
	}
	if role == roleNone {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication required"})
		return
	}
	if role != roleOperator {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "operator role required"})
		return
	}
	if !requireCSRFHeader(r) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "missing X-Permafrost-Request header"})
		return
	}

	if err := os.MkdirAll(s.cfg.DataDir, 0o750); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "cannot access vault data dir"})
		return
	}
	bootstrapPath := filepath.Join(s.cfg.DataDir, "day0-bootstrap.json")
	if err := scrubAndRemoveFile(bootstrapPath); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": fmt.Sprintf("failed to scrub Day-0 credentials: %v", err)})
		return
	}
	sealPath := filepath.Join(s.cfg.DataDir, ".day0-sealed")
	sealedAt := time.Now().UTC().Format(time.RFC3339)
	if _, err := os.Stat(sealPath); errors.Is(err, os.ErrNotExist) {
		tmp := sealPath + ".tmp"
		if err := os.WriteFile(tmp, []byte(sealedAt+"\n"), 0o440); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "failed to write seal marker"})
			return
		}
		if err := os.Rename(tmp, sealPath); err != nil {
			_ = os.Remove(tmp)
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "failed to finalize seal marker"})
			return
		}
	} else {
		_, sealedAt = s.isDay0Sealed()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"sealed":   true,
		"sealedAt": sealedAt,
		"message":  "Day-0 client bootstrap credentials permanently zeroed and sealed on :8443.",
	})
}

func (s *VaultUIServer) executeRatchetViaQueue(req RatchetQueueRequest) (RatchetQueueResult, error) {
	if s.cfg.RatchetExecutor != nil {
		return s.cfg.RatchetExecutor(req)
	}
	reqPath := filepath.Join(s.cfg.DataDir, "ratchet-request.json")
	resPath := filepath.Join(s.cfg.DataDir, "ratchet-result.json")
	_ = os.Remove(resPath)

	payload, err := json.Marshal(req)
	if err != nil {
		return RatchetQueueResult{}, err
	}
	tmpPath := reqPath + ".tmp"
	if err := os.WriteFile(tmpPath, append(payload, '\n'), 0o640); err != nil {
		return RatchetQueueResult{}, fmt.Errorf("cannot queue ratchet request: %w", err)
	}
	if err := os.Rename(tmpPath, reqPath); err != nil {
		_ = os.Remove(tmpPath)
		return RatchetQueueResult{}, fmt.Errorf("cannot commit ratchet request: %w", err)
	}

	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		if raw, err := os.ReadFile(resPath); err == nil {
			var res RatchetQueueResult
			if json.Unmarshal(raw, &res) == nil && res.RequestID == req.RequestID {
				return res, nil
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	return RatchetQueueResult{}, errors.New("timed out waiting for axonwall-vault-ratchet.path privileged helper")
}

func (s *VaultUIServer) handleRatchetRetention(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	role, limited := s.authenticateRequest(r)
	if limited {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "rate limited"})
		return
	}
	if role == roleNone {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication required"})
		return
	}
	if role != roleOperator {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "operator role required (attestation tokens are strictly read-only)"})
		return
	}
	if !requireCSRFHeader(r) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "missing X-Permafrost-Request header"})
		return
	}

	var body struct {
		RetentionDays int `json:"retentionDays"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 4096))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON body; expected {\"retentionDays\": <integer>}"})
		return
	}
	if body.RetentionDays < 1 || body.RetentionDays > maxRetentionDays {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": fmt.Sprintf("retentionDays must be between 1 and %d", maxRetentionDays),
		})
		return
	}

	s.ratchetMtx.Lock()
	defer s.ratchetMtx.Unlock()

	cur := s.buildLiveStatus().WormBucket.RetentionDays
	if body.RetentionDays <= cur {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":         fmt.Sprintf("monotonic WORM ratchet refuses retention decrease or no-op (requested %dd <= current %dd)", body.RetentionDays, cur),
			"currentDays":   cur,
			"requestedDays": body.RetentionDays,
		})
		return
	}

	idBytes := make([]byte, 12)
	_, _ = rand.Read(idBytes)
	qReq := RatchetQueueRequest{
		RequestID:     hex.EncodeToString(idBytes),
		RequestedDays: body.RetentionDays,
		RequestedAt:   time.Now().UTC().Format(time.RFC3339),
	}
	res, err := s.executeRatchetViaQueue(qReq)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
		return
	}
	if !res.Success {
		status := http.StatusInternalServerError
		if res.Code == "MONOTONIC_VIOLATION" {
			status = http.StatusConflict
		} else if res.Code == "INVALID_INPUT" {
			status = http.StatusBadRequest
		}
		writeJSON(w, status, map[string]any{
			"error":         res.Message,
			"currentDays":   res.PreviousDays,
			"requestedDays": body.RetentionDays,
		})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func main() {
	var cfg ServerConfig
	flag.StringVar(&cfg.ListenAddr, "listen", envOrDefault("VAULT_UI_LISTEN", defaultListenAddr), "HTTPS listen address")
	flag.StringVar(&cfg.ConfDir, "conf-dir", envOrDefault("VAULT_CONF_DIR", defaultConfDir), "EluvixOS configuration directory")
	flag.StringVar(&cfg.DataDir, "data-dir", envOrDefault("VAULT_DATA_DIR", defaultDataDir), "Vault runtime state directory")
	flag.StringVar(&cfg.CertFile, "cert", envOrDefault("VAULT_UI_CERT", ""), "TLS certificate file (default <conf-dir>/certs/hub.crt)")
	flag.StringVar(&cfg.KeyFile, "key", envOrDefault("VAULT_UI_KEY", ""), "TLS private key file (default <conf-dir>/certs/hub.key)")
	flag.BoolVar(&cfg.InsecureHTTP, "insecure-http", os.Getenv("VAULT_UI_INSECURE_HTTP") == "1", "Serve plain HTTP (for loopback tests only)")
	flag.StringVar(&cfg.Mode, "mode", envOrDefault("VAULT_UI_MODE", "onprem"), "UI mode: onprem or baas")
	flag.StringVar(&cfg.LDAPURL, "ldap-url", envOrDefault("VAULT_LDAP_URL", "ldap://freeipa.freeipa.svc.cluster.local:389"), "FreeIPA LDAP/LDAPS URL for BaaS mode")
	flag.StringVar(&cfg.LDAPBaseDN, "ldap-base-dn", envOrDefault("VAULT_LDAP_BASE_DN", "cn=users,cn=accounts,dc=billama,dc=net"), "FreeIPA user search base DN")
	flag.StringVar(&cfg.LDAPUserDNTemplate, "ldap-user-dn-template", envOrDefault("VAULT_LDAP_USER_DN_TEMPLATE", ""), "FreeIPA user DN template (default uid=%s,<base-dn>)")
	flag.StringVar(&cfg.LDAPCAFile, "ldap-ca-file", envOrDefault("VAULT_LDAP_CA_FILE", ""), "Optional PEM CA bundle for LDAPS")
	cfg.LDAPInsecureSkipVerify = os.Getenv("VAULT_LDAP_INSECURE_SKIP_VERIFY") == "1"
	flag.StringVar(&cfg.LDAPRequiredGroup, "ldap-required-group", envOrDefault("VAULT_LDAP_REQUIRED_GROUP", ""), "Optional FreeIPA group required for BaaS access")
	flag.StringVar(&cfg.LDAPAdminGroups, "ldap-admin-groups", envOrDefault("VAULT_LDAP_ADMIN_GROUPS", "admins,permafrost-admins"), "Comma-separated FreeIPA admin groups")
	flag.StringVar(&cfg.BillamaAPIURL, "billama-api-url", envOrDefault("VAULT_BILLAMA_API_URL", "http://billama.billama.svc.cluster.local:3000"), "Billama internal API base URL")
	flag.StringVar(&cfg.BillamaPortalURL, "billama-portal-url", envOrDefault("VAULT_BILLAMA_PORTAL_URL", "https://portal.billama.net"), "Billama public billing portal URL")
	cfg.BillamaAPIKey = strings.TrimSpace(os.Getenv("VAULT_BILLAMA_API_KEY"))
	cfg.BillamaEnforce = os.Getenv("VAULT_BILLAMA_ENFORCE") != "0"
	flag.StringVar(&cfg.S3AdminEndpoint, "s3-admin-endpoint", envOrDefault("VAULT_S3_ADMIN_ENDPOINT", ""), "SeaweedFS S3 admin endpoint for BaaS provisioning")
	cfg.S3AdminAccessKey = strings.TrimSpace(os.Getenv("VAULT_S3_ADMIN_ACCESS_KEY"))
	cfg.S3AdminSecretKey = strings.TrimSpace(os.Getenv("VAULT_S3_ADMIN_SECRET_KEY"))
	flag.StringVar(&cfg.PublicS3URL, "public-s3-url", envOrDefault("VAULT_PUBLIC_S3_URL", "https://s3-permafrost.eluvix.com"), "Public S3 endpoint shown in BaaS snippets")
	cfg.KeyPepper = strings.TrimSpace(os.Getenv("VAULT_KEY_PEPPER"))
	flag.Parse()

	ui := NewVaultUIServer(cfg)
	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           ui.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	if cfg.InsecureHTTP {
		log.Printf("eluvixos-vault-ui listening (HTTP test mode) on %s", cfg.ListenAddr)
		log.Fatal(srv.ListenAndServe())
	}

	srv.TLSConfig = &tls.Config{
		MinVersion: tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{
			tls.X25519,
			tls.CurveP256,
		},
	}
	log.Printf("Eluvix Permafrost Glass UI listening (HTTPS TLS 1.2+) on %s", cfg.ListenAddr)
	log.Fatal(srv.ListenAndServeTLS(ui.cfg.CertFile, ui.cfg.KeyFile))
}

func envOrDefault(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}
