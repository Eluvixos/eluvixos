package engine

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	defaultAcmeCertsDir       = "/etc/eluvixos/certs"
	defaultAcmeStateDir       = "/etc/eluvixos/acme"
	defaultAcmeHttp01Port     = 43580
	defaultAcmeRenewInterval  = 6 * time.Hour
	defaultLetsEncryptProdDir = "https://acme-v02.api.letsencrypt.org/directory"
)

var reservedCertStems = map[string]bool{
	"ca":              true,
	"hub":             true,
	"release-signing": true,
	"release_signing": true,
}

type AcmeManagedAccount struct {
	Name         string `json:"name"`
	Email        string `json:"email,omitempty"`
	DirectoryURL string `json:"directoryUrl"`
	EabKid       string `json:"eabKid,omitempty"`
	EabHmacKey   string `json:"eabHmacKey,omitempty"`
	Enabled      bool   `json:"enabled"`
}

type AcmeManagedCertificate struct {
	Name                  string   `json:"name"`
	SafeName              string   `json:"safeName"`
	Domain                string   `json:"domain"`
	AltNames              []string `json:"altNames"`
	ChallengeType         string   `json:"challengeType"`
	DnsProvider           string   `json:"dnsProvider,omitempty"`
	DnsApiToken           string   `json:"dnsApiToken,omitempty"`
	DnsZoneDomain         string   `json:"dnsZoneDomain,omitempty"`
	AccountName           string   `json:"accountName,omitempty"`
	AutoRenew             bool     `json:"autoRenew"`
	RenewDaysBeforeExpiry int      `json:"renewDaysBeforeExpiry"`
	DeployServices        []string `json:"deployServices"`
}

type AcmeManagedImportedCert struct {
	Name      string `json:"name"`
	SafeName  string `json:"safeName"`
	CertPEM   string `json:"certPem"`
	KeyPEM    string `json:"keyPem,omitempty"`
	CaPEM     string `json:"caPem,omitempty"`
	ExpiresAt string `json:"expiresAt,omitempty"`
}

type AcmeRequiredCert struct {
	Name     string `json:"name"`
	SafeName string `json:"safeName"`
}

type AcmeConfigBundle struct {
	Enabled              bool                      `json:"enabled"`
	AcmeEnabled          bool                      `json:"acmeEnabled"`
	Http01ListenPort     int                       `json:"http01ListenPort"`
	Accounts             []AcmeManagedAccount      `json:"accounts"`
	Certificates         []AcmeManagedCertificate  `json:"certificates"`
	ImportedCertificates []AcmeManagedImportedCert `json:"importedCertificates"`
	RequiredCertNames    []AcmeRequiredCert        `json:"requiredCertNames"`
}

type AcmeCertStatus struct {
	Name      string `json:"name"`
	SafeName  string `json:"safeName"`
	Domain    string `json:"domain"`
	Status    string `json:"status"`
	Source    string `json:"source"`
	Issuer    string `json:"issuer,omitempty"`
	NotBefore string `json:"notBefore,omitempty"`
	ExpiresAt string `json:"expiresAt,omitempty"`
	LastError string `json:"lastError,omitempty"`
}

type AcmeStatus struct {
	Enabled      bool             `json:"enabled"`
	AcmeEnabled  bool             `json:"acmeEnabled"`
	Http01Port   int              `json:"http01Port"`
	Http01Active bool             `json:"http01Active"`
	Certificates []AcmeCertStatus `json:"certificates"`
}

// AcmeManager manages TLS certificate seeding, bootstrap certs, an in-process
// RFC 8555 HTTP-01 responder, and automated background renewals.
type AcmeManager struct {
	mu           sync.Mutex
	certsDir     string
	stateDir     string
	bindHost     string
	httpClient   *http.Client
	reloadFn     func(service string) error
	cfg          *AcmeConfigBundle
	tokens       map[string]string
	tokensMu     sync.RWMutex
	httpSrv      *http.Server
	httpLn       net.Listener
	activePort   int
	statusByName map[string]AcmeCertStatus
	ctx                context.Context
	cancel             context.CancelFunc
	triggerCh          chan struct{}
	stopped            bool
	cloudflareAPIBase  string
	desecAPIBase       string
	dnsPropagationWait time.Duration
}

func NewAcmeManager(reloadFn func(service string) error) *AcmeManager {
	ctx, cancel := context.WithCancel(context.Background())
	// Audit 2026-12-14 (L-13): ACME directory/account/order fetches
	// use the SSRF-hardened client (no loopback/link-local/IMDS
	// targets, no redirect following) instead of a plain client. The
	// configured directory host itself is operator-chosen; the
	// directory's newNonce/newAccount/newOrder URLs are only fetched
	// on this client, so a malicious directory cannot redirect the
	// daemon at internal services. Loopback stays allowed: a local
	// ACME CA on the appliance is a legitimate operator choice, and
	// the safe client's link-local/IMDS prefix block still applies.
	acmeHTTPClient, _ := newSafeHTTPClient(SafeHTTPClientOptions{Timeout: 30 * time.Second, AllowLoopback: true})
	m := &AcmeManager{
		certsDir:     defaultAcmeCertsDir,
		stateDir:     defaultAcmeStateDir,
		bindHost:     "127.0.0.1",
		httpClient:   acmeHTTPClient,
		reloadFn:     reloadFn,
		tokens:       make(map[string]string),
		statusByName: make(map[string]AcmeCertStatus),
		ctx:          ctx,
		cancel:       cancel,
		triggerCh:    make(chan struct{}, 1),
	}
	go m.renewalLoop()
	return m
}

func (m *AcmeManager) Stop() {
	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return
	}
	m.stopped = true
	cancel := m.cancel
	srv := m.httpSrv
	m.httpSrv = nil
	m.httpLn = nil
	m.activePort = 0
	m.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if srv != nil {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = srv.Shutdown(shutCtx)
		shutCancel()
	}
}

// BoundHTTPPort returns the live HTTP-01 listener port (useful for tests binding ":0").
func (m *AcmeManager) BoundHTTPPort() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.httpLn == nil {
		return 0
	}
	if tcpAddr, ok := m.httpLn.Addr().(*net.TCPAddr); ok {
		return tcpAddr.Port
	}
	return m.activePort
}

func sanitizeCertStem(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "_")
	if out == "" {
		return ""
	}
	if reservedCertStems[strings.ToLower(out)] {
		return ""
	}
	return out
}

func (m *AcmeManager) certPathForStem(stem string) (string, error) {
	if stem == "" || reservedCertStems[strings.ToLower(stem)] {
		return "", fmt.Errorf("invalid or reserved certificate stem %q", stem)
	}
	return filepath.Join(m.certsDir, stem+".pem"), nil
}

func parseLeafAndKeyFromPEM(raw []byte) (*x509.Certificate, bool, error) {
	if _, err := tls.X509KeyPair(raw, raw); err != nil {
		return nil, false, err
	}
	rest := raw
	for len(rest) > 0 {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type == "CERTIFICATE" {
			cert, err := x509.ParseCertificate(blk.Bytes)
			if err == nil {
				isBootstrap := strings.Contains(cert.Issuer.CommonName, "Axonwall Bootstrap") ||
					(len(cert.Subject.Organization) > 0 && cert.Subject.Organization[0] == "Axonwall Bootstrap")
				return cert, isBootstrap, nil
			}
		}
	}
	return nil, false, errors.New("no valid x509 certificate block found")
}

func atomicWriteFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-acme-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func generateBootstrapCertPEM(domainName string) ([]byte, *x509.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return nil, nil, err
	}
	now := time.Now().UTC()
	cn := strings.TrimSpace(domainName)
	if cn == "" || len(cn) > 64 {
		cn = "localhost"
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "Axonwall Bootstrap (" + cn + ")",
			Organization: []string{"Axonwall Bootstrap"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(cn); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{cn}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	var buf bytes.Buffer
	_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	_ = pem.Encode(&buf, &pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	parsed, _ := x509.ParseCertificate(der)
	return buf.Bytes(), parsed, nil
}

func buildCombinedPEM(certPEM, caPEM, keyPEM string) []byte {
	var buf bytes.Buffer
	appendBlock := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		buf.WriteString(s)
		buf.WriteByte('\n')
	}
	appendBlock(certPEM)
	appendBlock(caPEM)
	appendBlock(keyPEM)
	return buf.Bytes()
}

// ApplyConfigJSON synchronously seeds imported/bootstrap TLS PEM files, configures
// the HTTP-01 challenge responder, and wakes the background ACME renewal worker.
func (m *AcmeManager) ApplyConfigJSON(raw []byte) error {
	var cfg AcmeConfigBundle
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return fmt.Errorf("invalid acme_config.json: %w", err)
	}
	if cfg.Http01ListenPort == 0 && len(raw) > 0 {
		// Allow explicit 0 when bindHost tests ephemeral ports; default 43580 if omitted in JSON
		var rawMap map[string]json.RawMessage
		if json.Unmarshal(raw, &rawMap) == nil {
			if _, ok := rawMap["http01ListenPort"]; !ok {
				cfg.Http01ListenPort = defaultAcmeHttp01Port
			}
		}
	}
	if cfg.Http01ListenPort < 0 || cfg.Http01ListenPort > 65535 {
		cfg.Http01ListenPort = defaultAcmeHttp01Port
	}

	m.mu.Lock()
	m.cfg = &cfg
	needListener := cfg.AcmeEnabled && hasHttp01Cert(cfg.Certificates)
	desiredPort := cfg.Http01ListenPort
	m.mu.Unlock()

	if err := m.reconcileImportedAndBootstrapCerts(&cfg); err != nil {
		return err
	}
	if err := m.syncHTTP01Listener(needListener, desiredPort); err != nil {
		log.Printf("[ACME] Warning: HTTP-01 responder listener failed on %s:%d: %v", m.bindHost, desiredPort, err)
	}

	if cfg.AcmeEnabled {
		m.triggerReconcile()
	}
	return nil
}

func (m *AcmeManager) Disable() error {
	m.mu.Lock()
	m.cfg = &AcmeConfigBundle{Enabled: false}
	m.mu.Unlock()
	return m.syncHTTP01Listener(false, 0)
}

func hasHttp01Cert(certs []AcmeManagedCertificate) bool {
	for _, c := range certs {
		if strings.ToLower(strings.TrimSpace(c.ChallengeType)) != "dns-01" {
			return true
		}
	}
	return false
}

func (m *AcmeManager) reconcileImportedAndBootstrapCerts(cfg *AcmeConfigBundle) error {
	if !cfg.Enabled && len(cfg.ImportedCertificates) == 0 && len(cfg.RequiredCertNames) == 0 {
		return nil
	}
	if err := os.MkdirAll(m.certsDir, 0750); err != nil {
		return fmt.Errorf("failed creating certs directory %s: %w", m.certsDir, err)
	}

	// 1. Seed imported PEM bundles (without clobbering newer non-bootstrap certs already on disk)
	for _, ic := range cfg.ImportedCertificates {
		stem := sanitizeCertStem(ic.SafeName)
		if stem == "" {
			stem = sanitizeCertStem(ic.Name)
		}
		certPath, err := m.certPathForStem(stem)
		if err != nil {
			continue
		}
		combined := buildCombinedPEM(ic.CertPEM, ic.CaPEM, ic.KeyPEM)
		importedLeaf, _, impErr := parseLeafAndKeyFromPEM(combined)
		if impErr != nil {
			log.Printf("[ACME] Skipping invalid imported certificate %q: %v", ic.Name, impErr)
			continue
		}

		writeImported := true
		if existingRaw, err := os.ReadFile(certPath); err == nil {
			if existingLeaf, isBoot, parseErr := parseLeafAndKeyFromPEM(existingRaw); parseErr == nil && !isBoot {
				if !existingLeaf.NotAfter.Before(importedLeaf.NotAfter) {
					writeImported = false
					m.setStatus(stem, AcmeCertStatus{
						Name:      ic.Name,
						SafeName:  stem,
						Domain:    ic.Name,
						Status:    certValidityStatus(existingLeaf),
						Source:    "acme",
						Issuer:    existingLeaf.Issuer.CommonName,
						NotBefore: existingLeaf.NotBefore.UTC().Format(time.RFC3339),
						ExpiresAt: existingLeaf.NotAfter.UTC().Format(time.RFC3339),
					})
				}
			}
		}
		if writeImported {
			if err := atomicWriteFile(certPath, combined, 0600); err != nil {
				return fmt.Errorf("failed writing imported cert %s: %w", certPath, err)
			}
			m.setStatus(stem, AcmeCertStatus{
				Name:      ic.Name,
				SafeName:  stem,
				Domain:    ic.Name,
				Status:    certValidityStatus(importedLeaf),
				Source:    "imported",
				Issuer:    importedLeaf.Issuer.CommonName,
				NotBefore: importedLeaf.NotBefore.UTC().Format(time.RFC3339),
				ExpiresAt: importedLeaf.NotAfter.UTC().Format(time.RFC3339),
			})
		}
	}

	// 2. Ensure every HAProxy SSL certificate path exists (bootstrap if still absent)
	domainByStem := make(map[string]string)
	for _, c := range cfg.Certificates {
		stem := sanitizeCertStem(c.SafeName)
		if stem == "" {
			stem = sanitizeCertStem(c.Name)
		}
		if stem != "" {
			domainByStem[stem] = c.Domain
		}
	}

	for _, req := range cfg.RequiredCertNames {
		stem := sanitizeCertStem(req.SafeName)
		if stem == "" {
			stem = sanitizeCertStem(req.Name)
		}
		certPath, err := m.certPathForStem(stem)
		if err != nil {
			continue
		}
		if existingRaw, err := os.ReadFile(certPath); err == nil {
			if existingLeaf, isBoot, parseErr := parseLeafAndKeyFromPEM(existingRaw); parseErr == nil {
				if _, already := m.getStatus(stem); !already {
					src := "imported"
					st := certValidityStatus(existingLeaf)
					if isBoot {
						src = "bootstrap"
						st = "bootstrap"
					}
					m.setStatus(stem, AcmeCertStatus{
						Name:      req.Name,
						SafeName:  stem,
						Domain:    domainOrName(domainByStem, stem, req.Name),
						Status:    st,
						Source:    src,
						Issuer:    existingLeaf.Issuer.CommonName,
						NotBefore: existingLeaf.NotBefore.UTC().Format(time.RFC3339),
						ExpiresAt: existingLeaf.NotAfter.UTC().Format(time.RFC3339),
					})
				}
				continue
			}
		}

		domain := domainOrName(domainByStem, stem, req.Name)
		bootPEM, bootLeaf, err := generateBootstrapCertPEM(domain)
		if err != nil {
			return fmt.Errorf("failed generating bootstrap cert for %s: %w", req.Name, err)
		}
		if err := atomicWriteFile(certPath, bootPEM, 0600); err != nil {
			return fmt.Errorf("failed writing bootstrap cert %s: %w", certPath, err)
		}
		m.setStatus(stem, AcmeCertStatus{
			Name:      req.Name,
			SafeName:  stem,
			Domain:    domain,
			Status:    "bootstrap",
			Source:    "bootstrap",
			Issuer:    bootLeaf.Issuer.CommonName,
			NotBefore: bootLeaf.NotBefore.UTC().Format(time.RFC3339),
			ExpiresAt: bootLeaf.NotAfter.UTC().Format(time.RFC3339),
		})
	}
	return nil
}

func domainOrName(m map[string]string, stem, fallback string) string {
	if d, ok := m[stem]; ok && d != "" {
		return d
	}
	return fallback
}

func certValidityStatus(cert *x509.Certificate) string {
	if cert == nil {
		return "pending"
	}
	if time.Now().UTC().After(cert.NotAfter) {
		return "expired"
	}
	return "valid"
}

func (m *AcmeManager) setStatus(stem string, st AcmeCertStatus) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.statusByName[stem] = st
}

func (m *AcmeManager) getStatus(stem string) (AcmeCertStatus, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.statusByName[stem]
	return st, ok
}

func (m *AcmeManager) Status() AcmeStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := AcmeStatus{
		Enabled:      m.cfg != nil && m.cfg.Enabled,
		AcmeEnabled:  m.cfg != nil && m.cfg.AcmeEnabled,
		Http01Active: m.httpLn != nil,
		Http01Port:   m.activePort,
	}
	if st.Http01Port == 0 && m.cfg != nil {
		st.Http01Port = m.cfg.Http01ListenPort
	}
	if m.httpLn != nil {
		if tcpAddr, ok := m.httpLn.Addr().(*net.TCPAddr); ok {
			st.Http01Port = tcpAddr.Port
		}
	}
	for _, row := range m.statusByName {
		st.Certificates = append(st.Certificates, row)
	}
	return st
}

func (m *AcmeManager) syncHTTP01Listener(need bool, port int) error {
	m.mu.Lock()
	if !need {
		srv := m.httpSrv
		m.httpSrv = nil
		m.httpLn = nil
		m.activePort = 0
		m.mu.Unlock()
		if srv != nil {
			shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = srv.Shutdown(shutCtx)
			cancel()
		}
		return nil
	}
	if m.httpSrv != nil && m.activePort == port && port > 0 {
		m.mu.Unlock()
		return nil
	}
	oldSrv := m.httpSrv
	m.httpSrv = nil
	m.httpLn = nil
	m.activePort = 0
	bindAddr := fmt.Sprintf("%s:%d", m.bindHost, port)
	m.mu.Unlock()

	if oldSrv != nil {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = oldSrv.Shutdown(shutCtx)
		cancel()
	}

	ln, err := net.Listen("tcp", bindAddr)
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/acme-challenge/", m.handleHTTP01Challenge)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      10 * time.Second,
	}

	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		_ = ln.Close()
		return nil
	}
	m.httpSrv = srv
	m.httpLn = ln
	m.activePort = port
	if tcpAddr, ok := ln.Addr().(*net.TCPAddr); ok {
		m.activePort = tcpAddr.Port
	}
	m.mu.Unlock()

	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("[ACME] HTTP-01 challenge listener exited: %v", err)
		}
	}()
	return nil
}

func (m *AcmeManager) handleHTTP01Challenge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	token := strings.TrimPrefix(r.URL.Path, "/.well-known/acme-challenge/")
	token = strings.TrimSpace(token)
	if token == "" || strings.Contains(token, "/") || strings.Contains(token, "..") {
		http.NotFound(w, r)
		return
	}
	m.tokensMu.RLock()
	keyAuth, ok := m.tokens[token]
	m.tokensMu.RUnlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(keyAuth))
	}
}

func (m *AcmeManager) TriggerRenewNow() AcmeStatus {
	m.triggerReconcile()
	return m.Status()
}

func (m *AcmeManager) triggerReconcile() {
	select {
	case m.triggerCh <- struct{}{}:
	default:
	}
}

func (m *AcmeManager) renewalLoop() {
	ticker := time.NewTicker(defaultAcmeRenewInterval)
	defer ticker.Stop()
	for {
		select {
		case <-m.ctx.Done():
			return
		case <-m.triggerCh:
			m.reconcileDueCertificates()
		case <-ticker.C:
			m.reconcileDueCertificates()
		}
	}
}

func (m *AcmeManager) reconcileDueCertificates() {
	m.mu.Lock()
	if m.stopped || m.cfg == nil || !m.cfg.AcmeEnabled || len(m.cfg.Certificates) == 0 {
		m.mu.Unlock()
		return
	}
	cfg := *m.cfg
	m.mu.Unlock()

	servicesToReload := make(map[string]bool)
	for _, cert := range cfg.Certificates {
		if !cert.AutoRenew {
			continue
		}
		stem := sanitizeCertStem(cert.SafeName)
		if stem == "" {
			stem = sanitizeCertStem(cert.Name)
		}
		certPath, err := m.certPathForStem(stem)
		if err != nil {
			continue
		}

		needsRenewal := true
		if raw, err := os.ReadFile(certPath); err == nil {
			if leaf, isBoot, err := parseLeafAndKeyFromPEM(raw); err == nil && !isBoot {
				renewDays := cert.RenewDaysBeforeExpiry
				if renewDays <= 0 {
					renewDays = 30
				}
				if time.Until(leaf.NotAfter) > time.Duration(renewDays)*24*time.Hour && certSANsMatch(leaf, cert) {
					needsRenewal = false
					m.setStatus(stem, AcmeCertStatus{
						Name:      cert.Name,
						SafeName:  stem,
						Domain:    cert.Domain,
						Status:    certValidityStatus(leaf),
						Source:    "acme",
						Issuer:    leaf.Issuer.CommonName,
						NotBefore: leaf.NotBefore.UTC().Format(time.RFC3339),
						ExpiresAt: leaf.NotAfter.UTC().Format(time.RFC3339),
					})
				}
			}
		}

		if !needsRenewal {
			continue
		}

		if strings.ToLower(strings.TrimSpace(cert.ChallengeType)) == "dns-01" && strings.TrimSpace(cert.DnsApiToken) == "" {
			st, _ := m.getStatus(stem)
			st.Name = cert.Name
			st.SafeName = stem
			st.Domain = cert.Domain
			st.Status = "error"
			st.LastError = "dns-01 automated solver requires DNS API credentials; supply dnsApiToken, switch validation to http-01, or provision cert manually"
			m.setStatus(stem, st)
			continue
		}

		acc := selectAcmeAccount(cfg.Accounts, cert.AccountName)
		leaf, err := m.issueHTTP01Certificate(m.ctx, cert, acc, certPath)
		if err != nil {
			st, _ := m.getStatus(stem)
			if st.Name == "" {
				st.Name = cert.Name
				st.SafeName = stem
				st.Domain = cert.Domain
				st.Source = "acme"
			}
			if st.Status == "" {
				st.Status = "error"
			}
			st.LastError = err.Error()
			m.setStatus(stem, st)
			log.Printf("[ACME] Certificate renewal failed for %s: %v", cert.Domain, err)
			continue
		}

		m.setStatus(stem, AcmeCertStatus{
			Name:      cert.Name,
			SafeName:  stem,
			Domain:    cert.Domain,
			Status:    "valid",
			Source:    "acme",
			Issuer:    leaf.Issuer.CommonName,
			NotBefore: leaf.NotBefore.UTC().Format(time.RFC3339),
			ExpiresAt: leaf.NotAfter.UTC().Format(time.RFC3339),
		})
		for _, svc := range cert.DeployServices {
			switch strings.ToLower(strings.TrimSpace(svc)) {
			case "haproxy":
				servicesToReload["haproxy"] = true
			case "openvpn":
				servicesToReload["openvpn"] = true
			case "ipsec":
				servicesToReload["strongswan"] = true
			case "webgui", "":
				// Managed directly inside axonwalld/UI TLS termination
			default:
				servicesToReload[strings.TrimSpace(svc)] = true
			}
		}
	}

	if m.reloadFn != nil {
		for svc := range servicesToReload {
			if err := m.reloadFn(svc); err != nil {
				log.Printf("[ACME] Failed reloading %s after certificate renewal: %v", svc, err)
			}
		}
	}
}

func certSANsMatch(leaf *x509.Certificate, want AcmeManagedCertificate) bool {
	if leaf == nil {
		return false
	}
	present := make(map[string]bool, len(leaf.DNSNames))
	for _, n := range leaf.DNSNames {
		present[strings.ToLower(strings.TrimSpace(n))] = true
	}
	if !present[strings.ToLower(strings.TrimSpace(want.Domain))] {
		return false
	}
	for _, alt := range want.AltNames {
		alt = strings.ToLower(strings.TrimSpace(alt))
		if alt != "" && !present[alt] {
			return false
		}
	}
	return true
}

func selectAcmeAccount(accounts []AcmeManagedAccount, wanted string) AcmeManagedAccount {
	for _, a := range accounts {
		if a.Enabled && wanted != "" && a.Name == wanted {
			return a
		}
	}
	for _, a := range accounts {
		if a.Enabled {
			return a
		}
	}
	return AcmeManagedAccount{
		Name:         "default",
		DirectoryURL: defaultLetsEncryptProdDir,
		Enabled:      true,
	}
}

type acmeDirectory struct {
	NewNonce   string `json:"newNonce"`
	NewAccount string `json:"newAccount"`
	NewOrder   string `json:"newOrder"`
}

type acmeClient struct {
	httpClient *http.Client
	dirURL     string
	dir        acmeDirectory
	acctKey    *ecdsa.PrivateKey
	kid        string
	nonce      string
}

func (m *AcmeManager) loadOrCreateAccountKey(accountName string) (*ecdsa.PrivateKey, error) {
	stem := sanitizeCertStem(accountName)
	if stem == "" {
		stem = "default"
	}
	keyPath := filepath.Join(m.stateDir, "accounts", stem+".key")
	if raw, err := os.ReadFile(keyPath); err == nil {
		if blk, _ := pem.Decode(raw); blk != nil {
			if priv, err := x509.ParseECPrivateKey(blk.Bytes); err == nil {
				return priv, nil
			}
		}
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	_ = pem.Encode(&buf, &pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	if err := atomicWriteFile(keyPath, buf.Bytes(), 0600); err != nil {
		return nil, err
	}
	return priv, nil
}

func (m *AcmeManager) issueHTTP01Certificate(
	ctx context.Context,
	cert AcmeManagedCertificate,
	acc AcmeManagedAccount,
	destPath string,
) (*x509.Certificate, error) {
	acctKey, err := m.loadOrCreateAccountKey(acc.Name + "_" + acc.DirectoryURL)
	if err != nil {
		return nil, fmt.Errorf("account key error: %w", err)
	}
	dirURL := strings.TrimSpace(acc.DirectoryURL)
	if dirURL == "" {
		dirURL = defaultLetsEncryptProdDir
	}
	client := &acmeClient{
		httpClient: m.httpClient,
		dirURL:     dirURL,
		acctKey:    acctKey,
	}
	if err := client.init(ctx); err != nil {
		return nil, fmt.Errorf("acme directory error: %w", err)
	}
	if err := client.ensureAccount(ctx, acc); err != nil {
		return nil, fmt.Errorf("acme account error: %w", err)
	}

	domains := make([]string, 0, 1+len(cert.AltNames))
	seenDom := make(map[string]bool)
	addDom := func(d string) {
		d = strings.ToLower(strings.TrimSpace(d))
		if d != "" && !seenDom[d] {
			seenDom[d] = true
			domains = append(domains, d)
		}
	}
	addDom(cert.Domain)
	for _, a := range cert.AltNames {
		addDom(a)
	}

	identifiers := make([]map[string]string, 0, len(domains))
	for _, d := range domains {
		identifiers = append(identifiers, map[string]string{"type": "dns", "value": d})
	}
	orderURL, orderResp, err := client.newOrder(ctx, identifiers)
	if err != nil {
		return nil, fmt.Errorf("acme newOrder failed: %w", err)
	}

	thumbprint, err := jwkThumbprint(&acctKey.PublicKey)
	if err != nil {
		return nil, err
	}

	registeredTokens := make([]string, 0, len(orderResp.Authorizations))
	defer func() {
		m.tokensMu.Lock()
		for _, tok := range registeredTokens {
			delete(m.tokens, tok)
		}
		m.tokensMu.Unlock()
	}()

	for _, authzURL := range orderResp.Authorizations {
		authz, err := client.getAuthz(ctx, authzURL)
		if err != nil {
			return nil, fmt.Errorf("acme authz fetch failed: %w", err)
		}
		if authz.Status == "valid" {
			continue
		}
		isDNS01 := strings.ToLower(strings.TrimSpace(cert.ChallengeType)) == "dns-01"
		var challengeURL, challengeToken string
		wantType := "http-01"
		if isDNS01 {
			wantType = "dns-01"
		}
		for _, ch := range authz.Challenges {
			if ch.Type == wantType {
				challengeURL = ch.URL
				challengeToken = ch.Token
				break
			}
		}
		if challengeURL == "" || challengeToken == "" {
			return nil, fmt.Errorf("no %s challenge offered for %s", wantType, authz.Identifier.Value)
		}
		keyAuth := challengeToken + "." + thumbprint
		var dnsCleanup func()
		if isDNS01 {
			fqdn := "_acme-challenge." + strings.TrimPrefix(strings.ToLower(strings.TrimSpace(authz.Identifier.Value)), "*.")
			txtVal := dns01TxtValue(keyAuth)
			cleanup, err := m.createDns01Record(ctx, cert, fqdn, txtVal)
			if err != nil {
				return nil, fmt.Errorf("dns-01 TXT record creation failed for %s: %w", authz.Identifier.Value, err)
			}
			dnsCleanup = cleanup
			wait := m.dnsPropagationWait
			if wait == 0 {
				wait = 15 * time.Second
			}
			if wait > 0 {
				timer := time.NewTimer(wait)
				select {
				case <-ctx.Done():
					timer.Stop()
					dnsCleanup()
					return nil, ctx.Err()
				case <-timer.C:
				}
			}
		} else {
			m.tokensMu.Lock()
			m.tokens[challengeToken] = keyAuth
			m.tokensMu.Unlock()
			registeredTokens = append(registeredTokens, challengeToken)
		}

		trigErr := client.triggerChallenge(ctx, challengeURL)
		if trigErr != nil {
			if dnsCleanup != nil {
				dnsCleanup()
			}
			return nil, fmt.Errorf("acme challenge trigger failed for %s: %w", authz.Identifier.Value, trigErr)
		}
		pollErr := client.pollAuthz(ctx, authzURL)
		if dnsCleanup != nil {
			dnsCleanup()
		}
		if pollErr != nil {
			return nil, fmt.Errorf("acme challenge validation failed for %s: %w", authz.Identifier.Value, pollErr)
		}
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: domains[0]},
		DNSNames: domains,
	}, leafKey)
	if err != nil {
		return nil, err
	}

	certURL, err := client.finalizeAndWait(ctx, orderURL, orderResp.Finalize, csrDER)
	if err != nil {
		return nil, err
	}
	chainPEM, err := client.downloadCertificate(ctx, certURL)
	if err != nil {
		return nil, err
	}

	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return nil, err
	}
	var keyBuf bytes.Buffer
	_ = pem.Encode(&keyBuf, &pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	combined := buildCombinedPEM(string(chainPEM), "", keyBuf.String())
	leaf, _, err := parseLeafAndKeyFromPEM(combined)
	if err != nil {
		return nil, fmt.Errorf("issued certificate verification failed: %w", err)
	}
	if err := atomicWriteFile(destPath, combined, 0600); err != nil {
		return nil, err
	}
	return leaf, nil
}

func (c *acmeClient) init(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.dirURL, nil)
	if err != nil {
		return err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("directory HTTP %d", resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(&c.dir); err != nil {
		return err
	}
	if c.dir.NewNonce == "" || c.dir.NewAccount == "" || c.dir.NewOrder == "" {
		return errors.New("incomplete ACME directory response")
	}
	return nil
}

func (c *acmeClient) freshNonce(ctx context.Context) (string, error) {
	if c.nonce != "" {
		n := c.nonce
		c.nonce = ""
		return n, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, c.dir.NewNonce, nil)
	if err != nil {
		return "", err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	_ = resp.Body.Close()
	n := resp.Header.Get("Replay-Nonce")
	if n == "" {
		return "", errors.New("missing Replay-Nonce header")
	}
	return n, nil
}

func jwkMap(pub *ecdsa.PublicKey) map[string]string {
	byteLen := (pub.Curve.Params().BitSize + 7) / 8
	xb := make([]byte, byteLen)
	yb := make([]byte, byteLen)
	pub.X.FillBytes(xb)
	pub.Y.FillBytes(yb)
	return map[string]string{
		"crv": "P-256",
		"kty": "EC",
		"x":   base64.RawURLEncoding.EncodeToString(xb),
		"y":   base64.RawURLEncoding.EncodeToString(yb),
	}
}

func jwkThumbprint(pub *ecdsa.PublicKey) (string, error) {
	jwk := jwkMap(pub)
	// RFC 7638 canonical JSON order for EC: crv, kty, x, y
	raw := fmt.Sprintf(`{"crv":%q,"kty":%q,"x":%q,"y":%q}`, jwk["crv"], jwk["kty"], jwk["x"], jwk["y"])
	sum := sha256.Sum256([]byte(raw))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

func signJWS(key *ecdsa.PrivateKey, protected map[string]any, payload []byte) ([]byte, error) {
	protJSON, err := json.Marshal(protected)
	if err != nil {
		return nil, err
	}
	protB64 := base64.RawURLEncoding.EncodeToString(protJSON)
	payB64 := ""
	if payload != nil {
		payB64 = base64.RawURLEncoding.EncodeToString(payload)
	}
	signingInput := protB64 + "." + payB64
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		return nil, err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return json.Marshal(map[string]string{
		"protected": protB64,
		"payload":   payB64,
		"signature": base64.RawURLEncoding.EncodeToString(sig),
	})
}

func (c *acmeClient) postJWS(ctx context.Context, targetURL string, payloadObj any, useJWK bool) (int, http.Header, []byte, error) {
	var payBytes []byte
	if payloadObj != nil {
		if raw, ok := payloadObj.([]byte); ok {
			payBytes = raw
		} else {
			var err error
			payBytes, err = json.Marshal(payloadObj)
			if err != nil {
				return 0, nil, nil, err
			}
		}
	}

	for attempt := 0; attempt < 2; attempt++ {
		nonce, err := c.freshNonce(ctx)
		if err != nil {
			return 0, nil, nil, err
		}
		prot := map[string]any{
			"alg":   "ES256",
			"nonce": nonce,
			"url":   targetURL,
		}
		if useJWK {
			prot["jwk"] = jwkMap(&c.acctKey.PublicKey)
		} else {
			prot["kid"] = c.kid
		}
		bodyBytes, err := signJWS(c.acctKey, prot, payBytes)
		if err != nil {
			return 0, nil, nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(bodyBytes))
		if err != nil {
			return 0, nil, nil, err
		}
		req.Header.Set("Content-Type", "application/jose+json")
		resp, err := c.httpClient.Do(req)
		if err != nil {
			return 0, nil, nil, err
		}
		respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		_ = resp.Body.Close()
		if readErr != nil {
			return resp.StatusCode, resp.Header, nil, readErr
		}
		if nextNonce := resp.Header.Get("Replay-Nonce"); nextNonce != "" {
			c.nonce = nextNonce
		}
		if resp.StatusCode == http.StatusBadRequest && bytes.Contains(respBody, []byte("badNonce")) && attempt == 0 {
			c.nonce = ""
			continue
		}
		return resp.StatusCode, resp.Header, respBody, nil
	}
	return 0, nil, nil, errors.New("ACME badNonce retry exhausted")
}

func (c *acmeClient) ensureAccount(ctx context.Context, acc AcmeManagedAccount) error {
	payload := map[string]any{
		"termsOfServiceAgreed": true,
	}
	if strings.TrimSpace(acc.Email) != "" {
		payload["contact"] = []string{"mailto:" + strings.TrimSpace(acc.Email)}
	}
	if strings.TrimSpace(acc.EabKid) != "" && strings.TrimSpace(acc.EabHmacKey) != "" {
		eabBytes, err := decodeFlexBase64(acc.EabHmacKey)
		if err != nil {
			return fmt.Errorf("invalid EAB HMAC key: %w", err)
		}
		jwkBytes, _ := json.Marshal(jwkMap(&c.acctKey.PublicKey))
		protJSON, _ := json.Marshal(map[string]any{
			"alg": "HS256",
			"kid": strings.TrimSpace(acc.EabKid),
			"url": c.dir.NewAccount,
		})
		protB64 := base64.RawURLEncoding.EncodeToString(protJSON)
		payB64 := base64.RawURLEncoding.EncodeToString(jwkBytes)
		mac := hmac.New(crypto.SHA256.New, eabBytes)
		mac.Write([]byte(protB64 + "." + payB64))
		payload["externalAccountBinding"] = map[string]string{
			"protected": protB64,
			"payload":   payB64,
			"signature": base64.RawURLEncoding.EncodeToString(mac.Sum(nil)),
		}
	}

	code, hdr, body, err := c.postJWS(ctx, c.dir.NewAccount, payload, true)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("HTTP %d: %s", code, strings.TrimSpace(string(body)))
	}
	kid := hdr.Get("Location")
	if kid == "" {
		return errors.New("missing Location header in newAccount response")
	}
	c.kid = kid
	return nil
}

func decodeFlexBase64(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.StdEncoding.DecodeString(s)
}

type acmeOrder struct {
	Status         string   `json:"status"`
	Authorizations []string `json:"authorizations"`
	Finalize       string   `json:"finalize"`
	Certificate    string   `json:"certificate"`
}

func (c *acmeClient) newOrder(ctx context.Context, identifiers []map[string]string) (string, acmeOrder, error) {
	code, hdr, body, err := c.postJWS(ctx, c.dir.NewOrder, map[string]any{"identifiers": identifiers}, false)
	if err != nil {
		return "", acmeOrder{}, err
	}
	if code < 200 || code >= 300 {
		return "", acmeOrder{}, fmt.Errorf("HTTP %d: %s", code, strings.TrimSpace(string(body)))
	}
	var ord acmeOrder
	if err := json.Unmarshal(body, &ord); err != nil {
		return "", acmeOrder{}, err
	}
	return hdr.Get("Location"), ord, nil
}

type acmeAuthz struct {
	Status     string `json:"status"`
	Identifier struct {
		Type  string `json:"type"`
		Value string `json:"value"`
	} `json:"identifier"`
	Challenges []struct {
		Type   string          `json:"type"`
		Status string          `json:"status"`
		URL    string          `json:"url"`
		Token  string          `json:"token"`
		Error  json.RawMessage `json:"error"`
	} `json:"challenges"`
}

func (c *acmeClient) getAuthz(ctx context.Context, url string) (acmeAuthz, error) {
	code, _, body, err := c.postJWS(ctx, url, nil, false)
	if err != nil {
		return acmeAuthz{}, err
	}
	if code < 200 || code >= 300 {
		return acmeAuthz{}, fmt.Errorf("HTTP %d: %s", code, strings.TrimSpace(string(body)))
	}
	var az acmeAuthz
	return az, json.Unmarshal(body, &az)
}

func (c *acmeClient) triggerChallenge(ctx context.Context, chURL string) error {
	code, _, body, err := c.postJWS(ctx, chURL, map[string]any{}, false)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("HTTP %d: %s", code, strings.TrimSpace(string(body)))
	}
	return nil
}

func (c *acmeClient) pollAuthz(ctx context.Context, authzURL string) error {
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		az, err := c.getAuthz(ctx, authzURL)
		if err != nil {
			return err
		}
		switch az.Status {
		case "valid":
			return nil
		case "invalid", "revoked", "expired", "deactivated":
			return fmt.Errorf("authorization %s: %+v", az.Status, az.Challenges)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	return errors.New("authorization poll timed out")
}

func (c *acmeClient) finalizeAndWait(ctx context.Context, orderURL, finalizeURL string, csrDER []byte) (string, error) {
	csrB64 := base64.RawURLEncoding.EncodeToString(csrDER)
	code, _, body, err := c.postJWS(ctx, finalizeURL, map[string]any{"csr": csrB64}, false)
	if err != nil {
		return "", err
	}
	if code < 200 || code >= 300 {
		return "", fmt.Errorf("finalize HTTP %d: %s", code, strings.TrimSpace(string(body)))
	}
	var ord acmeOrder
	if err := json.Unmarshal(body, &ord); err == nil && ord.Status == "valid" && ord.Certificate != "" {
		return ord.Certificate, nil
	}
	if orderURL == "" {
		return "", errors.New("missing order URL for polling")
	}
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		cCode, _, cBody, err := c.postJWS(ctx, orderURL, nil, false)
		if err != nil {
			return "", err
		}
		if cCode >= 200 && cCode < 300 {
			var cur acmeOrder
			if json.Unmarshal(cBody, &cur) == nil {
				if cur.Status == "valid" && cur.Certificate != "" {
					return cur.Certificate, nil
				}
				if cur.Status == "invalid" {
					return "", fmt.Errorf("order invalid: %s", strings.TrimSpace(string(cBody)))
				}
			}
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	return "", errors.New("order finalization timed out")
}

func (c *acmeClient) downloadCertificate(ctx context.Context, certURL string) ([]byte, error) {
	code, _, body, err := c.postJWS(ctx, certURL, nil, false)
	if err != nil {
		return nil, err
	}
	if code < 200 || code >= 300 {
		return nil, fmt.Errorf("certificate download HTTP %d: %s", code, strings.TrimSpace(string(body)))
	}
	return body, nil
}
