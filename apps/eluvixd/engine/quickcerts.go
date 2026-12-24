package engine

// mkcert quick certs: daemon custody + mint facility (capability
// program slices 1.9-1.10).
//
// Custody: CAROOT under daemon state (/var/lib/eluvixos/mkcert by
// default), directory 0700, rootCA-key.pem 0600 root-only, root
// generated LAZILY on first use -- never at install, never
// default-shipped. The root key is excluded from backups by
// construction (backups carry DesiredState, not this tree; the key
// path is listed in QuickCertsBackupExclusions for any filesystem
// backup that grows later). Rotation = new root + client re-trust;
// there is no revocation, and the console copy says so.
//
// Security framing, encoded not just documented: the mkcert root is
// name-unconstrained (a leaked rootCA-key.pem mints for any name,
// trusted by every client that installed the root), leaves are
// long-lived (2y3m), and mkcert CANNOT sign a FreeIPA external CA --
// its issuance is leaf-only and its root is pathlen 0, so a
// subordinate CA beneath it fails path validation. Mint requests
// with a CA purpose are refused with that explanation. SAN policy
// defaults to internal-only (N10): internal domain + home.arpa +
// private IPs; unrestricted requires the operator acknowledgement
// recorded in DesiredState and passed through by the console.
//
// Minting shells out to the distro mkcert binary with CAROOT pinned
// and TRUST_STORES=none (root generation must not silently install
// trust into system stores; trust installation is the operator's
// explicit per-client step). Leaf keys are delivered once and not
// retained: the audit registry keeps metadata only (names, serial,
// expiry, requester, timestamp).
//
// Live mkcert behaviour is unverified in the sandbox (no mkcert
// binary here); the runner is injectable and custody/policy/registry
// are unit-tested with a fake.

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const defaultQuickCertsCaroot = "/var/lib/eluvixos/mkcert"

// QuickCertsBackupExclusions lists paths that must never enter a
// backup: the root key in a backup is the root in a backup. The
// root CERT is safe to include (it is public and downloadable).
func QuickCertsBackupExclusions(caroot string) []string {
	if caroot == "" {
		caroot = defaultQuickCertsCaroot
	}
	return []string{filepath.Join(caroot, "rootCA-key.pem")}
}

type QuickCertsMintRequest struct {
	Names     []string `json:"names"`
	Requester string   `json:"requester"`
	// Purpose must be empty or "leaf". CA purposes are refused.
	Purpose string `json:"purpose,omitempty"`
	// SanPolicy: "internal" (default) or "unrestricted".
	SanPolicy string `json:"sanPolicy,omitempty"`
	// InternalDomain restricts internal-policy SANs (plus home.arpa
	// and private IPs, always allowed).
	InternalDomain string `json:"internalDomain,omitempty"`
	// WidenedAcknowledged mirrors DesiredState; required for
	// unrestricted minting.
	WidenedAcknowledged bool `json:"widenedAcknowledged,omitempty"`
}

type QuickCertsMintResult struct {
	Names     []string `json:"names"`
	Serial    string   `json:"serial"`
	ExpiresAt string   `json:"expiresAt"`
	CertPEM   string   `json:"certPem"`
	KeyPEM    string   `json:"keyPem"`
	Warnings  []string `json:"warnings,omitempty"`
}

type QuickCertsRegistryEntry struct {
	Names     []string `json:"names"`
	Serial    string   `json:"serial"`
	ExpiresAt string   `json:"expiresAt"`
	Requester string   `json:"requester"`
	IssuedAt  string   `json:"issuedAt"`
}

type QuickCertsStatus struct {
	RootExists    bool                      `json:"rootExists"`
	RootExpiresAt string                    `json:"rootExpiresAt,omitempty"`
	Issued        []QuickCertsRegistryEntry `json:"issued"`
	ExpiringSoon  int                       `json:"expiringSoon"`
	Warnings      []string                  `json:"warnings,omitempty"`
}

type QuickCertsManager struct {
	mu        sync.Mutex
	caroot    string
	mkcertBin string
	// run executes mkcert with args + extra env; injectable for tests.
	run func(args []string, env []string) error
	now func() time.Time
}

func NewQuickCertsManager(caroot string) *QuickCertsManager {
	if caroot == "" {
		caroot = defaultQuickCertsCaroot
	}
	return &QuickCertsManager{caroot: caroot, mkcertBin: "mkcert", now: time.Now}
}

func (m *QuickCertsManager) runMkcert(args []string) error {
	env := []string{"CAROOT=" + m.caroot, "TRUST_STORES=none"}
	if m.run != nil {
		return m.run(args, env)
	}
	cmd := exec.Command(m.mkcertBin, args...)
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("mkcert %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (m *QuickCertsManager) rootCertPath() string { return filepath.Join(m.caroot, "rootCA.pem") }
func (m *QuickCertsManager) rootKeyPath() string  { return filepath.Join(m.caroot, "rootCA-key.pem") }
func (m *QuickCertsManager) registryPath() string { return filepath.Join(m.caroot, "registry.json") }

// EnsureRoot generates the root lazily on first use and enforces
// custody permissions on every call. It does NOT install trust into
// any store (TRUST_STORES=none): clients install the downloaded root
// explicitly, per the console instructions.
func (m *QuickCertsManager) EnsureRoot() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ensureRootLocked()
}

func (m *QuickCertsManager) ensureRootLocked() error {
	if err := os.MkdirAll(m.caroot, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(m.caroot, 0o700); err != nil {
		return err
	}
	_, certErr := os.Stat(m.rootCertPath())
	_, keyErr := os.Stat(m.rootKeyPath())
	if os.IsNotExist(certErr) || os.IsNotExist(keyErr) {
		if certErr == nil || keyErr == nil {
			// Half a root is a custody failure, not a fresh start:
			// regenerating would silently orphan every client that
			// trusted the old root.
			return fmt.Errorf("quick-certs CAROOT %s is incomplete (root cert/key mismatch); refusing to regenerate silently", m.caroot)
		}
		if err := m.runMkcert([]string{"-install"}); err != nil {
			return err
		}
	}
	if err := os.Chmod(m.rootKeyPath(), 0o600); err != nil {
		return err
	}
	return os.Chmod(m.rootCertPath(), 0o644)
}

// RootCertPEM returns the public root cert for download, generating
// the root lazily if this is first use.
func (m *QuickCertsManager) RootCertPEM() (string, error) {
	if err := m.EnsureRoot(); err != nil {
		return "", err
	}
	data, err := os.ReadFile(m.rootCertPath())
	if err != nil {
		return "", err
	}
	return string(data), nil
}

var quickCertLabelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)

func validateQuickCertName(name string) error {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return fmt.Errorf("empty certificate name")
	}
	if ip := net.ParseIP(n); ip != nil {
		return nil
	}
	labels := strings.Split(strings.TrimPrefix(n, "*."), ".")
	if len(labels) < 2 {
		return fmt.Errorf("certificate name %q must be a dotted hostname, wildcard, or IP", name)
	}
	for _, label := range labels {
		if !quickCertLabelRe.MatchString(label) {
			return fmt.Errorf("certificate name %q has invalid label %q", name, label)
		}
	}
	return nil
}

func isPrivateIP(ip net.IP) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()
}

// checkSanPolicy enforces N10: internal by default.
func checkSanPolicy(req QuickCertsMintRequest) ([]string, error) {
	policy := req.SanPolicy
	if policy == "" {
		policy = "internal"
	}
	switch policy {
	case "internal":
		internal := strings.ToLower(strings.TrimSpace(req.InternalDomain))
		for _, name := range req.Names {
			n := strings.ToLower(strings.TrimSpace(name))
			if ip := net.ParseIP(n); ip != nil {
				if !isPrivateIP(ip) {
					return nil, fmt.Errorf("SAN %q is a public IP; internal SAN policy allows private IPs only (widen the policy to mint for it)", name)
				}
				continue
			}
			host := strings.TrimPrefix(n, "*.")
			if host == "home.arpa" || strings.HasSuffix(host, ".home.arpa") {
				continue
			}
			if internal != "" && (host == internal || strings.HasSuffix(host, "."+internal)) {
				continue
			}
			return nil, fmt.Errorf("SAN %q is outside the internal domain; internal SAN policy allows %s, home.arpa, and private IPs (widen the policy to mint for it)", name, internal)
		}
		return nil, nil
	case "unrestricted":
		if !req.WidenedAcknowledged {
			return nil, fmt.Errorf("unrestricted SAN policy requires the operator acknowledgement (quickCerts.widenedAcknowledged): the mkcert root is name-unconstrained")
		}
		return []string{"unrestricted SAN policy: this certificate was minted outside the internal domain by a name-unconstrained root"}, nil
	default:
		return nil, fmt.Errorf("unknown SAN policy %q", policy)
	}
}

// Mint issues a leaf certificate. Admin authorisation is enforced by
// the console action; the daemon enforces shape, purpose, and SAN
// policy regardless of caller.
func (m *QuickCertsManager) Mint(req QuickCertsMintRequest) (*QuickCertsMintResult, error) {
	if req.Purpose != "" && req.Purpose != "leaf" {
		return nil, fmt.Errorf(
			"mkcert cannot issue %q certificates: its issuance is leaf-only and its root is pathlen 0, so it cannot sign a subordinate CA (including a FreeIPA external CA). Use a real CA (Dogtag, step-ca, or your corporate PKI) for CA purposes",
			req.Purpose,
		)
	}
	if len(req.Names) == 0 {
		return nil, fmt.Errorf("at least one certificate name is required")
	}
	if len(req.Names) > 20 {
		return nil, fmt.Errorf("too many certificate names (%d, max 20)", len(req.Names))
	}
	for _, name := range req.Names {
		if err := validateQuickCertName(name); err != nil {
			return nil, err
		}
	}
	warnings, err := checkSanPolicy(req)
	if err != nil {
		return nil, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.ensureRootLocked(); err != nil {
		return nil, err
	}
	tmpDir, err := os.MkdirTemp(m.caroot, "mint-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir) // leaf key is delivered once, never retained
	certPath := filepath.Join(tmpDir, "cert.pem")
	keyPath := filepath.Join(tmpDir, "key.pem")
	args := append([]string{"-cert-file", certPath, "-key-file", keyPath}, req.Names...)
	if err := m.runMkcert(args); err != nil {
		return nil, err
	}
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	serial, expiresAt := parseLeafMetadata(certPEM)
	entry := QuickCertsRegistryEntry{
		Names:     req.Names,
		Serial:    serial,
		ExpiresAt: expiresAt,
		Requester: req.Requester,
		IssuedAt:  m.now().UTC().Format(time.RFC3339),
	}
	if err := m.appendRegistryLocked(entry); err != nil {
		return nil, err
	}
	return &QuickCertsMintResult{
		Names:     req.Names,
		Serial:    serial,
		ExpiresAt: expiresAt,
		CertPEM:   string(certPEM),
		KeyPEM:    string(keyPEM),
		Warnings:  warnings,
	}, nil
}

func parseLeafMetadata(certPEM []byte) (string, string) {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return "", ""
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", ""
	}
	return cert.SerialNumber.Text(16), cert.NotAfter.UTC().Format(time.RFC3339)
}

func (m *QuickCertsManager) loadRegistryLocked() []QuickCertsRegistryEntry {
	data, err := os.ReadFile(m.registryPath())
	if err != nil {
		return []QuickCertsRegistryEntry{}
	}
	var entries []QuickCertsRegistryEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		return []QuickCertsRegistryEntry{}
	}
	return entries
}

func (m *QuickCertsManager) appendRegistryLocked(entry QuickCertsRegistryEntry) error {
	entries := append(m.loadRegistryLocked(), entry)
	encoded, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return err
	}
	return writeSecretFile(m.registryPath(), encoded, 0o600)
}

// RotateRoot replaces the root: the old key is destroyed, the old
// cert + registry are archived for audit, and a fresh root is
// generated. Every client must re-trust the new root; certificates
// from the old root keep working until expiry but nothing new can
// be minted under it. There is no revocation.
func (m *QuickCertsManager) RotateRoot() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, err := os.Stat(m.rootCertPath()); err == nil {
		archive := filepath.Join(m.caroot, "rotated-"+m.now().UTC().Format("20060102T150405Z"))
		if err := os.MkdirAll(archive, 0o700); err != nil {
			return err
		}
		if err := os.Rename(m.rootCertPath(), filepath.Join(archive, "rootCA.pem")); err != nil {
			return err
		}
		if _, err := os.Stat(m.registryPath()); err == nil {
			_ = os.Rename(m.registryPath(), filepath.Join(archive, "registry.json"))
		}
		// Destroy the old key: rotation after a suspected leak must
		// not leave the old root mintable on disk.
		_ = os.Remove(m.rootKeyPath())
	}
	return m.ensureRootLocked()
}

func (m *QuickCertsManager) GetStatus() QuickCertsStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	status := QuickCertsStatus{Issued: m.loadRegistryLocked()}
	if data, err := os.ReadFile(m.rootCertPath()); err == nil {
		status.RootExists = true
		if block, _ := pem.Decode(data); block != nil {
			if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
				status.RootExpiresAt = cert.NotAfter.UTC().Format(time.RFC3339)
			}
		}
	}
	soon := m.now().Add(30 * 24 * time.Hour)
	for _, entry := range status.Issued {
		if expiry, err := time.Parse(time.RFC3339, entry.ExpiresAt); err == nil && expiry.Before(soon) {
			status.ExpiringSoon++
		}
	}
	if status.RootExists {
		status.Warnings = append(status.Warnings,
			"mkcert root is name-unconstrained with no revocation: treat rootCA-key.pem custody as total client-trust custody; rotation requires every client to re-trust")
	}
	return status
}
