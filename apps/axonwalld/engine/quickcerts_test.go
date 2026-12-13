package engine

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Capability program slices 1.9-1.10: custody, lazy generation, SAN
// policy, CA-purpose refusal, audit registry. mkcert itself is
// faked (no binary in the sandbox); live minting is unverified.

func writeFakeCert(t *testing.T, certPath, keyPath string, isCA bool, dnsNames []string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(0x1234),
		Subject:      pkix.Name{CommonName: "fake"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     dnsNames,
		IsCA:         isCA,
	}
	if isCA {
		tmpl.KeyUsage = x509.KeyUsageCertSign
		tmpl.BasicConstraintsValid = true
		tmpl.MaxPathLenZero = true
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	})
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
}

func testQuickCertsManager(t *testing.T) *QuickCertsManager {
	t.Helper()
	caroot := filepath.Join(t.TempDir(), "mkcert")
	m := NewQuickCertsManager(caroot)
	m.run = func(args []string, env []string) error {
		// Custody contract: CAROOT pinned, no trust-store installs.
		joined := strings.Join(env, " ")
		if !strings.Contains(joined, "CAROOT="+caroot) || !strings.Contains(joined, "TRUST_STORES=none") {
			t.Fatalf("mkcert env = %v, want CAROOT pinned + TRUST_STORES=none", env)
		}
		if len(args) == 1 && args[0] == "-install" {
			writeFakeCert(t, m.rootCertPath(), m.rootKeyPath(), true, nil)
			return nil
		}
		// Mint: -cert-file X -key-file Y names...
		var certPath, keyPath string
		var names []string
		for i := 0; i < len(args); i++ {
			switch args[i] {
			case "-cert-file":
				certPath = args[i+1]
				i++
			case "-key-file":
				keyPath = args[i+1]
				i++
			default:
				names = append(names, args[i])
			}
		}
		writeFakeCert(t, certPath, keyPath, false, names)
		return nil
	}
	return m
}

func TestQuickCertsLazyRootAndCustody(t *testing.T) {
	m := testQuickCertsManager(t)
	// Lazy: nothing exists before first use.
	if _, err := os.Stat(m.caroot); !os.IsNotExist(err) {
		t.Fatal("CAROOT exists before first use; root must be lazy, never install-time")
	}
	if status := m.GetStatus(); status.RootExists {
		t.Fatal("status claims root exists before generation")
	}
	pemText, err := m.RootCertPEM()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(pemText, "BEGIN CERTIFICATE") {
		t.Fatal("root download is not a PEM certificate")
	}
	if info, _ := os.Stat(m.caroot); info.Mode().Perm() != 0o700 {
		t.Fatalf("CAROOT mode = %o, want 700", info.Mode().Perm())
	}
	if info, _ := os.Stat(m.rootKeyPath()); info.Mode().Perm() != 0o600 {
		t.Fatalf("rootCA-key.pem mode = %o, want 600", info.Mode().Perm())
	}
	// Backup exclusion covers the key, not the cert.
	exclusions := QuickCertsBackupExclusions(m.caroot)
	if len(exclusions) != 1 || !strings.HasSuffix(exclusions[0], "rootCA-key.pem") {
		t.Fatalf("backup exclusions = %v", exclusions)
	}
}

func TestQuickCertsHalfRootFailsClosed(t *testing.T) {
	m := testQuickCertsManager(t)
	if err := os.MkdirAll(m.caroot, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFakeCert(t, m.rootCertPath(), filepath.Join(m.caroot, "other-key.pem"), true, nil)
	err := m.EnsureRoot()
	if err == nil || !strings.Contains(err.Error(), "incomplete") {
		t.Fatalf("expected half-root refusal, got %v", err)
	}
}

func TestQuickCertsMintRegistryAndKeyNotRetained(t *testing.T) {
	m := testQuickCertsManager(t)
	res, err := m.Mint(QuickCertsMintRequest{
		Names:          []string{"nas.home.arpa", "192.168.1.10"},
		Requester:      "josh",
		InternalDomain: "home.arpa",
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Serial != "1234" || res.CertPEM == "" || res.KeyPEM == "" {
		t.Fatalf("mint result = %+v", res)
	}
	status := m.GetStatus()
	if len(status.Issued) != 1 || status.Issued[0].Requester != "josh" {
		t.Fatalf("registry = %+v", status.Issued)
	}
	// Leaf key material must not persist anywhere under CAROOT
	// (except the root key itself).
	err = filepath.Walk(m.caroot, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		if path == m.rootKeyPath() {
			return nil
		}
		data, _ := os.ReadFile(path)
		if strings.Contains(string(data), "PRIVATE KEY") {
			t.Fatalf("leaf key retained at %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(m.registryPath()); info.Mode().Perm() != 0o600 {
		t.Fatalf("registry mode = %o, want 600", info.Mode().Perm())
	}
}

func TestQuickCertsSanPolicyNegativeControls(t *testing.T) {
	m := testQuickCertsManager(t)
	// Public name under internal policy: refused.
	if _, err := m.Mint(QuickCertsMintRequest{
		Names: []string{"example.com"}, InternalDomain: "home.arpa",
	}); err == nil || !strings.Contains(err.Error(), "internal SAN policy") {
		t.Fatalf("expected SAN policy refusal, got %v", err)
	}
	// Public IP under internal policy: refused.
	if _, err := m.Mint(QuickCertsMintRequest{
		Names: []string{"203.0.113.10"}, InternalDomain: "home.arpa",
	}); err == nil {
		t.Fatal("expected public-IP refusal")
	}
	// Unrestricted without acknowledgement: refused.
	if _, err := m.Mint(QuickCertsMintRequest{
		Names: []string{"example.com"}, SanPolicy: "unrestricted",
	}); err == nil || !strings.Contains(err.Error(), "acknowledgement") {
		t.Fatalf("expected acknowledgement refusal, got %v", err)
	}
	// Unrestricted with acknowledgement: mints, with warning.
	res, err := m.Mint(QuickCertsMintRequest{
		Names: []string{"example.com"}, SanPolicy: "unrestricted", WidenedAcknowledged: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Warnings) == 0 {
		t.Fatal("unrestricted mint must carry a warning")
	}
}

func TestQuickCertsRefusesCaPurpose(t *testing.T) {
	m := testQuickCertsManager(t)
	for _, purpose := range []string{"ca", "subordinate-ca", "freeipa-external-ca"} {
		_, err := m.Mint(QuickCertsMintRequest{
			Names: []string{"ipa.home.arpa"}, Purpose: purpose, InternalDomain: "home.arpa",
		})
		if err == nil || !strings.Contains(err.Error(), "pathlen 0") {
			t.Fatalf("purpose %q: expected mkcert CA refusal, got %v", purpose, err)
		}
	}
}

func TestQuickCertsRotationDestroysOldKey(t *testing.T) {
	m := testQuickCertsManager(t)
	if _, err := m.Mint(QuickCertsMintRequest{
		Names: []string{"nas.home.arpa"}, InternalDomain: "home.arpa",
	}); err != nil {
		t.Fatal(err)
	}
	oldKey, _ := os.ReadFile(m.rootKeyPath())
	if err := m.RotateRoot(); err != nil {
		t.Fatal(err)
	}
	newKey, err := os.ReadFile(m.rootKeyPath())
	if err != nil {
		t.Fatal(err)
	}
	if string(newKey) == string(oldKey) {
		t.Fatal("rotation kept the old root key")
	}
	// Old key must not survive anywhere under CAROOT.
	err = filepath.Walk(m.caroot, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || path == m.rootKeyPath() {
			return err
		}
		data, _ := os.ReadFile(path)
		if string(data) == string(oldKey) {
			t.Fatalf("old root key retained at %s after rotation", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if status := m.GetStatus(); len(status.Issued) != 0 {
		t.Fatalf("registry should reset on rotation (archived), got %d entries", len(status.Issued))
	}
}
