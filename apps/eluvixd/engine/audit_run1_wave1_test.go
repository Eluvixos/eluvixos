package engine

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditRun1Wave1_MMDBPointerCycleAndBudget(t *testing.T) {
	// Self-referential pointer at offset 0 (type 1, ptrSize 0, offset 0 -> 0x20, 0x00)
	r := &MMDBReader{data: []byte{0x20, 0x00}}
	b := newMMDBDecodeBudget(16, 8)
	b.inProgress[0] = struct{}{}
	if _, _, err := r.decodeValueBudget(0, 0, 0, b); err == nil {
		t.Fatal("expected cycle error for self-referential MMDB pointer")
	}
	// Budget exhaustion
	b2 := newMMDBDecodeBudget(0, 8)
	if _, _, err := r.decodeValueBudget(0, 0, 0, b2); err == nil {
		t.Fatal("expected error when MMDB decode budget is exhausted")
	}
}

func TestAuditRun1Wave1_AppendHaFencingAuditEventRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(target, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "audit.jsonl")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := AppendHaFencingAuditEvent(link, HaFencingAuditEvent{}); err == nil {
		t.Fatal("expected symlink refusal in AppendHaFencingAuditEvent")
	}
	got, _ := os.ReadFile(target)
	if string(got) != "keep" {
		t.Fatalf("symlink target was modified: %q", string(got))
	}
}

func TestAuditRun1Wave1_RenderLLDPConfigExcludesWAN(t *testing.T) {
	var b TopologyRuntimeBundle
	b.Enabled = true
	b.Config.LLDP.Enabled = true
	b.Config.LLDP.ExcludeWan = true
	b.Config.LLDP.SystemDescription = "fw01\nconfigure system interface pattern !!wan0"
	b.LLDP.Enabled = true
	b.LLDP.ConfContent = "# !wan*\nconfigure system interface pattern !!wan0,wan0\n"
	b.LLDP.ExcludedWanInterfaces = []string{"eth0"}
	b.LLDP.AllowedInterfaces = []string{"wan0", "eth1", "!!wan1"}

	conf := renderLLDPConfig(b)
	if strings.Contains(conf, "\nconfigure system interface pattern !!wan0") || strings.Contains(conf, ",wan0") {
		t.Fatalf("unsafe LLDP directive leaked into generated config:\n%s", conf)
	}
	if !strings.Contains(conf, "configure system interface pattern !eth0,!wan*,eth1\n") {
		t.Fatalf("expected structured WAN exclusion pattern, got:\n%s", conf)
	}
}

func TestAuditRun1Wave1_ReadSafeAuthorizedKeysFile(t *testing.T) {
	dir := t.TempDir()
	sshDir := filepath.Join(dir, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "real-keys")
	if err := os.WriteFile(target, []byte("ssh-ed25519 AAAA test@host\n"), 0600); err != nil {
		t.Fatal(err)
	}
	sym := filepath.Join(sshDir, "authorized_keys")
	if err := os.Symlink(target, sym); err != nil {
		t.Fatal(err)
	}
	if _, ok := readSafeAuthorizedKeysFile(verifiedSSHKeySource{path: sym}); ok {
		t.Fatal("expected symlink authorized_keys to be rejected")
	}
	_ = os.Remove(sym)
	if err := os.WriteFile(sym, []byte("ssh-ed25519 AAAA test@host\n"), 0664); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sym, 0664); err != nil {
		t.Fatal(err)
	}
	if _, ok := readSafeAuthorizedKeysFile(verifiedSSHKeySource{path: sym}); ok {
		t.Fatal("expected group-writable authorized_keys to be rejected")
	}
}

func TestAuditRun1Wave1_MatchK3sNodeExcludesPreExistingAndShortHostname(t *testing.T) {
	nodes := []K3sNodeInfo{
		{Name: "node1.example.local", InternalIp: "10.0.0.10"},
	}
	if _, ok := matchK3sNodeForSessionExcluding(nodes, "10.0.0.10", "node1.example.local", map[string]bool{"node1.example.local": true}); ok {
		t.Fatal("expected pre-existing node to be excluded")
	}
	if _, ok := matchK3sNodeForSessionExcluding(nodes, "", "node1", nil); ok {
		t.Fatal("expected ambiguous shortHostname fallback to be rejected")
	}
}

func TestAuditRun1Wave1_PkiEnrollMethodAndPostEnrollLock(t *testing.T) {
	m := &SqliteSyncManager{cfg: SqliteSyncConfig{AuthToken: "secret-tok"}}
	m.markMTLSEnrolled()

	reqGet := httptest.NewRequest(http.MethodGet, "/api/v1/sync/pki-enroll", nil)
	reqGet.Header.Set("X-Axonwall-Sync-Token", "secret-tok")
	recGet := httptest.NewRecorder()
	m.handlePkiEnroll(recGet, reqGet)
	if recGet.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for GET pki-enroll, got %d", recGet.Code)
	}

	reqPost := httptest.NewRequest(http.MethodPost, "/api/v1/sync/pki-enroll", strings.NewReader(`{"csrPem":"x"}`))
	reqPost.Header.Set("X-Axonwall-Sync-Token", "secret-tok")
	recPost := httptest.NewRecorder()
	m.handlePkiEnroll(recPost, reqPost)
	if recPost.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for un-mTLS POST after enrollment, got %d", recPost.Code)
	}

	// SignHAPKICSR rejects invalid CSR PEM cleanly.
	if _, err := SignHAPKICSR([]byte("not-a-csr"), []string{"10.0.0.2"}); err == nil {
		t.Fatal("expected SignHAPKICSR to reject invalid CSR PEM")
	}
	_ = ecdsa.GenerateKey
	_ = elliptic.P256
	_ = rand.Reader
	_ = x509.CreateCertificateRequest
	_ = pkix.Name{}
	_ = pem.EncodeToMemory
	_ = net.ParseIP
}
