package engine

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type pairingTestEnv struct {
	mgr         *K3sManager
	root        string
	serverDir   string
	etcDir      string
	stateDir    string
	certsDir    string
	sshAuthFile string
	nowMu       sync.Mutex
	now         time.Time
}

func newPairingTestEnv(t *testing.T, withCert bool) (*pairingTestEnv, string) {
	t.Helper()
	root := t.TempDir()
	etcDir := filepath.Join(root, "etc-k3s")
	manifestDir := filepath.Join(root, "manifests")
	stateDir := filepath.Join(root, "state")
	vowDir := filepath.Join(root, "vow")
	serverDir := filepath.Join(root, "k3s-server")
	certsDir := filepath.Join(root, "certs")
	sshDir := filepath.Join(root, "ssh")

	for _, d := range []string{etcDir, manifestDir, stateDir, vowDir, filepath.Join(serverDir, "tls"), certsDir, sshDir} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	cleanupPaths := SetK3sPathsForTest(etcDir, manifestDir, stateDir, vowDir)
	t.Cleanup(cleanupPaths)

	// Stage node-token and server-ca.crt
	if err := os.WriteFile(filepath.Join(serverDir, "node-token"), []byte("K10testsecret::server:abcdef123456\n"), 0600); err != nil {
		t.Fatalf("write node-token: %v", err)
	}
	caPEM, _ := generateSelfSignedTestCertPEM(t, "axonwall-k3s-ca", true)
	if err := os.WriteFile(filepath.Join(serverDir, "tls", "server-ca.crt"), caPEM, 0644); err != nil {
		t.Fatalf("write server-ca.crt: %v", err)
	}

	var leafFP string
	if withCert {
		leafPEM, fp := generateSelfSignedTestCertPEM(t, "axonwall.local", false)
		leafFP = fp
		if err := os.WriteFile(filepath.Join(certsDir, "hub.crt"), leafPEM, 0644); err != nil {
			t.Fatalf("write hub.crt: %v", err)
		}
		// Write ca.crt too to ensure ca.crt is excluded from leaf fingerprints.
		if err := os.WriteFile(filepath.Join(certsDir, "ca.crt"), caPEM, 0644); err != nil {
			t.Fatalf("write ca.crt: %v", err)
		}
	}

	// Stage bundled core-k3s binary inside stateDir (coreK3sBinaryPath() resolves under k3sStateDir)
	pm := NewPluginManager(stateDir)
	stageCoreK3sTree(t, pm)

	sshAuthFile := filepath.Join(sshDir, "authorized_keys")
	sshContent := strings.Join([]string{
		"# comment line",
		"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyData1234567890abcdef admin@axonwall",
		`command="/bin/sh" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyData1234567890abcdef injected@bad`,
		"ssh-ed25519 not_valid_base64!!! bad@key",
		"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQC0MockRsaKeyBlobForTestingOnly1234567890== ops@lan",
	}, "\n") + "\n"
	if err := os.WriteFile(sshAuthFile, []byte(sshContent), 0600); err != nil {
		t.Fatalf("write authorized_keys: %v", err)
	}

	mgr := NewK3sManager()
	t.Cleanup(mgr.StopPairingReconciler)

	env := &pairingTestEnv{
		mgr:         mgr,
		root:        root,
		serverDir:   serverDir,
		etcDir:      etcDir,
		stateDir:    stateDir,
		certsDir:    certsDir,
		sshAuthFile: sshAuthFile,
		now:         time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC),
	}

	p := mgr.pairingState()
	p.mu.Lock()
	p.hooks = k3sPairingHooks{
		now:             env.currentTime,
		k3sServerDir:    serverDir,
		certsDir:        certsDir,
		caddyCertDirs:   nil,
		sshAuthKeyGlobs: []string{sshAuthFile},
		loopbackDialFn:  nil,
		localAddrsFn: func() ([]net.Addr, error) {
			_, ipNet, _ := net.ParseCIDR("192.168.50.1/24")
			return []net.Addr{&net.IPNet{IP: net.ParseIP("192.168.50.1"), Mask: ipNet.Mask}}, nil
		},
		probeNodesFn: func(ctx context.Context) ([]K3sNodeInfo, error) {
			return nil, nil
		},
		updateNodeSchedulingFn: mgr.UpdateNodeScheduling,
		reconcileInterval:      15 * time.Millisecond,
	}
	p.mu.Unlock()

	return env, leafFP
}

func (e *pairingTestEnv) currentTime() time.Time {
	e.nowMu.Lock()
	defer e.nowMu.Unlock()
	return e.now
}

func (e *pairingTestEnv) advance(d time.Duration) {
	e.nowMu.Lock()
	defer e.nowMu.Unlock()
	e.now = e.now.Add(d)
}

func generateSelfSignedTestCertPEM(t *testing.T, cn string, isCA bool) ([]byte, string) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	if isCA {
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	sum := sha256.Sum256(der)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return pemBytes, hex.EncodeToString(sum[:])
}

func assertPairingStatus(t *testing.T, err error, wantStatus int) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error with status %d, got nil", wantStatus)
	}
	var pe *K3sPairingError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *K3sPairingError, got %T (%v)", err, err)
	}
	if pe.StatusCode != wantStatus {
		t.Fatalf("expected HTTP status %d, got %d (%s)", wantStatus, pe.StatusCode, pe.Message)
	}
}

func TestK3sPair_CreatePresetsValidationAndRedaction(t *testing.T) {
	env, leafFP := newPairingTestEnv(t, true)

	// Invalid preset
	_, err := env.mgr.CreatePairingSession(K3sPairCreateRequest{Preset: "bogus"})
	assertPairingStatus(t, err, http.StatusBadRequest)

	// Protected label rejected
	_, err = env.mgr.CreatePairingSession(K3sPairCreateRequest{
		CustomLabels: []string{"node-role.kubernetes.io/control-plane=true"},
	})
	assertPairingStatus(t, err, http.StatusBadRequest)

	// Invalid taint rejected
	_, err = env.mgr.CreatePairingSession(K3sPairCreateRequest{
		CustomTaints: []string{"dedicated=gpu:InvalidEffect"},
	})
	assertPairingStatus(t, err, http.StatusBadRequest)

	// Default preset + TTL clamp low (10 -> 300)
	s1, err := env.mgr.CreatePairingSession(K3sPairCreateRequest{
		TtlSeconds:   10,
		CustomLabels: []string{"rack=r1"},
		CustomTaints: []string{"workload=storage:NoSchedule"},
	})
	if err != nil {
		t.Fatalf("create default session: %v", err)
	}
	if s1.Preset != "worker-storage" || s1.Role != "agent" {
		t.Fatalf("unexpected preset/role: %+v", s1)
	}
	if !s1.EnableServiceLb || !s1.PropagateAdminSshKeys || !s1.ConfigureRegistryMirror {
		t.Fatalf("unexpected boolean defaults: %+v", s1)
	}
	if s1.TtlRemainingSeconds != 300 {
		t.Fatalf("expected clamped TTL 300, got %d", s1.TtlRemainingSeconds)
	}
	if len(s1.Code) != 7 || s1.Code[3] != '-' {
		t.Fatalf("expected NNN-NNN code on create, got %q", s1.Code)
	}
	if len(s1.TlsFingerprints) != 1 || s1.TlsFingerprints[0] != leafFP {
		t.Fatalf("expected leaf fingerprint %s, got %v", leafFP, s1.TlsFingerprints)
	}
	if s1.TlsSas == "" {
		t.Fatalf("expected non-empty tlsSas")
	}

	// ha-server preset + TTL clamp high (9999 -> 1800) + enableServiceLb defaults false
	s2, err := env.mgr.CreatePairingSession(K3sPairCreateRequest{
		Preset:     "ha-server",
		TtlSeconds: 9999,
	})
	if err != nil {
		t.Fatalf("create ha-server session: %v", err)
	}
	if s2.Role != "server" || s2.EnableServiceLb || s2.TtlRemainingSeconds != 1800 {
		t.Fatalf("unexpected ha-server session: %+v", s2)
	}

	// List redacts codes
	listed := env.mgr.ListPairingSessions()
	if len(listed) != 2 {
		t.Fatalf("expected 2 listed sessions, got %d", len(listed))
	}
	for _, item := range listed {
		if item.Code != "•••-•••" {
			t.Fatalf("expected redacted code in list, got %q", item.Code)
		}
	}
}

func TestK3sPair_RedeemSuccessBinaryTicketAndTamper(t *testing.T) {
	env, leafFP := newPairingTestEnv(t, true)

	created, err := env.mgr.CreatePairingSession(K3sPairCreateRequest{
		Preset:       "worker-compute",
		CustomLabels: []string{"tier=compute"},
		CustomTaints: []string{"gpu=true:PreferNoSchedule"},
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	// Redeem without dashes/spaces normalized + uppercased TLS hash
	resp, err := env.mgr.RedeemPairingSession(K3sPairRedeemRequest{
		Code:                  strings.ReplaceAll(created.Code, "-", " "),
		ObservedTlsCertSha256: strings.ToUpper(leafFP),
		Hostname:              "worker-01.lan",
	}, "192.168.50.42:51234")
	if err != nil {
		t.Fatalf("redeem: %v", err)
	}
	if resp.JoinToken != "K10testsecret::server:abcdef123456" {
		t.Fatalf("unexpected joinToken: %q", resp.JoinToken)
	}
	if resp.ServerUrl != "https://192.168.50.1:6443" {
		t.Fatalf("unexpected serverUrl: %q", resp.ServerUrl)
	}
	if resp.Role != "agent" || resp.Preset != "worker-compute" {
		t.Fatalf("unexpected role/preset: %+v", resp)
	}
	if !strings.Contains(resp.RegistriesYaml, "http://127.0.0.1:5001") {
		t.Fatalf("expected auto-generated mirror registries.yaml, got %q", resp.RegistriesYaml)
	}
	if len(resp.BinaryTicket) != 64 {
		t.Fatalf("expected 64-hex binary ticket, got %q", resp.BinaryTicket)
	}
	if len(resp.AdminSshAuthorizedKeys) != 2 {
		t.Fatalf("expected 2 sanitized SSH keys, got %v", resp.AdminSshAuthorizedKeys)
	}
	for _, k := range resp.AdminSshAuthorizedKeys {
		if strings.Contains(k, "command=") {
			t.Fatalf("unsanitized SSH key leaked: %q", k)
		}
	}

	// Wrong IP subnet cannot consume ticket
	_, _, err = env.mgr.ConsumeBinaryTicket(resp.BinaryTicket, "10.99.99.5")
	assertPairingStatus(t, err, http.StatusForbidden)

	// Same /24 succeeds
	binPath, sum, err := env.mgr.ConsumeBinaryTicket(resp.BinaryTicket, "192.168.50.99")
	if err != nil {
		t.Fatalf("ConsumeBinaryTicket: %v", err)
	}
	if binPath != coreK3sBinaryPath() || len(sum) != 64 {
		t.Fatalf("unexpected binary result path=%q sum=%q", binPath, sum)
	}

	// Session status transitioned to binary-streamed
	view, err := env.mgr.GetPairingSession(created.ID)
	if err != nil {
		t.Fatalf("GetPairingSession: %v", err)
	}
	if view.Status != k3sPairStatusBinaryStreamed {
		t.Fatalf("expected status binary-streamed, got %q", view.Status)
	}

	// Replay ticket fails (single-use)
	_, _, err = env.mgr.ConsumeBinaryTicket(resp.BinaryTicket, "192.168.50.42")
	assertPairingStatus(t, err, http.StatusForbidden)

	// Expired binary ticket fails
	createdExp, err := env.mgr.CreatePairingSession(K3sPairCreateRequest{})
	if err != nil {
		t.Fatalf("createExp: %v", err)
	}
	respExp, err := env.mgr.RedeemPairingSession(K3sPairRedeemRequest{
		Code:                  createdExp.Code,
		ObservedTlsCertSha256: leafFP,
		Hostname:              "worker-exp",
	}, "192.168.50.44")
	if err != nil {
		t.Fatalf("redeemExp: %v", err)
	}
	env.advance(6 * time.Minute)
	_, _, err = env.mgr.ConsumeBinaryTicket(respExp.BinaryTicket, "192.168.50.44")
	assertPairingStatus(t, err, http.StatusForbidden)

	// Tampered binary fails verification
	created2, err := env.mgr.CreatePairingSession(K3sPairCreateRequest{})
	if err != nil {
		t.Fatalf("create2: %v", err)
	}
	resp2, err := env.mgr.RedeemPairingSession(K3sPairRedeemRequest{
		Code:                  created2.Code,
		ObservedTlsCertSha256: leafFP,
		Hostname:              "worker-02",
	}, "192.168.50.43")
	if err != nil {
		t.Fatalf("redeem2: %v", err)
	}
	if err := os.WriteFile(coreK3sBinaryPath(), []byte("#!/bin/sh\necho tampered\n"), 0755); err != nil {
		t.Fatalf("tamper binary: %v", err)
	}
	_, _, err = env.mgr.ConsumeBinaryTicket(resp2.BinaryTicket, "192.168.50.43")
	assertPairingStatus(t, err, http.StatusServiceUnavailable)
}

func TestK3sPair_RateLimitAndGlobalLockout(t *testing.T) {
	env, leafFP := newPairingTestEnv(t, true)

	s1, err := env.mgr.CreatePairingSession(K3sPairCreateRequest{})
	if err != nil {
		t.Fatalf("create s1: %v", err)
	}
	s2, err := env.mgr.CreatePairingSession(K3sPairCreateRequest{})
	if err != nil {
		t.Fatalf("create s2: %v", err)
	}

	// Per-IP rate limit: 3 attempts in 60s allowed, 4th returns 429
	for i := 0; i < 3; i++ {
		_, err = env.mgr.RedeemPairingSession(K3sPairRedeemRequest{
			Code:                  "999-999",
			ObservedTlsCertSha256: leafFP,
		}, "10.0.0.10")
		assertPairingStatus(t, err, http.StatusForbidden)
	}
	_, err = env.mgr.RedeemPairingSession(K3sPairRedeemRequest{
		Code:                  s1.Code,
		ObservedTlsCertSha256: leafFP,
	}, "10.0.0.10")
	assertPairingStatus(t, err, http.StatusTooManyRequests)

	// 2 more invalid attempts from another IP reach global 5 failedAttempts -> burns s1 and s2
	for i := 0; i < 2; i++ {
		_, err = env.mgr.RedeemPairingSession(K3sPairRedeemRequest{
			Code:                  "888-888",
			ObservedTlsCertSha256: leafFP,
		}, "10.0.0.11")
		assertPairingStatus(t, err, http.StatusForbidden)
	}

	v1, _ := env.mgr.GetPairingSession(s1.ID)
	v2, _ := env.mgr.GetPairingSession(s2.ID)
	if v1.Status != k3sPairStatusBurned || v2.Status != k3sPairStatusBurned {
		t.Fatalf("expected both active sessions burned at 5 attempts, got s1=%s s2=%s", v1.Status, v2.Status)
	}

	// Advancing > 60s clears rate limit for 10.0.0.10, and with no pending sessions returns 404
	env.advance(61 * time.Second)
	_, err = env.mgr.RedeemPairingSession(K3sPairRedeemRequest{
		Code:                  s1.Code,
		ObservedTlsCertSha256: leafFP,
	}, "10.0.0.10")
	assertPairingStatus(t, err, http.StatusNotFound)
}

func TestK3sPair_SourceIPAndAntiMITM(t *testing.T) {
	env, leafFP := newPairingTestEnv(t, true)

	// 1. Public IP rejected when allowRemoteSource == false
	sLocal, err := env.mgr.CreatePairingSession(K3sPairCreateRequest{AllowRemoteSource: false})
	if err != nil {
		t.Fatalf("create sLocal: %v", err)
	}
	_, err = env.mgr.RedeemPairingSession(K3sPairRedeemRequest{
		Code:                  sLocal.Code,
		ObservedTlsCertSha256: leafFP,
	}, "203.0.113.10")
	assertPairingStatus(t, err, http.StatusForbidden)

	// CGNAT 100.64.1.5 is allowed on local-only session
	if _, err := env.mgr.RedeemPairingSession(K3sPairRedeemRequest{
		Code:                  sLocal.Code,
		ObservedTlsCertSha256: leafFP,
		Hostname:              "cgnat-node",
	}, "100.64.1.5"); err != nil {
		t.Fatalf("expected CGNAT IP to be permitted: %v", err)
	}

	// 2. Public IP allowed when allowRemoteSource == true
	sRemote, err := env.mgr.CreatePairingSession(K3sPairCreateRequest{AllowRemoteSource: true})
	if err != nil {
		t.Fatalf("create sRemote: %v", err)
	}
	if _, err := env.mgr.RedeemPairingSession(K3sPairRedeemRequest{
		Code:                  sRemote.Code,
		ObservedTlsCertSha256: leafFP,
		Hostname:              "remote-node",
	}, "203.0.113.20"); err != nil {
		t.Fatalf("expected public IP when allowRemoteSource=true: %v", err)
	}

	// 3. Anti-MITM: empty observed hash when certs exist -> burn & 403
	sEmptyTls, err := env.mgr.CreatePairingSession(K3sPairCreateRequest{})
	if err != nil {
		t.Fatalf("create sEmptyTls: %v", err)
	}
	_, err = env.mgr.RedeemPairingSession(K3sPairRedeemRequest{
		Code:                  sEmptyTls.Code,
		ObservedTlsCertSha256: "",
	}, "172.16.10.2")
	assertPairingStatus(t, err, http.StatusForbidden)
	vEmpty, _ := env.mgr.GetPairingSession(sEmptyTls.ID)
	if vEmpty.Status != k3sPairStatusBurned {
		t.Fatalf("expected burned session on empty TLS hash, got %s", vEmpty.Status)
	}

	// 4. Anti-MITM: mismatched hash -> burn & 403
	sBadTls, err := env.mgr.CreatePairingSession(K3sPairCreateRequest{})
	if err != nil {
		t.Fatalf("create sBadTls: %v", err)
	}
	_, err = env.mgr.RedeemPairingSession(K3sPairRedeemRequest{
		Code:                  sBadTls.Code,
		ObservedTlsCertSha256: strings.Repeat("a", 64),
	}, "172.16.10.3")
	assertPairingStatus(t, err, http.StatusForbidden)
	vBad, _ := env.mgr.GetPairingSession(sBadTls.ID)
	if vBad.Status != k3sPairStatusBurned {
		t.Fatalf("expected burned session on mismatched TLS hash, got %s", vBad.Status)
	}

	// 5. HTTP-only dev box (no TLS certs): empty observed hash allowed, non-empty burns
	envHTTP, _ := newPairingTestEnv(t, false)
	sDev1, _ := envHTTP.mgr.CreatePairingSession(K3sPairCreateRequest{})
	if _, err := envHTTP.mgr.RedeemPairingSession(K3sPairRedeemRequest{
		Code:                  sDev1.Code,
		ObservedTlsCertSha256: "",
		Hostname:              "dev-node",
	}, "127.0.0.1"); err != nil {
		t.Fatalf("expected HTTP-only empty TLS hash to succeed: %v", err)
	}
	sDev2, _ := envHTTP.mgr.CreatePairingSession(K3sPairCreateRequest{})
	_, err = envHTTP.mgr.RedeemPairingSession(K3sPairRedeemRequest{
		Code:                  sDev2.Code,
		ObservedTlsCertSha256: strings.Repeat("b", 64),
	}, "127.0.0.1")
	assertPairingStatus(t, err, http.StatusForbidden)
	vDev2, _ := envHTTP.mgr.GetPairingSession(sDev2.ID)
	if vDev2.Status != k3sPairStatusBurned {
		t.Fatalf("expected burned session when TLS observed on HTTP-only box, got %s", vDev2.Status)
	}
}

func TestK3sPair_ExpiryAndRevoke(t *testing.T) {
	env, leafFP := newPairingTestEnv(t, true)

	s1, _ := env.mgr.CreatePairingSession(K3sPairCreateRequest{TtlSeconds: 300})
	env.advance(301 * time.Second)

	_, err := env.mgr.RedeemPairingSession(K3sPairRedeemRequest{
		Code:                  s1.Code,
		ObservedTlsCertSha256: leafFP,
	}, "192.168.50.10")
	assertPairingStatus(t, err, http.StatusNotFound)
	v1, _ := env.mgr.GetPairingSession(s1.ID)
	if v1.Status != k3sPairStatusExpired {
		t.Fatalf("expected expired status, got %s", v1.Status)
	}

	// Revoke redeemed session invalidates its binary ticket
	s2, _ := env.mgr.CreatePairingSession(K3sPairCreateRequest{})
	redeemed, err := env.mgr.RedeemPairingSession(K3sPairRedeemRequest{
		Code:                  s2.Code,
		ObservedTlsCertSha256: leafFP,
		Hostname:              "node-revoke",
	}, "192.168.50.11")
	if err != nil {
		t.Fatalf("redeem s2: %v", err)
	}
	revoked, err := env.mgr.RevokePairingSession(s2.ID)
	if err != nil {
		t.Fatalf("revoke s2: %v", err)
	}
	if revoked.Status != k3sPairStatusRevoked {
		t.Fatalf("expected revoked status, got %s", revoked.Status)
	}
	_, _, err = env.mgr.ConsumeBinaryTicket(redeemed.BinaryTicket, "192.168.50.11")
	assertPairingStatus(t, err, http.StatusUnauthorized)
}

func TestK3sPair_BackgroundReconciler(t *testing.T) {
	env, leafFP := newPairingTestEnv(t, true)

	var mu sync.Mutex
	var applied []K3sNodeUpdateRequest
	nodesReady := false

	p := env.mgr.pairingState()
	p.mu.Lock()
	p.hooks.probeNodesFn = func(ctx context.Context) ([]K3sNodeInfo, error) {
		mu.Lock()
		defer mu.Unlock()
		if !nodesReady {
			return []K3sNodeInfo{{Name: "primary-node", InternalIp: "192.168.50.1"}}, nil
		}
		return []K3sNodeInfo{
			{Name: "primary-node", InternalIp: "192.168.50.1"},
			{Name: "storage-node-02", InternalIp: "192.168.50.77", IpAddress: "192.168.50.77"},
		}, nil
	}
	p.hooks.updateNodeSchedulingFn = func(req K3sNodeUpdateRequest) (*K3sNodeInfo, error) {
		mu.Lock()
		applied = append(applied, req)
		mu.Unlock()
		return &K3sNodeInfo{Name: req.NodeName}, nil
	}
	p.mu.Unlock()

	s, err := env.mgr.CreatePairingSession(K3sPairCreateRequest{
		Preset:       "worker-storage",
		CustomLabels: []string{"zone=az1"},
		CustomTaints: []string{"storage=dedicated:NoSchedule"},
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	if _, err := env.mgr.RedeemPairingSession(K3sPairRedeemRequest{
		Code:                  s.Code,
		ObservedTlsCertSha256: leafFP,
		Hostname:              "storage-node-02",
	}, "192.168.50.77"); err != nil {
		t.Fatalf("redeem: %v", err)
	}

	// Flip nodesReady so the background goroutine picks up the joined node.
	mu.Lock()
	nodesReady = true
	mu.Unlock()

	// Bounded polling: 10 s absorbs runner scheduling stalls; the
	// joined-state assertions below are unchanged.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		v, err := env.mgr.GetPairingSession(s.ID)
		if err == nil && v.Status == k3sPairStatusJoined {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	v, err := env.mgr.GetPairingSession(s.ID)
	if err != nil {
		t.Fatalf("GetPairingSession: %v", err)
	}
	if v.Status != k3sPairStatusJoined || v.JoinedNodeName != "storage-node-02" || v.JoinedAt == "" {
		t.Fatalf("expected joined state for storage-node-02, got %+v", v)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(applied) != 1 {
		t.Fatalf("expected 1 UpdateNodeScheduling call, got %d", len(applied))
	}
	got := applied[0]
	if got.NodeName != "storage-node-02" {
		t.Fatalf("expected NodeName storage-node-02, got %q", got.NodeName)
	}
	if strings.Join(got.Roles, ",") != "worker,storage" {
		t.Fatalf("expected roles [worker storage], got %v", got.Roles)
	}
	if got.CustomLabels["svccontroller.k3s.cattle.io/enablelb"] != "true" || got.CustomLabels["zone"] != "az1" {
		t.Fatalf("unexpected labels applied: %+v", got.CustomLabels)
	}
	if len(got.Taints) != 1 || got.Taints[0].Key != "storage" || got.Taints[0].Value != "dedicated" || got.Taints[0].Effect != "NoSchedule" {
		t.Fatalf("unexpected taints applied: %+v", got.Taints)
	}
}
