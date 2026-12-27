package engine

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func setupTestHubCA(t *testing.T, certsDir string) string {
	t.Helper()
	if err := os.MkdirAll(certsDir, 0o755); err != nil {
		t.Fatalf("mkdir certs: %v", err)
	}
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Axonwall Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate CA: %v", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	keyDER, _ := x509.MarshalECPrivateKey(caKey)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(filepath.Join(certsDir, "ca.crt"), caPEM, 0o644); err != nil {
		t.Fatalf("write ca.crt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(certsDir, "ca.key"), keyPEM, 0o600); err != nil {
		t.Fatalf("write ca.key: %v", err)
	}

	// Write a mock server TLS cert for TLS SAS / anti-MITM fingerprint verification
	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "axonwall.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, _ := x509.CreateCertificate(rand.Reader, srvTmpl, tmpl, &srvKey.PublicKey, caKey)
	srvPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER})
	if err := os.WriteFile(filepath.Join(certsDir, "ui-server.crt"), srvPEM, 0o644); err != nil {
		t.Fatalf("write ui-server.crt: %v", err)
	}
	sum := sha256.Sum256(srvDER)
	return hex.EncodeToString(sum[:])
}

func TestFleetPairingLifecycleSecurityAndCertMinting(t *testing.T) {
	tmp := t.TempDir()
	certsDir := filepath.Join(tmp, "certs")
	tlsFP := setupTestHubCA(t, certsDir)

	ztpPath := filepath.Join(tmp, "ztp.token")
	if err := os.WriteFile(ztpPath, []byte("ztp_test_token_123\n"), 0o600); err != nil {
		t.Fatalf("write ztp.token: %v", err)
	}

	efiPath := filepath.Join(tmp, "axonwall-edge-sku-vm-virtio.efi")
	efiBytes := []byte("MZ-mock-efi-binary")
	if err := os.WriteFile(efiPath, efiBytes, 0o644); err != nil {
		t.Fatalf("write mock efi: %v", err)
	}
	efiSum := sha256.Sum256(efiBytes)
	efiSha := hex.EncodeToString(efiSum[:])

	var registered *FleetPairingUpsertNodeInput
	mgr := NewFleetPairingManager(nil, func(in FleetPairingUpsertNodeInput) error {
		cp := in
		registered = &cp
		return nil
	})
	mgr.hooks.certsDir = certsDir
	mgr.hooks.controllerEnvPath = filepath.Join(tmp, "missing-controller.env")
	mgr.hooks.ztpTokenPath = ztpPath
	mgr.hooks.caddyCertDirs = nil
	mgr.hooks.loopbackDialFn = nil
	mgr.hooks.syncControllerFn = nil
	mgr.hooks.resolveUkiArtifactFn = func(id string) (string, string, string, error) {
		return efiPath, efiSha, "axonwall-edge-sku-vm-virtio.efi", nil
	}

	sess, err := mgr.CreatePairingSession(FleetPairCreateRequest{
		EdgeRole:   "standby",
		NodeID:     "kabuki-2",
		SkuProfile: "sku-vm-virtio",
		HubURL:     "wss://10.80.0.10:2966/ws/satellite",
		Vrrp: &FleetPairVrrpRequest{
			Enabled:    true,
			Vrid:       51,
			Priority:   175,
			VirtualIps: []string{"148.135.193.200/24"},
		},
	})
	if err != nil {
		t.Fatalf("CreatePairingSession: %v", err)
	}

	// Audit 2026-12-24 #1: create reveals the pending code once;
	// list/get must never return a redeemable code.
	if sess.Code == "" || sess.Code == "•••-•••" {
		t.Fatalf("create must reveal the pending code, got %q", sess.Code)
	}
	for _, listed := range mgr.ListPairingSessions() {
		if listed.Code != "•••-•••" {
			t.Fatalf("list must mask pending codes, got %q", listed.Code)
		}
	}
	if got, gErr := mgr.GetPairingSession(sess.ID); gErr != nil || got.Code != "•••-•••" {
		t.Fatalf("get must mask pending code, got %q err %v", got.Code, gErr)
	}

	// 1. Public/non-private source IP rejected fail-closed when allowRemoteSource == false
	if _, err := mgr.RedeemPairingSession(FleetPairRedeemRequest{
		Code:                  sess.Code,
		ObservedTlsCertSha256: tlsFP,
		Hostname:              "kabuki-2",
	}, "198.51.100.44"); err == nil {
		t.Fatal("expected public client IP rejection")
	}

	// 2. MITM wrong TLS fingerprint burns the session
	sessBurn, err := mgr.CreatePairingSession(FleetPairCreateRequest{
		EdgeRole: "standalone",
		HubURL:   "wss://10.80.0.10:2966/ws/satellite",
	})
	if err != nil {
		t.Fatalf("CreatePairingSession 2: %v", err)
	}
	if _, err := mgr.RedeemPairingSession(FleetPairRedeemRequest{
		Code:                  sessBurn.Code,
		ObservedTlsCertSha256: "0000000000000000000000000000000000000000000000000000000000000000",
		Hostname:              "mitm-test",
	}, "10.80.0.50"); err == nil {
		t.Fatal("expected MITM TLS fingerprint rejection")
	}
	viewBurned, _ := mgr.GetPairingSession(sessBurn.ID)
	if viewBurned.Status != k3sPairStatusBurned {
		t.Fatalf("expected MITM session status=burned, got %q", viewBurned.Status)
	}

	// 3. Valid LAN redemption mints leaf cert + ztpToken + binary ticket + registers node
	redeemResp, err := mgr.RedeemPairingSession(FleetPairRedeemRequest{
		Code:                  sess.Code,
		ObservedTlsCertSha256: tlsFP,
		Hostname:              "kabuki-2",
		Arch:                  "amd64",
	}, "10.80.0.205")
	if err != nil {
		t.Fatalf("RedeemPairingSession valid: %v", err)
	}
	if redeemResp.NodeID != "kabuki-2" || redeemResp.ZtpToken != "ztp_test_token_123" || redeemResp.ClientCertPem == "" || redeemResp.ClientKeyPem == "" {
		t.Fatalf("incomplete redeem response: %+v", redeemResp)
	}
	if !redeemResp.UkiBinaryAvailable || redeemResp.UkiBinaryTicket == "" || redeemResp.UkiSha256 != efiSha {
		t.Fatalf("expected binary ticket in response: %+v", redeemResp)
	}
	wantOfficialURL := "https://github.com/axonwall/axonwall/releases/download/v" + DefaultAxonwallUkiVersion + "/axonwall-edge-sku-vm-virtio.efi"
	if redeemResp.OfficialReleaseURL != wantOfficialURL {
		t.Fatalf("OfficialReleaseURL = %q, want %q", redeemResp.OfficialReleaseURL, wantOfficialURL)
	}
	if registered == nil || registered.NodeID != "kabuki-2" || registered.EdgeRole != "standby" {
		t.Fatalf("expected node upsert callback invocation, got %+v", registered)
	}

	// 4. Consuming binary ticket from different subnet fails; from bound IP succeeds once and burns
	if _, _, _, err := mgr.ConsumeUkiBinaryTicket(redeemResp.UkiBinaryTicket, "10.99.0.10"); err == nil {
		t.Fatal("expected IP-bound ticket mismatch rejection")
	}
	gotPath, gotSha, _, err := mgr.ConsumeUkiBinaryTicket(redeemResp.UkiBinaryTicket, "10.80.0.205")
	if err != nil || gotPath != efiPath || gotSha != efiSha {
		t.Fatalf("ConsumeUkiBinaryTicket failed: path=%q sha=%q err=%v", gotPath, gotSha, err)
	}
	if _, _, _, err := mgr.ConsumeUkiBinaryTicket(redeemResp.UkiBinaryTicket, "10.80.0.205"); err == nil {
		t.Fatal("expected single-use binary ticket reuse to fail")
	}

	// 5. Wrong code rate-limit / burn enforcement
	sRate, _ := mgr.CreatePairingSession(FleetPairCreateRequest{EdgeRole: "standalone", HubURL: "wss://10.80.0.10:2966/ws/satellite"})
	for i := 0; i < 3; i++ {
		_, _ = mgr.RedeemPairingSession(FleetPairRedeemRequest{
			Code: "999-999", ObservedTlsCertSha256: tlsFP, Hostname: "brute",
		}, "10.80.0.99")
	}
	_, rateErr := mgr.RedeemPairingSession(FleetPairRedeemRequest{
		Code: sRate.Code, ObservedTlsCertSha256: tlsFP, Hostname: "brute",
	}, "10.80.0.99")
	if fErr, ok := rateErr.(*FleetPairingError); !ok || fErr.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 Too Many Requests after 3 attempts, got %v", rateErr)
	}
}
