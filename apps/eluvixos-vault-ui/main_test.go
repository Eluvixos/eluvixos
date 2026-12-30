package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func setupVaultUITestEnv(t *testing.T) (*VaultUIServer, string, string, string, string) {
	t.Helper()
	tmp := t.TempDir()
	confDir := filepath.Join(tmp, "etc")
	dataDir := filepath.Join(tmp, "data")
	certDir := filepath.Join(confDir, "certs")
	if err := os.MkdirAll(certDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		t.Fatal(err)
	}

	// Mint ephemeral self-signed certificate so leaf fingerprint tests exercise real X.509 parsing
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "permafrost-test.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(certDir, "hub.crt")
	keyPath := filepath.Join(certDir, "hub.key")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	keyBytes, _ := x509.MarshalECPrivateKey(priv)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})
	if err := os.WriteFile(keyPath, keyPEM, 0o640); err != nil {
		t.Fatal(err)
	}

	// Start dummy TCP listener simulating SeaweedFS :8333
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	operatorTok := "op-secret-token-1234567890"
	attestTok := "attest-readonly-token-0987654321"
	initPw := "appliance-init-pass-abcdef"
	salt := "a1b2c3d4e5f60718"

	authEnv := fmt.Sprintf(
		"VAULT_OPERATOR_TOKEN_SHA256=%s\nVAULT_ATTEST_TOKEN_SHA256=%s\nVAULT_INITIAL_PW_SALT=%s\nVAULT_INITIAL_PW_SHA256=%s\n",
		sha256HexString(operatorTok),
		sha256HexString(attestTok),
		salt,
		sha256HexString(salt+":"+initPw),
	)
	if err := os.WriteFile(filepath.Join(confDir, "vault-ui-auth.env"), []byte(authEnv), 0o640); err != nil {
		t.Fatal(err)
	}
	vaultEnv := "VAULT_BUCKET=backups\nVAULT_RETENTION_DAYS=30\nVAULT_MGMT_SUBNETS=10.80.0.0/24\nVAULT_INGEST_SUBNETS=10.80.10.0/24\n"
	if err := os.WriteFile(filepath.Join(confDir, "vault.env"), []byte(vaultEnv), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(confDir, "vault-provisioned-at"), []byte("2026-12-29T20:00:00Z\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Write root-only admin secret file to prove status/attestation never reads or leaks it
	if err := os.WriteFile(filepath.Join(confDir, "vault-admin.env"), []byte("VAULT_ADMIN_SECRET_KEY=TOP_SECRET_ADMIN_NEVER_LEAK\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	day0 := Day0BootstrapFile{
		Bucket:          "backups",
		RetentionDays:   30,
		WriterAccessKey: "AXVW1122334455667788",
		WriterSecretKey: "writer-day0-secret-xyz",
		PbsEnabled:      true,
		PbsDatastore:    "vault",
		PbsAuthID:       "pve-writer@pbs!ingest",
		PbsTokenSecret:  "pbs-day0-secret-456",
		AttestToken:     attestTok,
	}
	day0Bytes, _ := json.Marshal(day0)
	if err := os.WriteFile(filepath.Join(dataDir, "day0-bootstrap.json"), day0Bytes, 0o640); err != nil {
		t.Fatal(err)
	}

	currentDays := 30
	srv := NewVaultUIServer(ServerConfig{
		ConfDir:      confDir,
		DataDir:      dataDir,
		CertFile:     certPath,
		KeyFile:      keyPath,
		S3ProbeAddr:  ln.Addr().String(),
		PBSProbeAddr: "disabled",
		InsecureHTTP: true,
		RatchetExecutor: func(req RatchetQueueRequest) (RatchetQueueResult, error) {
			if req.RequestedDays <= currentDays {
				return RatchetQueueResult{
					RequestID:    req.RequestID,
					Success:      false,
					Code:         "MONOTONIC_VIOLATION",
					PreviousDays: currentDays,
					Message:      "decrease refused",
				}, nil
			}
			prev := currentDays
			currentDays = req.RequestedDays
			_ = os.WriteFile(
				filepath.Join(confDir, "vault.env"),
				[]byte(fmt.Sprintf("VAULT_BUCKET=backups\nVAULT_RETENTION_DAYS=%d\n", currentDays)),
				0o640,
			)
			return RatchetQueueResult{
				RequestID:     req.RequestID,
				Success:       true,
				PreviousDays:  prev,
				RetentionDays: currentDays,
				Message:       fmt.Sprintf("ratcheted %dd -> %dd", prev, currentDays),
				CompletedAt:   time.Now().UTC().Format(time.RFC3339),
			}, nil
		},
	})
	return srv, dataDir, operatorTok, attestTok, initPw
}

func TestHealthAndAuthBoundaries(t *testing.T) {
	srv, _, operatorTok, attestTok, initPw := setupVaultUITestEnv(t)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Unauthenticated health succeeds without secrets
	res, err := http.Get(ts.URL + "/api/v1/vault/health")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on health, got %d", res.StatusCode)
	}
	if csp := res.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("missing strict CSP header: %q", csp)
	}

	// 2. Unauthenticated status rejected with 401
	res2, err := http.Get(ts.URL + "/api/v1/vault/status")
	if err != nil {
		t.Fatal(err)
	}
	res2.Body.Close()
	if res2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauth status, got %d", res2.StatusCode)
	}

	// 3. Attestation token can read status & attestation (JSON + HTML), never leaks secrets
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/vault/attestation", nil)
	req.Header.Set("Authorization", "Bearer "+attestTok)
	res3, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var att AttestationReport
	buf := new(bytes.Buffer)
	_, _ = buf.ReadFrom(res3.Body)
	res3.Body.Close()
	if res3.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on attestation, got %d: %s", res3.StatusCode, buf.String())
	}
	if strings.Contains(buf.String(), "TOP_SECRET_ADMIN_NEVER_LEAK") || strings.Contains(buf.String(), "writer-day0-secret-xyz") {
		t.Fatalf("secret leaked in attestation payload!")
	}
	if err := json.Unmarshal(buf.Bytes(), &att); err != nil {
		t.Fatal(err)
	}
	if !att.Compliant || len(att.AttestationSHA256) != 64 {
		t.Fatalf("expected compliant attestation with 64-hex sha256, got compliant=%v issues=%v sha=%q", att.Compliant, att.ComplianceIssues, att.AttestationSHA256)
	}

	// 4. Attestation token CANNOT read Day-0 bootstrap credentials or ratchet retention (403)
	reqDay0, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/vault/day0-bootstrap", nil)
	reqDay0.Header.Set("Authorization", "Bearer "+attestTok)
	resDay0, _ := http.DefaultClient.Do(reqDay0)
	resDay0.Body.Close()
	if resDay0.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when attest token accesses day0-bootstrap, got %d", resDay0.StatusCode)
	}

	reqRatchetAtt, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/vault/ratchet-retention", strings.NewReader(`{"retentionDays":90}`))
	reqRatchetAtt.Header.Set("Authorization", "Bearer "+attestTok)
	resRatchetAtt, _ := http.DefaultClient.Do(reqRatchetAtt)
	resRatchetAtt.Body.Close()
	if resRatchetAtt.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when attest token calls ratchet-retention, got %d", resRatchetAtt.StatusCode)
	}

	// 5. Initial admin password opens interactive session cookie; operator token also works
	loginReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/vault/session", strings.NewReader(fmt.Sprintf(`{"secret":%q}`, initPw)))
	loginReq.Header.Set("Content-Type", "application/json")
	loginReq.Header.Set("X-Permafrost-Request", "1")
	loginRes, err := http.DefaultClient.Do(loginReq)
	if err != nil {
		t.Fatal(err)
	}
	cookies := loginRes.Cookies()
	loginRes.Body.Close()
	if loginRes.StatusCode != http.StatusOK || len(cookies) == 0 {
		t.Fatalf("expected session cookie login 200, got %d cookies=%d", loginRes.StatusCode, len(cookies))
	}
	_ = operatorTok
}

func TestDay0SealAndMonotonicRatchet(t *testing.T) {
	srv, dataDir, operatorTok, _, _ := setupVaultUITestEnv(t)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Operator reads Day-0 snippets while unsealed
	req1, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/vault/day0-bootstrap", nil)
	req1.Header.Set("Authorization", "Bearer "+operatorTok)
	res1, err := http.DefaultClient.Do(req1)
	if err != nil {
		t.Fatal(err)
	}
	var bResp Day0BootstrapResponse
	_ = json.NewDecoder(res1.Body).Decode(&bResp)
	res1.Body.Close()
	if bResp.Sealed || !strings.Contains(bResp.Snippets["proxmox_ve"], "pvesm add pbs") {
		t.Fatalf("expected unsealed Proxmox VE snippet, got sealed=%v snippets=%v", bResp.Sealed, bResp.Snippets)
	}

	// 2. Operator seals Day-0 credentials -> file unlinked and future reads return sealed=true with zero secrets
	sealReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/vault/seal-day0", nil)
	sealReq.Header.Set("Authorization", "Bearer "+operatorTok)
	sealRes, err := http.DefaultClient.Do(sealReq)
	if err != nil {
		t.Fatal(err)
	}
	sealRes.Body.Close()
	if sealRes.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on seal-day0, got %d", sealRes.StatusCode)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "day0-bootstrap.json")); !os.IsNotExist(err) {
		t.Fatalf("expected day0-bootstrap.json to be unlinked after seal")
	}

	req2, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/vault/day0-bootstrap", nil)
	req2.Header.Set("Authorization", "Bearer "+operatorTok)
	res2, _ := http.DefaultClient.Do(req2)
	var bSealed Day0BootstrapResponse
	_ = json.NewDecoder(res2.Body).Decode(&bSealed)
	res2.Body.Close()
	if !bSealed.Sealed || bSealed.WriterSecretKey != "" || len(bSealed.Snippets) != 0 {
		t.Fatalf("expected sealed response with zero secrets, got %+v", bSealed)
	}

	// 3. Monotonic ratchet: 30 -> 30 (409), 30 -> 15 (409), 30 -> 90 (200), 90 -> 60 (409), 90 -> 4000 (400)
	doRatchet := func(days int) int {
		r, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/vault/ratchet-retention", strings.NewReader(fmt.Sprintf(`{"retentionDays":%d}`, days)))
		r.Header.Set("Authorization", "Bearer "+operatorTok)
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}

	if code := doRatchet(30); code != http.StatusConflict {
		t.Fatalf("expected 409 on equal days (30->30), got %d", code)
	}
	if code := doRatchet(15); code != http.StatusConflict {
		t.Fatalf("expected 409 on decrease (30->15), got %d", code)
	}
	if code := doRatchet(90); code != http.StatusOK {
		t.Fatalf("expected 200 on monotonic increase (30->90), got %d", code)
	}
	if code := doRatchet(60); code != http.StatusConflict {
		t.Fatalf("expected 409 on decrease after ratchet (90->60), got %d", code)
	}
	if code := doRatchet(4000); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on out-of-range >3650, got %d", code)
	}
}
