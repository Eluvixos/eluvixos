package engine

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func makeTestSignedCertPEM(t *testing.T, cn string, dnsNames []string, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, validDays int) (certPEM, keyPEM string, leaf *x509.Certificate) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     dnsNames,
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Duration(validDays) * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	signerCert := tmpl
	var signerKey any = priv
	if caCert != nil && caKey != nil {
		signerCert = caCert
		signerKey = caKey
	} else {
		tmpl.BasicConstraintsValid = true
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, &priv.PublicKey, signerKey)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	var cBuf, kBuf bytes.Buffer
	_ = pem.Encode(&cBuf, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	_ = pem.Encode(&kBuf, &pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	parsed, _ := x509.ParseCertificate(der)
	return cBuf.String(), kBuf.String(), parsed
}

func makeTestCA(t *testing.T, cn string) (*x509.Certificate, *ecdsa.PrivateKey, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ca keygen: %v", err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create ca: %v", err)
	}
	parsed, _ := x509.ParseCertificate(der)
	var buf bytes.Buffer
	_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	return parsed, priv, buf.String()
}

func TestAcmeManager_SeedBootstrapAndClobberGuard(t *testing.T) {
	tmp := t.TempDir()
	certsDir := filepath.Join(tmp, "certs")
	stateDir := filepath.Join(tmp, "acme")
	if err := os.MkdirAll(certsDir, 0750); err != nil {
		t.Fatal(err)
	}

	caCert, caKey, caPEM := makeTestCA(t, "Root YR")
	oldCertPEM, oldKeyPEM, _ := makeTestSignedCertPEM(t, "1105.oltorf.net", []string{"1105.oltorf.net"}, caCert, caKey, 60)
	newCertPEM, newKeyPEM, newLeaf := makeTestSignedCertPEM(t, "1105.oltorf.net", []string{"1105.oltorf.net"}, caCert, caKey, 89)
	selfCertPEM, selfKeyPEM, _ := makeTestSignedCertPEM(t, "fw.bokbot.com", []string{"fw.bokbot.com"}, nil, nil, 90)

	// Pre-populate newer renewed ACME cert and reserved ca.pem sentinel
	if err := os.WriteFile(filepath.Join(certsDir, "1105_oltorf_net.pem"), buildCombinedPEM(newCertPEM, caPEM, newKeyPEM), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(certsDir, "ca.pem"), []byte("RESERVED-CA-SENTINEL"), 0600); err != nil {
		t.Fatal(err)
	}

	mgr := NewAcmeManager(nil)
	mgr.certsDir = certsDir
	mgr.stateDir = stateDir
	defer mgr.Stop()

	bundle := AcmeConfigBundle{
		Enabled:          true,
		AcmeEnabled:      false,
		Http01ListenPort: 0,
		ImportedCertificates: []AcmeManagedImportedCert{
			{
				Name:     "1105.oltorf.net",
				SafeName: "1105_oltorf_net",
				CertPEM:  oldCertPEM,
				CaPEM:    caPEM,
				KeyPEM:   oldKeyPEM,
			},
			{
				Name:     "fw.bokbot.com",
				SafeName: "fw_bokbot_com",
				CertPEM:  selfCertPEM,
				KeyPEM:   selfKeyPEM,
			},
			{
				Name:     "ca",
				SafeName: "ca",
				CertPEM:  selfCertPEM,
				KeyPEM:   selfKeyPEM,
			},
		},
		RequiredCertNames: []AcmeRequiredCert{
			{Name: "1105.oltorf.net", SafeName: "1105_oltorf_net"},
			{Name: "fw.bokbot.com", SafeName: "fw_bokbot_com"},
			{Name: "missing.oltorf.net", SafeName: "missing_oltorf_net"},
			{Name: "ca", SafeName: "ca"},
		},
	}
	raw, _ := json.Marshal(bundle)
	if err := mgr.ApplyConfigJSON(raw); err != nil {
		t.Fatalf("ApplyConfigJSON: %v", err)
	}

	// 1. Reserved ca.pem must never be overwritten
	caSentinel, err := os.ReadFile(filepath.Join(certsDir, "ca.pem"))
	if err != nil || string(caSentinel) != "RESERVED-CA-SENTINEL" {
		t.Fatalf("ca.pem was unexpectedly modified: %q err=%v", string(caSentinel), err)
	}

	// 2. Newer 89-day cert on disk must not be clobbered by 60-day imported XML cert
	disk1105, err := os.ReadFile(filepath.Join(certsDir, "1105_oltorf_net.pem"))
	if err != nil {
		t.Fatal(err)
	}
	parsed1105, isBoot1105, err := parseLeafAndKeyFromPEM(disk1105)
	if err != nil || isBoot1105 {
		t.Fatalf("expected valid non-bootstrap 1105_oltorf_net.pem, isBoot=%v err=%v", isBoot1105, err)
	}
	if parsed1105.SerialNumber.Cmp(newLeaf.SerialNumber) != 0 {
		t.Fatalf("newer on-disk cert was overwritten by older imported cert")
	}

	// 3. Self-signed user cert fw.bokbot.com must be seeded and reported as "imported", not "bootstrap"
	st := mgr.Status()
	statusBySafe := map[string]AcmeCertStatus{}
	for _, c := range st.Certificates {
		statusBySafe[c.SafeName] = c
	}
	if got := statusBySafe["fw_bokbot_com"]; got.Source != "imported" || got.Status != "valid" {
		t.Fatalf("expected fw_bokbot_com to be source=imported status=valid, got %+v", got)
	}

	// 4. Missing HAProxy cert must receive an ephemeral 24h ECDSA bootstrap keypair
	bootRaw, err := os.ReadFile(filepath.Join(certsDir, "missing_oltorf_net.pem"))
	if err != nil {
		t.Fatalf("missing bootstrap cert not written: %v", err)
	}
	bootLeaf, isBootMissing, err := parseLeafAndKeyFromPEM(bootRaw)
	if err != nil || !isBootMissing {
		t.Fatalf("expected bootstrap cert, isBoot=%v err=%v", isBootMissing, err)
	}
	if len(bootLeaf.DNSNames) != 1 || bootLeaf.DNSNames[0] != "missing.oltorf.net" {
		t.Fatalf("unexpected bootstrap SANs: %+v", bootLeaf.DNSNames)
	}
	if got := statusBySafe["missing_oltorf_net"]; got.Source != "bootstrap" || got.Status != "bootstrap" {
		t.Fatalf("expected missing_oltorf_net bootstrap status, got %+v", got)
	}
}

func TestAcmeManager_RFC8555_HTTP01_Issuance(t *testing.T) {
	tmp := t.TempDir()
	certsDir := filepath.Join(tmp, "certs")
	stateDir := filepath.Join(tmp, "acme")

	caCert, caKey, caPEM := makeTestCA(t, "Mock ACME CA")

	var mgr *AcmeManager
	var mu sync.Mutex
	chalValid := false
	issuedChainPEM := ""
	verifiedKeyAuth := ""
	srvURL := ""

	mockACME := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "nonce-1")
		switch {
		case r.Method == http.MethodHead && r.URL.Path == "/nonce":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/directory":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"newNonce":   srvURL + "/nonce",
				"newAccount": srvURL + "/new-account",
				"newOrder":   srvURL + "/new-order",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/new-account":
			w.Header().Set("Location", srvURL+"/acct/1")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"status":"valid"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/new-order":
			w.Header().Set("Location", srvURL+"/order/1")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":         "pending",
				"authorizations": []string{srvURL + "/authz/1"},
				"finalize":       srvURL + "/finalize/1",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/authz/1":
			mu.Lock()
			valid := chalValid
			mu.Unlock()
			status := "pending"
			chalStatus := "pending"
			if valid {
				status = "valid"
				chalStatus = "valid"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":     status,
				"identifier": map[string]string{"type": "dns", "value": "demo.oltorf.net"},
				"challenges": []map[string]any{
					{
						"type":   "http-01",
						"status": chalStatus,
						"url":    srvURL + "/chal/1",
						"token":  "tok-abc-123",
					},
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/chal/1":
			// Hit the live AcmeManager HTTP-01 listener directly
			port := mgr.BoundHTTPPort()
			if port <= 0 {
				http.Error(w, "http-01 listener not bound", http.StatusServiceUnavailable)
				return
			}
			chalResp, err := http.Get("http://127.0.0.1:" + strings.TrimSpace(intToStr(port)) + "/.well-known/acme-challenge/tok-abc-123")
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			body, _ := io.ReadAll(chalResp.Body)
			_ = chalResp.Body.Close()
			if chalResp.StatusCode != http.StatusOK || !strings.HasPrefix(string(body), "tok-abc-123.") {
				http.Error(w, "invalid challenge response", http.StatusBadRequest)
				return
			}
			mu.Lock()
			verifiedKeyAuth = string(body)
			chalValid = true
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "valid"})
		case r.Method == http.MethodPost && r.URL.Path == "/finalize/1":
			var jws struct {
				Payload string `json:"payload"`
			}
			_ = json.NewDecoder(r.Body).Decode(&jws)
			payBytes, _ := base64.RawURLEncoding.DecodeString(jws.Payload)
			var fin struct {
				CSR string `json:"csr"`
			}
			_ = json.Unmarshal(payBytes, &fin)
			csrDER, err := base64.RawURLEncoding.DecodeString(fin.CSR)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			csr, err := x509.ParseCertificateRequest(csrDER)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
			now := time.Now().UTC()
			tmpl := &x509.Certificate{
				SerialNumber: serial,
				Subject:      csr.Subject,
				DNSNames:     csr.DNSNames,
				NotBefore:    now.Add(-time.Hour),
				NotAfter:     now.Add(90 * 24 * time.Hour),
				KeyUsage:     x509.KeyUsageDigitalSignature,
				ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}
			leafDER, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, csr.PublicKey, caKey)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			var leafBuf bytes.Buffer
			_ = pem.Encode(&leafBuf, &pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
			mu.Lock()
			issuedChainPEM = leafBuf.String() + caPEM
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]string{
				"status":      "valid",
				"certificate": srvURL + "/cert/1",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/cert/1":
			w.Header().Set("Content-Type", "application/pem-certificate-chain")
			mu.Lock()
			out := issuedChainPEM
			mu.Unlock()
			_, _ = w.Write([]byte(out))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockACME.Close()
	srvURL = mockACME.URL

	var reloadMu sync.Mutex
	var reloaded []string
	mgr = NewAcmeManager(func(svc string) error {
		reloadMu.Lock()
		reloaded = append(reloaded, svc)
		reloadMu.Unlock()
		return nil
	})
	mgr.certsDir = certsDir
	mgr.stateDir = stateDir
	defer mgr.Stop()

	bundle := AcmeConfigBundle{
		Enabled:          true,
		AcmeEnabled:      true,
		Http01ListenPort: 0,
		Accounts: []AcmeManagedAccount{
			{
				Name:         "Coopadmin",
				Email:        "coopadmin@example.com",
				DirectoryURL: srvURL + "/directory",
				Enabled:      true,
			},
		},
		Certificates: []AcmeManagedCertificate{
			{
				Name:                  "demo.oltorf.net",
				SafeName:              "demo_oltorf_net",
				Domain:                "demo.oltorf.net",
				AltNames:              []string{"www.oltorf.net"},
				ChallengeType:         "http-01",
				AccountName:           "Coopadmin",
				AutoRenew:             true,
				RenewDaysBeforeExpiry: 30,
				DeployServices:        []string{"haproxy", "webgui"},
			},
		},
		RequiredCertNames: []AcmeRequiredCert{
			{Name: "demo.oltorf.net", SafeName: "demo_oltorf_net"},
		},
	}
	raw, _ := json.Marshal(bundle)
	if err := mgr.ApplyConfigJSON(raw); err != nil {
		t.Fatalf("ApplyConfigJSON: %v", err)
	}

	deadline := time.Now().Add(8 * time.Second)
	var final AcmeCertStatus
	for time.Now().Before(deadline) {
		for _, row := range mgr.Status().Certificates {
			if row.SafeName == "demo_oltorf_net" {
				final = row
			}
		}
		if final.Source == "acme" && final.Status == "valid" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if final.Source != "acme" || final.Status != "valid" {
		t.Fatalf("expected issued ACME cert status=valid source=acme, got %+v", final)
	}

	pemBytes, err := os.ReadFile(filepath.Join(certsDir, "demo_oltorf_net.pem"))
	if err != nil {
		t.Fatalf("missing issued PEM: %v", err)
	}
	if _, err := tls.X509KeyPair(pemBytes, pemBytes); err != nil {
		t.Fatalf("tls.X509KeyPair failed: %v", err)
	}
	leaf, isBoot, err := parseLeafAndKeyFromPEM(pemBytes)
	if err != nil || isBoot {
		t.Fatalf("unexpected issued leaf: isBoot=%v err=%v", isBoot, err)
	}
	if len(leaf.DNSNames) != 2 || leaf.DNSNames[0] != "demo.oltorf.net" || leaf.DNSNames[1] != "www.oltorf.net" {
		t.Fatalf("unexpected issued SANs: %+v", leaf.DNSNames)
	}

	mu.Lock()
	gotKeyAuth := verifiedKeyAuth
	mu.Unlock()
	if !strings.HasPrefix(gotKeyAuth, "tok-abc-123.") {
		t.Fatalf("expected mock server to verify token.thumbprint, got %q", gotKeyAuth)
	}

	reloadMu.Lock()
	reloadedCopy := append([]string(nil), reloaded...)
	reloadMu.Unlock()
	if len(reloadedCopy) != 1 || reloadedCopy[0] != "haproxy" {
		t.Fatalf("expected only haproxy reload (webgui skipped), got %+v", reloadedCopy)
	}
}

func intToStr(n int) string {
	return (&big.Int{}).SetInt64(int64(n)).String()
}
