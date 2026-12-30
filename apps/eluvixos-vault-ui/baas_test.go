package main

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBaaSModeEndToEnd(t *testing.T) {
	// Mock Billama metering server
	var meterCalls int
	billamaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/apps/meter" {
			meterCalls++
			if r.Header.Get("Authorization") != "Bearer test-billama-key" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["featureKey"] == "permafrost_baas_enterprise" {
				w.WriteHeader(http.StatusPaymentRequired)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "insufficient funds"})
				return
			}
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success":        true,
				"debitedUsd":     39.0,
				"organizationId": "org_test_123",
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer billamaSrv.Close()

	// Mock S3 server (SeaweedFS compatible)
	s3Buckets := map[string]bool{}
	s3Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := strings.TrimPrefix(r.URL.Path, "/")
		switch r.Method {
		case http.MethodPut:
			s3Buckets[b] = true
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(`<ListBucketResult><Contents><Size>1024</Size></Contents><Contents><Size>2048</Size></Contents></ListBucketResult>`))
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer s3Srv.Close()

	srv := NewVaultUIServer(ServerConfig{
		ConfDir:          t.TempDir(),
		DataDir:          t.TempDir(),
		InsecureHTTP:     true,
		Mode:             "baas",
		BillamaAPIURL:    billamaSrv.URL,
		BillamaPortalURL: "https://portal.billama.net",
		BillamaAPIKey:    "test-billama-key",
		BillamaEnforce:   true,
		S3AdminEndpoint:  s3Srv.URL,
		S3AdminAccessKey: "admin_ak",
		S3AdminSecretKey: "admin_sk",
		PublicS3URL:      "https://s3-permafrost.eluvix.com",
		KeyPepper:        "test-pepper",
		LDAPAuthenticator: func(uid, pw string) (*LDAPUser, error) {
			if uid == "alice" && pw == "correct-horse" {
				return &LDAPUser{UID: "alice", DisplayName: "Alice", Email: "alice@example.com"}, nil
			}
			if uid == "bob" && pw == "correct-horse" {
				return &LDAPUser{UID: "bob", DisplayName: "Bob", Email: "bob@example.com"}, nil
			}
			return nil, ErrLDAPInvalidCredentials
		},
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. /api/v1/vault/mode returns baas + 3 plans
	resp, err := http.Get(ts.URL + "/api/v1/vault/mode")
	if err != nil {
		t.Fatalf("mode GET failed: %v", err)
	}
	var modePayload map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&modePayload)
	_ = resp.Body.Close()
	if modePayload["mode"] != "baas" {
		t.Fatalf("expected mode=baas, got %v", modePayload["mode"])
	}

	// 2. Bad FreeIPA password -> 401
	badReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/vault/session",
		bytes.NewBufferString(`{"username":"alice","password":"wrong"}`))
	badReq.Header.Set("X-Permafrost-Request", "1")
	badResp, err := http.DefaultClient.Do(badReq)
	if err != nil || badResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad password, got %v / %v", badResp, err)
	}
	_ = badResp.Body.Close()

	// 3. Valid FreeIPA login for alice
	loginReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/vault/session",
		bytes.NewBufferString(`{"username":"alice","password":"correct-horse"}`))
	loginReq.Header.Set("X-Permafrost-Request", "1")
	loginResp, err := http.DefaultClient.Do(loginReq)
	if err != nil || loginResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 login, got %v / %v", loginResp, err)
	}
	cookie := loginResp.Cookies()[0]
	_ = loginResp.Body.Close()

	// 4. Enterprise plan with insufficient funds -> 402
	eReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/baas/provision",
		bytes.NewBufferString(`{"planId":"enterprise","retentionDays":90}`))
	eReq.Header.Set("X-Permafrost-Request", "1")
	eReq.AddCookie(cookie)
	eResp, err := http.DefaultClient.Do(eReq)
	if err != nil || eResp.StatusCode != http.StatusPaymentRequired {
		t.Fatalf("expected 402 insufficient funds, got %v / %v", eResp, err)
	}
	_ = eResp.Body.Close()

	// 5. Pro plan provisions WORM + PBS bucket and returns one-time secret
	pReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/baas/provision",
		bytes.NewBufferString(`{"planId":"pro","retentionDays":30}`))
	pReq.Header.Set("X-Permafrost-Request", "1")
	pReq.AddCookie(cookie)
	pResp, err := http.DefaultClient.Do(pReq)
	if err != nil || pResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 provision, got %v / %v", pResp, err)
	}
	var view TenantVaultView
	_ = json.NewDecoder(pResp.Body).Decode(&view)
	_ = pResp.Body.Close()
	if view.BucketName != "pf-alice" || view.PbsBucketName != "pf-alice-pbs" {
		t.Fatalf("unexpected buckets: %+v", view)
	}
	if !s3Buckets["pf-alice"] || !s3Buckets["pf-alice-pbs"] {
		t.Fatalf("expected S3 buckets created: %+v", s3Buckets)
	}
	if view.VisibleObjects != 2 || view.VisibleBytes != 3072 {
		t.Fatalf("unexpected bucket stats: objs=%d bytes=%d", view.VisibleObjects, view.VisibleBytes)
	}
	if view.PendingSecretKey == "" || len(view.Snippets) == 0 {
		t.Fatalf("expected unsealed secret + snippets")
	}

	// 6. Monotonic ratchet rejects decrease (409) and allows increase (200)
	dReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/baas/ratchet-retention",
		bytes.NewBufferString(`{"retentionDays":15}`))
	dReq.Header.Set("X-Permafrost-Request", "1")
	dReq.AddCookie(cookie)
	dResp, err := http.DefaultClient.Do(dReq)
	if err != nil || dResp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 ratchet decrease, got %v / %v", dResp, err)
	}
	_ = dResp.Body.Close()

	uReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/baas/ratchet-retention",
		bytes.NewBufferString(`{"retentionDays":90}`))
	uReq.Header.Set("X-Permafrost-Request", "1")
	uReq.AddCookie(cookie)
	uResp, err := http.DefaultClient.Do(uReq)
	if err != nil || uResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 ratchet increase, got %v / %v", uResp, err)
	}
	_ = uResp.Body.Close()

	// 7. Seal clears secret key permanently
	sReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/baas/seal-credentials", nil)
	sReq.Header.Set("X-Permafrost-Request", "1")
	sReq.AddCookie(cookie)
	sResp, err := http.DefaultClient.Do(sReq)
	if err != nil || sResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 seal, got %v / %v", sResp, err)
	}
	var sealedView TenantVaultView
	_ = json.NewDecoder(sResp.Body).Decode(&sealedView)
	_ = sResp.Body.Close()
	if !sealedView.CredentialsSealed || sealedView.PendingSecretKey != "" {
		t.Fatalf("expected sealed empty pending secret, got %+v", sealedView)
	}

	// 8. HTML attestation works
	aReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/baas/attestation?format=html", nil)
	aReq.AddCookie(cookie)
	aResp, err := http.DefaultClient.Do(aReq)
	if err != nil || aResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 attestation html, got %v / %v", aResp, err)
	}
	_ = aResp.Body.Close()
	if meterCalls != 2 {
		t.Fatalf("expected 2 Billama meter calls, got %d", meterCalls)
	}
}

func TestFreeIPABERBindMock(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		// Read BindRequest
		if _, _, err := berReadElement(conn); err != nil {
			return
		}
		// Reply BindResponse resultCode=0
		bindResp := berEncodeSeq(
			berEncodeInt(1),
			berWrap(0x61, append(berEncodeEnum(0), append(berEncodeOctetString(""), berEncodeOctetString("")...)...)),
		)
		_, _ = conn.Write(bindResp)
		// Read SearchRequest
		if _, _, err := berReadElement(conn); err != nil {
			return
		}
		// Reply SearchResultEntry + SearchResultDone
		attrs := berWrap(0x30, append(
			berEncodeSeq(berEncodeOctetString("uid"), berWrap(0x31, berEncodeOctetString("alice"))),
			append(
				berEncodeSeq(berEncodeOctetString("cn"), berWrap(0x31, berEncodeOctetString("Alice Sovereign"))),
				berEncodeSeq(berEncodeOctetString("mail"), berWrap(0x31, berEncodeOctetString("alice@eluvix.com")))...,
			)...,
		))
		entry := berEncodeSeq(berEncodeInt(2), berWrap(0x64, append(berEncodeOctetString("uid=alice,cn=users,cn=accounts,dc=billama,dc=net"), attrs...)))
		done := berEncodeSeq(berEncodeInt(2), berWrap(0x65, append(berEncodeEnum(0), append(berEncodeOctetString(""), berEncodeOctetString("")...)...)))
		_, _ = conn.Write(entry)
		_, _ = conn.Write(done)
	}()

	srv := NewVaultUIServer(ServerConfig{
		LDAPURL:    "ldap://" + ln.Addr().String(),
		LDAPBaseDN: "cn=users,cn=accounts,dc=billama,dc=net",
	})
	user, err := srv.authenticateFreeIPA("alice", "pw")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if user.UID != "alice" || user.DisplayName != "Alice Sovereign" || user.Email != "alice@eluvix.com" {
		t.Fatalf("unexpected LDAP user: %+v", user)
	}
}
