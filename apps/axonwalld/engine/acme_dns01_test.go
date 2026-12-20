package engine

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDns01TxtValue(t *testing.T) {
	// RFC 8555 deterministic check: non-empty unpadded base64url SHA-256 digest (43 chars)
	v := dns01TxtValue("token.thumbprint")
	if len(v) != 43 || strings.Contains(v, "=") {
		t.Fatalf("unexpected dns01TxtValue %q (len=%d)", v, len(v))
	}
}

func TestCloudflareDns01CreateAndCleanup(t *testing.T) {
	var created, deleted bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer cf-test-tok" {
			t.Errorf("unexpected auth header: %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/zones":
			if r.URL.Query().Get("name") == "oltorf.net" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": true,
					"result":  []map[string]any{{"id": "zone-123", "name": "oltorf.net"}},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": []any{}})
		case r.Method == http.MethodPost && r.URL.Path == "/zones/zone-123/dns_records":
			created = true
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["type"] != "TXT" || body["name"] != "_acme-challenge.hoffman.oltorf.net" {
				t.Errorf("unexpected TXT payload: %#v", body)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  map[string]any{"id": "rec-456"},
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/zones/zone-123/dns_records/rec-456":
			deleted = true
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	mgr := &AcmeManager{
		httpClient:        srv.Client(),
		cloudflareAPIBase: srv.URL,
	}
	cleanup, err := mgr.createDns01Record(
		context.Background(),
		AcmeManagedCertificate{DnsProvider: "cf", DnsApiToken: "cf-test-tok"},
		"_acme-challenge.hoffman.oltorf.net",
		"abc123txt",
	)
	if err != nil {
		t.Fatalf("createDns01Record failed: %v", err)
	}
	if !created {
		t.Fatalf("expected TXT record POST")
	}
	cleanup()
	if !deleted {
		t.Fatalf("expected TXT record DELETE cleanup")
	}
}

func TestDesecDns01CreateAndCleanup(t *testing.T) {
	var puts int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Token desec-test-tok" {
			t.Errorf("unexpected auth header: %q", got)
		}
		if r.Method == http.MethodPut && r.URL.Path == "/domains/oltorf.dedyn.io/rrsets/" {
			puts++
			var body []map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if len(body) != 1 || body[0]["subname"] != "_acme-challenge" || body[0]["type"] != "TXT" {
				t.Errorf("unexpected deSEC payload: %#v", body)
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	mgr := &AcmeManager{
		httpClient:   srv.Client(),
		desecAPIBase: srv.URL,
	}
	cleanup, err := mgr.createDns01Record(
		context.Background(),
		AcmeManagedCertificate{DnsProvider: "desec", DnsApiToken: "desec-test-tok", DnsZoneDomain: "oltorf.dedyn.io"},
		"_acme-challenge.oltorf.dedyn.io",
		"xyz789txt",
	)
	if err != nil {
		t.Fatalf("createDns01Record failed: %v", err)
	}
	cleanup()
	if puts != 2 {
		t.Fatalf("expected 2 PUT calls (create + cleanup), got %d", puts)
	}
}
