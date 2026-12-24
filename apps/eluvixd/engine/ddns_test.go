package engine

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDDNSClientHardening(t *testing.T) {
	var targetHits int
	targetSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits++
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()

	redirSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL+"/redirected", http.StatusFound)
	}))
	defer redirSrv.Close()

	// Audit D5: plaintext http:// customUpdateUrl is rejected at config time.
	dm := NewDdnsManager()
	if err := dm.ApplyConfigJSON([]byte(`{"enabled": true, "entries": [
		{"provider": "custom", "hostname": "host.example.com", "customUpdateUrl": "http://example.com/hook", "enabled": true}
	]}`)); err == nil || !strings.Contains(err.Error(), "https://") {
		t.Fatalf("expected ApplyConfigJSON to reject plaintext http:// URL, got %v", err)
	}
	if err := dm.ApplyConfigJSON([]byte(`{"enabled": true, "entries": [
		{"provider": "custom", "hostname": "host.example.com", "customUpdateUrl": "http://127.0.0.1/hook", "enabled": true}
	]}`)); err == nil || !strings.Contains(err.Error(), "https://") {
		t.Fatalf("expected default DdnsManager to reject http:// loopback URL at config time, got %v", err)
	}

	// Default DdnsManager blocks https:// loopback and https:// IMDS at request time.
	if err := dm.ApplyConfigJSON([]byte(fmt.Sprintf(`{"enabled": true, "entries": [
		{"provider": "custom", "hostname": "host.example.com", "customUpdateUrl": %q, "enabled": true}
	]}`, targetSrv.URL+"/hook"))); err != nil {
		t.Fatalf("ApplyConfigJSON: %v", err)
	}
	st := dm.TriggerSyncNow()
	if targetHits != 0 {
		t.Fatalf("expected default DdnsManager to block 127.0.0.1, got %d hits", targetHits)
	}
	if !strings.Contains(st.Entries[0].LastStatusMsg, "Webhook error:") {
		t.Fatalf("expected error status on blocked loopback, got %q", st.Entries[0].LastStatusMsg)
	}

	if err := dm.ApplyConfigJSON([]byte(`{"enabled": true, "entries": [
		{"provider": "custom", "hostname": "host.example.com", "customUpdateUrl": "https://169.254.169.254/latest/meta-data/", "enabled": true}
	]}`)); err != nil {
		t.Fatalf("ApplyConfigJSON IMDS: %v", err)
	}
	stIMDS := dm.TriggerSyncNow()
	if !strings.Contains(stIMDS.Entries[0].LastStatusMsg, "Webhook error:") {
		t.Fatalf("expected IMDS target to fail, got %q", stIMDS.Entries[0].LastStatusMsg)
	}

	// Even with loopback enabled for test, redirects must be refused and not followed.
	dm.SetAllowLoopbackForTest(true)
	pool := x509.NewCertPool()
	pool.AddCert(redirSrv.Certificate())
	pool.AddCert(targetSrv.Certificate())
	dm.mu.Lock()
	dm.httpTransport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}
	dm.mu.Unlock()

	if err := dm.ApplyConfigJSON([]byte(fmt.Sprintf(`{"enabled": true, "entries": [
		{"provider": "custom", "hostname": "host.example.com", "customUpdateUrl": %q, "enabled": true}
	]}`, redirSrv.URL))); err != nil {
		t.Fatalf("ApplyConfigJSON redirect: %v", err)
	}
	stRedir := dm.TriggerSyncNow()
	if targetHits != 0 {
		t.Fatalf("expected redirect target not to be reached, got %d hits", targetHits)
	}
	if !strings.Contains(stRedir.Entries[0].LastStatusMsg, "HTTP 302") {
		t.Fatalf("expected unfollowed 302 failure status, got %q", stRedir.Entries[0].LastStatusMsg)
	}
}

func TestDDNSCloudflareZoneNameResolutionAndDelegatedWan(t *testing.T) {
	origEtcDir := AxonwallEtcDir
	origWanFn := ddnsHostedEdgeWanIPFunc
	t.Cleanup(func() {
		AxonwallEtcDir = origEtcDir
		ddnsHostedEdgeWanIPFunc = origWanFn
	})

	tmpEtc := t.TempDir()
	AxonwallEtcDir = tmpEtc
	if err := os.WriteFile(filepath.Join(tmpEtc, "interfaces.yaml"), []byte(`interfaces:
  - name: wan
    device: enp2s0
    role: wan-delegated
    type: dhcp
    enabled: true
`), 0644); err != nil {
		t.Fatal(err)
	}

	ddnsHostedEdgeWanIPFunc = func(want6 bool) (string, error) {
		if want6 {
			return "", fmt.Errorf("no ipv6")
		}
		return "136.62.10.147", nil
	}

	var gotZoneLookup, gotRecordLookup, gotUpdatePath, gotContent string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/zones":
			gotZoneLookup = r.URL.RawQuery
			_, _ = w.Write([]byte(`{"success": true, "result": [{"id": "cf-zone-999"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/zones/cf-zone-999/dns_records":
			gotRecordLookup = r.URL.RawQuery
			_, _ = w.Write([]byte(`{"success": true, "result": [{"id": "rec-42"}]}`))
		case r.Method == http.MethodPut && r.URL.Path == "/zones/cf-zone-999/dns_records/rec-42":
			gotUpdatePath = r.URL.Path
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			gotContent, _ = body["content"].(string)
			_, _ = w.Write([]byte(`{"success": true, "result": {}}`))
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.RequestURI())
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	mgr := NewDdnsManager()
	mgr.SetAllowLoopbackForTest(true)
	mgr.cloudflareBase = srv.URL
	if err := mgr.ApplyConfigJSON([]byte(`{"enabled": true, "entries": [
		{"provider": "cloudflare", "hostname": "dyn1105.oltorf.net", "zone": "oltorf.net", "interface": "wan", "ipVersion": "dual", "apiToken": "cf-tok", "enabled": true}
	]}`)); err != nil {
		t.Fatalf("ApplyConfigJSON failed: %v", err)
	}
	st := mgr.TriggerSyncNow()
	if !strings.Contains(gotZoneLookup, "name=oltorf.net") {
		t.Fatalf("expected zone lookup for oltorf.net, got %q", gotZoneLookup)
	}
	if !strings.Contains(gotRecordLookup, "name=dyn1105.oltorf.net") {
		t.Fatalf("expected record lookup for dyn1105.oltorf.net, got %q", gotRecordLookup)
	}
	if gotUpdatePath != "/zones/cf-zone-999/dns_records/rec-42" || gotContent != "136.62.10.147" {
		t.Fatalf("unexpected update call path=%q content=%q", gotUpdatePath, gotContent)
	}
	if len(st.Entries) != 1 || !strings.Contains(st.Entries[0].LastStatusMsg, "Cloudflare updated") {
		t.Fatalf("expected Cloudflare updated message, got %+v", st.Entries)
	}
}
