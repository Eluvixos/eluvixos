package engine

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func mockNetBoxServer(t *testing.T, expectedTok string, site, devName, primaryIP, prefix string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if expectedTok != "" && r.Header.Get("Authorization") != "Token "+expectedTok {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/dcim/sites/"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"results": []map[string]any{{"id": 1, "name": site, "slug": strings.ToLower(site)}},
			})
		case strings.HasPrefix(r.URL.Path, "/api/dcim/racks/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"results": []any{}})
		case strings.HasPrefix(r.URL.Path, "/api/dcim/devices/"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"results": []map[string]any{
					{
						"id":          10,
						"name":        devName,
						"role":        map[string]any{"name": "edge-ngfw"},
						"site":        map[string]any{"name": site},
						"primary_ip4": map[string]any{"address": primaryIP},
						"status":      map[string]any{"value": "active"},
					},
				},
			})
		case strings.HasPrefix(r.URL.Path, "/api/dcim/interfaces/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"results": []any{}})
		case strings.HasPrefix(r.URL.Path, "/api/dcim/cables/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"results": []any{}})
		case strings.HasPrefix(r.URL.Path, "/api/ipam/prefixes/"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"results": []map[string]any{{"prefix": prefix, "site": map[string]any{"name": site}}},
			})
		case strings.HasPrefix(r.URL.Path, "/api/ipam/vlans/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"results": []any{}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

func TestExportMultiDcInventoriesAndPartialFailure(t *testing.T) {
	srvHoff := mockNetBoxServer(t, "tok-hoff", "HoffmanDC", "cosmo", "10.46.49.2/24", "10.46.49.0/24")
	defer srvHoff.Close()
	srvKaus := mockNetBoxServer(t, "tok-kaus", "KausDC", "klaxon", "10.80.0.202/24", "10.80.0.0/24")
	defer srvKaus.Close()

	mgr := &NetBoxManager{httpClient: http.DefaultClient}
	sources := []TopologyNetBoxSourcePayload{
		{ID: "nb-hoff", Name: "Hoffman", Datacenter: "HoffmanDC", APIURL: srvHoff.URL, Color: "#38bdf8", Enabled: true},
		{ID: "nb-kaus", Name: "Kaus", Datacenter: "KausDC", APIURL: srvKaus.URL, Color: "#a78bfa", Enabled: true},
		{ID: "nb-down", Name: "Offline", Datacenter: "DeadDC", APIURL: "http://127.0.0.1:1", Enabled: true},
	}
	tokens := map[string]string{
		"nb-hoff": "tok-hoff",
		"nb-kaus": "tok-kaus",
		"nb-down": "tok-dead",
	}

	snap := mgr.ExportMultiDcInventories(context.Background(), sources, tokens, nil)
	if len(snap.Sources) != 3 {
		t.Fatalf("expected 3 sources, got %d", len(snap.Sources))
	}
	if !snap.Sources[0].Inventory.Available || snap.Sources[0].Inventory.Devices[0].Name != "cosmo" {
		t.Fatalf("unexpected hoffman snapshot: %+v", snap.Sources[0].Inventory)
	}
	if !snap.Sources[1].Inventory.Available || snap.Sources[1].Inventory.Devices[0].Name != "klaxon" {
		t.Fatalf("unexpected kaus snapshot: %+v", snap.Sources[1].Inventory)
	}
	if snap.Sources[2].Inventory.Available || snap.Sources[2].Inventory.Error == "" {
		t.Fatalf("expected offline source error, got: %+v", snap.Sources[2].Inventory)
	}
}

func TestSyncMultiDcNetBoxSourceDryRun(t *testing.T) {
	srv := mockNetBoxServer(t, "tok-1", "OltorfDC", "ichabod", "10.11.5.2/24", "10.11.5.0/24")
	defer srv.Close()

	mgr := &NetBoxManager{httpClient: http.DefaultClient}
	src := TopologyNetBoxSourcePayload{ID: "nb-olt", Name: "Oltorf", Datacenter: "OltorfDC", APIURL: srv.URL, Enabled: true}
	res, err := mgr.SyncMultiDcNetBoxSource(context.Background(), src, "tok-1", srv.Client(), &NetBoxCablesSyncRequest{
		DryRun: true,
		Devices: []NetBoxUpsertDeviceSpec{
			{Name: "ichabod"},
			{Name: "pallando"},
		},
	})
	if err != nil {
		t.Fatalf("SyncMultiDcNetBoxSource dry-run failed: %v", err)
	}
	if res.Devices.Updated != 1 || res.Devices.Created != 1 {
		t.Fatalf("expected updated=1 created=1, got %+v", res.Devices)
	}
}

func TestTopologyManagerPersistsNetBoxSourceTokens(t *testing.T) {
	tmp := t.TempDir()
	tm := NewTopologyManager(tmp, nil, nil, nil, nil, nil)
	raw := `{
		"enabled": true,
		"config": {
			"enabled": true,
			"netboxSources": [
				{"id": "nb-hoff", "name": "Hoffman", "datacenter": "HoffmanDC", "apiUrl": "https://10.46.49.2", "apiToken": "super-secret-tok", "enabled": true}
			]
		}
	}`
	if err := tm.ApplyConfig([]byte(raw)); err != nil {
		t.Fatalf("ApplyConfig failed: %v", err)
	}
	cfgBytes, err := os.ReadFile(filepath.Join(tmp, "config.json"))
	if err != nil {
		t.Fatalf("read config.json: %v", err)
	}
	if strings.Contains(string(cfgBytes), "super-secret-tok") {
		t.Fatalf("token leaked into config.json!")
	}
	// Re-apply with masked placeholder must preserve token
	rawMasked := `{
		"enabled": true,
		"config": {
			"enabled": true,
			"netboxSources": [
				{"id": "nb-hoff", "name": "Hoffman", "datacenter": "HoffmanDC", "apiUrl": "https://10.46.49.2", "apiToken": "********", "enabled": true}
			]
		}
	}`
	if err := tm.ApplyConfig([]byte(rawMasked)); err != nil {
		t.Fatalf("ApplyConfig masked failed: %v", err)
	}
	sources, tokens := tm.ListNetBoxSourcesWithTokens()
	if len(sources) != 1 || tokens["nb-hoff"] != "super-secret-tok" {
		t.Fatalf("expected preserved token, got sources=%d tok=%q", len(sources), tokens["nb-hoff"])
	}
}

func TestLocalNetBoxHostHeaderOverride(t *testing.T) {
	bundle := &NetBoxRuntimeBundle{Domain: "netbox.axonwall.local"}
	if got := localNetBoxHostHeader("http://10.43.10.20:8080/netbox", bundle, "10.43.10.20"); got != "netbox.axonwall.local" {
		t.Fatalf("expected netbox.axonwall.local for ClusterIP endpoint, got %q", got)
	}
	if got := localNetBoxHostHeader("https://100.64.0.11:2966/netbox", bundle, "10.43.10.20"); got != "" {
		t.Fatalf("expected empty host override for remote endpoint, got %q", got)
	}
	if got := localNetBoxHostHeader("http://10.43.10.20:8080/netbox", nil, "10.43.10.20"); got != "127.0.0.1" {
		t.Fatalf("expected 127.0.0.1 fallback when bundle domain is empty, got %q", got)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "netbox.axonwall.local" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte("Bad Request (400)"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"results": []any{}})
	}))
	defer srv.Close()

	client := &netBoxAPIClient{
		baseURL:    srv.URL,
		hostHeader: "netbox.axonwall.local",
		httpClient: srv.Client(),
	}
	if _, _, err := client.doJSON(context.Background(), http.MethodGet, "/api/dcim/sites/", nil); err != nil {
		t.Fatalf("expected doJSON with Host override to succeed, got: %v", err)
	}
}

func TestTopologyProbeFabricForwardsRemoteDcK3sAndVms(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/topology/probe" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("Authorization") != "Bearer peer-tok-1" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "ok",
			"data": map[string]any{
				"localHostId": "ichabod",
				"nics":        []map[string]any{{"hostId": "ichabod", "device": "br-lan", "adminUp": true, "carrierUp": true}},
				"tunnels":     []map[string]any{{"hostId": "ichabod", "name": "wg0", "kind": "wireguard", "up": true}},
				"vms":         []map[string]any{{"vmid": 100, "name": "axonwall-edge-ngfw", "status": "running"}},
				"containers":  []map[string]any{{"ctid": 201, "name": "dns-ct", "status": "running"}},
				"k3s": map[string]any{
					"available": true,
					"nodes":     []map[string]any{{"name": "ichabod", "status": "Ready", "roles": "control-plane"}},
					"services":  []map[string]any{{"name": "netbox", "namespace": "netbox", "ports": []int{8080}, "readyEndpoints": 1}},
				},
			},
		})
	}))
	defer srv.Close()

	tmp := t.TempDir()
	tm := NewTopologyManager(tmp, nil, nil, nil, nil, nil)
	tm.SetAllowLoopbackForTest(true)
	raw := `{
		"enabled": true,
		"config": {
			"enabled": true,
			"peers": [
				{"id": "ichabod", "name": "ichabod", "role": "edge-ngfw", "site": "Oltorf", "apiUrl": "` + srv.URL + `", "apiToken": "peer-tok-1", "enabled": true}
			]
		}
	}`
	if err := tm.ApplyConfig([]byte(raw)); err != nil {
		t.Fatalf("ApplyConfig failed: %v", err)
	}
	snap := tm.ProbeFabric(context.Background())
	if len(snap.Peers) != 1 {
		t.Fatalf("expected 1 peer result, got %d", len(snap.Peers))
	}
	p := snap.Peers[0]
	if !p.Reachable || p.Site != "Oltorf" || p.LocalHostID != "ichabod" {
		t.Fatalf("unexpected peer metadata: reachable=%v site=%q host=%q err=%q", p.Reachable, p.Site, p.LocalHostID, p.Error)
	}
	if len(p.VMs) != 1 || p.VMs[0].Name != "axonwall-edge-ngfw" {
		t.Fatalf("expected forwarded VM, got %+v", p.VMs)
	}
	if len(p.Containers) != 1 || p.Containers[0].Name != "dns-ct" {
		t.Fatalf("expected forwarded CT, got %+v", p.Containers)
	}
	if p.K3s == nil || !p.K3s.Available || len(p.K3s.Services) != 1 || p.K3s.Services[0].Name != "netbox" {
		t.Fatalf("expected forwarded K3s probe, got %+v", p.K3s)
	}
}

func TestTopologyComputeNicRateDelta(t *testing.T) {
	tm := NewTopologyManager(t.TempDir(), nil, nil, nil, nil, nil)
	t0 := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

	// First sample establishes baseline (0 bps)
	rx, tx := tm.computeNicRate("eth0", 1_000_000, 2_000_000, t0)
	if rx != 0 || tx != 0 {
		t.Fatalf("expected 0/0 on baseline sample, got %d/%d", rx, tx)
	}

	// Second sample 2s later: +250,000 B rx (1 Mbps), +500,000 B tx (2 Mbps)
	rx, tx = tm.computeNicRate("eth0", 1_250_000, 2_500_000, t0.Add(2*time.Second))
	if rx != 1_000_000 || tx != 2_000_000 {
		t.Fatalf("expected 1Mbps/2Mbps, got %d/%d", rx, tx)
	}

	// Too-fast probe (<500ms) preserves previous rate instead of dropping to 0
	rx2, tx2 := tm.computeNicRate("eth0", 1_250_100, 2_500_100, t0.Add(2200*time.Millisecond))
	if rx2 != rx || tx2 != tx {
		t.Fatalf("expected preserved rate %d/%d within <500ms, got %d/%d", rx, tx, rx2, tx2)
	}

	// Counter reset (negative delta) clamps cleanly to 0
	rx3, tx3 := tm.computeNicRate("eth0", 100, 200, t0.Add(4*time.Second))
	if rx3 != 0 || tx3 != 0 {
		t.Fatalf("expected 0/0 on counter reset, got %d/%d", rx3, tx3)
	}
}

func TestTopologyPeerProbeOutcomeLossPct(t *testing.T) {
	tm := NewTopologyManager(t.TempDir(), nil, nil, nil, nil, nil)
	if loss := tm.recordPeerProbeOutcome("ichabod", true); loss != 0 {
		t.Fatalf("expected 0%% loss, got %v", loss)
	}
	if loss := tm.recordPeerProbeOutcome("ichabod", false); loss != 50 {
		t.Fatalf("expected 50%% loss (1/2), got %v", loss)
	}
	// Push 8 more successes -> rolling window of 10 holds 9 true, 1 false -> 10%
	for i := 0; i < 8; i++ {
		tm.recordPeerProbeOutcome("ichabod", true)
	}
	if loss := tm.recordPeerProbeOutcome("ichabod", true); loss != 10 {
		t.Fatalf("expected 10%% loss (1/10), got %v", loss)
	}
	if loss := tm.recordPeerProbeOutcome("ichabod", true); loss != 0 {
		t.Fatalf("expected 0%% loss after window rollover, got %v", loss)
	}
}
