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
