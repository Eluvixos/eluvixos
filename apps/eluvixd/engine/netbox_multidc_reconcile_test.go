package engine

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestReconcileMultiDcNetBoxDryRunZeroMutationsAndAuthorityPolicy(t *testing.T) {
	var mutations atomic.Int32

	makeServer := func(site, devName, devRack, devStatus string, ifEnabled bool) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				mutations.Add(1)
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			switch {
			case strings.HasPrefix(r.URL.Path, "/api/dcim/sites/"):
				_ = json.NewEncoder(w).Encode(map[string]any{
					"results": []map[string]any{{"id": 1, "name": site, "slug": strings.ToLower(site)}},
				})
			case strings.HasPrefix(r.URL.Path, "/api/dcim/devices/"):
				_ = json.NewEncoder(w).Encode(map[string]any{
					"results": []map[string]any{
						{
							"id":     10,
							"name":   devName,
							"site":   map[string]any{"name": site},
							"rack":   map[string]any{"name": devRack},
							"status": map[string]any{"value": devStatus},
						},
					},
				})
			case strings.HasPrefix(r.URL.Path, "/api/dcim/interfaces/"):
				_ = json.NewEncoder(w).Encode(map[string]any{
					"results": []map[string]any{
						{
							"id":      20,
							"device":  map[string]any{"name": devName},
							"name":    "eth0",
							"enabled": ifEnabled,
							"mtu":     1500,
						},
					},
				})
			case strings.HasPrefix(r.URL.Path, "/api/ipam/prefixes/"):
				_ = json.NewEncoder(w).Encode(map[string]any{"results": []any{}})
			case strings.HasPrefix(r.URL.Path, "/api/ipam/ip-addresses/"):
				_ = json.NewEncoder(w).Encode(map[string]any{"results": []any{}})
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
	}

	srvA := makeServer("HoffmanDC", "cosmo", "RACK-NB-1", "staged", false)
	defer srvA.Close()
	srvB := makeServer("KausDC", "klaxon", "RACK-NB-2", "active", true)
	defer srvB.Close()

	mgr := &NetBoxManager{httpClient: http.DefaultClient}
	sources := []TopologyNetBoxSourcePayload{
		{ID: "nb-a", Name: "Hoffman", Datacenter: "HoffmanDC", APIURL: srvA.URL, Enabled: true},
		{ID: "nb-b", Name: "Kaus", Datacenter: "KausDC", APIURL: srvB.URL, Enabled: true},
	}
	local := ReconcileLocalState{
		Sites: []string{"HoffmanDC", "NewBranchDC"},
		Nodes: []ReconcileNodeState{
			{
				Name:   "cosmo",
				Site:   "HoffmanDC",
				Rack:   "RACK-LOCAL-9", // differs from NetBox RACK-NB-1 (netbox-authoritative -> pull-eluvixd)
				Status: "active",       // differs from NetBox staged (eluvixd-authoritative -> update-netbox)
				Interfaces: []ReconcileInterfaceSpec{
					{Name: "eth0", Enabled: true, MTU: 1500}, // differs from NetBox false (eluvixd-authoritative -> update-netbox)
				},
			},
		},
		Prefixes: []string{"10.46.49.0/24"},
		VrrpVIPs: []ReconcileVrrpVIP{{Address: "10.46.49.254/24", VRID: 51, Site: "HoffmanDC", Master: "cosmo"}},
	}

	report := mgr.ReconcileMultiDcNetBox(context.Background(), sources, map[string]string{}, local, ReconcileMultiDcOptions{
		DryRun: true,
		Policy: DefaultNetBoxAuthorityPolicy(),
	})

	if mutations.Load() != 0 {
		t.Fatalf("expected 0 HTTP mutations in dry-run mode, got %d", mutations.Load())
	}
	if len(report.Sources) != 2 {
		t.Fatalf("expected 2 source results, got %d", len(report.Sources))
	}

	srcA := report.Sources[0]
	if !srcA.Available || srcA.HTTPMutations != 0 {
		t.Fatalf("unexpected source A result: %+v", srcA)
	}

	var sawRackPull, sawStatusPush, sawIfacePush, sawVipCreate bool
	for _, d := range srcA.Diff {
		switch {
		case d.Resource == "device" && d.Field == "rack" && d.Action == "pull-eluvixd" && d.AppliedVal == "RACK-NB-1":
			sawRackPull = true
		case d.Resource == "device" && d.Field == "status" && d.Action == "update-netbox" && d.AppliedVal == "active":
			sawStatusPush = true
		case d.Resource == "interface" && d.Field == "enabled" && d.Action == "update-netbox" && d.AppliedVal == "true":
			sawIfacePush = true
		case d.Resource == "vrrp_vip" && d.Action == "create-netbox":
			sawVipCreate = true
		}
	}
	if !sawRackPull || !sawStatusPush || !sawIfacePush || !sawVipCreate {
		t.Fatalf("missing expected conflict/diff entries: rackPull=%v statusPush=%v ifacePush=%v vipCreate=%v diff=%+v",
			sawRackPull, sawStatusPush, sawIfacePush, sawVipCreate, srcA.Diff)
	}
}

func TestReconcileMultiDcNetBoxRetryBackoffOn429And5xx(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/dcim/sites/") {
			n := attempts.Add(1)
			if n == 1 {
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			if n == 2 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"results": []map[string]any{{"id": 1, "name": "RetryDC", "slug": "retrydc"}},
			})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"results": []any{}})
	}))
	defer srv.Close()

	mgr := &NetBoxManager{httpClient: http.DefaultClient}
	sources := []TopologyNetBoxSourcePayload{
		{ID: "nb-retry", Name: "Retry", Datacenter: "RetryDC", APIURL: srv.URL, Enabled: true},
	}
	report := mgr.ReconcileMultiDcNetBox(context.Background(), sources, map[string]string{}, ReconcileLocalState{
		Sites: []string{"RetryDC"},
	}, ReconcileMultiDcOptions{
		DryRun: true,
		Retry: ReconcileRetryConfig{
			MaxRetries: 3,
			BaseDelay:  5 * time.Millisecond,
			MaxDelay:   20 * time.Millisecond,
		},
	})

	if len(report.Sources) != 1 || !report.Sources[0].Available {
		t.Fatalf("expected retry to recover cleanly, got %+v", report.Sources)
	}
	if report.Sources[0].RetriesPerformed < 2 {
		t.Fatalf("expected at least 2 retries performed (429 + 503), got %d", report.Sources[0].RetriesPerformed)
	}
}
