package engine

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSyncSubordinateEdgeWithCountViaController(t *testing.T) {
	t.Setenv("AXONWALL_FLEET_ADMIN_TOKEN", "test-token")

	origURL := subordinateControllerBaseURL
	origCA := subordinateCaCertPath
	origCert := subordinateClientCertPath
	origKey := subordinateClientKeyPath
	origUICert := subordinateUiClientCertPath
	origUIKey := subordinateUiClientKeyPath
	t.Cleanup(func() {
		subordinateControllerBaseURL = origURL
		subordinateCaCertPath = origCA
		subordinateClientCertPath = origCert
		subordinateClientKeyPath = origKey
		subordinateUiClientCertPath = origUICert
		subordinateUiClientKeyPath = origUIKey
	})

	subordinateCaCertPath = "/nonexistent-ca.crt"
	subordinateClientCertPath = "/nonexistent-client.crt"
	subordinateClientKeyPath = "/nonexistent-client.key"
	subordinateUiClientCertPath = "/nonexistent-ui.crt"
	subordinateUiClientKeyPath = "/nonexistent-ui.key"

	for _, tc := range []struct {
		name       string
		status     int
		body       map[string]any
		wantCount  int
		wantErr    bool
	}{
		{
			name:      "zero connected subordinates",
			status:    http.StatusOK,
			body:      map[string]any{"success": true, "syncedSatellites": 0, "rejectedStaleSatellites": 0},
			wantCount: 0,
		},
		{
			name:      "one connected subordinate",
			status:    http.StatusOK,
			body:      map[string]any{"success": true, "syncedSatellites": 1, "rejectedStaleSatellites": 0},
			wantCount: 1,
		},
		{
			name:    "controller error",
			status:  http.StatusInternalServerError,
			body:    map[string]any{"error": "boom"},
			wantErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/api/v1/fleet/sync" {
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
				}
				if got := r.Header.Get("Authorization"); got != "Bearer test-token" {
					t.Errorf("unexpected auth header: %q", got)
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_ = json.NewEncoder(w).Encode(tc.body)
			}))
			defer srv.Close()

			subordinateControllerBaseURL = srv.URL
			got, err := SyncSubordinateEdgeWithCountViaController(context.Background())
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr = %v", err, tc.wantErr)
			}
			if got != tc.wantCount {
				t.Fatalf("syncedSatellites = %d, want %d", got, tc.wantCount)
			}
		})
	}
}
