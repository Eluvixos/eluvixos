package main

import (
	"slices"
	"testing"

	pb "github.com/Eluvixos/eluvixos/apps/eluvixd/gen/agent/v1"
)

func TestUnmarshalApplyBundleHTTP(t *testing.T) {
	t.Run("clean protojson payload", func(t *testing.T) {
		body := []byte(`{
			"jobId": "cli-1",
			"bundleHash": "abc123",
			"nftScript": "flush ruleset",
			"files": [{"path": "/etc/kea/kea-dhcp4.conf", "content": "{}", "fileMode": 420}],
			"reloadServices": ["kea-dhcp4-server", "unbound"],
			"confirmTimeoutSeconds": 120
		}`)
		var req pb.ApplyBundleRequest
		if err := unmarshalApplyBundleHTTP(body, &req); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if req.JobId != "cli-1" || req.BundleHash != "abc123" || req.NftScript != "flush ruleset" {
			t.Fatalf("unexpected core fields: %+v", &req)
		}
		if req.ConfirmTimeoutSeconds != 120 {
			t.Fatalf("ConfirmTimeoutSeconds = %d, want 120", req.ConfirmTimeoutSeconds)
		}
		if !slices.Equal(req.ReloadServices, []string{"kea-dhcp4-server", "unbound"}) {
			t.Fatalf("ReloadServices = %v, want [kea-dhcp4-server unbound]", req.ReloadServices)
		}
		if len(req.Files) != 1 || req.Files[0].FileMode != 420 {
			t.Fatalf("Files = %+v, want FileMode 420", req.Files)
		}
	})

	t.Run("mixed duplicate fileMode/file_mode with camelCase reloadServices", func(t *testing.T) {
		body := []byte(`{
			"jobId": "cli-2",
			"bundleHash": "def456",
			"nftScript": "flush ruleset",
			"files": [{"path": "/etc/kea/kea-dhcp4.conf", "content": "{}", "fileMode": 420, "file_mode": 420}],
			"reloadServices": ["kea-dhcp4-server", "unbound"],
			"confirmTimeoutSeconds": 120
		}`)
		var req pb.ApplyBundleRequest
		if err := unmarshalApplyBundleHTTP(body, &req); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if req.JobId != "cli-2" || req.BundleHash != "def456" || req.NftScript != "flush ruleset" {
			t.Fatalf("unexpected core fields: %+v", &req)
		}
		if req.ConfirmTimeoutSeconds != 120 {
			t.Fatalf("ConfirmTimeoutSeconds = %d, want 120", req.ConfirmTimeoutSeconds)
		}
		if !slices.Equal(req.ReloadServices, []string{"kea-dhcp4-server", "unbound"}) {
			t.Fatalf("ReloadServices = %v, want [kea-dhcp4-server unbound]", req.ReloadServices)
		}
		if len(req.Files) != 1 || req.Files[0].FileMode != 420 {
			t.Fatalf("Files = %+v, want FileMode 420", req.Files)
		}
	})

	t.Run("pure snake_case payload", func(t *testing.T) {
		body := []byte(`{
			"job_id": "ui-3",
			"bundle_hash": "ghi789",
			"nft_script": "flush ruleset",
			"files": [{"path": "/etc/unbound/unbound.conf.d/axonwall.conf", "content": "server:", "file_mode": 416}],
			"reload_services": ["unbound"],
			"confirm_timeout_seconds": 90
		}`)
		var req pb.ApplyBundleRequest
		if err := unmarshalApplyBundleHTTP(body, &req); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if req.JobId != "ui-3" || req.BundleHash != "ghi789" || req.NftScript != "flush ruleset" {
			t.Fatalf("unexpected core fields: %+v", &req)
		}
		if req.ConfirmTimeoutSeconds != 90 {
			t.Fatalf("ConfirmTimeoutSeconds = %d, want 90", req.ConfirmTimeoutSeconds)
		}
		if !slices.Equal(req.ReloadServices, []string{"unbound"}) {
			t.Fatalf("ReloadServices = %v, want [unbound]", req.ReloadServices)
		}
		if len(req.Files) != 1 || req.Files[0].FileMode != 416 {
			t.Fatalf("Files = %+v, want FileMode 416", req.Files)
		}
	})
}
