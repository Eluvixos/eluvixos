package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/axonwall/axonwall/apps/axonwalld/engine"
)

// Quorum write fencing slice 2: HAConfig carries ha.fencing and
// Apply validates it fail-closed before touching any service.

func TestHAConfigFencingJSONAndApplyFences(t *testing.T) {
	var cfg HAConfig
	if err := json.Unmarshal([]byte(`{"enabled":true,"fencing":{"enabled":true,"promotionTimeoutSeconds":120}}`), &cfg); err != nil {
		t.Fatal(err)
	}
	if !cfg.Fencing.Enabled || cfg.Fencing.PromotionTimeoutSeconds != 120 {
		t.Fatalf("fencing config %+v, want enabled/120", cfg.Fencing)
	}

	nodes := []engine.HaNodeConfig{
		{ID: "node-a", Address: "10.0.0.1", Role: "master", VrrpPriority: 150},
		{ID: "node-b", Address: "10.0.0.2", Role: "backup", VrrpPriority: 120},
	}
	e := NewHAEngine(nil)
	// Fencing without a VRRP VIP fails the apply.
	err := e.Apply(HAConfig{
		Enabled: true, NodeId: "node-a", Nodes: nodes,
		Fencing: engine.HaFencingConfig{Enabled: true},
	})
	if err == nil || !strings.Contains(err.Error(), "VRRP VIP") {
		t.Fatalf("fencing without VIP: err %v, want VIP fence", err)
	}
	// Fencing on disabled HA fails instead of silently no-oping.
	err = e.Apply(HAConfig{Fencing: engine.HaFencingConfig{Enabled: true}})
	if err == nil || !strings.Contains(err.Error(), "ha.enabled is false") {
		t.Fatalf("fencing on disabled HA: err %v", err)
	}
	// Out-of-bounds timeout fails even with fencing off.
	err = e.Apply(HAConfig{Fencing: engine.HaFencingConfig{PromotionTimeoutSeconds: 5}})
	if err == nil || !strings.Contains(err.Error(), "promotionTimeoutSeconds") {
		t.Fatalf("out-of-bounds timeout: err %v", err)
	}
}
