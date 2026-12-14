package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/axonwall/axonwall/apps/axonwalld/engine"
	pb "github.com/axonwall/axonwall/apps/axonwalld/gen/agent/v1"
)

// Slice 3 daemon wiring tests: heartbeat live-set feeding, fence
// refusal (ApplyBundle + directory), break-glass typed
// confirm/expiry, epoch guard hook, flag-off inertness.

func fencingTestEngine(t *testing.T) (*HAEngine, HAConfig, engine.ResolvedHaTopology) {
	t.Helper()
	dir := t.TempDir()
	oldEpoch, oldAudit := haFencingEpochPath, haFencingAuditPath
	haFencingEpochPath = filepath.Join(dir, "epoch.json")
	haFencingAuditPath = filepath.Join(dir, "audit.jsonl")
	t.Cleanup(func() { haFencingEpochPath, haFencingAuditPath = oldEpoch, oldAudit })

	nodes := []engine.HaNodeConfig{
		{ID: "node-a", Address: "10.0.0.1", Role: "master", VrrpPriority: 150},
		{ID: "node-b", Address: "10.0.0.2", Role: "backup", VrrpPriority: 120},
		{ID: "node-c", Address: "10.0.0.3", Role: "backup", VrrpPriority: 110},
	}
	cfg := HAConfig{
		Enabled: true, NodeId: "node-b", Nodes: nodes,
		Fencing:       engine.HaFencingConfig{Enabled: true},
		VRRPInstances: []VRRPInstanceConfig{{Name: "VI_1", VirtualIps: []string{"10.0.0.200/24"}}},
	}
	topology, err := engine.ResolveHaTopology(true, cfg.NodeId, nodes, "", "")
	if err != nil {
		t.Fatal(err)
	}
	e := NewHAEngine(nil)
	// FreeIPA backend: olc toggle is spike-gated no-op in sandbox;
	// daemon gate still exercised. OpenLDAP LDIF covered in engine.
	dm := &engine.DirectoryManager{}
	if err := dm.SetBackend(engine.DirectoryBackendFreeIPA); err != nil {
		t.Fatal(err)
	}
	e.directoryManager = dm
	e.fence = &fencingState{
		machine:  engine.NewHaFencingMachine(0),
		cfg:      cfg,
		topology: topology,
		gen:      1,
	}
	return e, cfg, topology
}

func TestFencingHeartbeatLiveSetAndFenceRefusal(t *testing.T) {
	e, _, _ := fencingTestEngine(t)
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	livePeers := map[string]bool{}
	e.fenceProbeFn = func(_ context.Context, node engine.HaNodeConfig, _ int) bool {
		return livePeers[node.ID]
	}
	// Partition: only local live of 3 -> fenced.
	e.fencingTick(1, now)
	if err := e.CheckWriteAllowed(); err == nil || !strings.Contains(err.Error(), "fenced") {
		t.Fatalf("partitioned CheckWriteAllowed err=%v", err)
	}
	// ApplyBundle refused before writing anything.
	s := &AgentServer{haEngine: e}
	if _, err := s.ApplyBundle(context.Background(), &pb.ApplyBundleRequest{NftScript: "table inet x {}"}); err == nil ||
		!strings.Contains(err.Error(), "fenced") {
		t.Fatalf("fenced ApplyBundle err=%v", err)
	}
	// Reads/status continue while fenced.
	st := e.SyncTrustStatus()
	if st.Fencing == nil || !st.Fencing.Fenced || st.Fencing.DirectoryNote == "" {
		t.Fatalf("fenced status %+v", st.Fencing)
	}
	// Heal: master reachable -> quorum, but authority is node-a,
	// so local writes still refused (not authority).
	livePeers["node-a"] = true
	e.fencingTick(1, now.Add(time.Minute))
	if err := e.CheckWriteAllowed(); err == nil || !strings.Contains(err.Error(), "node-a") {
		t.Fatalf("non-authority CheckWriteAllowed err=%v", err)
	}
	// Master dies, node-c live: quorum with local as highest
	// priority live backup -> authority, writes allowed.
	livePeers["node-a"] = false
	livePeers["node-c"] = true
	e.fencingTick(1, now.Add(2*time.Minute))
	if err := e.CheckWriteAllowed(); err != nil {
		t.Fatalf("authority CheckWriteAllowed err=%v", err)
	}
}

func TestFencingBreakGlassTypedConfirmAndExpiry(t *testing.T) {
	e, _, _ := fencingTestEngine(t)
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	e.fencingEvaluate(1, []string{"node-b"}, now)
	if err := e.CheckWriteAllowed(); err == nil {
		t.Fatal("expected fenced before break-glass")
	}
	if _, err := e.StartBreakGlass("josh", "partition", "yes", now); err == nil ||
		!strings.Contains(err.Error(), "confirmation phrase") {
		t.Fatalf("wrong phrase err=%v", err)
	}
	if _, err := e.StartBreakGlass("", "partition", HaBreakGlassConfirmPhrase, now); err == nil {
		t.Fatal("empty actor accepted")
	}
	ev, err := e.StartBreakGlass("josh", "partition repair", HaBreakGlassConfirmPhrase, now)
	if err != nil {
		t.Fatal(err)
	}
	if ev.ExpiresAt == nil || !ev.ExpiresAt.Equal(now.Add(30*time.Minute)) {
		t.Fatalf("expiry %v, want +30m", ev.ExpiresAt)
	}
	if err := e.CheckWriteAllowed(); err != nil {
		t.Fatalf("break-glass writes refused: %v", err)
	}
	// Socket command form (local only path): wrong phrase refused.
	if reply, handled := e.handleFencingSocketCommand("BREAK-GLASS josh|again|yes"); !handled ||
		!strings.HasPrefix(reply, "ERR:") {
		t.Fatalf("socket wrong-phrase reply %q handled=%v", reply, handled)
	}
	if _, handled := e.handleFencingSocketCommand("MASTER"); handled {
		t.Fatal("MASTER must not be handled as fencing command")
	}
	// Expiry at daemon layer: tick past window, still partitioned.
	e.fencingEvaluate(1, []string{"node-b"}, now.Add(31*time.Minute))
	if err := e.CheckWriteAllowed(); err == nil || !strings.Contains(err.Error(), "fenced") {
		t.Fatalf("post-expiry CheckWriteAllowed err=%v", err)
	}
	audit, err := os.ReadFile(haFencingAuditPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"break-glass-started", "break-glass-expired", `"actor":"josh"`, "partition repair"} {
		if !strings.Contains(string(audit), want) {
			t.Fatalf("audit missing %q:\n%s", want, audit)
		}
	}
}

func TestFencingEpochGuardHookAndFlagOff(t *testing.T) {
	e, cfg, topology := fencingTestEngine(t)
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	// Authority = node-b (local) with node-c live, master dead.
	e.fencingEvaluate(1, []string{"node-b", "node-c"}, now)
	// Install hooks as configureFencing does, without the loop.
	e.fence = nil
	oldPeriod := haFencingTickPeriod
	haFencingTickPeriod = time.Hour
	defer func() { haFencingTickPeriod = oldPeriod }()
	e.fenceProbeFn = func(_ context.Context, node engine.HaNodeConfig, _ int) bool { return node.ID == "node-c" }
	e.configureFencing(cfg, topology)
	defer e.teardownFencing()
	// Wait for immediate tick decision.
	deadline := time.Now().Add(5 * time.Second)
	for e.CheckWriteAllowed() != nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if err := e.CheckWriteAllowed(); err != nil {
		t.Fatalf("authority after heartbeat tick: %v", err)
	}
	guard, identity := e.sqliteSync.FencingHooks()
	if guard == nil || identity == nil {
		t.Fatal("fencing hooks not installed")
	}
	nodeID, epoch, enabled := identity()
	if nodeID != "node-b" || !enabled {
		t.Fatalf("identity %q epoch=%d enabled=%v", nodeID, epoch, enabled)
	}
	if err := guard(epoch, "node-b"); err != nil {
		t.Fatalf("authority sync rejected: %v", err)
	}
	if err := guard(epoch, "node-a"); err == nil {
		t.Fatal("non-authority sync accepted")
	}
	if epoch > 0 {
		if err := guard(epoch-1, "node-b"); err == nil {
			t.Fatal("stale-epoch sync accepted")
		}
	}
	// Flag-off teardown: no gate, no status, no hooks.
	e.configureFencing(HAConfig{}, engine.ResolvedHaTopology{})
	if err := e.CheckWriteAllowed(); err != nil {
		t.Fatalf("flag-off writes refused: %v", err)
	}
	if e.FencingStatus() != nil {
		t.Fatal("flag-off fencing status present")
	}
	if guard, _ := e.sqliteSync.FencingHooks(); guard != nil {
		t.Fatal("flag-off guard hook still installed")
	}
}

func TestFencingVIPFromConfig(t *testing.T) {
	e := NewHAEngine(nil)
	cfg := HAConfig{
		VRRPInstances: []VRRPInstanceConfig{{VirtualIps: []string{"10.0.0.200/24"}}},
		VirtualIps:    []HAVirtualIP{{IP: "10.0.0.99"}},
	}
	if got := e.fencingVIP(cfg); got != "10.0.0.200" {
		t.Fatalf("vip %q", got)
	}
	cfg.VRRPInstances = nil
	if got := e.fencingVIP(cfg); got != "10.0.0.99" {
		t.Fatalf("fallback vip %q", got)
	}
}
