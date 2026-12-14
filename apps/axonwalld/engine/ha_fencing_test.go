package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Quorum write fencing slice 2: the machine must agree with the
// TS assessment (topology.ts) and the F1-F10 locked semantics.

var fenceT0 = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

func fenceTopo(t *testing.T, local string, nodes []HaNodeConfig) ResolvedHaTopology {
	t.Helper()
	topo, err := ResolveHaTopology(true, local, nodes, "", "")
	if err != nil {
		t.Fatal(err)
	}
	return topo
}

func fenceCfg() HaFencingConfig {
	return HaFencingConfig{Enabled: true, PromotionTimeoutSeconds: 90, FailbackStabilitySeconds: 600}
}

func eval(t *testing.T, m *HaFencingMachine, topo ResolvedHaTopology, live []string, lag float64, now time.Time) (HaFenceDecision, []HaFencingAuditEvent) {
	t.Helper()
	d, events, err := m.Evaluate(HaFenceInput{
		HaEnabled: true, Topology: topo, Config: fenceCfg(),
		LiveNodeIDs: live, ReplicationLagSeconds: lag, Now: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	return d, events
}

func TestHaFencingThreeNodeQuorumLossAndRegain(t *testing.T) {
	topo := fenceTopo(t, "node-b", haNodes3)
	m := NewHaFencingMachine(0)

	d, _ := eval(t, m, topo, []string{"node-a", "node-b", "node-c"}, 0, fenceT0)
	if d.Fenced || d.EffectiveAuthorityNodeID != "node-a" || d.LocalWritesAllowed || !d.WritesAllowed {
		t.Fatalf("full quorum: %+v, want authority node-a, local read-only", d)
	}
	// Master dies, quorum (2/3) holds: highest-priority live wins.
	d, _ = eval(t, m, topo, []string{"node-b", "node-c"}, 0, fenceT0.Add(time.Minute))
	if d.Fenced || d.EffectiveAuthorityNodeID != "node-b" || !d.LocalWritesAllowed {
		t.Fatalf("master dead quorum held: %+v, want authority node-b local writes", d)
	}
	// Second death: quorum lost, fenced, no authority (F1).
	d, events := eval(t, m, topo, []string{"node-b"}, 0, fenceT0.Add(2*time.Minute))
	if !d.Fenced || d.EffectiveAuthorityNodeID != "" || d.WritesAllowed || d.LocalWritesAllowed || d.Reason != HaFenceReasonQuorumLost {
		t.Fatalf("quorum lost: %+v, want fenced no authority", d)
	}
	if len(events) != 1 || events[0].Type != "fenced" {
		t.Fatalf("events %v, want one fenced", events)
	}
	// 3-node singleton never promotes, however long the silence.
	d, _ = eval(t, m, topo, []string{"node-b"}, 0, fenceT0.Add(time.Hour))
	if !d.Fenced || d.Promoted {
		t.Fatalf("3-node singleton after 1h: %+v, want still fenced, no promotion", d)
	}
	// Quorum regained: unfenced. Master still dead, incumbent
	// node-b is the quorum authority anyway.
	d, events = eval(t, m, topo, []string{"node-b", "node-c"}, 0, fenceT0.Add(2*time.Hour))
	if d.Fenced || d.EffectiveAuthorityNodeID != "node-b" {
		t.Fatalf("quorum regained: %+v, want unfenced authority node-b", d)
	}
	found := false
	for _, e := range events {
		if e.Type == "unfenced" {
			found = true
		}
	}
	if !found {
		t.Fatalf("events %v, want unfenced", events)
	}
}

func TestHaFencingTwoNodePromotionAtTimeoutNotBefore(t *testing.T) {
	nodes := haNodes3[:2]
	topo := fenceTopo(t, "node-b", nodes)
	m := NewHaFencingMachine(7)

	d, _ := eval(t, m, topo, []string{"node-a", "node-b"}, 0, fenceT0)
	if d.Fenced || d.EffectiveAuthorityNodeID != "node-a" || d.Epoch != 7 {
		t.Fatalf("pair healthy: %+v", d)
	}
	// Peer silence starts; before 90s the survivor is fenced.
	d, _ = eval(t, m, topo, []string{"node-b"}, 0, fenceT0.Add(10*time.Second))
	if !d.Fenced || d.Promoted || d.Reason != HaFenceReasonAwaitingPromotion {
		t.Fatalf("silence start: %+v, want fenced awaiting-promotion", d)
	}
	d, _ = eval(t, m, topo, []string{"node-b"}, 0, fenceT0.Add(99*time.Second)) // 89s of silence
	if !d.Fenced || d.Promoted {
		t.Fatalf("89s silence: %+v, want fenced not promoted", d)
	}
	// Exactly at the timeout: promoted, epoch bumps once.
	d, events := eval(t, m, topo, []string{"node-b"}, 0, fenceT0.Add(100*time.Second))
	if d.Fenced || !d.Promoted || d.EffectiveAuthorityNodeID != "node-b" || !d.LocalWritesAllowed {
		t.Fatalf("90s silence: %+v, want promoted local authority", d)
	}
	if d.Epoch != 8 || !d.EpochChanged || m.Epoch() != 8 {
		t.Fatalf("promotion epoch: %+v machine %d, want 8 changed", d, m.Epoch())
	}
	promoted := 0
	for _, e := range events {
		if e.Type == "promoted" {
			promoted++
		}
	}
	if promoted != 1 {
		t.Fatalf("events %v, want one promoted", events)
	}
	// Staying promoted does not bump again.
	d, _ = eval(t, m, topo, []string{"node-b"}, 0, fenceT0.Add(200*time.Second))
	if !d.Promoted || d.Epoch != 8 || d.EpochChanged {
		t.Fatalf("still promoted: %+v, want epoch 8 unchanged", d)
	}
	// Peer returns: partition window closed, promoted-during set,
	// failback pending (stability window not met).
	d, _ = eval(t, m, topo, []string{"node-a", "node-b"}, 0, fenceT0.Add(300*time.Second))
	if d.Promoted || !d.FailbackPending || d.EffectiveAuthorityNodeID != "node-b" {
		t.Fatalf("peer returned: %+v, want failback pending incumbent node-b", d)
	}
	w := m.LastPartition()
	if w == nil || !w.PromotedDuring || !w.FencedDuring || w.EndedAt.IsZero() {
		t.Fatalf("last partition %+v, want closed promoted+fenced window", w)
	}
}

func TestHaFencingFailbackGates(t *testing.T) {
	nodes := haNodes3[:2]
	topo := fenceTopo(t, "node-b", nodes)
	m := NewHaFencingMachine(0)
	eval(t, m, topo, []string{"node-a", "node-b"}, 0, fenceT0)
	eval(t, m, topo, []string{"node-b"}, 0, fenceT0.Add(10*time.Second))
	d, _ := eval(t, m, topo, []string{"node-b"}, 0, fenceT0.Add(200*time.Second))
	if !d.Promoted {
		t.Fatalf("setup: %+v, want promoted", d)
	}
	heal := fenceT0.Add(300 * time.Second)
	// Stability gate: master back but not stable long enough.
	d, _ = eval(t, m, topo, []string{"node-a", "node-b"}, 0, heal)
	if !d.FailbackPending || d.EffectiveAuthorityNodeID != "node-b" {
		t.Fatalf("heal: %+v, want pending incumbent node-b", d)
	}
	d, _ = eval(t, m, topo, []string{"node-a", "node-b"}, 0, heal.Add(599*time.Second))
	if !d.FailbackPending || d.FailbackEligible {
		t.Fatalf("599s stable: %+v, want pending", d)
	}
	// Lag gate: stable enough but replication lag non-zero.
	d, _ = eval(t, m, topo, []string{"node-a", "node-b"}, 5, heal.Add(600*time.Second))
	if !d.FailbackPending || d.FailbackEligible || d.EffectiveAuthorityNodeID != "node-b" {
		t.Fatalf("stable but lagging: %+v, want pending", d)
	}
	// Both gates met: failback, epoch bumps, authority returns.
	epochBefore := m.Epoch()
	d, events := eval(t, m, topo, []string{"node-a", "node-b"}, 0, heal.Add(601*time.Second))
	if d.FailbackPending || !d.FailbackEligible || d.EffectiveAuthorityNodeID != "node-a" {
		t.Fatalf("failback: %+v, want authority node-a", d)
	}
	if m.Epoch() != epochBefore+1 || !d.EpochChanged {
		t.Fatalf("failback epoch %d, want %d", m.Epoch(), epochBefore+1)
	}
	found := false
	for _, e := range events {
		if e.Type == "failback" {
			found = true
		}
	}
	if !found {
		t.Fatalf("events %v, want failback", events)
	}
	// Pure gate agrees with TS haFailbackEligible.
	if HaFailbackEligible(600*time.Second, 0, 600) != true ||
		HaFailbackEligible(599*time.Second, 0, 600) != false ||
		HaFailbackEligible(3600*time.Second, 0.5, 600) != false ||
		HaFailbackEligible(3600*time.Second, -1, 600) != false {
		t.Fatal("HaFailbackEligible disagrees with F8 gate")
	}
}

func TestHaFencingBreakGlassExpiry(t *testing.T) {
	topo := fenceTopo(t, "node-b", haNodes3)
	m := NewHaFencingMachine(0)
	// Not fenced yet: break-glass refused.
	eval(t, m, topo, []string{"node-a", "node-b", "node-c"}, 0, fenceT0)
	if _, err := m.StartBreakGlass(fenceT0, "josh", "test"); err == nil {
		t.Fatal("break-glass while unfenced must be refused")
	}
	d, _ := eval(t, m, topo, []string{"node-b"}, 0, fenceT0.Add(time.Minute))
	if !d.Fenced || d.LocalWritesAllowed {
		t.Fatalf("setup fenced: %+v", d)
	}
	if _, err := m.StartBreakGlass(fenceT0.Add(time.Minute), "", ""); err == nil {
		t.Fatal("break-glass without actor/reason must be refused")
	}
	ev, err := m.StartBreakGlass(fenceT0.Add(time.Minute), "josh", "quorum lost, manual fix")
	if err != nil {
		t.Fatal(err)
	}
	if ev.Type != "break-glass-started" || ev.ExpiresAt == nil ||
		!ev.ExpiresAt.Equal(fenceT0.Add(31*time.Minute)) {
		t.Fatalf("audit event %+v, want 30min window", ev)
	}
	if _, err := m.StartBreakGlass(fenceT0.Add(2*time.Minute), "josh", "again"); err == nil {
		t.Fatal("second break-glass while active must be refused")
	}
	d, _ = eval(t, m, topo, []string{"node-b"}, 0, fenceT0.Add(30*time.Minute))
	if !d.Fenced || !d.BreakGlassActive || !d.LocalWritesAllowed || d.WritesAllowed || d.Reason != HaFenceReasonBreakGlass {
		t.Fatalf("break-glass active: %+v, want fenced but local writes", d)
	}
	// Expiry at exactly 30 minutes: local writes fenced again.
	d, events := eval(t, m, topo, []string{"node-b"}, 0, fenceT0.Add(31*time.Minute))
	if d.BreakGlassActive || d.LocalWritesAllowed {
		t.Fatalf("break-glass expired: %+v, want local writes fenced", d)
	}
	found := false
	for _, e := range events {
		if e.Type == "break-glass-expired" && e.Actor == "josh" {
			found = true
		}
	}
	if !found {
		t.Fatalf("events %v, want break-glass-expired with actor", events)
	}
}

func TestHaFencingEpochGuard(t *testing.T) {
	topo := fenceTopo(t, "node-b", haNodes3[:2])
	m := NewHaFencingMachine(3)
	eval(t, m, topo, []string{"node-a", "node-b"}, 0, fenceT0)
	if err := m.AcceptSyncSource(3, "node-a"); err != nil {
		t.Fatalf("authority at current epoch rejected: %v", err)
	}
	if err := m.AcceptSyncSource(2, "node-a"); err == nil || !strings.Contains(err.Error(), "stale") {
		t.Fatalf("stale epoch: err %v, want stale rejection", err)
	}
	if err := m.AcceptSyncSource(3, "node-b"); err == nil {
		t.Fatal("non-authority source must be rejected")
	}
	// Fenced: no source accepted at any epoch.
	eval(t, m, topo, []string{"node-b"}, 0, fenceT0.Add(time.Minute))
	if err := m.AcceptSyncSource(99, "node-a"); err == nil {
		t.Fatal("fenced sync source must be rejected")
	}
	// Flag-off accepts (today's behavior).
	if err := HaAcceptSyncSource(false, 5, "", 0, "anyone"); err != nil {
		t.Fatalf("flag-off guard: %v", err)
	}
	// No decision yet fails closed.
	if err := NewHaFencingMachine(0).AcceptSyncSource(0, "node-a"); err == nil {
		t.Fatal("guard before first tick must fail closed")
	}
}

func TestHaFencingFlagOffNeverFenced(t *testing.T) {
	// Negative control (F10): every live-set shape, flag off.
	for _, nodes := range [][]HaNodeConfig{haNodes3, haNodes3[:2]} {
		topo := fenceTopo(t, "node-b", nodes)
		for _, live := range [][]string{nil, {"node-b"}, {"node-a"}, {"node-a", "node-b", "node-c"}, {"unknown"}} {
			a, err := AssessHaFencing(true, topo, HaFencingConfig{Enabled: false}, live, 0, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			if a.Fenced || a.Promoted || a.EffectiveAuthorityNodeID != "node-a" || a.Reason != HaFenceReasonDisabled {
				t.Fatalf("flag-off nodes=%d live=%v: %+v, want never fenced, authority node-a", len(nodes), live, a)
			}
		}
	}
	// Machine level too, including break-glass refusal.
	topo := fenceTopo(t, "node-b", haNodes3)
	m := NewHaFencingMachine(0)
	d, _, err := m.Evaluate(HaFenceInput{
		HaEnabled: true, Topology: topo, Config: HaFencingConfig{},
		LiveNodeIDs: []string{"node-b"}, Now: fenceT0,
	})
	if err != nil || d.Fenced || !d.WritesAllowed {
		t.Fatalf("flag-off machine: %+v err %v", d, err)
	}
}

func TestHaFencingAssessmentParityShapes(t *testing.T) {
	// Shapes mirrored from TS haFencingAssessment.
	topo3 := fenceTopo(t, "node-a", haNodes3)
	// Unknown ids never count toward quorum.
	a, err := AssessHaFencing(true, topo3, fenceCfg(), []string{"node-a", "ghost", "phantom"}, 0, 0)
	if err != nil || !a.Fenced || a.LiveNodeCount != 1 || a.QuorumMet {
		t.Fatalf("unknown ids: %+v err %v, want fenced live=1", a, err)
	}
	// Fencing requested but HA disabled / no topology: fail closed.
	a, _ = AssessHaFencing(false, topo3, fenceCfg(), []string{"node-a", "node-b"}, 0, 0)
	if !a.Fenced || a.Reason != HaFenceReasonInvalidTopology {
		t.Fatalf("ha disabled: %+v, want fenced invalid-topology", a)
	}
	legacy, err := ResolveHaTopology(true, "", nil, "10.0.0.2", "")
	if err != nil {
		t.Fatal(err)
	}
	a, _ = AssessHaFencing(true, legacy, fenceCfg(), nil, 0, time.Hour)
	if !a.Fenced || a.Reason != HaFenceReasonInvalidTopology {
		t.Fatalf("legacy pair: %+v, want fenced invalid-topology", a)
	}
}

func TestHaFencingConfigBoundsAndFences(t *testing.T) {
	for _, tc := range []struct {
		cfg     HaFencingConfig
		wantErr string
	}{
		{HaFencingConfig{}, ""},
		{HaFencingConfig{PromotionTimeoutSeconds: 29}, "promotionTimeoutSeconds"},
		{HaFencingConfig{PromotionTimeoutSeconds: 30}, ""},
		{HaFencingConfig{PromotionTimeoutSeconds: 1800}, ""},
		{HaFencingConfig{PromotionTimeoutSeconds: 1801}, "promotionTimeoutSeconds"},
		{HaFencingConfig{FailbackStabilitySeconds: 59}, "failbackStabilitySeconds"},
		{HaFencingConfig{FailbackStabilitySeconds: 60}, ""},
		{HaFencingConfig{FailbackStabilitySeconds: 3600}, ""},
		{HaFencingConfig{FailbackStabilitySeconds: 3601}, "failbackStabilitySeconds"},
		// Bounds bite even when disabled (TS schema parity).
		{HaFencingConfig{Enabled: false, PromotionTimeoutSeconds: 5}, "promotionTimeoutSeconds"},
	} {
		_, err := tc.cfg.Normalized()
		if tc.wantErr == "" && err != nil {
			t.Errorf("%+v: unexpected err %v", tc.cfg, err)
		}
		if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
			t.Errorf("%+v: err %v, want mentioning %s", tc.cfg, err, tc.wantErr)
		}
	}
	// Defaults applied.
	n, err := HaFencingConfig{Enabled: true}.Normalized()
	if err != nil || n.PromotionTimeoutSeconds != 90 || n.FailbackStabilitySeconds != 600 {
		t.Fatalf("defaults: %+v err %v, want 90/600", n, err)
	}
	// TS fences.
	on := HaFencingConfig{Enabled: true}
	if _, err := ValidateHaFencingConfig(false, 3, true, on); err == nil {
		t.Error("fencing on disabled HA must fail")
	}
	if _, err := ValidateHaFencingConfig(true, 1, true, on); err == nil {
		t.Error("fencing with <2 declared nodes must fail")
	}
	if _, err := ValidateHaFencingConfig(true, 2, false, on); err == nil {
		t.Error("fencing without VIP must fail")
	}
	if _, err := ValidateHaFencingConfig(true, 2, true, on); err != nil {
		t.Errorf("valid fencing config rejected: %v", err)
	}
	if _, err := ValidateHaFencingConfig(false, 0, false, HaFencingConfig{}); err != nil {
		t.Errorf("flag-off must always validate: %v", err)
	}
}

func TestHaFencingEpochPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "epoch.json")
	store := &HaFencingEpochStore{Path: path}
	if epoch, err := store.Load(); err != nil || epoch != 0 {
		t.Fatalf("missing file: epoch %d err %v, want 0", epoch, err)
	}
	if err := store.Save(42, fenceT0); err != nil {
		t.Fatal(err)
	}
	if epoch, err := store.Load(); err != nil || epoch != 42 {
		t.Fatalf("round trip: epoch %d err %v, want 42", epoch, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("epoch file mode %o, want 600", info.Mode().Perm())
	}
	// Corrupt file fails closed, never resets to 0.
	if err := os.WriteFile(path, []byte("{nope"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); err == nil {
		t.Fatal("corrupt epoch file must error")
	}
	// Machine persists on promotion through the store.
	goodPath := filepath.Join(t.TempDir(), "epoch.json")
	good := &HaFencingEpochStore{Path: goodPath}
	m := NewHaFencingMachine(1)
	m.SetEpochStore(good)
	topo := fenceTopo(t, "node-b", haNodes3[:2])
	eval(t, m, topo, []string{"node-b"}, 0, fenceT0)
	eval(t, m, topo, []string{"node-b"}, 0, fenceT0.Add(90*time.Second))
	if epoch, err := good.Load(); err != nil || epoch != 2 {
		t.Fatalf("persisted epoch %d err %v, want 2", epoch, err)
	}
	// Persist failure blocks the promotion (fail closed).
	bad := &HaFencingEpochStore{Path: filepath.Join(t.TempDir(), "file", "epoch.json")}
	if err := os.WriteFile(filepath.Dir(bad.Path), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	m2 := NewHaFencingMachine(0)
	m2.SetEpochStore(bad)
	eval(t, m2, topo, []string{"node-b"}, 0, fenceT0)
	_, _, err = m2.Evaluate(HaFenceInput{
		HaEnabled: true, Topology: topo, Config: fenceCfg(),
		LiveNodeIDs: []string{"node-b"}, Now: fenceT0.Add(90 * time.Second),
	})
	if err == nil {
		t.Fatal("promotion with unpersistable epoch must fail closed")
	}
}

func TestHaConflictReportDetection(t *testing.T) {
	window := HaPartitionWindow{
		StartedAt: fenceT0, EndedAt: fenceT0.Add(time.Hour),
		LiveNodeIDs: []string{"node-b"}, UnreachableIDs: []string{"node-a"},
		PromotedDuring: true,
	}
	at := func(min int) time.Time { return fenceT0.Add(time.Duration(min) * time.Minute) }
	local := []HaDirectoryEntrySnapshot{
		{DN: "uid=alice,ou=users,dc=example", EntryUUID: "u1", ModifyTimestamp: at(10), CSN: "20261214121000.000000Z#000000#002#000000"},
		{DN: "uid=bob,ou=users,dc=example", EntryUUID: "u2", ModifyTimestamp: at(20), Deleted: true},
		{DN: "uid=carol,ou=users,dc=example", EntryUUID: "u3", ModifyTimestamp: at(30)}, // one-sided create
		{DN: "uid=dave,ou=users,dc=example", EntryUUID: "u4", ModifyTimestamp: at(-5)},  // before window
		{DN: "uid=erin,ou=users,dc=example", EntryUUID: "u5", ModifyTimestamp: at(40)},  // local only in window
	}
	peer := []HaDirectoryEntrySnapshot{
		{DN: "uid=alice,ou=users,dc=example", EntryUUID: "u1", ModifyTimestamp: at(15), CSN: "20261214121500.000000Z#000000#001#000000"},
		{DN: "uid=bob,ou=users,dc=example", EntryUUID: "u2", ModifyTimestamp: at(25)},
		{DN: "uid=dave,ou=users,dc=example", EntryUUID: "u4", ModifyTimestamp: at(10)},
		{DN: "uid=erin,ou=users,dc=example", EntryUUID: "u5", ModifyTimestamp: at(-10)},
	}
	report := DetectHaConflicts(window, local, peer, fenceT0.Add(2*time.Hour))
	if report.BothModifiedCount != 2 || report.DeletionCount != 1 {
		t.Fatalf("report %+v, want 2 both-modified 1 deletion", report)
	}
	alice, bob := report.Entries[0], report.Entries[1]
	if !strings.Contains(alice.DN, "alice") || alice.Winner != "peer" || alice.LocalDeleted {
		t.Fatalf("alice entry %+v, want peer LWW winner", alice)
	}
	if !strings.Contains(bob.DN, "bob") || !bob.LocalDeleted || bob.Winner != "peer" {
		t.Fatalf("bob entry %+v, want flagged local deletion, peer winner", bob)
	}
	// Status summary carries the digest.
	m := NewHaFencingMachine(0)
	m.SetLastConflictReport(&report)
	st := m.Status()
	if st.LastConflict == nil || st.LastConflict.BothModifiedCount != 2 || st.LastConflict.DeletionCount != 1 {
		t.Fatalf("status %+v, want conflict summary 2/1", st)
	}
}

func TestHaFencingStatusShape(t *testing.T) {
	topo := fenceTopo(t, "node-b", haNodes3)
	m := NewHaFencingMachine(9)
	eval(t, m, topo, []string{"node-b"}, 0, fenceT0)
	st := m.Status()
	if !st.FencingEnabled || !st.Fenced || st.LiveNodeCount != 1 || st.DeclaredNodeCount != 3 ||
		st.QuorumSize != 2 || st.QuorumMet || st.DeclaredAuthorityNodeID != "node-a" ||
		st.EffectiveAuthorityNodeID != "" || st.Epoch != 9 || !st.PartitionOpen {
		t.Fatalf("status %+v", st)
	}
}

// Slice 4 console surface: status carries the partition window
// and the full last conflict report (entries, deletions flagged),
// additively; before any partition both are absent.
func TestHaFencingStatusPartitionAndConflictReport(t *testing.T) {
	topo := fenceTopo(t, "node-b", haNodes3)
	m := NewHaFencingMachine(0)
	eval(t, m, topo, []string{"node-a", "node-b", "node-c"}, 0, fenceT0)
	if st := m.Status(); st.Partition != nil || st.LastConflictReport != nil || st.LastConflict != nil {
		t.Fatalf("pre-partition status carries partition/conflict: %+v", st)
	}
	// Partition: only node-b live, fenced, window opens.
	eval(t, m, topo, []string{"node-b"}, 0, fenceT0.Add(time.Minute))
	st := m.Status()
	if st.Partition == nil || !st.PartitionOpen || !st.Partition.FencedDuring ||
		!st.Partition.StartedAt.Equal(fenceT0.Add(time.Minute)) || !st.Partition.EndedAt.IsZero() {
		t.Fatalf("open partition status %+v", st.Partition)
	}
	// Heal: window closes and stays visible as the last partition.
	eval(t, m, topo, []string{"node-a", "node-b", "node-c"}, 0, fenceT0.Add(10*time.Minute))
	st = m.Status()
	if st.Partition == nil || st.PartitionOpen || st.Partition.EndedAt.IsZero() {
		t.Fatalf("closed partition status %+v open=%v", st.Partition, st.PartitionOpen)
	}
	report := DetectHaConflicts(*st.Partition,
		[]HaDirectoryEntrySnapshot{{DN: "uid=alice,ou=users,dc=example,dc=org", ModifyTimestamp: fenceT0.Add(2 * time.Minute), Deleted: true}},
		[]HaDirectoryEntrySnapshot{{DN: "uid=alice,ou=users,dc=example,dc=org", ModifyTimestamp: fenceT0.Add(3 * time.Minute)}},
		fenceT0.Add(10*time.Minute))
	m.SetLastConflictReport(&report)
	st = m.Status()
	if st.LastConflictReport == nil || len(st.LastConflictReport.Entries) != 1 ||
		!st.LastConflictReport.Entries[0].LocalDeleted || st.LastConflictReport.DeletionCount != 1 ||
		st.LastConflict == nil || st.LastConflict.BothModifiedCount != 1 {
		t.Fatalf("conflict status report=%+v summary=%+v", st.LastConflictReport, st.LastConflict)
	}
}
