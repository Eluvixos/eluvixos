package main

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/axonwall/axonwall/apps/axonwalld/engine"
)

// Quorum write fencing slice 3: daemon wiring. Heartbeat liveness
// over the existing HA PKI mTLS sync-status endpoint (F7, no
// parallel PKI), serialized machine ticks, write enforcement
// (ApplyBundle + directory gate), olcReadOnly transitions (F6),
// break-glass over the root-only local HA socket (F9), sync
// direction/epoch guard hooks (F5), and status. Flag-off: no
// heartbeat goroutine, no hooks, no gate, no SSSD endpoint —
// behaviour byte-identical (F10).

// HaBreakGlassConfirmPhrase is the typed confirmation for F9.
const HaBreakGlassConfirmPhrase = "ENABLE BREAK-GLASS WRITES"

var (
	haFencingEpochPath  = engine.DefaultHaFencingEpochPath
	haFencingAuditPath  = engine.DefaultHaFencingAuditPath
	haFencingTickPeriod = 5 * time.Second
)

// fencingState is guarded by HAEngine.fenceMu; the machine is not
// concurrency-safe and every Evaluate/Start/End runs under it.
type fencingState struct {
	machine      *engine.HaFencingMachine
	decision     *engine.HaFenceDecision
	liveIDs      []string
	topology     engine.ResolvedHaTopology
	cfg          HAConfig
	olcApplied   *bool
	partitionEnd time.Time // last closed window already reported
	epochBroken  bool      // epoch store corrupt: fail closed except break-glass
	gen          uint64
	stop         chan struct{}
	done         chan struct{}
}

func (e *HAEngine) fencingVIP(cfg HAConfig) string {
	var vrrp [][]string
	for _, inst := range cfg.VRRPInstances {
		vrrp = append(vrrp, inst.VirtualIps)
	}
	var top []string
	for _, v := range cfg.VirtualIps {
		top = append(top, v.IP)
	}
	return engine.HaDirectoryVip(vrrp, top)
}

// configureFencing (re)arms or tears down fencing from an applied
// HA config. Called from Apply on every path; flag-off teardown
// is a no-op when fencing never ran.
func (e *HAEngine) configureFencing(cfg HAConfig, topology engine.ResolvedHaTopology) {
	if !cfg.Enabled || !cfg.Fencing.Enabled {
		e.teardownFencing()
		return
	}
	engine.SetFencingDirectoryEndpoint(true, e.fencingVIP(cfg))

	e.fenceMu.Lock()
	if e.fence == nil {
		e.fence = &fencingState{}
	}
	st := e.fence
	if st.epochBroken {
		// Re-apply after repairing the epoch file re-arms.
		st.machine = nil
		st.epochBroken = false
		st.decision = nil
	}
	if st.machine == nil {
		store := &engine.HaFencingEpochStore{Path: haFencingEpochPath}
		epoch, err := store.Load()
		if err != nil {
			// Corrupt epoch file: fail closed. A machine at epoch
			// 0 with no store would fence on first tick only if
			// quorum is lost; instead refuse writes via a nil
			// decision (CheckWriteAllowed) until repaired.
			slog.Error("HA fencing epoch load failed; writes fenced fail-closed", "error", err)
			st.machine = engine.NewHaFencingMachine(0)
			st.epochBroken = true
		} else {
			st.machine = engine.NewHaFencingMachine(epoch)
			st.machine.SetEpochStore(store)
		}
	}
	st.cfg = cfg
	st.topology = topology
	st.gen++
	gen := st.gen
	if st.stop != nil {
		close(st.stop)
	}
	st.stop = make(chan struct{})
	st.done = make(chan struct{})
	stop, done := st.stop, st.done
	e.fenceMu.Unlock()

	// F5 hooks: poller accepts only the effective authority at a
	// current epoch; status/heartbeat advertise identity+epoch.
	e.sqliteSync.SetFencingHooks(
		func(epoch uint64, sourceNodeID string) error {
			e.fenceMu.Lock()
			defer e.fenceMu.Unlock()
			if e.fence == nil || e.fence.machine == nil {
				return fmt.Errorf("ha fencing: no fencing machine; sync source %q rejected fail-closed", sourceNodeID)
			}
			return e.fence.machine.AcceptSyncSource(epoch, sourceNodeID)
		},
		func() (string, uint64, bool) {
			e.fenceMu.Lock()
			defer e.fenceMu.Unlock()
			if e.fence == nil || e.fence.machine == nil || !e.fence.cfg.Fencing.Enabled {
				return "", 0, false
			}
			return e.fence.topology.Local.ID, e.fence.machine.Epoch(), true
		},
	)

	go e.fencingLoop(gen, stop, done)
}

func (e *HAEngine) teardownFencing() {
	e.fenceMu.Lock()
	st := e.fence
	if st == nil {
		e.fenceMu.Unlock()
		return
	}
	st.gen++
	var done chan struct{}
	if st.stop != nil {
		close(st.stop)
		st.stop = nil
		done = st.done
	}
	olcWas := st.olcApplied
	e.fence = nil
	e.fenceMu.Unlock()
	if done != nil {
		<-done // join heartbeat loop; gen guard makes its last tick inert
	}

	engine.SetFencingDirectoryEndpoint(false, "")
	e.sqliteSync.SetFencingHooks(nil, nil)
	e.mu.Lock()
	dm := e.directoryManager
	e.mu.Unlock()
	if dm != nil {
		dm.ClearFencingWriteGate()
		if olcWas != nil && *olcWas {
			if _, err := dm.SetFencingDirectoryReadOnly(false); err != nil {
				slog.Error("HA fencing teardown: clearing olcReadOnly failed", "error", err)
			}
		}
	}
}

func (e *HAEngine) fencingLoop(gen uint64, stop <-chan struct{}, done chan<- struct{}) {
	defer close(done)
	e.fencingTick(gen, time.Now())
	ticker := time.NewTicker(haFencingTickPeriod)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case now := <-ticker.C:
			e.fencingTick(gen, now)
		}
	}
}

// fencingProbe reports peer liveness: mTLS (https) status with a
// matching declared node id and fencing enabled on the peer. A
// token-http/unenrolled/flag-off peer never counts toward quorum
// (F7 fail-closed; rolling upgrade fences until all nodes run
// fencing, which is the safe side).
func (e *HAEngine) fencingProbe(ctx context.Context, node engine.HaNodeConfig, port int) bool {
	if e.fenceProbeFn != nil {
		return e.fenceProbeFn(ctx, node, port)
	}
	st, scheme, err := e.sqliteSync.PeerHeartbeat(ctx, node.Address, port)
	if err != nil {
		slog.Debug("HA fencing heartbeat failed", "peer", node.ID, "address", node.Address, "error", err)
		return false
	}
	return scheme == "https" && st.FencingEnabled && st.NodeID == node.ID
}

func (e *HAEngine) fencingPeerPort(cfg HAConfig) int {
	if cfg.SqliteSync.PeerPort > 0 {
		return cfg.SqliteSync.PeerPort
	}
	if cfg.SqliteSync.ListenPort > 0 {
		return cfg.SqliteSync.ListenPort
	}
	return 9876
}

// fencingTick probes peers in parallel, then evaluates once
// under fenceMu (serialized ticks) and applies side effects.
func (e *HAEngine) fencingTick(gen uint64, now time.Time) {
	e.fenceMu.Lock()
	st := e.fence
	if st == nil || st.gen != gen {
		e.fenceMu.Unlock()
		return
	}
	cfg, topology := st.cfg, st.topology
	e.fenceMu.Unlock()

	live := []string{topology.Local.ID}
	port := e.fencingPeerPort(cfg)
	results := make(chan string, len(topology.Peers))
	var wg sync.WaitGroup
	for _, peer := range topology.Peers {
		wg.Add(1)
		go func(peer engine.HaNodeConfig) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			if e.fencingProbe(ctx, peer, port) {
				results <- peer.ID
			}
		}(peer)
	}
	wg.Wait()
	close(results)
	for id := range results {
		live = append(live, id)
	}
	e.fencingEvaluate(gen, live, now)
}

// fencingEvaluate is the serialized machine tick + side effects.
// ReplicationLagSeconds is 0: the CSN-lag probe for the F8 gate
// is not wired (directory GetStatus is too heavy/side-effectful
// for a 5s tick), so failback waits the full stability window
// and then proceeds — flagged gap, conservative direction is
// the stability window, not lag.
func (e *HAEngine) fencingEvaluate(gen uint64, live []string, now time.Time) {
	e.fenceMu.Lock()
	st := e.fence
	if st == nil || (gen != 0 && st.gen != gen) {
		e.fenceMu.Unlock()
		return
	}
	decision, events, err := st.machine.Evaluate(engine.HaFenceInput{
		HaEnabled:   st.cfg.Enabled,
		Topology:    st.topology,
		Config:      st.cfg.Fencing,
		LiveNodeIDs: live,
		Now:         now,
	})
	if err != nil {
		e.fenceMu.Unlock()
		slog.Error("HA fencing evaluate failed; previous decision stands", "error", err)
		return
	}
	st.decision = &decision
	st.liveIDs = append([]string(nil), live...)
	// olcReadOnly desired: fenced and no break-glass window (a
	// break-glass local write must not be refused by slapd).
	olcDesired := decision.Fenced && !decision.BreakGlassActive
	olcChanged := st.olcApplied == nil || *st.olcApplied != olcDesired
	if olcChanged {
		v := olcDesired
		st.olcApplied = &v
	}
	// Heal conflict report trigger: a newly closed partition
	// window that fenced or promoted.
	var reportWindow *engine.HaPartitionWindow
	if lp := st.machine.LastPartition(); lp != nil && lp.EndedAt.After(st.partitionEnd) {
		st.partitionEnd = lp.EndedAt
		if lp.FencedDuring || lp.PromotedDuring {
			reportWindow = lp
		}
	}
	topology := st.topology
	e.fenceMu.Unlock()

	for _, ev := range events {
		e.emitFencingAudit(ev)
	}
	e.mu.Lock()
	dm := e.directoryManager
	e.mu.Unlock()
	if dm != nil {
		reason := fmt.Sprintf("reason=%s live=%d/%d quorum=%d authority=%q epoch=%d",
			decision.Reason, decision.LiveNodeCount, decision.DeclaredNodeCount,
			decision.QuorumSize, decision.EffectiveAuthorityNodeID, decision.Epoch)
		e.fenceMu.Lock()
		broken := e.fence != nil && e.fence.epochBroken
		e.fenceMu.Unlock()
		dm.SetFencingWriteGate(decision.LocalWritesAllowed && (!broken || decision.BreakGlassActive), reason)
		if olcChanged {
			if _, err := dm.SetFencingDirectoryReadOnly(olcDesired); err != nil {
				slog.Error("HA fencing olcReadOnly toggle failed; daemon-layer fence still applies", "readOnly", olcDesired, "error", err)
				// Retry next tick.
				e.fenceMu.Lock()
				if e.fence != nil {
					e.fence.olcApplied = nil
				}
				e.fenceMu.Unlock()
			}
		}
	}
	if reportWindow != nil {
		e.generateConflictReport(*reportWindow, topology, now)
	}
}

// generateConflictReport enumerates local+peer snapshots and
// stores the heal report for status. Enumeration failure is
// logged and an empty-entries report stored so status still
// shows the window (gap flagged, not hidden).
func (e *HAEngine) generateConflictReport(window engine.HaPartitionWindow, topology engine.ResolvedHaTopology, now time.Time) {
	e.mu.Lock()
	dm := e.directoryManager
	e.mu.Unlock()
	report := engine.HaConflictReport{Window: window, GeneratedAt: now, Entries: []engine.HaConflictEntry{}}
	if dm != nil && len(topology.Peers) > 0 {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		local, lerr := dm.EnumerateLocalDirectorySnapshots(ctx)
		// Peer snapshots merge every peer (all-peer replication,
		// F5); a peer that fails enumeration is logged, others
		// still report.
		var peerSnaps []engine.HaDirectoryEntrySnapshot
		for _, peer := range topology.Peers {
			snaps, perr := dm.EnumeratePeerDirectorySnapshots(ctx, formatLdapsPeerURI(peer.Address))
			if perr != nil {
				slog.Warn("HA fencing conflict report: peer enumeration failed", "peer", peer.ID, "error", perr)
				continue
			}
			peerSnaps = append(peerSnaps, snaps...)
		}
		if lerr != nil {
			slog.Warn("HA fencing conflict report: local enumeration failed", "error", lerr)
		} else {
			report = engine.DetectHaConflicts(window, local, peerSnaps, now)
		}
	}
	e.fenceMu.Lock()
	if e.fence != nil && e.fence.machine != nil {
		e.fence.machine.SetLastConflictReport(&report)
	}
	e.fenceMu.Unlock()
	slog.Info("HA fencing heal conflict report", "bothModified", report.BothModifiedCount, "deletions", report.DeletionCount,
		"windowStart", window.StartedAt, "windowEnd", window.EndedAt)
}

func (e *HAEngine) emitFencingAudit(ev engine.HaFencingAuditEvent) {
	slog.Warn("HA fencing audit", "type", ev.Type, "node", ev.NodeID, "actor", ev.Actor,
		"reason", ev.Reason, "epoch", ev.Epoch, "at", ev.At)
	if err := engine.AppendHaFencingAuditEvent(haFencingAuditPath, ev); err != nil {
		slog.Error("HA fencing audit persist failed", "type", ev.Type, "error", err)
	}
}

// CheckWriteAllowed is the F4 control-plane gate (ApplyBundle).
// Flag-off / never configured: nil. Fencing on with no decision
// yet (first tick pending, epoch load failure): fail closed.
func (e *HAEngine) CheckWriteAllowed() error {
	if e == nil {
		return nil
	}
	e.fenceMu.Lock()
	defer e.fenceMu.Unlock()
	st := e.fence
	if st == nil || !st.cfg.Fencing.Enabled {
		return nil
	}
	if st.decision == nil {
		return fmt.Errorf("control-plane writes are fenced by quorum write fencing: no fencing decision yet (heartbeat pending); reads continue, retry shortly or use local break-glass")
	}
	d := st.decision
	if st.epochBroken && !d.BreakGlassActive {
		return fmt.Errorf("control-plane writes are fenced by quorum write fencing: epoch store corrupt/unreadable (fail-closed); repair %s and re-apply, or use local break-glass", haFencingEpochPath)
	}
	if d.LocalWritesAllowed {
		return nil
	}
	return fmt.Errorf("control-plane writes are fenced by quorum write fencing (reason=%s live=%d/%d quorum=%d authority=%q epoch=%d); reads continue, writes resume at quorum/authority or via local break-glass (axonwalld -ha-break-glass)",
		d.Reason, d.LiveNodeCount, d.DeclaredNodeCount, d.QuorumSize, d.EffectiveAuthorityNodeID, d.Epoch)
}

// FencingStatus returns the additive status, or nil flag-off.
func (e *HAEngine) FencingStatus() *engine.HaFencingStatus {
	e.fenceMu.Lock()
	st := e.fence
	if st == nil || st.machine == nil || !st.cfg.Fencing.Enabled {
		e.fenceMu.Unlock()
		return nil
	}
	status := st.machine.Status()
	e.fenceMu.Unlock()
	e.mu.Lock()
	dm := e.directoryManager
	e.mu.Unlock()
	if dm != nil {
		status.DirectoryNote = dm.FencingDirectoryNote()
	}
	return &status
}

// StartBreakGlass opens the F9 window: typed confirmation, named
// actor+reason, local socket only (caller enforces). Re-evaluates
// immediately so the directory gate + olcReadOnly lift now, not
// at the next tick.
func (e *HAEngine) StartBreakGlass(actor, reason, confirm string, now time.Time) (engine.HaFencingAuditEvent, error) {
	if confirm != HaBreakGlassConfirmPhrase {
		return engine.HaFencingAuditEvent{}, fmt.Errorf("break-glass requires typing the confirmation phrase %q exactly", HaBreakGlassConfirmPhrase)
	}
	e.fenceMu.Lock()
	st := e.fence
	if st == nil || st.machine == nil || !st.cfg.Fencing.Enabled {
		e.fenceMu.Unlock()
		return engine.HaFencingAuditEvent{}, fmt.Errorf("break-glass unavailable: quorum write fencing is not enabled")
	}
	ev, err := st.machine.StartBreakGlass(now, actor, reason)
	live := append([]string(nil), st.liveIDs...)
	e.fenceMu.Unlock()
	if err != nil {
		return engine.HaFencingAuditEvent{}, err
	}
	e.emitFencingAudit(ev)
	e.fencingEvaluate(0, live, now)
	return ev, nil
}

func (e *HAEngine) EndBreakGlass(actor string, now time.Time) (engine.HaFencingAuditEvent, error) {
	e.fenceMu.Lock()
	st := e.fence
	if st == nil || st.machine == nil {
		e.fenceMu.Unlock()
		return engine.HaFencingAuditEvent{}, fmt.Errorf("break-glass unavailable: quorum write fencing is not enabled")
	}
	ev, err := st.machine.EndBreakGlass(now, actor)
	live := append([]string(nil), st.liveIDs...)
	e.fenceMu.Unlock()
	if err != nil {
		return engine.HaFencingAuditEvent{}, err
	}
	e.emitFencingAudit(ev)
	e.fencingEvaluate(0, live, now)
	return ev, nil
}

// handleFencingSocketCommand serves break-glass over the existing
// root-only HA unix socket (peercred-checked by the caller):
//
//	BREAK-GLASS <actor>|<reason>|<typed phrase>
//	BREAK-GLASS-END <actor>
//
// Returns (reply, handled).
func (e *HAEngine) handleFencingSocketCommand(line string) (string, bool) {
	upper := strings.ToUpper(line)
	switch {
	case strings.HasPrefix(upper, "BREAK-GLASS-END"):
		actor := strings.TrimSpace(line[len("BREAK-GLASS-END"):])
		if _, err := e.EndBreakGlass(actor, time.Now()); err != nil {
			return "ERR: " + err.Error() + "\n", true
		}
		return "OK break-glass ended\n", true
	case strings.HasPrefix(upper, "BREAK-GLASS"):
		rest := strings.TrimSpace(line[len("BREAK-GLASS"):])
		parts := strings.SplitN(rest, "|", 3)
		if len(parts) != 3 {
			return "ERR: usage BREAK-GLASS <actor>|<reason>|<" + HaBreakGlassConfirmPhrase + ">\n", true
		}
		ev, err := e.StartBreakGlass(strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]), strings.TrimSpace(parts[2]), time.Now())
		if err != nil {
			return "ERR: " + err.Error() + "\n", true
		}
		return fmt.Sprintf("OK break-glass until %s\n", ev.ExpiresAt.Format(time.RFC3339)), true
	}
	return "", false
}

// sendHABreakGlass is the CLI client for the local socket.
func sendHABreakGlass(actor, reason, confirm string, end bool) error {
	line := fmt.Sprintf("BREAK-GLASS %s|%s|%s", actor, reason, confirm)
	if end {
		line = "BREAK-GLASS-END " + actor
	}
	return sendHASocketLine(line)
}
