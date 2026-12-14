package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"strings"
	"time"
)

// Quorum write fencing (grill-me F1-F10, slice 2): the pure
// fencing state machine, epoch guard, and heal conflict report.
// Daemon mirror of the slice 1 TS model in
// packages/axonwall_lib/src/compile/ha/topology.ts
// (haFencingAssessment / haFailbackEligible); AssessHaFencing must
// agree with it exactly. Slice 3 wires the heartbeat-fed live set,
// write enforcement, break-glass typed confirmation, and routes;
// nothing here touches the network or the clock except through
// injected inputs, so every transition is testable offline.
//
// Locked semantics: no quorum -> no control-plane/directory
// writes, reads continue (F1); quorum is a majority of declared
// nodes (F2); a 2-node survivor auto-promotes after the promotion
// timeout (F2/F7) -- a 2-node partition therefore ends with both
// sides promoted and writing, a split-brain risk Josh accepted for
// the degraded topology, healed by CSN last-writer-wins plus the
// conflict report (F3); sync direction follows the effective
// authority and the epoch guard rejects stale sources (F5);
// failback waits for the stability window AND zero replication
// lag (F8); break-glass is a local, audited, 30-minute window
// (F9); the flag defaults off and flag-off never fences (F10).

const (
	// Bounds/defaults mirror HaFencingConfigSchema (schemas/index.ts).
	HaFencingPromotionTimeoutDefault              = 90
	HaFencingPromotionTimeoutMin                  = 30
	HaFencingPromotionTimeoutMax                  = 1800
	HaFencingFailbackStabilityDefault             = 600
	HaFencingFailbackStabilityMin                 = 60
	HaFencingFailbackStabilityMax                 = 3600
	HaBreakGlassDuration                          = 30 * time.Minute
	DefaultHaFencingEpochPath                     = "/var/lib/axonwall/ha-fencing-epoch.json"
	haFencingEpochFileMode            os.FileMode = 0600
)

// HaFencingConfig mirrors ha.fencing in the TS schema. Zero
// timeouts mean "unset" in daemon JSON and normalize to the schema
// defaults; explicitly out-of-bounds values fail closed.
type HaFencingConfig struct {
	Enabled                  bool `json:"enabled"`
	PromotionTimeoutSeconds  int  `json:"promotionTimeoutSeconds"`
	FailbackStabilitySeconds int  `json:"failbackStabilitySeconds"`
}

// Normalized applies schema defaults and validates bounds. Bounds
// are checked even when fencing is disabled, matching the TS
// schema, which rejects out-of-range values regardless of enabled.
func (c HaFencingConfig) Normalized() (HaFencingConfig, error) {
	out := c
	if out.PromotionTimeoutSeconds == 0 {
		out.PromotionTimeoutSeconds = HaFencingPromotionTimeoutDefault
	}
	if out.PromotionTimeoutSeconds < HaFencingPromotionTimeoutMin || out.PromotionTimeoutSeconds > HaFencingPromotionTimeoutMax {
		return HaFencingConfig{}, fmt.Errorf("ha.fencing.promotionTimeoutSeconds %d must be between %d and %d",
			c.PromotionTimeoutSeconds, HaFencingPromotionTimeoutMin, HaFencingPromotionTimeoutMax)
	}
	if out.FailbackStabilitySeconds == 0 {
		out.FailbackStabilitySeconds = HaFencingFailbackStabilityDefault
	}
	if out.FailbackStabilitySeconds < HaFencingFailbackStabilityMin || out.FailbackStabilitySeconds > HaFencingFailbackStabilityMax {
		return HaFencingConfig{}, fmt.Errorf("ha.fencing.failbackStabilitySeconds %d must be between %d and %d",
			c.FailbackStabilitySeconds, HaFencingFailbackStabilityMin, HaFencingFailbackStabilityMax)
	}
	return out, nil
}

// ValidateHaFencingConfig mirrors the slice 1 TS fences: fencing a
// disabled HA, a legacy pair, or a topology without a VRRP VIP is
// a silent no-op and fails closed. hasVip is whether any VRRP
// instance (or top-level virtualIps) declares a virtual IP.
func ValidateHaFencingConfig(haEnabled bool, declaredNodes int, hasVip bool, cfg HaFencingConfig) (HaFencingConfig, error) {
	normalized, err := cfg.Normalized()
	if err != nil {
		return HaFencingConfig{}, err
	}
	if !normalized.Enabled {
		return normalized, nil
	}
	if !haEnabled {
		return HaFencingConfig{}, fmt.Errorf("ha.fencing.enabled but ha.enabled is false: fencing that never runs is a silent no-op")
	}
	if declaredNodes < 2 {
		return HaFencingConfig{}, fmt.Errorf("ha.fencing.enabled requires a declared topology (ha.nodes >= 2): quorum is a majority of declared nodes, a legacy pair/single node cannot be fenced")
	}
	if !hasVip {
		return HaFencingConfig{}, fmt.Errorf("ha.fencing.enabled requires a VRRP VIP (ha.vrrpInstances[].virtualIps or virtualIps): fenced consumers render the VIP as the directory endpoint")
	}
	return normalized, nil
}

// HaFenceReason explains a fencing decision for status/audit.
type HaFenceReason string

const (
	HaFenceReasonDisabled          HaFenceReason = "disabled"
	HaFenceReasonQuorum            HaFenceReason = "quorum"
	HaFenceReasonQuorumLost        HaFenceReason = "quorum-lost"
	HaFenceReasonAwaitingPromotion HaFenceReason = "awaiting-promotion"
	HaFenceReasonPromoted          HaFenceReason = "two-node-promoted"
	HaFenceReasonInvalidTopology   HaFenceReason = "invalid-topology"
	HaFenceReasonBreakGlass        HaFenceReason = "break-glass"
	HaFenceReasonFailbackPending   HaFenceReason = "failback-pending"
)

// HaFenceAssessment is the stateless assessment, field-for-field
// the TS HaFenceState plus the reason. EffectiveAuthorityNodeID is
// empty while fenced (TS null).
type HaFenceAssessment struct {
	FencingEnabled           bool          `json:"fencingEnabled"`
	DeclaredNodeCount        int           `json:"declaredNodeCount"`
	QuorumSize               int           `json:"quorumSize"`
	LiveNodeCount            int           `json:"liveNodeCount"`
	QuorumMet                bool          `json:"quorumMet"`
	Fenced                   bool          `json:"fenced"`
	Promoted                 bool          `json:"promoted"`
	EffectiveAuthorityNodeID string        `json:"effectiveAuthorityNodeId,omitempty"`
	DeclaredAuthorityNodeID  string        `json:"declaredAuthorityNodeId,omitempty"`
	Epoch                    uint64        `json:"epoch"`
	Reason                   HaFenceReason `json:"reason"`
	PromotionTimeoutSeconds  int           `json:"promotionTimeoutSeconds"`
	FailbackStabilitySeconds int           `json:"failbackStabilitySeconds"`
}

// AssessHaFencing is the pure, stateless mirror of TS
// haFencingAssessment: authority is the live declared master, else
// the highest-vrrpPriority live node; no quorum fences with no
// authority; a 2-node survivor promotes only once the peer has
// been unreachable for at least the promotion timeout; flag-off
// never fences and keeps the declared master as authority.
// liveNodeIDs may contain unknown ids; they never count.
func AssessHaFencing(haEnabled bool, topology ResolvedHaTopology, cfg HaFencingConfig, liveNodeIDs []string, epoch uint64, peerUnreachableFor time.Duration) (HaFenceAssessment, error) {
	normalized, err := cfg.Normalized()
	if err != nil {
		return HaFenceAssessment{}, err
	}
	declared := topology.Nodes
	liveSet := make(map[string]bool, len(liveNodeIDs))
	for _, id := range liveNodeIDs {
		liveSet[strings.TrimSpace(id)] = true
	}
	var live []HaNodeConfig
	for _, n := range declared {
		if liveSet[n.ID] {
			live = append(live, n)
		}
	}
	a := HaFenceAssessment{
		FencingEnabled:           normalized.Enabled,
		DeclaredNodeCount:        len(declared),
		LiveNodeCount:            len(live),
		Epoch:                    epoch,
		PromotionTimeoutSeconds:  normalized.PromotionTimeoutSeconds,
		FailbackStabilitySeconds: normalized.FailbackStabilitySeconds,
	}
	if len(declared) > 0 {
		a.QuorumSize = len(declared)/2 + 1
	}
	for _, n := range declared {
		if n.Role == "master" {
			a.DeclaredAuthorityNodeID = n.ID
		}
	}
	a.QuorumMet = len(declared) > 0 && len(live) >= a.QuorumSize
	if !normalized.Enabled {
		a.EffectiveAuthorityNodeID = a.DeclaredAuthorityNodeID
		a.Reason = HaFenceReasonDisabled
		return a, nil
	}
	if !haEnabled || len(declared) < 2 {
		// Schema fences this shape; assessment fails closed anyway.
		a.Fenced = true
		a.Reason = HaFenceReasonInvalidTopology
		return a, nil
	}
	if a.QuorumMet {
		authority := ""
		bestPriority := -1
		for _, n := range live {
			if n.Role == "master" {
				authority = n.ID
				break
			}
			if n.VrrpPriority > bestPriority {
				bestPriority = n.VrrpPriority
				authority = n.ID
			}
		}
		a.EffectiveAuthorityNodeID = authority
		a.Fenced = authority == ""
		a.Reason = HaFenceReasonQuorum
		if a.Fenced {
			a.Reason = HaFenceReasonQuorumLost
		}
		return a, nil
	}
	if len(declared) == 2 && len(live) == 1 &&
		peerUnreachableFor >= time.Duration(normalized.PromotionTimeoutSeconds)*time.Second {
		a.Promoted = true
		a.EffectiveAuthorityNodeID = live[0].ID
		a.Reason = HaFenceReasonPromoted
		return a, nil
	}
	a.Fenced = true
	a.Reason = HaFenceReasonQuorumLost
	if len(declared) == 2 && len(live) == 1 {
		a.Reason = HaFenceReasonAwaitingPromotion
	}
	return a, nil
}

// HaFailbackEligible is the F8 gate, mirroring TS
// haFailbackEligible: stable long enough AND replication caught
// up. A negative lag is not zero and never eligible.
func HaFailbackEligible(stableFor time.Duration, replicationLagSeconds float64, failbackStabilitySeconds int) bool {
	if failbackStabilitySeconds == 0 {
		failbackStabilitySeconds = HaFencingFailbackStabilityDefault
	}
	return replicationLagSeconds == 0 &&
		stableFor >= time.Duration(failbackStabilitySeconds)*time.Second
}

// HaPartitionWindow is one observed partition interval: fencing
// enabled and at least one declared node unreachable. EndedAt is
// zero while the partition is still open.
type HaPartitionWindow struct {
	StartedAt      time.Time `json:"startedAt"`
	EndedAt        time.Time `json:"endedAt,omitempty"`
	LiveNodeIDs    []string  `json:"liveNodeIds"`
	UnreachableIDs []string  `json:"unreachableNodeIds"`
	FencedDuring   bool      `json:"fencedDuring"`
	PromotedDuring bool      `json:"promotedDuring"`
}

// HaFencingAuditEvent is one auditable fencing transition. Slice 3
// persists/emits these; the machine only produces them.
type HaFencingAuditEvent struct {
	Type      string     `json:"type"` // fenced|unfenced|promoted|failback|break-glass-started|break-glass-expired|break-glass-ended
	At        time.Time  `json:"at"`
	NodeID    string     `json:"nodeId,omitempty"`
	Actor     string     `json:"actor,omitempty"`
	Reason    string     `json:"reason,omitempty"`
	Epoch     uint64     `json:"epoch"`
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`
}

// HaFenceInput is one clock-injected evaluation tick. LiveNodeIDs
// is the heartbeat-fed live set (slice 3), including the local
// node when it considers itself live. ReplicationLagSeconds is
// the authority-to-local lag for the F8 gate (0 = caught up).
type HaFenceInput struct {
	HaEnabled             bool
	Topology              ResolvedHaTopology
	Config                HaFencingConfig
	LiveNodeIDs           []string
	ReplicationLagSeconds float64
	Now                   time.Time
}

// HaFenceDecision is the machine's output for one tick.
type HaFenceDecision struct {
	HaFenceAssessment
	LocalNodeID         string     `json:"localNodeId,omitempty"`
	WritesAllowed       bool       `json:"writesAllowed"`
	LocalWritesAllowed  bool       `json:"localWritesAllowed"`
	EpochChanged        bool       `json:"epochChanged"`
	FailbackPending     bool       `json:"failbackPending"`
	FailbackEligible    bool       `json:"failbackEligible"`
	BreakGlassActive    bool       `json:"breakGlassActive"`
	BreakGlassExpiresAt *time.Time `json:"breakGlassExpiresAt,omitempty"`
	PartitionOpen       bool       `json:"partitionOpen"`
}

// HaFencingMachine is the stateful layer over AssessHaFencing:
// promotion timing (peer silence tracked from first observation),
// F8 failback hysteresis (an incumbent non-master authority keeps
// authority until the declared master is stable and lag is zero --
// the stateless TS assessment alone would fail back instantly),
// break-glass expiry, partition-window tracking, and epoch bumps
// on promotion/failback. Deterministic given the input sequence;
// not safe for concurrent use (the daemon serializes ticks).
type HaFencingMachine struct {
	epoch      uint64
	epochStore *HaFencingEpochStore

	peerSilentSince *time.Time // 2-node: singleton live set since
	stableSince     *time.Time // declared master live + quorum since
	incumbent       string     // last effective authority (failback hysteresis)
	wasPromoted     bool
	wasFenced       bool
	breakGlassUntil *time.Time
	breakGlassActor string

	openPartition *HaPartitionWindow
	lastPartition *HaPartitionWindow
	lastConflict  *HaConflictReport
	lastDecision  *HaFenceDecision
}

// NewHaFencingMachine starts from a persisted epoch (0 if none).
func NewHaFencingMachine(epoch uint64) *HaFencingMachine {
	return &HaFencingMachine{epoch: epoch}
}

// SetEpochStore makes promotion/failback persist the new epoch
// before the transition applies; a persist failure fails the tick
// closed (error, no transition) rather than promoting on an epoch
// a restart would forget.
func (m *HaFencingMachine) SetEpochStore(store *HaFencingEpochStore) {
	m.epochStore = store
}

func (m *HaFencingMachine) Epoch() uint64 { return m.epoch }

// LastPartition returns the most recently closed partition
// window, for conflict-report generation on heal.
func (m *HaFencingMachine) LastPartition() *HaPartitionWindow {
	if m.lastPartition == nil {
		return nil
	}
	cp := *m.lastPartition
	return &cp
}

// SetLastConflictReport records the latest heal report for status.
func (m *HaFencingMachine) SetLastConflictReport(r *HaConflictReport) {
	m.lastConflict = r
}

func (m *HaFencingMachine) bumpEpoch(now time.Time) error {
	next := m.epoch + 1
	if m.epochStore != nil {
		if err := m.epochStore.Save(next, now); err != nil {
			return fmt.Errorf("ha fencing epoch persist: %w", err)
		}
	}
	m.epoch = next
	return nil
}

// Evaluate advances the machine one tick.
func (m *HaFencingMachine) Evaluate(in HaFenceInput) (HaFenceDecision, []HaFencingAuditEvent, error) {
	cfg, err := in.Config.Normalized()
	if err != nil {
		return HaFenceDecision{}, nil, err
	}
	now := in.Now
	var events []HaFencingAuditEvent

	// Break-glass expiry is checked every tick, flag or not, so an
	// expired window never lingers into a later fence.
	if m.breakGlassUntil != nil && !now.Before(*m.breakGlassUntil) {
		events = append(events, HaFencingAuditEvent{
			Type: "break-glass-expired", At: now, NodeID: in.Topology.Local.ID,
			Actor: m.breakGlassActor, Epoch: m.epoch,
		})
		m.breakGlassUntil = nil
		m.breakGlassActor = ""
	}

	// Peer-silence tracking for the 2-node promotion timeout: the
	// clock starts at the first tick the live set is a singleton
	// and resets the moment the peer is seen again.
	liveSet := make(map[string]bool, len(in.LiveNodeIDs))
	for _, id := range in.LiveNodeIDs {
		liveSet[strings.TrimSpace(id)] = true
	}
	liveDeclared := 0
	for _, n := range in.Topology.Nodes {
		if liveSet[n.ID] {
			liveDeclared++
		}
	}
	var peerUnreachableFor time.Duration
	if cfg.Enabled && len(in.Topology.Nodes) == 2 && liveDeclared == 1 {
		if m.peerSilentSince == nil {
			since := now
			m.peerSilentSince = &since
		}
		peerUnreachableFor = now.Sub(*m.peerSilentSince)
		if peerUnreachableFor < 0 {
			peerUnreachableFor = 0
		}
	} else {
		m.peerSilentSince = nil
	}

	assessment, err := AssessHaFencing(in.HaEnabled, in.Topology, cfg, in.LiveNodeIDs, m.epoch, peerUnreachableFor)
	if err != nil {
		return HaFenceDecision{}, nil, err
	}
	decision := HaFenceDecision{
		HaFenceAssessment: assessment,
		LocalNodeID:       in.Topology.Local.ID,
	}

	// F8 failback hysteresis: while a non-master incumbent holds
	// authority and the declared master is back with quorum, the
	// incumbent keeps authority until the master has been stable
	// for the stability window and replication lag is zero. The
	// stability clock runs only while master+quorum hold.
	masterLive := assessment.DeclaredAuthorityNodeID != "" && liveSet[assessment.DeclaredAuthorityNodeID]
	if cfg.Enabled && assessment.QuorumMet && masterLive {
		if m.stableSince == nil {
			since := now
			m.stableSince = &since
		}
	} else {
		m.stableSince = nil
	}
	displaced := cfg.Enabled && m.incumbent != "" &&
		assessment.DeclaredAuthorityNodeID != "" &&
		m.incumbent != assessment.DeclaredAuthorityNodeID &&
		liveSet[m.incumbent]
	if displaced && assessment.QuorumMet && masterLive {
		var stableFor time.Duration
		if m.stableSince != nil {
			stableFor = now.Sub(*m.stableSince)
		}
		decision.FailbackEligible = HaFailbackEligible(stableFor, in.ReplicationLagSeconds, cfg.FailbackStabilitySeconds)
		if decision.FailbackEligible {
			if err := m.bumpEpoch(now); err != nil {
				return HaFenceDecision{}, nil, err
			}
			decision.Epoch = m.epoch
			decision.EpochChanged = true
			events = append(events, HaFencingAuditEvent{
				Type: "failback", At: now, NodeID: assessment.DeclaredAuthorityNodeID, Epoch: m.epoch,
			})
		} else {
			decision.FailbackPending = true
			decision.EffectiveAuthorityNodeID = m.incumbent
			decision.Reason = HaFenceReasonFailbackPending
		}
	}

	// Promotion transition bumps the epoch once, on entry.
	if assessment.Promoted && !m.wasPromoted {
		if err := m.bumpEpoch(now); err != nil {
			return HaFenceDecision{}, nil, err
		}
		decision.Epoch = m.epoch
		decision.EpochChanged = true
		events = append(events, HaFencingAuditEvent{
			Type: "promoted", At: now, NodeID: assessment.EffectiveAuthorityNodeID, Epoch: m.epoch,
		})
	}
	m.wasPromoted = assessment.Promoted

	// Partition window tracking for the heal conflict report.
	if cfg.Enabled && len(in.Topology.Nodes) >= 2 && liveDeclared < len(in.Topology.Nodes) {
		if m.openPartition == nil {
			var liveIDs, unreachable []string
			for _, n := range in.Topology.Nodes {
				if liveSet[n.ID] {
					liveIDs = append(liveIDs, n.ID)
				} else {
					unreachable = append(unreachable, n.ID)
				}
			}
			m.openPartition = &HaPartitionWindow{
				StartedAt: now, LiveNodeIDs: liveIDs, UnreachableIDs: unreachable,
			}
		}
		if assessment.Fenced {
			m.openPartition.FencedDuring = true
		}
		if assessment.Promoted {
			m.openPartition.PromotedDuring = true
		}
	} else if m.openPartition != nil {
		m.openPartition.EndedAt = now
		m.lastPartition = m.openPartition
		m.openPartition = nil
	}
	decision.PartitionOpen = m.openPartition != nil

	// Break-glass: local writes allowed while fenced, authority
	// unchanged cluster-wide; the window is the only override.
	decision.BreakGlassActive = m.breakGlassUntil != nil && now.Before(*m.breakGlassUntil)
	if decision.BreakGlassActive {
		expires := *m.breakGlassUntil
		decision.BreakGlassExpiresAt = &expires
	}
	decision.WritesAllowed = !decision.Fenced && decision.EffectiveAuthorityNodeID != ""
	decision.LocalWritesAllowed = decision.WritesAllowed &&
		decision.EffectiveAuthorityNodeID == decision.LocalNodeID
	if decision.Fenced && decision.BreakGlassActive {
		decision.Reason = HaFenceReasonBreakGlass
		decision.LocalWritesAllowed = true
	}

	if decision.Fenced && !m.wasFenced {
		events = append(events, HaFencingAuditEvent{
			Type: "fenced", At: now, NodeID: decision.LocalNodeID,
			Reason: string(assessment.Reason), Epoch: m.epoch,
		})
	}
	if !decision.Fenced && m.wasFenced && cfg.Enabled {
		events = append(events, HaFencingAuditEvent{
			Type: "unfenced", At: now, NodeID: decision.LocalNodeID, Epoch: m.epoch,
		})
	}
	m.wasFenced = decision.Fenced
	if decision.EffectiveAuthorityNodeID != "" {
		m.incumbent = decision.EffectiveAuthorityNodeID
	}
	m.lastDecision = &decision
	return decision, events, nil
}

// StartBreakGlass opens the 30-minute local write window (F9).
// The typed-confirmation check is the daemon route's job (slice
// 3); here the window only opens while the last decision was
// fenced, with a named actor and reason for the audit event.
func (m *HaFencingMachine) StartBreakGlass(now time.Time, actor, reason string) (HaFencingAuditEvent, error) {
	actor = strings.TrimSpace(actor)
	reason = strings.TrimSpace(reason)
	if actor == "" || reason == "" {
		return HaFencingAuditEvent{}, fmt.Errorf("break-glass requires a named actor and reason for the audit record")
	}
	if m.lastDecision == nil || !m.lastDecision.Fenced {
		return HaFencingAuditEvent{}, fmt.Errorf("break-glass is only available while writes are fenced")
	}
	if m.breakGlassUntil != nil && now.Before(*m.breakGlassUntil) {
		return HaFencingAuditEvent{}, fmt.Errorf("break-glass window already active until %s", m.breakGlassUntil.Format(time.RFC3339))
	}
	expires := now.Add(HaBreakGlassDuration)
	m.breakGlassUntil = &expires
	m.breakGlassActor = actor
	return HaFencingAuditEvent{
		Type: "break-glass-started", At: now, NodeID: m.lastDecision.LocalNodeID,
		Actor: actor, Reason: reason, Epoch: m.epoch, ExpiresAt: &expires,
	}, nil
}

// EndBreakGlass closes an active window early.
func (m *HaFencingMachine) EndBreakGlass(now time.Time, actor string) (HaFencingAuditEvent, error) {
	if m.breakGlassUntil == nil || !now.Before(*m.breakGlassUntil) {
		return HaFencingAuditEvent{}, fmt.Errorf("no active break-glass window")
	}
	m.breakGlassUntil = nil
	m.breakGlassActor = ""
	nodeID := ""
	if m.lastDecision != nil {
		nodeID = m.lastDecision.LocalNodeID
	}
	return HaFencingAuditEvent{
		Type: "break-glass-ended", At: now, NodeID: nodeID,
		Actor: strings.TrimSpace(actor), Epoch: m.epoch,
	}, nil
}

// AcceptSyncSource is the F5 epoch guard over the last decision:
// sync is accepted only from the effective authority at an epoch
// no older than the current one. Flag-off accepts (today's
// behavior); fenced (no authority) rejects everything.
func (m *HaFencingMachine) AcceptSyncSource(epoch uint64, sourceNodeID string) error {
	if m.lastDecision == nil {
		return fmt.Errorf("ha fencing: no fencing decision yet; sync source %q rejected fail-closed", sourceNodeID)
	}
	return HaAcceptSyncSource(m.lastDecision.FencingEnabled, m.epoch,
		m.lastDecision.EffectiveAuthorityNodeID, epoch, sourceNodeID)
}

// HaAcceptSyncSource is the pure form of the epoch guard.
func HaAcceptSyncSource(fencingEnabled bool, currentEpoch uint64, effectiveAuthorityNodeID string, epoch uint64, sourceNodeID string) error {
	if !fencingEnabled {
		return nil
	}
	if epoch < currentEpoch {
		return fmt.Errorf("ha fencing: stale sync source %q at epoch %d, current epoch is %d", sourceNodeID, epoch, currentEpoch)
	}
	if effectiveAuthorityNodeID == "" {
		return fmt.Errorf("ha fencing: writes are fenced with no effective authority; sync source %q rejected", sourceNodeID)
	}
	if sourceNodeID != effectiveAuthorityNodeID {
		return fmt.Errorf("ha fencing: sync source %q is not the effective authority %q", sourceNodeID, effectiveAuthorityNodeID)
	}
	return nil
}

// HaFencingEpochStore persists the epoch generation under the
// state dir so a restart cannot resurrect a stale epoch. Writes
// are atomic (temp+rename) at mode 0600 via writeFileAtomicMode.
type HaFencingEpochStore struct {
	Path string
}

type haFencingEpochFile struct {
	Epoch     uint64    `json:"epoch"`
	UpdatedAt time.Time `json:"updatedAt"`
}

func (s *HaFencingEpochStore) path() string {
	if s == nil || strings.TrimSpace(s.Path) == "" {
		return DefaultHaFencingEpochPath
	}
	return s.Path
}

// Load returns the persisted epoch; a missing file is epoch 0, a
// corrupt file is an error (fail closed, never silently reset).
func (s *HaFencingEpochStore) Load() (uint64, error) {
	data, err := os.ReadFile(s.path())
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var f haFencingEpochFile
	if err := json.Unmarshal(data, &f); err != nil {
		return 0, fmt.Errorf("ha fencing epoch file %s corrupt: %w", s.path(), err)
	}
	return f.Epoch, nil
}

// Save atomically persists the epoch.
func (s *HaFencingEpochStore) Save(epoch uint64, now time.Time) error {
	data, err := json.Marshal(haFencingEpochFile{Epoch: epoch, UpdatedAt: now.UTC()})
	if err != nil {
		return err
	}
	return writeFileAtomicMode(s.path(), append(data, '\n'), haFencingEpochFileMode)
}

// HaDirectoryEntrySnapshot is one directory entry as seen by one
// side at heal time. GAP (slice 3): the engine today reads only
// contextCSN (directory.go GetStatus); enumerating per-entry
// modifyTimestamp/entryCSN snapshots from local + peer slapd is
// live-cluster wiring, so detection runs over provided snapshots.
type HaDirectoryEntrySnapshot struct {
	DN              string    `json:"dn"`
	EntryUUID       string    `json:"entryUuid,omitempty"`
	ModifyTimestamp time.Time `json:"modifyTimestamp"`
	CSN             string    `json:"csn,omitempty"`
	Deleted         bool      `json:"deleted,omitempty"`
}

// HaConflictEntry is one entry modified on both sides during the
// partition window (F3). Winner is the CSN-LWW outcome syncrepl
// will apply: later modifyTimestamp, CSN string as tiebreak.
type HaConflictEntry struct {
	DN              string    `json:"dn"`
	EntryUUID       string    `json:"entryUuid,omitempty"`
	LocalModifiedAt time.Time `json:"localModifiedAt"`
	PeerModifiedAt  time.Time `json:"peerModifiedAt"`
	LocalDeleted    bool      `json:"localDeleted,omitempty"`
	PeerDeleted     bool      `json:"peerDeleted,omitempty"`
	Winner          string    `json:"winner"` // "local" or "peer"
}

// HaConflictReport is the heal report for one partition window.
type HaConflictReport struct {
	Window            HaPartitionWindow `json:"window"`
	GeneratedAt       time.Time         `json:"generatedAt"`
	Entries           []HaConflictEntry `json:"entries"`
	BothModifiedCount int               `json:"bothModifiedCount"`
	DeletionCount     int               `json:"deletionCount"`
}

// DetectHaConflicts finds entries modified on both sides inside
// the partition window. Entries created on one side only (absent
// on the other, no tombstone) propagate cleanly and are not
// conflicts; a tombstone on one side against an in-window
// modification on the other is a flagged deletion conflict.
func DetectHaConflicts(window HaPartitionWindow, local, peer []HaDirectoryEntrySnapshot, generatedAt time.Time) HaConflictReport {
	end := window.EndedAt
	if end.IsZero() {
		end = generatedAt
	}
	inWindow := func(t time.Time) bool {
		return !t.IsZero() && !t.Before(window.StartedAt) && !t.After(end)
	}
	key := func(e HaDirectoryEntrySnapshot) string {
		if e.EntryUUID != "" {
			return "uuid:" + e.EntryUUID
		}
		return "dn:" + strings.ToLower(strings.TrimSpace(e.DN))
	}
	localByKey := make(map[string]HaDirectoryEntrySnapshot, len(local))
	for _, e := range local {
		localByKey[key(e)] = e
	}
	report := HaConflictReport{Window: window, GeneratedAt: generatedAt, Entries: []HaConflictEntry{}}
	for _, p := range peer {
		l, ok := localByKey[key(p)]
		if !ok {
			continue
		}
		if !inWindow(l.ModifyTimestamp) || !inWindow(p.ModifyTimestamp) {
			continue
		}
		winner := "local"
		if p.ModifyTimestamp.After(l.ModifyTimestamp) ||
			(p.ModifyTimestamp.Equal(l.ModifyTimestamp) && p.CSN > l.CSN) {
			winner = "peer"
		}
		dn := l.DN
		if dn == "" {
			dn = p.DN
		}
		entry := HaConflictEntry{
			DN: dn, EntryUUID: l.EntryUUID,
			LocalModifiedAt: l.ModifyTimestamp, PeerModifiedAt: p.ModifyTimestamp,
			LocalDeleted: l.Deleted, PeerDeleted: p.Deleted, Winner: winner,
		}
		if entry.EntryUUID == "" {
			entry.EntryUUID = p.EntryUUID
		}
		report.Entries = append(report.Entries, entry)
		if l.Deleted || p.Deleted {
			report.DeletionCount++
		}
	}
	sort.Slice(report.Entries, func(i, j int) bool { return report.Entries[i].DN < report.Entries[j].DN })
	report.BothModifiedCount = len(report.Entries)
	return report
}

// HaConflictSummary is the status-sized digest of a report.
type HaConflictSummary struct {
	WindowStartedAt   time.Time `json:"windowStartedAt"`
	WindowEndedAt     time.Time `json:"windowEndedAt,omitempty"`
	BothModifiedCount int       `json:"bothModifiedCount"`
	DeletionCount     int       `json:"deletionCount"`
	GeneratedAt       time.Time `json:"generatedAt"`
}

// HaFencingStatus is the additive agent-API status (slice 3
// attaches it to the sync-trust status).
type HaFencingStatus struct {
	FencingEnabled           bool          `json:"fencingEnabled"`
	Fenced                   bool          `json:"fenced"`
	Reason                   HaFenceReason `json:"reason"`
	WritesAllowed            bool          `json:"writesAllowed"`
	LocalWritesAllowed       bool          `json:"localWritesAllowed"`
	LiveNodeCount            int           `json:"liveNodeCount"`
	DeclaredNodeCount        int           `json:"declaredNodeCount"`
	QuorumSize               int           `json:"quorumSize"`
	QuorumMet                bool          `json:"quorumMet"`
	Promoted                 bool          `json:"promoted"`
	EffectiveAuthorityNodeID string        `json:"effectiveAuthorityNodeId,omitempty"`
	DeclaredAuthorityNodeID  string        `json:"declaredAuthorityNodeId,omitempty"`
	Epoch                    uint64        `json:"epoch"`
	FailbackPending          bool          `json:"failbackPending,omitempty"`
	BreakGlassActive         bool          `json:"breakGlassActive,omitempty"`
	BreakGlassExpiresAt      *time.Time    `json:"breakGlassExpiresAt,omitempty"`
	PartitionOpen            bool          `json:"partitionOpen,omitempty"`
	// Partition is the open partition window, else the most
	// recently closed one (slice 4 console surface).
	Partition    *HaPartitionWindow `json:"partition,omitempty"`
	LastConflict *HaConflictSummary `json:"lastConflict,omitempty"`
	// LastConflictReport is the full heal report behind
	// LastConflict, entries included (slice 4 console surface).
	LastConflictReport *HaConflictReport `json:"lastConflictReport,omitempty"`
	// DirectoryNote flags a backend without a directory-layer
	// read-only toggle (FreeIPA/389 spike-gated, F6); set by the
	// daemon, empty for OpenLDAP.
	DirectoryNote string `json:"directoryNote,omitempty"`
}

// Status renders the last decision for the agent API; before the
// first tick it reports the epoch with reason disabled.
func (m *HaFencingMachine) Status() HaFencingStatus {
	st := HaFencingStatus{Reason: HaFenceReasonDisabled, Epoch: m.epoch}
	if m.lastDecision != nil {
		d := m.lastDecision
		st = HaFencingStatus{
			FencingEnabled:           d.FencingEnabled,
			Fenced:                   d.Fenced,
			Reason:                   d.Reason,
			WritesAllowed:            d.WritesAllowed,
			LocalWritesAllowed:       d.LocalWritesAllowed,
			LiveNodeCount:            d.LiveNodeCount,
			DeclaredNodeCount:        d.DeclaredNodeCount,
			QuorumSize:               d.QuorumSize,
			QuorumMet:                d.QuorumMet,
			Promoted:                 d.Promoted,
			EffectiveAuthorityNodeID: d.EffectiveAuthorityNodeID,
			DeclaredAuthorityNodeID:  d.DeclaredAuthorityNodeID,
			Epoch:                    d.Epoch,
			FailbackPending:          d.FailbackPending,
			BreakGlassActive:         d.BreakGlassActive,
			BreakGlassExpiresAt:      d.BreakGlassExpiresAt,
			PartitionOpen:            d.PartitionOpen,
		}
	}
	if m.openPartition != nil {
		cp := *m.openPartition
		st.Partition = &cp
	} else if m.lastPartition != nil {
		cp := *m.lastPartition
		st.Partition = &cp
	}
	if m.lastConflict != nil {
		report := *m.lastConflict
		report.Entries = append([]HaConflictEntry(nil), m.lastConflict.Entries...)
		st.LastConflictReport = &report
		st.LastConflict = &HaConflictSummary{
			WindowStartedAt:   m.lastConflict.Window.StartedAt,
			WindowEndedAt:     m.lastConflict.Window.EndedAt,
			BothModifiedCount: m.lastConflict.BothModifiedCount,
			DeletionCount:     m.lastConflict.DeletionCount,
			GeneratedAt:       m.lastConflict.GeneratedAt,
		}
	}
	return st
}
