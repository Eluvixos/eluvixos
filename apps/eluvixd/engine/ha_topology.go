package engine

import (
	"fmt"
	"net"
	"sort"
	"strings"
)

// N-node HA topology (capability program slice 4.13), daemon mirror
// of packages/eluvixos_lib/src/compile/ha/topology.ts. The two
// implementations must agree on quorum math, degraded labelling
// (D3: 3-node definition, 2-node only as explicitly labelled
// degraded; N5: warn, do not block), and primary-peer derivation.
//
// Sound without a live cluster: validation, assessment, peer /
// role / serverID derivation. Pair-shaped remainder (flagged in
// the assessment warnings, not faked): conntrackd unicast sync,
// Kea HA beyond a primary/standby pair, and sqlite/state
// sync-source repointing after failover.

// HaNodeConfig is one declared node in ha.nodes[].
type HaNodeConfig struct {
	ID           string `json:"id"`
	Address      string `json:"address"`
	Role         string `json:"role"` // "master" or "backup" (empty = backup, schema default)
	VrrpPriority int    `json:"vrrpPriority"`
}

// HaTopologyAssessment is the quorum/degraded assessment.
type HaTopologyAssessment struct {
	NodeCount      int      `json:"nodeCount"`
	QuorumSize     int      `json:"quorumSize"`
	FaultTolerance int      `json:"faultTolerance"`
	Degraded       bool     `json:"degraded"`
	Label          string   `json:"label"`
	Warnings       []string `json:"warnings"`
}

// HaTopologyStatus is the daemon-reported topology for the agent
// API (additive field on the sync-trust status).
type HaTopologyStatus struct {
	Declared bool     `json:"declared"`
	NodeID   string   `json:"nodeId,omitempty"`
	ServerID int      `json:"serverId,omitempty"`
	Peers    []string `json:"peers,omitempty"`
	HaTopologyAssessment
}

// ResolvedHaTopology is a validated declared topology with the
// local node's derived identity. Declared=false is the legacy
// peerAddress/nodeRole pair shape, untouched.
type ResolvedHaTopology struct {
	Declared    bool
	Nodes       []HaNodeConfig // normalized (role/priority defaults applied)
	Local       HaNodeConfig
	Peers       []HaNodeConfig // declared order, local excluded
	PrimaryPeer string
	ServerID    int
	Assessment  HaTopologyAssessment
}

// PeerAddresses returns peer addresses in declared order.
func (t ResolvedHaTopology) PeerAddresses() []string {
	out := make([]string, 0, len(t.Peers))
	for _, p := range t.Peers {
		out = append(out, p.Address)
	}
	return out
}

// Status renders the topology for the agent API.
func (t ResolvedHaTopology) Status() HaTopologyStatus {
	st := HaTopologyStatus{
		Declared:             t.Declared,
		HaTopologyAssessment: t.Assessment,
	}
	if t.Declared {
		st.NodeID = t.Local.ID
		st.ServerID = t.ServerID
		st.Peers = t.PeerAddresses()
	}
	return st
}

func assessHaTopology(nodeCount int) HaTopologyAssessment {
	a := HaTopologyAssessment{NodeCount: nodeCount, Label: "single-node", Warnings: []string{}}
	if nodeCount > 0 {
		a.QuorumSize = nodeCount/2 + 1
		a.FaultTolerance = nodeCount - a.QuorumSize
	}
	switch {
	case nodeCount == 2:
		a.Degraded = true
		a.Label = "degraded-2-node"
		a.Warnings = append(a.Warnings,
			"2-node topology is degraded, not HA: 2-member etcd loses quorum on either death (D3). Labelled degraded; warn, do not block (N5).")
	case nodeCount >= 3:
		if nodeCount == 3 {
			a.Label = "ha-3-node"
		} else {
			a.Label = fmt.Sprintf("ha-%d-node", nodeCount)
		}
		if nodeCount%2 == 0 {
			a.Warnings = append(a.Warnings, fmt.Sprintf(
				"even node count %d wastes a node: quorum %d tolerates %d death(s), same as %d nodes; prefer an odd count.",
				nodeCount, a.QuorumSize, a.FaultTolerance, nodeCount-1))
		}
	}
	if nodeCount > 2 {
		a.Warnings = append(a.Warnings,
			"N-node remainder is spike-gated: conntrackd unicast sync, Kea HA, and sqlite/state sync-source repointing after failover remain pair-shaped until live-cluster proof (4.13).")
	}
	return a
}

// HaServerIDForNode derives the unique OpenLDAP olcServerID for a
// declared node: master is 1, backups are 2..N in declared order.
// The pair case keeps the legacy 1/2 assignment regardless of
// declaration order; previously every backup was serverID 2, so a
// third node collided on CSN identity and UID striping.
func HaServerIDForNode(nodes []HaNodeConfig, nodeID string) (int, bool) {
	backupIdx := 0
	for _, n := range nodes {
		role := strings.ToLower(strings.TrimSpace(n.Role))
		if role == "master" {
			if n.ID == nodeID {
				return 1, true
			}
			continue
		}
		backupIdx++
		if n.ID == nodeID {
			return backupIdx + 1, true
		}
	}
	return 0, false
}

// ResolveHaTopology validates a declared topology and derives the
// local identity. Legacy shapes (no nodes) return Declared=false
// with the pair assessment; a nodeId without nodes is fenced.
func ResolveHaTopology(enabled bool, nodeID string, nodes []HaNodeConfig, peerAddress, peerIP string) (ResolvedHaTopology, error) {
	nodeID = strings.TrimSpace(nodeID)
	if len(nodes) == 0 {
		if nodeID != "" {
			return ResolvedHaTopology{}, fmt.Errorf("ha.nodeId %q set but ha.nodes is empty: a local identity with no declared topology is a silent no-op", nodeID)
		}
		count := 0
		switch {
		case enabled && (strings.TrimSpace(peerAddress) != "" || strings.TrimSpace(peerIP) != ""):
			count = 2
		case enabled:
			count = 1
		}
		return ResolvedHaTopology{Assessment: assessHaTopology(count)}, nil
	}
	if len(nodes) == 1 {
		return ResolvedHaTopology{}, fmt.Errorf("ha.nodes declares a single node: declare at least 2 nodes or omit ha.nodes (single-node HA is not a topology)")
	}
	if len(nodes) > 7 {
		return ResolvedHaTopology{}, fmt.Errorf("ha.nodes declares %d nodes: at most 7 are supported", len(nodes))
	}
	if nodeID == "" {
		return ResolvedHaTopology{}, fmt.Errorf("ha.nodes declared but ha.nodeId is unset: the local node within the topology is unknown, so role/peer derivation cannot run")
	}

	normalized := make([]HaNodeConfig, 0, len(nodes))
	ids := make(map[string]bool, len(nodes))
	addresses := make(map[string]bool, len(nodes))
	priorities := make(map[int]bool, len(nodes))
	masters := 0
	var local *HaNodeConfig
	for _, n := range nodes {
		n.ID = strings.TrimSpace(n.ID)
		n.Address = strings.TrimSpace(n.Address)
		n.Role = strings.ToLower(strings.TrimSpace(n.Role))
		if n.Role == "" {
			n.Role = "backup"
		}
		if n.VrrpPriority == 0 {
			n.VrrpPriority = 100
		}
		if n.ID == "" || len(n.ID) > 63 {
			return ResolvedHaTopology{}, fmt.Errorf("ha node id %q is empty or longer than 63 characters", n.ID)
		}
		if ids[n.ID] {
			return ResolvedHaTopology{}, fmt.Errorf("duplicate ha node id %s", n.ID)
		}
		ids[n.ID] = true
		parsed := net.ParseIP(n.Address)
		if parsed == nil {
			return ResolvedHaTopology{}, fmt.Errorf("ha node %s address %q must be an IP address", n.ID, n.Address)
		}
		n.Address = parsed.String()
		if addresses[n.Address] {
			return ResolvedHaTopology{}, fmt.Errorf("duplicate ha node address %s", n.Address)
		}
		addresses[n.Address] = true
		if n.Role != "master" && n.Role != "backup" {
			return ResolvedHaTopology{}, fmt.Errorf("ha node %s role %q must be master or backup", n.ID, n.Role)
		}
		if n.Role == "master" {
			masters++
		}
		if n.VrrpPriority < 1 || n.VrrpPriority > 254 {
			return ResolvedHaTopology{}, fmt.Errorf("ha node %s vrrpPriority %d must be between 1 and 254", n.ID, n.VrrpPriority)
		}
		if priorities[n.VrrpPriority] {
			return ResolvedHaTopology{}, fmt.Errorf("duplicate ha vrrpPriority %d: failover order must be deterministic", n.VrrpPriority)
		}
		priorities[n.VrrpPriority] = true
		normalized = append(normalized, n)
	}
	if masters != 1 {
		return ResolvedHaTopology{}, fmt.Errorf("ha.nodes must declare exactly one master (found %d)", masters)
	}
	for i := range normalized {
		if normalized[i].ID == nodeID {
			local = &normalized[i]
		}
	}
	if local == nil {
		return ResolvedHaTopology{}, fmt.Errorf("ha.nodeId %s is not one of ha.nodes", nodeID)
	}
	for _, peer := range []struct{ field, value string }{
		{"peerAddress", peerAddress},
		{"peerIp", peerIP},
	} {
		value := strings.TrimSpace(peer.value)
		if value == "" {
			continue
		}
		if parsed := net.ParseIP(value); parsed != nil {
			value = parsed.String()
		}
		if !addresses[value] {
			return ResolvedHaTopology{}, fmt.Errorf("ha.%s %q must be one of ha.nodes addresses in a declared topology", peer.field, peer.value)
		}
		if value == local.Address {
			return ResolvedHaTopology{}, fmt.Errorf("ha.%s is the local node's own address: a node cannot be its own HA peer", peer.field)
		}
	}

	resolved := ResolvedHaTopology{
		Declared:   true,
		Nodes:      normalized,
		Local:      *local,
		Assessment: assessHaTopology(len(normalized)),
	}
	for _, n := range normalized {
		if n.ID != local.ID {
			resolved.Peers = append(resolved.Peers, n)
		}
	}
	if sid, ok := HaServerIDForNode(normalized, local.ID); ok {
		resolved.ServerID = sid
	}
	// Primary peer: explicit peer naming a declared peer wins;
	// otherwise a backup pairs with the master (its sync source)
	// and the master pairs with the highest-priority backup.
	explicit := strings.TrimSpace(peerIP)
	if explicit == "" {
		explicit = strings.TrimSpace(peerAddress)
	}
	if parsed := net.ParseIP(explicit); parsed != nil {
		explicit = parsed.String()
	}
	switch {
	case explicit != "" && explicit != local.Address && addresses[explicit]:
		resolved.PrimaryPeer = explicit
	case local.Role == "backup":
		for _, n := range normalized {
			if n.Role == "master" {
				resolved.PrimaryPeer = n.Address
			}
		}
	default:
		backups := append([]HaNodeConfig(nil), resolved.Peers...)
		sort.SliceStable(backups, func(i, j int) bool {
			return backups[i].VrrpPriority > backups[j].VrrpPriority
		})
		if len(backups) > 0 {
			resolved.PrimaryPeer = backups[0].Address
		}
	}
	return resolved, nil
}

// ChronyHaPeerConf renders chrony peering for every HA peer.
// Chrony's peer/allow model is natively multi-peer; the single
// peer output is byte-identical to the legacy pair rendering.
func ChronyHaPeerConf(peers []string) string {
	var b strings.Builder
	b.WriteString("# Managed by Axonwall HA Engine\n")
	for _, peer := range peers {
		peer = strings.TrimSpace(peer)
		if peer == "" {
			continue
		}
		fmt.Fprintf(&b, "peer %s iburst\nallow %s\n", peer, peer)
	}
	return b.String()
}
