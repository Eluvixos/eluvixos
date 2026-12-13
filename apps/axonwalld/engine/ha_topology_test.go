package engine

import (
	"strings"
	"testing"
)

// N-node daemon generalization (4.13): topology resolution must
// agree with the TS model (topology.ts) on quorum math, degraded
// labelling, and primary-peer derivation. Legacy pair shapes are
// untouched.

var haNodes3 = []HaNodeConfig{
	{ID: "node-a", Address: "10.0.0.1", Role: "master", VrrpPriority: 150},
	{ID: "node-b", Address: "10.0.0.2", Role: "backup", VrrpPriority: 120},
	{ID: "node-c", Address: "10.0.0.3", Role: "backup", VrrpPriority: 110},
}

func TestResolveHaTopologyThreeNode(t *testing.T) {
	for _, tc := range []struct {
		nodeID     string
		wantRole   string
		wantPeer   string
		wantServer int
		wantPeers  []string
	}{
		{"node-a", "master", "10.0.0.2", 1, []string{"10.0.0.2", "10.0.0.3"}},
		{"node-b", "backup", "10.0.0.1", 2, []string{"10.0.0.1", "10.0.0.3"}},
		{"node-c", "backup", "10.0.0.1", 3, []string{"10.0.0.1", "10.0.0.2"}},
	} {
		topo, err := ResolveHaTopology(true, tc.nodeID, haNodes3, "", "")
		if err != nil {
			t.Fatalf("%s: %v", tc.nodeID, err)
		}
		if !topo.Declared || topo.Local.Role != tc.wantRole || topo.PrimaryPeer != tc.wantPeer || topo.ServerID != tc.wantServer {
			t.Errorf("%s: got declared=%v role=%s peer=%s serverID=%d, want %s/%s/%d",
				tc.nodeID, topo.Declared, topo.Local.Role, topo.PrimaryPeer, topo.ServerID,
				tc.wantRole, tc.wantPeer, tc.wantServer)
		}
		if got := topo.PeerAddresses(); strings.Join(got, ",") != strings.Join(tc.wantPeers, ",") {
			t.Errorf("%s: peers %v, want %v", tc.nodeID, got, tc.wantPeers)
		}
		a := topo.Assessment
		if a.NodeCount != 3 || a.QuorumSize != 2 || a.FaultTolerance != 1 || a.Degraded || a.Label != "ha-3-node" {
			t.Errorf("%s: assessment %+v, want 3-node quorum 2 fault 1 ha-3-node", tc.nodeID, a)
		}
		if !strings.Contains(strings.Join(a.Warnings, " "), "spike-gated") {
			t.Errorf("%s: warnings %v must flag the pair-shaped remainder", tc.nodeID, a.Warnings)
		}
	}
}

func TestResolveHaTopologyDegradedTwoNode(t *testing.T) {
	// Declaration order reversed: pair serverIDs stay legacy 1/2.
	nodes := []HaNodeConfig{haNodes3[1], haNodes3[0]}
	topo, err := ResolveHaTopology(true, "node-b", nodes, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if topo.ServerID != 2 || topo.PrimaryPeer != "10.0.0.1" {
		t.Errorf("backup: serverID=%d peer=%s, want 2/10.0.0.1", topo.ServerID, topo.PrimaryPeer)
	}
	if !topo.Assessment.Degraded || topo.Assessment.Label != "degraded-2-node" {
		t.Errorf("assessment %+v, want degraded-2-node (warn, do not block)", topo.Assessment)
	}
	if !strings.Contains(strings.Join(topo.Assessment.Warnings, " "), "loses quorum") {
		t.Errorf("warnings %v must name the quorum loss", topo.Assessment.Warnings)
	}
	master, err := ResolveHaTopology(true, "node-a", nodes, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if master.ServerID != 1 || master.PrimaryPeer != "10.0.0.2" {
		t.Errorf("master: serverID=%d peer=%s, want 1/10.0.0.2", master.ServerID, master.PrimaryPeer)
	}
}

func TestResolveHaTopologyLegacyPair(t *testing.T) {
	topo, err := ResolveHaTopology(true, "", nil, "10.0.0.2", "")
	if err != nil {
		t.Fatal(err)
	}
	if topo.Declared {
		t.Fatal("legacy pair must not resolve as declared")
	}
	if topo.Assessment.NodeCount != 2 || !topo.Assessment.Degraded {
		t.Errorf("legacy pair assessment %+v, want degraded 2-node", topo.Assessment)
	}
	off, err := ResolveHaTopology(false, "", nil, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if off.Assessment.NodeCount != 0 || off.Assessment.Label != "single-node" {
		t.Errorf("disabled assessment %+v", off.Assessment)
	}
}

func TestResolveHaTopologyExplicitPeerHonoured(t *testing.T) {
	topo, err := ResolveHaTopology(true, "node-a", haNodes3, "10.0.0.3", "")
	if err != nil {
		t.Fatal(err)
	}
	if topo.PrimaryPeer != "10.0.0.3" {
		t.Errorf("primary peer %s, want explicit 10.0.0.3", topo.PrimaryPeer)
	}
}

func TestResolveHaTopologyInvalidFailsClosed(t *testing.T) {
	dup := []HaNodeConfig{haNodes3[0], {ID: "node-a", Address: "10.0.0.9", Role: "backup", VrrpPriority: 90}}
	dupAddr := []HaNodeConfig{haNodes3[0], {ID: "node-b", Address: "10.0.0.1", Role: "backup", VrrpPriority: 90}}
	dupPrio := []HaNodeConfig{haNodes3[0], {ID: "node-b", Address: "10.0.0.2", Role: "backup", VrrpPriority: 150}}
	twoMasters := []HaNodeConfig{haNodes3[0], {ID: "node-b", Address: "10.0.0.2", Role: "master", VrrpPriority: 90}}
	noMaster := []HaNodeConfig{haNodes3[1], haNodes3[2]}
	for _, tc := range []struct {
		name    string
		nodeID  string
		nodes   []HaNodeConfig
		peer    string
		wantErr string
	}{
		{"nodeId without nodes", "node-a", nil, "", "ha.nodes is empty"},
		{"nodes without nodeId", "", haNodes3, "", "ha.nodeId is unset"},
		{"unknown nodeId", "node-z", haNodes3, "", "not one of ha.nodes"},
		{"single node", "node-a", haNodes3[:1], "", "single node"},
		{"duplicate id", "node-a", dup, "", "duplicate ha node id"},
		{"duplicate address", "node-a", dupAddr, "", "duplicate ha node address"},
		{"duplicate priority", "node-a", dupPrio, "", "duplicate ha vrrpPriority"},
		{"two masters", "node-a", twoMasters, "", "exactly one master"},
		{"no master", "node-b", noMaster, "", "exactly one master"},
		{"peer outside topology", "node-a", haNodes3, "10.0.0.9", "must be one of ha.nodes addresses"},
		{"peer is self", "node-a", haNodes3, "10.0.0.1", "own address"},
		{"non-IP address", "node-a", []HaNodeConfig{{ID: "node-a", Address: "fw-a.lan", Role: "master", VrrpPriority: 150}, haNodes3[1]}, "", "must be an IP address"},
		{"bad role", "node-a", []HaNodeConfig{{ID: "node-a", Address: "10.0.0.1", Role: "witness", VrrpPriority: 150}, haNodes3[1]}, "", "must be master or backup"},
	} {
		_, err := ResolveHaTopology(true, tc.nodeID, tc.nodes, tc.peer, "")
		if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%s: err %v, want containing %q", tc.name, err, tc.wantErr)
		}
	}
}

func TestChronyHaPeerConf(t *testing.T) {
	legacy := ChronyHaPeerConf([]string{"10.0.0.2"})
	want := "# Managed by Axonwall HA Engine\npeer 10.0.0.2 iburst\nallow 10.0.0.2\n"
	if legacy != want {
		t.Errorf("legacy chrony conf %q, want byte-identical %q", legacy, want)
	}
	multi := ChronyHaPeerConf([]string{"10.0.0.2", "10.0.0.3"})
	for _, wantLine := range []string{"peer 10.0.0.2 iburst", "allow 10.0.0.2", "peer 10.0.0.3 iburst", "allow 10.0.0.3"} {
		if !strings.Contains(multi, wantLine) {
			t.Errorf("multi chrony conf missing %q:\n%s", wantLine, multi)
		}
	}
}

func TestBuildSyncreplValuesMultiProvider(t *testing.T) {
	single := buildSyncreplValues([]string{"ldaps://10.0.0.2:636"}, "dc=example,dc=com", "secret")
	if len(single) != 1 || !strings.HasPrefix(single[0], "{0}rid=001 provider=ldaps://10.0.0.2:636") {
		t.Fatalf("single syncrepl value %v, want legacy {0}rid=001 stanza", single)
	}
	multi := buildSyncreplValues(
		[]string{"ldaps://10.0.0.1:636", "ldaps://10.0.0.2:636"},
		"dc=example,dc=com", "secret")
	if len(multi) != 2 ||
		!strings.HasPrefix(multi[0], "{0}rid=001 provider=ldaps://10.0.0.1:636") ||
		!strings.HasPrefix(multi[1], "{1}rid=002 provider=ldaps://10.0.0.2:636") {
		t.Fatalf("multi syncrepl values %v, want rid 001/002 per provider", multi)
	}
	ldif := buildSyncreplMdbLDIF(multi)
	if strings.Count(ldif, "olcSyncrepl:") != 2 || !strings.Contains(ldif, "olcMultiProvider: TRUE") {
		t.Errorf("mdb LDIF must carry both stanzas:\n%s", ldif)
	}
	legacyLDIF := buildSyncreplMdbLDIF(single)
	want := "dn: olcDatabase={1}mdb,cn=config\nchangetype: modify\nreplace: olcSyncrepl\nolcSyncrepl: " +
		single[0] + "\n-\nreplace: olcMultiProvider\nolcMultiProvider: TRUE\n"
	if legacyLDIF != want {
		t.Errorf("legacy mdb LDIF %q, want byte-identical %q", legacyLDIF, want)
	}
}

func TestHaServerIDForNode(t *testing.T) {
	for id, want := range map[string]int{"node-a": 1, "node-b": 2, "node-c": 3} {
		got, ok := HaServerIDForNode(haNodes3, id)
		if !ok || got != want {
			t.Errorf("%s: serverID %d ok=%v, want %d", id, got, ok, want)
		}
	}
	if _, ok := HaServerIDForNode(haNodes3, "node-z"); ok {
		t.Error("unknown node must not resolve a serverID")
	}
}
