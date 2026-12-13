package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/axonwall/axonwall/apps/axonwalld/engine"
)

// N-node daemon generalization (4.13): the daemon must consume the
// declared topology instead of dropping ha.nodes on the floor.

var daemonNodes3 = []engine.HaNodeConfig{
	{ID: "node-a", Address: "10.0.0.1", Role: "master", VrrpPriority: 150},
	{ID: "node-b", Address: "10.0.0.2", Role: "backup", VrrpPriority: 120},
	{ID: "node-c", Address: "10.0.0.3", Role: "backup", VrrpPriority: 110},
}

func TestGenerateKeepalivedNNodeUnicastAndPriorityOrder(t *testing.T) {
	origPath := keepalivedConfPath
	defer func() { keepalivedConfPath = origPath }()
	confPath := filepath.Join(t.TempDir(), "keepalived.conf")
	keepalivedConfPath = confPath

	e := NewHAEngine(nil)
	// Third node: instance priority 110 must survive (legacy pair
	// cap forced every backup to 50, destroying failover order).
	cfg := HAConfig{
		Enabled:       true,
		NodeId:        "node-c",
		Nodes:         daemonNodes3,
		SyncInterface: "lo",
		VRRPInstances: []VRRPInstanceConfig{
			{Name: "VI_1", Vrid: 51, Interface: "lo", Priority: 110, VirtualIps: []string{"10.0.0.254/24"}},
		},
	}
	if err := e.generateKeepalived(cfg); err != nil {
		t.Fatalf("generateKeepalived: %v", err)
	}
	data, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatal(err)
	}
	conf := string(data)
	for _, want := range []string{
		"state BACKUP",
		"priority 110",
		"unicast_src_ip 10.0.0.3",
		"unicast_peer {",
		"        10.0.0.1\n",
		"        10.0.0.2\n",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("keepalived.conf missing %q:\n%s", want, conf)
		}
	}
	if strings.Contains(conf, "        10.0.0.3\n") {
		t.Errorf("unicast_peer must exclude self:\n%s", conf)
	}
}

func TestGenerateKeepalivedLegacyPairUnchanged(t *testing.T) {
	origPath := keepalivedConfPath
	defer func() { keepalivedConfPath = origPath }()
	confPath := filepath.Join(t.TempDir(), "keepalived.conf")
	keepalivedConfPath = confPath

	e := NewHAEngine(nil)
	cfg := HAConfig{
		Enabled:       true,
		Role:          "backup",
		PeerIp:        "10.0.0.1",
		SyncInterface: "lo",
		VRRPInstances: []VRRPInstanceConfig{
			{Name: "VI_1", Vrid: 51, Interface: "lo", Priority: 100, VirtualIps: []string{"10.0.0.254/24"}},
		},
	}
	if err := e.generateKeepalived(cfg); err != nil {
		t.Fatalf("generateKeepalived: %v", err)
	}
	data, _ := os.ReadFile(confPath)
	conf := string(data)
	if strings.Contains(conf, "unicast_peer") {
		t.Errorf("legacy pair must keep multicast output:\n%s", conf)
	}
	if !strings.Contains(conf, "priority 50") {
		t.Errorf("legacy backup priority cap must remain:\n%s", conf)
	}
}

func TestHAApplyDeclaredTopologyDerivesPeerAndServerID(t *testing.T) {
	dir := t.TempDir()
	origK, origC := keepalivedConfPath, conntrackdConfPath
	origEnsureNodes, origSyncreplPeers, origLdapGate := haEnsurePKICertsForNodesFn, haConfigureSyncreplPeersFn, haIsLDAPConfiguredForSyncFn
	keepalivedConfPath = filepath.Join(dir, "keepalived.conf")
	conntrackdConfPath = filepath.Join(dir, "conntrackd.conf")
	t.Cleanup(func() {
		keepalivedConfPath, conntrackdConfPath = origK, origC
		haEnsurePKICertsForNodesFn, haConfigureSyncreplPeersFn, haIsLDAPConfiguredForSyncFn = origEnsureNodes, origSyncreplPeers, origLdapGate
	})
	if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))

	var sanIPs []string
	haEnsurePKICertsForNodesFn = func(cn string, ips []string) error {
		sanIPs = append([]string(nil), ips...)
		return nil
	}
	var syncreplServerID int
	var syncreplPeers []string
	haConfigureSyncreplPeersFn = func(serverID int, peerIPs []string, baseDN string) error {
		syncreplServerID = serverID
		syncreplPeers = append([]string(nil), peerIPs...)
		return nil
	}
	haIsLDAPConfiguredForSyncFn = func(e *HAEngine) bool { return true }

	e := NewHAEngine(nil)

	// Master node, no legacy peer fields at all: peer, role, and
	// serverID must derive from the declaration alone.
	cfg := HAConfig{
		Enabled:       true,
		NodeId:        "node-a",
		Nodes:         daemonNodes3,
		SyncInterface: "lo",
		VRRPInstances: []VRRPInstanceConfig{
			{Name: "VI_1", Vrid: 51, Interface: "lo", Priority: 150, VirtualIps: []string{"10.0.0.254/24"}},
		},
	}
	if err := e.Apply(cfg); err != nil {
		t.Fatalf("Apply declared topology: %v", err)
	}
	if e.config.PeerIp != "10.0.0.2" {
		t.Errorf("derived primary peer %q, want highest-priority backup 10.0.0.2", e.config.PeerIp)
	}
	if e.config.Role != "master" {
		t.Errorf("derived role %q, want master", e.config.Role)
	}
	if syncreplServerID != 1 || strings.Join(syncreplPeers, ",") != "10.0.0.2,10.0.0.3" {
		t.Errorf("syncrepl serverID=%d peers=%v, want 1/[10.0.0.2 10.0.0.3]", syncreplServerID, syncreplPeers)
	}
	for _, want := range []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"} {
		found := false
		for _, ip := range sanIPs {
			if ip == want {
				found = true
			}
		}
		if !found {
			t.Errorf("PKI SAN IPs %v missing %s", sanIPs, want)
		}
	}
	st := e.SyncTrustStatus()
	if st.Topology == nil || st.Topology.Label != "ha-3-node" || st.Topology.ServerID != 1 || st.Topology.QuorumSize != 2 {
		t.Errorf("sync-trust topology %+v, want ha-3-node serverID 1 quorum 2", st.Topology)
	}
}

func TestHAApplyInvalidTopologyFailsClosed(t *testing.T) {
	e := NewHAEngine(nil)
	cfg := HAConfig{
		Enabled:       true,
		NodeId:        "node-z",
		Nodes:         daemonNodes3,
		SyncInterface: "lo",
	}
	err := e.Apply(cfg)
	if err == nil || !strings.Contains(err.Error(), "not one of ha.nodes") {
		t.Fatalf("Apply with unknown nodeId: err %v, want fail-closed topology error", err)
	}
}
