package engine

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestCandidatePeersDeduplicatesAndDefaultsPort(t *testing.T) {
	cfg := SqliteSyncConfig{
		PeerAddress: "10.0.99.10",
		PeerPort:    9876,
		Peers: []SyncPeerEndpoint{
			{Address: "10.0.99.10", Port: 9876, Name: "dup"},
			{Address: "10.0.99.11", Name: "peer-2"},
			{Address: "10.0.99.12", Port: 9999, Name: "peer-3"},
		},
	}
	got := candidatePeers(cfg)
	if len(got) != 3 {
		t.Fatalf("expected 3 deduplicated peers, got %+v", got)
	}
	if got[1].Address != "10.0.99.11" || got[1].Port != 9876 {
		t.Fatalf("expected peer-2 to inherit port 9876, got %+v", got[1])
	}
	if got[2].Address != "10.0.99.12" || got[2].Port != 9999 {
		t.Fatalf("expected peer-3 port 9999, got %+v", got[2])
	}
}

func TestMergePeerReplicaPreservesHostDutiesPluginsAndSites(t *testing.T) {
	localJSON := []byte(`{
  "system": {"hostname": "ichabod-master", "domain": "axonwall.internal"},
  "interfaces": [
    {"name": "wan", "device": "eth1", "ipv4Address": "10.20.0.10/24", "gateway": "10.20.0.1"}
  ],
  "ha": {
    "enabled": true,
    "role": "backup",
    "nodeRole": "backup",
    "site": "oltorf",
    "maintenanceMode": true,
    "peerIp": "10.0.99.202",
    "peerAddress": "10.0.99.202",
    "syncInterface": "eth2",
    "syncSections": {"interfaces": false, "firewall": true, "dns": false},
    "sqliteSync": {
      "enabled": true,
      "nodeRole": "backup",
      "peerAddress": "10.0.99.202",
      "peerPort": 9876,
      "peers": [{"name": "saxon", "address": "10.0.99.203"}],
      "liveApply": true
    },
    "vrrpInstances": [
      {"name": "VI_KAUS_PUB", "vrid": 51, "interface": "eth1", "priority": 80, "nopreempt": true, "virtualIps": ["148.135.193.200/32"], "site": "kaus"}
    ]
  },
  "virt": {"vms": [{"vmid": 100, "name": "local-edge"}]},
  "hostedEdge": {"enabled": true, "vmid": 100},
  "nas": {"pools": [{"name": "local-pool"}]},
  "k3s": {"enabled": true, "role": "server"},
  "ups": {"enabled": true},
  "firewall": {"rules": ["local-old"]},
  "dns": {"forwarders": ["10.20.0.53"]},
  "aliases": [{"name": "trusted", "entries": ["10.0.0.1"]}],
  "plugins": [
    {"id": "core-k3s", "enabled": true},
    {"id": "headscale", "enabled": false}
  ]
}`)

	replicaJSON := []byte(`{
  "system": {"hostname": "klaxon", "domain": "axonwall.internal", "webGuiPort": 2966},
  "interfaces": [
    {"name": "wan", "device": "eth1", "ipv4Address": "148.135.193.202/27", "gateway": "148.135.193.193"}
  ],
  "ha": {
    "enabled": true,
    "role": "master",
    "nodeRole": "master",
    "site": "kaus",
    "peerIp": "10.0.99.203",
    "peerAddress": "10.0.99.203",
    "syncInterface": "eth9",
    "syncSections": {"interfaces": false, "firewall": true, "dns": false},
    "sqliteSync": {
      "enabled": true,
      "nodeRole": "master",
      "peerAddress": "10.0.99.203",
      "peers": [{"name": "klaxon-only", "address": "10.0.99.202"}]
    },
    "vrrpInstances": [
      {"name": "VI_KAUS_PUB", "vrid": 51, "interface": "eth9", "priority": 200, "nopreempt": false, "virtualIps": ["148.135.193.200/32"], "site": "kaus"}
    ]
  },
  "virt": {"vms": [{"vmid": 999, "name": "klaxon-vm"}]},
  "nas": {"pools": [{"name": "klaxon-pool"}]},
  "k3s": {"enabled": false},
  "firewall": {"rules": ["cluster-fw-rule"]},
  "dns": {"forwarders": ["1.1.1.1"]},
  "aliases": [{"name": "admin_nets", "entries": ["100.64.0.0/10"]}],
  "plugins": [
    {"id": "core-k3s", "enabled": false},
    {"id": "headscale", "enabled": true}
  ]
}`)

	mergedBytes, err := mergePeerReplicaPreservingLocalIdentity(localJSON, replicaJSON)
	if err != nil {
		t.Fatalf("merge failed: %v", err)
	}
	var merged map[string]any
	if err := json.Unmarshal(mergedBytes, &merged); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}

	// Host-scoped sections must stay local.
	virt := merged["virt"].(map[string]any)
	if virt["vms"].([]any)[0].(map[string]any)["name"] != "local-edge" {
		t.Fatalf("expected local virt section preserved, got %v", virt)
	}
	if _, ok := merged["hostedEdge"]; !ok {
		t.Fatalf("expected hostedEdge preserved")
	}
	if merged["nas"].(map[string]any)["pools"].([]any)[0].(map[string]any)["name"] != "local-pool" {
		t.Fatalf("expected local nas section preserved")
	}
	// Disabled syncSection (dns: false) must stay local.
	if merged["dns"].(map[string]any)["forwarders"].([]any)[0] != "10.20.0.53" {
		t.Fatalf("expected dns stayed local because syncSections.dns=false")
	}
	// interfaces: false must preserve local interfaces even without adopting ipv6 etc.
	wan := merged["interfaces"].([]any)[0].(map[string]any)
	if wan["ipv4Address"] != "10.20.0.10/24" {
		t.Fatalf("expected local wan IP preserved, got %v", wan["ipv4Address"])
	}
	// Enabled cluster sections must update from master.
	if merged["firewall"].(map[string]any)["rules"].([]any)[0] != "cluster-fw-rule" {
		t.Fatalf("expected firewall updated from master")
	}
	if merged["aliases"].([]any)[0].(map[string]any)["name"] != "admin_nets" {
		t.Fatalf("expected aliases updated from master")
	}

	// HA host identity must stay local while site/VIP metadata comes from master.
	ha := merged["ha"].(map[string]any)
	if ha["site"] != "oltorf" || ha["role"] != "backup" || ha["maintenanceMode"] != true {
		t.Fatalf("expected local ha site/role/maintenance preserved, got %+v", ha)
	}
	sq := ha["sqliteSync"].(map[string]any)
	if sq["peers"].([]any)[0].(map[string]any)["name"] != "saxon" {
		t.Fatalf("expected local sqliteSync.peers preserved, got %v", sq["peers"])
	}
	vrrp := ha["vrrpInstances"].([]any)[0].(map[string]any)
	if vrrp["priority"] != float64(80) || vrrp["interface"] != "eth1" || vrrp["site"] != "kaus" {
		t.Fatalf("expected vrrp host keys preserved and cluster site kept, got %+v", vrrp)
	}

	// Host-scoped plugin core-k3s stays enabled=true; cluster plugin headscale takes master enabled=true.
	plugins := merged["plugins"].([]any)
	found := map[string]bool{}
	for _, item := range plugins {
		pm := item.(map[string]any)
		found[pm["id"].(string)] = pm["enabled"].(bool)
	}
	if !found["core-k3s"] || !found["headscale"] {
		t.Fatalf("unexpected merged plugins: %+v", found)
	}
}

func TestHandleSyncPluginsExcludesHostScopedPluginsAndSelectsMasterPeer(t *testing.T) {
	pki := makeTestPKI(t)
	withTestPKISeams(t, pki)

	tmpDir := t.TempDir()
	pm := NewPluginManager(tmpDir)

	masterSync := NewSqliteSyncManager()
	masterSync.SetPluginManager(pm)
	masterSync.cfg = SqliteSyncConfig{
		Enabled:   true,
		NodeRole:  "master",
		AuthToken: "sync-secret",
	}

	// Backup peer should NOT be chosen by pollAndSync when a master is present.
	backupServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(SyncStatusResponse{NodeRole: "backup"})
	}))
	defer backupServer.Close()

	masterServer := httptest.NewServer(masterSync.syncMux())
	defer masterServer.Close()

	backupURL, _ := url.Parse(backupServer.URL)
	masterURL, _ := url.Parse(masterServer.URL)
	masterPort, _ := strconv.Atoi(masterURL.Port())
	backupPort, _ := strconv.Atoi(backupURL.Port())

	poller := NewSqliteSyncManager()
	poller.SetPluginManager(NewPluginManager(t.TempDir()))
	poller.cfg = SqliteSyncConfig{
		Enabled:     true,
		NodeRole:    "backup",
		Transport:   "token-http",
		AuthToken:   "sync-secret",
		PeerAddress: backupURL.Hostname(),
		PeerPort:    backupPort,
		Peers: []SyncPeerEndpoint{
			{Address: masterURL.Hostname(), Port: masterPort, Name: "real-master"},
		},
	}

	stopCh := make(chan struct{})
	poller.pollAndSync(stopCh, context.Background())

	poller.mu.Lock()
	chosen := poller.roundPeer
	poller.mu.Unlock()
	if chosen != masterURL.Hostname() || poller.TrustStatus().PluginSyncAt == "" {
		// Verify /api/v1/sync/plugins response directly as well
		t.Fatalf("expected pollAndSync to select master peer and sync plugins, chosen=%q pluginSyncAt=%q", chosen, poller.TrustStatus().PluginSyncAt)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/sync/plugins", nil)
	req.Header.Set("X-Axonwall-Sync-Token", "sync-secret")
	rec := httptest.NewRecorder()
	masterSync.syncMux().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from /api/v1/sync/plugins, got %d", rec.Code)
	}
	if rec.Header().Get("X-Axonwall-Payload-Signature") == "" {
		t.Fatalf("expected signed /api/v1/sync/plugins payload")
	}
	var payload SyncPluginsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode /api/v1/sync/plugins: %v", err)
	}
	for _, p := range payload.Plugins {
		if hostScopedPlugins[p.ID] {
			t.Fatalf("host-scoped plugin %q leaked into /api/v1/sync/plugins", p.ID)
		}
	}
	if _, err := os.Stat(filepath.Join(tmpDir, "plugins.json")); err != nil && !os.IsNotExist(err) {
		t.Fatalf("unexpected state error: %v", err)
	}
}
