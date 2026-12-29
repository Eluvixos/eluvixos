package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Eluvixos/eluvixos/apps/eluvixd/engine"
	pb "github.com/Eluvixos/eluvixos/apps/eluvixd/gen/agent/v1"
)

func TestGenerateKeepalivedTrackHostedEdgeIP(t *testing.T) {
	origPath := keepalivedConfPath
	origScriptPath := edgeCheckScriptPath
	defer func() {
		keepalivedConfPath = origPath
		edgeCheckScriptPath = origScriptPath
	}()

	tmpDir := t.TempDir()
	confPath := filepath.Join(tmpDir, "keepalived.conf")
	keepalivedConfPath = confPath
	edgeCheckScriptPath = filepath.Join(tmpDir, "axonwall-check-edge-down")

	e := NewHAEngine(nil)
	cfg := HAConfig{
		Enabled:       true,
		Role:          "backup",
		SyncInterface: "lo",
		Vrid:          51,
		VRRPInstances: []VRRPInstanceConfig{
			{
				Name:              "LAN_EDGE_FAILOVER",
				Vrid:              51,
				Interface:         "lo",
				Priority:          100,
				VirtualIps:        []string{"10.11.5.1/24"},
				AuthPassword:      "secret123",
				TrackHostedEdgeIP: "10.11.5.3",
			},
		},
	}

	if err := e.generateKeepalived(cfg); err != nil {
		t.Fatalf("generateKeepalived failed: %v", err)
	}

	data, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatalf("failed reading keepalived.conf: %v", err)
	}
	content := string(data)

	for _, want := range []string{
		"vrrp_script chk_edge_down_LAN_EDGE_FAILOVER {",
		"script \"" + edgeCheckScriptPath + " 10.11.5.3\"",
		"interval 2",
		"fall 1",
		"rise 2",
		"track_script {",
		"chk_edge_down_LAN_EDGE_FAILOVER",
		"10.11.5.1/24 dev lo",
		"state BACKUP",
		"priority 50",
	} {
		if !strings.Contains(content, want) {
			t.Errorf("expected keepalived.conf to contain %q\ngot:\n%s", want, content)
		}
	}

	if !hasTrackHostedEdgeIP(cfg) {
		t.Errorf("expected hasTrackHostedEdgeIP to return true")
	}
	if !hasTrackHostedEdgeIP(HAConfig{}) {
		t.Errorf("expected hasTrackHostedEdgeIP fallback from keepalivedConfPath to return true")
	}
}

func TestGenerateKeepalivedTrackHostedEdgeIPInvalid(t *testing.T) {
	origPath := keepalivedConfPath
	defer func() { keepalivedConfPath = origPath }()

	tmpDir := t.TempDir()
	keepalivedConfPath = filepath.Join(tmpDir, "keepalived.conf")

	e := NewHAEngine(nil)
	err := e.generateKeepalived(HAConfig{
		Enabled: true,
		Role:    "backup",
		VRRPInstances: []VRRPInstanceConfig{
			{
				Name:              "BAD_EDGE",
				Vrid:              51,
				Interface:         "lo",
				VirtualIps:        []string{"10.11.5.1/24"},
				TrackHostedEdgeIP: "10.11.5.3; rm -rf /",
			},
		},
	})
	if err == nil || !strings.Contains(err.Error(), "trackHostedEdgeIp") {
		t.Fatalf("expected invalid trackHostedEdgeIp error, got %v", err)
	}
}

func TestGenerateKeepalivedAutoProtectsHostedEdgeVIP(t *testing.T) {
	origPath := keepalivedConfPath
	origScriptPath := edgeCheckScriptPath
	origUserDataPath := hostedEdgeUserDataPath
	defer func() {
		keepalivedConfPath = origPath
		edgeCheckScriptPath = origScriptPath
		hostedEdgeUserDataPath = origUserDataPath
	}()

	tmpDir := t.TempDir()
	confPath := filepath.Join(tmpDir, "keepalived.conf")
	userDataPath := filepath.Join(tmpDir, "user-data")
	keepalivedConfPath = confPath
	edgeCheckScriptPath = filepath.Join(tmpDir, "axonwall-check-edge-down")
	hostedEdgeUserDataPath = userDataPath

	// 1. Dual-IP Hosted Edge (eth1 has 10.11.5.3 + 10.11.5.1), VRRP omits trackHostedEdgeIp
	dualUserData := `#cloud-config
axonwall:
  interfaces:
    - name: wan
      device: eth0
      address: dhcp
    - name: lan
      device: eth1
      address: 10.11.5.3/24
      extra_addresses:
        - 10.11.5.1/24
`
	if err := os.WriteFile(userDataPath, []byte(dualUserData), 0600); err != nil {
		t.Fatalf("write dual user-data: %v", err)
	}

	e := NewHAEngine(nil)
	cfg := HAConfig{
		Enabled:       true,
		Role:          "backup",
		SyncInterface: "lo",
		Vrid:          51,
		VRRPInstances: []VRRPInstanceConfig{
			{
				Name:       "VI_LAN_EDGE_FAILOVER",
				Vrid:       51,
				Interface:  "lo",
				Priority:   100,
				VirtualIps: []string{"10.11.5.1/24"},
			},
		},
	}
	if err := e.generateKeepalived(cfg); err != nil {
		t.Fatalf("generateKeepalived dual-IP failed: %v", err)
	}
	dualConf, _ := os.ReadFile(confPath)
	if !strings.Contains(string(dualConf), edgeCheckScriptPath+" 10.11.5.3") ||
		!strings.Contains(string(dualConf), "chk_edge_down_VI_LAN_EDGE_FAILOVER") {
		t.Fatalf("expected auto-inferred 10.11.5.3 track script, got:\n%s", string(dualConf))
	}

	// 2. Single-IP Hosted Edge (eth1 only has 10.11.5.1/24): falls back to VM process check
	singleUserData := `#cloud-config
axonwall:
  interfaces:
    - name: lan
      device: eth1
      address: 10.11.5.1/24
`
	if err := os.WriteFile(userDataPath, []byte(singleUserData), 0600); err != nil {
		t.Fatalf("write single user-data: %v", err)
	}
	if err := e.generateKeepalived(cfg); err != nil {
		t.Fatalf("generateKeepalived single-IP failed: %v", err)
	}
	singleConf, _ := os.ReadFile(confPath)
	if !strings.Contains(string(singleConf), "pgrep -f axonwall-vm-100") ||
		!strings.Contains(string(singleConf), "chk_edge_down_VI_LAN_EDGE_FAILOVER") {
		t.Fatalf("expected VM process track script fallback, got:\n%s", string(singleConf))
	}
}

func TestConfirmRejectsOnForwardingProbeFailure(t *testing.T) {
	origGate := shouldGateConfirmWithForwardingProbe
	origProbe := runBridgeForwardingProbeFn
	defer func() {
		shouldGateConfirmWithForwardingProbe = origGate
		runBridgeForwardingProbeFn = origProbe
	}()

	shouldGateConfirmWithForwardingProbe = func() bool { return true }
	runBridgeForwardingProbeFn = func(ctx context.Context, opts engine.ForwardingProbeOptions) (engine.ForwardingProbeReport, error) {
		return engine.ForwardingProbeReport{
			Passed:  false,
			Bridge:  opts.Bridge,
			Gateway: "10.11.5.1",
		}, fmt.Errorf("icmp failed")
	}

	srv := &AgentServer{
		bundleDir:       t.TempDir(),
		pendingConfirm:  true,
		pendingJobID:    "ui-test-confirm-gate",
		lastGoodScript:  "table inet axonwall {}\n",
		candidateScript: "table inet axonwall {}\n",
		rollbackGen:     1,
	}

	resp, err := srv.Confirm(context.Background(), &pb.ConfirmRequest{JobId: "ui-test-confirm-gate"})
	if err != nil {
		t.Fatalf("Confirm returned unexpected error: %v", err)
	}
	if resp.Success {
		t.Fatalf("expected Confirm to fail when forwarding probe fails, got Success=true (%q)", resp.Message)
	}
	if !strings.Contains(resp.Message, "Forwarding probe failed") {
		t.Fatalf("unexpected Confirm failure message: %q", resp.Message)
	}

	// Drain background auto-rollback goroutine spawned by Confirm rejection before TempDir cleanup.
	// Bounded polling with a generous deadline; silently expiring here
	// lets cleanup race the rollback goroutine on a contended runner.
	deadline := time.Now().Add(10 * time.Second)
	for {
		srv.mu.Lock()
		pending := srv.pendingConfirm
		inProg := srv.rollbackInProgress
		srv.mu.Unlock()
		if !pending && !inProg {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("auto-rollback did not drain within 10 s (pendingConfirm=%v rollbackInProgress=%v)", pending, inProg)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestAllowStaticBootDefaultRouteWithDelegatedWan(t *testing.T) {
	origExists := bootNetdevExists
	defer func() { bootNetdevExists = origExists }()
	bootNetdevExists = func(dev string) bool { return true }
	specs := []bootIfaceSpec{
		{Name: "wan", Role: "wan-delegated", Device: "enp2s0", Mode: "dhcp"},
		{Name: "lan", Role: "lan", Device: "br-lan", Mode: "static", IPv4: "10.11.5.2/24", Gateway: "10.11.5.1"},
		{Name: "opt1", Role: "lan", Device: "enp4s0", Mode: "static", IPv4: "10.11.7.1/24"},
	}
	hasWan := specsHaveWan(specs)
	hasHostWan := specsHaveHostWan(specs)
	if !hasWan {
		t.Fatal("expected specsHaveWan=true when wan-delegated is present")
	}
	if hasHostWan {
		t.Fatal("expected specsHaveHostWan=false when only wan-delegated is present")
	}
	if !allowStaticBootDefaultRoute(specs[1], hasWan, hasHostWan) {
		t.Fatal("expected static lan with Gateway to install default route when WAN is delegated")
	}
	if allowStaticBootDefaultRoute(specs[2], hasWan, hasHostWan) {
		t.Fatal("expected static lan without Gateway not to install default route")
	}

	hostWanSpecs := []bootIfaceSpec{
		{Name: "wan", Role: "wan", Device: "enp2s0", Mode: "dhcp"},
		{Name: "lan", Role: "lan", Device: "br-lan", Mode: "static", IPv4: "10.11.5.2/24", Gateway: "10.11.5.1"},
	}
	if allowStaticBootDefaultRoute(hostWanSpecs[1], specsHaveWan(hostWanSpecs), specsHaveHostWan(hostWanSpecs)) {
		t.Fatal("expected static lan gateway not to override explicit host role=wan default route")
	}
}

func TestGenerateKeepalivedIndependentSyncDecouplesVG1(t *testing.T) {
	origPath := keepalivedConfPath
	defer func() { keepalivedConfPath = origPath }()

	tmpDir := t.TempDir()
	confPath := filepath.Join(tmpDir, "keepalived.conf")
	keepalivedConfPath = confPath

	e := NewHAEngine(nil)
	cfg := HAConfig{
		Enabled:       true,
		Role:          "master",
		SyncInterface: "eth2",
		Vrid:          51,
		VRRPInstances: []VRRPInstanceConfig{
			{
				Name:            "VI_WAN",
				Vrid:            51,
				Interface:       "eth1",
				Priority:        150,
				IndependentSync: true,
				VirtualIps:      []string{"148.135.193.200/27"},
				AuthPassword:    "secret12",
			},
			{
				Name:         "VI_LAN",
				Vrid:         52,
				Interface:    "eth0",
				Priority:     150,
				VirtualIps:   []string{"10.80.0.200/24"},
				AuthPassword: "secret12",
			},
		},
	}

	if err := e.generateKeepalived(cfg); err != nil {
		t.Fatalf("generateKeepalived failed: %v", err)
	}
	data, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatalf("read keepalived.conf: %v", err)
	}
	content := string(data)
	if strings.Contains(content, "vrrp_sync_group VG1") {
		t.Fatalf("expected VI_WAN independentSync to omit VG1 sync group, got:\n%s", content)
	}
	wanIdx := strings.Index(content, "vrrp_instance VI_WAN")
	lanIdx := strings.Index(content, "vrrp_instance VI_LAN")
	if wanIdx < 0 || lanIdx < 0 {
		t.Fatalf("expected both VI_WAN and VI_LAN in keepalived.conf:\n%s", content)
	}
	wanBlock := content[wanIdx:lanIdx]
	lanBlock := content[lanIdx:]
	if strings.Contains(wanBlock, "axonwall-ha-notify") {
		t.Errorf("expected independent VI_WAN not to trigger axonwall-ha-notify, got:\n%s", wanBlock)
	}
	if !strings.Contains(lanBlock, "axonwall-ha-notify MASTER") {
		t.Errorf("expected VI_LAN to keep axonwall-ha-notify hooks, got:\n%s", lanBlock)
	}
}
