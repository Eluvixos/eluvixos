package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	pb "github.com/Eluvixos/eluvixos/apps/eluvixd/gen/agent/v1"
)

func TestKeaMissingRunningInterfaceSockets(t *testing.T) {
	tmpDir := t.TempDir()
	keaConfPath := filepath.Join(tmpDir, "kea-dhcp4.conf")
	udpPath := filepath.Join(tmpDir, "udp")
	sysfsRoot := filepath.Join(tmpDir, "net")

	keaConf := `{
  "Dhcp4": {
    "interfaces-config": {
      "interfaces": ["br-lan", "enp5s0", "enp4s0"],
      "dhcp-socket-type": "raw"
    }
  }
}`
	if err := os.WriteFile(keaConfPath, []byte(keaConf), 0644); err != nil {
		t.Fatal(err)
	}

	// Only 10.11.5.2 (02050B0A:0043) is bound on UDP port 67.
	procUDP := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   10: 02050B0A:0043 00000000:0000 07 00000000:00000000 00:00000000 00000000   108        0 12345 2 0000000000000000 0
`
	if err := os.WriteFile(udpPath, []byte(procUDP), 0644); err != nil {
		t.Fatal(err)
	}

	for dev, carrier := range map[string]string{
		"br-lan": "1\n",
		"enp4s0": "1\n",
		"enp5s0": "0\n",
	} {
		dir := filepath.Join(sysfsRoot, dev)
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "carrier"), []byte(carrier), 0644); err != nil {
			t.Fatal(err)
		}
	}

	lookup := func(name string) (*net.Interface, []net.Addr, error) {
		switch name {
		case "br-lan":
			return &net.Interface{Name: "br-lan", Flags: net.FlagUp | net.FlagRunning | net.FlagBroadcast},
				[]net.Addr{&net.IPNet{IP: net.ParseIP("10.11.5.2"), Mask: net.CIDRMask(24, 32)}},
				nil
		case "enp4s0":
			return &net.Interface{Name: "enp4s0", Flags: net.FlagUp | net.FlagRunning | net.FlagBroadcast},
				[]net.Addr{&net.IPNet{IP: net.ParseIP("10.11.7.1"), Mask: net.CIDRMask(24, 32)}},
				nil
		case "enp5s0":
			// Interface is admin UP with static IP, but link/carrier is unplugged (FlagRunning=0, carrier=0).
			return &net.Interface{Name: "enp5s0", Flags: net.FlagUp | net.FlagBroadcast},
				[]net.Addr{&net.IPNet{IP: net.ParseIP("10.11.6.1"), Mask: net.CIDRMask(24, 32)}},
				nil
		default:
			return nil, nil, fmt.Errorf("unknown iface %s", name)
		}
	}

	missing := keaMissingRunningInterfaceSockets(keaConfPath, udpPath, sysfsRoot, lookup)
	if !slices.Equal(missing, []string{"enp4s0"}) {
		t.Fatalf("missing = %v, want [enp4s0] (must ignore unplugged enp5s0)", missing)
	}

	// Once 10.11.7.1 (01070B0A:0043) is also bound in /proc/net/udp, nothing is missing.
	procUDPBoth := procUDP + "   11: 01070B0A:0043 00000000:0000 07 00000000:00000000 00:00000000 00000000   108        0 12346 2 0000000000000000 0\n"
	if err := os.WriteFile(udpPath, []byte(procUDPBoth), 0644); err != nil {
		t.Fatal(err)
	}
	missingAfter := keaMissingRunningInterfaceSockets(keaConfPath, udpPath, sysfsRoot, lookup)
	if len(missingAfter) != 0 {
		t.Fatalf("missingAfter = %v, want empty once br-lan and enp4s0 are bound", missingAfter)
	}

	// A stray 0.0.0.0:67 (e.g. lxc-net dnsmasq on lxcbr0) must NOT mask missing per-interface Kea sockets
	// when Kea interfaces are explicit (not "*").
	procUDPWildcardAndLan := procUDP + "   12: 00000000:0043 00000000:0000 07 00000000:00000000 00:00000000 00000000   101        0 12347 2 0000000000000000 0\n"
	if err := os.WriteFile(udpPath, []byte(procUDPWildcardAndLan), 0644); err != nil {
		t.Fatal(err)
	}
	missingWithStrayWildcard := keaMissingRunningInterfaceSockets(keaConfPath, udpPath, sysfsRoot, lookup)
	if !slices.Equal(missingWithStrayWildcard, []string{"enp4s0"}) {
		t.Fatalf("missingWithStrayWildcard = %v, want [enp4s0]", missingWithStrayWildcard)
	}

	// When interfaces is "*", 00000000:0043 covers it and returns nil.
	keaWildcardConf := `{
  "Dhcp4": {
    "interfaces-config": {
      "interfaces": ["*"],
      "dhcp-socket-type": "raw"
    }
  }
}`
	if err := os.WriteFile(keaConfPath, []byte(keaWildcardConf), 0644); err != nil {
		t.Fatal(err)
	}
	if missingWild := keaMissingRunningInterfaceSockets(keaConfPath, udpPath, sysfsRoot, lookup); len(missingWild) != 0 {
		t.Fatalf("missingWild = %v, want empty when interfaces is [*] and 00000000:0043 is bound", missingWild)
	}
}

func TestCleanStaleKeaLeasePidFile(t *testing.T) {
	tmpDir := t.TempDir()

	// 1. Empty PID file is removed
	emptyPid := filepath.Join(tmpDir, "empty.pid")
	if err := os.WriteFile(emptyPid, []byte(""), 0644); err != nil {
		t.Fatal(err)
	}
	cleanStaleKeaLeasePidFile(emptyPid, func(int) bool { return true })
	if _, err := os.Stat(emptyPid); !os.IsNotExist(err) {
		t.Fatalf("expected empty pid file to be removed, stat err = %v", err)
	}

	// 2. Non-numeric / negative / zero PID files are removed
	badPid := filepath.Join(tmpDir, "bad.pid")
	if err := os.WriteFile(badPid, []byte("not-a-pid\n"), 0644); err != nil {
		t.Fatal(err)
	}
	cleanStaleKeaLeasePidFile(badPid, func(int) bool { return true })
	if _, err := os.Stat(badPid); !os.IsNotExist(err) {
		t.Fatalf("expected malformed pid file to be removed, stat err = %v", err)
	}

	// 3. Dead or non-Kea PID file is removed
	deadPid := filepath.Join(tmpDir, "dead.pid")
	if err := os.WriteFile(deadPid, []byte("999999\n"), 0644); err != nil {
		t.Fatal(err)
	}
	cleanStaleKeaLeasePidFile(deadPid, func(int) bool { return false })
	if _, err := os.Stat(deadPid); !os.IsNotExist(err) {
		t.Fatalf("expected dead/non-kea pid file to be removed, stat err = %v", err)
	}

	// 4. Live Kea PID file is preserved
	livePid := filepath.Join(tmpDir, "live.pid")
	if err := os.WriteFile(livePid, []byte("12345\n"), 0644); err != nil {
		t.Fatal(err)
	}
	cleanStaleKeaLeasePidFile(livePid, func(pid int) bool { return pid == 12345 })
	if _, err := os.Stat(livePid); err != nil {
		t.Fatalf("expected live kea pid file to be preserved, stat err = %v", err)
	}
}

func TestFixSuricataLogrotateAt(t *testing.T) {
	tmpDir := t.TempDir()
	confPath := filepath.Join(tmpDir, "suricata")

	// 1. Rewrites Debian's unguarded /bin/kill -HUP $(cat /var/run/suricata.pid)
	broken := `/var/log/suricata/*.log
/var/log/suricata/*.json
{
	rotate 14
	missingok
	compress
	copytruncate
	sharedscripts
	postrotate
		/bin/kill -HUP $(cat /var/run/suricata.pid)
	endscript
}
`
	if err := os.WriteFile(confPath, []byte(broken), 0644); err != nil {
		t.Fatal(err)
	}
	fixSuricataLogrotateAt(confPath)

	gotRaw, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatal(err)
	}
	got := string(gotRaw)
	wantLine := `[ -s /var/run/suricata.pid ] && /bin/kill -HUP "$(cat /var/run/suricata.pid)" 2>/dev/null || true`
	if got == broken || !strings.Contains(got, wantLine) {
		t.Fatalf("expected hardened postrotate line, got:\n%s", got)
	}

	// 2. Idempotent on second run
	fixSuricataLogrotateAt(confPath)
	gotAgainRaw, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotAgainRaw) != got {
		t.Fatalf("expected idempotent result, got:\n%s", string(gotAgainRaw))
	}

	// 3. Missing file is a harmless no-op
	fixSuricataLogrotateAt(filepath.Join(tmpDir, "nonexistent"))
}

func TestNutIsConfiguredAt(t *testing.T) {
	tmpDir := t.TempDir()
	nutConf := filepath.Join(tmpDir, "nut.conf")
	upsmonConf := filepath.Join(tmpDir, "upsmon.conf")

	// 1. MODE=none -> false regardless of requireMonitor
	if err := os.WriteFile(nutConf, []byte("MODE=none\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(upsmonConf, []byte("MONITOR myups@localhost 1 monuser pass master\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if nutIsConfiguredAt(nutConf, upsmonConf, false) {
		t.Fatal("expected MODE=none to be unconfigured (requireMonitor=false)")
	}
	if nutIsConfiguredAt(nutConf, upsmonConf, true) {
		t.Fatal("expected MODE=none to be unconfigured (requireMonitor=true)")
	}

	// 2. MODE=standalone with no MONITOR lines -> true for server, false for monitor
	if err := os.WriteFile(nutConf, []byte("MODE=standalone\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(upsmonConf, []byte("# MONITOR commented\nMINSUPPLIES 1\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if !nutIsConfiguredAt(nutConf, upsmonConf, false) {
		t.Fatal("expected MODE=standalone without MONITOR to be true when requireMonitor=false")
	}
	if nutIsConfiguredAt(nutConf, upsmonConf, true) {
		t.Fatal("expected MODE=standalone without MONITOR to be false when requireMonitor=true")
	}

	// 3. MODE=standalone with active MONITOR line -> true for both
	if err := os.WriteFile(upsmonConf, []byte("MINSUPPLIES 1\nMONITOR myups@localhost 1 monuser pass master\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if !nutIsConfiguredAt(nutConf, upsmonConf, true) {
		t.Fatal("expected MODE=standalone with MONITOR to be true when requireMonitor=true")
	}
}

func TestFixCrowdSecLapiAt(t *testing.T) {
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "config.yaml")
	credsPath := filepath.Join(tmpDir, "local_api_credentials.yaml")
	bouncerPath := filepath.Join(tmpDir, "crowdsec-firewall-bouncer.yaml")

	if err := os.WriteFile(cfgPath, []byte("api:\n  server:\n    listen_uri: 127.0.0.1:8080\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(credsPath, []byte("url: http://127.0.0.1:8080\nlogin: abc\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bouncerPath, []byte("api_url: http://127.0.0.1:8080/\napi_key: test\n"), 0600); err != nil {
		t.Fatal(err)
	}

	fixCrowdSecLapiAt(cfgPath, credsPath, bouncerPath)

	gotCfg, _ := os.ReadFile(cfgPath)
	if !strings.Contains(string(gotCfg), "listen_uri: 127.0.0.1:8085") {
		t.Fatalf("expected 8085 in config.yaml, got:\n%s", gotCfg)
	}
	gotCreds, _ := os.ReadFile(credsPath)
	if !strings.Contains(string(gotCreds), "url: http://127.0.0.1:8085") {
		t.Fatalf("expected 8085 in creds, got:\n%s", gotCreds)
	}
	gotBouncer, _ := os.ReadFile(bouncerPath)
	if !strings.Contains(string(gotBouncer), "api_url: http://127.0.0.1:8085/") {
		t.Fatalf("expected 8085 in bouncer, got:\n%s", gotBouncer)
	}

	// Idempotent second pass
	fixCrowdSecLapiAt(cfgPath, credsPath, bouncerPath)
	gotCfg2, _ := os.ReadFile(cfgPath)
	if string(gotCfg2) != string(gotCfg) {
		t.Fatalf("expected idempotent config rewrite")
	}
}

func TestFixChkrootkitConfAt(t *testing.T) {
	tmpDir := t.TempDir()
	confPath := filepath.Join(tmpDir, "chkrootkit.conf")
	orig := "RUN_DAILY=\"true\"\nMAILTO=\"root\"\n"
	if err := os.WriteFile(confPath, []byte(orig), 0644); err != nil {
		t.Fatal(err)
	}

	// When mail binary exists, MAILTO="root" is preserved.
	fixChkrootkitConfAt(confPath, true)
	got, _ := os.ReadFile(confPath)
	if string(got) != orig {
		t.Fatalf("expected MAILTO preserved when mail binary exists, got:\n%s", got)
	}

	// When mail binary is absent, MAILTO="root" is cleared to MAILTO="".
	fixChkrootkitConfAt(confPath, false)
	gotCleared, _ := os.ReadFile(confPath)
	if !strings.Contains(string(gotCleared), `MAILTO=""`) {
		t.Fatalf("expected MAILTO cleared when mail binary missing, got:\n%s", gotCleared)
	}
}

func TestSyncZtpTokenAndBundleProtection(t *testing.T) {
	etcDir := t.TempDir()
	persistDir := t.TempDir()
	envContent := "AXONWALL_FLEET_ADMIN_TOKEN=secret-fleet\nAXONWALL_ZTP_TOKEN=\"ztp-live-token-123\"\n"
	if err := os.WriteFile(filepath.Join(etcDir, "controller.env"), []byte(envContent), 0640); err != nil {
		t.Fatal(err)
	}
	syncZtpTokenFileFromControllerEnv(etcDir, persistDir, -1)

	gotEtc, err := os.ReadFile(filepath.Join(etcDir, "ztp.token"))
	if err != nil || strings.TrimSpace(string(gotEtc)) != "ztp-live-token-123" {
		t.Fatalf("expected synced ztp.token in etcDir, got %q (err=%v)", string(gotEtc), err)
	}
	gotPersist, err := os.ReadFile(filepath.Join(persistDir, "ztp.token"))
	if err != nil || strings.TrimSpace(string(gotPersist)) != "ztp-live-token-123" {
		t.Fatalf("expected synced ztp.token in persistDir, got %q (err=%v)", string(gotPersist), err)
	}

	// /etc/default/lxc-net allowed; protected tokens denied
	if _, err := validateBundleFiles([]*pb.BundleFile{{Path: "/etc/default/lxc-net", Content: "USE_LXC_BRIDGE=\"false\"\n", FileMode: 0644}}); err != nil {
		t.Fatalf("expected /etc/default/lxc-net to be allowed, got: %v", err)
	}
	for _, protected := range []string{"/etc/eluvixos/ztp.token", "/etc/eluvixos/fleet-admin.token"} {
		if _, err := validateBundleFiles([]*pb.BundleFile{{Path: protected, Content: "evil", FileMode: 0640}}); err == nil {
			t.Fatalf("expected protected credential file %s to be rejected", protected)
		}
	}
}

func TestSuricataIsConfiguredAt(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "suricata.yaml")
	secYaml := filepath.Join(dir, "security.yaml")
	pdJson := filepath.Join(dir, "plugins-disabled.json")

	// Empty security.yaml on unconfigured appliance -> false
	_ = os.WriteFile(secYaml, []byte("{}\n"), 0660)
	_ = os.WriteFile(conf, []byte("# Axonwall Suricata 7.0\n"), 0644)
	if suricataIsConfiguredAt(conf, secYaml, pdJson) {
		t.Fatal("expected unconfigured empty security.yaml to report suricata disabled")
	}

	// Explicitly enabled in security.yaml -> true
	_ = os.WriteFile(secYaml, []byte("suricata:\n  enabled: true\n"), 0660)
	if !suricataIsConfiguredAt(conf, secYaml, pdJson) {
		t.Fatal("expected enabled suricata in security.yaml to report true")
	}

	// Disabled plugin overrides enabled YAML
	_ = os.WriteFile(pdJson, []byte(`{"suricata-ids":true}`), 0644)
	if suricataIsConfiguredAt(conf, secYaml, pdJson) {
		t.Fatal("expected plugins-disabled.json to force suricata disabled")
	}
}

func TestSyncCrowdSecBouncerLocalKeyAt(t *testing.T) {
	tmpDir := t.TempDir()
	bouncerPath := filepath.Join(tmpDir, "crowdsec-firewall-bouncer.yaml")
	localPath := bouncerPath + ".local"

	if err := os.WriteFile(bouncerPath, []byte("api_url: http://127.0.0.1:8085/\napi_key: registered-key-xyz\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(localPath, []byte("mode: nftables\napi_key: stale-key-123\n"), 0600); err != nil {
		t.Fatal(err)
	}

	syncCrowdSecBouncerLocalKeyAt(bouncerPath)

	gotLocal, err := os.ReadFile(localPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(gotLocal), "api_key: registered-key-xyz") {
		t.Fatalf("expected registered api_key synced to .local, got:\n%s", gotLocal)
	}

	// Placeholder key must never be synced to .local
	if err := os.WriteFile(bouncerPath, []byte("api_key: CROWDSEC_API_KEY_HERE\n"), 0644); err != nil {
		t.Fatal(err)
	}
	syncCrowdSecBouncerLocalKeyAt(bouncerPath)
	gotLocalAfter, _ := os.ReadFile(localPath)
	if strings.Contains(string(gotLocalAfter), "CROWDSEC_API_KEY_HERE") {
		t.Fatalf("placeholder api_key must never overwrite .local")
	}
}

func TestEnsureCrowdSecBouncerSystemdDropinAt(t *testing.T) {
	tmpDir := t.TempDir()
	dropinPath := filepath.Join(tmpDir, "crowdsec-firewall-bouncer.service.d", "10-axonwall-type-simple.conf")

	if !ensureCrowdSecBouncerSystemdDropinAt(dropinPath) {
		t.Fatal("expected initial drop-in write to report changed=true")
	}
	raw, err := os.ReadFile(dropinPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "Type=simple") {
		t.Fatalf("expected Type=simple in drop-in, got:\n%s", raw)
	}

	// Second call is an idempotent no-op
	if ensureCrowdSecBouncerSystemdDropinAt(dropinPath) {
		t.Fatal("expected second call to report changed=false")
	}
}

func TestEnsureUnboundRootKeyAt(t *testing.T) {
	tmpDir := t.TempDir()
	varKey := filepath.Join(tmpDir, "var-root.key")
	seedKey := filepath.Join(tmpDir, "seed-root.key")
	validAnchor := ". IN DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D\n"

	// 1. Valid non-empty key is untouched
	if err := os.WriteFile(varKey, []byte(validAnchor), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(seedKey, []byte("seed-content\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if ensureUnboundRootKeyAt(varKey, seedKey) {
		t.Fatal("expected non-empty root.key not to be modified")
	}
	got, _ := os.ReadFile(varKey)
	if string(got) != validAnchor {
		t.Fatalf("expected valid key preserved, got %q", string(got))
	}

	// 2. Empty 0-byte key is restored from seed
	if err := os.WriteFile(varKey, []byte{}, 0644); err != nil {
		t.Fatal(err)
	}
	if !ensureUnboundRootKeyAt(varKey, seedKey) {
		t.Fatal("expected 0-byte root.key to be restored from seed")
	}
	gotRestored, err := os.ReadFile(varKey)
	if err != nil || string(gotRestored) != "seed-content\n" {
		t.Fatalf("expected restored seed content, got %q (err=%v)", string(gotRestored), err)
	}

	// 3. Empty 0-byte key with missing seed is removed
	if err := os.WriteFile(varKey, []byte{}, 0644); err != nil {
		t.Fatal(err)
	}
	if !ensureUnboundRootKeyAt(varKey, filepath.Join(tmpDir, "missing.key")) {
		t.Fatal("expected 0-byte root.key to be removed when seed missing")
	}
	if _, err := os.Stat(varKey); !os.IsNotExist(err) {
		t.Fatalf("expected 0-byte root.key removed, stat err=%v", err)
	}
}

func TestDisableLxcNetBridgeAt(t *testing.T) {
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "lxc-net")

	// Missing file is a safe no-op
	if disableLxcNetBridgeAt(cfgPath) {
		t.Fatal("expected missing file to return false")
	}

	// Rewrites USE_LXC_BRIDGE="true" to "false"
	if err := os.WriteFile(cfgPath, []byte("USE_LXC_BRIDGE=\"true\"\n# comment\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if !disableLxcNetBridgeAt(cfgPath) {
		t.Fatal("expected USE_LXC_BRIDGE=true to be rewritten")
	}
	got, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), `USE_LXC_BRIDGE="false"`) || strings.Contains(string(got), `USE_LXC_BRIDGE="true"`) {
		t.Fatalf("unexpected lxc-net content:\n%s", string(got))
	}

	// Idempotent on second call
	if disableLxcNetBridgeAt(cfgPath) {
		t.Fatal("expected already-disabled lxc-net to return false")
	}
}
