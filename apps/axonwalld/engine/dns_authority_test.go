package engine

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Capability program slice 1.7: daemon mediation (TSIG custody, seed
// write-if-absent / journal preservation, serial persistence) and
// fail-closed status. Live named/Kea behaviour is unverified here
// (no BIND in the sandbox).

func testDnsAuthorityManager(t *testing.T) (*DnsAuthorityManager, string) {
	t.Helper()
	root := t.TempDir()
	m := &DnsAuthorityManager{
		stateDir:          filepath.Join(root, "state"),
		managedConfigPath: filepath.Join(root, "managed", "dns_authority_config.json"),
		namedConfPath:     filepath.Join(root, "bind", "named.conf"),
		zoneDir:           filepath.Join(root, "zones"),
		dynamicDir:        filepath.Join(root, "dynamic"),
		keaDdnsConfPath:   filepath.Join(root, "kea", "kea-dhcp-ddns.conf"),
		unitActive:        func(unit string) bool { return true },
	}
	for _, dir := range []string{
		filepath.Dir(m.managedConfigPath), filepath.Dir(m.namedConfPath), m.zoneDir,
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// Compiler-emitted artifacts: named.conf with marker blocks and a
	// static zone with placeholder serial.
	namedConf := "options {\n\tlisten-on port 5354 { any; };\n\trecursion no;\n};\n\n" +
		"// BEGIN axonwall tsig (daemon-managed)\n// END axonwall tsig\n\n" +
		"zone \"home.arpa\" {\n\ttype primary;\n\tfile \"" + m.zoneDir + "/db.home.arpa\";\n};\n\n" +
		"zone \"dhcp.home.arpa\" {\n\ttype primary;\n\tfile \"" + m.dynamicDir + "/db.dhcp.home.arpa\";\n" +
		"\t// BEGIN axonwall update-policy (daemon-managed)\n\t// END axonwall update-policy\n};\n"
	if err := os.WriteFile(m.namedConfPath, []byte(namedConf), 0o644); err != nil {
		t.Fatal(err)
	}
	// Pin the compiler-emitted mode explicitly: WriteFile's perm is
	// umask-masked (sandbox umask 0007 turns 0644 into 0640), which
	// masked the mediation mode bug locally while CI (umask 0022)
	// caught it. Mediation must tighten 0644 -> 0640 itself.
	if err := os.Chmod(m.namedConfPath, 0o644); err != nil {
		t.Fatal(err)
	}
	// Same precondition for the Kea D2 conf: a pre-existing loose
	// file must be tightened to 0600 on rewrite.
	if err := os.MkdirAll(filepath.Dir(m.keaDdnsConfPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m.keaDdnsConfPath, []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(m.keaDdnsConfPath, 0o644); err != nil {
		t.Fatal(err)
	}
	zone := "; Zone home.arpa\n$ORIGIN home.arpa.\n$TTL 3600\n" +
		"@ IN SOA ns1.home.arpa. hostmaster.home.arpa. ( 1 3600 600 604800 300 )\n" +
		"@ 3600 IN NS ns1.home.arpa.\n" +
		"nas 3600 IN A 192.168.1.10\n"
	if err := os.WriteFile(filepath.Join(m.zoneDir, "db.home.arpa"), []byte(zone), 0o644); err != nil {
		t.Fatal(err)
	}
	return m, root
}

func testManagedConfig() []byte {
	cfg := DnsAuthorityManagedConfig{
		Enabled:          true,
		Backend:          "bind9",
		ListenPort:       5354,
		StaticZones:      []string{"home.arpa"},
		DynamicZones:     []string{"dhcp.home.arpa", "1.168.192.in-addr.arpa"},
		ReverseZones:     []string{"1.168.192.in-addr.arpa"},
		DynamicSubdomain: "dhcp",
		TsigKeyName:      "axonwall-ddns",
	}
	data, _ := json.Marshal(cfg)
	return data
}

func TestDnsAuthorityApplyMediatesSecretSeedsAndSerial(t *testing.T) {
	m, _ := testDnsAuthorityManager(t)
	if err := os.WriteFile(m.managedConfigPath, testManagedConfig(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.ApplyConfig(testManagedConfig()); err != nil {
		t.Fatalf("ApplyConfig: %v", err)
	}

	// TSIG secret persisted 0600, injected into named.conf + Kea D2.
	secretPath := filepath.Join(m.stateDir, "tsig-secret")
	info, err := os.Stat(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("tsig-secret mode = %o, want 600", info.Mode().Perm())
	}
	secretBytes, _ := os.ReadFile(secretPath)
	secret := strings.TrimSpace(string(secretBytes))
	if !validTsigSecret(secret) {
		t.Fatal("persisted secret is not valid base64 of sufficient length")
	}
	namedConf, _ := os.ReadFile(m.namedConfPath)
	if !strings.Contains(string(namedConf), `key "axonwall-ddns"`) ||
		!strings.Contains(string(namedConf), secret) ||
		!strings.Contains(string(namedConf), `update-policy { grant "axonwall-ddns" zonesub ANY; };`) {
		t.Fatalf("named.conf not mediated:\n%s", namedConf)
	}
	if info, err := os.Stat(m.namedConfPath); err != nil || info.Mode().Perm() != 0o640 {
		t.Fatalf("named.conf mode = %v, want 640 (carries TSIG secret)", info.Mode().Perm())
	}
	keaConf, err := os.ReadFile(m.keaDdnsConfPath)
	if err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(m.keaDdnsConfPath); info.Mode().Perm() != 0o600 {
		t.Fatalf("kea-dhcp-ddns.conf mode = %o, want 600", info.Mode().Perm())
	}
	var d2 map[string]any
	if err := json.Unmarshal(keaConf, &d2); err != nil {
		t.Fatalf("kea D2 conf is not JSON: %v", err)
	}

	// Seeds written for dynamic + reverse zones.
	for _, zone := range []string{"dhcp.home.arpa", "1.168.192.in-addr.arpa"} {
		seed, err := os.ReadFile(filepath.Join(m.dynamicDir, "db."+zone))
		if err != nil {
			t.Fatalf("seed for %s: %v", zone, err)
		}
		if !strings.Contains(string(seed), "BIND journal owns this zone") {
			t.Fatalf("seed for %s missing journal warning", zone)
		}
	}

	// Idempotent: second apply keeps the same secret and conf.
	if err := m.ApplyConfig(testManagedConfig()); err != nil {
		t.Fatal(err)
	}
	again, _ := os.ReadFile(secretPath)
	if strings.TrimSpace(string(again)) != secret {
		t.Fatal("TSIG secret regenerated on re-apply")
	}
	confAgain, _ := os.ReadFile(m.namedConfPath)
	if string(confAgain) != string(namedConf) {
		t.Fatal("named.conf mediation is not idempotent")
	}
}

func TestDnsAuthorityJournalPreservationNegativeControl(t *testing.T) {
	m, _ := testDnsAuthorityManager(t)
	if err := m.ApplyConfig(testManagedConfig()); err != nil {
		t.Fatal(err)
	}
	// Simulate BIND journal ownership: dynamic zone now carries a
	// DHCP-registered record and a journal file.
	dynPath := filepath.Join(m.dynamicDir, "db.dhcp.home.arpa")
	live := "$ORIGIN dhcp.home.arpa.\n$TTL 300\n" +
		"@ IN SOA ns1.dhcp.home.arpa. hostmaster.dhcp.home.arpa. ( 7 3600 600 604800 300 )\n" +
		"laptop 300 IN A 192.168.1.150\n"
	if err := os.WriteFile(dynPath, []byte(live), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dynPath+".jnl", []byte("journal"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Regeneration (re-apply) must not touch dynamic data.
	if err := m.ApplyConfig(testManagedConfig()); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(dynPath)
	if string(after) != live {
		t.Fatalf("dynamic zone overwritten by regeneration:\n%s", after)
	}
}

func TestDnsAuthoritySerialBumpsOnlyOnContentChange(t *testing.T) {
	m, _ := testDnsAuthorityManager(t)
	if err := m.ApplyConfig(testManagedConfig()); err != nil {
		t.Fatal(err)
	}
	zonePath := filepath.Join(m.zoneDir, "db.home.arpa")
	first, _ := os.ReadFile(zonePath)
	if !strings.Contains(string(first), "( 1 3600") {
		t.Fatalf("initial serial not 1:\n%s", first)
	}
	// Unchanged content: serial stable.
	if err := m.ApplyConfig(testManagedConfig()); err != nil {
		t.Fatal(err)
	}
	second, _ := os.ReadFile(zonePath)
	if string(second) != string(first) {
		t.Fatal("serial bumped without content change")
	}
	// Changed content (compiler re-emits with placeholder serial 1):
	changed := strings.Replace(string(first), "192.168.1.10", "192.168.1.11", 1)
	changed = soaSerialRe.ReplaceAllString(changed, "${1}1${3}")
	if err := os.WriteFile(zonePath, []byte(changed), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := m.ApplyConfig(testManagedConfig()); err != nil {
		t.Fatal(err)
	}
	third, _ := os.ReadFile(zonePath)
	if !strings.Contains(string(third), "( 2 3600") {
		t.Fatalf("serial did not bump to 2 on content change:\n%s", third)
	}
}

func TestDnsAuthorityInvalidPersistedSecretFailsClosed(t *testing.T) {
	m, _ := testDnsAuthorityManager(t)
	if err := os.MkdirAll(m.stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(m.stateDir, "tsig-secret"), []byte("garbage\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := m.ApplyConfig(testManagedConfig())
	if err == nil || !strings.Contains(err.Error(), "refusing to regenerate") {
		t.Fatalf("expected fail-closed error, got %v", err)
	}
}

func TestDnsAuthorityStatusFailClosed(t *testing.T) {
	m, _ := testDnsAuthorityManager(t)
	// Never enabled: healthy disabled.
	status := m.GetStatus(context.Background())
	if status.Enabled || !status.Healthy {
		t.Fatalf("disabled status = %+v", status)
	}

	if err := os.WriteFile(m.managedConfigPath, testManagedConfig(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.ApplyConfig(testManagedConfig()); err != nil {
		t.Fatal(err)
	}
	status = m.GetStatus(context.Background())
	if !status.Enabled || !status.Healthy || !status.BindRunning || !status.TsigConfigured {
		t.Fatalf("healthy status = %+v", status)
	}
	if len(status.Zones) != 3 {
		t.Fatalf("zones = %d, want 3", len(status.Zones))
	}
	// Status never carries the secret value.
	encoded, _ := json.Marshal(status)
	secret, _ := os.ReadFile(filepath.Join(m.stateDir, "tsig-secret"))
	if strings.Contains(string(encoded), strings.TrimSpace(string(secret))) {
		t.Fatal("status leaks TSIG secret")
	}

	// BIND down while enabled: fail-closed, reason named.
	m.unitActive = func(unit string) bool { return unit != "bind9" && unit != "named" }
	status = m.GetStatus(context.Background())
	if status.Healthy || !strings.Contains(status.StatusError, "dead side port") {
		t.Fatalf("bind-down status = %+v", status)
	}
}
