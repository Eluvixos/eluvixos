package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	pb "github.com/Eluvixos/eluvixos/apps/eluvixd/gen/agent/v1"
)

// Batch 9 (round-2 daemon lows) regression tests.

// L4: Confirm must not report success when the last-known-good
// persist fails. Pre-fix, the WriteFile error was discarded and the
// "Persisted last-known-good" log line was emitted regardless, so a
// restart silently loaded the previous LKG as the rollback target.
func TestBatch9ConfirmFailsWhenLkgPersistFails(t *testing.T) {
	batch4FakePath(t, "#!/bin/sh\nexit 0\n")
	s := batch4TestServer(t)
	batch4StopTimer(t, s)

	if _, err := s.ApplyBundle(context.Background(), &pb.ApplyBundleRequest{
		JobId:                 "batch9-l4",
		NftScript:             batch4NftScript,
		ConfirmTimeoutSeconds: 60,
	}); err != nil {
		t.Fatalf("ApplyBundle failed: %v", err)
	}

	// Point the bundle dir at a path that cannot be created: a
	// regular file where a directory is expected, so MkdirAll fails
	// even for root.
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, []byte("not a dir"), 0644); err != nil {
		t.Fatalf("write blocker: %v", err)
	}
	s.bundleDir = filepath.Join(blocker, "bundles")

	resp, err := s.Confirm(context.Background(), &pb.ConfirmRequest{JobId: s.pendingJobID})
	if err != nil {
		t.Fatalf("Confirm failed: %v", err)
	}
	if resp.Success {
		t.Fatal("Confirm reported success while the last-known-good persist failed")
	}
	if !strings.Contains(resp.Message, "last-known-good") {
		t.Fatalf("expected the failure to name last-known-good, got: %s", resp.Message)
	}
}

// L5: mirrorBundleFile must write the mirror copy and must report
// failures instead of discarding them. Pre-fix, the mirror write
// ignored open/write/chmod/close errors, so a bundle could be live
// in /etc while its A/B mirror was stale or missing.
func TestBatch9MirrorBundleFile(t *testing.T) {
	dir := t.TempDir()
	mirrorPath := filepath.Join(dir, "etc-axonwall", "routing.yaml")
	if err := mirrorBundleFile(mirrorPath, 0660, []byte("routes: []\n"), false); err != nil {
		t.Fatalf("mirrorBundleFile failed: %v", err)
	}
	data, err := os.ReadFile(mirrorPath)
	if err != nil || string(data) != "routes: []\n" {
		t.Fatalf("mirror content = %q, err = %v", string(data), err)
	}

	// A mirror write under a regular file must fail loudly, not
	// silently pretend the mirror is up to date.
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("not a dir"), 0644); err != nil {
		t.Fatalf("write blocker: %v", err)
	}
	if err := mirrorBundleFile(filepath.Join(blocker, "x.yaml"), 0660, []byte("x"), false); err == nil {
		t.Fatal("mirrorBundleFile under a non-directory must fail")
	}

	// A symlinked mirror entry is left alone, never followed.
	target := filepath.Join(dir, "target.yaml")
	if err := os.WriteFile(target, []byte("original"), 0644); err != nil {
		t.Fatalf("write target: %v", err)
	}
	link := filepath.Join(dir, "link.yaml")
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if err := mirrorBundleFile(link, 0660, []byte("evil"), false); err != nil {
		t.Fatalf("mirrorBundleFile on a symlink must skip quietly, got: %v", err)
	}
	if data, _ := os.ReadFile(target); string(data) != "original" {
		t.Fatalf("symlinked mirror entry was followed; target = %q", string(data))
	}

	// Regression: updating an existing non-writable (0444) file inside a sticky
	// group-writable directory (mirrors /var/lib/eluvixos/state.json under
	// fs.protected_regular=2) must succeed via atomic temp file + rename.
	stickyDir := filepath.Join(dir, "sticky")
	if err := os.MkdirAll(stickyDir, 0775); err != nil {
		t.Fatalf("mkdir sticky: %v", err)
	}
	if err := os.Chmod(stickyDir, os.ModeSticky|0775); err != nil {
		t.Fatalf("chmod sticky: %v", err)
	}
	statePath := filepath.Join(stickyDir, "state.json")
	if err := os.WriteFile(statePath, []byte(`{"old":true}`), 0444); err != nil {
		t.Fatalf("write state.json: %v", err)
	}
	if err := mirrorBundleFile(statePath, 0660, []byte(`{"new":true}`), false); err != nil {
		t.Fatalf("mirrorBundleFile must atomically replace existing file in sticky dir, got: %v", err)
	}
	if got, err := os.ReadFile(statePath); err != nil || string(got) != `{"new":true}` {
		t.Fatalf("atomic mirror content = %q, err = %v", string(got), err)
	}
}

// L6: a bundle naming a service that cannot be reloaded must say so
// in its response. Pre-fix, reloadBundleServices discarded every
// result, so a typo'd or non-allowlisted unit reported full bundle
// success while the service kept running its old config.
func TestBatch9ApplyBundleWarnsOnFailedServiceReload(t *testing.T) {
	batch4FakePath(t, "#!/bin/sh\nexit 0\n")
	s := batch4TestServer(t)
	batch4StopTimer(t, s)

	resp, err := s.ApplyBundle(context.Background(), &pb.ApplyBundleRequest{
		JobId:                 "batch9-l6",
		NftScript:             batch4NftScript,
		ConfirmTimeoutSeconds: 60,
		ReloadServices:        []string{"not-a-managed-service", "/tmp/evil.service"},
	})
	if err != nil {
		t.Fatalf("ApplyBundle failed: %v", err)
	}
	if !resp.Success {
		t.Fatalf("ApplyBundle reported failure: %s", resp.Message)
	}
	if !strings.Contains(resp.Message, "not-a-managed-service") {
		t.Fatalf("expected the response to name the unloadable service, got: %s", resp.Message)
	}
	if !strings.Contains(resp.Message, "evil.service") {
		t.Fatalf("expected the response to name the rejected service, got: %s", resp.Message)
	}
}

// L9: stopping the NGFW daemons when a bundle disables the core
// firewall must report failure. Pre-fix, the systemctl stop error
// was discarded and the bundle proceeded as host mode while
// kea/suricata/FRR/conntrackd kept enforcing.
func TestBatch9StopNgfwDaemonsReportsFailure(t *testing.T) {
	batch4FakePath(t, "#!/bin/sh\nexit 1\n")
	if err := stopNgfwDaemons(); err == nil {
		t.Fatal("stopNgfwDaemons must fail when systemctl exits 1")
	}

	batch4FakePath(t, "#!/bin/sh\nexit 0\n")
	if err := stopNgfwDaemons(); err != nil {
		t.Fatalf("stopNgfwDaemons must succeed when systemctl exits 0, got: %v", err)
	}
}

// L10: a changed static-IP prefix must not be silently accepted.
// Pre-fix, the check matched any prefix length for the same IP, so
// 192.168.1.1/25 satisfied a configured 192.168.1.1/24 and the
// kernel kept the old prefix.
func TestBatch9BootAddrMatchesExactPrefix(t *testing.T) {
	out := "2: eth0: <BROADCAST,MULTICAST,UP> mtu 1500\n    inet 192.168.1.1/25 brd 192.168.1.127 scope global eth0\n"
	if bootAddrMatches(out, "192.168.1.1/24") {
		t.Fatal("192.168.1.1/25 must not satisfy a configured 192.168.1.1/24")
	}
	if !bootAddrMatches(out, "192.168.1.1/25") {
		t.Fatal("192.168.1.1/25 must satisfy a configured 192.168.1.1/25")
	}
	// A bare IP (no prefix) still matches any prefix for that IP.
	if !bootAddrMatches(out, "192.168.1.1") {
		t.Fatal("a bare 192.168.1.1 must match an installed 192.168.1.1/25")
	}
	// A different host address must not match by substring: .1 must
	// not match an installed .10.
	out10 := "    inet 192.168.1.10/24 brd 192.168.1.255 scope global eth0\n"
	if bootAddrMatches(out10, "192.168.1.1/24") {
		t.Fatal("192.168.1.10/24 must not satisfy a configured 192.168.1.1/24")
	}
	// A dynamic DHCP lease must not satisfy a static configuration, so
	// switching dhcp -> static on the same IP promotes it to valid_lft forever.
	outDyn := "3: enp2s0f1: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n    inet 10.11.5.100/24 brd 10.11.5.255 scope global dynamic noprefixroute enp2s0f1\n       valid_lft 5685sec preferred_lft 2085sec\n"
	if bootAddrMatches(outDyn, "10.11.5.100/24") {
		t.Fatal("dynamic DHCP lease 10.11.5.100/24 must not satisfy a static 10.11.5.100/24 config")
	}
	if bootAddrMatches(outDyn, "10.11.5.100") {
		t.Fatal("dynamic DHCP lease 10.11.5.100/24 must not satisfy a bare static 10.11.5.100 config")
	}
	outStatic := "3: enp2s0f1: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n    inet 10.11.5.100/24 brd 10.11.5.255 scope global noprefixroute enp2s0f1\n       valid_lft forever preferred_lft forever\n"
	if !bootAddrMatches(outStatic, "10.11.5.100/24") {
		t.Fatal("permanent static 10.11.5.100/24 must satisfy 10.11.5.100/24")
	}
}
