package main

import (
	"os"
	"path/filepath"
	"testing"

	pb "github.com/Eluvixos/eluvixos/apps/eluvixd/gen/agent/v1"
)

func TestPasswordHistoryExcludedFromLkgAndBundles(t *testing.T) {
	bundleDir := t.TempDir()
	etcDir := filepath.Join(t.TempDir(), "etc-axonwall")
	persistDir := filepath.Join(t.TempDir(), "persist-etc-axonwall")
	if err := os.MkdirAll(etcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(persistDir, 0o755); err != nil {
		t.Fatal(err)
	}

	origSrc := lkgConfigSrcDirs
	origDst := lkgConfigDstDirs
	lkgConfigSrcDirs = []string{persistDir, etcDir}
	lkgConfigDstDirs = []string{etcDir, persistDir}
	defer func() {
		lkgConfigSrcDirs = origSrc
		lkgConfigDstDirs = origDst
	}()

	// Write normal config + sensitive password-history.json (0600) + login-failures.json (0660)
	if err := os.WriteFile(filepath.Join(etcDir, "system.yaml"), []byte("hostname: test\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	histPath := filepath.Join(etcDir, "password-history.json")
	if err := os.WriteFile(histPath, []byte(`{"version":1,"users":{"local:a":["scrypt$00$00"]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	loginPath := filepath.Join(etcDir, "login-failures.json")
	if err := os.WriteFile(loginPath, []byte(`{"users":{}}`), 0o660); err != nil {
		t.Fatal(err)
	}

	// Snapshot must NOT copy password-history.json or login-failures.json into LKG
	snapshotLkgConfig(bundleDir)
	for _, excluded := range []string{"password-history.json", "login-failures.json"} {
		if _, err := os.Stat(filepath.Join(bundleDir, "lkg-config", excluded)); err == nil {
			t.Fatalf("excluded auth file %s was copied into LKG snapshot", excluded)
		}
	}

	// Add a new password-history entry after the LKG snapshot and trigger rollback:
	// rollback must NOT delete password-history.json or widen its 0600 permissions.
	if err := os.WriteFile(filepath.Join(etcDir, "system.yaml"), []byte("hostname: broken\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if !restoreLkgConfig(bundleDir) {
		t.Fatal("expected restoreLkgConfig to restore system.yaml")
	}
	fi, err := os.Stat(histPath)
	if err != nil {
		t.Fatalf("password-history.json was deleted by restoreLkgConfig: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("password-history.json permissions changed on LKG rollback: got %o want 0600", fi.Mode().Perm())
	}
	if _, err := os.Stat(loginPath); err != nil {
		t.Fatalf("login-failures.json was deleted by restoreLkgConfig: %v", err)
	}

	// validateBundleFiles must refuse bundles overwriting password-history.json or login-failures.json
	for _, protected := range []string{"/etc/eluvixos/password-history.json", "/etc/eluvixos/login-failures.json"} {
		if _, err := validateBundleFiles([]*pb.BundleFile{{Path: protected, Content: "{}", FileMode: 0o600}}); err == nil {
			t.Fatalf("expected validateBundleFiles to reject protected file %s", protected)
		}
	}
}
