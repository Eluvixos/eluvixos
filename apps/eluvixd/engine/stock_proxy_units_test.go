package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Lab 2026-12-15: stock caddy.service / nginx default site held
// :80 against the daemon IAP caddy.
func TestRemoveStockNginxDefaultSite(t *testing.T) {
	dir := t.TempDir()
	orig := nginxSitesEnabledDir
	nginxSitesEnabledDir = dir
	t.Cleanup(func() { nginxSitesEnabledDir = orig })

	// No default site: no-op.
	if removed, err := RemoveStockNginxDefaultSite(); removed || err != nil {
		t.Fatalf("expected no-op, got removed=%v err=%v", removed, err)
	}

	// Stock symlink: removed.
	if err := os.Symlink("../sites-available/default", filepath.Join(dir, "default")); err != nil {
		t.Fatal(err)
	}
	removed, err := RemoveStockNginxDefaultSite()
	if err != nil || !removed {
		t.Fatalf("expected stock default site removed, got removed=%v err=%v", removed, err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "default")); !os.IsNotExist(err) {
		t.Fatalf("default site still present: %v", err)
	}

	// Operator regular file: left alone.
	if err := os.WriteFile(filepath.Join(dir, "default"), []byte("server {}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if removed, err := RemoveStockNginxDefaultSite(); removed || err != nil {
		t.Fatalf("regular file must be left alone, got removed=%v err=%v", removed, err)
	}

	// Symlink elsewhere: left alone.
	if err := os.Remove(filepath.Join(dir, "default")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../sites-available/mysite", filepath.Join(dir, "default")); err != nil {
		t.Fatal(err)
	}
	if removed, err := RemoveStockNginxDefaultSite(); removed || err != nil {
		t.Fatalf("non-stock symlink must be left alone, got removed=%v err=%v", removed, err)
	}
}

func TestMaskStockCaddyUnit(t *testing.T) {
	if !systemctlAvailable() {
		t.Skip("systemctl not available in this environment")
	}
	orig := stockUnitRunner
	t.Cleanup(func() { stockUnitRunner = orig })

	var calls []string
	stockUnitRunner = func(args ...string) error {
		calls = append(calls, strings.Join(args, " "))
		return nil
	}
	if err := MaskStockCaddyUnit(); err != nil {
		t.Fatalf("MaskStockCaddyUnit: %v", err)
	}
	if len(calls) != 1 || !strings.Contains(calls[0], "mask --now caddy.service") {
		t.Fatalf("expected systemctl mask --now caddy.service, got %v", calls)
	}
}
