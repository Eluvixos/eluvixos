package main

import (
	"strings"
	"testing"

	pb "github.com/Eluvixos/eluvixos/apps/eluvixd/gen/agent/v1"
)

// Pre-rename bundles emit the DeckNexus env/caddy files under
// /etc/axonwall/. After the daemon upgrade those exact paths must
// migrate to /etc/eluvixos/ instead of failing every ApplyBundle
// with PermissionDenied (radagast, 93 failed applies post-0.34.1).
func TestValidateBundleFilesLegacyDecknexusMigration(t *testing.T) {
	env := "DECKNEXUS_SESSION_SECRET_FILE=/etc/axonwall/decknexus/session.secret\n" +
		"DECKNEXUS_HEADSCALE_API_KEY_FILE=/etc/axonwall/decknexus/headscale-api.key\n"
	caddy := "import /etc/axonwall/caddy.d/decknexus.caddy\n"
	vfs, err := validateBundleFiles([]*pb.BundleFile{
		{Path: "/etc/axonwall/decknexus/decknexus.env", Content: env, FileMode: 0600},
		{Path: "/etc/axonwall/caddy.d/decknexus.caddy", Content: caddy, FileMode: 0644},
	})
	if err != nil {
		t.Fatalf("legacy decknexus bundle rejected: %v", err)
	}
	if len(vfs) != 2 {
		t.Fatalf("expected 2 validated files, got %d", len(vfs))
	}
	if vfs[0].cleanPath != "/etc/eluvixos/decknexus/decknexus.env" {
		t.Errorf("env not migrated: %s", vfs[0].cleanPath)
	}
	if strings.Contains(vfs[0].file.Content, "/etc/axonwall/") {
		t.Errorf("env content still references legacy tree: %q", vfs[0].file.Content)
	}
	if !strings.Contains(vfs[0].file.Content, "/etc/eluvixos/decknexus/session.secret") {
		t.Errorf("env secret ref not rewritten: %q", vfs[0].file.Content)
	}
	if vfs[1].cleanPath != "/etc/eluvixos/caddy.d/decknexus.caddy" {
		t.Errorf("caddy not migrated: %s", vfs[1].cleanPath)
	}
	if strings.Contains(vfs[1].file.Content, "/etc/axonwall/") {
		t.Errorf("caddy content still references legacy tree: %q", vfs[1].file.Content)
	}
}

// Negative control: only the two exact legacy DeckNexus paths
// migrate. Arbitrary /etc/axonwall/* destinations stay denied.
func TestValidateBundleFilesLegacyAxonwallStillDenied(t *testing.T) {
	denied := []string{
		"/etc/axonwall/evil.conf",
		"/etc/axonwall/decknexus/other.env",
		"/etc/axonwall/decknexus/session.secret",
		"/etc/axonwall/caddy.d/other.caddy",
		"/etc/axonwall/decknexus/../admin.env",
		"/etc/axonwall/admin.env",
	}
	for _, path := range denied {
		_, err := validateBundleFiles([]*pb.BundleFile{{Path: path, Content: "x", FileMode: 0644}})
		if err == nil {
			t.Errorf("expected %s to be rejected", path)
			continue
		}
		if !strings.Contains(err.Error(), "disallowed destination file path") {
			t.Errorf("rejection for %s should name the disallowed path, got: %v", path, err)
		}
	}
}
