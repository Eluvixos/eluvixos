package engine

import (
	"os"
	"path/filepath"
	"testing"
)

// Regression: os.WriteFile perm is create-only, so rewriting a
// pre-existing 0644 file with a 0600/0640 secret left it
// world-readable (named.conf TSIG leak, CI 2026-12-13). The
// pre-existing file is chmodded explicitly so the precondition does
// not depend on the test runner's umask (sandbox umask 0007 masked
// the bug locally: 0644 &^ 0007 == 0640).
func TestWriteSecretFileTightensPreExistingFile(t *testing.T) {
	for _, perm := range []os.FileMode{0o600, 0o640} {
		path := filepath.Join(t.TempDir(), "secret")
		if err := os.WriteFile(path, []byte("old\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := writeSecretFile(path, []byte("new-secret\n"), perm); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != perm {
			t.Fatalf("mode = %o, want %o", info.Mode().Perm(), perm)
		}
		data, _ := os.ReadFile(path)
		if string(data) != "new-secret\n" {
			t.Fatalf("content = %q", data)
		}
	}
}

func TestWriteSecretFileCreatesWithExactMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret")
	if err := writeSecretFile(path, []byte("s\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("mode = %o, want 640", info.Mode().Perm())
	}
}
