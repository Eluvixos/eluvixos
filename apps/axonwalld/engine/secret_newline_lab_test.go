package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Lab 2026-12-15: ensureRandomSecretFile wrote secret+"\n" and
// OpenLDAP's -y flag does not strip the newline, so every daemon
// LDAP bind presented the wrong password (Invalid credentials 49).
func TestEnsureRandomSecretFileNoTrailingNewline(t *testing.T) {
	path := filepath.Join(t.TempDir(), "daemon.pw")
	cred, err := ensureRandomSecretFile(path)
	if err != nil {
		t.Fatalf("ensureRandomSecretFile: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read secret file: %v", err)
	}
	if string(data) != cred {
		t.Fatalf("secret file must contain exactly the credential for -y consumers, got %q want %q", data, cred)
	}
	if strings.HasSuffix(string(data), "\n") {
		t.Fatalf("secret file must not end with a newline: %q", data)
	}
}

// Files written by older builds (trailing newline) are normalized
// in place so deployed hosts self-heal on the next bootstrap.
func TestEnsureRandomSecretFileNormalizesLegacyNewline(t *testing.T) {
	path := filepath.Join(t.TempDir(), "daemon.pw")
	legacy := "0123456789abcdef0123456789abcdef0123456789abcdef"
	if err := os.WriteFile(path, []byte(legacy+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cred, err := ensureRandomSecretFile(path)
	if err != nil {
		t.Fatalf("ensureRandomSecretFile: %v", err)
	}
	if cred != legacy {
		t.Fatalf("credential changed during normalization: %q", cred)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != legacy {
		t.Fatalf("legacy file not normalized, got %q", data)
	}
}
