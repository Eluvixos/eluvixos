package engine

import (
	"slices"
	"strings"
	"testing"
)

// Lab 2026-12-15: daemon apt installs hung on a conffile prompt
// holding the dpkg lock; later installs failed exit 100.
func TestAptGetArgsNoninteractive(t *testing.T) {
	args := aptGetArgs("install", "zsh", "haproxy")
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"install -y --no-install-recommends",
		"Dpkg::Options::=--force-confold",
		"Dpkg::Options::=--force-confdef",
		"DPkg::Lock::Timeout=300",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("aptGetArgs missing %q in %q", want, joined)
		}
	}
	if args[len(args)-2] != "zsh" || args[len(args)-1] != "haproxy" {
		t.Errorf("packages must come last, got %v", args)
	}

	remove := aptGetArgs("remove", "zsh")
	if slices.Contains(remove, "--no-install-recommends") {
		t.Errorf("remove must not carry --no-install-recommends: %v", remove)
	}
	if !strings.Contains(strings.Join(remove, " "), "--force-confold") {
		t.Errorf("remove must be noninteractive too: %v", remove)
	}
}

func TestAptNoninteractiveEnv(t *testing.T) {
	t.Setenv("DEBIAN_FRONTEND", "dialog")
	env := aptNoninteractiveEnv()
	count := 0
	for _, kv := range env {
		if strings.HasPrefix(kv, "DEBIAN_FRONTEND=") {
			count++
			if kv != "DEBIAN_FRONTEND=noninteractive" {
				t.Errorf("unexpected DEBIAN_FRONTEND entry %q", kv)
			}
		}
	}
	if count != 1 {
		t.Errorf("expected exactly one DEBIAN_FRONTEND entry, got %d", count)
	}
}
