package engine

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestValidateCompanionServiceSpecRejectsShellsAndTraversal(t *testing.T) {
	valid := UkiCompanionServiceSpec{
		ID:        "rosenpass-pq",
		Binary:    "/usr/bin/rosenpass",
		Args:      []string{"exchange-config", "/etc/axonwall/rosenpass.toml"},
		Restart:   "on-failure",
		AutoStart: false,
	}
	if err := ValidateCompanionServiceSpec(valid); err != nil {
		t.Fatalf("expected valid spec to pass: %v", err)
	}

	for _, bad := range []UkiCompanionServiceSpec{
		{ID: "bad", Binary: "/bin/sh"},
		{ID: "bad2", Binary: "/usr/bin/bash"},
		{ID: "bad3", Binary: "/usr/bin/../sbin/init"},
		{ID: "bad4", Binary: "/tmp/evil"},
		{ID: "bad5", Binary: "/usr/bin/agent", Restart: "unknown"},
	} {
		if err := ValidateCompanionServiceSpec(bad); err == nil {
			t.Fatalf("expected spec %+v to fail validation", bad)
		}
	}
}

func TestCompanionSupervisorLifecycle(t *testing.T) {
	tmpRoot := t.TempDir()
	binDir := filepath.Join(tmpRoot, "usr", "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	// Compile a tiny dedicated Go sleeper binary rather than copying /bin/sleep,
	// because Ubuntu 24.04+ uses Rust uutils-coreutils multicall sleep which rejects
	// renamed argv[0] ("unknown program 'dummy-daemon'").
	srcFile := filepath.Join(t.TempDir(), "sleeper.go")
	const sleeperSrc = "package main\nimport \"time\"\nfunc main() { time.Sleep(30 * time.Second) }\n"
	if err := os.WriteFile(srcFile, []byte(sleeperSrc), 0o600); err != nil {
		t.Fatalf("write sleeper.go: %v", err)
	}
	dstBin := filepath.Join(binDir, "dummy-daemon")
	if out, err := exec.Command("go", "build", "-o", dstBin, srcFile).CombinedOutput(); err != nil {
		t.Fatalf("build dummy-daemon: %v (%s)", err, string(out))
	}

	manifest := &UkiEmbeddedManifest{
		SchemaVersion: 1,
		SKU:           "sku-vm-virtio",
		Plugins:       []string{"rosenpass"},
		Services: []UkiCompanionServiceSpec{
			{
				ID:        "dummy-auto",
				Binary:    "/usr/bin/dummy-daemon",
				Args:      []string{"30"},
				Restart:   "never",
				AutoStart: true,
			},
			{
				ID:        "dummy-opt",
				Binary:    "/usr/bin/dummy-daemon",
				Args:      []string{"30"},
				Restart:   "never",
				AutoStart: false,
			},
		},
	}

	sup := NewCompanionSupervisor(manifest)
	sup.rootDir = tmpRoot
	defer sup.Stop()

	if err := sup.ApplyDesiredEnabled(nil, nil); err != nil {
		t.Fatalf("ApplyDesiredEnabled: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for sup.RunningCount() != 1 && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
	if sup.RunningCount() != 1 {
		t.Fatalf("expected 1 running companion, got %d", sup.RunningCount())
	}

	// Enable optional service dynamically
	if err := sup.ApplyDesiredEnabled([]string{"dummy-opt"}, nil); err != nil {
		t.Fatalf("enable dummy-opt: %v", err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for sup.RunningCount() != 2 && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
	if sup.RunningCount() != 2 {
		t.Fatalf("expected 2 running companions, got %d", sup.RunningCount())
	}

	sup.Stop()
	if sup.RunningCount() != 0 {
		t.Fatalf("expected 0 running companions after Stop, got %d", sup.RunningCount())
	}
}
