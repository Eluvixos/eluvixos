package engine

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEtckeeperManagerExecution(t *testing.T) {
	tempDir := t.TempDir()
	mgr := NewEtckeeperManager(tempDir)
	mgr.debounceTime = 10 * time.Millisecond

	// Mock execCmd to simulate etckeeper and git without altering host system
	historyMock := "1111222233334444555566667777888899990000|admin|2026-10-19T07:00:00Z|Updated /etc/eluvixos/firewall.yaml\n"

	mgr.execCmd = func(name string, args ...string) *exec.Cmd {
		if name == "which" {
			return exec.Command("true")
		}
		if name == "etckeeper" {
			return exec.Command("true")
		}
		if name == "git" {
			for i, a := range args {
				if a == "status" {
					return exec.Command("echo", "")
				}
				if a == "log" {
					if i+1 < len(args) && args[i+1] == "-1" {
						return exec.Command("echo", "1111222233334444555566667777888899990000|Updated /etc/eluvixos/firewall.yaml|2026-10-19T07:00:00Z")
					}
					return exec.Command("echo", historyMock)
				}
				if a == "diff" {
					return exec.Command("echo", "diff --git a/axonwall/firewall.yaml b/axonwall/firewall.yaml")
				}
			}
		}
		return exec.Command("true")
	}

	if !mgr.IsInstalled() {
		t.Fatalf("expected IsInstalled to return true")
	}

	if err := mgr.Init(); err != nil {
		t.Fatalf("Init failed: %v", err)
	}

	if err := mgr.Commit("Test commit", "admin"); err != nil {
		t.Fatalf("Commit failed: %v", err)
	}

	status := mgr.GetStatus()
	if !status.Installed {
		t.Errorf("expected status.Installed true")
	}

	history, err := mgr.GetHistory(10)
	if err != nil {
		t.Fatalf("GetHistory failed: %v", err)
	}
	if len(history) != 1 {
		t.Fatalf("expected 1 history item, got %d", len(history))
	}
	if history[0].Author != "admin" {
		t.Errorf("expected author 'admin', got %s", history[0].Author)
	}
	if !strings.Contains(history[0].Subject, "Updated /etc/eluvixos/firewall.yaml") {
		t.Errorf("expected subject to contain updated yaml, got %s", history[0].Subject)
	}

	diff, err := mgr.GetDiff("")
	if err != nil {
		t.Fatalf("GetDiff failed: %v", err)
	}
	if !strings.Contains(diff, "diff --git") {
		t.Errorf("expected diff to contain 'diff --git', got: %s", diff)
	}

	// Test GetConfig and UpdateConfig persistence
	updatedCfg, err := mgr.UpdateConfig(EtckeeperConfig{
		VCS:                      "git",
		DailyAutocommit:          false,
		AvoidSpecialFileWarning:  true,
		AvoidCommitBeforeInstall: true,
		HighlevelPackageManager:  "apt",
		LowlevelPackageManager:   "dpkg",
		PushRemote:               "origin",
		GitCommitOptions:         "--quiet",
		AutoCommitOnApply:        false,
		CustomIgnorePatterns:     []string{"zfs/zpool.cache", "axonwall/slot_versions.json"},
	})
	if err != nil {
		t.Fatalf("UpdateConfig failed: %v", err)
	}
	if updatedCfg.DailyAutocommit {
		t.Errorf("expected DailyAutocommit false")
	}
	if !updatedCfg.AvoidSpecialFileWarning || !updatedCfg.AvoidCommitBeforeInstall {
		t.Errorf("expected AvoidSpecialFileWarning and AvoidCommitBeforeInstall true")
	}
	if updatedCfg.PushRemote != "origin" {
		t.Errorf("expected PushRemote 'origin', got %q", updatedCfg.PushRemote)
	}
	if updatedCfg.AutoCommitOnApply {
		t.Errorf("expected AutoCommitOnApply false")
	}
	if len(updatedCfg.CustomIgnorePatterns) != 2 {
		t.Errorf("expected 2 custom ignore patterns, got %v", updatedCfg.CustomIgnorePatterns)
	}
}

func TestEtckeeperHardenedValidation(t *testing.T) {
	tempDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(tempDir, ".git"), 0755); err != nil {
		t.Fatal(err)
	}
	mgr := NewEtckeeperManager(tempDir)
	mgr.execCmd = func(name string, args ...string) *exec.Cmd {
		if name == "git" {
			for _, a := range args {
				if a == "remote" {
					return exec.Command("printf", "origin\nbackup\n")
				}
			}
		}
		return exec.Command("true")
	}

	baseCfg := EtckeeperConfig{
		VCS:                     "git",
		HighlevelPackageManager: "apt",
		LowlevelPackageManager:  "dpkg",
	}

	badRemotes := []string{
		"origin --upload-pack=evil",
		"https://evil.com/repo.git",
		"ext::sh -c id",
		"-evil",
		"origin/sub",
		"origin:sub",
		"a..b",
		"nonexistent-remote",
	}
	for _, r := range badRemotes {
		cfg := baseCfg
		cfg.PushRemote = r
		if _, err := mgr.UpdateConfig(cfg); err == nil {
			t.Fatalf("expected PushRemote %q to be rejected", r)
		}
	}

	badGitOpts := []string{
		"--quiet -c core.fsmonitor=evil",
		"--exec=id",
		"--amend",
		"--no-verify",
		"-F /etc/shadow",
		"--quiet;id",
		"-c",
	}
	for _, opts := range badGitOpts {
		cfg := baseCfg
		cfg.GitCommitOptions = opts
		if _, err := mgr.UpdateConfig(cfg); err == nil {
			t.Fatalf("expected GitCommitOptions %q to be rejected", opts)
		}
	}

	for _, good := range []struct {
		remote string
		opts   string
	}{
		{"", ""},
		{"origin", "--quiet"},
		{"backup", "-q --no-status"},
	} {
		cfg := baseCfg
		cfg.PushRemote = good.remote
		cfg.GitCommitOptions = good.opts
		out, err := mgr.UpdateConfig(cfg)
		if err != nil {
			t.Fatalf("expected remote=%q opts=%q to succeed, got: %v", good.remote, good.opts, err)
		}
		if out.PushRemote != good.remote {
			t.Fatalf("expected PushRemote %q, got %q", good.remote, out.PushRemote)
		}
	}
}
