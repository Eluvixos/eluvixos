//go:build linux

package engine

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testAutoUpdater(t *testing.T) (*AutoUpdater, *[]string) {
	t.Helper()
	dir := t.TempDir()
	wd := NewWatchdogEngineCustom(filepath.Join(dir, "grubenv"), filepath.Join(dir, "cmdline"))
	wd.releaseChannelPath = filepath.Join(dir, "release-channel")
	if err := os.WriteFile(wd.releaseChannelPath, []byte("stable\n"), 0644); err != nil {
		t.Fatal(err)
	}
	au := NewAutoUpdater(wd, nil)
	au.configPath = filepath.Join(dir, "auto-update.json")
	au.statePath = filepath.Join(dir, "state.json")
	au.auditPath = filepath.Join(dir, "audit.jsonl")
	var events []string
	au.fetchLatest = func(channel string) (string, error) { return "0.26.0", nil }
	au.applyUpdate = func(slot, version string) (string, error) {
		events = append(events, "apply:"+slot+":"+version)
		return "staged", nil
	}
	au.stageKexec = func(slot string) (*KexecStageResult, error) {
		events = append(events, "kexec-stage:"+slot)
		return &KexecStageResult{Target: "Slot " + slot, KernelPath: "/boot/vmlinuz-6.12"}, nil
	}
	au.kexecStatus = func() KexecStatus {
		return KexecStatus{Supported: true, SignedOnly: true, LockdownMode: "integrity"}
	}
	au.runPower = func(args ...string) error {
		events = append(events, "power:"+strings.Join(args, " "))
		return nil
	}
	au.healthOK = func() bool { return true }
	au.installedVer = func() string { return "0.25.1" }
	au.standbySlot = func() string { return "B" }
	au.productName = func() string { return "PowerEdge R630" }
	au.hostname = func() string { return "klaxon" }
	au.now = func() time.Time { return time.Date(2026, 12, 21, 12, 0, 0, 0, time.Local) }
	return au, &events
}

func TestAutoUpdateDefaultsOnAndWarmboots(t *testing.T) {
	au, events := testAutoUpdater(t)
	// No config file at all: default ON.
	status, err := au.CheckOnce()
	if err != nil {
		t.Fatal(err)
	}
	if !status.Enabled || status.RebootPolicy != AutoUpdatePolicyAutoReboot {
		t.Fatalf("defaults not on/auto: %+v", status)
	}
	joined := strings.Join(*events, ",")
	for _, want := range []string{"apply:B:0.26.0", "kexec-stage:B", "power:--no-ask-password kexec"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("events %q missing %q", joined, want)
		}
	}
	if status.State.StagedVersion != "0.26.0" || !status.State.PendingReboot {
		t.Fatalf("state not staged/pending: %+v", status.State)
	}
	audit, _ := os.ReadFile(au.auditPath)
	if !strings.Contains(string(audit), `"event":"staged"`) || !strings.Contains(string(audit), `"event":"kexec-staged"`) {
		t.Fatalf("audit missing entries: %s", audit)
	}
}

func TestAutoUpdateWizardStagesOnly(t *testing.T) {
	au, events := testAutoUpdater(t)
	au.productName = func() string { return "ProLiant DL380 G6" }
	status, err := au.CheckOnce()
	if err != nil {
		t.Fatal(err)
	}
	if !status.RequiresOnSite {
		t.Fatal("DL380 must require on-site reboot")
	}
	joined := strings.Join(*events, ",")
	if !strings.Contains(joined, "apply:B:0.26.0") {
		t.Fatalf("wizard should still stage: %q", joined)
	}
	if strings.Contains(joined, "kexec") || strings.Contains(joined, "power:") {
		t.Fatalf("wizard must never auto warmboot/cold reboot: %q", joined)
	}
	if !strings.Contains(status.State.LastResult, "on site") {
		t.Fatalf("result should explain on-site gate: %q", status.State.LastResult)
	}
}

func TestAutoUpdateDisabledAndStageOnly(t *testing.T) {
	au, events := testAutoUpdater(t)
	off := false
	if _, err := au.SetConfig(AutoUpdateConfig{Enabled: &off}); err != nil {
		t.Fatal(err)
	}
	if _, err := au.CheckOnce(); err != nil {
		t.Fatal(err)
	}
	if len(*events) != 0 {
		t.Fatalf("disabled must do nothing: %v", *events)
	}

	au2, events2 := testAutoUpdater(t)
	if _, err := au2.SetConfig(AutoUpdateConfig{RebootPolicy: AutoUpdatePolicyStageOnly}); err != nil {
		t.Fatal(err)
	}
	if _, err := au2.CheckOnce(); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(*events2, ",")
	if strings.Contains(joined, "power:") || strings.Contains(joined, "kexec-stage") {
		t.Fatalf("stage-only must not reboot: %q", joined)
	}
}

func TestAutoUpdateMaintenanceWindow(t *testing.T) {
	au, events := testAutoUpdater(t)
	// now = 12:00 local; window 02:00-04:00 -> stage only.
	if _, err := au.SetConfig(AutoUpdateConfig{
		RebootPolicy:     AutoUpdatePolicyMaintenanceWindow,
		MaintenanceStart: "02:00",
		MaintenanceEnd:   "04:00",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := au.CheckOnce(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(*events, ","), "power:") {
		t.Fatalf("outside window must not warmboot: %v", *events)
	}
	// Move into the window: pending staged update warmboots
	// without re-staging.
	au.now = func() time.Time { return time.Date(2026, 12, 22, 3, 0, 0, 0, time.Local) }
	before := len(*events)
	if _, err := au.CheckOnce(); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join((*events)[before:], ",")
	if strings.Contains(joined, "apply:") {
		t.Fatalf("pending update must not re-stage: %q", joined)
	}
	if !strings.Contains(joined, "power:--no-ask-password kexec") {
		t.Fatalf("inside window must warmboot: %q", joined)
	}
}

func TestAutoUpdateUnsignedKexecRefused(t *testing.T) {
	au, events := testAutoUpdater(t)
	au.kexecStatus = func() KexecStatus {
		return KexecStatus{Supported: true, SignedOnly: false, LockdownMode: "none"}
	}
	status, err := au.CheckOnce()
	if err == nil {
		t.Fatal("unsigned kexec posture must refuse auto warmboot")
	}
	if strings.Contains(strings.Join(*events, ","), "power:") {
		t.Fatalf("must not reboot: %v", *events)
	}
	if status.State.StagedVersion != "0.26.0" || !status.State.PendingReboot {
		t.Fatalf("update should remain staged pending: %+v", status.State)
	}
}

func TestAutoUpdateKexecFailureColdFallback(t *testing.T) {
	au, events := testAutoUpdater(t)
	au.stageKexec = func(slot string) (*KexecStageResult, error) {
		return nil, errors.New("kexec_file_load: signature rejected")
	}
	if _, err := au.CheckOnce(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(*events, ","), "power:--no-ask-password reboot") {
		t.Fatalf("kexec failure should cold-reboot armed fallback slot: %v", *events)
	}
}

func TestAutoUpdateHealthGateAndFailureCap(t *testing.T) {
	au, events := testAutoUpdater(t)
	au.healthOK = func() bool { return false }
	status, err := au.CheckOnce()
	if err != nil {
		t.Fatal(err)
	}
	if len(*events) != 0 || !strings.Contains(status.State.LastResult, "deferred") {
		t.Fatalf("unhealthy host must defer: %v %+v", *events, status.State)
	}

	au2, _ := testAutoUpdater(t)
	au2.applyUpdate = func(slot, version string) (string, error) {
		return "", errors.New("download failed")
	}
	for i := 0; i < autoUpdateMaxFailuresPerVer; i++ {
		_, _ = au2.CheckOnce()
	}
	status, err = au2.CheckOnce()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(status.State.LastResult, "waiting for a newer release") {
		t.Fatalf("failure cap not enforced: %+v", status.State)
	}
}

func TestAutoUpdateConfirmAfterBoot(t *testing.T) {
	au, _ := testAutoUpdater(t)
	if _, err := au.CheckOnce(); err != nil {
		t.Fatal(err)
	}
	// Simulate reboot into the staged version, healthy.
	au.installedVer = func() string { return "0.26.0" }
	au.fetchLatest = func(channel string) (string, error) { return "0.26.0", nil }
	status, err := au.CheckOnce()
	if err != nil {
		t.Fatal(err)
	}
	if status.State.ConfirmedVersion != "0.26.0" || status.State.PendingReboot {
		t.Fatalf("not confirmed: %+v", status.State)
	}
}

func TestAutoUpdateJitterAndSemver(t *testing.T) {
	a := jitterForHost("gandalf", time.Hour)
	if a != jitterForHost("gandalf", time.Hour) || a < 0 || a >= time.Hour {
		t.Fatalf("jitter not deterministic/bounded: %v", a)
	}
	if jitterForHost("gandalf", time.Hour) == jitterForHost("klaxon", time.Hour) {
		t.Fatal("hosts should spread across jitter window")
	}
	if compareAutoUpdateSemver("0.26.0", "0.25.1") <= 0 ||
		compareAutoUpdateSemver("0.26.0-rc1", "0.26.0") >= 0 ||
		compareAutoUpdateSemver("v1.0.0", "1.0.0") != 0 {
		t.Fatal("semver compare wrong")
	}
	if !inMaintenanceWindow(time.Date(2026, 1, 1, 23, 30, 0, 0, time.Local), "23:00", "01:00") {
		t.Fatal("wrapping window wrong")
	}
	if err := validateAutoUpdateConfig(AutoUpdateConfig{CheckIntervalHours: 24}); err == nil {
		t.Fatal("interval >12h must be rejected (24h pickup guarantee)")
	}
}
