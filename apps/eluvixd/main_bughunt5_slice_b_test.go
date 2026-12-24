package main

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// R5-B-M2 (A-M14 residual): the request ctx is threaded into
// subsystem applies, and a timed-out or abandoned apply is
// reported as an orphan whose late side effects are reverted by
// re-applying the rolled-back subsystem state — not merely logged.

func TestR5B2SubsystemApplyTimeoutCancelsAndOrphans(t *testing.T) {
	origTimeout := subsystemApplyTimeout
	subsystemApplyTimeout = 100 * time.Millisecond
	defer func() { subsystemApplyTimeout = origTimeout }()

	cancelled := make(chan struct{})
	secondStarted := atomic.Bool{}
	applies := []pendingSubsystemApply{
		{
			name: "slow config",
			apply: func(ctx context.Context) error {
				select {
				case <-ctx.Done():
					close(cancelled)
					return ctx.Err()
				case <-time.After(5 * time.Second):
					t.Error("timed-out apply was not cancelled; it ran to completion")
					return nil
				}
			},
		},
		{
			name: "queued successor",
			apply: func(ctx context.Context) error {
				secondStarted.Store(true)
				return nil
			},
		},
	}

	start := time.Now()
	err, orphan := runSubsystemApplies(context.Background(), applies)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("runSubsystemApplies succeeded despite the apply hanging past its timeout")
	}
	if !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("timeout error did not name the timeout, got: %v", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("runSubsystemApplies took %v; the timeout must bound the wait", elapsed)
	}
	if orphan == nil {
		t.Fatal("timed-out apply was not reported as an orphan")
	}
	if orphan.name != "slow config" {
		t.Fatalf("orphan name = %q, want %q", orphan.name, "slow config")
	}
	select {
	case <-cancelled:
	case <-time.After(2 * time.Second):
		t.Fatal("the timed-out apply did not observe ctx cancellation")
	}
	if secondStarted.Load() {
		t.Fatal("the queued successor apply started after the first apply timed out")
	}
	// Drain the orphan's late result (the apply already sent it
	// into the buffered channel when ctx fired) so its goroutine
	// exits.
	<-orphan.done
	orphan.cancel()
}

func TestR5B2SubsystemApplyAbandonedOnParentCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	started := atomic.Bool{}
	applies := []pendingSubsystemApply{
		{
			name: "never started",
			apply: func(ctx context.Context) error {
				started.Store(true)
				return nil
			},
		},
	}
	err, orphan := runSubsystemApplies(ctx, applies)
	if err == nil || !strings.Contains(err.Error(), "abandoned") {
		t.Fatalf("cancelled parent ctx should abandon the bundle, got err=%v orphan=%v", err, orphan)
	}
	if orphan != nil {
		t.Fatal("no apply started, so there must be no orphan")
	}
	if started.Load() {
		t.Fatal("the apply started despite the parent ctx already being cancelled")
	}
}

func TestR5B2SubsystemAppliesPassCtxThrough(t *testing.T) {
	ran := atomic.Bool{}
	applies := []pendingSubsystemApply{
		{
			name: "fast config",
			apply: func(ctx context.Context) error {
				if err := ctx.Err(); err != nil {
					return err
				}
				ran.Store(true)
				return nil
			},
		},
	}
	if err, orphan := runSubsystemApplies(context.Background(), applies); err != nil || orphan != nil {
		t.Fatalf("fast apply should succeed with no orphan, got err=%v orphan=%v", err, orphan)
	}
	if !ran.Load() {
		t.Fatal("fast apply did not run")
	}
}

func TestR5B2OrphanWatcherReconverges(t *testing.T) {
	s := batch4TestServer(t)
	batch4StopTimer(t, s)

	decisions := make(chan struct {
		name    string
		skipped bool
		err     error
	}, 1)
	origHook := testOrphanReconverged
	testOrphanReconverged = func(name string, skipped bool, err error) {
		decisions <- struct {
			name    string
			skipped bool
			err     error
		}{name, skipped, err}
	}
	t.Cleanup(func() { testOrphanReconverged = origHook })

	done := make(chan error, 1)
	orphan := &orphanedSubsystemApply{name: "late config", done: done, cancel: func() {}}
	s.watchOrphanedSubsystemApply(orphan, s.activeHash)
	done <- nil // the orphan finished late, successfully.

	select {
	case d := <-decisions:
		if d.name != "late config" || d.skipped {
			t.Fatalf("watcher decision = %+v, want name=%q skipped=false", d, "late config")
		}
		if d.err != nil {
			t.Fatalf("re-convergence failed: %v", d.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("orphan watcher did not re-converge after the late apply finished")
	}

	// The watcher must release applyMu once done.
	deadline := time.Now().Add(2 * time.Second)
	for {
		if s.applyMu.TryLock() {
			s.applyMu.Unlock()
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("applyMu still held after the orphan watcher finished")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestR5B2OrphanWatcherSkipsWhenSuperseded(t *testing.T) {
	s := batch4TestServer(t)
	batch4StopTimer(t, s)

	decisions := make(chan struct {
		name    string
		skipped bool
		err     error
	}, 1)
	origHook := testOrphanReconverged
	testOrphanReconverged = func(name string, skipped bool, err error) {
		decisions <- struct {
			name    string
			skipped bool
			err     error
		}{name, skipped, err}
	}
	t.Cleanup(func() { testOrphanReconverged = origHook })

	done := make(chan error, 1)
	orphan := &orphanedSubsystemApply{name: "late config", done: done, cancel: func() {}}
	s.watchOrphanedSubsystemApply(orphan, s.activeHash)
	// A newer bundle lands before the orphan finishes.
	s.mu.Lock()
	s.activeHash = "newer-bundle-hash"
	s.mu.Unlock()
	done <- nil

	select {
	case d := <-decisions:
		if d.name != "late config" || !d.skipped {
			t.Fatalf("watcher decision = %+v, want name=%q skipped=true", d, "late config")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("orphan watcher did not decide after the late apply finished")
	}
}
