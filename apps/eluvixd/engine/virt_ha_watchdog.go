package engine

import (
	"log/slog"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const haWatchdogWindow = 10 * time.Minute

// virtWatchdogStartVM is a package seam so unit tests can observe automatic HA
// restarts without invoking QEMU binaries.
var virtWatchdogStartVM = func(m *VirtManager, vmid int, user string) (string, error) {
	return m.StartVM(vmid, user)
}

func (m *VirtManager) setManualStopped(vmid int, stopped bool) {
	m.haMu.Lock()
	defer m.haMu.Unlock()
	if m.manualStopped == nil {
		m.manualStopped = make(map[int]bool)
	}
	if stopped {
		m.manualStopped[vmid] = true
	} else {
		delete(m.manualStopped, vmid)
	}
}

func (m *VirtManager) isManualStopped(vmid int) bool {
	m.haMu.Lock()
	defer m.haMu.Unlock()
	return m.manualStopped[vmid]
}

func (m *VirtManager) isVMRunningOrPaused(spec CompiledVmSpec) bool {
	if strings.TrimSpace(spec.Runtime) == "libvirt" {
		st, _ := libvirtState(spec.VMID)
		return st == "running" || st == "paused"
	}
	pidFile := filepath.Join(virtPidDir, "vm-"+strconv.Itoa(spec.VMID)+".pid")
	if pid := readPidFile(pidFile); pid > 0 && isQemuProcessForVM(pid, spec.VMID) {
		return true
	}
	return findQemuPidForVM(spec.VMID) > 0
}

// StartHAWatchdog starts the Proxmox-style VM HA crash/exit watchdog loop.
func (m *VirtManager) StartHAWatchdog(interval time.Duration) {
	if interval <= 0 {
		interval = 15 * time.Second
	}
	m.haMu.Lock()
	if m.watchdogStop != nil {
		m.haMu.Unlock()
		return
	}
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	m.watchdogStop = stopCh
	m.watchdogDone = doneCh
	m.haMu.Unlock()

	go func() {
		defer close(doneCh)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case now := <-ticker.C:
				m.checkHAWatchdogOnce(now)
			}
		}
	}()
	slog.Info("Started VM HA crash/watchdog auto-restart loop", "interval", interval.String())
}

// StopHAWatchdog stops the VM HA crash watchdog loop and waits for exit.
func (m *VirtManager) StopHAWatchdog() {
	m.haMu.Lock()
	stopCh := m.watchdogStop
	doneCh := m.watchdogDone
	m.watchdogStop = nil
	m.watchdogDone = nil
	m.haMu.Unlock()

	if stopCh != nil {
		close(stopCh)
		if doneCh != nil {
			<-doneCh
		}
	}
}

// checkHAWatchdogOnce inspects all registered VMs with haRestartPolicy in
// {"on-failure", "always"} and automatically restarts crashed/stopped ones
// within the per-window restart limit unless manually stopped.
func (m *VirtManager) checkHAWatchdogOnce(now time.Time) []int {
	m.mu.RLock()
	candidates := make([]CompiledVmSpec, 0, len(m.vmSpecs))
	for _, spec := range m.vmSpecs {
		policy := strings.ToLower(strings.TrimSpace(spec.HaRestartPolicy))
		if spec.IsTemplate || (policy != "on-failure" && policy != "always") {
			continue
		}
		candidates = append(candidates, spec)
	}
	m.mu.RUnlock()

	var restarted []int
	cutoff := now.Add(-haWatchdogWindow)

	for _, spec := range candidates {
		if m.isStartingVM(spec.VMID) || m.isManualStopped(spec.VMID) {
			continue
		}
		if m.isVMRunningOrPaused(spec) {
			continue
		}

		maxRestarts := spec.HaMaxRestarts
		if maxRestarts <= 0 {
			maxRestarts = 5
		}

		m.haMu.Lock()
		if m.restartHistory == nil {
			m.restartHistory = make(map[int][]time.Time)
		}
		recent := m.restartHistory[spec.VMID][:0]
		for _, ts := range m.restartHistory[spec.VMID] {
			if ts.After(cutoff) {
				recent = append(recent, ts)
			}
		}
		if len(recent) >= maxRestarts {
			m.restartHistory[spec.VMID] = recent
			m.haMu.Unlock()
			slog.Warn("VM HA watchdog backoff limit reached; skipping restart",
				"vmid", spec.VMID,
				"name", spec.Name,
				"restartsInWindow", len(recent),
				"maxRestarts", maxRestarts,
			)
			continue
		}
		m.restartHistory[spec.VMID] = append(recent, now)
		m.haMu.Unlock()

		slog.Warn("VM HA watchdog restarting stopped/crashed VM",
			"vmid", spec.VMID,
			"name", spec.Name,
			"policy", spec.HaRestartPolicy,
		)
		if _, err := virtWatchdogStartVM(m, spec.VMID, "ha-watchdog@axonwall"); err != nil {
			slog.Error("VM HA watchdog failed to restart VM", "vmid", spec.VMID, "error", err)
			continue
		}
		restarted = append(restarted, spec.VMID)
	}
	return restarted
}
