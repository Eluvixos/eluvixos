package engine

// Round-5 slice-C virt regression tests (R5-C-M4, R5-C-L4). No live
// QEMU exists in this sandbox: the QEMU processes below are real
// processes whose argv[0] is "qemu-system-x86_64" with the VM marker,
// which is exactly what isQemuProcessForVM inspects in /proc.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// r5cFakeQemu starts a real process whose /proc/<pid>/cmdline looks
// like QEMU for the given VMID, which is exactly what
// isQemuProcessForVM inspects: an argv element "qemu-system-x86_64"
// plus the "vm-<id>" marker (as the value of a key=value arg, the
// form hasVmProcessMarker accepts). The process itself is sh looping
// on sleep, so SIGKILL/SIGTERM behave like a real QEMU for
// stop-verification purposes.
func r5cFakeQemu(t *testing.T, vmid int) *exec.Cmd {
	t.Helper()
	cmd := exec.Command("sh", "-c", "while true; do sleep 1; done",
		"qemu-system-x86_64", "name=vm-"+strconv.Itoa(vmid))
	if err := cmd.Start(); err != nil {
		t.Fatalf("start fake QEMU for VM %d: %v", vmid, err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})
	// Wait until the cmdline is visible in /proc (it is written by
	// exec before Start returns, but poll defensively).
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if isQemuProcessForVM(cmd.Process.Pid, vmid) {
			return cmd
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("fake QEMU for VM %d never appeared as QEMU in /proc", vmid)
	return nil
}

func r5cAssertDead(t *testing.T, cmd *exec.Cmd) {
	t.Helper()
	// A killed child stays a zombie (and still answers kill(pid, 0))
	// until reaped, so death is observed via Wait, not kill(pid, 0).
	done := make(chan struct{})
	go func() {
		_, _ = cmd.Process.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("expected the fake QEMU process (PID %d) to be dead", cmd.Process.Pid)
	}
}

func r5cVirtManager(t *testing.T) (*VirtManager, *TaskManager) {
	t.Helper()
	tm := NewTaskManager()
	vm := NewVirtManager(tm, NewNasManager())
	return vm, tm
}

func r5cWritePidFile(t *testing.T, dir string, vmid, pid int) string {
	t.Helper()
	p := filepath.Join(dir, "vm-"+strconv.Itoa(vmid)+".pid")
	if err := os.WriteFile(p, []byte(strconv.Itoa(pid)+"\n"), 0644); err != nil {
		t.Fatalf("write pidfile: %v", err)
	}
	return p
}

func TestR5C_M4_StopVMForceKillsVerifiedQemu(t *testing.T) {
	oldPidDir := virtPidDir
	virtPidDir = t.TempDir()
	t.Cleanup(func() { virtPidDir = oldPidDir })

	vm, tm := r5cVirtManager(t)
	qemu := r5cFakeQemu(t, 997)
	pidFile := r5cWritePidFile(t, virtPidDir, 997, qemu.Process.Pid)

	upid, err := vm.StopVM(997, true, "root@axonwall")
	if err != nil {
		t.Fatalf("StopVM failed: %v", err)
	}
	rec := bughunt3WaitTask(t, tm, upid)
	if rec.Status != "stopped" || rec.ExitStatus != "OK" {
		t.Fatalf("expected StopVM task to succeed, got status=%s exit=%s", rec.Status, rec.ExitStatus)
	}
	if _, err := os.Stat(pidFile); !os.IsNotExist(err) {
		t.Fatalf("expected StopVM to remove the pidfile, still present")
	}
	r5cAssertDead(t, qemu)
}

func TestR5C_M4_StopVMFindsQemuViaProcScan(t *testing.T) {
	oldPidDir := virtPidDir
	virtPidDir = t.TempDir()
	t.Cleanup(func() { virtPidDir = oldPidDir })

	vm, tm := r5cVirtManager(t)
	qemu := r5cFakeQemu(t, 996)
	// No pidfile at all: the pre-fix code signalled nothing and
	// reported success while QEMU kept running.
	upid, err := vm.StopVM(996, true, "root@axonwall")
	if err != nil {
		t.Fatalf("StopVM failed: %v", err)
	}
	rec := bughunt3WaitTask(t, tm, upid)
	if rec.Status != "stopped" || rec.ExitStatus != "OK" {
		t.Fatalf("expected StopVM task to succeed via /proc scan, got status=%s exit=%s", rec.Status, rec.ExitStatus)
	}
	r5cAssertDead(t, qemu)
}

func TestR5C_M4_StopVMRefusesSuccessWhenQemuSurvives(t *testing.T) {
	// A static fake /proc whose cmdline keeps claiming a QEMU for the
	// VM even after the real process is killed: the stand-in for a
	// D-state/unkillable QEMU, which still shows its cmdline in /proc.
	oldProc := procRootDir
	fakeProc := t.TempDir()
	procRootDir = fakeProc
	t.Cleanup(func() { procRootDir = oldProc })
	oldPidDir := virtPidDir
	virtPidDir = t.TempDir()
	t.Cleanup(func() { virtPidDir = oldPidDir })

	vm, tm := r5cVirtManager(t)
	victim := exec.Command("sleep", "120")
	if err := victim.Start(); err != nil {
		t.Fatalf("start victim process: %v", err)
	}
	t.Cleanup(func() {
		_ = victim.Process.Kill()
		_, _ = victim.Process.Wait()
	})
	pid := victim.Process.Pid
	if err := os.MkdirAll(filepath.Join(fakeProc, strconv.Itoa(pid)), 0755); err != nil {
		t.Fatal(err)
	}
	cmdline := "qemu-system-x86_64\x00-name\x00vm-995\x00"
	if err := os.WriteFile(filepath.Join(fakeProc, strconv.Itoa(pid), "cmdline"), []byte(cmdline), 0644); err != nil {
		t.Fatal(err)
	}
	pidFile := r5cWritePidFile(t, virtPidDir, 995, pid)

	upid, err := vm.StopVM(995, true, "root@axonwall")
	if err != nil {
		t.Fatalf("StopVM failed: %v", err)
	}
	rec := bughunt3WaitTask(t, tm, upid)
	if rec.Status == "stopped" && rec.ExitStatus == "OK" {
		t.Fatalf("StopVM must NOT report success while a QEMU for the VM is still visible in /proc")
	}
	// The pidfile must be left in place: deleting it would let
	// StartVM double-boot the same VMID on the same ZVOL.
	if _, err := os.Stat(pidFile); os.IsNotExist(err) {
		t.Fatalf("StopVM must not delete the pidfile when the stop could not be verified")
	}
}

func TestR5C_L4_ListVMsAndStartVMVerifyPidfile(t *testing.T) {
	oldProc := procRootDir
	fakeProc := t.TempDir()
	procRootDir = fakeProc
	t.Cleanup(func() { procRootDir = oldProc })
	oldPidDir := virtPidDir
	virtPidDir = t.TempDir()
	t.Cleanup(func() { virtPidDir = oldPidDir })

	vm, _ := r5cVirtManager(t)
	vm.vmSpecs[994] = CompiledVmSpec{Name: "recycled-pid-vm"}
	vm.vmSpecs[993] = CompiledVmSpec{Name: "orphaned-qemu-vm"}

	// A recycled PID: the pidfile holds our own test-process PID with
	// a non-QEMU cmdline. ListVMs must report "stopped" and StartVM
	// must not refuse with "already running".
	myPid := os.Getpid()
	if err := os.MkdirAll(filepath.Join(fakeProc, strconv.Itoa(myPid)), 0755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(fakeProc, strconv.Itoa(myPid), "cmdline"), []byte("/usr/sbin/sshd\x00-D\x00"), 0644)
	_ = r5cWritePidFile(t, virtPidDir, 994, myPid)
	statuses := vm.ListVMs()
	for _, st := range statuses {
		if st.VMID == 994 && st.Status != "stopped" {
			t.Fatalf("expected recycled-PID VM 994 to report stopped, got %q (PID %d)", st.Status, st.PID)
		}
	}
	if upid, err := vm.StartVM(994, "root@axonwall"); err != nil {
		if strings.Contains(err.Error(), "already running") {
			t.Fatalf("StartVM must not refuse a stopped VM on a recycled PID: %v", err)
		}
		t.Fatalf("StartVM(994) unexpected error: %v", err)
	} else if upid == "" {
		t.Fatalf("expected StartVM(994) to start a task, got empty UPID")
	}

	// An orphaned QEMU (running, no pidfile) must still show as
	// running under its real PID, and StartVM must refuse it.
	procRootDir = oldProc
	qemu := r5cFakeQemu(t, 993)
	statuses = vm.ListVMs()
	found := false
	for _, st := range statuses {
		if st.VMID == 993 {
			found = true
			if st.Status != "running" {
				t.Fatalf("expected orphaned-QEMU VM 993 to report running, got %q", st.Status)
			}
			if st.PID != qemu.Process.Pid {
				t.Fatalf("expected VM 993 PID %d, got %d", qemu.Process.Pid, st.PID)
			}
		}
	}
	if !found {
		t.Fatalf("VM 993 missing from ListVMs")
	}
	if _, err := vm.StartVM(993, "root@axonwall"); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("expected StartVM(993) to refuse an already-running VM, got err=%v", err)
	}
}
