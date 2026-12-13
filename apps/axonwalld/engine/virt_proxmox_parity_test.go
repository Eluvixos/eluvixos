package engine

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestVirtHAWatchdogAutoRestartAndManualStopSuppression(t *testing.T) {
	tmp := t.TempDir()
	origSpecs := VirtSpecsPath
	origPid := virtPidDir
	VirtSpecsPath = filepath.Join(tmp, "virt-specs.json")
	virtPidDir = filepath.Join(tmp, "pids")
	t.Cleanup(func() {
		VirtSpecsPath = origSpecs
		virtPidDir = origPid
	})

	var restarts []int
	origStart := virtWatchdogStartVM
	virtWatchdogStartVM = func(m *VirtManager, vmid int, user string) (string, error) {
		restarts = append(restarts, vmid)
		return "UPID:test:0", nil
	}
	t.Cleanup(func() { virtWatchdogStartVM = origStart })

	tm := NewTaskManager()
	vmMgr := NewVirtManager(tm, nil)
	if err := vmMgr.RegisterVMSpec(CompiledVmSpec{
		VMID:            201,
		Name:            "ha-vm",
		Cores:           2,
		MemoryMb:        2048,
		HaRestartPolicy: "on-failure",
		HaMaxRestarts:   2,
	}); err != nil {
		t.Fatalf("RegisterVMSpec 201 failed: %v", err)
	}
	if err := vmMgr.RegisterVMSpec(CompiledVmSpec{
		VMID:            202,
		Name:            "manual-vm",
		Cores:           2,
		MemoryMb:        2048,
		HaRestartPolicy: "always",
		HaMaxRestarts:   3,
	}); err != nil {
		t.Fatalf("RegisterVMSpec 202 failed: %v", err)
	}
	vmMgr.setManualStopped(202, true)

	now := time.Now()
	got1 := vmMgr.checkHAWatchdogOnce(now)
	if len(got1) != 1 || got1[0] != 201 {
		t.Fatalf("expected only VM 201 restarted (202 manually stopped), got %v", got1)
	}
	got2 := vmMgr.checkHAWatchdogOnce(now.Add(10 * time.Second))
	if len(got2) != 1 || got2[0] != 201 {
		t.Fatalf("expected second restart within maxRestarts=2, got %v", got2)
	}
	// Third restart within window must be capped at HaMaxRestarts=2.
	got3 := vmMgr.checkHAWatchdogOnce(now.Add(20 * time.Second))
	if len(got3) != 0 {
		t.Fatalf("expected restart cap to block 3rd restart in window, got %v", got3)
	}
	if len(restarts) != 2 {
		t.Fatalf("expected 2 start invocations total, got %d", len(restarts))
	}
}

func TestVirtBackupSchedulerPersistenceAndDueExecution(t *testing.T) {
	tmp := t.TempDir()
	origSpecs := VirtSpecsPath
	origSched := VirtBackupSchedulesPath
	VirtSpecsPath = filepath.Join(tmp, "virt-specs.json")
	VirtBackupSchedulesPath = filepath.Join(tmp, "virt-backup-schedules.json")
	t.Cleanup(func() {
		VirtSpecsPath = origSpecs
		VirtBackupSchedulesPath = origSched
	})

	var ran []string
	var pruned []string
	origRun := virtSchedRunBackup
	origPrune := virtSchedPruneBackups
	virtSchedRunBackup = func(m *VirtManager, targetType string, targetID int, pool, destType, user string) (string, error) {
		ran = append(ran, targetType+":"+string(rune('0'+targetID%10)))
		return "UPID:backup", nil
	}
	virtSchedPruneBackups = func(m *VirtManager, pool string, keepLast int) ([]string, error) {
		pruned = append(pruned, pool)
		return nil, nil
	}
	t.Cleanup(func() {
		virtSchedRunBackup = origRun
		virtSchedPruneBackups = origPrune
	})

	tm := NewTaskManager()
	vmMgr := NewVirtManager(tm, nil)
	_ = vmMgr.RegisterVMSpec(CompiledVmSpec{VMID: 105, Name: "db-vm", Cores: 2, MemoryMb: 1024})

	saved, err := vmMgr.UpsertBackupSchedule(VirtBackupSchedule{
		ID:            "nightly-tank",
		Name:          "Nightly VM backups",
		Enabled:       true,
		TargetType:    "vm",
		TargetIDs:     []int{105},
		Pool:          "tank",
		DestType:      "local",
		IntervalHours: 12,
		KeepLast:      5,
	})
	if err != nil {
		t.Fatalf("UpsertBackupSchedule failed: %v", err)
	}
	if saved.ID != "nightly-tank" {
		t.Fatalf("unexpected schedule id %q", saved.ID)
	}

	// Reload from disk into a fresh VirtManager to confirm persistence.
	vmMgr2 := NewVirtManager(tm, nil)
	_ = vmMgr2.RegisterVMSpec(CompiledVmSpec{VMID: 105, Name: "db-vm", Cores: 2, MemoryMb: 1024})
	list := vmMgr2.ListBackupSchedules()
	if len(list) != 1 || list[0].KeepLast != 5 {
		t.Fatalf("expected persisted schedule with keepLast=5, got %+v", list)
	}

	t0 := time.Unix(1700000000, 0)
	executed := vmMgr2.runDueBackupSchedulesOnce(t0)
	if len(executed) != 1 || executed[0] != "nightly-tank" || len(ran) != 1 || len(pruned) != 1 {
		t.Fatalf("expected due backup + GFS prune, executed=%v ran=%v pruned=%v", executed, ran, pruned)
	}

	// Running 1 hour later (interval=12h) must skip.
	if again := vmMgr2.runDueBackupSchedulesOnce(t0.Add(1 * time.Hour)); len(again) != 0 {
		t.Fatalf("expected schedule not due after 1h, got %v", again)
	}

	// Running 13 hours later must fire again.
	if after13 := vmMgr2.runDueBackupSchedulesOnce(t0.Add(13 * time.Hour)); len(after13) != 1 {
		t.Fatalf("expected schedule due after 13h, got %v", after13)
	}
}

func TestParseProxmoxQmConfAndImportValidation(t *testing.T) {
	qm := `
name: prod-router-01
cores: 4
sockets: 2
memory: 8192
bios: ovmf
cpu: host
ostype: l26
agent: 1
onboot: 1
net0: virtio=BC:24:11:AA:BB:CC,bridge=vmbr0,tag=20
net1: e1000=BC:24:11:AA:BB:CD,bridge=vmbr1
ide2: local:iso/debian-12.iso,media=cdrom
scsi0: local-zfs:vm-210-disk-0,size=64G
virtio1: tank:vm-210-disk-1,size=1T
[pre-upgrade]
cores: 2
`
	plan, err := ParseProxmoxQmConf(qm)
	if err != nil {
		t.Fatalf("ParseProxmoxQmConf failed: %v", err)
	}
	if plan.Name != "prod-router-01" || plan.Cores != 4 || plan.Sockets != 2 || plan.MemoryMb != 8192 {
		t.Fatalf("unexpected compute fields: %+v", plan)
	}
	if plan.Bios != "ovmf" || !plan.Agent || !plan.Autostart {
		t.Fatalf("expected ovmf + agent + autostart, got %+v", plan)
	}
	if len(plan.Nics) != 2 || plan.Nics[0].Bridge != "vmbr0" || plan.Nics[0].VlanTag != 20 {
		t.Fatalf("unexpected NICs: %+v", plan.Nics)
	}
	if len(plan.Disks) != 2 || plan.Disks[0].SizeGb != 64 || plan.Disks[1].SizeGb != 1024 {
		t.Fatalf("expected 2 non-cdrom disks (64G, 1024G), got %+v", plan.Disks)
	}

	tmp := t.TempDir()
	origSpecs := VirtSpecsPath
	VirtSpecsPath = filepath.Join(tmp, "virt-specs.json")
	t.Cleanup(func() { VirtSpecsPath = origSpecs })

	tm := NewTaskManager()
	vmMgr := NewVirtManager(tm, nil)

	dry, err := vmMgr.ImportProxmoxVM(ProxmoxImportRequest{
		VMID:   210,
		Pool:   "tank",
		QmConf: qm,
		DryRun: true,
	}, "admin")
	if err != nil {
		t.Fatalf("DryRun ImportProxmoxVM failed: %v", err)
	}
	if !dry.DryRun || dry.Spec.Bios != "uefi" || len(dry.Spec.Disks) != 2 || dry.Spec.VlanTags["tap210i0"] != 20 {
		t.Fatalf("unexpected dry-run spec: %+v", dry.Spec)
	}

	// Path traversal / outside allowed directories must fail closed.
	_, err = vmMgr.ImportProxmoxVM(ProxmoxImportRequest{
		VMID:     211,
		Pool:     "tank",
		QmConf:   qm,
		DiskPath: "/etc/shadow",
		DryRun:   true,
	}, "admin")
	if err == nil || !strings.Contains(err.Error(), "outside permitted directories") {
		t.Fatalf("expected path containment error for /etc/shadow, got %v", err)
	}
}
