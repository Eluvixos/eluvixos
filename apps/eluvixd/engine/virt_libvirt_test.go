package engine

import (
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func waitTaskForTest(t *testing.T, mgr *TaskManager, upid string) *TaskRecord {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		task, err := mgr.GetTask(upid)
		if err == nil && task != nil && task.Status != "running" {
			return task
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for task %s", upid)
	return nil
}

func TestBuildLibvirtDomainXMLAndEscaping(t *testing.T) {
	origKvmAvailable := kvmAvailable
	kvmAvailable = func() bool { return true }
	defer func() { kvmAvailable = origKvmAvailable }()

	spec := CompiledVmSpec{
		VMID:       205,
		Name:       "edge<&'lab\"",
		Runtime:    "libvirt",
		Binary:     "/usr/bin/qemu-system-x86_64",
		Sockets:    2,
		Cores:      4,
		MemoryMb:   4096,
		Bios:       "ovmf",
		SecureBoot: true,
		Tpm2:       true,
		Agent:      true,
		Watchdog:   "i6300esb",
		Disks: []VmDisk{
			{
				ID:      "virtio0",
				Name:    "root",
				Pool:    "tank",
				SizeGb:  32,
				Bus:     "virtio",
				Cache:   "none",
				Discard: true,
			},
		},
		Nics: []CompiledVmNicSpec{
			{
				ID:      "net0",
				Bridge:  "br-lan",
				VlanTag: 20,
				Model:   "virtio",
				Mac:     "52:54:00:aa:bb:cc",
			},
		},
	}

	xmlStr, err := BuildLibvirtDomainXML(spec, "tank")
	if err != nil {
		t.Fatalf("BuildLibvirtDomainXML failed: %v", err)
	}

	var parsed xmlLibvirtDomain
	if err := xml.Unmarshal([]byte(xmlStr), &parsed); err != nil {
		t.Fatalf("generated XML failed encoding/xml round-trip: %v\n%s", err, xmlStr)
	}

	if parsed.Name != "axonwall-vm-205" {
		t.Fatalf("expected domain name axonwall-vm-205, got %q", parsed.Name)
	}
	if parsed.UUID != libvirtDomainUUID(205) || len(parsed.UUID) != 36 {
		t.Fatalf("expected deterministic 36-char UUID %q, got %q", libvirtDomainUUID(205), parsed.UUID)
	}
	if parsed.Title != "edge<&'lab\"" {
		t.Fatalf("expected unescaped title round-trip 'edge<&'lab\"', got %q", parsed.Title)
	}
	if !strings.Contains(xmlStr, "&lt;") || !strings.Contains(xmlStr, "&amp;") {
		t.Fatalf("expected raw XML to escape special chars in title:\n%s", xmlStr)
	}
	if parsed.OS.Type.Machine != "q35" || parsed.OS.Loader == nil || parsed.OS.Nvram == nil || parsed.OS.Nvram.Value != "/var/lib/libvirt/qemu/nvram/axonwall-vm-205_VARS.fd" {
		t.Fatalf("expected q35 + OVMF loader + NVRAM under /var/lib/libvirt/qemu/nvram, got %+v", parsed.OS)
	}
	if parsed.CPU.Mode != "host-passthrough" || parsed.CPU.Topology.Sockets != 2 || parsed.CPU.Topology.Cores != 4 || parsed.VCPU.Value != 8 {
		t.Fatalf("unexpected CPU topology: vcpu=%+v cpu=%+v", parsed.VCPU, parsed.CPU)
	}
	if len(parsed.Devices.Disks) != 1 || parsed.Devices.Disks[0].Source.Dev != "/dev/zvol/tank/vms/vm-205-disk-0" {
		t.Fatalf("unexpected disk XML: %+v", parsed.Devices.Disks)
	}
	if len(parsed.Devices.Interfaces) != 1 ||
		parsed.Devices.Interfaces[0].Source.Bridge != "br-lan" ||
		parsed.Devices.Interfaces[0].MAC == nil ||
		parsed.Devices.Interfaces[0].MAC.Address != "52:54:00:aa:bb:cc" ||
		parsed.Devices.Interfaces[0].Vlan == nil ||
		parsed.Devices.Interfaces[0].Vlan.Tag.ID != 20 {
		t.Fatalf("unexpected interface XML: %+v", parsed.Devices.Interfaces)
	}
	if parsed.Devices.Serial == nil || parsed.Devices.Serial.Source.Path != "/run/libvirt/qemu/axonwall-vm-205.serial.sock" {
		t.Fatalf("unexpected serial socket in XML: %+v", parsed.Devices.Serial)
	}
	if parsed.Devices.Graphics == nil || parsed.Devices.Graphics.Socket != "/run/libvirt/qemu/axonwall-vm-205.vnc.sock" {
		t.Fatalf("unexpected VNC socket in XML: %+v", parsed.Devices.Graphics)
	}
	if len(parsed.Devices.Channels) != 1 || parsed.Devices.Channels[0].Target.Name != "org.qemu.guest_agent.0" {
		t.Fatalf("expected qemu-guest-agent channel in XML, got %+v", parsed.Devices.Channels)
	}
	if parsed.Devices.TPM == nil || parsed.Devices.TPM.Model != "tpm-crb" {
		t.Fatalf("expected TPM crb in XML, got %+v", parsed.Devices.TPM)
	}
	if parsed.Devices.Watchdog == nil || parsed.Devices.Watchdog.Model != "i6300esb" {
		t.Fatalf("expected watchdog i6300esb in XML, got %+v", parsed.Devices.Watchdog)
	}
}

func TestBuildLibvirtDomainXMLTcgFallback(t *testing.T) {
	origKvmAvailable := kvmAvailable
	kvmAvailable = func() bool { return false }
	defer func() { kvmAvailable = origKvmAvailable }()

	spec := CompiledVmSpec{
		VMID:     206,
		Name:     "tcg-test",
		Runtime:  "libvirt",
		Binary:   "/usr/bin/qemu-system-x86_64",
		Sockets:  2,
		Cores:    4,
		MemoryMb: 1024,
		Bios:     "seabios",
		Diskless: true,
	}

	xmlStr, err := BuildLibvirtDomainXML(spec, "tank")
	if err != nil {
		t.Fatalf("BuildLibvirtDomainXML failed in TCG mode: %v", err)
	}
	var parsed xmlLibvirtDomain
	if err := xml.Unmarshal([]byte(xmlStr), &parsed); err != nil {
		t.Fatalf("TCG XML failed encoding/xml round-trip: %v\n%s", err, xmlStr)
	}
	if parsed.Type != "qemu" {
		t.Fatalf("expected domain type qemu when /dev/kvm missing, got %q", parsed.Type)
	}
	if parsed.CPU.Mode != "maximum" {
		t.Fatalf("expected CPU mode maximum in TCG mode, got %q", parsed.CPU.Mode)
	}
	if parsed.CPU.Topology.Sockets != 2 || parsed.CPU.Topology.Cores != 4 || parsed.CPU.Topology.Threads != 1 || parsed.VCPU.Value != 8 {
		t.Fatalf("expected CPU topology preserved in TCG mode, got vcpu=%+v cpu=%+v", parsed.VCPU, parsed.CPU)
	}
}

func TestLibvirtUnsupportedFeaturesFailClosed(t *testing.T) {
	base := CompiledVmSpec{VMID: 210, Name: "u-test", Runtime: "libvirt", Diskless: true}

	cases := []struct {
		name string
		mod  func(*CompiledVmSpec)
		want string
	}{
		{
			name: "virtiofs",
			mod: func(s *CompiledVmSpec) {
				s.VirtioFsShares = []VirtioFsShareSpec{{Tag: "s0", HostPath: "/mnt/tank/s0"}}
			},
			want: "virtiofs",
		},
		{
			name: "pci",
			mod: func(s *CompiledVmSpec) {
				s.PciPassthrough = []string{"0000:01:00.0"}
			},
			want: "PCI",
		},
		{
			name: "usb",
			mod: func(s *CompiledVmSpec) {
				s.UsbPassthrough = []string{"1050:0407"}
			},
			want: "USB",
		},
		{
			name: "cloudinit",
			mod: func(s *CompiledVmSpec) {
				s.CloudInit = &CloudInitSpec{User: "axonadmin"}
			},
			want: "cloud-init",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sp := base
			tc.mod(&sp)
			err := validateLibvirtSupportedSpec(sp)
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.want)) || !strings.Contains(err.Error(), "not yet supported on libvirt runtime") {
				t.Fatalf("expected fail-closed unsupported error for %s, got %v", tc.name, err)
			}
		})
	}
}

func TestLibvirtDispatchAndStubbedVirsh(t *testing.T) {
	origRunner := virshRunner
	origLookPath := virshLookPath
	origPidDir := libvirtPidDir
	defer func() {
		virshRunner = origRunner
		virshLookPath = origLookPath
		libvirtPidDir = origPidDir
	}()

	tmpSpecs := filepath.Join(t.TempDir(), "virt-specs.json")
	origSpecsPath := VirtSpecsPath
	VirtSpecsPath = tmpSpecs
	defer func() { VirtSpecsPath = origSpecsPath }()

	pidDir := t.TempDir()
	libvirtPidDir = pidDir

	var calls [][]string
	domRunning := false
	virshLookPath = func(file string) (string, error) {
		if file == "virsh" {
			return "/usr/bin/virsh", nil
		}
		return "", fmt.Errorf("not found")
	}
	virshRunner = func(args ...string) ([]byte, error) {
		cp := slices.Clone(args)
		calls = append(calls, cp)
		if len(args) == 0 {
			return nil, fmt.Errorf("missing args")
		}
		switch args[0] {
		case "version":
			return []byte("Compiled against library: libvirt 10.0.0"), nil
		case "define":
			if _, err := os.Stat(args[1]); err != nil {
				return nil, fmt.Errorf("expected XML file %s to exist during define", args[1])
			}
			return []byte("Domain 'axonwall-vm-250' defined"), nil
		case "start":
			domRunning = true
			_ = os.WriteFile(filepath.Join(pidDir, "axonwall-vm-250.pid"), []byte("42424\n"), 0644)
			return []byte("Domain 'axonwall-vm-250' started"), nil
		case "domstate":
			if domRunning {
				return []byte("running\n"), nil
			}
			return []byte("shut off\n"), nil
		case "shutdown", "destroy":
			domRunning = false
			_ = os.Remove(filepath.Join(pidDir, "axonwall-vm-250.pid"))
			return []byte("ok"), nil
		case "undefine":
			return []byte("Domain 'axonwall-vm-250' has been undefined"), nil
		default:
			return []byte("ok"), nil
		}
	}

	taskMgr := NewTaskManager()
	nasMgr := &NasManager{}
	vmMgr := NewVirtManager(taskMgr, nasMgr)

	// Phase 4 allows Hosted Edge VM 100 on libvirt runtime
	if err := vmMgr.RegisterVMSpec(CompiledVmSpec{
		VMID:     100,
		Name:     "axonwall-edge-ngfw",
		Runtime:  "libvirt",
		Binary:   "/usr/bin/qemu-system-x86_64",
		Diskless: true,
	}); err != nil {
		t.Fatalf("expected RegisterVMSpec to accept vmid 100 on libvirt runtime in Phase 4, got %v", err)
	}
	vmMgr.UnregisterVMSpec(100)

	spec250 := CompiledVmSpec{
		VMID:     250,
		Name:     "lv-unit",
		Runtime:  "libvirt",
		Binary:   "/usr/bin/qemu-system-x86_64",
		Cores:    1,
		MemoryMb: 512,
		Diskless: true,
		Bios:     "seabios",
	}
	if err := vmMgr.RegisterVMSpec(spec250); err != nil {
		t.Fatalf("RegisterVMSpec failed: %v", err)
	}

	// Plugin disabled -> StartVM refuses
	vmMgr.SetPluginEnabledChecker(func(string) bool { return false })
	if _, err := vmMgr.StartVM(250, "admin"); err == nil {
		t.Fatalf("expected StartVM to fail when libvirt plugin is disabled")
	}

	// Plugin enabled -> StartVM dispatches define then start
	vmMgr.SetPluginEnabledChecker(func(id string) bool { return id == "libvirt" })
	upid, err := vmMgr.StartVM(250, "admin")
	if err != nil {
		t.Fatalf("StartVM failed: %v", err)
	}
	task := waitTaskForTest(t, taskMgr, upid)
	if task == nil || task.Status != "stopped" || task.ExitStatus != "OK" {
		t.Fatalf("expected StartVM task stopped with OK, got %+v", task)
	}

	var verbs []string
	for _, c := range calls {
		if len(c) > 0 {
			verbs = append(verbs, c[0])
		}
	}
	defIdx := slices.Index(verbs, "define")
	startIdx := slices.Index(verbs, "start")
	if defIdx < 0 || startIdx < 0 || startIdx <= defIdx {
		t.Fatalf("expected virsh define followed by virsh start, got verbs %v", verbs)
	}

	vms := vmMgr.ListVMs()
	wantSerial := filepath.Join(pidDir, "axonwall-vm-250.serial.sock")
	wantVnc := filepath.Join(pidDir, "axonwall-vm-250.vnc.sock")
	if len(vms) != 1 || vms[0].Status != "running" || vms[0].Runtime != "libvirt" || vms[0].PID != 42424 ||
		vms[0].SerialSocket != wantSerial || vms[0].VncSocket != wantVnc {
		t.Fatalf("unexpected ListVMs status: %+v (want serial=%s vnc=%s)", vms, wantSerial, wantVnc)
	}

	stopUpid, err := vmMgr.StopVM(250, false, "admin")
	if err != nil {
		t.Fatalf("StopVM failed: %v", err)
	}
	stopTask := waitTaskForTest(t, taskMgr, stopUpid)
	if stopTask == nil || stopTask.Status != "stopped" || stopTask.ExitStatus != "OK" {
		t.Fatalf("expected StopVM task stopped with OK, got %+v", stopTask)
	}
	vmsAfterStop := vmMgr.ListVMs()
	if len(vmsAfterStop) != 1 || vmsAfterStop[0].Status != "stopped" {
		t.Fatalf("expected stopped status after StopVM, got %+v", vmsAfterStop)
	}

	vmMgr.UnregisterVMSpec(250)
	foundUndefine := false
	for _, c := range calls {
		if len(c) > 0 && c[0] == "undefine" {
			foundUndefine = true
			break
		}
	}
	if !foundUndefine {
		t.Fatalf("expected UnregisterVMSpec to invoke virsh undefine for libvirt VM, calls=%v", calls)
	}
}

func TestParseLibvirtDomState(t *testing.T) {
	if got := parseLibvirtDomState("running\n"); got != "running" {
		t.Fatalf("expected running, got %q", got)
	}
	if got := parseLibvirtDomState("  paused "); got != "paused" {
		t.Fatalf("expected paused, got %q", got)
	}
	if got := parseLibvirtDomState("shut off\n"); got != "stopped" {
		t.Fatalf("expected stopped for shut off, got %q", got)
	}
	if got := parseLibvirtDomState("crashed"); got != "stopped" {
		t.Fatalf("expected stopped for crashed, got %q", got)
	}
}

func TestLibvirtExtensionPluginDefinition(t *testing.T) {
	def, ok := findExtensionPluginDefinition("libvirt")
	if !ok {
		t.Fatalf("libvirt extension plugin definition missing from Go registry")
	}
	if def.Category != "extension" || def.DefaultEnabled {
		t.Fatalf("unexpected category/defaultEnabled on libvirt plugin: %+v", def)
	}
	if !slices.Equal(def.Dependencies, []string{"core-virt"}) {
		t.Fatalf("expected libvirt dependencies [core-virt], got %v", def.Dependencies)
	}
	if !slices.Equal(def.SystemdUnits, []string{"libvirtd.socket", "virtlogd.socket"}) {
		t.Fatalf("expected libvirt systemdUnits [libvirtd.socket virtlogd.socket], got %v", def.SystemdUnits)
	}
	if !slices.Contains(def.DebianPackages, "libvirt-daemon-driver-qemu") {
		t.Fatalf("expected Debian packages to include libvirt-daemon-driver-qemu, got %v", def.DebianPackages)
	}
}

func TestMigrateVMRuntimeAndNvramPreservation(t *testing.T) {
	origRunner := virshRunner
	origLookPath := virshLookPath
	origPidDir := libvirtPidDir
	origNativeNvram := nativeNvramDir
	origLibvirtNvram := libvirtNvramDir
	origSpecsPath := VirtSpecsPath
	origKvm := kvmAvailable
	defer func() {
		virshRunner = origRunner
		virshLookPath = origLookPath
		libvirtPidDir = origPidDir
		nativeNvramDir = origNativeNvram
		libvirtNvramDir = origLibvirtNvram
		VirtSpecsPath = origSpecsPath
		kvmAvailable = origKvm
	}()

	tmpRoot := t.TempDir()
	VirtSpecsPath = filepath.Join(tmpRoot, "virt-specs.json")
	libvirtPidDir = filepath.Join(tmpRoot, "run-libvirt")
	nativeNvramDir = filepath.Join(tmpRoot, "native-nvram")
	libvirtNvramDir = filepath.Join(tmpRoot, "libvirt-nvram")
	_ = os.MkdirAll(libvirtPidDir, 0755)
	_ = os.MkdirAll(nativeNvramDir, 0755)
	_ = os.MkdirAll(libvirtNvramDir, 0755)
	kvmAvailable = func() bool { return true }

	var verbs []string
	virshLookPath = func(file string) (string, error) { return "/usr/bin/virsh", nil }
	virshRunner = func(args ...string) ([]byte, error) {
		if len(args) > 0 {
			verbs = append(verbs, args[0])
		}
		if len(args) > 0 && args[0] == "domstate" {
			return []byte("shut off\n"), nil
		}
		return []byte("ok"), nil
	}

	taskMgr := NewTaskManager()
	vmMgr := NewVirtManager(taskMgr, &NasManager{})
	vmMgr.SetPluginEnabledChecker(func(id string) bool { return id == "libvirt" })

	// Seed native OVMF NVRAM for VM 260
	origNvramBytes := []byte("OVMF-VARS-STATE-260")
	if err := os.WriteFile(filepath.Join(nativeNvramDir, "vm-260.fd"), origNvramBytes, 0600); err != nil {
		t.Fatal(err)
	}

	// Register eligible native VM 260
	if err := vmMgr.RegisterVMSpec(CompiledVmSpec{
		VMID:     260,
		Name:     "mig-ovmf",
		Runtime:  "native",
		Binary:   "/usr/bin/qemu-system-x86_64",
		Cores:    2,
		MemoryMb: 1024,
		Bios:     "ovmf",
		Diskless: true,
	}); err != nil {
		t.Fatalf("RegisterVMSpec failed: %v", err)
	}

	// Phase 4 allows VM 100 migration once registered
	if err := vmMgr.RegisterVMSpec(CompiledVmSpec{
		VMID:     100,
		Name:     "axonwall-edge-ngfw",
		Runtime:  "native",
		Binary:   "/usr/bin/qemu-system-x86_64",
		Cores:    1,
		MemoryMb: 1024,
		Diskless: true,
	}); err != nil {
		t.Fatalf("RegisterVMSpec(100) failed: %v", err)
	}
	edgeMig, err := vmMgr.MigrateVMRuntime(100, "libvirt", false, "admin")
	if err != nil || !edgeMig.Success || edgeMig.ToRuntime != "libvirt" {
		t.Fatalf("expected VM 100 native->libvirt migration to succeed in Phase 4, res=%+v err=%v", edgeMig, err)
	}
	if _, err := vmMgr.MigrateVMRuntime(100, "native", false, "admin"); err != nil {
		t.Fatalf("expected VM 100 libvirt->native rollback to succeed, got %v", err)
	}

	// Refuse unsupported virtiofs VM 261
	if err := vmMgr.RegisterVMSpec(CompiledVmSpec{
		VMID:           261,
		Name:           "mig-blocked",
		Runtime:        "native",
		Binary:         "/usr/bin/qemu-system-x86_64",
		Diskless:       true,
		VirtioFsShares: []VirtioFsShareSpec{{Tag: "s0", HostPath: "/mnt/tank/s0"}},
	}); err != nil {
		t.Fatalf("RegisterVMSpec(261) failed: %v", err)
	}
	if _, err := vmMgr.MigrateVMRuntime(261, "libvirt", false, "admin"); err == nil || !strings.Contains(err.Error(), "virtiofs") {
		t.Fatalf("expected virtiofs blocker on MigrateVMRuntime, got %v", err)
	}

	// Migrate 260 native -> libvirt
	res, err := vmMgr.MigrateVMRuntime(260, "libvirt", false, "admin")
	if err != nil {
		t.Fatalf("MigrateVMRuntime native->libvirt failed: %v", err)
	}
	if !res.Success || res.FromRuntime != "native" || res.ToRuntime != "libvirt" || !res.NvramCopied {
		t.Fatalf("unexpected migration result: %+v", res)
	}
	copiedBytes, err := os.ReadFile(filepath.Join(libvirtNvramDir, "axonwall-vm-260_VARS.fd"))
	if err != nil || string(copiedBytes) != string(origNvramBytes) {
		t.Fatalf("expected OVMF NVRAM copied to libvirt dir, err=%v got=%q", err, string(copiedBytes))
	}
	if !slices.Contains(verbs, "define") {
		t.Fatalf("expected virsh define during native->libvirt migration, verbs=%v", verbs)
	}

	// Update libvirt NVRAM and roll back libvirt -> native
	updatedNvram := []byte("OVMF-VARS-UPDATED-IN-LIBVIRT")
	_ = os.WriteFile(filepath.Join(libvirtNvramDir, "axonwall-vm-260_VARS.fd"), updatedNvram, 0600)

	rbRes, err := vmMgr.MigrateVMRuntime(260, "native", false, "admin")
	if err != nil {
		t.Fatalf("MigrateVMRuntime libvirt->native rollback failed: %v", err)
	}
	if !rbRes.Success || rbRes.FromRuntime != "libvirt" || rbRes.ToRuntime != "native" || !rbRes.NvramCopied {
		t.Fatalf("unexpected rollback result: %+v", rbRes)
	}
	backBytes, err := os.ReadFile(filepath.Join(nativeNvramDir, "vm-260.fd"))
	if err != nil || string(backBytes) != string(updatedNvram) {
		t.Fatalf("expected OVMF NVRAM copied back to native dir, err=%v got=%q", err, string(backBytes))
	}
	if !slices.Contains(verbs, "undefine") {
		t.Fatalf("expected virsh undefine during libvirt->native rollback, verbs=%v", verbs)
	}
}

func TestBuildLibvirtDomainXMLHostedEdgeUKI(t *testing.T) {
	origKvm := kvmAvailable
	origPidDir := libvirtPidDir
	defer func() {
		kvmAvailable = origKvm
		libvirtPidDir = origPidDir
	}()

	kvmAvailable = func() bool { return true }
	tmpDir := t.TempDir()
	libvirtPidDir = filepath.Join(tmpDir, "run-libvirt")
	srcDir := filepath.Join(tmpDir, "src")
	_ = os.MkdirAll(srcDir, 0755)

	kernelSrc := filepath.Join(srcDir, "axonwall-edge-sku-vm-virtio.efi")
	initrdSrc := filepath.Join(srcDir, "devnodes.cpio")
	userDataSrc := filepath.Join(srcDir, "user-data")
	metaDataSrc := filepath.Join(srcDir, "meta-data")
	_ = os.WriteFile(kernelSrc, []byte("FAKE-UKI-KERNEL"), 0644)
	_ = os.WriteFile(initrdSrc, []byte("FAKE-CPIO"), 0644)
	_ = os.WriteFile(userDataSrc, []byte("hostname: zeus\n"), 0600)
	_ = os.WriteFile(metaDataSrc, []byte("instance-id: edge-100\n"), 0600)

	spec := CompiledVmSpec{
		VMID:       100,
		Name:       "axonwall-edge-ngfw",
		Runtime:    "libvirt",
		Binary:     "/usr/bin/qemu-system-x86_64",
		Sockets:    1,
		Cores:      1,
		MemoryMb:   1024,
		Bios:       "ovmf",
		Diskless:   true,
		KernelPath: kernelSrc,
		InitrdPath: initrdSrc,
		KernelArgs: "console=ttyS0,115200",
		Watchdog:   "i6300esb",
		Args: []string{
			"-kernel", kernelSrc,
			"-initrd", initrdSrc,
			"-fw_cfg", "name=opt/org.axonwall/user-data,file=" + userDataSrc,
			"-fw_cfg", "name=opt/org.axonwall/meta-data,file=" + metaDataSrc,
			"-netdev", "tap,id=net0,ifname=tap-edge-wan,script=no,downscript=no,vhost=on",
			"-device", "virtio-net-pci,netdev=net0,mac=60:be:b4:08:9c:34,id=nic0,addr=0x3",
			"-netdev", "tap,id=net1,ifname=tap-edge-lan,script=no,downscript=no,vhost=on,queues=2",
			"-device", "virtio-net-pci,netdev=net1,mac=bc:24:11:00:64:01,id=nic1,mq=on,vectors=6,addr=0x4",
		},
		Nics: []CompiledVmNicSpec{
			{Bridge: "br-wan", TapName: "tap-edge-wan"},
			{Bridge: "br-lan", TapName: "tap-edge-lan"},
		},
	}

	if err := stageLibvirtBootAssets(spec, nil); err != nil {
		t.Fatalf("stageLibvirtBootAssets failed: %v", err)
	}
	for _, wantName := range []string{"axonwall-edge-sku-vm-virtio.efi", "devnodes.cpio", "user-data", "meta-data"} {
		p := filepath.Join(libvirtStageDir(100), wantName)
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("expected staged boot asset %s to exist: %v", p, err)
		}
	}

	xmlStr, err := BuildLibvirtDomainXML(spec, "tank")
	if err != nil {
		t.Fatalf("BuildLibvirtDomainXML(100) failed: %v", err)
	}

	var parsed xmlLibvirtDomain
	if err := xml.Unmarshal([]byte(xmlStr), &parsed); err != nil {
		t.Fatalf("Hosted Edge XML failed encoding/xml round-trip: %v\n%s", err, xmlStr)
	}
	if parsed.Name != "axonwall-vm-100" {
		t.Fatalf("expected domain axonwall-vm-100, got %q", parsed.Name)
	}
	if parsed.OS.Kernel != stagedLibvirtBootPath(100, kernelSrc) {
		t.Fatalf("expected staged kernel path, got %q", parsed.OS.Kernel)
	}
	if parsed.OS.Initrd != stagedLibvirtBootPath(100, initrdSrc) {
		t.Fatalf("expected staged initrd path, got %q", parsed.OS.Initrd)
	}
	if parsed.OS.Cmdline != "console=ttyS0,115200" {
		t.Fatalf("expected cmdline preserved, got %q", parsed.OS.Cmdline)
	}
	if parsed.OS.Loader != nil || parsed.OS.Nvram != nil {
		t.Fatalf("expected no OVMF pflash loader/nvram for direct-kernel UKI boot, got loader=%+v nvram=%+v", parsed.OS.Loader, parsed.OS.Nvram)
	}
	if parsed.Sysinfo == nil || parsed.Sysinfo.Type != "fwcfg" || len(parsed.Sysinfo.Entries) != 2 {
		t.Fatalf("expected <sysinfo type='fwcfg'> with 2 entries, got %+v", parsed.Sysinfo)
	}
	if parsed.Sysinfo.Entries[0].Name != "opt/org.axonwall/user-data" ||
		parsed.Sysinfo.Entries[0].File != stagedLibvirtBootPath(100, userDataSrc) {
		t.Fatalf("unexpected first fw_cfg entry: %+v", parsed.Sysinfo.Entries[0])
	}
	if len(parsed.Devices.Interfaces) != 2 {
		t.Fatalf("expected 2 interfaces, got %d", len(parsed.Devices.Interfaces))
	}
	if parsed.Devices.Interfaces[0].MAC == nil || parsed.Devices.Interfaces[0].MAC.Address != "60:be:b4:08:9c:34" {
		t.Fatalf("expected nic0 MAC 60:be:b4:08:9c:34 recovered from args, got %+v", parsed.Devices.Interfaces[0])
	}
	if parsed.Devices.Interfaces[1].MAC == nil || parsed.Devices.Interfaces[1].MAC.Address != "bc:24:11:00:64:01" ||
		parsed.Devices.Interfaces[1].Driver == nil || parsed.Devices.Interfaces[1].Driver.Name != "vhost" || parsed.Devices.Interfaces[1].Driver.Queues != 2 {
		t.Fatalf("expected nic1 MAC bc:24:11:00:64:01 + vhost queues=2 recovered from args, got %+v", parsed.Devices.Interfaces[1])
	}
	if parsed.Devices.Watchdog == nil || parsed.Devices.Watchdog.Model != "i6300esb" {
		t.Fatalf("expected i6300esb watchdog, got %+v", parsed.Devices.Watchdog)
	}
}
